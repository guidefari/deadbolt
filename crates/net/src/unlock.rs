//! Ephemeral bidirectional request/response transport for cross-device remote
//! unlock (`deadbolt/unlock/1`).
//!
//! Because a locked requesting device cannot access its vault `D_net` key, it
//! dials authorized approvers from a dedicated unlock-only iroh node and
//! authenticates inside the payload via an escrowed key wrapped to the
//! approver's `D_kem_pk` plus active vault membership of `target_device`.

use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use deadbolt_core::remote_unlock::{
    MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES, MAX_TTL_SECS, SignedRemoteUnlockRequest,
    SignedRemoteUnlockResponse,
};
use iroh::endpoint::Connection;
use tokio::sync::{mpsc, oneshot};

use crate::{Error, Node, PeerAddr, Result, UNLOCK_ALPN, error::close, frame};

pub const MAX_UNLOCK_REQUEST_FRAME: usize = MAX_REQUEST_BYTES + 512;
pub const MAX_UNLOCK_RESPONSE_FRAME: usize = MAX_RESPONSE_BYTES + 512;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const REQUEST_READ_TIMEOUT: Duration = Duration::from_secs(10);
const REQUEST_FRAME: u8 = 0x30;
const RESPONSE_FRAME: u8 = 0x31;

/// An inbound remote unlock request awaiting a host decision on the same QUIC
/// stream. Dropping `reply` without sending closes the stream cleanly.
pub struct IncomingRemoteUnlock {
    pub request: SignedRemoteUnlockRequest,
    pub reply: oneshot::Sender<SignedRemoteUnlockResponse>,
}

#[derive(Default)]
pub(crate) struct Inbox(Mutex<Option<mpsc::Sender<IncomingRemoteUnlock>>>);

impl Node {
    /// Installs the host receiver for inbound `deadbolt/unlock/1` requests.
    pub fn unlock_inbox(&self) -> mpsc::Receiver<IncomingRemoteUnlock> {
        let (tx, rx) = mpsc::channel(4);
        *self
            .inner
            .unlocks
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(tx);
        rx
    }

    /// Connects a `deadbolt/unlock/1` QUIC session to `peer` with the standard
    /// connect timeout (safe for slow cellular relays).
    pub async fn connect_remote_unlock(&self, peer: impl Into<PeerAddr>) -> Result<Connection> {
        let peer = peer.into();
        n0_future::time::timeout(
            CONNECT_TIMEOUT,
            self.inner
                .endpoint
                .connect(peer.to_endpoint_addr()?, UNLOCK_ALPN),
        )
        .await
        .map_err(|_| Error::Timeout)?
        .map_err(|e| Error::Connect(e.to_string()))
    }

    /// Sends a signed remote unlock request on an already-connected
    /// `deadbolt/unlock/1` QUIC connection and awaits the signed response.
    pub async fn exchange_remote_unlock(
        conn: Connection,
        request: &SignedRemoteUnlockRequest,
        wait_timeout: Duration,
    ) -> Result<SignedRemoteUnlockResponse> {
        let bytes = request
            .encode()
            .map_err(|_| Error::Protocol("remote unlock request encoding".into()))?;
        if bytes.len() > MAX_UNLOCK_REQUEST_FRAME {
            return Err(Error::FrameTooLarge {
                len: bytes.len(),
                max: MAX_UNLOCK_REQUEST_FRAME,
            });
        }
        let result = n0_future::time::timeout(wait_timeout, async {
            let (mut send, mut recv) = conn
                .open_bi()
                .await
                .map_err(|e| Error::Connect(e.to_string()))?;
            frame::write(&mut send, REQUEST_FRAME, &bytes).await?;
            send.finish().map_err(|e| Error::Protocol(e.to_string()))?;
            let resp_bytes =
                frame::expect(&mut recv, RESPONSE_FRAME, MAX_UNLOCK_RESPONSE_FRAME).await?;
            SignedRemoteUnlockResponse::decode(&resp_bytes)
                .map_err(|_| Error::Protocol("invalid remote unlock response".into()))
        })
        .await
        .map_err(|_| Error::Timeout)?;

        conn.close(close::DONE, b"remote unlock finished");
        result
    }

    /// Sends a signed remote unlock request to `peer` over a single
    /// bidirectional `deadbolt/unlock/1` stream and awaits the signed response.
    pub async fn request_remote_unlock(
        &self,
        peer: impl Into<PeerAddr>,
        request: &SignedRemoteUnlockRequest,
        wait_timeout: Duration,
    ) -> Result<SignedRemoteUnlockResponse> {
        let conn = self.connect_remote_unlock(peer).await?;
        Self::exchange_remote_unlock(conn, request, wait_timeout).await
    }
}

pub(crate) async fn serve(conn: Connection, inbox: Arc<Inbox>) {
    let read_outcome = n0_future::time::timeout(REQUEST_READ_TIMEOUT, async {
        let (send, mut recv) = conn
            .accept_bi()
            .await
            .map_err(|e| Error::Connect(e.to_string()))?;
        let body = frame::expect(&mut recv, REQUEST_FRAME, MAX_UNLOCK_REQUEST_FRAME).await?;
        let request = SignedRemoteUnlockRequest::decode(&body)
            .map_err(|_| Error::Protocol("invalid remote unlock request".into()))?;
        Ok::<_, Error>((send, request))
    })
    .await;

    let Ok(Ok((mut send, request))) = read_outcome else {
        conn.close(close::PROTOCOL, b"remote unlock request failed");
        return;
    };

    let (reply_tx, reply_rx) = oneshot::channel();
    let sent = {
        let tx = inbox
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        tx.is_some_and(|tx| {
            tx.try_send(IncomingRemoteUnlock {
                request,
                reply: reply_tx,
            })
            .is_ok()
        })
    };
    if !sent {
        conn.close(close::PROTOCOL, b"no remote unlock host");
        return;
    }

    let wait_cap = Duration::from_secs(MAX_TTL_SECS);
    let response = tokio::select! {
        res = n0_future::time::timeout(wait_cap, reply_rx) => match res {
            Ok(Ok(resp)) => resp,
            _ => {
                conn.close(close::PROTOCOL, b"remote unlock declined or expired");
                return;
            }
        },
        _ = conn.closed() => {
            // Requester closed the connection (another approver answered or
            // the request was cancelled). Dropping `reply_rx` immediately
            // signals `reply.closed()` / `reply.is_closed()` so the host
            // dismisses its Touch ID dialog or iPhone unlock sheet.
            return;
        }
    };

    let write_outcome = n0_future::time::timeout(CONNECT_TIMEOUT, async {
        let bytes = response
            .encode()
            .map_err(|_| Error::Protocol("remote unlock response encoding".into()))?;
        frame::write(&mut send, RESPONSE_FRAME, &bytes).await?;
        send.finish().map_err(|e| Error::Protocol(e.to_string()))?;
        conn.closed().await;
        Ok::<_, Error>(())
    })
    .await;
    if !matches!(write_outcome, Ok(Ok(()))) {
        conn.close(close::PROTOCOL, b"remote unlock response failed");
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use deadbolt_core::approve::new_request_id;
    use deadbolt_core::remote_unlock::{
        DEFAULT_TTL_SECS, RemoteUnlockRequest, SignedRemoteUnlockResponse, UnlockDecisionPayload,
        VERSION, open_escrow, seal_escrow,
    };
    use deadbolt_core::{DeviceSecret, v2};

    use crate::{Blob, HandlerError, Node, NodeConfig, Outgoing, PeerId, SyncHandler};

    struct NoopSync;
    impl SyncHandler for NoopSync {
        type ReceiveState = ();
        async fn heads(&self, _: PeerId) -> Result<Vec<u8>, HandlerError> {
            Ok(Vec::new())
        }
        async fn missing_for(
            &self,
            _: PeerId,
            _: Vec<u8>,
        ) -> Result<Outgoing<'_>, HandlerError> {
            Ok(Box::new(std::iter::empty()))
        }
        async fn receive(
            &self,
            _: PeerId,
            _: Vec<Blob>,
            _: &mut Self::ReceiveState,
            _: bool,
        ) -> Result<(), HandlerError> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn unlock_request_response_round_trip_over_local_nodes() {
        let linux_keys = v2::DeviceKeys::from_seed(&[0x11; 32]);
        let mac_keys = v2::DeviceKeys::from_seed(&[0x22; 32]);
        let mac_id = mac_keys.device_id();
        let unlock_signer = DeviceSecret::from_bytes(&[0x33; 32]);
        let unlock_key = [0x44; 32];
        let slot_id = [0x55; 16];
        let slot_created_at = 1_700_000_000;

        let approver = Node::spawn(
            NodeConfig::local_only(*mac_keys.net_key().to_bytes()),
            Arc::new(|_: &[u8; 32]| false),
            NoopSync,
        )
        .await
        .unwrap();
        let requester = Node::spawn(
            NodeConfig::local_only([0x66; 32]),
            Arc::new(|_: &[u8; 32]| false),
            NoopSync,
        )
        .await
        .unwrap();

        let mut inbox = approver.unlock_inbox();
        let now = 1_700_001_000;
        let escrow = seal_escrow(
            &mac_keys.kem_public(),
            &linux_keys.device_id(),
            &slot_id,
            unlock_signer.device_id().as_bytes(),
            slot_created_at,
            &unlock_key,
        )
        .unwrap();
        let req_kem = v2::KemSecret::generate().unwrap();
        let req = RemoteUnlockRequest {
            version: VERSION,
            req_id: new_request_id(now * 1000).unwrap(),
            target_device: linux_keys.device_id(),
            slot_id,
            slot_created_at,
            unlock_sign_pk: *unlock_signer.device_id().as_bytes(),
            escrow,
            req_kem_pk: *req_kem.public_key().as_bytes(),
            caller: "SSH".into(),
            verify_code: "42".into(),
            issued_unix: now,
            expires_unix: now + DEFAULT_TTL_SECS,
        };
        let signed = req.sign(&unlock_signer).unwrap();

        let approver_task = tokio::spawn(async move {
            let incoming = inbox.recv().await.unwrap();
            let verified = incoming.request.verify(now + 1).unwrap();
            let key = open_escrow(
                mac_keys.kem_key(),
                &verified.target_device,
                &verified.slot_id,
                &verified.unlock_sign_pk,
                verified.slot_created_at,
                &verified.escrow,
            )
            .unwrap();
            let resp = SignedRemoteUnlockResponse::seal(
                verified,
                &UnlockDecisionPayload::Allow { key },
                mac_keys.sign_key(),
                now + 2,
            )
            .unwrap();
            incoming.reply.send(resp).unwrap();
        });

        let resp = requester
            .request_remote_unlock(approver.addr(), &signed, Duration::from_secs(10))
            .await
            .unwrap();
        approver_task.await.unwrap();

        let opened = resp
            .open(&signed.request, &req_kem, &mac_id, now + 3)
            .unwrap();
        match opened {
            UnlockDecisionPayload::Allow { key } => assert_eq!(*key, unlock_key),
            UnlockDecisionPayload::Deny => panic!("expected allow"),
        }

        requester.shutdown().await;
        approver.shutdown().await;
    }

    #[tokio::test]
    async fn closing_requester_immediately_signals_approver_reply_closed() {
        let linux_keys = v2::DeviceKeys::from_seed(&[0x11; 32]);
        let mac_keys = v2::DeviceKeys::from_seed(&[0x22; 32]);
        let unlock_signer = DeviceSecret::from_bytes(&[0x33; 32]);
        let unlock_key = [0x44; 32];
        let slot_id = [0x55; 16];
        let slot_created_at = 1_700_000_000;

        let approver = Node::spawn(
            NodeConfig::local_only(*mac_keys.net_key().to_bytes()),
            Arc::new(|_: &[u8; 32]| false),
            NoopSync,
        )
        .await
        .unwrap();
        let requester = Node::spawn(
            NodeConfig::local_only([0x66; 32]),
            Arc::new(|_: &[u8; 32]| false),
            NoopSync,
        )
        .await
        .unwrap();

        let mut inbox = approver.unlock_inbox();
        let now = 1_700_001_000;
        let escrow = seal_escrow(
            &mac_keys.kem_public(),
            &linux_keys.device_id(),
            &slot_id,
            unlock_signer.device_id().as_bytes(),
            slot_created_at,
            &unlock_key,
        )
        .unwrap();
        let req_kem = v2::KemSecret::generate().unwrap();
        let req = RemoteUnlockRequest {
            version: VERSION,
            req_id: new_request_id(now * 1000).unwrap(),
            target_device: linux_keys.device_id(),
            slot_id,
            slot_created_at,
            unlock_sign_pk: *unlock_signer.device_id().as_bytes(),
            escrow,
            req_kem_pk: *req_kem.public_key().as_bytes(),
            caller: "SSH".into(),
            verify_code: "42".into(),
            issued_unix: now,
            expires_unix: now + DEFAULT_TTL_SECS,
        };
        let signed = req.sign(&unlock_signer).unwrap();

        let req_node = requester.clone();
        let approver_addr = approver.addr();
        let req_task = tokio::spawn(async move {
            let _ = req_node
                .request_remote_unlock(approver_addr, &signed, Duration::from_secs(60))
                .await;
        });

        let mut incoming = n0_future::time::timeout(Duration::from_secs(5), inbox.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(!incoming.reply.is_closed());

        // Simulate another approver answering: requester aborts and shuts down its node.
        req_task.abort();
        requester.shutdown().await;

        n0_future::time::timeout(Duration::from_secs(5), incoming.reply.closed())
            .await
            .expect("approver reply should close immediately when requester disconnects");

        approver.shutdown().await;
    }
}
