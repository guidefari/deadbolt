//! Bounded, membership-gated ephemeral messaging. Signing identities use `D_sign`;
//! TLS peers use `D_net`. The host MUST map the authenticated peer to the signed
//! envelope's active vault member before presenting a prompt or accepting a reply.
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};

use deadbolt_core::approve::{MAX_RESPONSE_BYTES, SignedRequest, SignedResponse, SignedWithdraw};
use iroh::endpoint::Connection;
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

use crate::{APPROVE_ALPN, Error, Node, PeerAddr, PeerId, Result, error::close, frame};

pub const MAX_APPROVE_FRAME: usize = MAX_RESPONSE_BYTES + 512;
pub const APPROVE_TIMEOUT: Duration = Duration::from_secs(10);
const RETRY_EVERY: Duration = Duration::from_secs(2);
const MAX_INFLIGHT_SENDS: usize = 3;
const MESSAGE: u8 = 0x20;
const ACK: u8 = 0x21;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(
    tag = "type",
    content = "envelope",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum ApprovalMessage {
    Request(SignedRequest),
    Response(SignedResponse),
    Withdraw(SignedWithdraw),
}

#[derive(Debug)]
pub struct IncomingApproval {
    pub peer: PeerId,
    pub message: ApprovalMessage,
}

#[derive(Default)]
pub(crate) struct Inbox(Mutex<Option<mpsc::Sender<IncomingApproval>>>);

impl Node {
    /// Installs the sole host receiver. Bounded backpressure refuses new messages
    /// rather than dropping an existing prompt silently. Replacing the receiver
    /// closes the previous one; no task is detached from the node.
    pub fn approval_inbox(&self) -> mpsc::Receiver<IncomingApproval> {
        let (tx, rx) = mpsc::channel(32);
        *self
            .inner
            .approvals
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(tx);
        rx
    }

    pub async fn send_approval(
        &self,
        peer: impl Into<PeerAddr>,
        message: &ApprovalMessage,
    ) -> Result<()> {
        let peer = peer.into();
        self.inner.gate.check_approve_dial(&peer.id)?;
        let bytes =
            serde_json::to_vec(message).map_err(|_| Error::Protocol("approval encoding".into()))?;
        if bytes.len() > MAX_APPROVE_FRAME {
            return Err(Error::FrameTooLarge {
                len: bytes.len(),
                max: MAX_APPROVE_FRAME,
            });
        }
        n0_future::time::timeout(APPROVE_TIMEOUT, async {
            let conn = self
                .inner
                .endpoint
                .connect(peer.to_endpoint_addr()?, APPROVE_ALPN)
                .await
                .map_err(|e| Error::Connect(e.to_string()))?;
            let result = async {
                let (mut send, mut recv) = conn
                    .open_bi()
                    .await
                    .map_err(|e| Error::Connect(e.to_string()))?;
                frame::write(&mut send, MESSAGE, &bytes).await?;
                send.finish().map_err(|e| Error::Protocol(e.to_string()))?;
                let ack = frame::expect(&mut recv, ACK, 0).await?;
                if !ack.is_empty() {
                    return Err(Error::Protocol("invalid approval acknowledgement".into()));
                }
                self.inner.gate.check_approve_dial(&peer.id)?;
                Ok(())
            }
            .await;
            conn.close(close::DONE, b"approval delivered");
            result
        })
        .await
        .map_err(|_| Error::Timeout)?
    }

    /// Sends `message` to every peer concurrently; unreachable peers do not
    /// delay reachable ones. Delivery is best-effort: failures are only logged.
    pub async fn broadcast_approval(&self, peers: &[PeerAddr], message: &ApprovalMessage) {
        let msg = Arc::new(message.clone());
        let mut tasks = n0_future::task::JoinSet::new();
        for peer in peers.iter().cloned() {
            let node = self.clone();
            let msg = msg.clone();
            tasks.spawn(async move {
                if let Err(error) = node.send_approval(peer, &msg).await {
                    tracing::debug!(%error, "approval message not delivered");
                }
            });
        }
        while tasks.join_next().await.is_some() {}
    }

    /// Keeps `message` available to every peer after receipt, including when
    /// a phone loses its inbox on restart. Attempts overlap while unreachable.
    /// The active approval owns this future: drop it on decision, expiry,
    /// or cancellation to stop delivery and every in-flight attempt.
    pub async fn maintain_approval(&self, peers: &[PeerAddr], message: &ApprovalMessage) {
        let msg = Arc::new(message.clone());
        let mut tasks = n0_future::task::JoinSet::new();
        for peer in peers {
            let peer = peer.clone();
            let node = self.clone();
            let msg = msg.clone();
            tasks.spawn(async move {
                loop {
                    node.send_until_acknowledged(peer.clone(), msg.clone())
                        .await;
                    n0_future::time::sleep(RETRY_EVERY).await;
                }
            });
        }
        while tasks.join_next().await.is_some() {}
    }

    async fn send_until_acknowledged(&self, peer: PeerAddr, message: Arc<ApprovalMessage>) {
        let mut attempts = n0_future::task::JoinSet::new();
        loop {
            if attempts.len() < MAX_INFLIGHT_SENDS {
                let (node, peer, message) = (self.clone(), peer.clone(), message.clone());
                attempts.spawn(async move { node.send_approval(peer, &message).await });
            }
            let next = n0_future::time::sleep(RETRY_EVERY);
            tokio::pin!(next);
            loop {
                tokio::select! {
                    () = &mut next => break,
                    Some(sent) = attempts.join_next(), if !attempts.is_empty() => {
                        match sent {
                            Ok(Ok(())) => return,
                            Ok(Err(error)) => tracing::debug!(%error, "approval request not delivered"),
                            Err(error) => tracing::debug!(%error, "approval send task failed"),
                        }
                    }
                }
            }
        }
    }
}

pub(crate) async fn serve(conn: Connection, inbox: Arc<Inbox>) {
    let outcome = n0_future::time::timeout(APPROVE_TIMEOUT, async {
        let (mut send, mut recv) = conn
            .accept_bi()
            .await
            .map_err(|e| Error::Connect(e.to_string()))?;
        let body = frame::expect(&mut recv, MESSAGE, MAX_APPROVE_FRAME).await?;
        let message = serde_json::from_slice(&body)
            .map_err(|_| Error::Protocol("invalid approval message".into()))?;
        let tx = inbox
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .ok_or_else(|| Error::Protocol("no approval host".into()))?;
        tx.try_send(IncomingApproval {
            peer: *conn.remote_id().as_bytes(),
            message,
        })
        .map_err(|_| Error::Protocol("approval inbox full or closed".into()))?;
        frame::write(&mut send, ACK, &[]).await?;
        send.finish().map_err(|e| Error::Protocol(e.to_string()))?;
        // The sender reads the ACK and closes. Do not close ahead of delivery.
        conn.closed().await;
        Ok::<_, Error>(())
    })
    .await;
    if !matches!(outcome, Ok(Ok(()))) {
        conn.close(close::PROTOCOL, b"approval exchange failed");
    }
}

#[cfg(test)]
mod tests;
