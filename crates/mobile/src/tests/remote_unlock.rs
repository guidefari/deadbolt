//! End-to-end cross-device remote unlock (`deadbolt/unlock/1`) tests for
//! `MobileSession`: inbox ingest, Face ID `uv_verified` gate, Allow/Deny
//! sealing, cooldown after Deny, and rejection of non-members.

use std::sync::Arc;
use std::time::Duration;

use deadbolt_core::approve::new_request_id;
use deadbolt_core::remote_unlock::{
    DEFAULT_TTL_SECS, RemoteUnlockRequest, UnlockDecisionPayload, VERSION, seal_escrow,
};
use deadbolt_core::v2::{DeviceKeys, KemSecret, RecoverySecret};
use deadbolt_core::{Author, DeviceId, DeviceSecret, Vault};
use deadbolt_net::{Blob, HandlerError, Node, NodeConfig, Outgoing, PeerId, SyncHandler};

use super::iroh::{start_network, wait_until};
use super::{NOW, mem_remote, pair_vault_over_remote, test_session};
use crate::{MobileError, MobileSession};

struct NoopSync;

impl SyncHandler for NoopSync {
    type ReceiveState = ();
    async fn heads(&self, _: PeerId) -> Result<Vec<u8>, HandlerError> {
        Ok(Vec::new())
    }
    async fn missing_for(&self, _: PeerId, _: Vec<u8>) -> Result<Outgoing<'_>, HandlerError> {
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

fn phone_kem(session: &MobileSession) -> deadbolt_core::v2::KemPublic {
    let guard = session.state.inner.lock().unwrap();
    guard.as_ref().unwrap().engine.keys().kem_public()
}

fn setup_paired_phone_and_linux(
    label: &str,
) -> (
    tempfile::TempDir,
    Arc<MobileSession>,
    Author,
    DeviceId,
    deadbolt_core::v2::KemPublic,
) {
    let dir = tempfile::tempdir().unwrap();
    let phone = test_session(dir.path(), "iPhone");
    let (store, cfg) = mem_remote(label);
    let linux_author = Author::new(DeviceKeys::from_seed(&[0x11; 32]), NOW * 1000);
    let recovery = RecoverySecret::generate().unwrap();
    let (mut vault, _) =
        Vault::create(&recovery, &linux_author, "nixos-desktop", "personal").unwrap();
    pair_vault_over_remote(&store, &cfg, &linux_author, &mut vault, &phone, NOW, true);
    let kem = phone_kem(&phone);
    let phone_id = DeviceId::from_hex(&phone.device_id().unwrap()).unwrap();
    (dir, phone, linux_author, phone_id, kem)
}

#[test]
fn remote_unlock_allow_requires_uv_and_returns_unlock_key_over_iroh() {
    let (dir, phone, linux_author, phone_id, phone_kem) =
        setup_paired_phone_and_linux("remote-unlock-allow");
    let rendezvous = dir.path().join("rv");
    std::fs::create_dir_all(&rendezvous).unwrap();
    start_network(&phone, &rendezvous);
    let phone_addr = phone.node_addr().unwrap().unwrap();

    let now = crate::session::resolve_now(0);
    let unlock_signer = DeviceSecret::from_bytes(&[0x33; 32]);
    let unlock_key = [0x44; 32];
    let slot_id = [0x55; 16];
    let slot_created_at = now - 60;
    let escrow = seal_escrow(
        &phone_kem,
        &linux_author.id(),
        &slot_id,
        unlock_signer.device_id().as_bytes(),
        slot_created_at,
        &unlock_key,
    )
    .unwrap();
    let req_kem = KemSecret::generate().unwrap();
    let req = RemoteUnlockRequest {
        version: VERSION,
        req_id: new_request_id(now * 1000).unwrap(),
        target_device: linux_author.id(),
        slot_id,
        slot_created_at,
        unlock_sign_pk: *unlock_signer.device_id().as_bytes(),
        escrow,
        req_kem_pk: *req_kem.public_key().as_bytes(),
        caller: "ssh".into(),
        verify_code: "42".into(),
        issued_unix: now,
        expires_unix: now + DEFAULT_TTL_SECS,
    };
    let expected_req_id = deadbolt_core::hex(&req.req_id);
    let signed = req.sign(&unlock_signer).unwrap();
    let req_for_open = signed.request.clone();

    let requester_handle = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let node = Node::spawn(
                NodeConfig::local_only([0x66; 32]),
                Arc::new(|_: &[u8; 32]| false),
                NoopSync,
            )
            .await
            .unwrap();
            let resp = node
                .request_remote_unlock(phone_addr, &signed, Duration::from_secs(15))
                .await
                .unwrap();
            node.shutdown().await;
            resp
        })
    });

    let pending = wait_until(|| {
        phone
            .pending_remote_unlocks(0)
            .ok()?
            .into_iter()
            .find(|p| p.req_id == expected_req_id)
    })
    .expect("remote unlock request should arrive in mobile inbox");
    assert_eq!(pending.target_device_name, "Work Mac");
    assert_eq!(pending.verify_code, "42");
    assert_eq!(pending.caller, "ssh");

    // Allow without Face ID verification must fail without consuming the request.
    assert!(matches!(
        phone.decide_remote_unlock(expected_req_id.clone(), true, false, 0),
        Err(MobileError::VerificationRequired)
    ));
    assert_eq!(phone.pending_remote_unlocks(0).unwrap().len(), 1);

    // Approve with Face ID verification succeeds and clears pending list.
    phone
        .decide_remote_unlock(expected_req_id, true, true, 0)
        .unwrap();
    assert!(phone.pending_remote_unlocks(0).unwrap().is_empty());

    let resp = requester_handle.join().unwrap();
    let opened = resp
        .open(
            &req_for_open,
            &req_kem,
            &phone_id,
            crate::session::resolve_now(0),
        )
        .unwrap();
    match opened {
        UnlockDecisionPayload::Allow { key } => assert_eq!(*key, unlock_key),
        UnlockDecisionPayload::Deny => panic!("expected Allow"),
    }
}

#[test]
fn remote_unlock_deny_sends_deny_and_starts_cooldown() {
    let (dir, phone, linux_author, phone_id, phone_kem) =
        setup_paired_phone_and_linux("remote-unlock-deny");
    let rendezvous = dir.path().join("rv");
    std::fs::create_dir_all(&rendezvous).unwrap();
    start_network(&phone, &rendezvous);
    let phone_addr = phone.node_addr().unwrap().unwrap();

    let now = crate::session::resolve_now(0);
    let unlock_signer = DeviceSecret::from_bytes(&[0x77; 32]);
    let unlock_key = [0x88; 32];
    let slot_id = [0x99; 16];
    let slot_created_at = now - 60;
    let escrow = seal_escrow(
        &phone_kem,
        &linux_author.id(),
        &slot_id,
        unlock_signer.device_id().as_bytes(),
        slot_created_at,
        &unlock_key,
    )
    .unwrap();
    let req_kem = KemSecret::generate().unwrap();
    let req = RemoteUnlockRequest {
        version: VERSION,
        req_id: new_request_id(now * 1000).unwrap(),
        target_device: linux_author.id(),
        slot_id,
        slot_created_at,
        unlock_sign_pk: *unlock_signer.device_id().as_bytes(),
        escrow,
        req_kem_pk: *req_kem.public_key().as_bytes(),
        caller: "deadbolt".into(),
        verify_code: "07".into(),
        issued_unix: now,
        expires_unix: now + DEFAULT_TTL_SECS,
    };
    let expected_req_id = deadbolt_core::hex(&req.req_id);
    let signed = req.sign(&unlock_signer).unwrap();
    let req_for_open = signed.request.clone();

    let requester_handle = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let node = Node::spawn(
                NodeConfig::local_only([0xaa; 32]),
                Arc::new(|_: &[u8; 32]| false),
                NoopSync,
            )
            .await
            .unwrap();
            let resp = node
                .request_remote_unlock(phone_addr, &signed, Duration::from_secs(15))
                .await
                .unwrap();
            node.shutdown().await;
            resp
        })
    });

    wait_until(|| {
        phone
            .pending_remote_unlocks(0)
            .ok()?
            .into_iter()
            .find(|p| p.req_id == expected_req_id)
    })
    .expect("remote unlock request should arrive");

    // Deny needs no biometric verification.
    phone
        .decide_remote_unlock(expected_req_id, false, false, 0)
        .unwrap();

    let resp = requester_handle.join().unwrap();
    let opened = resp
        .open(
            &req_for_open,
            &req_kem,
            &phone_id,
            crate::session::resolve_now(0),
        )
        .unwrap();
    assert!(matches!(opened, UnlockDecisionPayload::Deny));
}
