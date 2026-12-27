use std::time::Duration;

use crate::support::*;
use deadbolt_core::{DeviceSecret, approve::*};
use deadbolt_net::approve::ApprovalMessage;

fn request() -> ApprovalMessage {
    let signer = DeviceSecret::generate();
    let now = std::time::SystemTime::UNIX_EPOCH.elapsed().unwrap();
    let mut req_id = [7; 16];
    req_id[..6].copy_from_slice(&(now.as_millis() as u64).to_be_bytes()[2..]);
    let request = ApprovalRequest {
        version: VERSION,
        req_id,
        vault_hint: None,
        specs: vec![AskTargetSpec::Exact {
            vault: None,
            item: "item".into(),
            field: "credential".into(),
        }],
        destination: "https://example.com".into(),
        carried: String::new(),
        command: String::new(),
        caller: "test".into(),
        purpose: String::new(),
        origin_device: signer.device_id(),
        req_kem_pk: [1; 32],
        issued_unix: now.as_secs(),
        expires_unix: now.as_secs() + DEFAULT_TTL_SECS,
    };
    ApprovalMessage::Request(request.sign(&signer).unwrap())
}

#[tokio::test]
async fn an_approval_reaches_a_peer_that_listens_late() {
    let (a, b) = pair_of_members(&[], &[]).await;
    let message = request();
    let peers = [b.node.addr()];
    let sending = a.node.deliver_approval(&peers, &message);
    let listening = async {
        tokio::time::sleep(Duration::from_secs(3)).await;
        b.node.approval_inbox().recv().await
    };

    let ((), received) = within(async { tokio::join!(sending, listening) }).await;

    assert!(received.is_some());
}
