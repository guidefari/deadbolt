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
    let sending = a.node.maintain_approval(&peers, &message);
    let listening = async {
        tokio::time::sleep(Duration::from_secs(3)).await;
        b.node.approval_inbox().recv().await
    };

    let received = within(async {
        tokio::select! {
            () = sending => panic!("pending approval delivery ended"),
            received = listening => received,
        }
    })
    .await;

    assert!(received.is_some());
}

#[tokio::test]
async fn an_approval_reaches_every_peer_without_waiting_for_a_sleeping_one() {
    let (a, b) = pair_of_members(&[], &[]).await;
    let c = TestNode::new(Store::with(&[])).await;
    a.members.add(c.id());
    c.members.add(a.id());
    let message = request();
    let peers = [b.node.addr(), c.node.addr()];
    let mut ready = b.node.approval_inbox();
    let sending = a.node.maintain_approval(&peers, &message);
    let receiving = async {
        let immediate = tokio::time::timeout(Duration::from_secs(2), ready.recv()).await;
        assert!(immediate.unwrap().is_some());
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert!(c.node.approval_inbox().recv().await.is_some());
    };

    within(async {
        tokio::select! {
            () = sending => panic!("pending approval delivery ended"),
            () = receiving => {}
        }
    })
    .await;
}

#[tokio::test]
async fn cancelling_delivery_stops_retries_to_a_sleeping_peer() {
    let (a, b) = pair_of_members(&[], &[]).await;
    let message = request();
    let peers = [b.node.addr()];
    let result = tokio::time::timeout(
        Duration::from_secs(1),
        a.node.maintain_approval(&peers, &message),
    )
    .await;
    assert!(result.is_err());
    let mut inbox = b.node.approval_inbox();
    assert!(
        tokio::time::timeout(Duration::from_secs(3), inbox.recv())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn an_acknowledged_request_returns_after_the_receiver_loses_its_inbox() {
    let (a, b) = pair_of_members(&[], &[]).await;
    let message = request();
    let peers = [b.node.addr()];
    let mut inbox = b.node.approval_inbox();
    let sending = a.node.maintain_approval(&peers, &message);
    tokio::pin!(sending);

    within(async {
        tokio::select! {
            () = &mut sending => panic!("pending approval delivery ended"),
            received = inbox.recv() => assert!(received.is_some()),
        }
    })
    .await;
    drop(inbox);
    let mut reopened = b.node.approval_inbox();

    within(async {
        tokio::select! {
            () = &mut sending => panic!("pending approval delivery ended"),
            received = reopened.recv() => {
                let received = received.expect("the reopened receiver gets the active request");
                assert_eq!(
                    serde_json::to_value(received.message).unwrap(),
                    serde_json::to_value(&message).unwrap(),
                );
            }
        }
    })
    .await;
}

#[tokio::test]
async fn cancelling_an_acknowledged_request_stops_redelivery() {
    let (a, b) = pair_of_members(&[], &[]).await;
    let message = request();
    let peers = [b.node.addr()];
    let mut inbox = b.node.approval_inbox();

    within(async {
        tokio::select! {
            () = a.node.maintain_approval(&peers, &message) => panic!("pending approval delivery ended"),
            received = inbox.recv() => assert!(received.is_some()),
        }
    })
    .await;
    drop(inbox);
    let mut reopened = b.node.approval_inbox();

    assert!(
        tokio::time::timeout(Duration::from_secs(3), reopened.recv())
            .await
            .is_err()
    );
}
