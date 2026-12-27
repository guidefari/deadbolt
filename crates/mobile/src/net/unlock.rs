//! The `deadbolt/unlock/1` inbox and decision handlers for cross-device remote
//! unlock (approver side on iOS).
//!
//! Unlike `deadbolt/approve/1`, a locked requester cannot access its vault
//! `D_net` key, so it dials from a dedicated unlock-only iroh node and
//! authenticates inside the request via an `X25519Wrap` escrow blob wrapped to
//! this device's `D_kem_pk` plus active vault membership of `target_device`.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::{Duration, Instant};

use deadbolt_core::DeviceId;
use deadbolt_core::approve::sanitize_untrusted_text;
use deadbolt_core::remote_unlock::{
    RemoteUnlockError, RemoteUnlockRequest, SignedRemoteUnlockResponse, UnlockDecisionPayload,
    open_escrow,
};
use deadbolt_engine::Engine;
use deadbolt_net::Node;
use deadbolt_net::unlock::IncomingRemoteUnlock;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use zeroize::Zeroizing;

use crate::remote::shared_runtime;
use crate::session::{SessionState, resolve_now};
use crate::types::{MobileError, MobilePendingRemoteUnlock, Result};

const MAX_PENDING_REMOTE_UNLOCKS: usize = 16;
const MAX_SETTLED_REMOTE_UNLOCKS: usize = 512;
const DENY_COOLDOWN: Duration = Duration::from_secs(60);

pub(crate) struct PendingRemoteUnlock {
    pub(crate) req_id: [u8; 16],
    pub(crate) req_hash: [u8; 32],
    pub(crate) request: RemoteUnlockRequest,
    pub(crate) target_name: String,
    pub(crate) unlock_key: Zeroizing<[u8; 32]>,
    pub(crate) reply: oneshot::Sender<SignedRemoteUnlockResponse>,
}

/// Ephemeral session-scoped state for inbound `deadbolt/unlock/1` requests.
/// Dropped and zeroized immediately when the session locks.
#[derive(Default)]
pub(crate) struct RemoteUnlockState {
    pub(crate) pending: BTreeMap<[u8; 16], PendingRemoteUnlock>,
    pub(crate) settled: HashMap<[u8; 32], u64>,
    pub(crate) cooldowns: HashMap<DeviceId, Instant>,
}

impl RemoteUnlockState {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn clear(&mut self) {
        self.pending.clear();
        self.settled.clear();
        self.cooldowns.clear();
    }

    pub(crate) fn prune(&mut self, now_unix: u64) {
        self.pending
            .retain(|_, entry| entry.request.expires_unix > now_unix && !entry.reply.is_closed());
        self.settled.retain(|_, exp| *exp > now_unix);
        let now_inst = Instant::now();
        self.cooldowns.retain(|_, until| *until > now_inst);
    }

    fn mark_settled(&mut self, req_hash: [u8; 32], expires_unix: u64) {
        if self.settled.len() >= MAX_SETTLED_REMOTE_UNLOCKS
            && let Some(oldest) = self
                .settled
                .iter()
                .min_by_key(|(_, exp)| **exp)
                .map(|(k, _)| *k)
        {
            self.settled.remove(&oldest);
        }
        self.settled.insert(req_hash, expires_unix);
    }
}

fn unlock_error(err: RemoteUnlockError) -> MobileError {
    match err {
        RemoteUnlockError::Expired => MobileError::Expired {
            message: "remote unlock request has expired".into(),
        },
        other => MobileError::Forbidden {
            message: other.to_string(),
        },
    }
}

fn is_active_shared_member(engine: &Engine, target: &DeviceId) -> bool {
    engine
        .vaults
        .values()
        .any(|v| v.is_member(&engine.id) && v.is_member(target))
}

fn to_record(entry: &PendingRemoteUnlock) -> MobilePendingRemoteUnlock {
    MobilePendingRemoteUnlock {
        req_id: deadbolt_core::hex(&entry.req_id),
        target_device_id: entry.request.target_device.to_string(),
        target_device_name: entry.target_name.clone(),
        verify_code: entry.request.verify_code.clone(),
        caller: sanitize_untrusted_text(&entry.request.caller, 64),
        issued_unix: entry.request.issued_unix,
        expires_unix: entry.request.expires_unix,
    }
}

/// Starts the background reader for this node's `deadbolt/unlock/1` inbox.
/// Holds only a `Weak<SessionState>`, so locking or dropping the session ends it.
pub(crate) fn spawn_inbox(state: &Arc<SessionState>, node: &Node) -> Option<JoinHandle<()>> {
    let runtime = shared_runtime().ok()?;
    let weak = Arc::downgrade(state);
    let mut inbox = node.unlock_inbox();
    Some(runtime.spawn(async move {
        while let Some(incoming) = inbox.recv().await {
            let Some(state) = weak.upgrade() else { break };
            let now = resolve_now(0);
            if let Err(error) = ingest_incoming(&state, incoming, now) {
                tracing::debug!(%error, "ignoring incoming remote unlock request");
            }
        }
    }))
}

/// Verifies, unwraps escrow, and caches a live `deadbolt/unlock/1` request.
pub(crate) fn ingest_incoming(
    state: &SessionState,
    incoming: IncomingRemoteUnlock,
    now_unix: u64,
) -> Result<Option<MobilePendingRemoteUnlock>> {
    let now = resolve_now(now_unix);
    let req = incoming.request.verify(now).map_err(unlock_error)?.clone();
    let req_hash = req.request_hash();

    let mut guard = state.guard();
    let s = guard.as_mut().ok_or(MobileError::Locked)?;
    s.remote_unlocks.prune(now);

    if req.target_device == s.engine.id {
        return Err(MobileError::Forbidden {
            message: "a device cannot remotely unlock itself".into(),
        });
    }
    if s.remote_unlocks.settled.contains_key(&req_hash) {
        return Ok(None);
    }
    if s.remote_unlocks.cooldowns.contains_key(&req.target_device) {
        return Ok(None);
    }
    if !is_active_shared_member(&s.engine, &req.target_device) {
        return Err(MobileError::Forbidden {
            message: "target device is not an active member of any shared vault".into(),
        });
    }

    let unlock_key = open_escrow(
        s.engine.keys().kem_key(),
        &req.target_device,
        &req.slot_id,
        &req.unlock_sign_pk,
        req.slot_created_at,
        &req.escrow,
    )
    .map_err(unlock_error)?;

    if let Some(existing) = s.remote_unlocks.pending.get_mut(&req.req_id) {
        if existing.req_hash == req_hash {
            if existing.reply.is_closed() {
                existing.reply = incoming.reply;
            }
            return Ok(Some(to_record(existing)));
        }
        let old_hash = existing.req_hash;
        let old_exp = existing.request.expires_unix;
        s.remote_unlocks.pending.remove(&req.req_id);
        s.remote_unlocks.mark_settled(old_hash, old_exp);
        s.remote_unlocks.mark_settled(req_hash, req.expires_unix);
        return Err(MobileError::Conflict {
            message: "a different remote unlock request used the same id".into(),
        });
    }

    if s.remote_unlocks.pending.len() >= MAX_PENDING_REMOTE_UNLOCKS {
        return Err(MobileError::Conflict {
            message: "too many pending remote unlock requests".into(),
        });
    }

    let raw_name = s
        .engine
        .device_info(&req.target_device, &Default::default())
        .name
        .unwrap_or_else(|| req.target_device.to_string()[..8].to_string());
    let clean_name = sanitize_untrusted_text(&raw_name, 48);
    let target_name = if clean_name.is_empty() {
        req.target_device.to_string()[..8].to_string()
    } else {
        clean_name
    };

    let req_id = req.req_id;
    let entry = PendingRemoteUnlock {
        req_id,
        req_hash,
        request: req,
        target_name,
        unlock_key,
        reply: incoming.reply,
    };
    let record = to_record(&entry);
    s.remote_unlocks.pending.insert(req_id, entry);
    Ok(Some(record))
}

/// Returns all live, valid pending remote unlock requests, pruning expired,
/// disconnected, or revoked-device entries.
pub(crate) fn pending_remote_unlocks(
    state: &SessionState,
    now_unix: u64,
) -> Result<Vec<MobilePendingRemoteUnlock>> {
    let now = resolve_now(now_unix);
    let mut guard = state.guard();
    let s = guard.as_mut().ok_or(MobileError::Locked)?;
    s.remote_unlocks.prune(now);

    let revoked: Vec<[u8; 16]> = s
        .remote_unlocks
        .pending
        .iter()
        .filter(|(_, entry)| !is_active_shared_member(&s.engine, &entry.request.target_device))
        .map(|(id, _)| *id)
        .collect();
    for id in revoked {
        if let Some(entry) = s.remote_unlocks.pending.remove(&id) {
            s.remote_unlocks
                .mark_settled(entry.req_hash, entry.request.expires_unix);
        }
    }

    let mut out: Vec<MobilePendingRemoteUnlock> =
        s.remote_unlocks.pending.values().map(to_record).collect();
    out.sort_by_key(|item| (item.issued_unix, item.req_id.clone()));
    Ok(out)
}

/// Decides a pending remote unlock request and replies over its live QUIC
/// stream. Allowing strictly requires fresh biometric verification (`uv_verified`).
pub(crate) fn decide_remote_unlock(
    state: &SessionState,
    req_id: String,
    allow: bool,
    uv_verified: bool,
    now_unix: u64,
) -> Result<()> {
    if allow && !uv_verified {
        return Err(MobileError::VerificationRequired);
    }
    let parsed_id: [u8; 16] =
        deadbolt_engine::unhex(&req_id.trim().to_ascii_lowercase()).map_err(|_| {
            MobileError::InvalidInput {
                message: "remote unlock req_id must be 32 hex digits".into(),
            }
        })?;
    let now = resolve_now(now_unix);

    let mut guard = state.guard();
    let s = guard.as_mut().ok_or(MobileError::Locked)?;
    s.remote_unlocks.prune(now);

    let Some(entry) = s.remote_unlocks.pending.remove(&parsed_id) else {
        return Err(MobileError::Expired {
            message: "remote unlock request expired or was cancelled".into(),
        });
    };
    s.remote_unlocks
        .mark_settled(entry.req_hash, entry.request.expires_unix);

    entry.request.validate_at(now).map_err(unlock_error)?;
    if !is_active_shared_member(&s.engine, &entry.request.target_device) {
        return Err(MobileError::Forbidden {
            message: "target device is no longer an active vault member".into(),
        });
    }

    let payload = if allow {
        UnlockDecisionPayload::Allow {
            key: entry.unlock_key,
        }
    } else {
        s.remote_unlocks
            .cooldowns
            .insert(entry.request.target_device, Instant::now() + DENY_COOLDOWN);
        UnlockDecisionPayload::Deny
    };

    let response =
        SignedRemoteUnlockResponse::seal(&entry.request, &payload, s.engine.keys().sign_key(), now)
            .map_err(unlock_error)?;

    entry
        .reply
        .send(response)
        .map_err(|_| MobileError::Expired {
            message: "requesting device disconnected before receiving the decision".into(),
        })?;
    Ok(())
}
