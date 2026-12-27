//! Cross-device remote unlock (`deadbolt/unlock/1`):
//!
//! - **Enrollment (`remote-unlock enable`):** While unlocked, generates a fresh
//!   256-bit `unlock_key`, wraps `device_root` into `device/remote-unlock.slot`,
//!   and seals `unlock_key` to each authorized approver device's `D_kem_pk`
//!   (bound to this device's id, slot id, dedicated unlock-only signing key,
//!   and creation time). The dedicated `unlock_sign` / `unlock_net` keys have
//!   no vault privileges.
//! - **Requester (`unlock --remote`):** While locked, spins up a short-lived
//!   iroh node on `unlock_net_seed`, dials enrolled approvers on
//!   `deadbolt/unlock/1` (retrying while unreachable within the 90s TTL),
//!   verifies the approver's `D_sign` signature, unwraps `unlock_key` with the
//!   request's ephemeral `req_kem_sk`, and opens `device/remote-unlock.slot`.
//! - **Approver (macOS Touch ID):** While unlocked, listens on `unlock_inbox`,
//!   checks active vault membership of `target_device`, unwraps `escrow` with
//!   this device's `D_kem_sk`, requires a live Touch ID `.biometryCurrentSet`
//!   match via `deadbolt-enclave` showing the trusted device name and 2-digit
//!   verification code, and returns a signed `Allow` or `Deny` response on the
//!   same QUIC stream.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use deadbolt_core::approve::new_request_id;
use deadbolt_core::remote_unlock::{
    DEFAULT_TTL_SECS, RemoteUnlockRequest, SignedRemoteUnlockResponse, UnlockDecisionPayload,
    VERSION, open_escrow, seal_escrow,
};
use deadbolt_core::{DeviceId, DeviceSecret, v2};
use deadbolt_net::unlock::IncomingRemoteUnlock;
use deadbolt_net::{Blob, HandlerError, Node, Outgoing, PeerAddr, PeerId, SyncHandler};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tracing::{debug, info, warn};
use zeroize::Zeroizing;

use super::connection::Conversation;
use super::passkeys::PasskeyPromptGuard;
use super::session::{Loaded, now};
use super::{Daemon, ErrorCode, biometric, fail, session, set_up, short_id};
use crate::config::Config;
use crate::lock;
use crate::protocol::{
    ActivityEntry, ActivityItem, CallerInfo, Event, Outcome as ActivityOutcome,
    RemoteUnlockApproverInfo, RemoteUnlockStatusInfo, Tier,
};

/// Default expiration cadence for `device/remote-unlock.slot` (30 days).
pub const DEFAULT_REMOTE_UNLOCK_MAX_AGE_SECS: u64 = 30 * 24 * 60 * 60;
/// Stagger interval for launching overlapping connect attempts while an
/// approver (e.g. a sleeping iPhone) is waking up. Each attempt still gets the
/// full 10s connect timeout so slow cellular relays are never cut off early.
const DIAL_STAGGER_EVERY: Duration = Duration::from_secs(2);
/// Maximum concurrent connect attempts in flight per approver.
const MAX_INFLIGHT_DIALS: usize = 3;
/// Pause before redialing if an established stream closed before a decision.
const DIAL_RETRY_EVERY: Duration = Duration::from_secs(2);
/// Cooldown after an approver explicitly cancels/denies a remote unlock request.
const DENY_COOLDOWN: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredPeerAddr {
    #[serde(with = "hex32")]
    id: PeerId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    relay_url: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    direct_addrs: Vec<SocketAddr>,
}

impl From<&PeerAddr> for StoredPeerAddr {
    fn from(addr: &PeerAddr) -> Self {
        Self {
            id: addr.id,
            relay_url: addr.relay_url.clone(),
            direct_addrs: addr.direct_addrs.clone(),
        }
    }
}

impl From<&StoredPeerAddr> for PeerAddr {
    fn from(addr: &StoredPeerAddr) -> Self {
        Self {
            id: addr.id,
            relay_url: addr.relay_url.clone(),
            direct_addrs: addr.direct_addrs.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredPushRegistration {
    routing_id: String,
    relay_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    preview_public_key: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct EnrolledApprover {
    device_id: String,
    name: String,
    peer_addr: StoredPeerAddr,
    #[serde(with = "hex80")]
    escrow: [u8; 80],
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    push_registrations: Vec<StoredPushRegistration>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RemoteUnlockSlotHeader {
    version: u8,
    target_device: String,
    #[serde(default)]
    target_name: String,
    #[serde(with = "hex16")]
    slot_id: [u8; 16],
    created_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    max_age_secs: Option<u64>,
    #[serde(with = "hex32")]
    unlock_sign_seed: [u8; 32],
    #[serde(with = "hex32")]
    unlock_net_seed: [u8; 32],
    approvers: Vec<EnrolledApprover>,
}

impl RemoteUnlockSlotHeader {
    fn is_expired(&self, now_secs: u64) -> bool {
        if now_secs < self.created_at {
            return true;
        }
        self.max_age_secs
            .is_some_and(|max| now_secs.saturating_sub(self.created_at) > max)
    }

    fn status_info(&self, now_secs: u64) -> RemoteUnlockStatusInfo {
        RemoteUnlockStatusInfo {
            enabled: true,
            expired: self.is_expired(now_secs),
            created_at: Some(self.created_at),
            max_age_secs: self.max_age_secs,
            approvers: self
                .approvers
                .iter()
                .map(|a| RemoteUnlockApproverInfo {
                    id: a.device_id.clone(),
                    name: a.name.clone(),
                })
                .collect(),
        }
    }
}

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

fn read_header_from_daemon(daemon: &Daemon) -> Result<Option<RemoteUnlockSlotHeader>> {
    let raw = {
        let guard = lock(&daemon.session);
        match guard.as_ref() {
            Some(s) => s.store.remote_unlock_header()?,
            None if set_up(&daemon.paths.data) => {
                crate::disk::remote_unlock_header(&daemon.paths.data)?
            }
            None => None,
        }
    };
    raw.map(|bytes| {
        let header: RemoteUnlockSlotHeader =
            serde_json::from_slice(&bytes).context("parsing remote unlock slot header")?;
        if header.version != VERSION {
            bail!("unsupported remote unlock slot version {}", header.version);
        }
        Ok(header)
    })
    .transpose()
}

fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut out = [0u8; N];
    getrandom::fill(&mut out).map_err(|e| anyhow!("os rng failed: {e}"))?;
    Ok(out)
}

fn random_verify_code() -> Result<String> {
    let b = random_bytes::<1>()?;
    Ok(format!("{:02}", b[0] % 100))
}

impl Daemon {
    /// Reports whether `device/remote-unlock.slot` is enrolled (works locked or
    /// unlocked).
    pub(super) fn remote_unlock_status(&self) -> Result<RemoteUnlockStatusInfo> {
        let Some(header) = read_header_from_daemon(self)? else {
            return Ok(RemoteUnlockStatusInfo {
                enabled: false,
                expired: false,
                created_at: None,
                max_age_secs: None,
                approvers: Vec::new(),
            });
        };
        Ok(header.status_info(now()))
    }

    /// Removes `device/remote-unlock.slot` (works locked or unlocked).
    pub(super) async fn remote_unlock_disable(&self) -> Result<()> {
        let clear_open = {
            let guard = lock(&self.session);
            guard.as_ref().map(|s| s.store.clear_remote_unlock())
        };
        match clear_open {
            Some(res) => {
                res.context("clearing remote unlock slot")?;
            }
            None if set_up(&self.paths.data) => {
                let dir = self.paths.data.clone();
                tokio::task::spawn_blocking(move || crate::disk::clear_remote_unlock(&dir))
                    .await?
                    .context("clearing remote unlock slot")?;
            }
            None => {}
        }
        Ok(())
    }

    /// Enrolls `device/remote-unlock.slot` for the specified (or all other
    /// active member) peer devices that have a known `D_kem_pk` and `PeerAddr`.
    pub(super) fn remote_unlock_enable(
        &self,
        devices: &[String],
        max_age_secs: Option<u64>,
    ) -> Result<RemoteUnlockStatusInfo> {
        let unlock_key = crate::disk::generate_biometric_key()?;
        let slot_id = random_bytes::<16>()?;
        let unlock_sign_seed = Zeroizing::new(random_bytes::<32>()?);
        let unlock_net_seed = Zeroizing::new(random_bytes::<32>()?);
        let unlock_signer = DeviceSecret::from_bytes(&unlock_sign_seed);
        let unlock_sign_pk = *unlock_signer.device_id().as_bytes();
        let created_at = now();
        let effective_max_age = match max_age_secs {
            Some(0) => None,
            Some(secs) => Some(secs),
            None => Some(DEFAULT_REMOTE_UNLOCK_MAX_AGE_SECS),
        };

        let header = self.with(|s| {
            // Collect every active peer device with a KEM public key, PeerAddr,
            // and any vault-published push registrations.
            let mut candidates: BTreeMap<
                DeviceId,
                (
                    String,
                    v2::KemPublic,
                    PeerAddr,
                    BTreeSet<deadbolt_core::PushRegistration>,
                ),
            > = BTreeMap::new();
            for vault in s.vaults.values().filter(|v| v.is_member(&s.id)) {
                let membership = vault.membership();
                for member in vault.members().filter(|d| *d != s.id) {
                    let entry = if let Some(existing) = candidates.get_mut(&member) {
                        existing
                    } else {
                        let Some(kem) = membership.kem_of(&member) else {
                            continue;
                        };
                        let Some(addr) = s.addr_of(&member) else {
                            continue;
                        };
                        let info = s.device_info(&member, &HashSet::new());
                        let name = info
                            .name
                            .filter(|n| !n.trim().is_empty())
                            .unwrap_or_else(|| short_id(member));
                        candidates
                            .entry(member)
                            .or_insert_with(|| (name, kem, addr, BTreeSet::new()))
                    };
                    if let Some(reg) = vault.push_registration(&member) {
                        entry.3.insert(reg);
                    }
                }
            }
            if candidates.is_empty() {
                bail!("no other synced devices with known addresses were found; run `deadbolt sync` first");
            }

            let selected: Vec<(
                DeviceId,
                String,
                v2::KemPublic,
                PeerAddr,
                BTreeSet<deadbolt_core::PushRegistration>,
            )> = if devices.is_empty() {
                candidates
                    .into_iter()
                    .map(|(id, (name, kem, addr, regs))| (id, name, kem, addr, regs))
                    .collect()
            } else {
                let mut picked = Vec::new();
                let mut seen = HashSet::new();
                for query in devices {
                    let q = query.trim().to_ascii_lowercase();
                    let matches: Vec<_> = candidates
                        .iter()
                        .filter(|(id, (name, _, _, _))| {
                            let hex = id.to_string();
                            hex == q
                                || hex.starts_with(&q)
                                || name.to_ascii_lowercase() == q
                                || name.to_ascii_lowercase().contains(&q)
                        })
                        .collect();
                    let [(id, (name, kem, addr, regs))] = matches.as_slice() else {
                        if matches.is_empty() {
                            bail!("no active peer device matches '{query}'");
                        }
                        bail!("'{query}' matches multiple devices; pass a device id prefix");
                    };
                    if seen.insert(**id) {
                        picked.push((**id, name.clone(), *kem, addr.clone(), regs.clone()));
                    }
                }
                picked
            };

            let mut approvers = Vec::with_capacity(selected.len());
            for (approver_id, name, kem, addr, regs) in selected {
                let escrow = seal_escrow(
                    &kem,
                    &s.id,
                    &slot_id,
                    &unlock_sign_pk,
                    created_at,
                    &unlock_key,
                )?;
                let push_registrations = regs
                    .into_iter()
                    .map(|reg| StoredPushRegistration {
                        routing_id: reg.routing_id().to_owned(),
                        relay_url: reg.relay().to_string(),
                        preview_public_key: reg.preview_key().map(|key| key.to_string()),
                    })
                    .collect();
                approvers.push(EnrolledApprover {
                    device_id: approver_id.to_string(),
                    name,
                    peer_addr: StoredPeerAddr::from(&addr),
                    escrow,
                    push_registrations,
                });
            }

            let header = RemoteUnlockSlotHeader {
                version: VERSION,
                target_device: s.id.to_string(),
                target_name: s.meta.device_name.clone(),
                slot_id,
                created_at,
                max_age_secs: effective_max_age,
                unlock_sign_seed: *unlock_sign_seed,
                unlock_net_seed: *unlock_net_seed,
                approvers,
            };
            let header_bytes = serde_json::to_vec(&header)?;
            s.store
                .set_remote_unlock(&unlock_key, &header_bytes)
                .context("writing device/remote-unlock.slot")?;
            Ok(header)
        })?;

        info!(
            approvers = header.approvers.len(),
            "remote unlock slot enrolled"
        );
        Ok(header.status_info(created_at))
    }

    /// Requests unlock approval from enrolled peer devices over
    /// `deadbolt/unlock/1` and opens the local store on approval.
    pub(super) async fn unlock_remote(
        self: &Arc<Self>,
        conv: &Conversation,
        caller: &CallerInfo,
        timeout_secs: Option<u64>,
    ) -> Result<()> {
        if lock(&self.session).is_some() {
            return self.with(|_| self.tighten_timeout(timeout_secs).map(drop));
        }
        if !set_up(&self.paths.data) {
            return Err(fail(
                ErrorCode::NotInitialized,
                "this device is not set up; run `deadbolt init` or `deadbolt join`",
            ));
        }
        let Some(header) = read_header_from_daemon(self)? else {
            return Err(fail(
                ErrorCode::Failed,
                "remote unlock is not enabled on this device; unlock with your passphrase and run `deadbolt remote-unlock enable`",
            ));
        };
        let now_secs = now();
        if header.is_expired(now_secs) {
            let dir = self.paths.data.clone();
            drop(tokio::task::spawn_blocking(move || crate::disk::clear_remote_unlock(&dir)).await);
            return Err(fail(
                ErrorCode::Failed,
                "remote unlock slot expired; unlock with your passphrase and re-enable it",
            ));
        }
        if header.approvers.is_empty() {
            bail!("remote unlock slot has no approvers");
        }
        let target_device = DeviceId::from_hex(&header.target_device)
            .ok_or_else(|| anyhow!("remote unlock slot has invalid target_device"))?;
        let unlock_signer = DeviceSecret::from_bytes(&header.unlock_sign_seed);
        let unlock_sign_pk = *unlock_signer.device_id().as_bytes();
        let req_kem = v2::KemSecret::generate()?;
        let req_kem_pk = *req_kem.public_key().as_bytes();
        let verify_code = random_verify_code()?;
        let caller_name = super::ask::caller_origin(caller);
        let now_ms = crate::config::wall_clock().as_millis() as u64;
        let issued_unix = now_ms / 1000;
        let expires_unix = issued_unix + DEFAULT_TTL_SECS;

        let approver_names: Vec<String> = header.approvers.iter().map(|a| a.name.clone()).collect();
        drop(
            conv.event(Event::RemoteUnlockPending {
                code: verify_code.clone(),
                approvers: approver_names,
                expires_unix,
            })
            .await,
        );

        let node_cfg = self.node_config(header.unlock_net_seed)?;
        let node = Node::spawn(node_cfg, Arc::new(|_: &[u8; 32]| false), NoopSync).await?;

        // Send content-free APNs wake hints to any enrolled approver whose
        // push registration matches this machine's trusted `push_relay_url`.
        let trusted_relay = Config::load(&self.paths.config).ok().and_then(|c| {
            deadbolt_core::PushRegistration::relay_origin(c.push_relay_url.as_deref()?)
        });
        let mut wake_tasks = JoinSet::new();
        if let Some(origin) = trusted_relay {
            let mut wakes = BTreeSet::new();
            for approver in &header.approvers {
                for stored in &approver.push_registrations {
                    let registration =
                        deadbolt_core::PushRegistration::new(&stored.routing_id, &stored.relay_url)
                            .and_then(|reg| match &stored.preview_public_key {
                                Some(key) => reg.with_preview_key(key),
                                None => Some(reg),
                            });
                    if let Some(reg) = registration
                        && reg.relay() == &origin
                    {
                        wakes.insert(reg);
                    }
                }
            }
            for reg in wakes {
                let name = if header.target_name.is_empty() {
                    "Another device"
                } else {
                    &header.target_name
                };
                let preview =
                    deadbolt_core::notification::Preview::unlock(name, &caller_name, &verify_code);
                wake_tasks.spawn(async move {
                    if !deadbolt_remote::push::wake_with_preview(&reg, expires_unix, Some(&preview))
                        .await
                    {
                        debug!("remote unlock wake was not accepted");
                    }
                });
            }
        }

        let deadline = tokio::time::Instant::now() + Duration::from_secs(DEFAULT_TTL_SECS);
        let mut tasks = JoinSet::new();

        for approver in header.approvers.clone() {
            let Some(approver_id) = DeviceId::from_hex(&approver.device_id) else {
                continue;
            };
            let req = RemoteUnlockRequest {
                version: VERSION,
                req_id: new_request_id(now_ms)?,
                target_device,
                slot_id: header.slot_id,
                slot_created_at: header.created_at,
                unlock_sign_pk,
                escrow: approver.escrow,
                req_kem_pk,
                caller: caller_name.clone(),
                verify_code: verify_code.clone(),
                issued_unix,
                expires_unix,
            };
            let signed = req.sign(&unlock_signer)?;
            let peer = PeerAddr::from(&approver.peer_addr);
            let node = node.clone();
            let approver_name = approver.name.clone();
            tasks.spawn(async move {
                loop {
                    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                    if remaining.is_zero() {
                        return Err(anyhow!("{approver_name}: timed out"));
                    }
                    // Stagger connect attempts every 2s (up to 3 in flight, each
                    // keeping the full 10s connect timeout) so a woken iPhone is
                    // reached within <= 2s without cutting off slow LTE handshakes.
                    let conn = {
                        let mut dials = JoinSet::new();
                        let mut last_dial_err: Option<anyhow::Error> = None;
                        let mut next_tick = tokio::time::Instant::now();
                        loop {
                            let now_inst = tokio::time::Instant::now();
                            if now_inst >= deadline {
                                dials.abort_all();
                                return Err(last_dial_err
                                    .unwrap_or_else(|| anyhow!("{approver_name}: timed out")));
                            }
                            if dials.len() < MAX_INFLIGHT_DIALS && now_inst >= next_tick {
                                let n = node.clone();
                                let p = peer.clone();
                                dials.spawn(async move { n.connect_remote_unlock(p).await });
                                next_tick = (now_inst + DIAL_STAGGER_EVERY).min(deadline);
                            }
                            let wake_at = if dials.len() < MAX_INFLIGHT_DIALS {
                                next_tick
                            } else {
                                deadline
                            };
                            tokio::select! {
                                () = tokio::time::sleep_until(wake_at) => {}
                                joined = dials.join_next(), if !dials.is_empty() => {
                                    match joined {
                                        Some(Ok(Ok(conn))) => {
                                            dials.abort_all();
                                            break conn;
                                        }
                                        Some(Ok(Err(err))) => {
                                            debug!(approver = %approver_name, %err, "remote unlock connect failed");
                                            last_dial_err = Some(err.into());
                                        }
                                        Some(Err(err)) => {
                                            last_dial_err = Some(err.into());
                                        }
                                        None => {}
                                    }
                                }
                            }
                        }
                    };

                    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                    if remaining.is_zero() {
                        return Err(anyhow!("{approver_name}: timed out"));
                    }
                    match Node::exchange_remote_unlock(conn, &signed, remaining).await {
                        Ok(resp) => {
                            return Ok((approver_id, approver_name, signed.request, resp));
                        }
                        Err(err) => {
                            debug!(
                                approver = %approver_name,
                                %err,
                                "remote unlock exchange failed; retrying"
                            );
                            let sleep = DIAL_RETRY_EVERY
                                .min(deadline.saturating_duration_since(tokio::time::Instant::now()));
                            if sleep.is_zero() {
                                return Err(anyhow!("{approver_name}: {err}"));
                            }
                            tokio::time::sleep(sleep).await;
                        }
                    }
                }
            });
        }

        let mut last_err: Option<anyhow::Error> = None;
        let outcome = loop {
            tokio::select! {
                () = conv.closed() => {
                    tasks.abort_all();
                    wake_tasks.abort_all();
                    node.shutdown().await;
                    return Err(fail(ErrorCode::Cancelled, "remote unlock was cancelled"));
                }
                () = tokio::time::sleep_until(deadline) => {
                    tasks.abort_all();
                    break Err(fail(
                        ErrorCode::Unreachable,
                        "remote unlock timed out waiting for an approver device",
                    ));
                }
                next = tasks.join_next() => {
                    let Some(joined) = next else {
                        break Err(last_err.unwrap_or_else(|| {
                            fail(ErrorCode::Unreachable, "no enrolled approver device answered")
                        }));
                    };
                    match joined {
                        Ok(Ok((approver_id, approver_name, req, resp))) => {
                            match resp.open(&req, &req_kem, &approver_id, now()) {
                                Ok(UnlockDecisionPayload::Allow { key }) => {
                                    tasks.abort_all();
                                    break Ok((approver_name, key));
                                }
                                Ok(UnlockDecisionPayload::Deny) => {
                                    tasks.abort_all();
                                    break Err(fail(
                                        ErrorCode::Denied,
                                        format!("remote unlock was denied on {approver_name}"),
                                    ));
                                }
                                Err(err) => {
                                    warn!(approver = %approver_name, %err, "rejected invalid remote unlock response");
                                    last_err = Some(err.into());
                                }
                            }
                        }
                        Ok(Err(err)) => {
                            last_err = Some(err);
                        }
                        Err(err) => {
                            last_err = Some(err.into());
                        }
                    }
                }
            }
        };

        wake_tasks.abort_all();
        node.shutdown().await;
        let (approver_name, unlock_key) = outcome?;

        let transition = self.transition.lock().await;
        self.close_quarantined(&transition).await;
        if lock(&self.session).is_some() {
            return self.with(|_| self.tighten_timeout(timeout_secs).map(drop));
        }
        let dir = self.paths.data.clone();
        let loaded = tokio::task::spawn_blocking(move || {
            let store = crate::disk::unlock_remote(&dir, &unlock_key)?;
            Loaded::from_unlocked(store)
        })
        .await??;
        self.start(loaded, timeout_secs, &transition).await?;
        info!(approver = %approver_name, "unlocked via remote approval");
        Ok(())
    }

    /// Runs the approver-side `deadbolt/unlock/1` receiver while unlocked.
    pub(super) async fn run_remote_unlock_loop(
        self: Arc<Self>,
        mut rx: mpsc::Receiver<IncomingRemoteUnlock>,
    ) {
        let cooldowns: Arc<Mutex<HashMap<DeviceId, Instant>>> = Arc::default();
        let seen: Arc<Mutex<HashMap<[u8; 32], u64>>> = Arc::default();
        while let Some(incoming) = rx.recv().await {
            self.handle_incoming_remote_unlock(incoming, &cooldowns, &seen)
                .await;
        }
    }

    async fn handle_incoming_remote_unlock(
        self: &Arc<Self>,
        incoming: IncomingRemoteUnlock,
        cooldowns: &Mutex<HashMap<DeviceId, Instant>>,
        seen: &Mutex<HashMap<[u8; 32], u64>>,
    ) {
        let now_secs = now();
        let Ok(req) = incoming.request.verify(now_secs) else {
            debug!("ignored invalid remote unlock request");
            return;
        };
        let req_hash = req.request_hash();

        // Replay guard.
        {
            let mut seen = lock(seen);
            seen.retain(|_, exp| *exp > now_secs);
            if seen.contains_key(&req_hash) || seen.len() >= 256 {
                return;
            }
        }

        // Cooldown guard per target device.
        {
            let mut cools = lock(cooldowns);
            let now_inst = Instant::now();
            cools.retain(|_, until| *until > now_inst);
            if cools.contains_key(&req.target_device) {
                debug!(target = %req.target_device, "remote unlock request in deny cooldown");
                return;
            }
        }

        // Verify target_device is an active member of at least one shared vault
        // and unwrap its escrow blob under this device's D_kem_sk.
        let prepared = self.with(|s| {
            if req.target_device == s.id {
                bail!("self remote unlock rejected");
            }
            let is_member = s
                .vaults
                .values()
                .any(|v| v.is_member(&s.id) && v.is_member(&req.target_device));
            if !is_member {
                bail!("target device is not an active member of any shared vault");
            }
            let unlock_key = open_escrow(
                s.keys().kem_key(),
                &req.target_device,
                &req.slot_id,
                &req.unlock_sign_pk,
                req.slot_created_at,
                &req.escrow,
            )?;
            let info = s.device_info(&req.target_device, &HashSet::new());
            let target_name = super::ask::clean_text(
                info.name.as_deref().unwrap_or(""),
                80,
                &short_id(req.target_device),
            );
            Ok((unlock_key, target_name))
        });
        let Ok((unlock_key, target_name)) = prepared else {
            debug!("ignored unauthorized remote unlock request");
            return;
        };

        // Mandatory biometric user verification on the approver device.
        if !self.can_verify() {
            debug!("ignoring remote unlock request: biometric verification unavailable");
            return;
        }

        let reason = format!(
            "unlock {target_name} (code {}): requested by {}",
            req.verify_code, req.caller
        );
        let mut reply = incoming.reply;
        let verified = self
            .verify_biometric_for_remote_unlock(&reason, &mut reply)
            .await;

        // Remember hash so retries/replays never re-prompt on this Mac.
        lock(seen).insert(req_hash, req.expires_unix);

        let (decision, activity_outcome) = match verified {
            Ok(true) => (
                UnlockDecisionPayload::Allow { key: unlock_key },
                ActivityOutcome::Allowed,
            ),
            Ok(false) => {
                // macOS Touch ID has no separate "Not now" vs "Deny" button and
                // auto-dismisses after ~25-30s. Keep a local cooldown against
                // prompt spam, and drop the reply silently instead of sending a
                // global Deny so other approvers (e.g. iPhone) can still answer.
                lock(cooldowns).insert(req.target_device, Instant::now() + DENY_COOLDOWN);
                debug!(target = %target_name, "macOS Touch ID dismissed or timed out; leaving other approvers active");
                return;
            }
            Err(err) => {
                debug!(%err, "remote unlock verification aborted");
                return;
            }
        };

        let signed = self.with(|s| {
            // Re-check active membership after the biometric prompt completes.
            let still_member = s
                .vaults
                .values()
                .any(|v| v.is_member(&s.id) && v.is_member(&req.target_device));
            if !still_member {
                bail!("target device is no longer a vault member");
            }
            let resp =
                SignedRemoteUnlockResponse::seal(req, &decision, s.keys().sign_key(), now())?;
            Ok(resp)
        });
        let Ok(resp) = signed else {
            return;
        };

        let verb = if activity_outcome == ActivityOutcome::Allowed {
            "approved"
        } else {
            "denied"
        };
        self.record(ActivityEntry {
            id: 0,
            time: now(),
            caller: CallerInfo::unverified(&format!("{verb} remote unlock for {target_name}")),
            tier: Tier::Never,
            command: "remote-unlock".into(),
            items: vec![ActivityItem {
                vault: None,
                id: None,
                title: format!("code {} · {}", req.verify_code, req.caller),
            }],
            fields: Vec::new(),
            outcome: activity_outcome,
            more: 0,
        });

        drop(reply.send(resp));
    }

    /// Runs a live biometric check (Touch ID on macOS) without a client socket.
    /// Automatically cancels the prompt if `reply` closes (e.g. another
    /// approver such as iPhone answered first).
    async fn verify_biometric_for_remote_unlock(
        &self,
        reason: &str,
        reply: &mut tokio::sync::oneshot::Sender<SignedRemoteUnlockResponse>,
    ) -> Result<bool> {
        let max_age_secs = Config::load(&self.paths.config)
            .ok()
            .and_then(|c| c.passphrase_after().ok())
            .flatten()
            .map(|d| d.as_secs());
        let Some(token) = self.with(|s| Ok(s.store.biometric_token()?))? else {
            bail!("biometric unlock is not set up");
        };
        let cancel = biometric::CancelHandle::new();
        let prompt = PasskeyPromptGuard::claim(&self.passkey_prompt, cancel.clone())
            .ok_or_else(|| anyhow!("another biometric prompt is already active"))?;
        let mut unseal = {
            let cancel = cancel.clone();
            let reason = reason.to_string();
            #[cfg(test)]
            let hook = lock(&self.biometric_hook).clone();
            tokio::task::spawn_blocking(move || {
                #[cfg(test)]
                if let Some(hook) = hook {
                    return hook(&cancel);
                }
                biometric::unseal_token_for(
                    &token,
                    biometric::SlotMode::Biometry,
                    max_age_secs,
                    None,
                    session::now(),
                    &reason,
                    &cancel,
                    biometric::PROMPT_TIMEOUT,
                )
            })
        };
        let unsealed = tokio::select! {
            res = &mut unseal => res,
            () = reply.closed() => {
                cancel.cancel();
                drop(unseal.await);
                drop(prompt);
                return Ok(false);
            }
        };
        drop(prompt);
        let key = match unsealed? {
            Ok(key) => key,
            Err(biometric::UnlockError::Cancelled | biometric::UnlockError::TimedOut) => {
                return Ok(false);
            }
            Err(err) => return Err(err.into()),
        };
        if !self.with(|s| Ok(s.store.check_biometric(&key)?))? {
            bail!("biometric check returned an unknown key");
        }
        Ok(true)
    }
}

macro_rules! hex_arr {
    ($mod_name:ident, $len:literal) => {
        mod $mod_name {
            use data_encoding::HEXLOWER;
            use serde::{Deserialize, Deserializer, Serializer};

            pub fn serialize<S: Serializer>(bytes: &[u8; $len], s: S) -> Result<S::Ok, S::Error> {
                s.serialize_str(&HEXLOWER.encode(bytes))
            }

            pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; $len], D::Error> {
                let text = String::deserialize(d)?;
                deadbolt_core::unhex::<$len>(&text)
                    .map_err(|_| serde::de::Error::custom("invalid hex"))
            }
        }
    };
}
hex_arr!(hex16, 16);
hex_arr!(hex32, 32);
hex_arr!(hex80, 80);

#[cfg(test)]
mod tests {
    use crate::disk;

    #[test]
    fn remote_unlock_disk_slot_round_trip_and_clear() {
        let dir = tempfile::tempdir().unwrap();
        let seed = [0x11; 32];
        let unlocked = disk::init_with_params(
            dir.path(),
            b"correct horse battery staple",
            &seed,
            disk::KdfParams {
                m_cost_kib: 64,
                t_cost: 1,
                p_cost: 1,
            },
        )
        .unwrap();
        let key = disk::generate_biometric_key().unwrap();
        let header = br#"{"version":1,"test":true}"#;
        unlocked.set_remote_unlock(&key, header).unwrap();
        assert_eq!(
            unlocked.remote_unlock_header().unwrap().as_deref(),
            Some(header.as_slice())
        );
        drop(unlocked);

        // Header readable while locked.
        assert_eq!(
            disk::remote_unlock_header(dir.path()).unwrap().as_deref(),
            Some(header.as_slice())
        );

        // Wrong key rejected.
        let wrong = [0xff; 32];
        assert!(disk::unlock_remote(dir.path(), &wrong).is_err());

        // Correct key unlocks and recovers exact seed.
        let reopened = disk::unlock_remote(dir.path(), &key).unwrap();
        assert_eq!(reopened.device_seed(), &seed);
        drop(reopened);

        // Clear removes the slot.
        assert!(disk::clear_remote_unlock(dir.path()).unwrap());
        assert!(disk::remote_unlock_header(dir.path()).unwrap().is_none());
        assert!(disk::unlock_remote(dir.path(), &key).is_err());
    }
}
