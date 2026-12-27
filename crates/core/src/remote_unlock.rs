//! Ephemeral cross-device remote unlock envelopes (`deadbolt/unlock/1`).
//!
//! A locked device holds an escrowed `remote-unlock.slot` that wraps its
//! `device_root` under a random 256-bit `unlock_key`, plus per-approver
//! `X25519Wrap` ciphertexts sealing `unlock_key` to each authorized approver's
//! long-term `D_kem_pk` (bound to the target device id, slot id, dedicated
//! unlock-only signing key, and slot creation time).
//!
//! While locked, the requesting device signs a [`RemoteUnlockRequest`] with
//! its dedicated unlock-only key (`unlock_sign_sk`), never its vault `D_sign`.
//! The approver verifies that `target_device` is still an active vault member,
//! unwraps `escrow` with its `D_kem_sk` (proving the locked device authorized
//! `unlock_sign_pk` while unlocked), requires fresh user verification (Touch ID
//! or Face ID), and seals `unlock_key` to the request's ephemeral `req_kem_pk`
//! inside a [`SignedRemoteUnlockResponse`] signed with the approver's `D_sign`.

use data_encoding::{BASE64URL_NOPAD, HEXLOWER};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::Zeroizing;

use crate::approve::{request_unix_ms, valid_text};
use crate::{DeviceId, DeviceSecret, Signature, v2};

pub const VERSION: u8 = 1;
pub const DEFAULT_TTL_SECS: u64 = 90;
pub const MAX_TTL_SECS: u64 = 180;
pub const MAX_CLOCK_SKEW_SECS: u64 = 30;
pub const MAX_CALLER_BYTES: usize = 128;
pub const MAX_REQUEST_BYTES: usize = 8 * 1024;
pub const DECISION_JSON_BYTES: usize = 512;
pub const SEALED_DECISION_BYTES: usize = 80 + 24 + DECISION_JSON_BYTES + 16;
pub const MAX_RESPONSE_BYTES: usize = (SEALED_DECISION_BYTES * 4).div_ceil(3) + 1024;

pub const ESCROW_TAG: &[u8] = b"deadbolt/v2 remote unlock escrow\0";
pub const REQUEST_TAG: &[u8] = b"deadbolt/v2 remote unlock request\0";
pub const RESPONSE_TAG: &[u8] = b"deadbolt/v2 remote unlock response\0";
pub const DECISION_TAG: &[u8] = b"deadbolt/v2 remote unlock decision\0";

#[derive(Debug, thiserror::Error)]
pub enum RemoteUnlockError {
    #[error("invalid remote unlock envelope")]
    Invalid,
    #[error("remote unlock request is not currently valid")]
    Expired,
    #[error("invalid remote unlock signature")]
    Signature,
    #[error("a device cannot remotely unlock itself")]
    SelfUnlock,
    #[error("remote unlock envelope exceeds its size limit")]
    TooLarge,
    #[error(transparent)]
    Crypto(#[from] v2::CryptoError),
    #[error("invalid remote unlock encoding")]
    Encoding(#[from] serde_json::Error),
}

/// Authenticated associated data binding an escrowed unlock key to the target
/// device, slot identity, dedicated unlock-only signing key, and creation time.
pub fn escrow_aad(
    target_device: &DeviceId,
    slot_id: &[u8; 16],
    unlock_sign_pk: &[u8; 32],
    slot_created_at: u64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(ESCROW_TAG.len() + 32 + 16 + 32 + 8);
    out.extend_from_slice(ESCROW_TAG);
    out.extend_from_slice(target_device.as_bytes());
    out.extend_from_slice(slot_id);
    out.extend_from_slice(unlock_sign_pk);
    out.extend_from_slice(&slot_created_at.to_le_bytes());
    out
}

/// Seals `unlock_key` to `approver_kem` for later release by that approver.
pub fn seal_escrow(
    approver_kem: &v2::KemPublic,
    target_device: &DeviceId,
    slot_id: &[u8; 16],
    unlock_sign_pk: &[u8; 32],
    slot_created_at: u64,
    unlock_key: &[u8; 32],
) -> Result<[u8; 80], RemoteUnlockError> {
    let aad = escrow_aad(target_device, slot_id, unlock_sign_pk, slot_created_at);
    let key = v2::EpochKey::from_bytes(*unlock_key);
    Ok(v2::wrap_epoch_key(
        v2::SUITE_X25519_WRAP,
        approver_kem,
        ESCROW_TAG,
        &aad,
        &key,
    )?)
}

/// Unwraps `escrow` on the approver device, authenticating that `target_device`
/// enrolled this `slot_id` and `unlock_sign_pk` while unlocked.
pub fn open_escrow(
    approver_kem_sk: &v2::KemSecret,
    target_device: &DeviceId,
    slot_id: &[u8; 16],
    unlock_sign_pk: &[u8; 32],
    slot_created_at: u64,
    escrow: &[u8; 80],
) -> Result<Zeroizing<[u8; 32]>, RemoteUnlockError> {
    let aad = escrow_aad(target_device, slot_id, unlock_sign_pk, slot_created_at);
    let unwrapped = v2::unwrap_epoch_key(
        v2::SUITE_X25519_WRAP,
        approver_kem_sk,
        ESCROW_TAG,
        &aad,
        escrow,
    )?;
    Ok(Zeroizing::new(*unwrapped.as_bytes()))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteUnlockRequest {
    pub version: u8,
    #[serde(with = "wire::bytes16")]
    pub req_id: [u8; 16],
    #[serde(with = "wire::device")]
    pub target_device: DeviceId,
    #[serde(with = "wire::bytes16")]
    pub slot_id: [u8; 16],
    pub slot_created_at: u64,
    #[serde(with = "wire::bytes32")]
    pub unlock_sign_pk: [u8; 32],
    #[serde(with = "wire::bytes80")]
    pub escrow: [u8; 80],
    #[serde(with = "wire::bytes32")]
    pub req_kem_pk: [u8; 32],
    pub caller: String,
    pub verify_code: String,
    pub issued_unix: u64,
    pub expires_unix: u64,
}

impl RemoteUnlockRequest {
    pub fn validate(&self) -> Result<(), RemoteUnlockError> {
        let code_ok =
            self.verify_code.len() == 2 && self.verify_code.bytes().all(|b| b.is_ascii_digit());
        if self.version != VERSION
            || self.target_device.is_zero()
            || self.unlock_sign_pk == [0; 32]
            || self.req_kem_pk == [0; 32]
            || !valid_text(&self.caller, MAX_CALLER_BYTES, false)
            || !code_ok
            || request_unix_ms(&self.req_id) / 1000 != self.issued_unix
            || self.expires_unix <= self.issued_unix
            || self.expires_unix - self.issued_unix > MAX_TTL_SECS
        {
            return Err(RemoteUnlockError::Invalid);
        }
        if self.canonical_bytes().len() > MAX_REQUEST_BYTES {
            return Err(RemoteUnlockError::TooLarge);
        }
        Ok(())
    }

    pub fn validate_at(&self, now_unix: u64) -> Result<(), RemoteUnlockError> {
        self.validate()?;
        if now_unix.saturating_add(MAX_CLOCK_SKEW_SECS) < self.issued_unix
            || now_unix >= self.expires_unix
        {
            return Err(RemoteUnlockError::Expired);
        }
        Ok(())
    }

    #[expect(
        clippy::expect_used,
        reason = "RemoteUnlockRequest contains only fixed-order primitive, string and hex fields"
    )]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("RemoteUnlockRequest serializes")
    }

    pub fn request_hash(&self) -> [u8; 32] {
        *blake3::hash(&self.canonical_bytes()).as_bytes()
    }

    pub fn sign(
        self,
        unlock_signer: &DeviceSecret,
    ) -> Result<SignedRemoteUnlockRequest, RemoteUnlockError> {
        if self.unlock_sign_pk != *unlock_signer.device_id().as_bytes() {
            return Err(RemoteUnlockError::Signature);
        }
        self.validate()?;
        let signature = v2::sign(
            unlock_signer,
            &message(REQUEST_TAG, &self.canonical_bytes()),
        );
        Ok(SignedRemoteUnlockRequest {
            request: self,
            signature,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedRemoteUnlockRequest {
    pub request: RemoteUnlockRequest,
    #[serde(with = "wire::signature")]
    pub signature: Signature,
}

impl SignedRemoteUnlockRequest {
    pub fn verify(&self, now_unix: u64) -> Result<&RemoteUnlockRequest, RemoteUnlockError> {
        self.request.validate_at(now_unix)?;
        let signer_id = DeviceId::from_bytes(self.request.unlock_sign_pk);
        if !v2::verify_strict(
            &signer_id,
            &message(REQUEST_TAG, &self.request.canonical_bytes()),
            &self.signature,
        ) {
            return Err(RemoteUnlockError::Signature);
        }
        Ok(&self.request)
    }

    pub fn encode(&self) -> Result<Vec<u8>, RemoteUnlockError> {
        self.request.validate()?;
        bounded_encode(self, MAX_REQUEST_BYTES + 512)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, RemoteUnlockError> {
        let value: Self = bounded_decode(bytes, MAX_REQUEST_BYTES + 512)?;
        value.request.validate()?;
        Ok(value)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum UnlockDecisionPayload {
    Allow {
        #[serde(with = "wire::secret32")]
        key: Zeroizing<[u8; 32]>,
    },
    Deny,
}

impl std::fmt::Debug for UnlockDecisionPayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Allow { .. } => f.debug_struct("Allow").field("key", &"<redacted>").finish(),
            Self::Deny => f.write_str("Deny"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteUnlockResponse {
    pub version: u8,
    #[serde(with = "wire::bytes32")]
    pub req_hash: [u8; 32],
    #[serde(with = "wire::device")]
    pub approver_device: DeviceId,
    pub decided_unix: u64,
    #[serde(with = "wire::base64url")]
    pub sealed_decision: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedRemoteUnlockResponse {
    pub response: RemoteUnlockResponse,
    #[serde(with = "wire::signature")]
    pub signature: Signature,
}

impl SignedRemoteUnlockResponse {
    /// The host must complete fresh biometric verification before calling this
    /// with [`UnlockDecisionPayload::Allow`].
    pub fn seal(
        request: &RemoteUnlockRequest,
        decision: &UnlockDecisionPayload,
        approver_signer: &DeviceSecret,
        now_unix: u64,
    ) -> Result<Self, RemoteUnlockError> {
        request.validate_at(now_unix)?;
        let approver_device = approver_signer.device_id();
        if approver_device == request.target_device {
            return Err(RemoteUnlockError::SelfUnlock);
        }
        let req_hash = request.request_hash();
        let aad = decision_aad(&req_hash, &approver_device);
        let mut json = Zeroizing::new(serde_json::to_vec(decision)?);
        if json.len() > DECISION_JSON_BYTES {
            return Err(RemoteUnlockError::TooLarge);
        }
        json.resize(DECISION_JSON_BYTES, b' ');
        let key = v2::EpochKey::generate()?;
        let wrapped = v2::wrap_epoch_key(
            v2::SUITE_X25519_WRAP,
            &v2::KemPublic::from_bytes(request.req_kem_pk),
            DECISION_TAG,
            &aad,
            &key,
        )?;
        let (nonce, ciphertext) = v2::aead_seal(key.as_bytes(), &aad, &json)?;
        let mut sealed_decision = Vec::with_capacity(SEALED_DECISION_BYTES);
        sealed_decision.extend_from_slice(&wrapped);
        sealed_decision.extend_from_slice(&nonce);
        sealed_decision.extend_from_slice(&ciphertext);
        let response = RemoteUnlockResponse {
            version: VERSION,
            req_hash,
            approver_device,
            decided_unix: now_unix,
            sealed_decision,
        };
        let signature = v2::sign(
            approver_signer,
            &message(RESPONSE_TAG, &serde_json::to_vec(&response)?),
        );
        Ok(Self {
            response,
            signature,
        })
    }

    pub fn verify(
        &self,
        request: &RemoteUnlockRequest,
        expected_approver: &DeviceId,
        now_unix: u64,
    ) -> Result<(), RemoteUnlockError> {
        request.validate_at(now_unix)?;
        let r = &self.response;
        if r.approver_device == request.target_device {
            return Err(RemoteUnlockError::SelfUnlock);
        }
        if r.version != VERSION
            || &r.approver_device != expected_approver
            || r.req_hash != request.request_hash()
            || r.decided_unix.saturating_add(MAX_CLOCK_SKEW_SECS) < request.issued_unix
            || r.decided_unix > now_unix.saturating_add(MAX_CLOCK_SKEW_SECS)
            || r.decided_unix >= request.expires_unix
            || r.sealed_decision.len() != SEALED_DECISION_BYTES
        {
            return Err(RemoteUnlockError::Invalid);
        }
        if !v2::verify_strict(
            &r.approver_device,
            &message(RESPONSE_TAG, &serde_json::to_vec(r)?),
            &self.signature,
        ) {
            return Err(RemoteUnlockError::Signature);
        }
        Ok(())
    }

    pub fn open(
        &self,
        request: &RemoteUnlockRequest,
        recipient: &v2::KemSecret,
        expected_approver: &DeviceId,
        now_unix: u64,
    ) -> Result<UnlockDecisionPayload, RemoteUnlockError> {
        self.verify(request, expected_approver, now_unix)?;
        if recipient.public_key().as_bytes() != &request.req_kem_pk {
            return Err(RemoteUnlockError::Invalid);
        }
        let r = &self.response;
        let aad = decision_aad(&r.req_hash, &r.approver_device);
        let wrapped = r.sealed_decision[..80]
            .try_into()
            .map_err(|_| RemoteUnlockError::Invalid)?;
        let nonce = r.sealed_decision[80..104]
            .try_into()
            .map_err(|_| RemoteUnlockError::Invalid)?;
        let key = v2::unwrap_epoch_key(
            v2::SUITE_X25519_WRAP,
            recipient,
            DECISION_TAG,
            &aad,
            wrapped,
        )?;
        let json = Zeroizing::new(v2::aead_open(
            key.as_bytes(),
            nonce,
            &aad,
            &r.sealed_decision[104..],
        )?);
        if json.len() != DECISION_JSON_BYTES {
            return Err(RemoteUnlockError::Invalid);
        }
        Ok(serde_json::from_slice(&json)?)
    }

    pub fn encode(&self) -> Result<Vec<u8>, RemoteUnlockError> {
        bounded_encode(self, MAX_RESPONSE_BYTES)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, RemoteUnlockError> {
        bounded_decode(bytes, MAX_RESPONSE_BYTES)
    }
}

fn message(tag: &[u8], bytes: &[u8]) -> Vec<u8> {
    [tag, bytes].concat()
}

fn decision_aad(hash: &[u8; 32], approver: &DeviceId) -> Vec<u8> {
    [DECISION_TAG, hash, approver.as_bytes()].concat()
}

fn bounded_encode<T: Serialize>(value: &T, cap: usize) -> Result<Vec<u8>, RemoteUnlockError> {
    let bytes = serde_json::to_vec(value)?;
    if bytes.len() > cap {
        return Err(RemoteUnlockError::TooLarge);
    }
    Ok(bytes)
}

fn bounded_decode<T: serde::de::DeserializeOwned>(
    bytes: &[u8],
    cap: usize,
) -> Result<T, RemoteUnlockError> {
    if bytes.len() > cap {
        return Err(RemoteUnlockError::TooLarge);
    }
    Ok(serde_json::from_slice(bytes)?)
}

mod wire {
    use super::*;

    pub mod device {
        use super::*;
        pub fn serialize<S: Serializer>(id: &DeviceId, s: S) -> Result<S::Ok, S::Error> {
            s.serialize_str(&id.to_string())
        }
        pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<DeviceId, D::Error> {
            let text = String::deserialize(d)?;
            let value =
                DeviceId::from_hex(&text).ok_or_else(|| serde::de::Error::custom("invalid id"))?;
            if value.to_string() != text {
                return Err(serde::de::Error::custom("noncanonical id"));
            }
            Ok(value)
        }
    }

    pub mod signature {
        use super::*;
        pub fn serialize<S: Serializer>(sig: &Signature, s: S) -> Result<S::Ok, S::Error> {
            s.serialize_str(&sig.to_string())
        }
        pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Signature, D::Error> {
            let text = String::deserialize(d)?;
            let value = Signature::from_hex(&text)
                .ok_or_else(|| serde::de::Error::custom("invalid signature"))?;
            if value.to_string() != text {
                return Err(serde::de::Error::custom("noncanonical signature"));
            }
            Ok(value)
        }
    }

    macro_rules! fixed_hex {
        ($module:ident, $len:literal) => {
            pub mod $module {
                use super::*;
                pub fn serialize<S: Serializer>(
                    bytes: &[u8; $len],
                    s: S,
                ) -> Result<S::Ok, S::Error> {
                    s.serialize_str(&HEXLOWER.encode(bytes))
                }
                pub fn deserialize<'de, D: Deserializer<'de>>(
                    d: D,
                ) -> Result<[u8; $len], D::Error> {
                    let text = String::deserialize(d)?;
                    crate::id::unhex::<$len>(&text)
                        .map_err(|_| serde::de::Error::custom("invalid canonical hex"))
                }
            }
        };
    }
    fixed_hex!(bytes16, 16);
    fixed_hex!(bytes32, 32);
    fixed_hex!(bytes80, 80);

    pub mod secret32 {
        use super::*;
        pub fn serialize<S: Serializer>(
            bytes: &Zeroizing<[u8; 32]>,
            s: S,
        ) -> Result<S::Ok, S::Error> {
            let hex = Zeroizing::new(HEXLOWER.encode(bytes.as_slice()));
            s.serialize_str(&hex)
        }
        pub fn deserialize<'de, D: Deserializer<'de>>(
            d: D,
        ) -> Result<Zeroizing<[u8; 32]>, D::Error> {
            let text = Zeroizing::new(String::deserialize(d)?);
            let bytes = crate::id::unhex::<32>(&text)
                .map_err(|_| serde::de::Error::custom("invalid canonical hex"))?;
            Ok(Zeroizing::new(bytes))
        }
    }

    pub mod base64url {
        use super::*;
        pub fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
            s.serialize_str(&BASE64URL_NOPAD.encode(bytes))
        }
        pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
            let text = String::deserialize(d)?;
            let decoded = BASE64URL_NOPAD
                .decode(text.as_bytes())
                .map_err(|_| serde::de::Error::custom("invalid base64url"))?;
            if BASE64URL_NOPAD.encode(&decoded) != text {
                return Err(serde::de::Error::custom("noncanonical base64url"));
            }
            Ok(decoded)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::approve::new_request_id;

    #[test]
    fn escrow_and_request_response_round_trip() {
        let linux_keys = v2::DeviceKeys::from_seed(&[0x11; 32]);
        let mac_keys = v2::DeviceKeys::from_seed(&[0x22; 32]);
        let unlock_signer = DeviceSecret::from_bytes(&[0x33; 32]);
        let unlock_key = [0x44; 32];
        let slot_id = [0x55; 16];
        let slot_created_at = 1_700_000_000;

        let escrow = seal_escrow(
            &mac_keys.kem_public(),
            &linux_keys.device_id(),
            &slot_id,
            unlock_signer.device_id().as_bytes(),
            slot_created_at,
            &unlock_key,
        )
        .unwrap();

        let now = 1_700_001_000;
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
            caller: "SSH (guidefari)".into(),
            verify_code: "42".into(),
            issued_unix: now,
            expires_unix: now + DEFAULT_TTL_SECS,
        };
        let signed = req.sign(&unlock_signer).unwrap();
        let encoded = signed.encode().unwrap();
        let decoded = SignedRemoteUnlockRequest::decode(&encoded).unwrap();
        let verified = decoded.verify(now + 1).unwrap();

        let unwrapped = open_escrow(
            mac_keys.kem_key(),
            &verified.target_device,
            &verified.slot_id,
            &verified.unlock_sign_pk,
            verified.slot_created_at,
            &verified.escrow,
        )
        .unwrap();
        assert_eq!(*unwrapped, unlock_key);

        let allow_resp = SignedRemoteUnlockResponse::seal(
            verified,
            &UnlockDecisionPayload::Allow { key: unwrapped },
            mac_keys.sign_key(),
            now + 2,
        )
        .unwrap();
        let deny_resp = SignedRemoteUnlockResponse::seal(
            verified,
            &UnlockDecisionPayload::Deny,
            mac_keys.sign_key(),
            now + 2,
        )
        .unwrap();
        assert_eq!(
            allow_resp.response.sealed_decision.len(),
            deny_resp.response.sealed_decision.len()
        );

        let opened = allow_resp
            .open(verified, &req_kem, &mac_keys.device_id(), now + 3)
            .unwrap();
        match opened {
            UnlockDecisionPayload::Allow { key } => assert_eq!(*key, unlock_key),
            UnlockDecisionPayload::Deny => panic!("expected Allow"),
        }

        // Wrong approver rejected.
        let other = v2::DeviceKeys::from_seed(&[0x99; 32]);
        assert!(
            allow_resp
                .open(verified, &req_kem, &other.device_id(), now + 3)
                .is_err()
        );

        // Tampered unlock_sign_pk fails escrow AAD check.
        assert!(
            open_escrow(
                mac_keys.kem_key(),
                &verified.target_device,
                &verified.slot_id,
                &[0xaa; 32],
                verified.slot_created_at,
                &verified.escrow,
            )
            .is_err()
        );
    }
}
