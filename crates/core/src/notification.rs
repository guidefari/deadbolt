use data_encoding::BASE64URL_NOPAD;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::{PushRegistration, approve::sanitize_untrusted_text, v2};

const TAG: &[u8] = b"deadbolt/notification-preview/1";
const PLAINTEXT_BYTES: usize = 1024;
const ENVELOPE_BYTES: usize = v2::WRAP_LEN + v2::NONCE_LEN + PLAINTEXT_BYTES + v2::TAG_LEN;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Preview {
    pub title: String,
    pub body: String,
}

impl Preview {
    pub fn credential(device: &str, caller: &str, destination: &str) -> Self {
        Self {
            title: format!("{} is asking for a secret", clean(device, 80)),
            body: format!(
                "Requested by “{}” for {}. Open Deadbolt to verify.",
                clean(caller, 80),
                clean(destination, 160)
            ),
        }
    }

    pub fn unlock(device: &str, caller: &str, code: &str) -> Self {
        Self {
            title: format!("Unlock {} · code {}", clean(device, 80), clean(code, 2)),
            body: format!(
                "Requested by “{}”. Open Deadbolt to verify.",
                clean(caller, 80)
            ),
        }
    }

    pub fn seal(&self, registration: &PushRegistration, expires: u64) -> Option<String> {
        let recipient = registration.preview_key()?;
        let aad = associated_data(registration.routing_id(), expires)?;
        let key = v2::EpochKey::generate().ok()?;
        let wrapped =
            v2::wrap_epoch_key(v2::SUITE_X25519_WRAP, &recipient, TAG, &aad, &key).ok()?;
        let mut plaintext = Zeroizing::new(serde_json::to_vec(self).ok()?);
        if plaintext.len() > PLAINTEXT_BYTES {
            return None;
        }
        plaintext.resize(PLAINTEXT_BYTES, 0);
        let (nonce, ciphertext) = v2::aead_seal(key.as_bytes(), &aad, &plaintext).ok()?;
        let mut envelope = Vec::with_capacity(ENVELOPE_BYTES);
        envelope.extend_from_slice(&wrapped);
        envelope.extend_from_slice(&nonce);
        envelope.extend_from_slice(&ciphertext);
        Some(BASE64URL_NOPAD.encode(&envelope))
    }

    pub fn open(
        secret: &v2::KemSecret,
        routing_id: &str,
        expires: u64,
        now: u64,
        encoded: &str,
    ) -> Option<Self> {
        if expires <= now || expires.saturating_sub(now) > 330 || encoded.len() > 1536 {
            return None;
        }
        let aad = associated_data(routing_id, expires)?;
        let bytes = BASE64URL_NOPAD.decode(encoded.as_bytes()).ok()?;
        if bytes.len() != ENVELOPE_BYTES {
            return None;
        }
        let wrapped = bytes[..v2::WRAP_LEN].try_into().ok()?;
        let key = v2::unwrap_epoch_key(v2::SUITE_X25519_WRAP, secret, TAG, &aad, &wrapped).ok()?;
        let nonce = bytes[v2::WRAP_LEN..v2::WRAP_LEN + v2::NONCE_LEN]
            .try_into()
            .ok()?;
        let plaintext = v2::aead_open(
            key.as_bytes(),
            &nonce,
            &aad,
            &bytes[v2::WRAP_LEN + v2::NONCE_LEN..],
        )
        .ok()?;
        let end = plaintext
            .iter()
            .position(|b| *b == 0)
            .unwrap_or(plaintext.len());
        let preview: Self = serde_json::from_slice(&plaintext[..end]).ok()?;
        if preview.title.len() > 512 || preview.body.len() > 768 {
            return None;
        }
        Some(Self {
            title: clean(&preview.title, 160),
            body: clean(&preview.body, 320),
        })
    }
}

fn associated_data(route: &str, expires: u64) -> Option<Vec<u8>> {
    crate::unhex::<32>(route).ok()?;
    if route.len() != 64 {
        return None;
    }
    let mut aad = TAG.to_vec();
    aad.extend_from_slice(route.as_bytes());
    aad.extend_from_slice(&expires.to_le_bytes());
    Some(aad)
}

fn clean(text: &str, limit: usize) -> String {
    let sanitized = sanitize_untrusted_text(text, limit);
    crate::approve::truncate_utf8(&sanitized, limit)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn previews_only_open_with_the_notification_key_and_the_original_route_and_expiry() {
        let key = v2::KemSecret::generate().unwrap();
        let route = "a".repeat(64);
        let registration = PushRegistration::new(&route, "https://relay.example/")
            .unwrap()
            .with_preview_key(&key.public_key().to_string())
            .unwrap();
        let preview = Preview::credential("Laptop", "OpenCode in oss/gbfm", "api.example.com");
        let sealed = preview.seal(&registration, 1090).unwrap();
        assert!(Preview::open(&key, &route, 1090, 1000, &sealed) == Some(preview));
        assert!(Preview::open(&key, &"b".repeat(64), 1090, 1000, &sealed).is_none());
        assert!(Preview::open(&key, &route, 1089, 1000, &sealed).is_none());
        assert!(Preview::open(&key, &route, 1090, 1090, &sealed).is_none());
        let other = v2::KemSecret::generate().unwrap();
        assert!(Preview::open(&other, &route, 1090, 1000, &sealed).is_none());
        let mut changed = BASE64URL_NOPAD.decode(sealed.as_bytes()).unwrap();
        changed[100] ^= 1;
        assert!(
            Preview::open(&key, &route, 1090, 1000, &BASE64URL_NOPAD.encode(&changed)).is_none()
        );
    }

    #[test]
    fn preview_lengths_are_fixed_and_legacy_routes_stay_content_free() {
        let key = v2::KemSecret::generate().unwrap();
        let legacy = PushRegistration::new(&"a".repeat(64), "https://relay.example/").unwrap();
        assert!(
            Preview::unlock("Laptop", "agent", "42")
                .seal(&legacy, 1000)
                .is_none()
        );
        let registration = legacy
            .with_preview_key(&key.public_key().to_string())
            .unwrap();
        let a = Preview::unlock("Laptop", "agent", "42")
            .seal(&registration, 1000)
            .unwrap();
        let b = Preview::credential("Laptop", &"x".repeat(400), "api.example.com")
            .seal(&registration, 1000)
            .unwrap();
        assert_eq!(a.len(), b.len());
    }
}
