use deadbolt_core::PushRegistration;

use crate::session::MobileSession;
use crate::types::{MobileError, Result};

#[cfg_attr(feature = "ffi", uniffi::export)]
impl MobileSession {
    pub fn set_push_preview_registration(
        &self,
        vault: String,
        routing_id: String,
        relay_url: String,
        preview_public_key: String,
    ) -> Result<()> {
        let registration = PushRegistration::new(&routing_id, &relay_url)
            .and_then(|reg| reg.with_preview_key(&preview_public_key))
            .ok_or_else(|| MobileError::InvalidInput {
                message: "invalid notification registration".into(),
            })?;
        self.write_push_registration(&vault, Some(&registration))
    }

    /// Publish this device's address in this vault only, after relay registration.
    pub fn set_push_registration(
        &self,
        vault: String,
        routing_id: String,
        relay_url: String,
    ) -> Result<()> {
        let reg = PushRegistration::new(&routing_id, &relay_url).ok_or_else(|| {
            MobileError::InvalidInput {
                message: "expected a 64-digit lowercase hex routing id and a relay origin".into(),
            }
        })?;
        self.write_push_registration(&vault, Some(&reg))
    }

    pub fn clear_push_registration(&self, vault: String) -> Result<()> {
        self.write_push_registration(&vault, None)
    }
}

impl MobileSession {
    fn write_push_registration(
        &self,
        vault: &str,
        registration: Option<&PushRegistration>,
    ) -> Result<()> {
        let mut s = self.lock_inner()?;
        let vid = s
            .engine
            .resolve(Some(vault))
            .map_err(MobileError::from_anyhow)?;
        if s.is_self_rolled_back(vid) {
            return Err(MobileError::Forbidden {
                message: "vault detected self-rollback; signing is disabled".into(),
            });
        }
        s.engine
            .update(vid, |v, a| Ok(v.set_push_registration(a, registration)?))
            .map_err(MobileError::from_anyhow)?;
        self.state.push_changes();
        Ok(())
    }
}
