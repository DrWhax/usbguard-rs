//! In-memory temporary overrides with monotonic TTL expiration.
//!
//! Kept completely separate from `Policy` so temporary approvals can NEVER be
//! accidentally serialized to disk on policy reload or save (eliminates C++ Finding 14).

use std::collections::HashMap;
use std::time::{Duration, Instant};

use usbguard_core::decision::ActiveOverride;
use usbguard_core::hash::DeviceHash;
use usbguard_core::policy::Action;

/// Maximum number of simultaneous active temporary overrides held in memory.
pub const MAX_OVERRIDES: usize = 256;

/// Maximum byte length accepted for a temporary override reason string.
pub const MAX_OVERRIDE_REASON_BYTES: usize = 256;

#[derive(Debug, Clone)]
struct OverrideEntry {
    action: Action,
    reason: String,
    expires_at: Instant,
}

#[derive(Debug, Default)]
pub struct TempOverrides {
    entries: HashMap<DeviceHash, OverrideEntry>,
}

impl TempOverrides {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(
        &mut self,
        hash: DeviceHash,
        action: Action,
        reason: String,
        ttl: Duration,
        now: Instant,
    ) -> Result<(), &'static str> {
        if reason.len() > MAX_OVERRIDE_REASON_BYTES {
            return Err("override reason exceeds 256 byte limit");
        }
        self.prune_expired(now);
        if !self.entries.contains_key(&hash) && self.entries.len() >= MAX_OVERRIDES {
            return Err("temporary override table is full");
        }
        let expires_at = now.checked_add(ttl).unwrap_or(now);
        self.entries.insert(
            hash,
            OverrideEntry {
                action,
                reason,
                expires_at,
            },
        );
        Ok(())
    }

    #[must_use]
    pub fn get_active(&self, hash: &DeviceHash, now: Instant) -> Option<ActiveOverride> {
        let entry = self.entries.get(hash)?;
        if now < entry.expires_at {
            Some(ActiveOverride {
                action: entry.action,
                reason: entry.reason.clone(),
            })
        } else {
            None
        }
    }

    pub fn prune_expired(&mut self, now: Instant) -> bool {
        let before = self.entries.len();
        self.entries.retain(|_, e| now < e.expires_at);
        self.entries.len() < before
    }

    /// Removes the override for `hash`. Returns whether one existed.
    pub fn remove(&mut self, hash: &DeviceHash) -> bool {
        self.entries.remove(hash).is_some()
    }

    /// Whole seconds until the override for `hash` expires (0 when none is active).
    #[must_use]
    pub fn remaining_secs(&self, hash: &DeviceHash, now: Instant) -> u64 {
        self.entries
            .get(hash)
            .map_or(0, |e| e.expires_at.saturating_duration_since(now).as_secs())
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn enforces_max_overrides_and_reason_length_cap() {
        let mut ov = TempOverrides::new();
        let now = Instant::now();
        let ttl = Duration::from_secs(60);

        // Oversized reason rejected
        let h0 = DeviceHash::parse(&format!("sha256:{:064x}", 0u32)).unwrap();
        assert!(ov.insert(h0, Action::Allow, "a".repeat(257), ttl, now).is_err());

        // Fill up to MAX_OVERRIDES distinct hashes
        for i in 0..MAX_OVERRIDES {
            let h = DeviceHash::parse(&format!("sha256:{i:064x}")).unwrap();
            ov.insert(h, Action::Allow, String::from("ok"), ttl, now)
                .unwrap();
        }
        // Additional distinct hash rejected while table is full
        let extra = DeviceHash::parse(&format!("sha256:{:064x}", MAX_OVERRIDES + 1)).unwrap();
        assert!(ov.insert(extra, Action::Allow, String::from("ok"), ttl, now).is_err());

        // Once expired, new hashes succeed again
        assert!(ov.insert(extra, Action::Allow, String::from("ok"), ttl, now + Duration::from_secs(61)).is_ok());
    }
}
