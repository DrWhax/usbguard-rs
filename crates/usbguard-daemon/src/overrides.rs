//! In-memory temporary overrides with monotonic TTL expiration.
//!
//! Kept completely separate from `Policy` so temporary approvals can NEVER be
//! accidentally serialized to disk on policy reload or save (eliminates C++ Finding 14).

use std::collections::HashMap;
use std::time::{Duration, Instant};

use usbguard_core::decision::ActiveOverride;
use usbguard_core::hash::DeviceHash;
use usbguard_core::policy::Action;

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
    ) {
        let expires_at = now.checked_add(ttl).unwrap_or(now);
        self.entries.insert(
            hash,
            OverrideEntry {
                action,
                reason,
                expires_at,
            },
        );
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

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}
