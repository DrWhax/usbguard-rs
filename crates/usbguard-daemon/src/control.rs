//! Runtime control plane: headless (`poll()` + `SIGHUP`) vs. desktop bounded async gate.
//!
//! Includes `AuthRateLimiter` to enforce per-UID in-flight limits on interactive
//! Polkit authorization requests (eliminates C++ Finding 07 main-loop freeze DoS).

use std::collections::HashMap;
use std::time::{Duration, Instant};

use usbguard_core::audit::PeerIdentity;

/// Operational mode selected at startup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControlMode {
    /// Minimal server mode: synchronous `poll()` on `netlink_fd` + `signalfd`.
    /// No IPC, no D-Bus, no Polkit; policy reloads via `SIGHUP`.
    Headless,
    /// Desktop mode: single-threaded async runtime (`current_thread`) hosting
    /// Varlink or D-Bus (`zbus`) with bounded async Polkit authorization.
    Desktop,
}

/// Enforces per-UID concurrency caps and bounded timeouts for interactive Polkit checks
/// so no unprivileged active user can exhaust or stall the control plane.
#[derive(Debug)]
pub struct AuthRateLimiter {
    max_in_flight_per_uid: usize,
    request_timeout: Duration,
    in_flight: HashMap<u32, Vec<Instant>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AuthTicket {
    pub uid: u32,
    pub started_at: Instant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthLimitError {
    TooManyInFlightRequests,
}

impl AuthRateLimiter {
    #[must_use]
    pub fn new(max_in_flight_per_uid: usize, request_timeout: Duration) -> Self {
        Self {
            max_in_flight_per_uid,
            request_timeout,
            in_flight: HashMap::new(),
        }
    }

    /// Acquires a bounded slot for `peer.uid`; expires stale timed-out requests first.
    pub fn acquire(
        &mut self,
        peer: PeerIdentity,
        now: Instant,
    ) -> Result<AuthTicket, AuthLimitError> {
        let timeout = self.request_timeout;
        let slots = self.in_flight.entry(peer.uid).or_default();
        slots.retain(|&started| now.saturating_duration_since(started) < timeout);

        if slots.len() >= self.max_in_flight_per_uid {
            return Err(AuthLimitError::TooManyInFlightRequests);
        }
        slots.push(now);
        Ok(AuthTicket {
            uid: peer.uid,
            started_at: now,
        })
    }

    pub fn release(&mut self, ticket: AuthTicket) {
        if let Some(slots) = self.in_flight.get_mut(&ticket.uid) {
            if let Some(pos) = slots.iter().position(|&t| t == ticket.started_at) {
                slots.swap_remove(pos);
            }
            if slots.is_empty() {
                self.in_flight.remove(&ticket.uid);
            }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn enforces_per_uid_in_flight_cap_and_timeout_expiry() {
        let mut limiter = AuthRateLimiter::new(2, Duration::from_secs(30));
        let user_a = PeerIdentity {
            uid: 1000,
            gid: 1000,
            pid: 500,
        };
        let user_b = PeerIdentity {
            uid: 1001,
            gid: 1001,
            pid: 501,
        };
        let t0 = Instant::now();

        let tk1 = limiter.acquire(user_a, t0).unwrap();
        let _tk2 = limiter.acquire(user_a, t0 + Duration::from_secs(1)).unwrap();
        // 3rd concurrent request from user_a is rejected
        assert_eq!(
            limiter.acquire(user_a, t0 + Duration::from_secs(2)),
            Err(AuthLimitError::TooManyInFlightRequests)
        );
        // Other users remain unaffected
        assert!(limiter.acquire(user_b, t0 + Duration::from_secs(2)).is_ok());
        // Releasing or expiring frees the slot
        limiter.release(tk1);
        assert!(limiter.acquire(user_a, t0 + Duration::from_secs(3)).is_ok());
        // After timeout, stale tickets are automatically purged
        assert!(limiter.acquire(user_a, t0 + Duration::from_secs(40)).is_ok());
    }
}
