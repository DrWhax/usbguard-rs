#![forbid(unsafe_code)]

//! Native pure-Rust `systemd-journald` structured audit sink (zero C FFI).
//!
//! Writes structured key-value fields directly to `/run/systemd/journal/socket`
//! using journald's native datagram protocol (binary length-prefixed framing for
//! any value containing `\n`, making field/line injection impossible). Falls back
//! cleanly to single-line JSON on stdout when journald is unavailable.

use std::os::unix::net::UnixDatagram;
use std::path::Path;

use usbguard_core::audit::{AuditEventKind, AuditRecord};

const JOURNALD_SOCKET: &str = "/run/systemd/journal/socket";

#[derive(Debug)]
pub struct AuditSink {
    journald: Option<UnixDatagram>,
}

impl Default for AuditSink {
    fn default() -> Self {
        Self::new()
    }
}

impl AuditSink {
    /// Connects to `/run/systemd/journal/socket` if present; otherwise uses JSON stdout fallback.
    #[must_use]
    pub fn new() -> Self {
        let journald = if Path::new(JOURNALD_SOCKET).exists() {
            UnixDatagram::unbound().ok()
        } else {
            None
        };
        Self { journald }
    }

    /// Emits `record` to `journald` (structured fields) or stdout (JSON line).
    pub fn emit(&self, record: &AuditRecord) {
        if let Some(ref sock) = self.journald {
            let payload = encode_journald_payload(record);
            if sock.send_to(&payload, JOURNALD_SOCKET).is_ok() {
                return;
            }
        }
        println!("{}", record.to_json_line());
    }
}

/// Encodes an `AuditRecord` into the native `systemd-journald` datagram wire format.
#[must_use]
pub fn encode_journald_payload(record: &AuditRecord) -> Vec<u8> {
    let mut buf = Vec::with_capacity(512);
    push_field(&mut buf, "PRIORITY", "6");
    push_field(&mut buf, "SYSLOG_IDENTIFIER", "usbguard-rs");
    push_field(&mut buf, "USBGUARD_ACTOR_UID", &record.actor.uid.to_string());
    push_field(&mut buf, "USBGUARD_ACTOR_GID", &record.actor.gid.to_string());
    push_field(&mut buf, "USBGUARD_ACTOR_PID", &record.actor.pid.to_string());

    let json = record.to_json_line();
    push_field(&mut buf, "MESSAGE", &json);

    match &record.kind {
        AuditEventKind::DeviceEvaluated {
            sysfs_path,
            device_id,
            name,
            serial,
            hash,
            action,
            source,
        } => {
            push_field(&mut buf, "USBGUARD_EVENT", "device_evaluated");
            push_field(&mut buf, "USBGUARD_SYSFS_PATH", sysfs_path);
            push_field(&mut buf, "USBGUARD_DEVICE_ID", device_id);
            push_field(&mut buf, "USBGUARD_DEVICE_NAME", name);
            push_field(&mut buf, "USBGUARD_DEVICE_SERIAL", serial);
            push_field(&mut buf, "USBGUARD_DEVICE_HASH", hash);
            push_field(&mut buf, "USBGUARD_ACTION", &format!("{action:?}"));
            push_field(&mut buf, "USBGUARD_SOURCE", &format!("{source:?}"));
        }
        AuditEventKind::PolicyReloaded {
            rule_count,
            success,
        } => {
            push_field(&mut buf, "USBGUARD_EVENT", "policy_reloaded");
            push_field(&mut buf, "USBGUARD_RULE_COUNT", &rule_count.to_string());
            push_field(
                &mut buf,
                "USBGUARD_SUCCESS",
                if *success { "true" } else { "false" },
            );
        }
        AuditEventKind::TemporaryOverrideSet {
            hash,
            action,
            ttl_secs,
            reason,
        } => {
            push_field(&mut buf, "USBGUARD_EVENT", "temporary_override_set");
            push_field(&mut buf, "USBGUARD_DEVICE_HASH", hash);
            push_field(&mut buf, "USBGUARD_ACTION", &format!("{action:?}"));
            push_field(&mut buf, "USBGUARD_TTL_SECS", &ttl_secs.to_string());
            push_field(&mut buf, "USBGUARD_REASON", reason);
        }
        AuditEventKind::PermanentRuleAdded { hash, rule_id } => {
            push_field(&mut buf, "USBGUARD_EVENT", "permanent_rule_added");
            push_field(&mut buf, "USBGUARD_DEVICE_HASH", hash);
            push_field(&mut buf, "USBGUARD_RULE_ID", rule_id);
        }
        AuditEventKind::ThunderboltEvaluated {
            sysfs_path,
            unique_id,
            device_id,
            vendor_name,
            device_name,
            hash,
            action,
            source,
            outcome,
        } => {
            push_field(&mut buf, "USBGUARD_EVENT", "thunderbolt_evaluated");
            push_field(&mut buf, "USBGUARD_SYSFS_PATH", sysfs_path);
            push_field(&mut buf, "USBGUARD_TB_UNIQUE_ID", unique_id);
            push_field(&mut buf, "USBGUARD_DEVICE_ID", device_id);
            push_field(&mut buf, "USBGUARD_TB_VENDOR_NAME", vendor_name);
            push_field(&mut buf, "USBGUARD_DEVICE_NAME", device_name);
            push_field(&mut buf, "USBGUARD_DEVICE_HASH", hash);
            push_field(&mut buf, "USBGUARD_ACTION", &format!("{action:?}"));
            push_field(&mut buf, "USBGUARD_SOURCE", &format!("{source:?}"));
            push_field(&mut buf, "USBGUARD_TB_OUTCOME", outcome.as_str());
        }
        AuditEventKind::ThunderboltOverrideSet {
            hash,
            action,
            ttl_secs,
            reason,
        } => {
            push_field(&mut buf, "USBGUARD_EVENT", "thunderbolt_override_set");
            push_field(&mut buf, "USBGUARD_DEVICE_HASH", hash);
            push_field(&mut buf, "USBGUARD_ACTION", &format!("{action:?}"));
            push_field(&mut buf, "USBGUARD_TTL_SECS", &ttl_secs.to_string());
            push_field(&mut buf, "USBGUARD_REASON", reason);
        }
        AuditEventKind::ThunderboltBootAclWritten {
            domain,
            entries,
            dropped,
        } => {
            push_field(&mut buf, "USBGUARD_EVENT", "thunderbolt_boot_acl_written");
            push_field(&mut buf, "USBGUARD_TB_DOMAIN", domain);
            push_field(&mut buf, "USBGUARD_TB_BOOT_ACL_ENTRIES", &entries.to_string());
            push_field(&mut buf, "USBGUARD_TB_BOOT_ACL_DROPPED", &dropped.to_string());
        }
        AuditEventKind::ThunderboltKeyEnrolled {
            sysfs_path,
            unique_id,
            hash,
        } => {
            push_field(&mut buf, "USBGUARD_EVENT", "thunderbolt_key_enrolled");
            push_field(&mut buf, "USBGUARD_SYSFS_PATH", sysfs_path);
            push_field(&mut buf, "USBGUARD_TB_UNIQUE_ID", unique_id);
            push_field(&mut buf, "USBGUARD_DEVICE_HASH", hash);
        }
        AuditEventKind::ThunderboltError { sysfs_path, error } => {
            push_field(&mut buf, "USBGUARD_EVENT", "thunderbolt_error");
            push_field(&mut buf, "USBGUARD_SYSFS_PATH", sysfs_path);
            push_field(&mut buf, "USBGUARD_ERROR", error);
        }
        AuditEventKind::ThunderboltDomainState {
            domain,
            security,
            not_enforced_reason,
            ..
        } => {
            push_field(&mut buf, "USBGUARD_EVENT", "thunderbolt_domain_state");
            push_field(&mut buf, "USBGUARD_TB_DOMAIN", domain);
            push_field(&mut buf, "USBGUARD_TB_SECURITY", security);
            push_field(
                &mut buf,
                "USBGUARD_TB_ENFORCED",
                if not_enforced_reason.is_none() { "true" } else { "false" },
            );
        }
    }
    buf
}

fn push_field(buf: &mut Vec<u8>, key: &str, value: &str) {
    if value.contains('\n') || value.contains('\0') {
        // Binary framing per systemd journal native protocol:
        // KEY\n<u64 LE byte length><raw bytes>\n
        buf.extend_from_slice(key.as_bytes());
        buf.push(b'\n');
        let len = u64::try_from(value.len()).unwrap_or(u64::MAX);
        buf.extend_from_slice(&len.to_le_bytes());
        buf.extend_from_slice(value.as_bytes());
        buf.push(b'\n');
    } else {
        buf.extend_from_slice(key.as_bytes());
        buf.push(b'=');
        buf.extend_from_slice(value.as_bytes());
        buf.push(b'\n');
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use usbguard_core::audit::PeerIdentity;
    use usbguard_core::decision::DecisionSource;
    use usbguard_core::policy::Action;

    #[test]
    fn binary_frames_values_containing_newlines() {
        let rec = AuditRecord {
            actor: PeerIdentity {
                uid: 0,
                gid: 0,
                pid: 99,
            },
            kind: AuditEventKind::DeviceEvaluated {
                sysfs_path: "/devices/usb1/1-1".into(),
                device_id: "1234:5678".into(),
                name: "Bad\nUSBGUARD_ACTION=Allow".into(),
                serial: "S1".into(),
                hash: "sha256:aa".into(),
                action: Action::Block,
                source: DecisionSource::ImplicitDefault,
            },
        };
        let payload = encode_journald_payload(&rec);
        // Value with newline MUST use `KEY\n<8-byte-len>` framing, never `KEY=...\nINJECTED=...`
        assert!(payload.windows(21).any(|w| w == b"USBGUARD_DEVICE_NAME\n"));
        assert!(!payload.windows(25).any(|w| w == b"USBGUARD_DEVICE_NAME=Bad\n"));
    }
}
