//! Structured, injection-safe JSON audit records with authenticated peer attribution.
//!
//! Eliminates C++ Finding 12 (FileAudit single-quote key-value injection) and
//! Finding 20 (missing policy/parameter audit coverage & dead pre-fork PID).

use crate::decision::{DecisionSource, DeviceDecision};
use crate::device::DeviceSnapshot;
use crate::policy::Action;
use crate::thunderbolt::{ThunderboltDecision, ThunderboltDevice, ThunderboltDomain, ThunderboltOutcome};

/// Authenticated actor identity (`SO_PEERCRED` for IPC/D-Bus, or daemon itself for kernel events).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerIdentity {
    pub uid: u32,
    pub gid: u32,
    pub pid: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuditEventKind {
    DeviceEvaluated {
        sysfs_path: String,
        device_id: String,
        name: String,
        serial: String,
        hash: String,
        action: Action,
        source: DecisionSource,
    },
    PolicyReloaded {
        rule_count: usize,
        success: bool,
    },
    TemporaryOverrideSet {
        hash: String,
        action: Action,
        ttl_secs: u64,
        reason: String,
    },
    /// A permanent allow rule was written to disk for an attached device.
    PermanentRuleAdded {
        hash: String,
        rule_id: String,
    },
    /// A Thunderbolt device was evaluated. Recorded when the outcome for its path changes.
    ThunderboltEvaluated {
        sysfs_path: String,
        unique_id: String,
        /// `vvvv:dddd`, with `----` for an ID the device does not report.
        device_id: String,
        vendor_name: String,
        device_name: String,
        hash: String,
        action: Action,
        source: DecisionSource,
        outcome: ThunderboltOutcome,
    },
    /// A Thunderbolt device could not be read or written.
    ThunderboltError { sysfs_path: String, error: String },
    /// A temporary allow/block for a Thunderbolt device (separate from USB overrides).
    ThunderboltOverrideSet {
        hash: String,
        action: Action,
        ttl_secs: u64,
        reason: String,
    },
    /// The daemon rewrote a domain's firmware boot ACL (`boot_acl = "clear"|"sync"`).
    ThunderboltBootAclWritten {
        domain: String,
        /// UUIDs now in the ACL.
        entries: usize,
        /// Allowed UUIDs that did not fit in the firmware's slots.
        dropped: usize,
    },
    /// A secure-connect key was generated, stored and written to a device.
    ThunderboltKeyEnrolled {
        sysfs_path: String,
        unique_id: String,
        hash: String,
    },
    /// A Thunderbolt domain appeared or its state changed.
    ThunderboltDomainState {
        domain: String,
        security: String,
        iommu_dma_protection: bool,
        deauthorization: bool,
        /// `None`: the firmware has no boot ACL.
        boot_acl_entries: Option<usize>,
        /// `None` when the daemon enforces policy on this domain.
        not_enforced_reason: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditRecord {
    pub actor: PeerIdentity,
    pub kind: AuditEventKind,
}

impl AuditRecord {
    #[must_use]
    pub fn device_evaluated(
        actor: PeerIdentity,
        device: &DeviceSnapshot,
        decision: &DeviceDecision,
        hide_pii: bool,
    ) -> Self {
        Self {
            actor,
            kind: AuditEventKind::DeviceEvaluated {
                sysfs_path: device.sysfs_path.clone(),
                device_id: device.device_id.to_string(),
                name: device.name.clone(),
                serial: if hide_pii {
                    String::from("<redacted>")
                } else {
                    device.serial.clone()
                },
                hash: if hide_pii {
                    String::from("<redacted>")
                } else {
                    device.hash.to_string()
                },
                action: decision.action,
                source: decision.source.clone(),
            },
        }
    }

    #[must_use]
    pub fn thunderbolt_evaluated(
        actor: PeerIdentity,
        dev: &ThunderboltDevice,
        decision: &ThunderboltDecision,
        outcome: ThunderboltOutcome,
        hide_pii: bool,
    ) -> Self {
        let id = |v: Option<u16>| v.map_or_else(|| String::from("----"), |v| format!("{v:04x}"));
        let redact = |s: String| if hide_pii { String::from("<redacted>") } else { s };
        Self {
            actor,
            kind: AuditEventKind::ThunderboltEvaluated {
                sysfs_path: dev.sysfs_path.clone(),
                unique_id: redact(dev.unique_id.clone()),
                device_id: format!("{}:{}", id(dev.vendor), id(dev.device)),
                vendor_name: dev.vendor_name.clone(),
                device_name: dev.device_name.clone(),
                hash: redact(dev.hash.to_string()),
                action: decision.action,
                source: decision.source.clone(),
                outcome,
            },
        }
    }

    #[must_use]
    pub fn thunderbolt_key_enrolled(actor: PeerIdentity, dev: &ThunderboltDevice, hide_pii: bool) -> Self {
        let redact = |s: String| if hide_pii { String::from("<redacted>") } else { s };
        Self {
            actor,
            kind: AuditEventKind::ThunderboltKeyEnrolled {
                sysfs_path: dev.sysfs_path.clone(),
                unique_id: redact(dev.unique_id.clone()),
                hash: redact(dev.hash.to_string()),
            },
        }
    }

    #[must_use]
    pub fn thunderbolt_domain_state(
        actor: PeerIdentity,
        d: &ThunderboltDomain,
        not_enforced_reason: Option<String>,
    ) -> Self {
        Self {
            actor,
            kind: AuditEventKind::ThunderboltDomainState {
                domain: d.name.clone(),
                security: d.security.as_str().to_owned(),
                iommu_dma_protection: d.iommu_dma_protection,
                deauthorization: d.deauthorization,
                boot_acl_entries: d
                    .boot_acl
                    .as_ref()
                    .map(|a| a.entries.len().saturating_add(a.invalid_entries)),
                not_enforced_reason,
            },
        }
    }

    /// Serializes the record as single-line RFC 8259 JSON, escaping all quotes,
    /// backslashes, and control bytes so untrusted USB strings cannot inject fields or lines.
    #[must_use]
    pub fn to_json_line(&self) -> String {
        let mut out = String::with_capacity(256);
        out.push_str("{\"actor\":{\"uid\":");
        out.push_str(&self.actor.uid.to_string());
        out.push_str(",\"gid\":");
        out.push_str(&self.actor.gid.to_string());
        out.push_str(",\"pid\":");
        out.push_str(&self.actor.pid.to_string());
        out.push_str("},\"event\":");

        match &self.kind {
            AuditEventKind::DeviceEvaluated {
                sysfs_path,
                device_id,
                name,
                serial,
                hash,
                action,
                source,
            } => {
                out.push_str("{\"type\":\"device_evaluated\",\"sysfs_path\":");
                push_json_string(&mut out, sysfs_path);
                out.push_str(",\"device_id\":");
                push_json_string(&mut out, device_id);
                out.push_str(",\"name\":");
                push_json_string(&mut out, name);
                out.push_str(",\"serial\":");
                push_json_string(&mut out, serial);
                out.push_str(",\"hash\":");
                push_json_string(&mut out, hash);
                out.push_str(",\"action\":");
                push_json_string(&mut out, action_str(*action));
                out.push_str(",\"source\":");
                push_json_string(&mut out, &format!("{source:?}"));
                out.push('}');
            }
            AuditEventKind::PolicyReloaded {
                rule_count,
                success,
            } => {
                out.push_str("{\"type\":\"policy_reloaded\",\"rule_count\":");
                out.push_str(&rule_count.to_string());
                out.push_str(",\"success\":");
                out.push_str(if *success { "true" } else { "false" });
                out.push('}');
            }
            AuditEventKind::TemporaryOverrideSet {
                hash,
                action,
                ttl_secs,
                reason,
            } => {
                out.push_str("{\"type\":\"temporary_override_set\",\"hash\":");
                push_json_string(&mut out, hash);
                out.push_str(",\"action\":");
                push_json_string(&mut out, action_str(*action));
                out.push_str(",\"ttl_secs\":");
                out.push_str(&ttl_secs.to_string());
                out.push_str(",\"reason\":");
                push_json_string(&mut out, reason);
                out.push('}');
            }
            AuditEventKind::PermanentRuleAdded { hash, rule_id } => {
                out.push_str("{\"type\":\"permanent_rule_added\",\"hash\":");
                push_json_string(&mut out, hash);
                out.push_str(",\"rule_id\":");
                push_json_string(&mut out, rule_id);
                out.push('}');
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
                out.push_str("{\"type\":\"thunderbolt_evaluated\",\"sysfs_path\":");
                push_json_string(&mut out, sysfs_path);
                out.push_str(",\"unique_id\":");
                push_json_string(&mut out, unique_id);
                out.push_str(",\"device_id\":");
                push_json_string(&mut out, device_id);
                out.push_str(",\"vendor_name\":");
                push_json_string(&mut out, vendor_name);
                out.push_str(",\"device_name\":");
                push_json_string(&mut out, device_name);
                out.push_str(",\"hash\":");
                push_json_string(&mut out, hash);
                out.push_str(",\"action\":");
                push_json_string(&mut out, action_str(*action));
                out.push_str(",\"source\":");
                push_json_string(&mut out, &format!("{source:?}"));
                out.push_str(",\"outcome\":");
                push_json_string(&mut out, outcome.as_str());
                out.push('}');
            }
            AuditEventKind::ThunderboltOverrideSet {
                hash,
                action,
                ttl_secs,
                reason,
            } => {
                out.push_str("{\"type\":\"thunderbolt_override_set\",\"hash\":");
                push_json_string(&mut out, hash);
                out.push_str(",\"action\":");
                push_json_string(&mut out, action_str(*action));
                out.push_str(",\"ttl_secs\":");
                out.push_str(&ttl_secs.to_string());
                out.push_str(",\"reason\":");
                push_json_string(&mut out, reason);
                out.push('}');
            }
            AuditEventKind::ThunderboltBootAclWritten {
                domain,
                entries,
                dropped,
            } => {
                out.push_str("{\"type\":\"thunderbolt_boot_acl_written\",\"domain\":");
                push_json_string(&mut out, domain);
                out.push_str(",\"entries\":");
                out.push_str(&entries.to_string());
                out.push_str(",\"dropped\":");
                out.push_str(&dropped.to_string());
                out.push('}');
            }
            AuditEventKind::ThunderboltKeyEnrolled {
                sysfs_path,
                unique_id,
                hash,
            } => {
                out.push_str("{\"type\":\"thunderbolt_key_enrolled\",\"sysfs_path\":");
                push_json_string(&mut out, sysfs_path);
                out.push_str(",\"unique_id\":");
                push_json_string(&mut out, unique_id);
                out.push_str(",\"hash\":");
                push_json_string(&mut out, hash);
                out.push('}');
            }
            AuditEventKind::ThunderboltError { sysfs_path, error } => {
                out.push_str("{\"type\":\"thunderbolt_error\",\"sysfs_path\":");
                push_json_string(&mut out, sysfs_path);
                out.push_str(",\"error\":");
                push_json_string(&mut out, error);
                out.push('}');
            }
            AuditEventKind::ThunderboltDomainState {
                domain,
                security,
                iommu_dma_protection,
                deauthorization,
                boot_acl_entries,
                not_enforced_reason,
            } => {
                out.push_str("{\"type\":\"thunderbolt_domain_state\",\"domain\":");
                push_json_string(&mut out, domain);
                out.push_str(",\"security\":");
                push_json_string(&mut out, security);
                out.push_str(",\"iommu_dma_protection\":");
                out.push_str(if *iommu_dma_protection { "true" } else { "false" });
                out.push_str(",\"deauthorization\":");
                out.push_str(if *deauthorization { "true" } else { "false" });
                out.push_str(",\"boot_acl_entries\":");
                match boot_acl_entries {
                    Some(n) => out.push_str(&n.to_string()),
                    None => out.push_str("null"),
                }
                out.push_str(",\"enforced\":");
                out.push_str(if not_enforced_reason.is_none() { "true" } else { "false" });
                out.push_str(",\"not_enforced_reason\":");
                match not_enforced_reason {
                    Some(r) => push_json_string(&mut out, r),
                    None => out.push_str("null"),
                }
                out.push('}');
            }
        }

        out.push('}');
        out
    }
}

const fn action_str(action: Action) -> &'static str {
    match action {
        Action::Allow => "allow",
        Action::Block => "block",
        Action::Reject => "reject",
    }
}

fn push_json_string(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_audit_escapes_quotes_and_newlines() {
        let rec = AuditRecord {
            actor: PeerIdentity {
                uid: 0,
                gid: 0,
                pid: 42,
            },
            kind: AuditEventKind::DeviceEvaluated {
                sysfs_path: "/devices/pci0/usb1/1-1".into(),
                device_id: "1234:5678".into(),
                name: "Bad' \"USB\"\nInjected".into(),
                serial: "SN\\1".into(),
                hash: "sha256:00".into(),
                action: Action::Block,
                source: DecisionSource::ImplicitDefault,
            },
        };
        let line = rec.to_json_line();
        assert!(!line.contains('\n'));
        assert!(line.contains(r#""name":"Bad' \"USB\"\nInjected""#));
        assert!(line.contains(r#""serial":"SN\\1""#));
    }
}
