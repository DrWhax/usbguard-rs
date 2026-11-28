//! Pure, deterministic policy evaluation returning device and per-interface decisions.

use crate::device::DeviceSnapshot;
use crate::policy::{Action, Policy, PresentAction};

/// Source of a decision (used for deterministic `explain` traces and audit logs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecisionSource {
    TemporaryOverride { reason: String },
    MatchedRule { rule_id: String },
    ImplicitDefault,
    PresentPolicy,
}

/// Per-interface authorization instruction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfaceDecision {
    pub interface_number: u8,
    pub authorized: bool,
}

/// Complete authorization decision for a USB device and each of its interfaces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceDecision {
    pub action: Action,
    pub source: DecisionSource,
    pub interface_decisions: Vec<InterfaceDecision>,
}

impl DeviceDecision {
    #[must_use]
    fn collapsed(mut self) -> Self {
        self.interface_decisions = collapse_by_interface_number(self.interface_decisions);
        self
    }

    /// Returns whether interface `interface_number` may be authorized.
    ///
    /// Fails closed: `false` when no decision exists for that number, or when ANY
    /// decision entry for that number denies it.
    #[must_use]
    pub fn interface_authorized(&self, interface_number: u8) -> bool {
        let mut found = false;
        for d in &self.interface_decisions {
            if d.interface_number == interface_number {
                if !d.authorized {
                    return false;
                }
                found = true;
            }
        }
        found
    }
}

/// Collapses per-descriptor decisions into exactly one decision per `bInterfaceNumber`.
///
/// A device can list several descriptors with the same interface number (alternate
/// settings, or multiple configurations). The kernel binds drivers on whichever
/// altsetting is current, which need not be the first one listed, so an interface
/// is authorized only if EVERY descriptor sharing its number is authorized.
fn collapse_by_interface_number(decisions: Vec<InterfaceDecision>) -> Vec<InterfaceDecision> {
    let mut out: Vec<InterfaceDecision> = Vec::with_capacity(decisions.len());
    for d in decisions {
        if let Some(existing) = out
            .iter_mut()
            .find(|e| e.interface_number == d.interface_number)
        {
            existing.authorized = existing.authorized && d.authorized;
        } else {
            out.push(d);
        }
    }
    out
}

/// Read-only view of an active, unexpired in-memory temporary override.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveOverride {
    pub action: Action,
    pub reason: String,
}

/// Evaluates policy for a runtime-inserted (or reconciled) device.
///
/// Pure function: no I/O, no locks, no hidden counters, no wall-clock calls.
#[must_use]
pub fn decide(
    policy: &Policy,
    device: &DeviceSnapshot,
    temp_override: Option<&ActiveOverride>,
) -> DeviceDecision {
    if let Some(ov) = temp_override {
        let allow = ov.action == Action::Allow;
        return DeviceDecision {
            action: ov.action,
            source: DecisionSource::TemporaryOverride {
                reason: ov.reason.clone(),
            },
            interface_decisions: device
                .interfaces
                .iter()
                .map(|i| InterfaceDecision {
                    interface_number: i.interface_number,
                    authorized: allow,
                })
                .collect(),
        }
        .collapsed();
    }

    for rule in &policy.rules {
        if rule.matches(device) {
            let interface_decisions = device
                .interfaces
                .iter()
                .map(|iface| {
                    let authorized = match rule.action {
                        Action::Allow => match &rule.allow_interfaces {
                            Some(allowed) => allowed.iter().any(|p| p.matches(iface.class)),
                            None => true,
                        },
                        Action::Block | Action::Reject => false,
                    };
                    InterfaceDecision {
                        interface_number: iface.interface_number,
                        authorized,
                    }
                })
                .collect();

            return DeviceDecision {
                action: rule.action,
                source: DecisionSource::MatchedRule {
                    rule_id: rule.id.clone(),
                },
                interface_decisions,
            }
            .collapsed();
        }
    }

    let allow = policy.defaults.implicit_action == Action::Allow;
    DeviceDecision {
        action: policy.defaults.implicit_action,
        source: DecisionSource::ImplicitDefault,
        interface_decisions: device
            .interfaces
            .iter()
            .map(|i| InterfaceDecision {
                interface_number: i.interface_number,
                authorized: allow,
            })
            .collect(),
    }
    .collapsed()
}

/// Evaluates startup policy for a device already attached during initial enumeration.
#[must_use]
pub fn decide_present(policy: &Policy, device: &DeviceSnapshot) -> DeviceDecision {
    let mode = if device.is_controller {
        policy.defaults.present_controller_action
    } else {
        policy.defaults.present_device_action
    };

    let decision = match mode {
        PresentAction::ApplyPolicy => return decide(policy, device, None),
        PresentAction::Keep => DeviceDecision {
            action: if device.authorized {
                Action::Allow
            } else {
                Action::Block
            },
            source: DecisionSource::PresentPolicy,
            interface_decisions: device
                .interfaces
                .iter()
                .map(|i| InterfaceDecision {
                    interface_number: i.interface_number,
                    authorized: i.authorized,
                })
                .collect(),
        },
        PresentAction::Block => DeviceDecision {
            action: Action::Block,
            source: DecisionSource::PresentPolicy,
            interface_decisions: device
                .interfaces
                .iter()
                .map(|i| InterfaceDecision {
                    interface_number: i.interface_number,
                    authorized: false,
                })
                .collect(),
        },
        PresentAction::Reject => DeviceDecision {
            action: Action::Reject,
            source: DecisionSource::PresentPolicy,
            interface_decisions: device
                .interfaces
                .iter()
                .map(|i| InterfaceDecision {
                    interface_number: i.interface_number,
                    authorized: false,
                })
                .collect(),
        },
    };
    decision.collapsed()
}
