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
        };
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
            };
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
}

/// Evaluates startup policy for a device already attached during initial enumeration.
#[must_use]
pub fn decide_present(policy: &Policy, device: &DeviceSnapshot) -> DeviceDecision {
    let mode = if device.is_controller {
        policy.defaults.present_controller_action
    } else {
        policy.defaults.present_device_action
    };

    match mode {
        PresentAction::ApplyPolicy => decide(policy, device, None),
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
    }
}
