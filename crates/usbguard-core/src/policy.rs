//! Strict, declarative, fail-closed policy model with exact bipartite and subset interface matching.

use crate::device::{ConnectType, DeviceSnapshot};
use crate::hash::DeviceHash;
use crate::usb::{DeviceIdPattern, InterfacePattern, UsbInterfaceClass};

/// Policy decision target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Allow,
    Block,
    Reject,
}

/// Controller `authorized_default` policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControllerAuthorizedDefault {
    None,
    Internal,
    Keep,
}

/// Controller `interface_authorized_default` policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InterfaceAuthorizedDefault {
    None,
    All,
}

/// Policy for devices already present when the daemon starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PresentAction {
    ApplyPolicy,
    Keep,
    Block,
    Reject,
}

/// Top-level policy defaults.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyDefaults {
    pub controller_authorized_default: ControllerAuthorizedDefault,
    pub interface_authorized_default: InterfaceAuthorizedDefault,
    pub implicit_action: Action,
    pub present_device_action: PresentAction,
    pub present_controller_action: PresentAction,
}

impl Default for PolicyDefaults {
    fn default() -> Self {
        Self {
            controller_authorized_default: ControllerAuthorizedDefault::None,
            interface_authorized_default: InterfaceAuthorizedDefault::None,
            implicit_action: Action::Block,
            present_device_action: PresentAction::ApplyPolicy,
            present_controller_action: PresentAction::Keep,
        }
    }
}

/// Unambiguous interface matching modes (no fail-open defaults).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InterfaceMatcher {
    /// Strict 1-to-1 bijection between `patterns` and the device's interfaces
    /// (computed via maximum bipartite matching). Eliminates C++ Finding 01.
    Exact(Vec<InterfacePattern>),
    /// Every interface on the device (must be non-empty!) matches at least one
    /// pattern in `patterns`. Eliminates vacuous 0-interface bypasses.
    Subset(Vec<InterfacePattern>),
    /// Matches if ANY interface on the device matches any pattern (for block/reject rules).
    ContainsAny(Vec<InterfacePattern>),
}

impl InterfaceMatcher {
    #[must_use]
    pub fn matches(&self, device_interfaces: &[UsbInterfaceClass]) -> bool {
        match self {
            Self::Exact(patterns) => bipartite_exact_match(patterns, device_interfaces),
            Self::Subset(patterns) => {
                if device_interfaces.is_empty() || patterns.is_empty() {
                    return false;
                }
                device_interfaces
                    .iter()
                    .all(|iface| patterns.iter().any(|p| p.matches(*iface)))
            }
            Self::ContainsAny(patterns) => device_interfaces
                .iter()
                .any(|iface| patterns.iter().any(|p| p.matches(*iface))),
        }
    }
}

/// Computes whether a 1-to-1 bijection exists between `patterns` and `targets`
/// using augmenting-path maximum bipartite matching (Kuhn's algorithm).
///
/// Guarantees that duplicate patterns or overlapping wildcards (e.g. `{01:02:00, 01:02:00}`
/// or `{03:*:*, 03:01:02}`) can NEVER leave an extra device interface unchecked.
#[must_use]
pub fn bipartite_exact_match(
    patterns: &[InterfacePattern],
    targets: &[UsbInterfaceClass],
) -> bool {
    let n = patterns.len();
    if n != targets.len() {
        return false;
    }
    if n == 0 {
        return true;
    }

    // `match_target[t] = Some(p)` means target `t` is currently matched to pattern `p`.
    let mut match_target: Vec<Option<usize>> = vec![None; n];

    fn try_match(
        p_idx: usize,
        patterns: &[InterfacePattern],
        targets: &[UsbInterfaceClass],
        visited: &mut [bool],
        match_target: &mut [Option<usize>],
    ) -> bool {
        let Some(&pattern) = patterns.get(p_idx) else {
            return false;
        };

        for (t_idx, &target) in targets.iter().enumerate() {
            if visited.get(t_idx).copied().unwrap_or(true) || !pattern.matches(target) {
                continue;
            }
            if let Some(v) = visited.get_mut(t_idx) {
                *v = true;
            }
            let current = match_target.get(t_idx).copied().flatten();
            let can_assign = match current {
                None => true,
                Some(prev_p) => try_match(prev_p, patterns, targets, visited, match_target),
            };
            if can_assign {
                if let Some(slot) = match_target.get_mut(t_idx) {
                    *slot = Some(p_idx);
                }
                return true;
            }
        }
        false
    }

    for p_idx in 0..n {
        let mut visited = vec![false; n];
        if !try_match(p_idx, patterns, targets, &mut visited, &mut match_target) {
            return false;
        }
    }

    true
}

/// A single declarative, stateless policy rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyRule {
    pub id: String,
    pub action: Action,
    pub device_id: Option<DeviceIdPattern>,
    pub name: Option<String>,
    pub serial: Option<String>,
    pub hash: Option<DeviceHash>,
    pub parent_hash: Option<DeviceHash>,
    pub via_port: Option<String>,
    pub connect_type: Option<ConnectType>,
    pub interfaces: Option<InterfaceMatcher>,
    /// Optional per-interface allowlist applied when `action == Action::Allow`:
    /// only interfaces matching at least one pattern here are authorized in sysfs.
    pub allow_interfaces: Option<Vec<InterfacePattern>>,
}

impl PolicyRule {
    /// Constructs a strict `Action::Allow` rule from a live `DeviceSnapshot`
    /// with exact 1-to-1 interface matching and optional hash/port pinning.
    #[must_use]
    pub fn from_device_allow(
        device: &DeviceSnapshot,
        id: String,
        include_port: bool,
        include_hash: bool,
    ) -> Self {
        let patterns: Vec<InterfacePattern> = device
            .interface_classes()
            .into_iter()
            .map(|c| InterfacePattern {
                class: c.class,
                subclass: Some(c.subclass),
                protocol: Some(c.protocol),
            })
            .collect();
        Self {
            id,
            action: Action::Allow,
            device_id: DeviceIdPattern::new(
                Some(device.device_id.vendor),
                Some(device.device_id.product),
            )
            .ok(),
            name: if device.name.is_empty() {
                None
            } else {
                Some(device.name.clone())
            },
            serial: if device.serial.is_empty() {
                None
            } else {
                Some(device.serial.clone())
            },
            hash: if include_hash { Some(device.hash) } else { None },
            parent_hash: Some(device.parent_hash),
            via_port: if include_port {
                Some(device.port.clone())
            } else {
                None
            },
            connect_type: None,
            interfaces: if patterns.is_empty() {
                None
            } else {
                Some(InterfaceMatcher::Exact(patterns))
            },
            allow_interfaces: None,
        }
    }

    #[must_use]
    pub fn matches(&self, device: &DeviceSnapshot) -> bool {
        if let Some(id_pat) = self.device_id
            && !id_pat.matches(device.device_id)
        {
            return false;
        }
        if let Some(ref name) = self.name
            && name != &device.name
        {
            return false;
        }
        if let Some(ref serial) = self.serial
            && serial != &device.serial
        {
            return false;
        }
        if let Some(hash) = self.hash
            && hash != device.hash
        {
            return false;
        }
        if let Some(parent_hash) = self.parent_hash
            && parent_hash != device.parent_hash
        {
            return false;
        }
        if let Some(ref port) = self.via_port
            && port != &device.port
        {
            return false;
        }
        if let Some(ref ct) = self.connect_type
            && ct != &device.connect_type
        {
            return false;
        }
        if let Some(ref matcher) = self.interfaces {
            let classes = device.interface_classes();
            if !matcher.matches(&classes) {
                return false;
            }
        }
        true
    }
}

/// Validated, immutable policy ruleset.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Policy {
    pub defaults: PolicyDefaults,
    pub rules: Vec<PolicyRule>,
    /// `[thunderbolt]` and `[[thunderbolt_rules]]`.
    pub thunderbolt: crate::thunderbolt::ThunderboltPolicy,
}

/// Lint warnings surfaced by `usbguard-cli validate`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyWarning {
    /// An `allow` rule admits HID interfaces without pinning the device hash.
    /// Pinning the hash stops casual substitution, but it does NOT cover the HID
    /// report descriptor: a deliberate clone of the device's USB descriptors,
    /// strings and serial still matches. Use the HID-BPF guard for that.
    HidRuleWithoutHash { rule_id: String },
    EmptyRuleId { index: usize },
    /// `controller_authorized_default = "keep"` leaves the kernel default in place, so
    /// new devices are authorized (and drivers bind) before the daemon reconciles them.
    ControllerDefaultKeep,
    /// A Thunderbolt `allow` rule does not pin `unique_id`, so it allows every
    /// device of that model (or every device at all).
    ThunderboltAllowWithoutUniqueId { rule_id: String },
    /// A Thunderbolt `allow` rule uses `key = "none"`: on a `secure` domain the
    /// device is authorized without the key challenge.
    ThunderboltAllowWithoutKey { rule_id: String },
    /// `boot_acl = "sync"`: the firmware authorizes the listed devices before the
    /// OS runs, by UUID only, without a key challenge.
    ThunderboltBootAclSync,
}

impl Policy {
    /// Checks for risky configurations (hash-less HID allow rules, controller
    /// defaults that let the kernel authorize devices before the daemon runs).
    #[must_use]
    pub fn lint(&self) -> Vec<PolicyWarning> {
        let mut warnings = Vec::new();
        if self.defaults.controller_authorized_default == ControllerAuthorizedDefault::Keep {
            warnings.push(PolicyWarning::ControllerDefaultKeep);
        }
        if self.thunderbolt.defaults.boot_acl == crate::thunderbolt::BootAclMode::Sync {
            warnings.push(PolicyWarning::ThunderboltBootAclSync);
        }
        for rule in &self.thunderbolt.rules {
            if rule.action == Action::Allow {
                if rule.unique_id.is_none() {
                    warnings.push(PolicyWarning::ThunderboltAllowWithoutUniqueId {
                        rule_id: rule.id.clone(),
                    });
                }
                if rule.key == crate::thunderbolt::KeyMode::None {
                    warnings.push(PolicyWarning::ThunderboltAllowWithoutKey {
                        rule_id: rule.id.clone(),
                    });
                }
            }
        }
        for (index, rule) in self.rules.iter().enumerate() {
            if rule.id.trim().is_empty() {
                warnings.push(PolicyWarning::EmptyRuleId { index });
            }
            if rule.action == Action::Allow && rule.hash.is_none() {
                let permits_hid = match &rule.interfaces {
                    None => true,
                    Some(InterfaceMatcher::Exact(ps) | InterfaceMatcher::Subset(ps)) => {
                        ps.iter().any(|p| p.class == 0x03)
                    }
                    Some(InterfaceMatcher::ContainsAny(_)) => true,
                };
                if permits_hid {
                    warnings.push(PolicyWarning::HidRuleWithoutHash {
                        rule_id: rule.id.clone(),
                    });
                }
            }
        }
        warnings
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn exact_match_blocks_finding_01_duplicate_interface_bypass() {
        // Audio headset rule: 01:01:00 + 2x 01:02:00
        let rule_matcher = InterfaceMatcher::Exact(vec![
            InterfacePattern::parse("01:01:00").unwrap(),
            InterfacePattern::parse("01:02:00").unwrap(),
            InterfacePattern::parse("01:02:00").unwrap(),
        ]);

        // Legitimate headset matches
        let legit = vec![
            UsbInterfaceClass::new(0x01, 0x01, 0x00),
            UsbInterfaceClass::new(0x01, 0x02, 0x00),
            UsbInterfaceClass::new(0x01, 0x02, 0x00),
        ];
        assert!(rule_matcher.matches(&legit));

        // BadUSB replacing second 01:02:00 with HID Keyboard (03:01:01) MUST NOT match!
        let badusb = vec![
            UsbInterfaceClass::new(0x01, 0x01, 0x00),
            UsbInterfaceClass::new(0x01, 0x02, 0x00),
            UsbInterfaceClass::new(0x03, 0x01, 0x01),
        ];
        assert!(!rule_matcher.matches(&badusb));
    }

    #[test]
    fn exact_match_blocks_finding_01_overlapping_wildcard_bypass() {
        let rule_matcher = InterfaceMatcher::Exact(vec![
            InterfacePattern::parse("01:*:*").unwrap(),
            InterfacePattern::parse("01:01:00").unwrap(),
        ]);

        let badusb = vec![
            UsbInterfaceClass::new(0x01, 0x01, 0x00),
            UsbInterfaceClass::new(0x08, 0x06, 0x50), // Mass storage sneaked in
        ];
        assert!(!rule_matcher.matches(&badusb));
    }

    #[test]
    fn subset_match_rejects_empty_device_interfaces() {
        let matcher =
            InterfaceMatcher::Subset(vec![InterfacePattern::parse("08:06:50").unwrap()]);
        assert!(!matcher.matches(&[]));
    }
}
