//! Thunderbolt / USB4 domain and device snapshots read from `/sys/bus/thunderbolt`.
//!
//! Every attribute a Thunderbolt device reports about itself (`unique_id`, `vendor`,
//! `device`, `vendor_name`, `device_name`) is attacker-controlled. Parsing is strict:
//! names are bounded, IDs and UUIDs are validated, and host routers (route `0`) are
//! never turned into device snapshots.

use std::fmt;

use crate::decision::DecisionSource;
use crate::hash::{DeviceHash, compute_thunderbolt_hash};
use crate::policy::{Action, PresentAction};

/// Upper bound for `vendor_name` / `device_name` in bytes.
pub const MAX_TB_NAME_BYTES: usize = 256;

/// Domain security level (`/sys/bus/thunderbolt/devices/domainN/security`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecurityLevel {
    /// The firmware creates PCIe tunnels for every device.
    None,
    /// The OS approves PCIe tunnels (`authorized = 1`).
    User,
    /// Like `User`, plus key challenge-response (`authorized = 2`).
    Secure,
    /// Only DisplayPort tunnels.
    DpOnly,
    /// Only DisplayPort and the dock's own USB controller.
    UsbOnly,
    /// USB4: no PCIe tunnels at all.
    NoPcie,
    /// A value this version does not know.
    Unknown,
}

impl SecurityLevel {
    #[must_use]
    pub fn parse(raw: &str) -> Self {
        match raw.trim() {
            "none" => Self::None,
            "user" => Self::User,
            "secure" => Self::Secure,
            "dponly" => Self::DpOnly,
            "usbonly" => Self::UsbOnly,
            "nopcie" => Self::NoPcie,
            _ => Self::Unknown,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::User => "user",
            Self::Secure => "secure",
            Self::DpOnly => "dponly",
            Self::UsbOnly => "usbonly",
            Self::NoPcie => "nopcie",
            Self::Unknown => "unknown",
        }
    }

    /// `true` when the OS decides whether a device gets PCIe tunnels.
    #[must_use]
    pub const fn os_authorizes(self) -> bool {
        matches!(self, Self::User | Self::Secure)
    }

    /// `true` when this level can create PCIe tunnels at all.
    /// `Unknown` counts as PCIe-capable (fail closed for warnings).
    #[must_use]
    pub const fn allows_pcie(self) -> bool {
        !matches!(self, Self::DpOnly | Self::UsbOnly | Self::NoPcie)
    }

    /// Why devices on this domain cannot be enforced, or `None` when they can.
    #[must_use]
    pub const fn not_enforceable_reason(self) -> Option<&'static str> {
        match self {
            Self::User | Self::Secure => None,
            Self::None => Some("the firmware authorizes every device"),
            Self::DpOnly | Self::UsbOnly | Self::NoPcie => Some("no PCIe tunnels at this level"),
            Self::Unknown => Some("unknown security level"),
        }
    }
}

impl fmt::Display for SecurityLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ThunderboltParseError {
    InvalidName(String),
    /// Route `0`: the host router, which is never a policy target.
    HostRouter,
    InvalidUuid,
    InvalidId(&'static str),
    InvalidAuthorized(String),
    NameTooLong(&'static str),
}

impl fmt::Display for ThunderboltParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidName(n) => write!(f, "invalid thunderbolt device name {n:?}"),
            Self::HostRouter => f.write_str("host router is not a device"),
            Self::InvalidUuid => f.write_str("invalid unique_id"),
            Self::InvalidId(which) => write!(f, "invalid {which}"),
            Self::InvalidAuthorized(v) => write!(f, "invalid authorized value {v:?}"),
            Self::NameTooLong(which) => write!(f, "{which} longer than {MAX_TB_NAME_BYTES} bytes"),
        }
    }
}

impl std::error::Error for ThunderboltParseError {}

/// Parses `domainN`.
#[must_use]
pub fn parse_domain_name(name: &str) -> Option<u32> {
    parse_decimal_u32(name.strip_prefix("domain")?)
}

/// Parses a router name `N-R` (domain `N` decimal, route `R` lowercase hex).
#[must_use]
pub fn parse_device_name(name: &str) -> Option<(u32, u64)> {
    let (domain, route) = name.split_once('-')?;
    let domain = parse_decimal_u32(domain)?;
    if route.is_empty()
        || route.len() > 16
        || !route.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    let route = u64::from_str_radix(route, 16).ok()?;
    Some((domain, route))
}

fn parse_decimal_u32(s: &str) -> Option<u32> {
    if s.is_empty() || s.len() > 10 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// Validates a UUID (`8-4-4-4-12` hex) and returns it in lowercase.
#[must_use]
pub fn normalize_uuid(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.len() != 36 {
        return None;
    }
    for (i, b) in s.bytes().enumerate() {
        let ok = if matches!(i, 8 | 13 | 18 | 23) {
            b == b'-'
        } else {
            b.is_ascii_hexdigit()
        };
        if !ok {
            return None;
        }
    }
    Some(s.to_ascii_lowercase())
}

/// Parses a sysfs `%#x` ID (`0x8086`, or `0` for zero).
fn parse_hex_id(raw: &str) -> Option<u16> {
    let s = raw.trim();
    let digits = s
        .strip_prefix("0x")
        .or_else(|| s.strip_prefix("0X"))
        .unwrap_or(s);
    if digits.is_empty() || digits.len() > 4 || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u16::from_str_radix(digits, 16).ok()
}

/// Firmware boot ACL (`domainN/boot_acl`): UUIDs the firmware authorizes before the OS runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootAcl {
    pub slots: usize,
    /// Valid, lowercase UUIDs in use.
    pub entries: Vec<String>,
    /// Non-empty slots that are not valid UUIDs.
    pub invalid_entries: usize,
}

impl BootAcl {
    #[must_use]
    pub fn parse(raw: &str) -> Self {
        let raw = raw.trim();
        let mut entries = Vec::new();
        let mut invalid_entries = 0usize;
        let mut slots = 0usize;
        if !raw.is_empty() {
            for slot in raw.split(',') {
                slots = slots.saturating_add(1);
                let slot = slot.trim();
                if slot.is_empty() {
                    continue;
                }
                match normalize_uuid(slot) {
                    Some(u) => entries.push(u),
                    None => invalid_entries = invalid_entries.saturating_add(1),
                }
            }
        }
        Self {
            slots,
            entries,
            invalid_entries,
        }
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty() && self.invalid_entries == 0
    }

    /// Whether the ACL already holds exactly the UUIDs in `entries` (order and
    /// empty slots ignored; the firmware treats the slots as a set).
    #[must_use]
    pub fn holds_exactly(&self, entries: &[String]) -> bool {
        if self.invalid_entries != 0 {
            return false;
        }
        let mut want: Vec<&str> = entries.iter().map(String::as_str).filter(|e| !e.is_empty()).collect();
        let mut have: Vec<&str> = self.entries.iter().map(String::as_str).collect();
        want.sort_unstable();
        have.sort_unstable();
        want == have
    }
}

/// Raw domain attributes. `None` means the attribute does not exist.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawThunderboltDomain {
    pub sysfs_path: String,
    pub name: String,
    pub security: String,
    pub iommu_dma_protection: Option<String>,
    pub deauthorization: Option<String>,
    pub boot_acl: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThunderboltDomain {
    pub sysfs_path: String,
    pub name: String,
    pub index: u32,
    pub security: SecurityLevel,
    pub iommu_dma_protection: bool,
    /// Writing `authorized = 0` tears down PCIe tunnels.
    pub deauthorization: bool,
    /// `None`: the firmware has no boot ACL.
    pub boot_acl: Option<BootAcl>,
}

impl ThunderboltDomain {
    pub fn from_raw(raw: RawThunderboltDomain) -> Result<Self, ThunderboltParseError> {
        let index =
            parse_domain_name(&raw.name).ok_or_else(|| ThunderboltParseError::InvalidName(raw.name.clone()))?;
        Ok(Self {
            index,
            security: SecurityLevel::parse(&raw.security),
            iommu_dma_protection: raw.iommu_dma_protection.as_deref().map(str::trim) == Some("1"),
            deauthorization: raw.deauthorization.as_deref().map(str::trim) == Some("1"),
            boot_acl: raw.boot_acl.as_deref().map(BootAcl::parse),
            sysfs_path: raw.sysfs_path,
            name: raw.name,
        })
    }
}

/// Device `authorized` attribute.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Authorized {
    /// `0`: no PCIe tunnels.
    No,
    /// `1`: authorized without a key challenge.
    Yes,
    /// `2`: authorized after a successful key challenge.
    WithKey,
}

impl Authorized {
    pub fn parse(raw: &str) -> Result<Self, ThunderboltParseError> {
        match raw.trim() {
            "0" => Ok(Self::No),
            "1" => Ok(Self::Yes),
            "2" => Ok(Self::WithKey),
            other => Err(ThunderboltParseError::InvalidAuthorized(other.chars().take(16).collect())),
        }
    }

    #[must_use]
    pub const fn is_authorized(self) -> bool {
        !matches!(self, Self::No)
    }

    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::No => 0,
            Self::Yes => 1,
            Self::WithKey => 2,
        }
    }
}

/// Raw device attributes. `None` means the attribute does not exist (the kernel hides
/// `vendor`, `device` and the names when they are unset).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawThunderboltDevice {
    pub sysfs_path: String,
    pub name: String,
    pub authorized: String,
    pub unique_id: String,
    pub vendor: Option<String>,
    pub device: Option<String>,
    pub vendor_name: Option<String>,
    pub device_name: Option<String>,
    pub generation: Option<String>,
    pub boot: Option<String>,
    /// The `key` attribute exists (the device supports secure connect).
    /// The key itself is never read.
    pub key_attr_present: bool,
}

/// Validated snapshot of a Thunderbolt device (never a host router).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThunderboltDevice {
    pub sysfs_path: String,
    pub name: String,
    pub domain: u32,
    pub route: u64,
    pub authorized: Authorized,
    pub unique_id: String,
    pub vendor: Option<u16>,
    pub device: Option<u16>,
    pub vendor_name: String,
    pub device_name: String,
    pub generation: Option<u8>,
    /// The firmware authorized the device at boot and it stayed connected.
    pub boot: bool,
    pub key_supported: bool,
    pub hash: DeviceHash,
}

impl ThunderboltDevice {
    pub fn from_raw(raw: RawThunderboltDevice) -> Result<Self, ThunderboltParseError> {
        let (domain, route) =
            parse_device_name(&raw.name).ok_or_else(|| ThunderboltParseError::InvalidName(raw.name.clone()))?;
        if route == 0 {
            return Err(ThunderboltParseError::HostRouter);
        }
        let authorized = Authorized::parse(&raw.authorized)?;
        let unique_id = normalize_uuid(&raw.unique_id).ok_or(ThunderboltParseError::InvalidUuid)?;
        let vendor = match raw.vendor.as_deref() {
            None => None,
            Some(v) => Some(parse_hex_id(v).ok_or(ThunderboltParseError::InvalidId("vendor"))?),
        };
        let device = match raw.device.as_deref() {
            None => None,
            Some(v) => Some(parse_hex_id(v).ok_or(ThunderboltParseError::InvalidId("device"))?),
        };
        let vendor_name = bounded_name(raw.vendor_name, "vendor_name")?;
        let device_name = bounded_name(raw.device_name, "device_name")?;
        let generation = raw.generation.as_deref().and_then(|g| g.trim().parse::<u8>().ok());
        let boot = raw.boot.as_deref().map(str::trim) == Some("1");
        let hash = compute_thunderbolt_hash(vendor, device, &vendor_name, &device_name, &unique_id);
        Ok(Self {
            sysfs_path: raw.sysfs_path,
            name: raw.name,
            domain,
            route,
            authorized,
            unique_id,
            vendor,
            device,
            vendor_name,
            device_name,
            generation,
            boot,
            key_supported: raw.key_attr_present,
            hash,
        })
    }

    /// Hops from the host router (1 for a directly connected device).
    #[must_use]
    pub fn depth(&self) -> u32 {
        route_depth(self.route)
    }
}

/// Number of hops encoded in a route string (one byte per hop).
#[must_use]
pub const fn route_depth(route: u64) -> u32 {
    let bits = 64u32.saturating_sub(route.leading_zeros());
    bits.div_ceil(8)
}

fn bounded_name(v: Option<String>, which: &'static str) -> Result<String, ThunderboltParseError> {
    let s = v.unwrap_or_default();
    if s.len() > MAX_TB_NAME_BYTES {
        return Err(ThunderboltParseError::NameTooLong(which));
    }
    Ok(s)
}

/// State of `boltd`, which writes the same `authorized` attributes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BoltStatus {
    pub running: bool,
    pub unit_installed: bool,
    pub unit_masked: bool,
}

/// Host configuration problems that weaken Thunderbolt protection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ThunderboltHostWarning {
    SecurityNone { domain: String },
    SecurityUnknown { domain: String },
    NoIommuDmaProtection { domain: String },
    BootAclNotEmpty { domain: String, uuids: Vec<String>, invalid_entries: usize },
    BoltdRunning,
    BoltUnitNotMasked,
}

impl fmt::Display for ThunderboltHostWarning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SecurityNone { domain } => write!(
                f,
                "{domain}: security level is none: the firmware gives every Thunderbolt device PCIe access, \
and usbguard-rs cannot enforce Thunderbolt policy. If the firmware setup offers it, set Thunderbolt \
security to \"User Authorization\"; otherwise only the IOMMU (iommu_dma_protection) protects against \
Thunderbolt devices."
            ),
            Self::SecurityUnknown { domain } => {
                write!(f, "{domain}: unknown security level: Thunderbolt devices are not enforced")
            }
            Self::NoIommuDmaProtection { domain } => write!(
                f,
                "{domain}: iommu_dma_protection is 0: Thunderbolt devices can DMA into all memory. \
Enable the IOMMU (intel_iommu=on / amd_iommu=on) and kernel DMA protection in the firmware."
            ),
            Self::BootAclNotEmpty {
                domain,
                uuids,
                invalid_entries,
            } => {
                write!(
                    f,
                    "{domain}: firmware boot_acl authorizes {} device(s) by UUID only, before usbguard-rs starts",
                    uuids.len().saturating_add(*invalid_entries)
                )?;
                if !uuids.is_empty() {
                    write!(f, ": {}", uuids.join(", "))?;
                }
                if *invalid_entries > 0 {
                    write!(f, " (+{invalid_entries} invalid entr(ies))")?;
                }
                Ok(())
            }
            Self::BoltdRunning => f.write_str(
                "boltd is running: it authorizes Thunderbolt devices on its own. \
Run 'systemctl mask --now bolt.service'.",
            ),
            Self::BoltUnitNotMasked => f.write_str(
                "bolt.service is installed and not masked: D-Bus can start boltd at any time. \
Run 'systemctl mask --now bolt.service'.",
            ),
        }
    }
}

/// Pure check of the host's Thunderbolt configuration. Returns nothing when the
/// host has no Thunderbolt domain. `boot_acl_mode` is the policy's setting: a
/// non-empty boot ACL is reported only with `keep` (the daemon rewrites it otherwise).
#[must_use]
pub fn host_warnings(
    domains: &[ThunderboltDomain],
    bolt: &BoltStatus,
    boot_acl_mode: BootAclMode,
) -> Vec<ThunderboltHostWarning> {
    let mut out = Vec::new();
    if domains.is_empty() {
        return out;
    }
    for d in domains {
        match d.security {
            SecurityLevel::None => out.push(ThunderboltHostWarning::SecurityNone {
                domain: d.name.clone(),
            }),
            SecurityLevel::Unknown => out.push(ThunderboltHostWarning::SecurityUnknown {
                domain: d.name.clone(),
            }),
            _ => {}
        }
        if d.security.allows_pcie() && !d.iommu_dma_protection {
            out.push(ThunderboltHostWarning::NoIommuDmaProtection {
                domain: d.name.clone(),
            });
        }
        if boot_acl_mode == BootAclMode::Keep
            && let Some(acl) = &d.boot_acl
            && !acl.is_empty()
        {
            out.push(ThunderboltHostWarning::BootAclNotEmpty {
                domain: d.name.clone(),
                uuids: acl.entries.clone(),
                invalid_entries: acl.invalid_entries,
            });
        }
    }
    if bolt.running {
        out.push(ThunderboltHostWarning::BoltdRunning);
    } else if bolt.unit_installed && !bolt.unit_masked {
        out.push(ThunderboltHostWarning::BoltUnitNotMasked);
    }
    out
}

/// `[thunderbolt] enforce`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnforceMode {
    /// Enforce on every domain at security level `user` or `secure`.
    Auto,
    /// Never touch Thunderbolt devices.
    Off,
}

/// `[thunderbolt] boot_acl`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootAclMode {
    /// Never write the firmware boot ACL.
    Keep,
    /// Empty every slot.
    Clear,
    /// Fill the slots with the `unique_id` of `allow` rules that pin one and that
    /// no earlier `block` rule could override. Listed devices are authorized by
    /// the firmware before the OS runs, by UUID only (no key challenge), so on a
    /// `secure` domain only `key = "none"` rules are used.
    Sync,
}

/// Target contents of a domain's boot ACL under `mode`, or `None` when nothing
/// should be written (`keep`, or the firmware has no boot ACL). Returns one entry
/// per slot (`""` = unused) and the UUIDs that did not fit.
///
/// For `sync`, a UUID is included only when the runtime decision could not block
/// a device that reports it: its `allow` rule pins the UUID, and no earlier
/// `block` rule pins the same UUID or pins no UUID at all (such a rule may match
/// on other fields). On a `secure` domain (`secure_domain`), only `key = "none"`
/// rules count, because the firmware does not check keys for boot ACL entries.
#[must_use]
pub fn desired_boot_acl(
    mode: BootAclMode,
    current: &BootAcl,
    policy: &ThunderboltPolicy,
    secure_domain: bool,
) -> Option<(Vec<String>, Vec<String>)> {
    if current.slots == 0 {
        return None;
    }
    let uuids: Vec<String> = match mode {
        BootAclMode::Keep => return None,
        BootAclMode::Clear => Vec::new(),
        BootAclMode::Sync => {
            let mut allowed: Vec<String> = Vec::new();
            for (idx, rule) in policy.rules.iter().enumerate() {
                if rule.action != Action::Allow {
                    continue;
                }
                let Some(u) = rule.unique_id.as_deref() else {
                    continue;
                };
                if secure_domain && rule.key != KeyMode::None {
                    continue;
                }
                let earlier = policy.rules.get(..idx).unwrap_or(&[]);
                let may_be_blocked = earlier.iter().any(|r| {
                    r.action != Action::Allow && r.unique_id.as_deref().is_none_or(|ru| ru == u)
                });
                if !may_be_blocked && !allowed.iter().any(|a| a == u) {
                    allowed.push(u.to_owned());
                }
            }
            allowed
        }
    };
    let dropped = uuids.get(current.slots..).unwrap_or(&[]).to_vec();
    let mut entries: Vec<String> = uuids.into_iter().take(current.slots).collect();
    entries.resize(current.slots, String::new());
    Some((entries, dropped))
}

/// The `boot_acl` value to write: every slot, comma-separated (the kernel
/// requires exactly one entry per slot).
#[must_use]
pub fn render_boot_acl(entries: &[String]) -> String {
    entries.join(",")
}

/// `[thunderbolt]` section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThunderboltDefaults {
    pub enforce: EnforceMode,
    /// `ApplyPolicy` or `Keep` only (Thunderbolt devices cannot be removed).
    pub present_device_action: PresentAction,
    pub boot_acl: BootAclMode,
}

impl Default for ThunderboltDefaults {
    fn default() -> Self {
        Self {
            enforce: EnforceMode::Auto,
            present_device_action: PresentAction::ApplyPolicy,
            boot_acl: BootAclMode::Keep,
        }
    }
}

/// How an `allow` rule authorizes on a `secure` domain. Ignored on `user` domains.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyMode {
    /// Authorize only with a stored key that passes the challenge.
    Required,
    /// Authorize without a key (`authorized = 1`, empty key).
    None,
}

/// One `[[thunderbolt_rules]]` entry. Every field that is set must match.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThunderboltRule {
    pub id: String,
    /// `Allow` or `Block`.
    pub action: Action,
    /// Lowercase UUID.
    pub unique_id: Option<String>,
    pub vendor_id: Option<u16>,
    pub device_id: Option<u16>,
    pub vendor_name: Option<String>,
    pub device_name: Option<String>,
    pub key: KeyMode,
}

impl ThunderboltRule {
    #[must_use]
    pub fn matches(&self, dev: &ThunderboltDevice) -> bool {
        if let Some(u) = &self.unique_id
            && u != &dev.unique_id
        {
            return false;
        }
        if let Some(v) = self.vendor_id
            && dev.vendor != Some(v)
        {
            return false;
        }
        if let Some(d) = self.device_id
            && dev.device != Some(d)
        {
            return false;
        }
        if let Some(n) = &self.vendor_name
            && n != &dev.vendor_name
        {
            return false;
        }
        if let Some(n) = &self.device_name
            && n != &dev.device_name
        {
            return false;
        }
        true
    }
}

/// `[thunderbolt]` plus `[[thunderbolt_rules]]`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ThunderboltPolicy {
    pub defaults: ThunderboltDefaults,
    pub rules: Vec<ThunderboltRule>,
}

/// Result of evaluating a Thunderbolt device against the policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThunderboltDecision {
    /// `Allow` or `Block`.
    pub action: Action,
    pub key: KeyMode,
    pub source: DecisionSource,
}

/// What the reconciler did with a Thunderbolt device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThunderboltOutcome {
    /// Wrote `authorized = 1`.
    Authorized,
    /// Allowed and already authorized: nothing written.
    AlreadyAuthorized,
    /// Allowed with `key = "required"` on a `secure` domain, and already authorized
    /// without a key challenge (`authorized = 1`, usually by the firmware at boot).
    /// Counts as allowed: revoking could take away a boot disk. Nothing written.
    AuthorizedWithoutKey,
    /// Blocked and not authorized: nothing written.
    Blocked,
    /// Wrote `authorized = 0` (domain supports deauthorization).
    Deauthorized,
    /// Blocked but authorized, and the domain cannot deauthorize: stays authorized until unplug.
    RevokeUnsupported,
    /// Allowed with `key = "required"` on a `secure` domain, but no key is stored.
    KeyMissing,
    /// Allowed, but its parent device is not authorized: nothing written.
    ParentNotAuthorized,
    /// Authorized before the daemon started and `present_device_action = "keep"`.
    KeptPresent,
    /// Wrote the stored key and `authorized = 2`; the device passed the challenge.
    KeyVerified,
    /// The device failed the key challenge. Not retried until it is reconnected
    /// or enrolled again.
    ChallengeFailed,
    /// Authorized by an interactive enrollment during this connection.
    KeyEnrolled,
}

impl ThunderboltOutcome {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Authorized => "authorized",
            Self::AlreadyAuthorized => "already_authorized",
            Self::AuthorizedWithoutKey => "authorized_without_key",
            Self::Blocked => "blocked",
            Self::Deauthorized => "deauthorized",
            Self::RevokeUnsupported => "revoke_unsupported",
            Self::KeyMissing => "key_missing",
            Self::ParentNotAuthorized => "parent_not_authorized",
            Self::KeptPresent => "kept_present",
            Self::KeyVerified => "key_verified",
            Self::ChallengeFailed => "challenge_failed",
            Self::KeyEnrolled => "key_enrolled",
        }
    }
}

/// Length of a Thunderbolt secure-connect key in bytes.
pub const TB_KEY_LEN: usize = 32;

/// A 32-byte secure-connect key. `Debug` never prints it, and the bytes are
/// overwritten on drop (best effort: copies made by the allocator or by hex
/// conversion are not tracked).
#[derive(Clone, PartialEq, Eq)]
pub struct ThunderboltKey([u8; TB_KEY_LEN]);

impl ThunderboltKey {
    #[must_use]
    pub const fn from_bytes(bytes: [u8; TB_KEY_LEN]) -> Self {
        Self(bytes)
    }

    /// Parses exactly 64 hex digits, optionally followed by one `\n`.
    #[must_use]
    pub fn parse_hex(s: &str) -> Option<Self> {
        let hex = s.strip_suffix('\n').unwrap_or(s);
        if hex.len() != TB_KEY_LEN.saturating_mul(2) || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let mut out = [0u8; TB_KEY_LEN];
        for (i, slot) in out.iter_mut().enumerate() {
            let start = i.checked_mul(2)?;
            let pair = hex.get(start..start.checked_add(2)?)?;
            *slot = u8::from_str_radix(pair, 16).ok()?;
        }
        Some(Self(out))
    }

    /// 64 lowercase hex digits, the format of the sysfs `key` attribute.
    #[must_use]
    pub fn to_hex(&self) -> String {
        use fmt::Write as _;
        let mut out = String::with_capacity(TB_KEY_LEN.saturating_mul(2));
        for b in self.0 {
            let _ = write!(&mut out, "{b:02x}");
        }
        out
    }
}

impl fmt::Debug for ThunderboltKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ThunderboltKey(<redacted>)")
    }
}

impl Drop for ThunderboltKey {
    fn drop(&mut self) {
        self.0.fill(0);
    }
}

/// Result of writing a stored key and `authorized = 2`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChallengeResult {
    Accepted,
    /// The kernel rejected the device's answer (`EKEYREJECTED`).
    Rejected,
}

/// A Thunderbolt device as the control plane reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThunderboltDeviceStatus {
    pub device: ThunderboltDevice,
    /// Domain name, e.g. `domain0`.
    pub domain: String,
    pub security: SecurityLevel,
    /// `None` when the daemon enforces policy on the device's domain.
    pub not_enforced_reason: Option<String>,
    /// Blocking an authorized device takes effect immediately (domain supports
    /// deauthorization). Otherwise it lasts until the device is unplugged.
    pub revocable: bool,
    /// `None` when the key store could not be checked.
    pub key_stored: Option<bool>,
    /// `None` on domains that are not enforced.
    pub decision: Option<ThunderboltDecision>,
    /// Active temporary override: action and seconds left.
    pub override_action: Option<(Action, u64)>,
    pub challenge_failed: bool,
}

impl ThunderboltRule {
    /// Strict allow rule for an attached device: pins `unique_id` and the IDs it reports.
    #[must_use]
    pub fn from_device_allow(dev: &ThunderboltDevice, id: String, key: KeyMode) -> Self {
        Self {
            id,
            action: Action::Allow,
            unique_id: Some(dev.unique_id.clone()),
            vendor_id: dev.vendor,
            device_id: dev.device,
            vendor_name: None,
            device_name: None,
            key,
        }
    }
}

/// First matching rule wins; no match blocks. Never returns `Reject`.
#[must_use]
pub fn decide_thunderbolt(policy: &ThunderboltPolicy, dev: &ThunderboltDevice) -> ThunderboltDecision {
    for rule in &policy.rules {
        if rule.matches(dev) {
            return ThunderboltDecision {
                action: if rule.action == Action::Allow {
                    Action::Allow
                } else {
                    Action::Block
                },
                key: rule.key,
                source: DecisionSource::MatchedRule {
                    rule_id: rule.id.clone(),
                },
            };
        }
    }
    ThunderboltDecision {
        action: Action::Block,
        key: KeyMode::Required,
        source: DecisionSource::ImplicitDefault,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const UUID: &str = "D4030000-0080-7708-2297-B11C0A20B021";

    fn raw_dev(name: &str) -> RawThunderboltDevice {
        RawThunderboltDevice {
            sysfs_path: format!("/devices/pci0000:00/0000:00:0d.2/domain0/0-0/{name}"),
            name: name.into(),
            authorized: "0\n".into(),
            unique_id: UUID.into(),
            vendor: Some("0x108".into()),
            device: Some("0x2031".into()),
            vendor_name: Some("Example Corp".into()),
            device_name: Some("TB4 Dock".into()),
            generation: Some("4".into()),
            boot: Some("0".into()),
            key_attr_present: false,
        }
    }

    fn domain(security: &str, iommu: &str, acl: Option<&str>) -> ThunderboltDomain {
        ThunderboltDomain::from_raw(RawThunderboltDomain {
            sysfs_path: "/devices/pci0000:00/0000:00:0d.2/domain0".into(),
            name: "domain0".into(),
            security: security.into(),
            iommu_dma_protection: Some(iommu.into()),
            deauthorization: Some("0".into()),
            boot_acl: acl.map(Into::into),
        })
        .unwrap()
    }

    #[test]
    fn parses_device_and_normalizes_uuid() {
        let d = ThunderboltDevice::from_raw(raw_dev("0-1")).unwrap();
        assert_eq!(d.domain, 0);
        assert_eq!(d.route, 1);
        assert_eq!(d.depth(), 1);
        assert_eq!(d.authorized, Authorized::No);
        assert_eq!(d.unique_id, UUID.to_ascii_lowercase());
        assert_eq!(d.vendor, Some(0x0108));
        assert_eq!(d.device, Some(0x2031));
        assert_eq!(d.generation, Some(4));
        assert!(!d.boot);
    }

    #[test]
    fn host_router_is_never_a_device() {
        assert_eq!(
            ThunderboltDevice::from_raw(raw_dev("0-0")),
            Err(ThunderboltParseError::HostRouter)
        );
        assert_eq!(
            ThunderboltDevice::from_raw(raw_dev("3-0")),
            Err(ThunderboltParseError::HostRouter)
        );
    }

    #[test]
    fn rejects_hostile_names_and_attributes() {
        for bad in ["0-1.1", "0-0:1.1", "domain0", "-1", "0-", "0-X1", "0-1/../x", "+0-1", "0-11111111111111111"] {
            assert!(
                matches!(ThunderboltDevice::from_raw(raw_dev(bad)), Err(ThunderboltParseError::InvalidName(_))),
                "{bad}"
            );
        }
        let mut r = raw_dev("0-1");
        r.unique_id = "../../etc/passwd".into();
        assert_eq!(ThunderboltDevice::from_raw(r), Err(ThunderboltParseError::InvalidUuid));

        let mut r = raw_dev("0-1");
        r.authorized = "3".into();
        assert!(matches!(ThunderboltDevice::from_raw(r), Err(ThunderboltParseError::InvalidAuthorized(_))));

        let mut r = raw_dev("0-1");
        r.vendor = Some("0x10000".into());
        assert_eq!(ThunderboltDevice::from_raw(r), Err(ThunderboltParseError::InvalidId("vendor")));

        let mut r = raw_dev("0-1");
        r.device_name = Some("A".repeat(MAX_TB_NAME_BYTES + 1));
        assert_eq!(ThunderboltDevice::from_raw(r), Err(ThunderboltParseError::NameTooLong("device_name")));
    }

    #[test]
    fn missing_optional_attributes_are_tolerated() {
        let mut r = raw_dev("0-301");
        r.vendor = None;
        r.device = None;
        r.vendor_name = None;
        r.device_name = None;
        r.generation = None;
        r.boot = None;
        let d = ThunderboltDevice::from_raw(r).unwrap();
        assert_eq!(d.depth(), 2);
        assert_eq!((d.vendor, d.device), (None, None));
        assert!(d.vendor_name.is_empty());
    }

    #[test]
    fn hash_depends_on_identity_not_path_or_state() {
        let a = ThunderboltDevice::from_raw(raw_dev("0-1")).unwrap();
        let mut moved = raw_dev("0-3");
        moved.authorized = "1".into();
        let b = ThunderboltDevice::from_raw(moved).unwrap();
        assert_eq!(a.hash, b.hash);

        let mut other = raw_dev("0-1");
        other.unique_id = "d4030000-0080-7708-2297-b11c0a20b022".into();
        assert_ne!(a.hash, ThunderboltDevice::from_raw(other).unwrap().hash);

        // A missing vendor must not hash like vendor 0.
        let mut zero = raw_dev("0-1");
        zero.vendor = Some("0".into());
        let mut missing = raw_dev("0-1");
        missing.vendor = None;
        assert_ne!(
            ThunderboltDevice::from_raw(zero).unwrap().hash,
            ThunderboltDevice::from_raw(missing).unwrap().hash
        );
    }

    #[test]
    fn key_hex_roundtrip_and_redacted_debug() {
        let mut bytes = [0u8; TB_KEY_LEN];
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = u8::try_from(i).unwrap().wrapping_mul(7);
        }
        let k = ThunderboltKey::from_bytes(bytes);
        let hex = k.to_hex();
        assert_eq!(hex.len(), 64);
        assert_eq!(ThunderboltKey::parse_hex(&hex), Some(k.clone()));
        assert_eq!(ThunderboltKey::parse_hex(&format!("{hex}\n")), Some(k.clone()));
        assert_eq!(ThunderboltKey::parse_hex(&hex.to_uppercase()), Some(k.clone()));
        assert!(!format!("{k:?}").contains(&hex[..8]));

        for bad in ["", "00", &hex[..63], &format!("{hex}0"), &format!("{hex}\n\n"), &format!("{}g", &hex[..63])] {
            assert!(ThunderboltKey::parse_hex(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn route_depth_counts_bytes() {
        assert_eq!(route_depth(0), 0);
        assert_eq!(route_depth(0x1), 1);
        assert_eq!(route_depth(0xff), 1);
        assert_eq!(route_depth(0x301), 2);
        assert_eq!(route_depth(0x0102_0304_0506_0708), 8);
    }

    #[test]
    fn boot_acl_parsing() {
        let acl = BootAcl::parse(",,,,,,,,,,,,,,,\n");
        assert_eq!(acl.slots, 16);
        assert!(acl.is_empty());

        let acl = BootAcl::parse(&format!("{UUID},,garbage,"));
        assert_eq!(acl.slots, 4);
        assert_eq!(acl.entries, vec![UUID.to_ascii_lowercase()]);
        assert_eq!(acl.invalid_entries, 1);
        assert!(!acl.is_empty());

        assert_eq!(BootAcl::parse("").slots, 0);
    }

    #[test]
    fn boot_acl_targets() {
        let current = BootAcl::parse(&format!("{UUID},,,"));
        let mut policy = ThunderboltPolicy::default();
        assert_eq!(desired_boot_acl(BootAclMode::Keep, &current, &policy, false), None);
        // No boot ACL support: nothing to write.
        assert_eq!(desired_boot_acl(BootAclMode::Clear, &BootAcl::parse(""), &policy, false), None);

        let (clear, dropped) = desired_boot_acl(BootAclMode::Clear, &current, &policy, false).unwrap();
        assert_eq!(clear, vec![String::new(); 4]);
        assert!(dropped.is_empty());
        assert_eq!(render_boot_acl(&clear), ",,,");
        assert!(!current.holds_exactly(&clear));
        assert!(BootAcl::parse(",,,").holds_exactly(&clear));

        let u = |n: u32| format!("d4030000-0080-7708-2297-{n:012x}");
        let mut block_first = rule("b", Action::Block);
        block_first.unique_id = Some(u(1));
        let mut allow_shadowed = rule("a1", Action::Allow);
        allow_shadowed.unique_id = Some(u(1));
        let mut no_uuid = rule("a2", Action::Allow);
        no_uuid.vendor_id = Some(1);
        policy.rules = vec![block_first, allow_shadowed, no_uuid];
        for n in 2..=6 {
            let mut r = rule(&format!("r{n}"), Action::Allow);
            r.unique_id = Some(u(n));
            policy.rules.push(r);
        }
        let (sync, dropped) = desired_boot_acl(BootAclMode::Sync, &current, &policy, false).unwrap();
        assert_eq!(sync, vec![u(2), u(3), u(4), u(5)], "blocked UUID left out, 4 slots");
        assert_eq!(dropped, vec![u(6)]);

        // Secure domain: rules that require a key are never put in the boot ACL.
        let (secure, _) = desired_boot_acl(BootAclMode::Sync, &current, &policy, true).unwrap();
        assert_eq!(secure, vec![String::new(); 4]);
        policy.rules.get_mut(3).unwrap().key = KeyMode::None;
        let (secure, _) = desired_boot_acl(BootAclMode::Sync, &current, &policy, true).unwrap();
        assert_eq!(secure.first(), Some(&u(2)));
        let written = BootAcl::parse(&render_boot_acl(&sync));
        assert!(written.holds_exactly(&sync));

        // A broad block rule (no UUID) before the allow rules may block any of
        // them at runtime, so none of them goes into the boot ACL.
        let mut broad = policy.clone();
        let mut block_vendor = rule("block-vendor", Action::Block);
        block_vendor.vendor_name = Some("X".into());
        broad.rules.insert(0, block_vendor);
        let (none, _) = desired_boot_acl(BootAclMode::Sync, &current, &broad, false).unwrap();
        assert_eq!(none, vec![String::new(); 4]);
        // Same set, other order: no rewrite needed.
        let reordered = BootAcl::parse(&format!("{},{},{},{}", u(5), u(4), u(3), u(2)));
        assert!(reordered.holds_exactly(&sync));
    }

    #[test]
    fn security_levels() {
        assert!(SecurityLevel::parse("user\n").os_authorizes());
        assert!(SecurityLevel::parse("secure").os_authorizes());
        assert!(!SecurityLevel::parse("none").os_authorizes());
        assert_eq!(SecurityLevel::parse("bogus"), SecurityLevel::Unknown);
        assert!(SecurityLevel::Unknown.allows_pcie());
        assert!(!SecurityLevel::NoPcie.allows_pcie());
        assert!(SecurityLevel::User.not_enforceable_reason().is_none());
        assert!(SecurityLevel::None.not_enforceable_reason().is_some());
    }

    fn rule(id: &str, action: Action) -> ThunderboltRule {
        ThunderboltRule {
            id: id.into(),
            action,
            unique_id: None,
            vendor_id: None,
            device_id: None,
            vendor_name: None,
            device_name: None,
            key: KeyMode::Required,
        }
    }

    #[test]
    fn decide_first_match_wins_and_defaults_to_block() {
        let dev = ThunderboltDevice::from_raw(raw_dev("0-1")).unwrap();
        let mut policy = ThunderboltPolicy::default();
        assert_eq!(decide_thunderbolt(&policy, &dev).action, Action::Block);
        assert_eq!(decide_thunderbolt(&policy, &dev).source, DecisionSource::ImplicitDefault);

        let mut other = rule("other-uuid", Action::Allow);
        other.unique_id = Some("d4030000-0080-7708-2297-b11c0a20b022".into());
        let mut dock = rule("dock", Action::Allow);
        dock.unique_id = Some(UUID.to_ascii_lowercase());
        dock.vendor_id = Some(0x0108);
        dock.device_id = Some(0x2031);
        dock.key = KeyMode::None;
        let block_all = rule("block-all", Action::Block);
        policy.rules = vec![other, dock, block_all];

        let d = decide_thunderbolt(&policy, &dev);
        assert_eq!(d.action, Action::Allow);
        assert_eq!(d.key, KeyMode::None);
        assert_eq!(d.source, DecisionSource::MatchedRule { rule_id: "dock".into() });

        // Same UUID, different device ID: falls through to block-all.
        let mut spoof = raw_dev("0-1");
        spoof.device = Some("0x2032".into());
        let spoof = ThunderboltDevice::from_raw(spoof).unwrap();
        assert_eq!(
            decide_thunderbolt(&policy, &spoof).source,
            DecisionSource::MatchedRule { rule_id: "block-all".into() }
        );
    }

    #[test]
    fn rule_with_vendor_never_matches_device_without_vendor() {
        let mut r = raw_dev("0-1");
        r.vendor = None;
        let dev = ThunderboltDevice::from_raw(r).unwrap();
        let mut allow = rule("v", Action::Allow);
        allow.vendor_id = Some(0);
        assert!(!allow.matches(&dev));
    }

    #[test]
    fn reject_action_is_treated_as_block() {
        let dev = ThunderboltDevice::from_raw(raw_dev("0-1")).unwrap();
        let policy = ThunderboltPolicy {
            rules: vec![rule("r", Action::Reject)],
            ..ThunderboltPolicy::default()
        };
        assert_eq!(decide_thunderbolt(&policy, &dev).action, Action::Block);
    }

    #[test]
    fn host_warnings_cover_reference_machine() {
        // Reference machine: security=none, iommu_dma_protection=1, no boot_acl, no bolt.
        let w = host_warnings(&[domain("none", "1", None)], &BoltStatus::default(), BootAclMode::Keep);
        assert_eq!(
            w,
            vec![ThunderboltHostWarning::SecurityNone {
                domain: "domain0".into()
            }]
        );
    }

    #[test]
    fn host_warnings_full() {
        let bolt = BoltStatus {
            running: false,
            unit_installed: true,
            unit_masked: false,
        };
        let w = host_warnings(&[domain("user", "0", Some(&format!("{UUID},")))], &bolt, BootAclMode::Keep);
        assert!(w.contains(&ThunderboltHostWarning::NoIommuDmaProtection {
            domain: "domain0".into()
        }));
        assert!(w.iter().any(|x| matches!(x, ThunderboltHostWarning::BootAclNotEmpty { uuids, .. } if uuids.len() == 1)));
        assert!(w.contains(&ThunderboltHostWarning::BoltUnitNotMasked));

        let running = BoltStatus {
            running: true,
            ..bolt
        };
        let w = host_warnings(&[domain("user", "1", None)], &running, BootAclMode::Keep);
        assert_eq!(w, vec![ThunderboltHostWarning::BoltdRunning]);

        // The daemon rewrites the boot ACL with clear/sync: no warning then.
        let acl = format!("{UUID},");
        assert!(host_warnings(&[domain("user", "1", Some(&acl))], &BoltStatus::default(), BootAclMode::Clear).is_empty());

        // No PCIe at this level: no IOMMU warning.
        assert!(host_warnings(&[domain("nopcie", "0", None)], &BoltStatus::default(), BootAclMode::Keep).is_empty());
        // No domains: no warnings, even with bolt running.
        assert!(host_warnings(&[], &running, BootAclMode::Keep).is_empty());
    }
}
