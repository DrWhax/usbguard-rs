//! Strict, `#![forbid(unsafe_code)]`, zero-dependency v1 TOML policy parser.
//!
//! Security properties:
//! - Rejects unknown keys (`deny_unknown_fields` semantics).
//! - Rejects duplicate keys within a section and duplicate rule IDs.
//! - Rejects unsupported schema versions (`version` MUST equal `1`).
//! - Rejects empty interface pattern lists and invalid hex/wildcard syntax.
//! - Enforces a bounded file size and rule count to prevent parser DoS.

use std::collections::HashSet;
use std::fmt;

use crate::device::ConnectType;
use crate::hash::DeviceHash;
use crate::policy::{
    Action, ControllerAuthorizedDefault, InterfaceAuthorizedDefault, InterfaceMatcher, Policy,
    PolicyDefaults, PolicyRule, PresentAction,
};
use crate::usb::{DeviceIdPattern, InterfacePattern};

const MAX_POLICY_BYTES: usize = 1024 * 1024; // 1 MiB
const MAX_RULES: usize = 10_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyParseError {
    pub line: usize,
    pub message: String,
}

impl PolicyParseError {
    fn new(line: usize, message: impl Into<String>) -> Self {
        Self {
            line,
            message: message.into(),
        }
    }
}

impl fmt::Display for PolicyParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "line {}: {}", self.line, self.message)
    }
}

impl std::error::Error for PolicyParseError {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Section {
    Root,
    Defaults,
    Rule,
}

#[derive(Default)]
struct RuleBuilder {
    start_line: usize,
    seen_keys: HashSet<String>,
    id: Option<String>,
    action: Option<Action>,
    vendor_id: Option<u16>,
    product_id: Option<u16>,
    name: Option<String>,
    serial: Option<String>,
    hash: Option<DeviceHash>,
    parent_hash: Option<DeviceHash>,
    via_port: Option<String>,
    connect_type: Option<ConnectType>,
    interfaces: Option<InterfaceMatcher>,
    allow_interfaces: Option<Vec<InterfacePattern>>,
}

impl RuleBuilder {
    fn build(self) -> Result<PolicyRule, PolicyParseError> {
        let id = self
            .id
            .ok_or_else(|| PolicyParseError::new(self.start_line, "rule missing required 'id'"))?;
        if id.trim().is_empty() {
            return Err(PolicyParseError::new(
                self.start_line,
                "rule 'id' must not be empty",
            ));
        }
        let action = self.action.ok_or_else(|| {
            PolicyParseError::new(self.start_line, "rule missing required 'action'")
        })?;
        let device_id = match (self.vendor_id, self.product_id) {
            (None, None) => None,
            (v, p) => Some(DeviceIdPattern::new(v, p).map_err(|_| {
                PolicyParseError::new(
                    self.start_line,
                    "rule cannot specify 'product_id' without 'vendor_id'",
                )
            })?),
        };
        if self.allow_interfaces.is_some() && action != Action::Allow {
            return Err(PolicyParseError::new(
                self.start_line,
                "'allow_interfaces' is only valid when action = \"allow\"",
            ));
        }

        Ok(PolicyRule {
            id,
            action,
            device_id,
            name: self.name,
            serial: self.serial,
            hash: self.hash,
            parent_hash: self.parent_hash,
            via_port: self.via_port,
            connect_type: self.connect_type,
            interfaces: self.interfaces,
            allow_interfaces: self.allow_interfaces,
        })
    }
}

/// Parses a single strict v1 TOML policy document.
pub fn parse_policy_toml(input: &str) -> Result<Policy, PolicyParseError> {
    parse_policy_toml_inner(input, true)
}

/// Parses a drop-in policy fragment (subsequent `policy.d/*.toml` files) and rejects
/// any `[defaults]` section so drop-in defaults are never silently discarded on merge.
pub fn parse_policy_toml_fragment(input: &str) -> Result<Policy, PolicyParseError> {
    parse_policy_toml_inner(input, false)
}

fn parse_policy_toml_inner(input: &str, allow_defaults: bool) -> Result<Policy, PolicyParseError> {
    if input.len() > MAX_POLICY_BYTES {
        return Err(PolicyParseError::new(
            1,
            "policy file exceeds 1 MiB safety limit",
        ));
    }

    let mut section = Section::Root;
    let mut version_seen = false;
    let mut defaults_seen = false;
    let mut defaults_keys: HashSet<String> = HashSet::new();
    let mut defaults = PolicyDefaults::default();
    let mut rules: Vec<PolicyRule> = Vec::new();
    let mut rule_ids: HashSet<String> = HashSet::new();
    let mut current_rule: Option<RuleBuilder> = None;

    for (idx, raw_line) in input.lines().enumerate() {
        let line_no = idx.saturating_add(1);
        let stripped = strip_comment(raw_line).trim();
        if stripped.is_empty() {
            continue;
        }

        if stripped.starts_with('[') {
            if let Some(builder) = current_rule.take() {
                push_rule(builder, &mut rules, &mut rule_ids)?;
            }
            match stripped {
                "[defaults]" => {
                    if !allow_defaults {
                        return Err(PolicyParseError::new(
                            line_no,
                            "[defaults] section is only allowed in the first policy file",
                        ));
                    }
                    if defaults_seen {
                        return Err(PolicyParseError::new(
                            line_no,
                            "duplicate [defaults] section",
                        ));
                    }
                    defaults_seen = true;
                    section = Section::Defaults;
                }
                "[[rules]]" => {
                    if rules.len() >= MAX_RULES {
                        return Err(PolicyParseError::new(
                            line_no,
                            "policy exceeds maximum rule count",
                        ));
                    }
                    section = Section::Rule;
                    current_rule = Some(RuleBuilder {
                        start_line: line_no,
                        ..RuleBuilder::default()
                    });
                }
                other => {
                    return Err(PolicyParseError::new(
                        line_no,
                        format!("unknown section header '{other}'"),
                    ));
                }
            }
            continue;
        }

        let (key_raw, val_raw) = stripped
            .split_once('=')
            .ok_or_else(|| PolicyParseError::new(line_no, "expected 'key = value'"))?;
        let key = key_raw.trim();
        let val = val_raw.trim();

        match section {
            Section::Root => match key {
                "version" => {
                    if version_seen {
                        return Err(PolicyParseError::new(line_no, "duplicate 'version' key"));
                    }
                    let v: u32 = val.parse().map_err(|_| {
                        PolicyParseError::new(line_no, "version must be integer 1")
                    })?;
                    if v != 1 {
                        return Err(PolicyParseError::new(
                            line_no,
                            format!("unsupported policy version {v} (expected 1)"),
                        ));
                    }
                    version_seen = true;
                }
                other => {
                    return Err(PolicyParseError::new(
                        line_no,
                        format!("unknown top-level key '{other}'"),
                    ));
                }
            },
            Section::Defaults => {
                if !defaults_keys.insert(key.to_owned()) {
                    return Err(PolicyParseError::new(
                        line_no,
                        format!("duplicate key '{key}' in [defaults]"),
                    ));
                }
                let s = parse_toml_string(val, line_no)?;
                match key {
                    "controller_authorized_default" => {
                        defaults.controller_authorized_default = match s.as_str() {
                            "none" => ControllerAuthorizedDefault::None,
                            "internal" => ControllerAuthorizedDefault::Internal,
                            "keep" => ControllerAuthorizedDefault::Keep,
                            _ => {
                                return Err(PolicyParseError::new(
                                    line_no,
                                    format!("invalid controller_authorized_default '{s}'"),
                                ));
                            }
                        };
                    }
                    "interface_authorized_default" => {
                        defaults.interface_authorized_default = match s.as_str() {
                            "none" => InterfaceAuthorizedDefault::None,
                            "all" => InterfaceAuthorizedDefault::All,
                            _ => {
                                return Err(PolicyParseError::new(
                                    line_no,
                                    format!("invalid interface_authorized_default '{s}'"),
                                ));
                            }
                        };
                    }
                    "implicit_action" => {
                        defaults.implicit_action = match s.as_str() {
                            "block" => Action::Block,
                            "reject" => Action::Reject,
                            // Deliberately disallow `allow` as implicit default in strict v1!
                            _ => {
                                return Err(PolicyParseError::new(
                                    line_no,
                                    format!(
                                        "invalid implicit_action '{s}' (must be 'block' or 'reject')"
                                    ),
                                ));
                            }
                        };
                    }
                    "present_device_action" => {
                        defaults.present_device_action = parse_present_action(&s, line_no)?;
                    }
                    "present_controller_action" => {
                        defaults.present_controller_action = parse_present_action(&s, line_no)?;
                    }
                    other => {
                        return Err(PolicyParseError::new(
                            line_no,
                            format!("unknown key '{other}' in [defaults]"),
                        ));
                    }
                }
            }
            Section::Rule => {
                let Some(builder) = current_rule.as_mut() else {
                    return Err(PolicyParseError::new(line_no, "internal rule state error"));
                };
                if !builder.seen_keys.insert(key.to_owned()) {
                    return Err(PolicyParseError::new(
                        line_no,
                        format!("duplicate key '{key}' in [[rules]]"),
                    ));
                }
                match key {
                    "id" => builder.id = Some(parse_toml_string(val, line_no)?),
                    "action" => {
                        let s = parse_toml_string(val, line_no)?;
                        builder.action = Some(match s.as_str() {
                            "allow" => Action::Allow,
                            "block" => Action::Block,
                            "reject" => Action::Reject,
                            _ => {
                                return Err(PolicyParseError::new(
                                    line_no,
                                    format!("invalid rule action '{s}'"),
                                ));
                            }
                        });
                    }
                    "vendor_id" => {
                        let s = parse_toml_string(val, line_no)?;
                        builder.vendor_id = Some(parse_hex_u16(&s, line_no, "vendor_id")?);
                    }
                    "product_id" => {
                        let s = parse_toml_string(val, line_no)?;
                        builder.product_id = Some(parse_hex_u16(&s, line_no, "product_id")?);
                    }
                    "name" => builder.name = Some(parse_toml_string(val, line_no)?),
                    "serial" => builder.serial = Some(parse_toml_string(val, line_no)?),
                    "hash" => {
                        let s = parse_toml_string(val, line_no)?;
                        builder.hash = Some(DeviceHash::parse(&s).map_err(|_| {
                            PolicyParseError::new(line_no, format!("invalid sha256 hash '{s}'"))
                        })?);
                    }
                    "parent_hash" => {
                        let s = parse_toml_string(val, line_no)?;
                        builder.parent_hash = Some(DeviceHash::parse(&s).map_err(|_| {
                            PolicyParseError::new(
                                line_no,
                                format!("invalid sha256 parent_hash '{s}'"),
                            )
                        })?);
                    }
                    "via_port" => builder.via_port = Some(parse_toml_string(val, line_no)?),
                    "connect_type" => {
                        let s = parse_toml_string(val, line_no)?;
                        let ct = match s.as_str() {
                            "hotplug" => ConnectType::Hotplug,
                            "hardwired" => ConnectType::Hardwired,
                            "not used" => ConnectType::NotUsed,
                            "unknown" => ConnectType::Unknown,
                            _ => {
                                return Err(PolicyParseError::new(
                                    line_no,
                                    format!("invalid connect_type '{s}'"),
                                ));
                            }
                        };
                        builder.connect_type = Some(ct);
                    }
                    "interfaces" => {
                        builder.interfaces = Some(parse_interfaces_inline_table(val, line_no)?);
                    }
                    "allow_interfaces" => {
                        let pats = parse_interface_pattern_array(val, line_no)?;
                        if pats.is_empty() {
                            return Err(PolicyParseError::new(
                                line_no,
                                "'allow_interfaces' must not be empty",
                            ));
                        }
                        builder.allow_interfaces = Some(pats);
                    }
                    other => {
                        return Err(PolicyParseError::new(
                            line_no,
                            format!("unknown key '{other}' in [[rules]]"),
                        ));
                    }
                }
            }
        }
    }

    if let Some(builder) = current_rule.take() {
        push_rule(builder, &mut rules, &mut rule_ids)?;
    }

    if !version_seen {
        return Err(PolicyParseError::new(
            1,
            "policy missing required top-level 'version = 1'",
        ));
    }

    Ok(Policy { defaults, rules })
}

/// Merges multiple policy fragments (e.g. `policy.toml` + `policy.d/*.toml`).
/// Rejects duplicate rule IDs across files.
pub fn merge_policies(mut base: Policy, fragments: Vec<Policy>) -> Result<Policy, PolicyParseError> {
    let mut ids: HashSet<String> = base.rules.iter().map(|r| r.id.clone()).collect();
    for frag in fragments {
        for rule in frag.rules {
            if !ids.insert(rule.id.clone()) {
                return Err(PolicyParseError::new(
                    1,
                    format!("duplicate rule id '{}' across policy files", rule.id),
                ));
            }
            if base.rules.len() >= MAX_RULES {
                return Err(PolicyParseError::new(
                    1,
                    "merged policy exceeds maximum rule count",
                ));
            }
            base.rules.push(rule);
        }
    }
    Ok(base)
}

/// Renders a `Policy` as strict v1 TOML that cleanly round-trips through `parse_policy_toml()`.
#[must_use]
pub fn render_policy_toml(policy: &Policy) -> String {
    let mut out = String::with_capacity(512);
    out.push_str("# Generated by usbguard-rs (strict policy schema v1)\n");
    out.push_str("version = 1\n\n[defaults]\n");

    let ctrl_def = match policy.defaults.controller_authorized_default {
        ControllerAuthorizedDefault::None => "none",
        ControllerAuthorizedDefault::Internal => "internal",
        ControllerAuthorizedDefault::Keep => "keep",
    };
    let iface_def = match policy.defaults.interface_authorized_default {
        InterfaceAuthorizedDefault::None => "none",
        InterfaceAuthorizedDefault::All => "all",
    };
    let implicit = match policy.defaults.implicit_action {
        Action::Allow | Action::Block => "block",
        Action::Reject => "reject",
    };
    let present_dev = present_action_str(policy.defaults.present_device_action);
    let present_ctrl = present_action_str(policy.defaults.present_controller_action);

    out.push_str(&format!("controller_authorized_default = \"{ctrl_def}\"\n"));
    out.push_str(&format!("interface_authorized_default = \"{iface_def}\"\n"));
    out.push_str(&format!("implicit_action = \"{implicit}\"\n"));
    out.push_str(&format!("present_device_action = \"{present_dev}\"\n"));
    out.push_str(&format!("present_controller_action = \"{present_ctrl}\"\n"));

    for rule in &policy.rules {
        render_rule_toml(&mut out, rule);
    }

    out
}

/// Renders a rule-only strict v1 TOML drop-in fragment (no `[defaults]` section).
#[must_use]
pub fn render_rules_fragment_toml(rules: &[PolicyRule]) -> String {
    let mut out = String::with_capacity(256);
    out.push_str("# Managed drop-in rules by usbguard-rs (strict policy schema v1)\n");
    out.push_str("version = 1\n");
    for rule in rules {
        render_rule_toml(&mut out, rule);
    }
    out
}

fn render_rule_toml(out: &mut String, rule: &PolicyRule) {
    out.push_str("\n[[rules]]\n");
    out.push_str("id = ");
    push_toml_escaped(out, &rule.id);
    out.push('\n');
    let act = match rule.action {
        Action::Allow => "allow",
        Action::Block => "block",
        Action::Reject => "reject",
    };
    out.push_str(&format!("action = \"{act}\"\n"));
    if let Some(id_pat) = rule.device_id {
        if let Some(v) = id_pat.vendor {
            out.push_str(&format!("vendor_id = \"{v:04x}\"\n"));
        }
        if let Some(p) = id_pat.product {
            out.push_str(&format!("product_id = \"{p:04x}\"\n"));
        }
    }
    if let Some(ref name) = rule.name {
        out.push_str("name = ");
        push_toml_escaped(out, name);
        out.push('\n');
    }
    if let Some(ref serial) = rule.serial {
        out.push_str("serial = ");
        push_toml_escaped(out, serial);
        out.push('\n');
    }
    if let Some(hash) = rule.hash {
        out.push_str(&format!("hash = \"{hash}\"\n"));
    }
    if let Some(parent_hash) = rule.parent_hash {
        out.push_str(&format!("parent_hash = \"{parent_hash}\"\n"));
    }
    if let Some(ref port) = rule.via_port {
        out.push_str("via_port = ");
        push_toml_escaped(out, port);
        out.push('\n');
    }
    if let Some(ref ct) = rule.connect_type {
        let s = match ct {
            ConnectType::Hotplug => "hotplug",
            ConnectType::Hardwired => "hardwired",
            ConnectType::NotUsed => "not used",
            ConnectType::Unknown => "unknown",
        };
        out.push_str(&format!("connect_type = \"{s}\"\n"));
    }
    if let Some(ref matcher) = rule.interfaces {
        let (mode, pats) = match matcher {
            InterfaceMatcher::Exact(ps) => ("exact", ps),
            InterfaceMatcher::Subset(ps) => ("subset", ps),
            InterfaceMatcher::ContainsAny(ps) => ("contains_any", ps),
        };
        out.push_str(&format!("interfaces = {{ mode = \"{mode}\", patterns = ["));
        render_patterns(out, pats);
        out.push_str("] }\n");
    }
    if let Some(ref allow_ifaces) = rule.allow_interfaces {
        out.push_str("allow_interfaces = [");
        render_patterns(out, allow_ifaces);
        out.push_str("]\n");
    }
}

const fn present_action_str(a: PresentAction) -> &'static str {
    match a {
        PresentAction::ApplyPolicy => "apply_policy",
        PresentAction::Keep => "keep",
        PresentAction::Block => "block",
        PresentAction::Reject => "reject",
    }
}

fn render_patterns(out: &mut String, pats: &[InterfacePattern]) {
    for (idx, p) in pats.iter().enumerate() {
        if idx > 0 {
            out.push_str(", ");
        }
        let s = match p.subclass {
            Some(v) => format!("{v:02x}"),
            None => String::from("*"),
        };
        let pr = match p.protocol {
            Some(v) => format!("{v:02x}"),
            None => String::from("*"),
        };
        out.push_str(&format!("\"{:02x}:{s}:{pr}\"", p.class));
    }
}

fn push_toml_escaped(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || c as u32 == 0x7F => {
                use fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn push_rule(
    builder: RuleBuilder,
    rules: &mut Vec<PolicyRule>,
    rule_ids: &mut HashSet<String>,
) -> Result<(), PolicyParseError> {
    let start_line = builder.start_line;
    let rule = builder.build()?;
    if !rule_ids.insert(rule.id.clone()) {
        return Err(PolicyParseError::new(
            start_line,
            format!("duplicate rule id '{}'", rule.id),
        ));
    }
    rules.push(rule);
    Ok(())
}

fn parse_present_action(s: &str, line: usize) -> Result<PresentAction, PolicyParseError> {
    match s {
        "apply_policy" => Ok(PresentAction::ApplyPolicy),
        "keep" => Ok(PresentAction::Keep),
        "block" => Ok(PresentAction::Block),
        "reject" => Ok(PresentAction::Reject),
        _ => Err(PolicyParseError::new(
            line,
            format!("invalid present action '{s}'"),
        )),
    }
}

fn parse_hex_u16(s: &str, line: usize, field: &str) -> Result<u16, PolicyParseError> {
    if s.len() != 4 {
        return Err(PolicyParseError::new(
            line,
            format!("{field} must be 4 hex digits"),
        ));
    }
    u16::from_str_radix(s, 16)
        .map_err(|_| PolicyParseError::new(line, format!("invalid hex in {field}: '{s}'")))
}

/// Strips `#` comments outside double-quoted strings.
fn strip_comment(line: &str) -> &str {
    let mut in_quotes = false;
    let mut escaped = false;
    for (i, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_quotes {
            if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_quotes = false;
            }
        } else if ch == '"' {
            in_quotes = true;
        } else if ch == '#' {
            return line.get(..i).unwrap_or(line);
        }
    }
    line
}

fn parse_toml_string(val: &str, line: usize) -> Result<String, PolicyParseError> {
    let inner = val
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .ok_or_else(|| PolicyParseError::new(line, "expected double-quoted string"))?;

    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            let esc = chars
                .next()
                .ok_or_else(|| PolicyParseError::new(line, "trailing backslash in string"))?;
            match esc {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                'u' => {
                    let mut hex = String::with_capacity(4);
                    for _ in 0..4 {
                        let d = chars.next().ok_or_else(|| {
                            PolicyParseError::new(line, "truncated \\uXXXX escape")
                        })?;
                        hex.push(d);
                    }
                    let cp = u32::from_str_radix(&hex, 16).map_err(|_| {
                        PolicyParseError::new(line, format!("invalid \\uXXXX escape '\\u{hex}'"))
                    })?;
                    let decoded = char::from_u32(cp).ok_or_else(|| {
                        PolicyParseError::new(line, format!("invalid Unicode scalar '\\u{hex}'"))
                    })?;
                    out.push(decoded);
                }
                other => {
                    return Err(PolicyParseError::new(
                        line,
                        format!("unsupported escape sequence '\\{other}'"),
                    ));
                }
            }
        } else if (ch as u32) < 0x20 {
            return Err(PolicyParseError::new(
                line,
                "unescaped control character in string",
            ));
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

fn parse_interfaces_inline_table(
    val: &str,
    line: usize,
) -> Result<InterfaceMatcher, PolicyParseError> {
    let inner = val
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .ok_or_else(|| {
            PolicyParseError::new(
                line,
                "interfaces must be inline table '{ mode = \"...\", patterns = [...] }'",
            )
        })?
        .trim();

    let mut mode: Option<String> = None;
    let mut patterns: Option<Vec<InterfacePattern>> = None;

    for part in split_top_level(inner, ',') {
        let trimmed = part.trim();
        if trimmed.is_empty() {
            continue;
        }
        let (k, v) = trimmed
            .split_once('=')
            .ok_or_else(|| PolicyParseError::new(line, "expected key = value in inline table"))?;
        match k.trim() {
            "mode" => {
                if mode.is_some() {
                    return Err(PolicyParseError::new(line, "duplicate 'mode' in interfaces"));
                }
                mode = Some(parse_toml_string(v.trim(), line)?);
            }
            "patterns" => {
                if patterns.is_some() {
                    return Err(PolicyParseError::new(
                        line,
                        "duplicate 'patterns' in interfaces",
                    ));
                }
                patterns = Some(parse_interface_pattern_array(v.trim(), line)?);
            }
            other => {
                return Err(PolicyParseError::new(
                    line,
                    format!("unknown key '{other}' in interfaces table"),
                ));
            }
        }
    }

    let mode = mode.ok_or_else(|| PolicyParseError::new(line, "interfaces missing 'mode'"))?;
    let patterns =
        patterns.ok_or_else(|| PolicyParseError::new(line, "interfaces missing 'patterns'"))?;
    if patterns.is_empty() {
        return Err(PolicyParseError::new(
            line,
            "interfaces 'patterns' must not be empty",
        ));
    }

    match mode.as_str() {
        "exact" => Ok(InterfaceMatcher::Exact(patterns)),
        "subset" => Ok(InterfaceMatcher::Subset(patterns)),
        "contains_any" => Ok(InterfaceMatcher::ContainsAny(patterns)),
        other => Err(PolicyParseError::new(
            line,
            format!("invalid interface mode '{other}' (expected 'exact', 'subset', or 'contains_any')"),
        )),
    }
}

fn parse_interface_pattern_array(
    val: &str,
    line: usize,
) -> Result<Vec<InterfacePattern>, PolicyParseError> {
    let inner = val
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .ok_or_else(|| PolicyParseError::new(line, "expected array '[...]'"))?
        .trim();

    if inner.is_empty() {
        return Ok(Vec::new());
    }

    let mut out = Vec::new();
    for item in split_top_level(inner, ',') {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            continue;
        }
        let s = parse_toml_string(trimmed, line)?;
        let pat = InterfacePattern::parse(&s).map_err(|_| {
            PolicyParseError::new(line, format!("invalid USB interface pattern '{s}'"))
        })?;
        out.push(pat);
    }
    Ok(out)
}

fn split_top_level(input: &str, sep: char) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut in_quotes = false;
    let mut escaped = false;
    let mut bracket_depth = 0usize;

    for (i, ch) in input.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_quotes {
            if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_quotes = false;
            }
            continue;
        }
        match ch {
            '"' => in_quotes = true,
            '[' | '{' => bracket_depth = bracket_depth.saturating_add(1),
            ']' | '}' => bracket_depth = bracket_depth.saturating_sub(1),
            c if c == sep && bracket_depth == 0 => {
                if let Some(slice) = input.get(start..i) {
                    parts.push(slice);
                }
                start = i.saturating_add(c.len_utf8());
            }
            _ => {}
        }
    }
    if let Some(tail) = input.get(start..) {
        parts.push(tail);
    }
    parts
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn parses_shipped_example_policy() {
        let example = include_str!("../../../packaging/policy.toml.example");
        let policy = parse_policy_toml(example).unwrap();
        assert_eq!(policy.rules.len(), 3);
        assert_eq!(policy.rules.first().unwrap().id, "allow-work-yubikey-ccid-only");
        assert!(policy.rules.first().unwrap().allow_interfaces.is_some());
    }

    #[test]
    fn rejects_unknown_keys_and_implicit_allow() {
        let bad_key = "version = 1\n[defaults]\nfoo = \"bar\"\n";
        assert!(parse_policy_toml(bad_key).is_err());

        let bad_implicit = "version = 1\n[defaults]\nimplicit_action = \"allow\"\n";
        assert!(parse_policy_toml(bad_implicit).is_err());
    }

    #[test]
    fn rejects_duplicate_rule_ids_and_empty_patterns() {
        let dup = "version = 1\n[[rules]]\nid = \"r1\"\naction = \"block\"\n[[rules]]\nid = \"r1\"\naction = \"reject\"\n";
        assert!(parse_policy_toml(dup).is_err());

        let empty_pat = "version = 1\n[[rules]]\nid = \"r1\"\naction = \"allow\"\ninterfaces = { mode = \"subset\", patterns = [] }\n";
        assert!(parse_policy_toml(empty_pat).is_err());
    }

    #[test]
    fn rejects_defaults_in_dropin_fragment_and_roundtrips_control_chars() {
        let frag_with_defaults = "version = 1\n[defaults]\nimplicit_action = \"reject\"\n";
        assert!(parse_policy_toml_fragment(frag_with_defaults).is_err());

        let policy = Policy {
            defaults: PolicyDefaults::default(),
            rules: vec![PolicyRule {
                id: String::from("ctrl-char-device"),
                action: Action::Allow,
                device_id: None,
                name: Some(String::from("Dev\x01Name\x1fEnd")),
                serial: Some(String::from("SN\x07")),
                hash: None,
                parent_hash: None,
                via_port: None,
                connect_type: None,
                interfaces: None,
                allow_interfaces: None,
            }],
        };
        let rendered = render_policy_toml(&policy);
        let reparsed = parse_policy_toml(&rendered).unwrap();
        assert_eq!(reparsed.rules.first().unwrap().name.as_deref(), Some("Dev\x01Name\x1fEnd"));
        assert_eq!(reparsed.rules.first().unwrap().serial.as_deref(), Some("SN\x07"));
    }
}
