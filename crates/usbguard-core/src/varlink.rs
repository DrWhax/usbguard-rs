//! Pure, `#![forbid(unsafe_code)]` Varlink protocol codec (`org.usbguardrs.Manager`).
//!
//! Wire format per the Varlink specification: UTF-8 JSON objects delimited by a
//! single NUL byte (`0x00`), capped at `MAX_VARLINK_MESSAGE_BYTES` (64 KiB) to
//! prevent memory exhaustion DoS.

use std::fmt;

use crate::device::DeviceSnapshot;
use crate::policy::{Action, InterfaceMatcher, PolicyRule};
use crate::thunderbolt::ThunderboltDeviceStatus;

pub const MAX_VARLINK_MESSAGE_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VarlinkMethod {
    ListDevices,
    ListRules,
    GetAuditLog,
    ReloadPolicy,
    SetTemporaryOverride {
        hash: String,
        action: Action,
        ttl_secs: u64,
        reason: String,
    },
    AllowDevicePermanently {
        hash: String,
        include_port: bool,
    },
    ListThunderboltDevices,
    /// `action` is `Allow` or `Block`.
    SetThunderboltOverride {
        hash: String,
        action: Action,
        ttl_secs: u64,
        reason: String,
    },
    /// Adds an allow rule for the device (unless one already allows it) and, on a
    /// `secure` domain, enrolls a key.
    AllowThunderboltPermanently {
        hash: String,
    },
}

/// Parameters shared by both override methods.
fn parse_override_params(
    params: &str,
    allowed_actions: &[(&str, Action)],
) -> Result<(String, Action, u64, String), VarlinkError> {
    let hash = extract_json_string(params, "hash")?
        .ok_or_else(|| VarlinkError::InvalidParameter(String::from("missing 'hash'")))?;
    let action_str = extract_json_string(params, "action")?
        .ok_or_else(|| VarlinkError::InvalidParameter(String::from("missing 'action'")))?;
    let action = allowed_actions
        .iter()
        .find(|(name, _)| *name == action_str)
        .map(|(_, a)| *a)
        .ok_or_else(|| VarlinkError::InvalidParameter(format!("invalid action '{action_str}'")))?;
    let ttl_secs = extract_json_u64(params, "ttl_secs")?
        .ok_or_else(|| VarlinkError::InvalidParameter(String::from("missing 'ttl_secs'")))?;
    if ttl_secs == 0 || ttl_secs > 86_400 {
        return Err(VarlinkError::InvalidParameter(String::from(
            "ttl_secs must be between 1 and 86400",
        )));
    }
    let reason = extract_json_string(params, "reason")?.unwrap_or_default();
    if reason.len() > 256 {
        return Err(VarlinkError::InvalidParameter(String::from(
            "reason must be at most 256 bytes",
        )));
    }
    Ok((hash, action, ttl_secs, reason))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VarlinkError {
    MessageTooLarge,
    InvalidUtf8,
    InvalidJson(String),
    UnknownMethod(String),
    InvalidParameter(String),
}

impl fmt::Display for VarlinkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for VarlinkError {}

/// Parses a single Varlink JSON request (without trailing NUL).
pub fn parse_request(raw: &[u8]) -> Result<VarlinkMethod, VarlinkError> {
    if raw.len() > MAX_VARLINK_MESSAGE_BYTES {
        return Err(VarlinkError::MessageTooLarge);
    }
    let text = std::str::from_utf8(raw).map_err(|_| VarlinkError::InvalidUtf8)?;
    let trimmed = text.trim();
    if !trimmed.starts_with('{') || !trimmed.ends_with('}') {
        return Err(VarlinkError::InvalidJson(String::from(
            "expected JSON object",
        )));
    }

    let method = extract_json_string(trimmed, "method")?
        .ok_or_else(|| VarlinkError::InvalidJson(String::from("missing 'method'")))?;

    match method.as_str() {
        "org.usbguardrs.Manager.ListDevices" => Ok(VarlinkMethod::ListDevices),
        "org.usbguardrs.Manager.ListRules" => Ok(VarlinkMethod::ListRules),
        "org.usbguardrs.Manager.GetAuditLog" => Ok(VarlinkMethod::GetAuditLog),
        "org.usbguardrs.Manager.ReloadPolicy" => Ok(VarlinkMethod::ReloadPolicy),
        "org.usbguardrs.Manager.SetTemporaryOverride" => {
            let params = extract_json_object(trimmed, "parameters")?
                .ok_or_else(|| VarlinkError::InvalidParameter(String::from("missing 'parameters'")))?;
            let hash = extract_json_string(&params, "hash")?
                .ok_or_else(|| VarlinkError::InvalidParameter(String::from("missing 'hash'")))?;
            let action_str = extract_json_string(&params, "action")?
                .ok_or_else(|| VarlinkError::InvalidParameter(String::from("missing 'action'")))?;
            let action = match action_str.as_str() {
                "allow" => Action::Allow,
                "block" => Action::Block,
                "reject" => Action::Reject,
                other => {
                    return Err(VarlinkError::InvalidParameter(format!(
                        "invalid action '{other}'"
                    )));
                }
            };
            let ttl_secs = extract_json_u64(&params, "ttl_secs")?.ok_or_else(|| {
                VarlinkError::InvalidParameter(String::from("missing 'ttl_secs'"))
            })?;
            if ttl_secs == 0 || ttl_secs > 86_400 {
                return Err(VarlinkError::InvalidParameter(String::from(
                    "ttl_secs must be between 1 and 86400",
                )));
            }
            let reason = extract_json_string(&params, "reason")?.unwrap_or_default();
            if reason.len() > 256 {
                return Err(VarlinkError::InvalidParameter(String::from(
                    "reason must be at most 256 bytes",
                )));
            }
            Ok(VarlinkMethod::SetTemporaryOverride {
                hash,
                action,
                ttl_secs,
                reason,
            })
        }
        "org.usbguardrs.Manager.AllowDevicePermanently" => {
            let params = extract_json_object(trimmed, "parameters")?
                .ok_or_else(|| VarlinkError::InvalidParameter(String::from("missing 'parameters'")))?;
            let hash = extract_json_string(&params, "hash")?
                .ok_or_else(|| VarlinkError::InvalidParameter(String::from("missing 'hash'")))?;
            let include_port = extract_json_bool(&params, "include_port")?.unwrap_or(false);
            Ok(VarlinkMethod::AllowDevicePermanently { hash, include_port })
        }
        "org.usbguardrs.Manager.ListThunderboltDevices" => Ok(VarlinkMethod::ListThunderboltDevices),
        "org.usbguardrs.Manager.SetThunderboltOverride" => {
            let params = extract_json_object(trimmed, "parameters")?
                .ok_or_else(|| VarlinkError::InvalidParameter(String::from("missing 'parameters'")))?;
            let (hash, action, ttl_secs, reason) =
                parse_override_params(&params, &[("allow", Action::Allow), ("block", Action::Block)])?;
            Ok(VarlinkMethod::SetThunderboltOverride {
                hash,
                action,
                ttl_secs,
                reason,
            })
        }
        "org.usbguardrs.Manager.AllowThunderboltPermanently" => {
            let params = extract_json_object(trimmed, "parameters")?
                .ok_or_else(|| VarlinkError::InvalidParameter(String::from("missing 'parameters'")))?;
            let hash = extract_json_string(&params, "hash")?
                .ok_or_else(|| VarlinkError::InvalidParameter(String::from("missing 'hash'")))?;
            Ok(VarlinkMethod::AllowThunderboltPermanently { hash })
        }
        other => Err(VarlinkError::UnknownMethod(other.to_owned())),
    }
}

/// Encodes a Varlink request with trailing NUL framing byte.
#[must_use]
pub fn encode_request(method: &VarlinkMethod) -> Vec<u8> {
    let mut out = String::with_capacity(128);
    match method {
        VarlinkMethod::ListDevices => {
            out.push_str(r#"{"method":"org.usbguardrs.Manager.ListDevices","parameters":{}}"#);
        }
        VarlinkMethod::ListRules => {
            out.push_str(r#"{"method":"org.usbguardrs.Manager.ListRules","parameters":{}}"#);
        }
        VarlinkMethod::GetAuditLog => {
            out.push_str(r#"{"method":"org.usbguardrs.Manager.GetAuditLog","parameters":{}}"#);
        }
        VarlinkMethod::ReloadPolicy => {
            out.push_str(r#"{"method":"org.usbguardrs.Manager.ReloadPolicy","parameters":{}}"#);
        }
        VarlinkMethod::SetTemporaryOverride {
            hash,
            action,
            ttl_secs,
            reason,
        } => {
            let act = match action {
                Action::Allow => "allow",
                Action::Block => "block",
                Action::Reject => "reject",
            };
            out.push_str(
                r#"{"method":"org.usbguardrs.Manager.SetTemporaryOverride","parameters":{"hash":"#,
            );
            push_json_str(&mut out, hash);
            out.push_str(r#","action":"#);
            push_json_str(&mut out, act);
            out.push_str(r#","ttl_secs":"#);
            out.push_str(&ttl_secs.to_string());
            out.push_str(r#","reason":"#);
            push_json_str(&mut out, reason);
            out.push_str("}}");
        }
        VarlinkMethod::AllowDevicePermanently { hash, include_port } => {
            out.push_str(
                r#"{"method":"org.usbguardrs.Manager.AllowDevicePermanently","parameters":{"hash":"#,
            );
            push_json_str(&mut out, hash);
            out.push_str(r#","include_port":"#);
            out.push_str(if *include_port { "true" } else { "false" });
            out.push_str("}}");
        }
        VarlinkMethod::ListThunderboltDevices => {
            out.push_str(
                r#"{"method":"org.usbguardrs.Manager.ListThunderboltDevices","parameters":{}}"#,
            );
        }
        VarlinkMethod::SetThunderboltOverride {
            hash,
            action,
            ttl_secs,
            reason,
        } => {
            let act = if *action == Action::Allow { "allow" } else { "block" };
            out.push_str(
                r#"{"method":"org.usbguardrs.Manager.SetThunderboltOverride","parameters":{"hash":"#,
            );
            push_json_str(&mut out, hash);
            out.push_str(r#","action":"#);
            push_json_str(&mut out, act);
            out.push_str(r#","ttl_secs":"#);
            out.push_str(&ttl_secs.to_string());
            out.push_str(r#","reason":"#);
            push_json_str(&mut out, reason);
            out.push_str("}}");
        }
        VarlinkMethod::AllowThunderboltPermanently { hash } => {
            out.push_str(
                r#"{"method":"org.usbguardrs.Manager.AllowThunderboltPermanently","parameters":{"hash":"#,
            );
            push_json_str(&mut out, hash);
            out.push_str("}}");
        }
    }
    let mut bytes = out.into_bytes();
    bytes.push(0);
    bytes
}

/// Encodes a Varlink success response (`{"parameters":<raw_json_obj>}\0`).
#[must_use]
pub fn encode_ok_response(parameters_json: &str) -> Vec<u8> {
    let mut bytes = format!("{{\"parameters\":{parameters_json}}}").into_bytes();
    bytes.push(0);
    bytes
}

/// Encodes a Varlink error response (`{"error":"...","parameters":{"message":"..."}}\0`).
#[must_use]
pub fn encode_error_response(error_name: &str, message: &str) -> Vec<u8> {
    let mut out = String::from(r#"{"error":"#);
    push_json_str(&mut out, error_name);
    out.push_str(r#","parameters":{"message":"#);
    push_json_str(&mut out, message);
    out.push_str("}}");
    let mut bytes = out.into_bytes();
    bytes.push(0);
    bytes
}

/// Escapes a string as an RFC 8259 JSON string literal.
pub fn push_json_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn find_top_level_key<'a>(obj: &'a str, target_key: &str) -> Result<Option<&'a str>, VarlinkError> {
    let inner = obj
        .trim()
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .ok_or_else(|| VarlinkError::InvalidJson(String::from("not a JSON object")))?;

    let bytes = inner.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        skip_ws(bytes, &mut i);
        if i >= bytes.len() {
            break;
        }
        if bytes.get(i) == Some(&b',') {
            i = i.saturating_add(1);
            continue;
        }
        let key = parse_string_at(inner, &mut i)?;
        skip_ws(bytes, &mut i);
        if bytes.get(i) != Some(&b':') {
            return Err(VarlinkError::InvalidJson(String::from("expected ':'")));
        }
        i = i.saturating_add(1);
        skip_ws(bytes, &mut i);
        let val_start = i;
        skip_json_value(inner, &mut i)?;
        if key == target_key {
            return Ok(inner.get(val_start..i));
        }
    }
    Ok(None)
}

fn extract_json_string(obj: &str, key: &str) -> Result<Option<String>, VarlinkError> {
    let Some(raw_val) = find_top_level_key(obj, key)? else {
        return Ok(None);
    };
    let mut pos = 0usize;
    let s = parse_string_at(raw_val, &mut pos)?;
    Ok(Some(s))
}

fn extract_json_object(obj: &str, key: &str) -> Result<Option<String>, VarlinkError> {
    let Some(raw_val) = find_top_level_key(obj, key)? else {
        return Ok(None);
    };
    let trimmed = raw_val.trim();
    if !trimmed.starts_with('{') || !trimmed.ends_with('}') {
        return Err(VarlinkError::InvalidJson(format!(
            "field '{key}' must be an object"
        )));
    }
    Ok(Some(trimmed.to_owned()))
}

/// Encodes a slice of `DeviceSnapshot`s into a JSON object (`{"devices":[...]}`).
#[must_use]
pub fn encode_devices_json(devices: &[DeviceSnapshot]) -> String {
    let mut out = String::from("{\"devices\":[");
    for (idx, d) in devices.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"sysfs_path\":");
        push_json_str(&mut out, &d.sysfs_path);
        out.push_str(",\"port\":");
        push_json_str(&mut out, &d.port);
        out.push_str(",\"device_id\":");
        push_json_str(&mut out, &d.device_id.to_string());
        out.push_str(",\"name\":");
        push_json_str(&mut out, &d.name);
        out.push_str(",\"serial\":");
        push_json_str(&mut out, &d.serial);
        out.push_str(",\"hash\":");
        push_json_str(&mut out, &d.hash.to_string());
        out.push_str(",\"authorized\":");
        out.push_str(if d.authorized { "true" } else { "false" });
        out.push_str(",\"is_controller\":");
        out.push_str(if d.is_controller { "true" } else { "false" });
        out.push_str(",\"interfaces\":[");
        for (i_idx, iface) in d.interfaces.iter().enumerate() {
            if i_idx > 0 {
                out.push(',');
            }
            push_json_str(&mut out, &iface.class.to_string());
        }
        out.push_str("]}");
    }
    out.push_str("]}");
    out
}

/// Encodes Thunderbolt device statuses (`{"devices":[...]}`). Never contains key material.
#[must_use]
pub fn encode_thunderbolt_devices_json(devices: &[ThunderboltDeviceStatus]) -> String {
    let opt_str = |out: &mut String, v: Option<&str>| match v {
        Some(s) => push_json_str(out, s),
        None => out.push_str("null"),
    };
    let id = |v: Option<u16>| v.map_or_else(|| String::from("----"), |v| format!("{v:04x}"));
    let mut out = String::from("{\"devices\":[");
    for (idx, st) in devices.iter().enumerate() {
        let d = &st.device;
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"sysfs_path\":");
        push_json_str(&mut out, &d.sysfs_path);
        out.push_str(",\"name\":");
        push_json_str(&mut out, &d.name);
        out.push_str(",\"domain\":");
        push_json_str(&mut out, &st.domain);
        out.push_str(",\"security\":");
        push_json_str(&mut out, st.security.as_str());
        out.push_str(",\"enforced\":");
        out.push_str(if st.not_enforced_reason.is_none() { "true" } else { "false" });
        out.push_str(",\"not_enforced_reason\":");
        opt_str(&mut out, st.not_enforced_reason.as_deref());
        out.push_str(",\"hash\":");
        push_json_str(&mut out, &d.hash.to_string());
        out.push_str(",\"unique_id\":");
        push_json_str(&mut out, &d.unique_id);
        out.push_str(",\"device_id\":");
        push_json_str(&mut out, &format!("{}:{}", id(d.vendor), id(d.device)));
        out.push_str(",\"vendor_name\":");
        push_json_str(&mut out, &d.vendor_name);
        out.push_str(",\"device_name\":");
        push_json_str(&mut out, &d.device_name);
        out.push_str(",\"generation\":");
        match d.generation {
            Some(g) => out.push_str(&g.to_string()),
            None => out.push_str("null"),
        }
        out.push_str(",\"authorized\":");
        out.push_str(&d.authorized.as_u8().to_string());
        out.push_str(",\"boot\":");
        out.push_str(if d.boot { "true" } else { "false" });
        out.push_str(",\"key_supported\":");
        out.push_str(if d.key_supported { "true" } else { "false" });
        out.push_str(",\"key_stored\":");
        match st.key_stored {
            Some(true) => out.push_str("true"),
            Some(false) => out.push_str("false"),
            None => out.push_str("null"),
        }
        out.push_str(",\"revocable\":");
        out.push_str(if st.revocable { "true" } else { "false" });
        out.push_str(",\"decision\":");
        match &st.decision {
            Some(dec) => {
                out.push_str("{\"action\":");
                push_json_str(&mut out, if dec.action == Action::Allow { "allow" } else { "block" });
                out.push_str(",\"key\":");
                push_json_str(
                    &mut out,
                    match dec.key {
                        crate::thunderbolt::KeyMode::Required => "required",
                        crate::thunderbolt::KeyMode::None => "none",
                    },
                );
                out.push_str(",\"source\":");
                push_json_str(&mut out, &format!("{:?}", dec.source));
                out.push('}');
            }
            None => out.push_str("null"),
        }
        out.push_str(",\"override\":");
        match st.override_action {
            Some((action, secs)) => {
                out.push_str("{\"action\":");
                push_json_str(&mut out, if action == Action::Allow { "allow" } else { "block" });
                out.push_str(",\"expires_in_secs\":");
                out.push_str(&secs.to_string());
                out.push('}');
            }
            None => out.push_str("null"),
        }
        out.push_str(",\"challenge_failed\":");
        out.push_str(if st.challenge_failed { "true" } else { "false" });
        out.push('}');
    }
    out.push_str("]}");
    out
}

/// Encodes a slice of `PolicyRule`s into a JSON object (`{"rules":[...]}`).
#[must_use]
pub fn encode_rules_json(rules: &[PolicyRule]) -> String {
    let mut out = String::from("{\"rules\":[");
    for (idx, rule) in rules.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"id\":");
        push_json_str(&mut out, &rule.id);
        out.push_str(",\"action\":");
        push_json_str(&mut out, &format!("{:?}", rule.action));
        out.push_str(",\"device_id\":");
        match rule.device_id {
            Some(pat) => {
                let v = pat
                    .vendor
                    .map_or_else(|| String::from("*"), |x| format!("{x:04x}"));
                let p = pat
                    .product
                    .map_or_else(|| String::from("*"), |x| format!("{x:04x}"));
                push_json_str(&mut out, &format!("{v}:{p}"));
            }
            None => push_json_str(&mut out, "*:*"),
        }
        out.push_str(",\"name\":");
        push_json_str(&mut out, rule.name.as_deref().unwrap_or(""));
        out.push_str(",\"interfaces\":");
        let iface_summary = match &rule.interfaces {
            Some(InterfaceMatcher::Exact(ps)) => format!("exact({})", ps.len()),
            Some(InterfaceMatcher::Subset(ps)) => format!("subset({})", ps.len()),
            Some(InterfaceMatcher::ContainsAny(ps)) => format!("contains_any({})", ps.len()),
            None => String::from("any"),
        };
        push_json_str(&mut out, &iface_summary);
        out.push('}');
    }
    out.push_str("]}");
    out
}

fn extract_json_u64(obj: &str, key: &str) -> Result<Option<u64>, VarlinkError> {
    let Some(raw_val) = find_top_level_key(obj, key)? else {
        return Ok(None);
    };
    let n = raw_val
        .trim()
        .parse::<u64>()
        .map_err(|_| VarlinkError::InvalidParameter(format!("field '{key}' must be integer")))?;
    Ok(Some(n))
}

fn extract_json_bool(obj: &str, key: &str) -> Result<Option<bool>, VarlinkError> {
    let Some(raw_val) = find_top_level_key(obj, key)? else {
        return Ok(None);
    };
    match raw_val.trim() {
        "true" => Ok(Some(true)),
        "false" => Ok(Some(false)),
        _ => Err(VarlinkError::InvalidParameter(format!(
            "field '{key}' must be boolean"
        ))),
    }
}

fn skip_ws(bytes: &[u8], i: &mut usize) {
    while let Some(&b) = bytes.get(*i) {
        if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
            *i = i.saturating_add(1);
        } else {
            break;
        }
    }
}

fn parse_string_at(s: &str, i: &mut usize) -> Result<String, VarlinkError> {
    let bytes = s.as_bytes();
    if bytes.get(*i) != Some(&b'"') {
        return Err(VarlinkError::InvalidJson(String::from(
            "expected JSON string",
        )));
    }
    *i = i.saturating_add(1);
    let mut out = String::new();
    let tail = s
        .get(*i..)
        .ok_or_else(|| VarlinkError::InvalidJson(String::from("unexpected EOF")))?;
    let mut chars = tail.char_indices();
    while let Some((rel, ch)) = chars.next() {
        if ch == '"' {
            *i = i.saturating_add(rel).saturating_add(1);
            return Ok(out);
        }
        if ch == '\\' {
            let Some((_, esc)) = chars.next() else {
                return Err(VarlinkError::InvalidJson(String::from(
                    "unterminated escape",
                )));
            };
            match esc {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                '/' => out.push('/'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                other => {
                    return Err(VarlinkError::InvalidJson(format!(
                        "unsupported escape '\\{other}'"
                    )));
                }
            }
        } else {
            out.push(ch);
        }
    }
    Err(VarlinkError::InvalidJson(String::from(
        "unterminated string",
    )))
}

fn skip_json_value(s: &str, i: &mut usize) -> Result<(), VarlinkError> {
    let bytes = s.as_bytes();
    match bytes.get(*i) {
        Some(&b'"') => {
            let _ = parse_string_at(s, i)?;
            Ok(())
        }
        Some(&b'{') | Some(&b'[') => {
            let mut depth = 0usize;
            while *i < bytes.len() {
                match bytes.get(*i) {
                    Some(&b'"') => {
                        let _ = parse_string_at(s, i)?;
                    }
                    Some(&b'{') | Some(&b'[') => {
                        depth = depth.saturating_add(1);
                        *i = i.saturating_add(1);
                    }
                    Some(&b'}') | Some(&b']') => {
                        depth = depth.saturating_sub(1);
                        *i = i.saturating_add(1);
                        if depth == 0 {
                            return Ok(());
                        }
                    }
                    Some(_) => *i = i.saturating_add(1),
                    None => break,
                }
            }
            Err(VarlinkError::InvalidJson(String::from(
                "unterminated composite value",
            )))
        }
        Some(_) => {
            while let Some(&b) = bytes.get(*i) {
                if matches!(b, b',' | b'}' | b']' | b' ' | b'\t' | b'\r' | b'\n') {
                    break;
                }
                *i = i.saturating_add(1);
            }
            Ok(())
        }
        None => Err(VarlinkError::InvalidJson(String::from("missing value"))),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn roundtrips_varlink_override_request() {
        let req = VarlinkMethod::SetTemporaryOverride {
            hash: "sha256:0123".into(),
            action: Action::Allow,
            ttl_secs: 300,
            reason: "admin \"temp\" grant".into(),
        };
        let encoded = encode_request(&req);
        assert_eq!(encoded.last(), Some(&0));
        let parsed = parse_request(encoded.strip_suffix(&[0]).unwrap()).unwrap();
        assert_eq!(parsed, req);
    }

    #[test]
    fn roundtrips_thunderbolt_requests() {
        for req in [
            VarlinkMethod::ListThunderboltDevices,
            VarlinkMethod::SetThunderboltOverride {
                hash: "sha256:ab".into(),
                action: Action::Block,
                ttl_secs: 60,
                reason: "dock \"x\"".into(),
            },
            VarlinkMethod::AllowThunderboltPermanently { hash: "sha256:cd".into() },
        ] {
            let encoded = encode_request(&req);
            assert_eq!(parse_request(encoded.strip_suffix(&[0]).unwrap()).unwrap(), req);
        }
    }

    #[test]
    fn thunderbolt_override_rejects_reject_and_bad_ttl() {
        let reject = br#"{"method":"org.usbguardrs.Manager.SetThunderboltOverride","parameters":{"hash":"x","action":"reject","ttl_secs":5}}"#;
        assert!(matches!(parse_request(reject), Err(VarlinkError::InvalidParameter(_))));
        let ttl = br#"{"method":"org.usbguardrs.Manager.SetThunderboltOverride","parameters":{"hash":"x","action":"allow","ttl_secs":86401}}"#;
        assert!(matches!(parse_request(ttl), Err(VarlinkError::InvalidParameter(_))));
    }

    #[test]
    fn rejects_oversized_or_invalid_ttl_varlink_messages() {
        let huge = vec![b'a'; MAX_VARLINK_MESSAGE_BYTES + 1];
        assert_eq!(parse_request(&huge), Err(VarlinkError::MessageTooLarge));

        let bad_ttl = br#"{"method":"org.usbguardrs.Manager.SetTemporaryOverride","parameters":{"hash":"x","action":"allow","ttl_secs":0}}"#;
        assert!(matches!(
            parse_request(bad_ttl),
            Err(VarlinkError::InvalidParameter(_))
        ));
    }
}
