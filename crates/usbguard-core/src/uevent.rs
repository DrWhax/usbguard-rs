//! Pure, `#![forbid(unsafe_code)]` Linux kernel `NETLINK_KOBJECT_UEVENT` parser.
//!
//! Improvements over C++ `UEventParser`:
//! - Accepts `_` in attribute keys (e.g., `SYNTH_UUID`, `PCI_CLASS`, `OF_NAME`),
//!   preventing valid kernel/systemd uevents from being silently dropped.
//! - Rejects `..` path traversal components in `DEVPATH`.
//! - Strictly verifies header `ACTION`/`DEVPATH` match attribute lines.

use std::collections::BTreeMap;
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UEventAction {
    Add,
    Remove,
    Change,
    Bind,
    Unbind,
    Other(String),
}

impl UEventAction {
    #[must_use]
    pub fn parse(s: &str) -> Self {
        match s {
            "add" => Self::Add,
            "remove" => Self::Remove,
            "change" => Self::Change,
            "bind" => Self::Bind,
            "unbind" => Self::Unbind,
            other => Self::Other(other.to_owned()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelUEvent {
    pub action: UEventAction,
    pub devpath: String,
    pub subsystem: String,
    pub devtype: Option<String>,
    pub attributes: BTreeMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UEventParseError {
    EmptyInput,
    InvalidUtf8,
    InvalidHeader,
    HeaderMismatch { key: &'static str },
    InvalidAttributeKey(String),
    MissingRequiredField(&'static str),
    InvalidDevpath(String),
}

impl fmt::Display for UEventParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for UEventParseError {}

/// Parses a NUL-delimited kernel netlink uevent datagram (`ACTION@DEVPATH\0KEY=VAL\0...`).
pub fn parse_netlink_uevent(raw: &[u8]) -> Result<KernelUEvent, UEventParseError> {
    if raw.is_empty() {
        return Err(UEventParseError::EmptyInput);
    }
    let mut parts = raw.split(|&b| b == 0);
    let header_bytes = parts.next().ok_or(UEventParseError::EmptyInput)?;
    let header = std::str::from_utf8(header_bytes).map_err(|_| UEventParseError::InvalidUtf8)?;
    let (hdr_action, hdr_devpath) = header
        .split_once('@')
        .ok_or(UEventParseError::InvalidHeader)?;

    validate_devpath(hdr_devpath)?;

    let mut attributes = BTreeMap::new();
    for item in parts {
        if item.is_empty() {
            continue;
        }
        let line = std::str::from_utf8(item).map_err(|_| UEventParseError::InvalidUtf8)?;
        let (k, v) = line
            .split_once('=')
            .ok_or_else(|| UEventParseError::InvalidAttributeKey(line.to_owned()))?;
        if !is_valid_uevent_key(k) {
            return Err(UEventParseError::InvalidAttributeKey(k.to_owned()));
        }
        if k == "ACTION" && v != hdr_action {
            return Err(UEventParseError::HeaderMismatch { key: "ACTION" });
        }
        if k == "DEVPATH" && v != hdr_devpath {
            return Err(UEventParseError::HeaderMismatch { key: "DEVPATH" });
        }
        attributes.insert(k.to_owned(), v.to_owned());
    }

    let subsystem = attributes
        .get("SUBSYSTEM")
        .cloned()
        .ok_or(UEventParseError::MissingRequiredField("SUBSYSTEM"))?;
    let devtype = attributes.get("DEVTYPE").cloned();

    Ok(KernelUEvent {
        action: UEventAction::parse(hdr_action),
        devpath: hdr_devpath.to_owned(),
        subsystem,
        devtype,
        attributes,
    })
}

/// Parses a newline-delimited sysfs `uevent` file (`KEY=VAL\n...`).
pub fn parse_sysfs_uevent_file(text: &str) -> Result<BTreeMap<String, String>, UEventParseError> {
    let mut attributes = BTreeMap::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let (k, v) = trimmed
            .split_once('=')
            .ok_or_else(|| UEventParseError::InvalidAttributeKey(trimmed.to_owned()))?;
        if !is_valid_uevent_key(k) {
            return Err(UEventParseError::InvalidAttributeKey(k.to_owned()));
        }
        attributes.insert(k.to_owned(), v.to_owned());
    }
    Ok(attributes)
}

fn is_valid_uevent_key(key: &str) -> bool {
    let mut chars = key.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !first.is_ascii_uppercase() {
        return false;
    }
    chars.all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
}

/// Ensures `DEVPATH` is rooted at `/` and contains no `..` traversal components.
pub fn validate_devpath(devpath: &str) -> Result<(), UEventParseError> {
    if !devpath.starts_with('/') || devpath.contains('\0') {
        return Err(UEventParseError::InvalidDevpath(devpath.to_owned()));
    }
    for comp in devpath.split('/') {
        if comp == ".." {
            return Err(UEventParseError::InvalidDevpath(devpath.to_owned()));
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn parses_kernel_uevent_including_underscore_keys() {
        let raw = b"add@/devices/pci0/usb1/1-1\0ACTION=add\0DEVPATH=/devices/pci0/usb1/1-1\0SUBSYSTEM=usb\0DEVTYPE=usb_device\0SYNTH_UUID=1234-5678\0";
        let ev = parse_netlink_uevent(raw).unwrap();
        assert_eq!(ev.action, UEventAction::Add);
        assert_eq!(ev.subsystem, "usb");
        assert_eq!(ev.devtype.as_deref(), Some("usb_device"));
        assert_eq!(
            ev.attributes.get("SYNTH_UUID").map(String::as_str),
            Some("1234-5678")
        );
    }

    #[test]
    fn rejects_devpath_traversal_and_header_mismatch() {
        let traversal = b"add@/devices/../../etc/passwd\0SUBSYSTEM=usb\0";
        assert!(matches!(
            parse_netlink_uevent(traversal),
            Err(UEventParseError::InvalidDevpath(_))
        ));

        let mismatch = b"add@/devices/usb1\0ACTION=remove\0SUBSYSTEM=usb\0";
        assert_eq!(
            parse_netlink_uevent(mismatch),
            Err(UEventParseError::HeaderMismatch { key: "ACTION" })
        );
    }
}
