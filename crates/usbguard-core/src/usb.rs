//! Typed USB identifiers, interface patterns, and strict binary descriptor parser.

use std::fmt;

/// USB Vendor/Product ID stored as parsed `u16` values (eliminating case-sensitive
/// hex string mismatches).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UsbDeviceId {
    pub vendor: u16,
    pub product: u16,
}

impl UsbDeviceId {
    #[must_use]
    pub const fn new(vendor: u16, product: u16) -> Self {
        Self { vendor, product }
    }

    /// Parses `"vvvv:pppp"` case-insensitively.
    pub fn parse(input: &str) -> Result<Self, UsbParseError> {
        let (v, p) = input
            .split_once(':')
            .ok_or(UsbParseError::InvalidDeviceId)?;
        if v.len() != 4 || p.len() != 4 {
            return Err(UsbParseError::InvalidDeviceId);
        }
        let vendor = u16::from_str_radix(v, 16).map_err(|_| UsbParseError::InvalidDeviceId)?;
        let product = u16::from_str_radix(p, 16).map_err(|_| UsbParseError::InvalidDeviceId)?;
        Ok(Self { vendor, product })
    }
}

impl fmt::Display for UsbDeviceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:04x}:{:04x}", self.vendor, self.product)
    }
}

/// Optional vendor/product matcher with explicit wildcarding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DeviceIdPattern {
    pub vendor: Option<u16>,
    pub product: Option<u16>,
}

impl DeviceIdPattern {
    /// Creates a pattern; rejects wildcard vendor with concrete product.
    pub fn new(vendor: Option<u16>, product: Option<u16>) -> Result<Self, UsbParseError> {
        if vendor.is_none() && product.is_some() {
            return Err(UsbParseError::InvalidDeviceId);
        }
        Ok(Self { vendor, product })
    }

    #[must_use]
    pub const fn matches(self, device: UsbDeviceId) -> bool {
        if let Some(v) = self.vendor
            && v != device.vendor
        {
            return false;
        }
        if let Some(p) = self.product
            && p != device.product
        {
            return false;
        }
        true
    }
}

/// Concrete USB interface class triple (`bInterfaceClass:bInterfaceSubClass:bInterfaceProtocol`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct UsbInterfaceClass {
    pub class: u8,
    pub subclass: u8,
    pub protocol: u8,
}

impl UsbInterfaceClass {
    #[must_use]
    pub const fn new(class: u8, subclass: u8, protocol: u8) -> Self {
        Self {
            class,
            subclass,
            protocol,
        }
    }

    #[must_use]
    pub const fn is_hub(self) -> bool {
        self.class == 0x09 && self.subclass == 0x00
    }

    #[must_use]
    pub const fn is_hid(self) -> bool {
        self.class == 0x03
    }
}

impl fmt::Display for UsbInterfaceClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:02x}:{:02x}:{:02x}",
            self.class, self.subclass, self.protocol
        )
    }
}

/// Typed interface pattern supporting `cc:ss:pp`, `cc:ss:*`, or `cc:*:*`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct InterfacePattern {
    pub class: u8,
    pub subclass: Option<u8>,
    pub protocol: Option<u8>,
}

impl InterfacePattern {
    /// Parses `"cc:ss:pp"`, `"cc:ss:*"`, or `"cc:*:*"` case-insensitively.
    pub fn parse(input: &str) -> Result<Self, UsbParseError> {
        let mut parts = input.split(':');
        let c = parts.next().ok_or(UsbParseError::InvalidInterfacePattern)?;
        let s = parts.next().ok_or(UsbParseError::InvalidInterfacePattern)?;
        let p = parts.next().ok_or(UsbParseError::InvalidInterfacePattern)?;
        if parts.next().is_some() {
            return Err(UsbParseError::InvalidInterfacePattern);
        }

        let class = parse_hex_u8(c)?;
        let subclass = if s == "*" {
            None
        } else {
            Some(parse_hex_u8(s)?)
        };
        let protocol = if p == "*" {
            None
        } else {
            Some(parse_hex_u8(p)?)
        };

        if subclass.is_none() && protocol.is_some() {
            return Err(UsbParseError::InvalidInterfacePattern);
        }

        Ok(Self {
            class,
            subclass,
            protocol,
        })
    }

    #[must_use]
    pub const fn matches(self, iface: UsbInterfaceClass) -> bool {
        if self.class != iface.class {
            return false;
        }
        if let Some(s) = self.subclass
            && s != iface.subclass
        {
            return false;
        }
        if let Some(p) = self.protocol
            && p != iface.protocol
        {
            return false;
        }
        true
    }
}

fn parse_hex_u8(s: &str) -> Result<u8, UsbParseError> {
    if s.len() != 2 {
        return Err(UsbParseError::InvalidInterfacePattern);
    }
    u8::from_str_radix(s, 16).map_err(|_| UsbParseError::InvalidInterfacePattern)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UsbParseError {
    InvalidDeviceId,
    InvalidInterfacePattern,
    TruncatedHeader,
    InvalidLength(u8),
    TruncatedBody { expected: usize, available: usize },
    UnexpectedDescriptorSize { descriptor_type: u8, size: u8 },
    MultipleDeviceDescriptors,
    MissingDeviceDescriptor,
    MissingConfigurationDescriptor,
    MissingInterfaceDescriptor,
    TooManyDescriptors,
}

impl fmt::Display for UsbParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for UsbParseError {}

const DESC_TYPE_DEVICE: u8 = 0x01;
const DESC_TYPE_CONFIGURATION: u8 = 0x02;
const DESC_TYPE_INTERFACE: u8 = 0x04;
const DESC_TYPE_ENDPOINT: u8 = 0x05;

const DEVICE_DESC_LEN: u8 = 18;
const CONFIG_DESC_LEN: u8 = 9;
const INTERFACE_DESC_LEN: u8 = 9;
const ENDPOINT_DESC_LEN: u8 = 7;
const MAX_DESCRIPTORS: usize = 4096;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedInterfaceDescriptor {
    pub interface_number: u8,
    pub alternate_setting: u8,
    pub num_endpoints: u8,
    pub class: UsbInterfaceClass,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedDescriptors {
    pub device_id: UsbDeviceId,
    pub bcd_device: u16,
    pub device_class: u8,
    pub interfaces: Vec<ParsedInterfaceDescriptor>,
}

/// Strictly parses a raw Linux `/sys/.../descriptors` binary stream.
///
/// Fails closed on truncated descriptors, invalid lengths, out-of-order
/// hierarchy (configuration without device, interface without configuration,
/// endpoint without interface), or multiple device descriptors.
pub fn parse_descriptors(raw: &[u8]) -> Result<ParsedDescriptors, UsbParseError> {
    let mut offset = 0usize;
    let mut descriptor_count = 0usize;
    let mut device_id: Option<UsbDeviceId> = None;
    let mut bcd_device = 0u16;
    let mut device_class = 0u8;
    let mut seen_config = false;
    let mut seen_interface = false;
    let mut interfaces = Vec::new();

    while offset < raw.len() {
        descriptor_count = descriptor_count
            .checked_add(1)
            .ok_or(UsbParseError::TooManyDescriptors)?;
        if descriptor_count > MAX_DESCRIPTORS {
            return Err(UsbParseError::TooManyDescriptors);
        }

        let remaining = raw.get(offset..).ok_or(UsbParseError::TruncatedHeader)?;
        let b_length = *remaining.first().ok_or(UsbParseError::TruncatedHeader)?;
        let b_type = *remaining.get(1).ok_or(UsbParseError::TruncatedHeader)?;

        if b_length < 2 {
            return Err(UsbParseError::InvalidLength(b_length));
        }

        let len = usize::from(b_length);
        let body = remaining
            .get(..len)
            .ok_or(UsbParseError::TruncatedBody {
                expected: len,
                available: remaining.len(),
            })?;

        match b_type {
            DESC_TYPE_DEVICE => {
                if b_length != DEVICE_DESC_LEN {
                    return Err(UsbParseError::UnexpectedDescriptorSize {
                        descriptor_type: b_type,
                        size: b_length,
                    });
                }
                if device_id.is_some() {
                    return Err(UsbParseError::MultipleDeviceDescriptors);
                }
                let vid = read_le_u16(body, 8)?;
                let pid = read_le_u16(body, 10)?;
                bcd_device = read_le_u16(body, 12)?;
                device_class = *body.get(4).ok_or(UsbParseError::TruncatedHeader)?;
                device_id = Some(UsbDeviceId::new(vid, pid));
                seen_config = false;
                seen_interface = false;
            }
            DESC_TYPE_CONFIGURATION => {
                // Mirror the kernel (`usb_parse_configuration`): only lengths BELOW the
                // standard size are invalid; longer descriptors are accepted and the
                // extra bytes ignored. Rejecting them here would let a device that the
                // kernel happily enumerates make the daemon's parser fail.
                if b_length < CONFIG_DESC_LEN {
                    return Err(UsbParseError::UnexpectedDescriptorSize {
                        descriptor_type: b_type,
                        size: b_length,
                    });
                }
                if device_id.is_none() {
                    return Err(UsbParseError::MissingDeviceDescriptor);
                }
                seen_config = true;
                seen_interface = false;
            }
            DESC_TYPE_INTERFACE => {
                // Kernel `usb_parse_interface` accepts `bLength >= USB_DT_INTERFACE_SIZE`.
                if b_length < INTERFACE_DESC_LEN {
                    return Err(UsbParseError::UnexpectedDescriptorSize {
                        descriptor_type: b_type,
                        size: b_length,
                    });
                }
                if !seen_config {
                    return Err(UsbParseError::MissingConfigurationDescriptor);
                }
                seen_interface = true;
                let iface = ParsedInterfaceDescriptor {
                    interface_number: *body.get(2).ok_or(UsbParseError::TruncatedHeader)?,
                    alternate_setting: *body.get(3).ok_or(UsbParseError::TruncatedHeader)?,
                    num_endpoints: *body.get(4).ok_or(UsbParseError::TruncatedHeader)?,
                    class: UsbInterfaceClass::new(
                        *body.get(5).ok_or(UsbParseError::TruncatedHeader)?,
                        *body.get(6).ok_or(UsbParseError::TruncatedHeader)?,
                        *body.get(7).ok_or(UsbParseError::TruncatedHeader)?,
                    ),
                };
                interfaces.push(iface);
            }
            DESC_TYPE_ENDPOINT => {
                // Kernel `usb_parse_endpoint` accepts any `bLength >= USB_DT_ENDPOINT_SIZE`.
                if b_length < ENDPOINT_DESC_LEN {
                    return Err(UsbParseError::UnexpectedDescriptorSize {
                        descriptor_type: b_type,
                        size: b_length,
                    });
                }
                if !seen_interface {
                    return Err(UsbParseError::MissingInterfaceDescriptor);
                }
            }
            _ => {
                // Class-specific or unknown descriptor: validated for framing above.
            }
        }

        offset = offset
            .checked_add(len)
            .ok_or(UsbParseError::TooManyDescriptors)?;
    }

    let device_id = device_id.ok_or(UsbParseError::MissingDeviceDescriptor)?;
    Ok(ParsedDescriptors {
        device_id,
        bcd_device,
        device_class,
        interfaces,
    })
}

fn read_le_u16(slice: &[u8], pos: usize) -> Result<u16, UsbParseError> {
    let lo = *slice.get(pos).ok_or(UsbParseError::TruncatedHeader)?;
    let hi = *slice
        .get(pos.checked_add(1).ok_or(UsbParseError::TruncatedHeader)?)
        .ok_or(UsbParseError::TruncatedHeader)?;
    Ok(u16::from_le_bytes([lo, hi]))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn device_id_parsing_is_case_insensitive() {
        let upper = UsbDeviceId::parse("0A1B:0C2D").unwrap();
        let lower = UsbDeviceId::parse("0a1b:0c2d").unwrap();
        assert_eq!(upper, lower);
        assert_eq!(upper.to_string(), "0a1b:0c2d");
    }

    #[test]
    fn interface_pattern_rejects_invalid_wildcard() {
        assert!(InterfacePattern::parse("03:*:01").is_err());
        let p = InterfacePattern::parse("03:*:*").unwrap();
        assert!(p.matches(UsbInterfaceClass::new(0x03, 0x01, 0x01)));
        assert!(!p.matches(UsbInterfaceClass::new(0x08, 0x06, 0x50)));
    }

    #[test]
    fn descriptor_parser_rejects_malformed_inputs() {
        assert_eq!(parse_descriptors(&[]), Err(UsbParseError::MissingDeviceDescriptor));
        assert_eq!(parse_descriptors(&[1, 1]), Err(UsbParseError::InvalidLength(1)));
        assert_eq!(parse_descriptors(&[18, 1, 0]), Err(UsbParseError::TruncatedBody { expected: 18, available: 3 }));
    }

    #[test]
    fn descriptor_parser_accepts_oversized_lengths_like_the_kernel() {
        let mut d = vec![18u8, 1, 0, 2, 0, 0, 0, 64, 0x50, 0x10, 0x07, 0x04, 0, 5, 1, 2, 3, 1];
        // Configuration descriptor with bLength = 10 (kernel accepts > 9).
        d.extend_from_slice(&[10, 2, 30, 0, 1, 1, 0, 0x80, 50, 0]);
        // Interface descriptor with bLength = 10.
        d.extend_from_slice(&[10, 4, 0, 0, 1, 3, 1, 1, 0, 0]);
        // Endpoint descriptor with bLength = 8.
        d.extend_from_slice(&[8, 5, 0x81, 3, 8, 0, 10, 0]);
        let parsed = parse_descriptors(&d).unwrap();
        assert_eq!(parsed.interfaces.len(), 1);
        assert_eq!(parsed.interfaces.first().unwrap().class, UsbInterfaceClass::new(3, 1, 1));
        // Below-minimum lengths are still rejected.
        let mut short = d.get(..18).unwrap().to_vec();
        short.extend_from_slice(&[8, 2, 8, 0, 1, 1, 0, 0x80]);
        assert!(parse_descriptors(&short).is_err());
    }
}
