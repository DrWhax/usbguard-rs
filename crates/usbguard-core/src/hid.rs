//! Pure, `#![forbid(unsafe_code)]` USB HID 1.11 Report Descriptor analyzer.
//!
//! Mitigates C++ Finding 21 (post-authorization HID Report Descriptor spoofing):
//! parses raw HID Report Descriptor bytes (e.g. from Linux `/sys/bus/hid/devices/*/report_descriptor`)
//! to detect whether a device declares Keyboard/Keypad usages (`UsagePage 0x01 / Usage 0x06`,
//! `UsagePage 0x07`) even if its USB interface descriptor claimed to be a mouse (`03:01:02`)
//! or generic HID device (`03:00:00`).

use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HidReportError {
    TruncatedItem,
    TooManyItems,
}

impl fmt::Display for HidReportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for HidReportError {}

/// High-level capability summary extracted from a HID Report Descriptor.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HidCapabilities {
    pub has_keyboard: bool,
    pub has_mouse: bool,
    pub has_consumer_control: bool,
    pub has_vendor_defined: bool,
    pub usage_pages: Vec<u32>,
}

const MAX_HID_ITEMS: usize = 4096;

/// Parses a USB HID 1.11 Report Descriptor and classifies declared HID usages.
pub fn inspect_report_descriptor(raw: &[u8]) -> Result<HidCapabilities, HidReportError> {
    let mut caps = HidCapabilities::default();
    let mut offset = 0usize;
    let mut item_count = 0usize;
    let mut current_usage_page: u32 = 0;

    while offset < raw.len() {
        item_count = item_count
            .checked_add(1)
            .ok_or(HidReportError::TooManyItems)?;
        if item_count > MAX_HID_ITEMS {
            return Err(HidReportError::TooManyItems);
        }

        let prefix = *raw.get(offset).ok_or(HidReportError::TruncatedItem)?;
        offset = offset.saturating_add(1);

        // Long item (USB HID 1.11 §6.2.2.3): prefix == 0xFE, followed by bDataSize, bLongItemTag.
        if prefix == 0xFE {
            let data_size = usize::from(*raw.get(offset).ok_or(HidReportError::TruncatedItem)?);
            let skip = data_size.saturating_add(2); // bDataSize + bLongItemTag + data
            let next = offset.checked_add(skip).ok_or(HidReportError::TruncatedItem)?;
            if next > raw.len() {
                return Err(HidReportError::TruncatedItem);
            }
            offset = next;
            continue;
        }

        // Short item (USB HID 1.11 §6.2.2.2):
        // bits 0..1 = size (0,1,2,3 -> 0,1,2,4 bytes), bits 2..3 = type, bits 4..7 = tag
        let size_code = prefix & 0x03;
        let data_len: usize = match size_code {
            0 => 0,
            1 => 1,
            2 => 2,
            _ => 4,
        };
        let item_type = (prefix >> 2) & 0x03;
        let item_tag = (prefix >> 4) & 0x0F;

        let end = offset
            .checked_add(data_len)
            .ok_or(HidReportError::TruncatedItem)?;
        let data = raw.get(offset..end).ok_or(HidReportError::TruncatedItem)?;
        offset = end;

        let value = read_le_var(data);

        match (item_type, item_tag) {
            // Global Item: Usage Page (type=1, tag=0)
            // Mask to lower 16 bits to match Linux `hid-core` `(usage_page << 16) | usage`.
            (1, 0) => {
                let page = value & 0xFFFF;
                current_usage_page = page;
                if !caps.usage_pages.contains(&page) {
                    caps.usage_pages.push(page);
                }
                if page == 0x07 {
                    // Keyboard/Keypad Page directly referenced
                    caps.has_keyboard = true;
                } else if page == 0x0C {
                    caps.has_consumer_control = true;
                } else if page >= 0xFF00 {
                    caps.has_vendor_defined = true;
                }
            }
            // Local Item: Usage (tag=0), Usage Minimum (tag=1), Usage Maximum (tag=2)
            (2, 0..=2) => {
                // Extended 32-bit usage encodes UsagePage in upper 16 bits.
                let (page, usage) = if data_len == 4 {
                    ((value >> 16) & 0xFFFF, value & 0xFFFF)
                } else {
                    (current_usage_page, value & 0xFFFF)
                };
                if data_len == 4 && !caps.usage_pages.contains(&page) {
                    caps.usage_pages.push(page);
                }
                if page == 0x01 && (usage == 0x06 || usage == 0x07) {
                    // Generic Desktop: Keyboard (0x06) or Keypad (0x07)
                    caps.has_keyboard = true;
                } else if page == 0x01 && (usage == 0x02 || usage == 0x01) {
                    // Generic Desktop: Mouse (0x02) or Pointer (0x01)
                    caps.has_mouse = true;
                } else if page == 0x07 {
                    caps.has_keyboard = true;
                } else if page == 0x0C {
                    caps.has_consumer_control = true;
                } else if page >= 0xFF00 {
                    caps.has_vendor_defined = true;
                }
            }
            _ => {}
        }
    }

    Ok(caps)
}

fn read_le_var(data: &[u8]) -> u32 {
    let mut b = [0u8; 4];
    for (dst, src) in b.iter_mut().zip(data.iter()) {
        *dst = *src;
    }
    u32::from_le_bytes(b)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn detects_hidden_keyboard_usage_in_mouse_descriptor() {
        // Minimal mouse + hidden keyboard report descriptor:
        // Usage Page (Generic Desktop 0x01), Usage (Mouse 0x02), ..., Usage (Keyboard 0x06)
        let rdesc: &[u8] = &[
            0x05, 0x01, // Usage Page (Generic Desktop)
            0x09, 0x02, // Usage (Mouse)
            0xA1, 0x01, // Collection (Application)
            0x09, 0x06, // Usage (Keyboard) <-- spoofed BadUSB injection!
            0x05, 0x07, // Usage Page (Keyboard/Keypad)
            0xC0, // End Collection
        ];
        let caps = inspect_report_descriptor(rdesc).unwrap();
        assert!(caps.has_mouse);
        assert!(caps.has_keyboard);
    }

    #[test]
    fn rejects_truncated_hid_report_item() {
        assert_eq!(inspect_report_descriptor(&[0x05]), Err(HidReportError::TruncatedItem));
        assert_eq!(inspect_report_descriptor(&[0xFE, 0x04]), Err(HidReportError::TruncatedItem));
    }

    #[test]
    fn detects_4byte_upper_bits_and_extended_usage_min_keyboard_bypass() {
        // 4-byte Global Usage Page 0x00010007 (upper 16 bits discarded by Linux hid-core!)
        let upper_bits_rdesc: &[u8] = &[0x07, 0x07, 0x00, 0x01, 0x00];
        let caps1 = inspect_report_descriptor(upper_bits_rdesc).unwrap();
        assert!(caps1.has_keyboard);

        // 4-byte extended Usage Minimum (0x1B) with embedded Keyboard Usage Page 0x0007
        let ext_min_rdesc: &[u8] = &[0x1B, 0x04, 0x00, 0x07, 0x00];
        let caps2 = inspect_report_descriptor(ext_min_rdesc).unwrap();
        assert!(caps2.has_keyboard);
    }
}
