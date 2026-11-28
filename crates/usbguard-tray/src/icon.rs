//! Procedural shield icons and human-readable USB interface class labels.

pub const ICON_SIZE: usize = 32;

/// Generates a 32x32 RGBA8 shield icon.
/// When `has_blocked` is true, renders an amber alert shield with a warning dot;
/// otherwise renders a calm green/teal protected shield.
#[must_use]
pub fn shield_icon_rgba(has_blocked: bool) -> Vec<u8> {
    let mut pixels = vec![0u8; ICON_SIZE.saturating_mul(ICON_SIZE).saturating_mul(4)];
    let (fill_r, fill_g, fill_b) = if has_blocked {
        (234u8, 138u8, 28u8) // Amber
    } else {
        (36u8, 168u8, 118u8) // Teal-green
    };
    let (border_r, border_g, border_b) = if has_blocked {
        (160u8, 72u8, 10u8)
    } else {
        (18u8, 96u8, 66u8)
    };

    for y in 0..ICON_SIZE {
        for x in 0..ICON_SIZE {
            let fx = x as f32 + 0.5;
            let fy = y as f32 + 0.5;
            let dx = (fx - 16.0).abs();

            // Shield silhouette: flat/slightly arched top, tapered lower half.
            let half_width = if !(5.0..=29.0).contains(&fy) {
                -1.0
            } else if fy <= 17.0 {
                11.0
            } else {
                11.0 * (1.0 - ((fy - 17.0) / 12.0).powf(1.35))
            };

            if dx <= half_width {
                let is_border = dx >= half_width - 1.8 || fy <= 6.8 || fy >= 27.6;
                let (mut r, mut g, mut b) = if is_border {
                    (border_r, border_g, border_b)
                } else {
                    (fill_r, fill_g, fill_b)
                };

                // Simple inner USB/status glyph in crisp white
                let in_stem = (fx - 16.0).abs() <= 1.2 && (10.5..=22.5).contains(&fy);
                let in_left = (fx - 12.5).abs() <= 1.3 && (13.0..=16.5).contains(&fy);
                let in_right = (fx - 19.5).abs() <= 1.3 && (12.0..=15.5).contains(&fy);
                let in_bar = (12.5..=19.5).contains(&fx) && (16.5..=18.2).contains(&fy);
                if !is_border && (in_stem || in_left || in_right || in_bar) {
                    r = 250;
                    g = 250;
                    b = 250;
                }

                // Red alert badge in top-right corner when blocked devices exist
                if has_blocked {
                    let bdx = fx - 25.0;
                    let bdy = fy - 7.0;
                    if bdx * bdx + bdy * bdy <= 22.0 {
                        r = 220;
                        g = 46;
                        b = 46;
                    }
                }

                let idx = y
                    .saturating_mul(ICON_SIZE)
                    .saturating_add(x)
                    .saturating_mul(4);
                if let Some(px) = pixels.get_mut(idx..idx.saturating_add(4)) {
                    px.copy_from_slice(&[r, g, b, 255]);
                }
            } else if has_blocked {
                let bdx = fx - 25.0;
                let bdy = fy - 7.0;
                if bdx * bdx + bdy * bdy <= 22.0 {
                    let idx = y
                        .saturating_mul(ICON_SIZE)
                        .saturating_add(x)
                        .saturating_mul(4);
                    if let Some(px) = pixels.get_mut(idx..idx.saturating_add(4)) {
                        px.copy_from_slice(&[220, 46, 46, 255]);
                    }
                }
            }
        }
    }
    pixels
}

/// Converts RGBA8 pixels to ARGB32 network byte order for Linux StatusNotifierItem (`ksni`).
#[cfg(target_os = "linux")]
#[must_use]
pub fn shield_icon_argb32(has_blocked: bool) -> Vec<u8> {
    let rgba = shield_icon_rgba(has_blocked);
    let mut argb = Vec::with_capacity(rgba.len());
    for chunk in rgba.chunks_exact(4) {
        if let [r, g, b, a] = *chunk {
            argb.push(a);
            argb.push(r);
            argb.push(g);
            argb.push(b);
        }
    }
    argb
}

/// Returns a short human-readable label for a `CC:SS:PP` USB interface class string.
#[must_use]
pub fn describe_interface(code: &str) -> &'static str {
    match code {
        "03:01:01" => "HID Keyboard",
        "03:01:02" => "HID Mouse",
        "03:00:00" => "HID Generic",
        "0b:00:00" => "SmartCard (CCID)",
        "08:06:50" | "08:06:62" => "Mass Storage",
        "09:00:00" | "09:00:01" | "09:00:02" | "09:00:03" => "USB Hub",
        "e0:01:01" => "Bluetooth",
        "02:02:01" | "02:02:00" => "Serial (CDC)",
        "02:06:00" | "02:0d:00" => "Ethernet (CDC)",
        _ => match code.get(0..2) {
            Some("01") => "Audio",
            Some("02") => "Communications",
            Some("03") => "HID",
            Some("06") => "Imaging",
            Some("07") => "Printer",
            Some("08") => "Mass Storage",
            Some("09") => "USB Hub",
            Some("0a") => "CDC Data",
            Some("0b") => "SmartCard",
            Some("0e") => "Video",
            Some("e0") => "Wireless",
            Some("ff") => "Vendor Specific",
            _ => "USB Interface",
        },
    }
}

/// Returns `true` if any interface on the device is a HID keyboard or generic HID class
/// that may inject keystrokes.
#[must_use]
pub fn has_keyboard_risk(interfaces: &[String]) -> bool {
    interfaces
        .iter()
        .any(|i| i == "03:01:01" || i == "03:00:00" || i.starts_with("03:01:"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_expected_icon_buffer_size() {
        let ok = shield_icon_rgba(false);
        let warn = shield_icon_rgba(true);
        assert_eq!(ok.len(), ICON_SIZE * ICON_SIZE * 4);
        assert_eq!(warn.len(), ICON_SIZE * ICON_SIZE * 4);
        assert_ne!(ok, warn);
    }

    #[test]
    fn describes_common_usb_interfaces() {
        assert_eq!(describe_interface("03:01:01"), "HID Keyboard");
        assert_eq!(describe_interface("0b:00:00"), "SmartCard (CCID)");
        assert_eq!(describe_interface("0e:02:00"), "Video");
        assert!(has_keyboard_risk(&[String::from("03:01:01")]));
        assert!(!has_keyboard_risk(&[String::from("0b:00:00")]));
    }
}
