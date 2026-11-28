#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::arithmetic_side_effects)]

//! Deterministic property-based security invariant tests for `usbguard-core`.

use usbguard_core::config::{parse_policy_toml, render_policy_toml};
use usbguard_core::hid::inspect_report_descriptor;
use usbguard_core::policy::{InterfaceMatcher, bipartite_exact_match};
use usbguard_core::uevent::parse_netlink_uevent;
use usbguard_core::usb::{InterfacePattern, UsbInterfaceClass, parse_descriptors};
use usbguard_core::varlink::parse_request;

struct XorShift64(u64);

impl XorShift64 {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn next_u8(&mut self) -> u8 {
        (self.next() & 0xff) as u8
    }

    fn next_range(&mut self, max: usize) -> usize {
        (self.next() as usize) % max
    }
}

/// Property: If ANY target interface matches ZERO patterns in `patterns`,
/// BOTH `Exact` and `Subset` MUST return `false` (regardless of duplicates/wildcards).
#[test]
fn prop_unmatched_interface_never_bypasses_exact_or_subset() {
    let mut rng = XorShift64(0xdead_beef_cafe_babe);
    let classes = [0x01u8, 0x02, 0x03, 0x08, 0x09, 0x0b, 0x0e, 0xff];

    for _ in 0..2_000 {
        let n = 1 + rng.next_range(6);
        let mut patterns = Vec::with_capacity(n);
        for _ in 0..n {
            let c = classes[rng.next_range(classes.len() - 1)]; // never 0xff
            let s = if rng.next().is_multiple_of(3) {
                None
            } else {
                Some((rng.next_u8()) % 4)
            };
            let p = if s.is_none() || rng.next().is_multiple_of(3) {
                None
            } else {
                Some((rng.next_u8()) % 4)
            };
            patterns.push(InterfacePattern {
                class: c,
                subclass: s,
                protocol: p,
            });
        }

        // Build a device with `n` interfaces where at least one is guaranteed unmatched (class 0xff).
        let mut targets = Vec::with_capacity(n);
        for i in 0..n {
            if i == n - 1 {
                targets.push(UsbInterfaceClass::new(0xff, 0x01, 0x02));
            } else {
                let c = classes[rng.next_range(classes.len() - 1)];
                targets.push(UsbInterfaceClass::new(
                    c,
                    rng.next_u8() % 4,
                    rng.next_u8() % 4,
                ));
            }
        }

        assert!(
            !bipartite_exact_match(&patterns, &targets),
            "Exact matched despite unmatched 0xff interface! patterns={patterns:?} targets={targets:?}"
        );
        assert!(
            !InterfaceMatcher::Subset(patterns.clone()).matches(&targets),
            "Subset matched despite unmatched 0xff interface!"
        );
    }
}

/// Property: `Exact` matching is order-independent (shuffling targets preserves result).
#[test]
fn prop_exact_match_is_permutation_invariant() {
    let mut rng = XorShift64(0x1234_5678_9abc_def0);
    for _ in 0..1_000 {
        let n = 1 + rng.next_range(6);
        let mut targets = Vec::with_capacity(n);
        let mut patterns = Vec::with_capacity(n);
        for _ in 0..n {
            let c = rng.next_u8() % 6;
            let s = rng.next_u8() % 3;
            let p = rng.next_u8() % 3;
            targets.push(UsbInterfaceClass::new(c, s, p));
            patterns.push(InterfacePattern {
                class: c,
                subclass: if rng.next().is_multiple_of(2) { Some(s) } else { None },
                protocol: None,
            });
        }
        // Shuffle targets
        for i in (1..n).rev() {
            let j = rng.next_range(i + 1);
            targets.swap(i, j);
        }
        assert!(bipartite_exact_match(&patterns, &targets));
    }
}

/// Fuzz-like robustness: arbitrary/malformed bytes never panic `parse_descriptors`,
/// `parse_netlink_uevent`, or `parse_policy_toml`.
#[test]
fn fuzz_parsers_never_panic_on_random_inputs() {
    let mut rng = XorShift64(0xfeed_face_0102_0304);
    for _ in 0..2_000 {
        let len = rng.next_range(128);
        let mut bytes = Vec::with_capacity(len);
        for _ in 0..len {
            bytes.push(rng.next_u8());
        }
        let _ = parse_descriptors(&bytes);
        let _ = parse_netlink_uevent(&bytes);
        let _ = inspect_report_descriptor(&bytes);
        let _ = parse_request(&bytes);
        let text = String::from_utf8_lossy(&bytes);
        let _ = parse_policy_toml(&text);
    }
}

#[test]
fn rendered_example_policy_roundtrips_losslessly() {
    let example = include_str!("../../../packaging/policy.toml.example");
    let p1 = parse_policy_toml(example).unwrap();
    let rendered = render_policy_toml(&p1);
    let p2 = parse_policy_toml(&rendered).unwrap();
    assert_eq!(p1, p2);
}
