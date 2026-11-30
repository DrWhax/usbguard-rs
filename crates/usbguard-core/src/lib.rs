#![forbid(unsafe_code)]

//! Pure, deterministic, zero-I/O core for `usbguard-rs`.
//!
//! Security invariants enforced at the type level:
//! - Zero `unsafe` code (`#![forbid(unsafe_code)]`).
//! - Distinct types for `PolicyRule`, `DeviceSnapshot`, and `TempOverride` so
//!   queries cannot evaluate stateful conditions or inspect the wrong object.
//! - Bipartite (1-to-1) matching for `InterfaceMatchMode::Exact` and non-empty
//!   total coverage for `InterfaceMatchMode::Subset` (no fail-open defaults).
//! - Domain-separated, length-prefixed SHA-256 device fingerprinting.
//! - Injection-safe structured JSON audit serialization.

pub mod audit;
pub mod config;
pub mod decision;
pub mod device;
pub mod hash;
pub mod hid;
pub mod policy;
pub mod thunderbolt;
pub mod uevent;
pub mod usb;
pub mod varlink;
