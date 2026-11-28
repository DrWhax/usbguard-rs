# usbguard-rs

A security-first, single-threaded, level-triggered Linux USB authorization daemon, GUI and CLI written in Rust.

## CLI Usage
```bash
# Inspect live USB devices or a raw binary descriptor file
usbguard-cli inspect [--sysfs-root /sys | --descriptor <path>]

# Generate a strict v1 TOML policy from currently connected USB devices (atomic 0600 write)
usbguard-cli generate-policy --output /etc/usbguard-rs/policy.toml

# Validate and lint a policy file or drop-in directory
usbguard-cli validate --policy /etc/usbguard-rs/policy.toml

# Explain why a device would be allowed, blocked, or rejected
usbguard-cli explain --policy /etc/usbguard-rs/policy.toml --descriptor <path>

# Inspect a Linux HID report descriptor for hidden keyboard/mouse/consumer usages
usbguard-cli inspect-hid /sys/bus/hid/devices/<id>/report_descriptor

# Query or control a running daemon over Varlink
usbguard-cli ctl --socket /run/usbguard-rs/control.sock list-devices
usbguard-cli ctl --socket /run/usbguard-rs/control.sock list-rules
usbguard-cli ctl --socket /run/usbguard-rs/control.sock audit-log
usbguard-cli ctl --socket /run/usbguard-rs/control.sock reload
usbguard-cli ctl --socket /run/usbguard-rs/control.sock override <hash> allow 300
```

## Build, Test & Fuzz
```bash
# Default (minimal headless + Varlink, zero external crates)
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings

# Desktop mode (single-threaded Tokio + zbus D-Bus + async Polkit + async Varlink)
cargo test --workspace --all-features
cargo clippy --workspace --all-targets --all-features -- -D warnings

# Nightly libFuzzer targets (5 parsers: descriptors, policy TOML, uevent, Varlink, HID report)
cd fuzz && cargo +nightly fuzz run fuzz_descriptors
```

## Documentation
See [docs/README.md](docs/README.md) for full documentation in Simplified Technical English:
- [Architecture](docs/architecture.md)
- [Installation](docs/installation.md)
- [Policy Reference](docs/policy.md)
- [Operations Guide](docs/operations.md)
- [Security Model](docs/security.md)

## Packaging
See `packaging/` for `usbguard-rs.service`, `org.usbguardrs1.conf`, `org.usbguardrs1.policy`, `policy.toml.example`, and an Arch `PKGBUILD`.
