# usbguard-rs

A security-first, single-threaded, level-triggered Linux USB authorization daemon and CLI written in Rust.

## Key Design Properties
- **Pure `#![forbid(unsafe_code)]` decision core** (`crates/usbguard-core`): strict binary USB descriptor parser, domain-separated length-prefixed SHA-256 fingerprinting, bipartite `exact` and non-empty `subset` interface matching, per-interface authorization decisions, strict v1 TOML policy parser + renderer, USB HID 1.11 report descriptor analyzer, Varlink codec, and injection-safe JSON audit records.
- **Level-triggered reconciliation** (`crates/usbguard-daemon`): `/sys/bus/usb/devices` is the single source of truth; `NETLINK_KOBJECT_UEVENT` (`nl_groups=1, nl_pid=0, SCM_CREDENTIALS`, classic BPF kernel filter) acts purely as a wakeup trigger with automatic `ENOBUFS` self-healing.
- **Separate in-memory TTL overrides**: temporary approvals never mutate or persist into policy files and automatically expire.
- **Dual control plane**:
  - `--headless`: minimal synchronous `poll()` loop over `netlink_fd` + `signalfd` (`SIGHUP` reload).
  - `--varlink <sock>`: Varlink Unix socket authenticated by kernel `SO_PEERCRED` + `SO_PEERGROUPS`.
  - `--desktop` (`--features desktop`): single-threaded Tokio runtime hosting pure-Rust `zbus` D-Bus (`org.usbguardrs1`) with bounded async Polkit authorization (30s timeout + per-UID in-flight cap) alongside non-blocking async Varlink.
- **Structured audit logging** (`crates/usbguard-sysfs/src/journald.rs`): native `systemd-journald` datagram socket client (`/run/systemd/journal/socket`) with binary length-prefixed framing and stdout JSON fallback.
- **TOCTOU-free policy loading** (`crates/usbguard-sysfs/src/policy_fs.rs`): `O_NOFOLLOW | O_CLOEXEC` + `fstat` (`uid == 0`, strict `0600`/`0400`) and atomic `0600` temp-file + `sync_all` + `rename` saves.
- **Defense-in-depth HID-BPF guard** (`bpf/hid_keyboard_guard.bpf.c`): Linux 6.3+ `fmod_ret/hid_bpf_rdesc_fixup` program that neutralizes hidden Keyboard Usage Pages (`0x05 0x07`) inside HID report descriptors.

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
See `packaging/` for `usbguard-rs.service`, `org.usbguardrs1.conf`, `org.usbguardrs1.policy`, `policy.toml.example`, and an Arch/CachyOS `PKGBUILD`.
