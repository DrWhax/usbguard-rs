# usbguard-rs

A security-first, single-threaded, level-triggered Linux USB authorization daemon and CLI written in Rust.

## Key Design Properties
- **Pure `#![forbid(unsafe_code)]` decision core** (`crates/usbguard-core`): strict binary USB descriptor parser, domain-separated length-prefixed SHA-256 fingerprinting, bipartite `exact` and non-empty `subset` interface matching, per-interface authorization decisions, strict v1 TOML policy parser, Varlink codec, and injection-safe JSON audit records.
- **Level-triggered reconciliation** (`crates/usbguard-daemon`): `/sys/bus/usb/devices` is the single source of truth; `NETLINK_KOBJECT_UEVENT` (`nl_groups=1, nl_pid=0, SCM_CREDENTIALS`) acts purely as a wakeup trigger with automatic `ENOBUFS` self-healing.
- **Separate in-memory TTL overrides**: temporary approvals never mutate or persist into policy files.
- **Dual control plane**:
  - `--headless`: minimal synchronous `poll()` loop over `netlink_fd` + `signalfd` (`SIGHUP` reload).
  - `--varlink <sock>`: Varlink Unix socket authenticated by kernel `SO_PEERCRED` + `SO_PEERGROUPS`.
  - `--desktop` (`--features desktop`): single-threaded Tokio runtime hosting pure-Rust `zbus` D-Bus (`org.usbguardrs1`) with bounded async Polkit authorization (30s timeout + per-UID in-flight cap) alongside async Varlink.
- **TOCTOU-free policy loading** (`crates/usbguard-sysfs`): `O_NOFOLLOW | O_CLOEXEC` + `fstat` (`uid == 0`, strict `0600`/`0400`) and atomic `0600` temp-file + `sync_all` + `rename` saves.

## Build & Test
```bash
# Default (minimal headless + Varlink, zero external crates)
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings

# Desktop mode (single-threaded Tokio + zbus D-Bus + async Polkit + async Varlink)
cargo test --workspace --all-features
cargo clippy --workspace --all-targets --all-features -- -D warnings
```
