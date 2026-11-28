# Security Model

`usbguard-rs` blocks untrusted USB devices.
It also protects the host against local privilege escalation and denial of service.

## Core Security Controls

### Memory Safety

- `usbguard-core`, `usbguard-daemon`, `usbguard-cli`, and `usbguard-tray` set `#![forbid(unsafe_code)]`.
- Workspace clippy rules deny `unwrap()`, `expect()`, `panic!()`, and unchecked slice indexing.
- All unsafe Linux FFI calls stay isolated inside `crates/usbguard-sysfs`.

### Bipartite Interface Matching

A rogue USB device can declare duplicate interfaces or add a hidden keyboard interface next to an allowed interface.
In `exact` mode, `usbguard-core` runs a 1-to-1 bipartite matching algorithm (Kuhn augmenting-path match) between device interfaces and rule patterns.
The match fails if the counts differ or if no valid 1-to-1 assignment exists.

### Length-Prefixed SHA-256 Fingerprints

Device hashes use pure-Rust SHA-256 with a fixed domain prefix and 64-bit little-endian length prefixes for every field.
An attacker cannot shift text between the product name, serial number, and descriptor fields to produce a hash collision.

### TOCTOU-Free Policy File Handling

When the daemon loads a policy file, it:

1. Opens the file with `O_NOFOLLOW | O_CLOEXEC`.
2. Calls `fstat()` on the open file descriptor, not the path.
3. Checks that the target is a regular file owned by `root` with mode `0600` or `0400`.
4. Checks that the parent directory is not group-writable or world-writable.

When `usbguard-cli generate-policy` writes a file, it creates a temporary file with mode `0600`, calls `sync_all()`, and atomically renames it into place.

### Hardened Netlink UEvent Socket

The daemon opens `NETLINK_KOBJECT_UEVENT` with these protections:

- Binds to `nl_groups = 1` and `nl_pid = 0`.
- Enables `SO_PASSCRED` and checks that `SCM_CREDENTIALS` has `pid == 0`, `uid == 0`, and `gid == 0`.
- Checks that the sender address has `nl_pid == 0` and `nl_groups == 1`.
- Attaches a classic BPF filter (`SO_ATTACH_FILTER`) in the kernel to drop non-USB uevents before userspace receives them.
- Rejects any `DEVPATH` that contains `..` or escapes `<sysfs_root>`.
- Handles `ENOBUFS` by reconciling every device in `/sys/bus/usb/devices`.

### Bounded Control Planes

- **Varlink**: Enforces a 64 KiB message limit, a 5-second per-client timeout, and a cap of 64 concurrent async clients.
  Access control fails closed and checks kernel `SO_PEERCRED` and `SO_PEERGROUPS`.
- **D-Bus and Polkit**: Uses the race-free `system-bus-name` Polkit subject.
  Enforces a 30-second Polkit timeout and at most 2 in-flight Polkit requests per UID.
  The shipped `org.usbguardrs1.conf` blocks unprivileged users from sniffing broadcast signals.

### Systemd Sandboxing

The shipped `packaging/usbguard-rs.service` unit enables:

- `ProtectSystem=strict` with write access limited to `/sys/bus/usb/devices` and `/sys/devices`.
- `PrivateDevices=yes`, `PrivateTmp=yes`, `ProtectHome=yes`, `ProtectControlGroups=yes`, and `ProtectKernelModules=yes`.
- `MemoryDenyWriteExecute=yes`, `NoNewPrivileges=yes`, and `IPAddressDeny=any`.
- `RestrictAddressFamilies=AF_NETLINK AF_UNIX` and `SystemCallFilter=@system-service`.

## HID Report Descriptor Inspection and HID-BPF Guard

A USB mouse (`03:01:02`) or generic HID device (`03:00:00`) can declare a Keyboard Usage Page (`0x07`) inside its HID Report Descriptor.
After USB authorization, the Linux `hid-input` driver can bind that device as a keyboard and accept injected keystrokes.

`usbguard-rs` provides two defenses against this attack:

1. **Offline and live HID inspection**: Run `usbguard-cli inspect-hid <report_descriptor_file>` to parse a HID 1.11 report descriptor.
   The command shows if the descriptor declares Keyboard, Mouse, Consumer Control, or Vendor usages.
2. **Linux 6.3+ HID-BPF guard**: `bpf/hid_keyboard_guard.bpf.c` is an `fmod_ret/hid_bpf_rdesc_fixup` program.
   Attach it to a non-keyboard HID device before `hid-input` binds.
   It scans the report descriptor and rewrites Global Usage Page `0x05 0x07` (Keyboard/Keypad) to `0x05 0xFF` (Vendor-Defined).

## Property Tests and Fuzz Testing

### Property and Randomized Tests

`crates/usbguard-core/tests/invariants.rs` runs randomized property tests on every `cargo test` run:

- Checks that an unmatched interface never bypasses `exact` or `subset` rules.
- Checks that `exact` matching gives the same result in any interface order.
- Checks that `render_policy_toml()` writes TOML that parses back without changes.
- Sends random byte buffers to every parser to check that no parser panics.

### LibFuzzer Targets

The `fuzz/` workspace provides five `cargo-fuzz` targets:

- `fuzz_descriptors`
- `fuzz_policy_toml`
- `fuzz_uevent`
- `fuzz_varlink`
- `fuzz_hid_report`

Run a fuzz target with Rust nightly and `cargo-fuzz`:

```bash
cd fuzz
cargo +nightly fuzz run fuzz_descriptors
```
