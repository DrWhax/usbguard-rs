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

### Fail-Closed Reconciliation

- A full reconciliation pass never stops early. If one device cannot be read or parsed, that device is removed (at runtime) or deauthorized (during initial enumeration), and the pass continues with the remaining devices.
- Startup never exits because of a single bad device. Only failure to enumerate `/sys/bus/usb/devices` is fatal.
- The descriptor parser accepts the same `bLength` ranges as the kernel (`>=` the standard size), so a device the kernel enumerates cannot make the parser fail.
- Per-interface decisions are made per `bInterfaceNumber`. An interface is authorized only if *every* alternate setting and configuration with that number is allowed. Interfaces without an explicit allow are deauthorized.

### Bounded Control Planes

- **Varlink**: Checks kernel `SO_PEERCRED` and `SO_PEERGROUPS` against the ACL *before* reading any request bytes, and drops unauthorized peers immediately.
  Each request has a 64 KiB size limit and a 5-second total deadline (not a per-`read()` timeout). Desktop mode caps async clients at 64 authenticated connections.
  The socket's parent directory must be root-owned (or owned by the daemon) and not writable by other users. `RuntimeDirectory=usbguard-rs` provides `/run/usbguard-rs`.
  `GetAuditLog` returns at most the 256 most recent records. The daemon keeps at most 4096 records in memory, and older ones remain in journald.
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
2. **Linux 6.12+ HID-BPF guard**: `bpf/hid_keyboard_guard.bpf.c` is a `struct_ops/hid_rdesc_fixup` BPF program.
   It requires a Linux kernel built with `CONFIG_HID_BPF=y` and `CONFIG_DEBUG_INFO_BTF=y` (`/sys/kernel/btf/vmlinux`).
   The standalone `usbguard-hid-bpf` loader attaches the program to a HID device and pins the link under `/sys/fs/bpf/usbguard-rs/`.
   Before `hid-input` binds, the program steps through each HID 1.11 item (via `bpf_loop()`, up to 512 items) and neutralizes the Keyboard/Keypad page (`0x07`):
   - 1-, 2- and 4-byte Global Usage Page items are rewritten to `0x00FF` (Vendor-Defined).
   - 32-bit extended Local Usage / Usage Minimum / Usage Maximum items that embed page `0x0007` are rewritten to page `0x00FF`.
   - If a descriptor has more than 512 items, the whole descriptor is replaced with an inert vendor-defined one (fail closed).

   Keeping `usbguard-hid-bpf` separate ensures `usbguard-daemon` never needs `CAP_BPF`.

### HID Probe Gate (no attach race)

A guard attached from a udev `RUN+=` hook would arrive *after* the kernel had already probed the HID device, so `hid-input` could expose a keyboard until the guard's re-probe. A device polling at 1 kHz can type a payload in that window.

You can't keep the USB interface deauthorized until the guard is attached, because the HID device the guard attaches to only exists once the interface is authorized and `usbhid` binds. The gate works one level up, on the HID bus:

1. `usbguard-hid-bpf-gate.service` runs `usbguard-hid-bpf gate on` before `usbguard-rs` starts. It:
   - creates `/run/usbguard-hid-bpf/gate`, which activates the udev rule;
   - sets `/sys/bus/hid/drivers_autoprobe = 0`;
   - guards any HID devices that are already present.
2. When a device is added, the kernel creates the HID device but binds **no** driver: no `hid-input`, no input node, no hidraw.
3. The udev rule runs `usbguard-hid-bpf probe <dev>`:
   - USB HID interfaces other than explicit boot keyboards (`03:01:01`) get the guard first and are bound only after that, via `/sys/bus/hid/drivers_probe`;
   - boot keyboards and non-USB HID (Bluetooth, I2C, uhid) are bound immediately.
4. **Fail closed:** if a device needs the guard and attaching fails, it stays unbound.
5. The service is skipped on kernels without HID-BPF struct_ops (`ExecCondition=usbguard-hid-bpf supported`), so it never leaves every HID device unbound. `gate off` (service stop) restores autoprobe and binds anything left unbound.

```bash
sudo systemctl enable --now usbguard-hid-bpf-gate.service
sudo usbguard-hid-bpf status        # BTF / struct_ops support, gate state, pinned guards
```

> **Note:** keyboards that report keys on a non-boot interface (`03:00:00`, common for NKRO and media keys) lose those keys while guarded. They only keep the keys on their `03:01:01` interface.

Manual commands, without the gate:

```bash
sudo usbguard-hid-bpf attach 0003:0424:284C.0007   # refuses boot keyboards unless --force
sudo usbguard-hid-bpf detach 0003:0424:284C.0007
```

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
