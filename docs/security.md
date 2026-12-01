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

> **Caution:** A hash identifies a device model and its strings. It does not prove that the device is the same physical device.
> A device that copies the USB descriptors, product name and serial number of a trusted device has the same hash.
> The hash also does not include the HID report descriptor. A copy of a hash-pinned mouse can declare a keyboard in its report descriptor and still match the rule.
> Use the HID-BPF guard (see below) against hidden keyboards.

### Boot-Time and Hot-Added Controllers

The kernel authorizes new USB devices immediately unless `usbcore.authorized_default` is `0` or `2`.
The daemon sets `authorized_default` on each controller, but it can only do this after it starts, and after it sees a new controller.
Thus, with the kernel default, devices connected at boot and devices behind a hot-added controller (Thunderbolt or USB4 docks) get drivers before the daemon can block them.

- Set `usbcore.authorized_default=0` (or `2`) on the kernel command line. Refer to the installation guide.
- The daemon writes a warning at startup when the kernel value is `1` or `-1`.
- `usbguard-cli validate` warns about `controller_authorized_default = "keep"`, because that value keeps the kernel default.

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
- Attaches a classic BPF filter (`SO_ATTACH_FILTER`) that drops short datagrams, `libudev` datagrams and datagrams that do not start with a lowercase action. The daemon then accepts only `SUBSYSTEM=usb` with `DEVTYPE=usb_device`, and `SUBSYSTEM=thunderbolt` with `DEVTYPE=thunderbolt_device` or `thunderbolt_domain`, in userspace.
- Rejects any `DEVPATH` that contains `..` or escapes `<sysfs_root>`.
- Handles `ENOBUFS` by reconciling every device in `/sys/bus/usb/devices` and `/sys/bus/thunderbolt/devices`.

### Fail-Closed Reconciliation

- A full reconciliation pass never stops early. If one device cannot be read or parsed, that device is removed (at runtime) or deauthorized (during initial enumeration), and the pass continues with the remaining devices.
- Startup never exits because of a single bad device. Only failure to enumerate `/sys/bus/usb/devices` is fatal.
- The descriptor parser accepts the same `bLength` ranges as the kernel (`>=` the standard size), so a device the kernel enumerates cannot make the parser fail.
- Per-interface decisions are made per `bInterfaceNumber`. An interface is authorized only if *every* alternate setting and configuration with that number is allowed. Interfaces without an explicit allow are deauthorized.

### Bounded Control Planes

- **Varlink**: Checks kernel `SO_PEERCRED` and `SO_PEERGROUPS` against the ACL *before* reading any request bytes, and drops unauthorized peers immediately.
  Each request has a 64 KiB size limit and a total deadline (not a per-`read()` timeout): 1 second in headless mode, where requests are served on the event loop, and 5 seconds per async task in desktop mode. Desktop mode caps async clients at 64 authenticated connections and 8 per UID.
  The socket's parent directory must be root-owned (or owned by the daemon) and not writable by other users. `RuntimeDirectory=usbguard-rs` provides `/run/usbguard-rs`.
  `GetAuditLog` returns at most the 256 most recent records. The daemon keeps at most 4096 records in memory, and older ones remain in journald.
- **D-Bus and Polkit**: Uses the race-free `system-bus-name` Polkit subject.
  Enforces a 30-second Polkit timeout and at most 2 in-flight Polkit requests per UID.
  The Polkit prompt for a temporary override or a permanent allow shows the device: VID:PID, the product name (control characters and markup removed), the interface classes, and the port. Look at the interface classes before you approve. For example, `03:01:01` is a keyboard.
  The shipped `org.usbguardrs1.conf` blocks unprivileged users from sniffing broadcast signals.

### Systemd Sandboxing

The shipped `packaging/usbguard-rs.service` unit enables:

- `ProtectSystem=strict` with write access limited to `/sys/bus/usb/devices` and `/sys/devices`, plus `StateDirectory=usbguard-rs` (`0700`) for Thunderbolt keys.
- `PrivateDevices=yes`, `PrivateTmp=yes`, `ProtectHome=yes`, `ProtectControlGroups=yes`, and `ProtectKernelModules=yes`.
- `MemoryDenyWriteExecute=yes`, `NoNewPrivileges=yes`, and `IPAddressDeny=any`.
- `RestrictAddressFamilies=AF_NETLINK AF_UNIX` and `SystemCallFilter=@system-service`.
- `PrivateIPC=yes`, `ProtectClock=yes`, `ProtectHostname=yes`, `ProtectKernelLogs=yes`, `RemoveIPC=yes`, and `RestrictSUIDSGID=yes`.

### Temporary Overrides

- An `allow` override authorizes **all** interfaces of the device. It does not apply `allow_interfaces` restrictions.
- An override applies to every device with the same hash, on any port, until it expires. A copy of the device with the same descriptors and serial number is also allowed.
- Overrides never apply to USB host controllers (root hubs). The daemon rejects them, because a blocked root hub disconnects every device on the bus, including the keyboard.

### Thunderbolt and USB4 Devices

The daemon decides which Thunderbolt and USB4 devices get PCIe tunnels (`/sys/bus/thunderbolt/devices/*/authorized`).

- **Enforced only where the firmware allows it.** Domains at security level `user` or `secure` are enforced. At `none`, the firmware authorizes every device, and the daemon only reports it. The daemon also does not write anything while `boltd` runs, or with `[thunderbolt] enforce = "off"`. Only a process named `boltd` with real and effective UID 0 counts, so an unprivileged user cannot switch enforcement off by naming a process `boltd`. The check is cached for 2 seconds.
- **Default deny.** A device that matches no `[[thunderbolt_rules]]` entry stays without PCIe tunnels. A child device is authorized only after its parent.
- **Identity.** At level `user`, the identity is the `unique_id` the device reports. A device can copy it, like a USB serial number. At level `secure`, `key = "required"` rules authorize a device only after it answers a challenge with a 32-byte key stored in it during enrollment. A failed challenge is final for that connection: no fallback to an unchecked authorization, no automatic re-enrollment.
- **Keys.** One root-only `0600` file per device in a `0700` directory under the state directory. The key directory and its parent must not be symlinks or writable by others. Files are opened with `O_NOFOLLOW` and checked with `fstat`. A wrong mode, owner, symlink or corrupt file keeps the device blocked. Keys come from `/dev/urandom` and never appear in audit records, logs, or control-plane replies. Temporary copies are overwritten after use (best effort). Only an interactive approval enrolls a key; policy rules never do, and an existing key is never replaced unless it was deleted with `usbguard-cli thunderbolt forget`.
- **Failed key checks.** A device that fails the challenge is not challenged again until it reconnects, and the daemon refuses a temporary allow for it (it may be a copy of the enrolled device). The Polkit prompt and the tray show the failure.
- **Same identity twice.** When two connected devices report the same identity (hash), overrides, enrollment and permanent allows for that hash are refused: a prompt could not tell the admin which one would be affected.
- **Separate control plane.** Thunderbolt approvals use their own D-Bus/Varlink methods, override store, audit records, Polkit actions (`SetThunderboltOverride`, `AllowThunderboltPermanently`) and Varlink ACL (`--allow-thunderbolt-uid/gid`; `--allow-modify-*` does not include them). The USB override method refuses Thunderbolt devices, so a Polkit rule or ACL that allows USB approvals does not allow PCIe devices.
- **Untrusted names.** Device-reported names are shown as printable ASCII only in Polkit prompts, the tray and desktop notifications (no control, bidi or zero-width characters, no markup), and escaped in JSON, TOML and journald.
- **Revocation.** Taking access away from a connected device works only when the domain reports `deauthorization=1`. Otherwise a blocked device keeps its tunnels until it is unplugged, and the audit log records `revoke_unsupported`.
- **Not covered.** Devices in the firmware boot ACL (authorized at power-on by UUID only, see `boot_acl` in the [Policy Reference](policy.md)), DMA from devices that are authorized (use the IOMMU), host-to-host XDomain links, DisplayPort, and attacks on the host controller's firmware.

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

   The guard has no `hid_device_event` program. Do not add one. If a `hid_device_event` program is attached to a HID device that has no driver yet (the normal case with the probe gate), the kernel sizes its event buffer from zero reports and never resizes it. The first input report then causes a kernel oops (NULL pointer dereference in `dispatch_hid_bpf_device_event()`). This was seen on Linux 7.3.

   Keeping `usbguard-hid-bpf` separate ensures `usbguard-daemon` never needs `CAP_BPF`.

### HID Driver Check

The kernel runs a HID driver's own `report_fixup()` **after** the BPF descriptor fixup.
The device selects that driver through its VID:PID, and a USB device can send any VID:PID.
Some drivers replace the whole report descriptor. For example, `hid-keytouch` always installs a full keyboard descriptor.
Thus, a device that copies such a VID:PID can put the keyboard back after the guard removed it.

For this reason, `usbguard-hid-bpf` lets a guarded device bind only to `hid-generic`, or to a driver in `/etc/usbguard-rs/hid-bpf-drivers.allow`:

1. **Before** it attaches the guard, the loader reads the device's `modalias` and runs `modprobe --resolve-alias` on it. This finds every kernel module that can claim the device, loaded or not, including built-in drivers. If a module other than `hid_generic` matches and is not in the allowlist, the loader does not attach the guard and does not bind the device. The device stays unbound and sends no input.
   The check must come first: attaching the guard makes the kernel probe the device again, and that probe binds the best-matching driver immediately, even with `drivers_autoprobe = 0`.
2. **After** the device is bound, the loader checks the bound driver again. If it is not trusted, the loader unbinds the device.
   This second check is a backstop for the case where `modprobe` cannot resolve the aliases (the loader then writes a warning). In that case an untrusted driver can be bound for a short time before the loader unbinds it.

`/etc/usbguard-rs/hid-bpf-drivers.allow` contains one name on each line. The pre-bind check uses module names (as printed by `modprobe --resolve-alias`), and the post-bind check uses driver names (as listed in `/sys/bus/hid/drivers/`). Some modules register drivers with other names, so list both. The loader treats `-` and `_` as equal.
The file must be owned by `root` and must not be group-writable or world-writable. Otherwise the loader ignores it.

```text
# /etc/usbguard-rs/hid-bpf-drivers.allow
# Logitech Unifying/Bolt receivers and the devices paired with them
hid_logitech_dj
logitech-djreceiver
logitech-djdevice
hid_logitech_hidpp
logitech-hidpp-device
# Touchpads and touchscreens (module and driver have the same name)
hid-multitouch
```

To see which module would claim a device, run `modprobe --resolve-alias $(cat /sys/bus/hid/devices/<dev>/modalias)`.

> **Caution:** Add a driver only if you trust its `report_fixup()` and `raw_event()` code for every VID:PID that it matches. To protect the device fully, also pin `vendor_id` and `product_id` in the USB allow rule for that device.

Run `sudo usbguard-hid-bpf status` to see the attached guards. The loader writes the reason for each refused device to the journal: `journalctl -t usbguard-hid-bpf`.

### Limits of the HID-BPF Guard

- The guard removes only the Keyboard/Keypad usage page (`0x07`). Consumer Control usages (`0x0C`) still work. They include `AC Paste`, `AC Cut` and application-launch keys.
- The guard covers only HID devices. Some USB input drivers are not HID drivers (for example `ati_remote`, `keyspan_remote` and `cm109`). They bind to vendor-class (`ff`) interfaces by VID:PID and create input devices directly. Control these devices with USB interface rules.

### HID Probe Gate (no attach race)

A guard attached from a udev `RUN+=` hook would arrive *after* the kernel had already probed the HID device, so `hid-input` could expose a keyboard until the guard's re-probe. A device polling at 1 kHz can type a payload in that window.

You can't keep the USB interface deauthorized until the guard is attached, because the HID device the guard attaches to only exists once the interface is authorized and `usbhid` binds. The gate works one level up, on the HID bus:

1. `usbguard-hid-bpf-gate.service` runs `usbguard-hid-bpf gate on` before `usbguard-rs` starts. It:
   - creates `/run/usbguard-hid-bpf/gate`, which activates the udev rule;
   - sets `/sys/bus/hid/drivers_autoprobe = 0`;
   - guards any HID devices that are already present.
2. When a device is added, the kernel creates the HID device but binds **no** driver: no `hid-input`, no input node, no hidraw.
3. The udev rule runs `usbguard-hid-bpf probe <dev>`:
   - USB HID interfaces other than explicit boot keyboards (`03:01:01`) get the guard first and are bound only after that, via `/sys/bus/hid/drivers_probe`. Then the loader checks the driver and arms the guard (see "HID Driver Check");
   - boot keyboards and non-USB HID (Bluetooth, I2C, uhid) are bound immediately.
4. **Fail closed:** if a device needs the guard and attaching fails, or the bound driver is not trusted, the device stays unbound.
5. `probe` can run many times for the same device, for example after `udevadm trigger`. A live guard is used again and is never replaced. The kernel allows only one descriptor fixup for each HID device, and removing the active fixup makes the kernel bind the device again **without** the guard.
6. The service is skipped on kernels without HID-BPF struct_ops (`ExecCondition=usbguard-hid-bpf supported`), so it never leaves every HID device unbound. `gate off` (service stop) restores autoprobe and binds anything left unbound.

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
