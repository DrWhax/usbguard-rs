# usbguard-rs security audit — 2026-11-30

Scope: all crates (`core`, `sysfs`, `daemon`, `cli`, `tray`), `bpf/` (loader and struct_ops program), `packaging/` (systemd units, udev rule, D-Bus/Polkit policy). Commit `00ada2d`.
Method: manual review. Kernel-behaviour claims were checked against torvalds/master (`hid-core.c`, `hid_bpf_struct_ops.c`, `hid_bpf_dispatch.c`, `drivers/base/{bus,dd}.c`). `cargo test -p usbguard-core` passes (25 tests). I didn't run any Linux-only tests or the fuzzers.

## Summary

The Rust side holds up well. The descriptor parser, Varlink JSON scanner, TOML parser, netlink credential checks, sysfs path validation, policy-file TOCTOU handling, Varlink ACL-before-read and the Polkit `system-bus-name` subject are all correct as far as I can tell. I found **no memory-safety, authentication-bypass or privilege-escalation bug** in the daemon or its control planes.

The material findings are about **windows where a device is authorized or bound before enforcement applies**, and **ways around the HID-BPF guard**.

| # | Severity | Finding |
|---|----------|---------|
| M1 | Medium | No boot-time / new-controller protection: kernel `authorized_default=1` until the daemon reconciles |
| M2 | Medium | HID-BPF guard is undone by a HID driver's `report_fixup` (runs after BPF), and the attacker chooses the driver via VID/PID |
| M3 | Medium-Low | `probe` re-attach unlinks a live guard first, so the kernel reprobes the device **unguarded** (ignores `drivers_autoprobe`) |
| L1 | Low | `present_*_action = "keep"` re-authorizes interfaces a previous daemon instance had deauthorized |
| L2 | Low | Temporary "allow" overrides authorize every interface (ignore `allow_interfaces`) and apply to all hash clones |
| L3 | Low | Overrides can block or deauthorize host controllers over D-Bus/Varlink |
| L4 | Low | Hash pinning does not cover the HID report descriptor; the lint and docs suggest it does |
| L5 | Low | Headless Varlink is served synchronously; a read-only peer can stall the event loop 5 s per connection |
| L6 | Low | Audit and consent gaps (permanent allow not audited with hash; Polkit prompt has no device details; `ListDevices` is `allow_active=yes`) |
| L7 | Info | BPF guard hardening and parser parity; guard scope (consumer page, non-HID input drivers) |
| L8 | Info | Doc inaccuracies and extra systemd hardening |

---

## M1 — Boot-time and hot-added-controller authorization window

**Where:** `crates/usbguard-daemon/src/reconciler.rs:282-321`, `docs/installation.md`, `docs/security.md`

The kernel default is `authorized_default=1`. Until the daemon has started and written `authorized_default=0` to every controller, these devices are authorized and their drivers bound:
- every device present at boot (including drivers bound in the initramfs), and
- every device behind a controller that appears at runtime (Thunderbolt/USB4 docks, PCIe hotplug xHCI).

`present_device_action = "apply_policy"` deauthorizes them afterwards, but a BadUSB keyboard can type during boot, or in the gap between the new controller's uevent and the daemon processing its children. The docs never mention the kernel parameter, so most installs will have this window.

**Fix:** In `installation.md` / `security.md`, document `usbcore.authorized_default=0` on the kernel command line (and in the initramfs). Recommend `controller_authorized_default="internal"` / `=2` if laptop keyboards are on internal USB. Consider having `usbguard-cli validate` / daemon startup warn when `/sys/module/usbcore/parameters/authorized_default` is `1` (or `-1`). Also warn on `controller_authorized_default = "keep"`.

## M2 — HID-BPF guard bypass through the HID driver's `report_fixup`

**Where:** `bpf/hid_keyboard_guard.bpf.c`, `bpf/usbguard_hid_bpf.c:351-368`

Verified in `hid-core.c`: `__hid_device_probe()` applies `call_hid_bpf_rdesc_fixup()` first. Then `hid_open_report()` takes `bpf_rdesc` and applies `driver->report_fixup()` to it. The HID driver is chosen by the device's VID/PID, which the device controls.

So a device allowed by a rule that does not pin vendor/product (for example "any `03:01:02` mouse") can present the VID/PID of a device with a special HID driver. If that driver's `report_fixup` swaps in its own fixed descriptor (some in-tree drivers replace the whole descriptor with a static keyboard one; `hid-keytouch` is a likely example, **not verified**), the Keyboard page comes back after the guard ran. A related gap: vendor drivers that call `input_report_key()` from `raw_event` don't need any Keyboard usage page at all.

**Fix (in `probe_one`):** for devices that need the guard, bind them **explicitly to `hid-generic`** (`/sys/bus/hid/drivers/hid-generic/bind`) instead of `drivers_probe`. `hid-generic` has no `report_fixup`. If `hid-generic` refuses the device (`HID_QUIRK_HAVE_SPECIAL_DRIVER`), leave it unbound (fail closed), with an admin allowlist for known-good special drivers. At minimum, check after binding that `driver` → `hid-generic` and unbind otherwise.

## M3 — Re-attaching a guard briefly un-guards the device

**Where:** `bpf/usbguard_hid_bpf.c:172-173` (`unlink(pin_path)` before attach), `:359` (`fresh_device=true` from `cmd_probe`)

`attach_guard()` unlinks an existing pin before it loads the new program. The loader already dropped its own link fd, so the pin is the last reference. Unlinking it unregisters the `rdesc_ops`, which calls `hid_bpf_reconnect()` → `device_reprobe()` → `device_attach()`. That path **does not check `drivers_autoprobe`** (verified in `bus.c`/`dd.c`), so `hid-input` binds on the unguarded descriptor until the new link attaches and triggers a second reprobe.

`cmd_probe` always passes `fresh_device=true`, so this happens whenever a synthetic `add` uevent reaches an already-guarded device:
- `systemd-udev-trigger.service` at boot. The gate unit is not ordered `After=` it, so the two race.
- Any `udevadm trigger --action=add`, which many package hooks run.
- `usbguard-hid-bpf attach` on a guarded device.

A malicious device that sends keystrokes nonstop gets them through during the window.

HID device IDs come from a monotonic `atomic_inc_return` in `hid_add_device` and are never reused within a boot, and bpffs does not survive a reboot. So the "HID ID reuse" case that `fresh_device` defends against can't happen.

**Fix:** never unlink a live pin before the replacement exists. If `pin_is_live_struct_ops()` is true, keep it and skip the attach. If you do need to replace a guard, attach the new one first, pin it to a temporary name, then `rename()` it over the old pin. Also add `After=systemd-udev-trigger.service` (or document the race).

## L1 — `keep` re-authorizes interfaces that were restricted

**Where:** `crates/usbguard-core/src/device.rs:92`, `decision.rs:170-185`

`InterfaceSnapshot.authorized` is filled from the *device's* `authorized` flag, not from each interface's own `authorized` attribute. With `present_device_action = "keep"`, after a daemon restart (`Restart=on-failure`, upgrade, crash) `apply_decision(Allow)` writes `authorized=1` to every interface. That includes interfaces the previous instance deauthorized because of `allow_interfaces` (for example a YubiKey's HID interface).

**Fix:** read `<dev>:<cfg>.<n>/authorized` per interface in `LinuxSysFs::read_device`, or apply `allow_interfaces` from the matching rule even when the present action is `keep`.

## L2 — Temporary allow overrides are broader than they look

**Where:** `crates/usbguard-core/src/decision.rs:93-110`

An `Allow` override authorizes **all** interfaces and skips both `allow_interfaces` and any matching block rule. It is keyed only by hash, and the hash covers name, VID/PID, serial and descriptors, but not port or parent. So "Allow 24h" in the tray also allows any byte-identical clone, on any port, for the whole TTL. That is typical of generic devices with no serial.

**Fix:** have overrides honour `allow_interfaces` from the rule that would otherwise match. Optionally bind overrides to `sysfs_path`/port too. Make the tray warn before allowing a device that exposes HID interfaces.

## L3 — Overrides can target host controllers

**Where:** `crates/usbguard-daemon/src/reconciler.rs:297-301`

The tray hides its buttons for controllers, but `SetTemporaryOverride` over D-Bus/Varlink accepts a controller hash. `Block` then writes `authorized=0` to the root hub and disconnects the whole bus, including keyboard and mouse. Commit `6a43a40` aimed to never block controllers.

**Fix:** reject overrides whose hash matches a controller, or ignore overrides for `is_controller` devices.

## L4 — Hash pinning does not cover the HID report descriptor

**Where:** `crates/usbguard-core/src/policy.rs:292-316` (lint), `docs/security.md`

The device hash covers the sysfs `descriptors` blob. The HID *report* descriptor is not part of it; only its length is, inside the HID class descriptor. A device that copies a pinned mouse's descriptors, strings and serial (all readable with `lsusb -v` from the real device) matches the hash-pinned rule and can carry a keyboard report descriptor of the same length. The `HidRuleWithoutHash` lint implies that adding a hash prevents this.

**Fix:** reword the lint and docs: a hash stops casual substitution but not a deliberate clone. The HID-BPF guard is the real control here.

## L5 — Headless Varlink can stall the event loop

**Where:** `crates/usbguard-daemon/src/main.rs:475-491`, `varlink_server.rs:138-196`

In headless mode each accepted connection is served inline with a 5 s deadline. A peer on the read ACL can connect and dribble bytes, freezing the loop for 5 s per connection. Signals and uevents are checked first between connections, so the effect is added latency (delayed approvals, delayed override expiry) and nothing worse. Only callers on the ACL can do this.

**Fix:** use a short deadline (for example 250 ms) in headless mode, or a non-blocking per-connection state machine inside `poll()`.

## L6 — Audit and consent gaps

- `allow_device_permanently` only produces a `PolicyReloaded` audit record. The hash and assigned rule ID aren't logged (`reconciler.rs:152-190`). Add a dedicated `PermanentRuleAdded{hash, rule_id}` event. Override `reason` isn't logged either.
- Polkit `CheckAuthorization` passes empty `details` (`dbus.rs:168`). The admin approves "set a temporary USB device override" without seeing which device. Pass the VID:PID, name and interfaces as details and use them in the `.policy` message (`$(device)`).
- `org.usbguardrs1.Manager.ListDevices` is `allow_active=yes`. Any active-session user can read every device's serial and hash, which is exactly what a cloning attack needs (L2/L4). Consider `auth_admin_keep`, or redacting serials for non-admins.

## L7 — HID-BPF program hardening and scope

- **Parser parity:** the kernel treats any header with tag nibble `0xF` (bytes `0xF0`–`0xFF`) as a long item (verified). The guard only treats `0xFE` that way. Today this is harmless, because `hid_parse_collections()` rejects every long item and the device then gets no `hid-input`. Still, treat `(header >> 4) == 0xF` as long, or fail closed, so a future kernel change can't create a desync.
- **Fail-open path:** if `hid_bpf_get_data()` returns NULL the program returns 0 and leaves the descriptor unchanged. Prefer failing closed. If no write is possible, at least make sure the loader treats this as an attach failure.
- **Scope to document:** the guard only neutralizes the Keyboard page (0x07). The Consumer page still delivers `KEY_PASTE`/`KEY_CUT`/AL launcher keys. Vendor-class (`ff`) interfaces bound by VID/PID to non-HID input drivers (`ati_remote`, `keyspan_remote`, `cm109`, …) bypass HID entirely. Those must be handled by USB interface policy.

## L8 — Documentation and hardening

- `docs/security.md` says the classic BPF filter "drops non-USB uevents". It actually drops only short, `libudev`-prefixed, or non-lowercase datagrams; subsystem filtering happens in userspace.
- `VarlinkAcl.read_gids` has no CLI flag (`--allow-read-gid` is missing).
- Both daemon units could add `ProtectKernelLogs=yes`, `ProtectClock=yes`, `ProtectHostname=yes`, `RestrictSUIDSGID=yes`, `RemoveIPC=yes`, `PrivateIPC=yes`. `SO_RCVBUFFORCE` needs `CAP_NET_ADMIN`, which the bounding set removes, so the daemon always falls back to `SO_RCVBUF` (capped by `rmem_max`). That works because `ENOBUFS` triggers a full reconcile, but it's worth knowing.
- `write_policy_atomic` doesn't `fsync` the directory after `rename`, so a crash can lose a just-approved permanent rule. This is a durability issue, not a security one.

---

## Areas reviewed with no issues found

- Descriptor parser (`usb.rs`): bounded, matches the kernel's `bLength >=` acceptance, and fails closed on structural errors. Collapsing interfaces by `bInterfaceNumber` over alt settings is correct.
- Kuhn bipartite exact matching, `subset` non-empty rule, rule matching.
- Pure-Rust SHA-256 with length-prefix and domain separation (reviewed; NIST vector test passes).
- Netlink: `SO_PASSCRED` with uid/gid/pid 0, `nl_pid==0 && nl_groups==1`, `MSG_TRUNC/CTRUNC` → full reconcile, CMSG walk bounds, cBPF jump offsets. Uevents are only wakeups, and every path is re-validated (`..` rejection, then canonicalize and prefix check).
- Sysfs writes: `O_NOFOLLOW`. Per-interface authorization fails closed on missing decisions. `interface_authorized_default` is forced to `none` when `allow_interfaces` is used.
- Policy loading: `O_NOFOLLOW` + `fstat`, root ownership, 0600/0400, parent directory checks, 1 MiB cap, drop-ins can't set defaults, `implicit_action=allow` rejected. Atomic writes use `create_new` + `O_NOFOLLOW` temp files. Rendering escapes control characters, and the round-trip is property-tested.
- Varlink: socket-directory ownership checks, socket replacement checks, ACL before reading any bytes, a total deadline (not a per-read one), 64 KiB cap, iterative (non-recursive) JSON skipping, TTL and reason bounds, and per-UID and global connection caps in async mode.
- D-Bus: `system-bus-name` Polkit subject (race-free), bounded in-flight and timeout, no std mutex held across `.await`, signal sniffing denied to non-admins.
- journald: values containing `\n` or `\0` use binary framing, so field injection isn't possible.
- Loader input validation: `valid_hid_dev_name` strictly validates `%k` before using it in paths or writing it to `drivers_probe`.
- Tray: single-instance lock moved from an abstract socket to `$XDG_RUNTIME_DIR`. Notification body has no device-controlled text.

## Suggested priority

1. M1 (docs plus a startup warning: cheap and high value).
2. M3 (small loader change: keep live pins, attach before replace; unit ordering).
3. M2 (bind guarded devices to `hid-generic` only).
4. L1, L3 (small daemon fixes), then L2/L6.

---

## Remediation status (same day, uncommitted working tree)

| # | Status | Change |
|---|--------|--------|
| M1 | Fixed (docs + warnings) | `installation.md` step 8 and `security.md` section cover `usbcore.authorized_default=0/2`. Daemon warns at startup when the kernel value is `1`/`-1`. New lint `ControllerDefaultKeep`. |
| M2 | Fixed (2nd design) | **Before** attaching the guard, the loader resolves the device's `modalias` with `modprobe --resolve-alias`. If any module other than `hid_generic` (or an entry in the root-owned `/etc/usbguard-rs/hid-bpf-drivers.allow`) could claim the device, it isn't attached or bound. This check has to come first, because attaching reprobes the device, which binds the best-matching driver even with `drivers_autoprobe=0`. After binding, the driver is checked again and the device is unbound if needed. Refusals go to syslog (`journalctl -t usbguard-hid-bpf`). Confirmed that `hid-keytouch` unconditionally installs a keyboard descriptor. The first design (a `hid_device_event` input gate) crashed the kernel; see the incident note below. |
| M3 | Fixed | `attach_guard()` never unlinks a live guard. The kernel allows only one `rdesc_fixup` per device, so "attach new, then replace" is impossible. HID IDs aren't reused within a boot, so a live pin always belongs to the device. The gate unit is now `After=systemd-udev-trigger.service`. |
| L1 | Fixed | `LinuxSysFs::read_device` reads each interface's real `authorized` attribute. Regression test added. |
| L2 | Documented only | `security.md` / `architecture.md` now state that an allow override authorizes all interfaces and applies to every hash clone. Changing that was left as a design decision. |
| L3 | Fixed | Controllers ignore overrides, and `set_temporary_override` rejects controller hashes. Test added. |
| L4 | Fixed (docs/lint text) | Hash caveat in `security.md`, `policy.md` and the lint doc comment. |
| L5 | Fixed | Headless Varlink deadline is now 1 s; desktop stays at 5 s per async task. |
| L6 | Mostly fixed | New `PermanentRuleAdded{hash, rule_id}` audit event. Override `reason` is now audited. The Polkit prompt shows VID:PID, sanitized name, interface classes and port (computed only after the per-UID rate limiter). **Not changed:** `ListDevices` stays `allow_active=yes`, because the tray's background refresh depends on it. |
| L7 | Fixed | Long-item detection uses the tag nibble (`0xF?`), matching the kernel. A NULL `hid_bpf_get_data` leaves the guard "not fixed", so input stays blocked. Guard scope limits are documented. |
| L8 | Fixed | BPF-filter doc corrected. Added `--allow-read-gid`. Extra systemd sandboxing on both daemon units. Directory `fsync` after an atomic policy write. |

**Verification**
- Linux container (rust 1.100, aarch64): `cargo test` and `cargo clippy --all-targets -D warnings` for core, sysfs, cli and daemon (with the `desktop` feature) all pass. The tray crate was not built, because the host disk is full.
- `bpf/`: both the BPF object and the loader build with `-Werror` (clang, libbpf, Debian). `gcc -fanalyzer` reports nothing. The object contains both struct_ops programs and the `guard_state` map.
- **Runtime, on real hardware** (Arch Linux, Linux 7.3.6, `CONFIG_HID_BPF=y`, package installed with `pacman -U`): `bpf/tests/uhid_guard_test.py` passes 19/19 using virtual USB-bus HID devices from `/dev/uhid`, with no kernel oops:
  - A mouse with a hidden keyboard collection is guarded and bound to `hid-generic`. No input node advertises KEY_A, an injected `a` produces no KEY_A event, and mouse movement is delivered.
  - Re-probing (`udevadm trigger --action=add` and a manual `probe`) reuses the live guard: the pinned link ID is unchanged and the device stays bound.
  - A device that `hid_multitouch` would claim is refused before attach and left unbound, and the refusal is logged to `journalctl -t usbguard-hid-bpf`.
  - The daemon restarts cleanly, prints the `authorized_default` warning, and the policy validates.

### Incident during deployment (2026-11-30, host `kafkax64`, Linux 7.3.6)

The first M2 design added a `hid_device_event` program that dropped input until the loader "armed" it. On real hardware testing (virtual uhid USB-bus devices), the **first input report caused a kernel oops**: a NULL pointer dereference, `memcpy` to `0x10` in `dispatch_hid_bpf_device_event()`. The test process was left stuck in uninterruptible sleep holding the HID device's `driver_input_lock`, and system suspend then failed.

Root cause, confirmed in upstream source: when an ops with `hid_device_event` registers, `hid_bpf_reg()` calls `hid_bpf_allocate_event_data()`. That sizes the buffer from the device's parsed reports, and under the probe gate the device has none yet, so the call is `kzalloc(0)`, which returns `ZERO_SIZE_PTR`. `hid_bpf_connect_device()` never resizes a non-NULL buffer after the device is later probed, and `dispatch_hid_bpf_device_event()` copies the report without checking it against `allocated_data`. **This is an upstream kernel bug worth reporting** (linux-input / HID-BPF maintainers). Attaching a device-event program to an unbound HID device requires root, so it isn't an unprivileged attack, but any USB HID device would then trigger the oops.

Programs with only `hid_rdesc_fixup` never allocate this buffer, so the shipped design avoids the bug. The BPF source documents why `hid_device_event` must not be added. A second, smaller bug was found the same way: bpffs rejects `.` in pin names (`EPERM`), so `hid_<id>.state` could not be pinned. That pin no longer exists.

Recovery on the host: roll back to the original package and reboot. The stuck task can only be cleared by a reboot.
