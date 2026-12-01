# Architecture

`usbguard-rs` separates policy logic from Linux kernel calls.
This split keeps the decision code small, pure, and easy to audit.

## Crate Layout

The workspace contains five crates:

| Crate | Unsafe Code | External Crates | Role |
| --- | --- | --- | --- |
| `usbguard-core` | Forbidden | None | USB parser, SHA-256 hash, policy engine, TOML parser, Varlink codec, HID parser, JSON audit formatter, Thunderbolt attribute parser and policy decisions. |
| `usbguard-sysfs` | Isolated FFI only | Optional `tokio` (`async-uevent`) | Linux `/sys` reads and writes (USB and Thunderbolt), netlink uevent socket, peer credentials, safe policy file I/O, Thunderbolt key store, journald client, mock backend. |
| `usbguard-daemon` | Forbidden | Optional `tokio`, `zbus` (`desktop`) | Level-triggered reconciler, temporary overrides, permanent rule writer, Varlink server, D-Bus and Polkit service. |
| `usbguard-cli` | Forbidden | None | Policy checks, policy generation, decision tracing, sysfs and HID inspection, Varlink client. |
| `usbguard-tray` | Forbidden | `eframe`, `zbus`, `tokio`, `ksni` (Linux) | Linux StatusNotifierItem menubar icon and compact `egui` popup window for device approval. |

## Level-Triggered Reconciliation

`/sys/bus/usb/devices` is the only source of truth for USB device state.
The daemon does not trust netlink messages as authoritative device state.

When the daemon starts or receives a wakeup, it runs these steps:

1. Read the current USB device list from `/sys/bus/usb/devices`.
2. Sort root controllers (`usb*`) before child devices.
3. Read raw binary descriptors and attributes from sysfs for each device.
4. Compute the SHA-256 device hash and parent hash in `usbguard-core`.
5. Check active temporary overrides first, then evaluate the loaded policy rules.
6. Write the decision to sysfs (`authorized`, `remove`, and per-interface `authorized`).
7. Emit a structured JSON audit record.

Thunderbolt and USB4 devices use the same model with `/sys/bus/thunderbolt/devices` as the source of truth.
After the USB pass, and on every Thunderbolt uevent, the daemon:

1. Reads every Thunderbolt domain and decides whether it is enforced (security level `user` or `secure`, `enforce = "auto"`, `boltd` not running).
2. On enforced domains, converges the firmware boot ACL when `boot_acl` is `"clear"` or `"sync"`.
3. Reads every device except host routers, parents before children.
4. Decides with the active Thunderbolt override or `[[thunderbolt_rules]]` (default block).
5. Writes `authorized` (`1`, or the stored key and `2` on `secure` domains), or `0` where the domain supports deauthorization.
6. Emits an audit record when a device's outcome changes.

Netlink (`NETLINK_KOBJECT_UEVENT`) acts only as a wakeup trigger.
If the kernel drops events and returns `ENOBUFS`, the daemon reconciles every USB and Thunderbolt device.
This design prevents missed events from leaving unauthorized devices active.

## Runtime Modes

The daemon runs in one single-threaded event loop.
It supports two modes:

### Headless Mode (`--headless`)

- Uses one synchronous `poll()` loop over three file descriptors:
  - The netlink uevent socket.
  - A Linux `signalfd` for `SIGHUP`, `SIGTERM`, and `SIGINT`.
  - An optional Varlink Unix socket (`--varlink`).
- Wakes every 2 seconds to expire temporary overrides.
- Needs zero external crates at build time.

### Desktop Mode (`--desktop`)

- Requires the `desktop` Cargo feature (`--features desktop`).
- Uses a single-threaded Tokio runtime (`current_thread`).
- Runs these tasks on one thread:
  - D-Bus service (`org.usbguardrs1`) with pure-Rust `zbus`.
  - Asynchronous Polkit authorization calls.
  - Non-blocking asynchronous Varlink server (when `--varlink` is set).
  - Asynchronous netlink uevent reader (`AsyncLinuxUEventSocket`).
  - Signal handlers and a 2-second timer for override expiry.
- Never holds state locks across `.await` points.

## Temporary Overrides

Runtime approvals stay in memory inside the daemon.
They always have a time-to-live (TTL) between 1 second and 86,400 seconds.
Temporary overrides never change or rewrite policy files on disk.
When an override expires, the daemon reconciles the affected device against the static policy.
Overrides never apply to USB host controllers.
An `allow` override authorizes all interfaces of the device and applies to every device with the same hash.
