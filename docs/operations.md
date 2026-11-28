# Operations Guide

This guide explains how to run `usbguard-daemon` and use `usbguard-cli`.

## Running `usbguard-daemon`

```bash
usbguard-daemon [OPTIONS]
```

### Daemon Options

| Option | Default | Description |
| --- | --- | --- |
| `--headless` | Enabled | Run the synchronous `poll()` event loop with `SIGHUP` reload and optional Varlink. |
| `--desktop` | Off | Run the single-threaded Tokio loop with D-Bus, Polkit, async Varlink, and async netlink. |
| `--session-bus` | Off | Connect to the D-Bus session bus instead of the system bus (for testing). |
| `--policy <PATH>` | `/etc/usbguard-rs/policy.toml` | Path to a TOML policy file or drop-in directory. |
| `--sysfs-root <PATH>` | `/sys` | Root directory for sysfs access (use a temporary directory for tests). |
| `--varlink <PATH>` | Off | Bind a Varlink Unix socket at `<PATH>`. |
| `--allow-read-uid <UID>` | Root only | Allow read-only Varlink calls from `<UID>`. Repeat for multiple UIDs. |
| `--allow-modify-uid <UID>` | Root only | Allow state-changing Varlink calls from `<UID>`. Repeat for multiple UIDs. |
| `--allow-modify-gid <GID>` | Root only | Allow state-changing Varlink calls from group `<GID>` (primary or supplementary). |
| `--no-check-permissions` | Off | Skip the `0600` and `root` ownership check (for local testing only). |
| `--hide-pii` | Off | Redact device serial numbers and hashes from audit logs. |
| `--dry-run` | Off | Load and check the policy, print a summary, and exit without changes to `/sys`. |

## Reloading Policy Without Restart

The daemon supports atomic reload of the policy from disk.
If the new policy fails permission checks or schema checks, the daemon rejects it and keeps the previous policy.

### Reload via Signal

Send `SIGHUP` to the daemon, or use `systemd`:

```bash
sudo systemctl reload usbguard-rs.service
```

### Reload via Varlink

```bash
sudo usbguard-cli ctl --socket /run/usbguard-rs/control.sock reload
```

## Using `usbguard-cli`

### `generate-policy`

Scan attached USB devices in `/sys` and write a strict v1 TOML policy with mode `0600`.

```bash
sudo usbguard-cli generate-policy [--sysfs-root <PATH>] [--with-port] [--no-hash] [--output <FILE>]
```

- Omit `--output` to print the TOML policy to standard output.
- Add `--with-port` to include `via_port` in each generated rule.
- Add `--no-hash` to omit `hash` from generated rules.

### `validate`

Check a policy file or directory for schema errors and lint warnings.

```bash
usbguard-cli validate <policy.toml|dir> [--strict-perms]
```

Add `--strict-perms` to enforce the same `root` ownership and `0600`/`0400` file mode checks that the daemon uses.

### `explain`

Trace which rule matches a device and which interfaces the daemon will authorize.

```bash
usbguard-cli explain <policy.toml|dir> \
  --id 1050:0407 \
  --interfaces 03:01:01,0b:00:00 \
  --serial 12345678
```

Optional flags: `--name <STR>`, `--serial <STR>`, `--port <PORT>`, `--hash sha256:<HEX>`.

### `inspect`

Show currently connected Linux USB devices with their IDs, interfaces, ports, and SHA-256 hashes.

```bash
usbguard-cli inspect
```

You can also parse a raw binary USB descriptor file offline on any OS:

```bash
usbguard-cli inspect --descriptor device.bin --name "Test Device" --serial "0001"
```

### `inspect-hid`

Parse a Linux HID 1.11 report descriptor and detect hidden keyboard, mouse, consumer control, or vendor usages.

```bash
sudo usbguard-cli inspect-hid /sys/bus/hid/devices/0003:19F5:3246.0001/report_descriptor
```

### `ctl`

Send Varlink requests to a running `usbguard-daemon`.
The default socket path is `/run/usbguard-rs/control.sock`.

```bash
# List managed devices
sudo usbguard-cli ctl --socket /run/usbguard-rs/control.sock list-devices

# List active policy rules
sudo usbguard-cli ctl --socket /run/usbguard-rs/control.sock list-rules

# Read recent audit records
sudo usbguard-cli ctl --socket /run/usbguard-rs/control.sock audit-log

# Reload policy from disk
sudo usbguard-cli ctl --socket /run/usbguard-rs/control.sock reload

# Set a temporary override (TTL in seconds, 1 to 86400)
sudo usbguard-cli ctl --socket /run/usbguard-rs/control.sock \
  override sha256:<64-hex> allow 300 "temporary keyboard test"

# Permanently allow a connected device (writes strict 0600 rule and reloads)
sudo usbguard-cli ctl --socket /run/usbguard-rs/control.sock \
  allow-permanent sha256:<64-hex> [--with-port]
```

## Using the Menubar GUI (`usbguard-tray`)

`usbguard-tray` shows a shield icon in the Linux menubar (StatusNotifierItem) and opens a compact popup window for USB device management.

```bash
# Connect to the system D-Bus service (default)
usbguard-tray

# Start hidden in the menubar (zero-GPU tray host; spawns popup on click)
usbguard-tray --start-hidden

# Open only the egui popup window (no tray icon; press Esc to close)
usbguard-tray --popup

# Connect to a Varlink socket instead of D-Bus
usbguard-tray --varlink /run/usbguard-rs/control.sock

# Connect to the D-Bus session bus (for testing)
usbguard-tray --session-bus
```

- A teal-green shield shows that no attached USB devices are blocked.
- An amber shield with a red dot shows that one or more USB devices wait for approval.
- Left-click the tray icon to show or hide the popup window.
- Right-click the tray icon to approve blocked devices directly from the menubar (`Allow for 15 minutes`, `Allow for 1 hour`, `Allow permanently`, or `Reject device`).
- When you click `Allow Permanently`, the daemon reads the live device from `/sys`, builds a strict hash-pinned and exact-interface rule, writes it atomically with mode `0600` (into `90-gui-allowed.toml` for a policy directory or into `policy.toml` for a single file), reloads policy, and authorizes the device.

## Control Planes

### Varlink Interface (`org.usbguardrs.Manager`)

Varlink messages are UTF-8 JSON objects ended by one NUL byte (`0x00`).
Maximum message size is 64 KiB.
The daemon reads kernel peer credentials with `SO_PEERCRED` and `SO_PEERGROUPS`.

Methods:

- `org.usbguardrs.Manager.ListDevices` (read access)
- `org.usbguardrs.Manager.ListRules` (read access)
- `org.usbguardrs.Manager.GetAuditLog` (read access)
- `org.usbguardrs.Manager.ReloadPolicy` (modify access)
- `org.usbguardrs.Manager.SetTemporaryOverride` (modify access)
- `org.usbguardrs.Manager.AllowDevicePermanently` (modify access)

### D-Bus Interface (`org.usbguardrs1`)

In `--desktop` mode, the daemon exposes object `/org/usbguardrs1/Manager` on bus name `org.usbguardrs1` with interface `org.usbguardrs1.Manager`.

Methods and Polkit action IDs:

| Method | Signature | Polkit Action ID | Default Active User Policy |
| --- | --- | --- | --- |
| `ListDevices` | `() -> as` | `org.usbguardrs1.Manager.ListDevices` | `yes` |
| `ListDevicesJson` | `() -> s` | `org.usbguardrs1.Manager.ListDevices` | `yes` |
| `ListRules` | `() -> as` | `org.usbguardrs1.Manager.ListRules` | `auth_admin` |
| `ListRulesJson` | `() -> s` | `org.usbguardrs1.Manager.ListRules` | `auth_admin` |
| `ReloadPolicy` | `() -> u` | `org.usbguardrs1.Manager.ReloadPolicy` | `auth_admin` |
| `SetTemporaryOverride` | `(ssts) -> ()` | `org.usbguardrs1.Manager.SetTemporaryOverride` | `auth_admin` |
| `AllowDevicePermanently` | `(sb) -> s` | `org.usbguardrs1.Manager.AllowDevicePermanently` | `auth_admin` |

The daemon also emits signal `DeviceChanged(s)` on runtime USB events.
`packaging/org.usbguardrs1.conf` limits signal reception to `root` and the `wheel` group.

## Audit Logs

The daemon emits structured JSON audit records for every device decision, policy reload, and temporary override.

- On Linux with `systemd-journald`, the daemon sends records directly to `/run/systemd/journal/socket` with `SYSLOG_IDENTIFIER=usbguard-rs`.
- If the journal socket is not available, the daemon writes one JSON object per line to standard output.
- Values that contain newlines or NUL bytes use the binary length-prefixed journald protocol to prevent log injection.

View logs with `journalctl`:

```bash
journalctl -t usbguard-rs -o json-pretty
```
