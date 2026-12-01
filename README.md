# usbguard-rs

A security-first, single-threaded, level-triggered Linux USB authorization daemon, GUI and CLI written in Rust.

## CLI Usage
```bash
# Inspect live USB devices or a raw binary descriptor file
usbguard-cli inspect [--sysfs-root /sys | --descriptor <path>]

# Generate a strict v1 TOML policy from currently connected USB devices (atomic 0600 write)
usbguard-cli generate-policy --output /etc/usbguard-rs/policy.toml

# Validate and lint a policy file or drop-in directory
usbguard-cli validate /etc/usbguard-rs/policy.toml --strict-perms

# Explain why a device would be allowed, blocked, or rejected
usbguard-cli explain /etc/usbguard-rs/policy.toml --id 1050:0407 --interfaces 03:01:01,0b:00:00

# Inspect a Linux HID report descriptor for hidden keyboard/mouse/consumer usages
usbguard-cli inspect-hid /sys/bus/hid/devices/<id>/report_descriptor

# Query or control a running daemon over Varlink
usbguard-cli ctl --socket /run/usbguard-rs/control.sock list-devices
usbguard-cli ctl --socket /run/usbguard-rs/control.sock list-rules
usbguard-cli ctl --socket /run/usbguard-rs/control.sock audit-log
usbguard-cli ctl --socket /run/usbguard-rs/control.sock reload
usbguard-cli ctl --socket /run/usbguard-rs/control.sock override <hash> allow 300

# Thunderbolt/USB4: domains, devices and host warnings; approve devices through the daemon
usbguard-cli thunderbolt list
usbguard-cli ctl --socket /run/usbguard-rs/control.sock tb-list
usbguard-cli ctl --socket /run/usbguard-rs/control.sock tb-allow-permanent <hash>
```

## Known Limitations
- **Mouse receivers and touchpads stop working while the HID probe gate is on, unless you add their drivers.**
  With `usbguard-hid-bpf-gate.service` enabled, a guarded HID device must bind to `hid-generic` or to a driver in `/etc/usbguard-rs/hid-bpf-drivers.allow`.
  Otherwise the device is unbound and sends no input. This affects any USB HID device that uses a special driver, for example wireless mouse/keyboard receivers (Logitech Unifying/Bolt: `hid_logitech_dj`, `hid_logitech_hidpp`) and touchpads (`hid-multitouch`).
  Add both the module name (`modprobe --resolve-alias $(cat /sys/bus/hid/devices/<dev>/modalias)`) and the driver name (`/sys/bus/hid/drivers/`) to the allowlist (see `packaging/hid-bpf-drivers.allow.example`). The loader logs the name of each refused driver.
  Add a driver only if you trust it: a HID driver can put a keyboard back into the report descriptor after the guard has removed it.
- **A temporary "allow" override is broad.** It authorizes **all** interfaces of the device (it ignores `allow_interfaces`). It also applies to every device with the same hash, on any port, until it expires. A copy of the device with the same descriptors and serial number is allowed too.
- **Any active local user can list devices over D-Bus.** `org.usbguardrs1.Manager.ListDevices` is `allow_active=yes`, so users in an active session can read device serial numbers and hashes without a password. This stays as-is because the tray's background refresh depends on it. Changing it to `auth_admin_keep` makes the tray prompt for a password.

- **Thunderbolt enforcement depends on the firmware.** At security level `none` (common default) the firmware authorizes every Thunderbolt device and `usbguard-rs` can only report it. At level `user`, a device can copy the UUID of an allowed device; only level `secure` checks a key. Many systems cannot take PCIe access away from a connected device: a block then takes effect at the next connection. See [Installation](docs/installation.md#thunderbolt-and-usb4-setup).

See [Security Model](docs/security.md) for details.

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
