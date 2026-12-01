# usbguard-rs

`usbguard-rs` controls which USB devices and Thunderbolt/USB4 devices a Linux computer accepts.
It has a daemon, a command-line tool (`usbguard-cli`) and a menubar application (`usbguard-tray`).
It is written in Rust.

## Functions

- Blocks USB devices that the policy does not allow. It can allow only some interfaces of a device (for example, the smartcard of a YubiKey, but not its keyboard).
- Controls which Thunderbolt and USB4 devices get PCIe access (experimental, see below).
- Reads the policy from strict TOML files that only root can write.
- Reads the device state from `/sys` again after each event. A lost event cannot leave a device authorized.
- Lets an administrator approve devices temporarily or permanently, from the menubar or the command line. Each approval needs Polkit authorization.
- Writes a JSON audit record for each decision to journald.
- Optional: an HID-BPF guard that removes hidden keyboard functions from HID devices.

## Quick Start

1. Build and install. See [Installation](docs/installation.md).
2. Make a policy from the USB devices that are connected now:

   ```bash
   sudo usbguard-cli generate-policy --output /etc/usbguard-rs/policy.d/10-base.toml
   ```

3. Check the policy:

   ```bash
   sudo usbguard-cli validate /etc/usbguard-rs/policy.d --strict-perms
   ```

4. Start the daemon and the menubar application:

   ```bash
   sudo systemctl enable --now usbguard-rs-desktop.service
   systemctl --user enable --now usbguard-tray.service
   ```

5. Connect a new USB device. The daemon blocks it. Approve it from the menubar icon.

## Command-Line Usage

```bash
# Show the USB devices, or parse a descriptor file
usbguard-cli inspect [--sysfs-root /sys | --descriptor <path>]

# Make a policy from the connected USB devices (with --thunderbolt, also from the authorized Thunderbolt devices)
usbguard-cli generate-policy [--thunderbolt] --output /etc/usbguard-rs/policy.toml

# Check a policy file or directory, and the Thunderbolt setup of the computer
usbguard-cli validate /etc/usbguard-rs/policy.toml --strict-perms

# Show why the policy allows, blocks or rejects a device
usbguard-cli explain /etc/usbguard-rs/policy.toml --id 1050:0407 --interfaces 03:01:01,0b:00:00

# Show the keyboard, mouse and consumer functions in an HID report descriptor
usbguard-cli inspect-hid /sys/bus/hid/devices/<id>/report_descriptor

# Show the Thunderbolt domains, devices and warnings
usbguard-cli thunderbolt list

# Delete the stored key of a Thunderbolt device
sudo usbguard-cli thunderbolt forget <unique_id>

# Send a request to the daemon over Varlink (the daemon must use --varlink)
usbguard-cli ctl --socket /run/usbguard-rs/control.sock list-devices
usbguard-cli ctl --socket /run/usbguard-rs/control.sock list-rules
usbguard-cli ctl --socket /run/usbguard-rs/control.sock audit-log
usbguard-cli ctl --socket /run/usbguard-rs/control.sock reload
usbguard-cli ctl --socket /run/usbguard-rs/control.sock override <hash> allow 300
usbguard-cli ctl --socket /run/usbguard-rs/control.sock allow-permanent <hash>
usbguard-cli ctl --socket /run/usbguard-rs/control.sock tb-list
usbguard-cli ctl --socket /run/usbguard-rs/control.sock tb-override <hash> allow 3600
usbguard-cli ctl --socket /run/usbguard-rs/control.sock tb-allow-permanent <hash>
```

## Thunderbolt and USB4 (Experimental)

`usbguard-rs` can decide which Thunderbolt and USB4 devices (docks, eGPUs, external disks) get PCIe access.
It replaces `boltd` for this function.

- The firmware must use security level `user` or `secure`. At level `none`, the firmware gives every device PCIe access, and `usbguard-rs` only reports the devices.
- At level `secure`, a device must also pass a key check. A copy of an allowed device does not pass.
- Approve a device in the "Thunderbolt / USB4" section of the menubar window, with `usbguard-cli ctl tb-allow-permanent`, or with a `[[thunderbolt_rules]]` entry.
- Thunderbolt approvals have their own Polkit actions and their own Varlink access list (`--allow-thunderbolt-uid`). USB approval rights do not give PCIe access.

These functions have unit tests and tests on a simulated sysfs tree. They are not yet tested on real Thunderbolt hardware at level `user` or `secure`.
See the [Thunderbolt guide](docs/thunderbolt.md) for setup, approval and troubleshooting.

## Known Limitations

- **The HID probe gate stops mouse receivers and touchpads that use a special driver.**
  With `usbguard-hid-bpf-gate.service`, a guarded HID device must use `hid-generic` or a driver in `/etc/usbguard-rs/hid-bpf-drivers.allow`.
  Otherwise the device gets no driver and sends no input. Examples: Logitech Unifying/Bolt receivers (`hid_logitech_dj`, `hid_logitech_hidpp`) and touchpads (`hid-multitouch`).
  Add the module name (`modprobe --resolve-alias $(cat /sys/bus/hid/devices/<dev>/modalias)`) and the driver name (`/sys/bus/hid/drivers/`) to the allowlist. See `packaging/hid-bpf-drivers.allow.example`. The loader logs each driver that it refuses.
  Add only drivers that you trust. A HID driver can add a keyboard to the report descriptor again after the guard removed it.
- **A temporary USB "allow" is broad.** It authorizes all interfaces of the device. It ignores `allow_interfaces`.
  It applies to every device with the same hash, on all ports, until it expires. A copy of the device with the same descriptors and serial number also gets access.
- **All active local users can list devices over D-Bus.** `org.usbguardrs1.Manager.ListDevices` is `allow_active=yes`. Users in an active session can read serial numbers, Thunderbolt UUIDs and hashes without a password.
  The background refresh of the tray needs this. If you change it to `auth_admin_keep`, the tray asks for a password.
- **Thunderbolt control depends on the firmware.** Many laptops use level `none` and do not let you change it.
  At level `user`, a device can copy the UUID of an allowed device. Only level `secure` checks a key.
  Many computers cannot take PCIe access away from a connected device. On these computers, a block starts at the next connection.
  See the [Thunderbolt guide](docs/thunderbolt.md).

See [Security Model](docs/security.md) for more information.

## Build, Test and Fuzz

```bash
# Default build: headless daemon and Varlink, no external crates
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings

# Desktop build: D-Bus, Polkit, async Varlink and the menubar application
cargo test --workspace --all-features
cargo clippy --workspace --all-targets --all-features -- -D warnings

# libFuzzer targets (nightly): descriptors, policy TOML, uevent, Varlink, HID report
cd fuzz && cargo +nightly fuzz run fuzz_descriptors
```

The `usbguard-sysfs` crate compiles only on Linux.

## Documentation

The documentation uses Simplified Technical English. Start at [docs/README.md](docs/README.md).

- [Architecture](docs/architecture.md)
- [Installation](docs/installation.md)
- [Policy Reference](docs/policy.md)
- [Operations Guide](docs/operations.md)
- [Thunderbolt and USB4 Devices](docs/thunderbolt.md)
- [Security Model](docs/security.md)

## Packaging

The `packaging/` directory contains the systemd units, the D-Bus configuration (`org.usbguardrs1.conf`), the Polkit actions (`org.usbguardrs1.policy`), an example policy (`policy.toml.example`) and an Arch Linux `PKGBUILD`.
