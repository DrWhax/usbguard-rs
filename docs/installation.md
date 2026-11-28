# Installation

This guide explains how to build and install `usbguard-rs` on Linux.

## Requirements

- Linux kernel with sysfs USB authorization support (`/sys/bus/usb/devices`).
- Linux kernel 6.3 or newer (only if you plan to use the optional HID-BPF guard).
- Rust 1.85 or newer (`rustc` and `cargo`).
- `systemd`, D-Bus, and Polkit (only if you use the systemd unit or desktop mode).

## Build from Source

### Minimal Headless Build

This build uses zero external crates and builds the four default crates (`usbguard-core`, `usbguard-sysfs`, `usbguard-daemon`, `usbguard-cli`).
It supports `--headless` and `--varlink`.

1. Run the test suite.

   ```bash
   cargo test
   ```

2. Build the release binaries.

   ```bash
   cargo build --release
   ```

### Desktop and Menubar GUI Build

This build enables `--desktop` (D-Bus, asynchronous Polkit, asynchronous Varlink) and builds the `usbguard-tray` menubar application.

1. Run the full test suite.

   ```bash
   cargo test --workspace --all-features
   ```

2. Build all release binaries.

   ```bash
   cargo build --release --workspace --all-features
   ```

## Install Files Manually

1. Copy the binaries to system directories.

   ```bash
   sudo install -Dm755 target/release/usbguard-daemon /usr/sbin/usbguard-daemon
   sudo install -Dm755 target/release/usbguard-cli /usr/bin/usbguard-cli
   ```

2. Create the configuration directory with mode `0700`.

   ```bash
   sudo install -dm700 /etc/usbguard-rs
   ```

3. Generate an initial policy file.

   ```bash
   sudo usbguard-cli generate-policy --output /etc/usbguard-rs/policy.toml
   ```

4. Check the generated file and confirm that all required input and network devices have rules.

   ```bash
   sudo usbguard-cli validate /etc/usbguard-rs/policy.toml --strict-perms
   ```

5. Install the systemd service file.

   ```bash
   sudo install -Dm644 packaging/usbguard-rs.service /usr/lib/systemd/system/usbguard-rs.service
   ```

6. If you use desktop mode, install the tray application, D-Bus policy, and Polkit policy files.

   ```bash
   sudo install -Dm755 target/release/usbguard-tray /usr/bin/usbguard-tray
   sudo install -Dm644 packaging/usbguard-tray.desktop /etc/xdg/autostart/usbguard-tray.desktop
   sudo install -Dm644 packaging/org.usbguardrs1.conf /usr/share/dbus-1/system.d/org.usbguardrs1.conf
   sudo install -Dm644 packaging/org.usbguardrs1.policy /usr/share/polkit-1/actions/org.usbguardrs1.policy
   ```

   If you allow permanent device approvals from the menubar GUI, give the systemd service write access to `/etc/usbguard-rs` in `ReadWritePaths=`.

7. Reload systemd and start the service.

   ```bash
   sudo systemctl daemon-reload
   sudo systemctl enable --now usbguard-rs.service
   ```

## Install on Arch Linux or CachyOS

The repository includes a package script at `packaging/PKGBUILD`.

1. Change to the `packaging` directory.

   ```bash
   cd packaging
   ```

2. Build and install the package.

   ```bash
   makepkg -si
   ```

The package installs:

- `/usr/sbin/usbguard-daemon` (built with `--features desktop`)
- `/usr/bin/usbguard-cli`
- `/usr/lib/systemd/system/usbguard-rs.service`
- `/usr/share/dbus-1/system.d/org.usbguardrs1.conf`
- `/usr/share/polkit-1/actions/org.usbguardrs1.policy`
- `/etc/usbguard-rs/policy.toml.example`
