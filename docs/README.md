# usbguard-rs Documentation

`usbguard-rs` is a Linux USB authorization daemon and command-line tool written in Rust.
It controls which USB devices and USB interfaces the Linux kernel authorizes.

## Contents

- [Architecture](architecture.md): System design, crate layout, and event flow.
- [Installation](installation.md): Build steps, Arch Linux package, systemd service setup, and Thunderbolt/USB4 setup.
- [Policy Reference](policy.md): Strict v1 TOML policy format, matching rules, and file permissions.
- [Operations Guide](operations.md): Daemon options, CLI commands, Varlink, D-Bus, and audit logs.
- [Thunderbolt and USB4 Devices](thunderbolt.md): Setup, approval, keys, troubleshooting (experimental).
- [Security Model](security.md): Security controls, Thunderbolt/USB4 authorization, HID inspection, HID-BPF guard, and fuzz testing.

## Quick Start

1. Build the workspace.

   ```bash
   cargo build --release --workspace
   ```

2. Generate an initial policy from the USB devices attached to the system.

   ```bash
   sudo ./target/release/usbguard-cli generate-policy --output /etc/usbguard-rs/policy.toml
   ```

3. Check the generated policy file.

   ```bash
   sudo ./target/release/usbguard-cli validate /etc/usbguard-rs/policy.toml --strict-perms
   ```

4. Test the daemon without changes to `/sys`.

   ```bash
   sudo ./target/release/usbguard-daemon --dry-run --policy /etc/usbguard-rs/policy.toml
   ```

5. Start the daemon in headless mode.

   ```bash
   sudo ./target/release/usbguard-daemon --headless --policy /etc/usbguard-rs/policy.toml
   ```

> **Caution:** Review `/etc/usbguard-rs/policy.toml` before you start the daemon on a remote or local host.
> An incomplete policy can block your keyboard, mouse, or USB network adapter.
