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
   sudo install -Dm755 target/release/usbguard-daemon /usr/bin/usbguard-daemon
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

5. Install the systemd service files.

   - For headless servers (read-only `/etc/usbguard-rs`):

     ```bash
     sudo install -Dm644 packaging/usbguard-rs.service /usr/lib/systemd/system/usbguard-rs.service
     ```

   - For desktop systems with D-Bus, Polkit, and permanent GUI allow (`/etc/usbguard-rs/policy.d`):

     ```bash
     sudo install -Dm644 packaging/usbguard-rs-desktop.service /usr/lib/systemd/system/usbguard-rs-desktop.service
     ```

6. If you use desktop mode, install the tray binary, user service, D-Bus policy, and Polkit policy files.

   ```bash
   sudo install -Dm755 target/release/usbguard-tray /usr/bin/usbguard-tray
   sudo install -Dm644 packaging/usbguard-tray.service /usr/lib/systemd/user/usbguard-tray.service
   sudo install -Dm644 packaging/usbguard-tray.desktop /usr/share/applications/usbguard-tray.desktop
   sudo install -Dm644 packaging/org.usbguardrs1.conf /usr/share/dbus-1/system.d/org.usbguardrs1.conf
   sudo install -Dm644 packaging/org.usbguardrs1.policy /usr/share/polkit-1/actions/org.usbguardrs1.policy
   ```

7. Reload systemd and enable the service.

   - Headless:

     ```bash
     sudo systemctl daemon-reload
     sudo systemctl enable --now usbguard-rs.service
     ```

   - Desktop (Niri, Hyprland, Sway, KDE, GNOME):

     ```bash
     sudo install -dm700 /etc/usbguard-rs/policy.d
     sudo usbguard-cli generate-policy --output /etc/usbguard-rs/policy.d/10-base.toml
     sudo usbguard-cli validate /etc/usbguard-rs/policy.d --strict-perms
     sudo systemctl daemon-reload
     sudo systemctl enable --now usbguard-rs-desktop.service
     systemctl --user daemon-reload
     systemctl --user enable --now usbguard-tray.service
     ```

8. Stop the kernel from authorizing USB devices before the daemon starts.

   By default, the kernel authorizes every USB device immediately (`usbcore.authorized_default=1`).
   The daemon can only change this after it starts. Until then:

   - Devices that are connected at boot get drivers. This includes drivers in the initramfs.
   - Devices behind a controller that appears at runtime (a Thunderbolt or USB4 dock, PCIe hotplug) get drivers before the daemon sees the new controller.

   A malicious USB keyboard can type commands in that time.
   To close this window, add one of these values to the kernel command line:

   | Value | Result |
   | --- | --- |
   | `usbcore.authorized_default=0` | The kernel authorizes no device. The daemon authorizes the devices that the policy allows. |
   | `usbcore.authorized_default=2` | The kernel authorizes only devices on internal (hardwired) ports, for example a built-in laptop keyboard. |

   > **Caution:** With `0`, a USB keyboard does not work until the daemon starts. Make sure that your policy allows your keyboard before you reboot. Otherwise you cannot type your disk encryption passphrase or log in. Use `2` if your keyboard is internal.

   - GRUB: add the value to `GRUB_CMDLINE_LINUX` in `/etc/default/grub`, then run `sudo grub-mkconfig -o /boot/grub/grub.cfg`.
   - systemd-boot with `kernel-install`: add the value to `/etc/kernel/cmdline`, then reinstall the kernel or rebuild the unified kernel image.
   - systemd-boot with unified kernel images (UKI, `/boot/EFI/Linux/*.efi`), for example on Arch Linux: there is no `/etc/default/grub`. Each UKI contains its own command line, which is set when the image is built. Find the file that the build uses:
     - Images that `mkinitcpio -P` builds from `/etc/mkinitcpio.d/*.preset` use `/etc/kernel/cmdline`. Add the value to the end of its single line, then run `sudo mkinitcpio -P`.
     - A custom image uses the file given to `mkinitcpio --cmdline` (or `ukify --cmdline`) in its build script. Add the value there, then run the build again.

     With Secure Boot, sign the new image again (`sbctl` does this automatically for images in its database). Add the value to every boot entry that you use, including fallback entries.

   Check the active value:

   ```bash
   cat /sys/module/usbcore/parameters/authorized_default
   ```

   If the value is `1` or `-1`, the daemon writes a warning at startup.

## Thunderbolt and USB4 Setup

`usbguard-rs` can decide which Thunderbolt and USB4 devices (docks, eGPUs, external NVMe enclosures) get PCIe access.
It replaces `boltd` for this. USB devices behind a dock are still controlled by the USB policy.

1. Check what the firmware allows.

   ```bash
   usbguard-cli thunderbolt list
   ```

   Each domain shows its security level:

   | Level | Result |
   | --- | --- |
   | `none` | The firmware gives every device PCIe access. `usbguard-rs` cannot enforce anything. |
   | `user` | `usbguard-rs` authorizes devices by policy. A device can copy the UUID of an allowed device. |
   | `secure` | Like `user`, plus a key challenge: a copy of an allowed device does not pass. |
   | `dponly`, `usbonly`, `nopcie` | No PCIe tunnels. Nothing to enforce. |

2. If the level is `none`, open the firmware setup and set Thunderbolt security to "User Authorization" (or "Secure Connect", if available).
   Some laptops hide this setting when Kernel DMA Protection is on. Then only the IOMMU protects you.

3. Make sure the IOMMU protects against DMA from Thunderbolt devices.
   `iommu_dma_protection=1` in `usbguard-cli thunderbolt list` means kernel DMA protection is on.
   Otherwise add `intel_iommu=on` (or `amd_iommu=on`) to the kernel command line, and enable DMA protection in the firmware.

4. Stop `boltd`. It writes the same sysfs attributes, and the daemon does not enforce Thunderbolt policy while a root process named `boltd` runs.
   `boltd` is started by D-Bus, so mask it:

   ```bash
   sudo systemctl mask --now bolt.service
   ```

5. Allow your devices. Either connect them and use the tray (`Allow Permanently`) or `usbguard-cli ctl tb-allow-permanent <hash>`, or add rules for the devices that are authorized now:

   ```bash
   sudo usbguard-cli generate-policy --thunderbolt --output /tmp/tb.toml
   ```

   Copy the `[[thunderbolt_rules]]` entries into your policy. See [Policy Reference](policy.md#thunderbolt-and-usb4-devices).

6. On a `secure` domain, each allowed device needs a key. Rules never create keys.
   Use `Allow Permanently + enroll key` in the tray, or `usbguard-cli ctl tb-allow-permanent <hash>`, while the device is connected and not yet authorized.
   Keys are stored in `/var/lib/usbguard-rs/thunderbolt/keys` (created by `StateDirectory=usbguard-rs`, mode `0700`).

7. Decide what to do with the firmware boot ACL, if `thunderbolt list` shows one (`boot_acl=N/M used`).
   Devices in it get PCIe access at power-on, by UUID only and without a key check, before `usbguard-rs` runs.
   The default `boot_acl = "keep"` never changes it, and `validate` warns while it is not empty.
   Set `boot_acl = "clear"` in `[thunderbolt]` unless you boot from a Thunderbolt drive or need a dock device in the firmware setup.

8. Optional: if you do not use Thunderbolt networking between two computers, add `thunderbolt.xdomain=0` to the kernel command line. `usbguard-rs` does not control host-to-host links.

> **Caution:** Some systems cannot take PCIe access away from a connected device (`deauthorization=0` in `thunderbolt list`).
> There, blocking an already-authorized device takes effect only after it is unplugged, and a temporary allow lasts until unplug.

> **Caution:** On systems that can take PCIe access away (`deauthorization=1`), the daemon deauthorizes connected devices that have no allow rule when it starts (`present_device_action = "apply_policy"`). If you boot from a Thunderbolt disk, add an allow rule for it before you enable the daemon, or set `present_device_action = "keep"` in `[thunderbolt]`.

## Niri Compositor Setup

`niri --session` binds to `graphical-session.target`, so `usbguard-tray.service` starts and stops with Niri automatically.
`usbguard-tray` detects `NIRI_SOCKET` and sets Wayland `app_id` to `org.usbguardrs.tray`.

Add the rule from `packaging/niri-usbguard-rs.kdl` to `~/.config/niri/config.kdl` so the popup floats instead of tiling:

```kdl
window-rule {
    match app-id=r#"^org\.usbguardrs\.tray$"#
    open-floating true
    default-column-width { fixed 520; }
    default-window-height { fixed 580; }
}
```

## Install on Arch Linux or derivatives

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

- `/usr/bin/usbguard-daemon` (built with `--features desktop`)
- `/usr/bin/usbguard-cli`
- `/usr/bin/usbguard-tray`
- `/usr/lib/systemd/system/usbguard-rs.service`
- `/usr/lib/systemd/system/usbguard-rs-desktop.service`
- `/usr/lib/systemd/user/usbguard-tray.service`
- `/usr/share/applications/usbguard-tray.desktop`
- `/usr/share/dbus-1/system.d/org.usbguardrs1.conf`
- `/usr/share/polkit-1/actions/org.usbguardrs1.policy`
- `/usr/share/doc/usbguard-rs/niri-usbguard-rs.kdl`
- `/etc/usbguard-rs/policy.toml`
