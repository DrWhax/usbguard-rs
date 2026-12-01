# Thunderbolt and USB4 Devices

This guide tells you how to set up Thunderbolt and USB4 control, and how to approve, block and remove devices.

> **Status: experimental.**
> The Thunderbolt functions have unit tests and end-to-end tests on a simulated sysfs tree.
> They are not yet tested on real hardware at security level `user` or `secure`.
> If you test them on real hardware, report the result.

## What usbguard-rs Controls

A Thunderbolt or USB4 device (a dock, an eGPU, an external NVMe enclosure) can get a PCIe connection to the computer.
A PCIe device can use drivers that trust the hardware, and it can use DMA.
`usbguard-rs` decides which Thunderbolt devices get PCIe access.

- `usbguard-rs` writes the `authorized` attribute of each device in `/sys/bus/thunderbolt/devices`.
- USB devices behind a dock are separate. The USB policy (`[[rules]]`) controls them.
- DisplayPort and host-to-host (XDomain) links are not controlled.

`usbguard-rs` replaces `boltd` for this function. Do not run both.

## Requirements

The firmware sets a security level for each Thunderbolt domain.
`usbguard-rs` can enforce a policy only at level `user` or `secure`.

| Level | Result |
| --- | --- |
| `none` | The firmware gives every device PCIe access. `usbguard-rs` cannot enforce a policy. It only reports the devices. |
| `user` | `usbguard-rs` authorizes devices by policy. The identity is the UUID that the device reports. A device can copy the UUID of an allowed device. |
| `secure` | Like `user`, plus a key check. A copy of an allowed device does not pass the key check. |
| `dponly`, `usbonly`, `nopcie` | There are no PCIe connections. There is nothing to enforce. |

Many laptops use level `none` and do not let you change it.
On these computers, the IOMMU is the only protection against Thunderbolt devices.
Make sure that `iommu_dma_protection` is `1` (see the next section).

## Set Up

1. Show the domains, the devices and the warnings:

   ```bash
   usbguard-cli thunderbolt list
   ```

   Example output:

   ```text
   domain0: security=user (enforceable) iommu_dma_protection=1 deauthorization=1 boot_acl=0/16 used
     0-1 authorized=0 boot=0 gen=4 id=0108:2031 vendor="Example Corp" device="TB4 Dock" unique_id=d4030000-... key=no stored_key=no hash=sha256:...
   ```

2. If the security level is `none`, open the firmware setup.
   Look for Thunderbolt security and set "User Authorization" (or "Secure Connect").
   If the firmware does not show this setting, you cannot change the level. Continue with step 3 only.

3. Make sure that `iommu_dma_protection=1`.
   If it is `0`, add `intel_iommu=on` (Intel) or `amd_iommu=on` (AMD) to the kernel command line.
   Also enable "Kernel DMA Protection" in the firmware setup, if it is available.
   `iommu.strict=1` on the kernel command line gives stricter DMA protection.

4. Stop `boltd`. The daemon does not enforce Thunderbolt policy while a root process named `boltd` runs.
   D-Bus can start `boltd` again, so mask the service:

   ```bash
   sudo systemctl mask --now bolt.service
   ```

5. Approve your devices. Use one of the procedures in [Approve a Device](#approve-a-device).

6. Optional: decide what to do with the firmware boot ACL. See [Firmware Boot ACL](#firmware-boot-acl).

7. Optional: if you do not connect two computers with Thunderbolt, add `thunderbolt.xdomain=0` to the kernel command line.

> **Caution:** If you boot from a Thunderbolt disk, approve it permanently before you enable the daemon.
> Otherwise, on computers that can take PCIe access away (`deauthorization=1`), the daemon disconnects the disk at startup.
> As an alternative, set `present_device_action = "keep"` in `[thunderbolt]`.

## Approve a Device

There are three procedures. All of them work only on domains that the daemon enforces.

### With the Tray

1. Connect the device.
2. Open the `usbguard-rs` window from the menubar icon.
3. Find the device in the section "Thunderbolt / USB4 (PCIe access)" at the top of the Devices tab.
4. Click one of these buttons:
   - `Allow 1h`: gives PCIe access for one hour. Nothing is saved.
     If the computer cannot take PCIe access away (`deauthorization=0`), the button is `Allow until unplugged`.
   - `Allow Permanently`: adds a rule to the policy. On a `secure` domain, the button is `Allow Permanently + enroll key`. It also stores a key in the device.
5. Enter the administrator password in the Polkit prompt.
   Make sure that the prompt shows the device that you expect (vendor and device ID, name, start of the UUID).

You can also right-click the menubar icon. The menu shows `Blocked Thunderbolt: <name>` with the same two actions.

### With the Command Line

The command-line procedure uses the Varlink socket of the daemon.
The desktop service does not open a Varlink socket by default.
To open it, add the `--varlink` option to the service:

```bash
sudo systemctl edit usbguard-rs-desktop.service
```

```ini
[Service]
ExecStart=
ExecStart=/usr/bin/usbguard-daemon --desktop --policy /etc/usbguard-rs/policy.d --varlink /run/usbguard-rs/control.sock
```

```bash
sudo systemctl restart usbguard-rs-desktop.service
```

Root can always use the socket. To let another user approve Thunderbolt devices, also add `--allow-read-uid <UID>` and `--allow-thunderbolt-uid <UID>`.
`--allow-modify-uid` does not include Thunderbolt approvals.

1. List the Thunderbolt devices and find the `hash` of the device:

   ```bash
   sudo usbguard-cli ctl --socket /run/usbguard-rs/control.sock tb-list
   ```

2. Approve the device temporarily (TTL in seconds, 1 to 86400):

   ```bash
   sudo usbguard-cli ctl --socket /run/usbguard-rs/control.sock tb-override sha256:<hash> allow 3600 "desk dock"
   ```

   Or approve it permanently:

   ```bash
   sudo usbguard-cli ctl --socket /run/usbguard-rs/control.sock tb-allow-permanent sha256:<hash>
   ```

### With a Policy Rule

Add a rule to the policy, then reload the policy.
Get `unique_id`, `vendor_id` and `device_id` from `usbguard-cli thunderbolt list`.

```toml
[[thunderbolt_rules]]
id = "allow-desk-dock"
action = "allow"
unique_id = "d4030000-0080-7708-2297-b11c0a20b021"
vendor_id = "0108"
device_id = "2031"
```

```bash
sudo usbguard-cli validate /etc/usbguard-rs/policy.d --strict-perms
sudo systemctl reload usbguard-rs-desktop.service
```

To create rules for all Thunderbolt devices that are authorized now:

```bash
sudo usbguard-cli generate-policy --thunderbolt --output /tmp/generated.toml
```

Copy only the `[[thunderbolt_rules]]` entries that you need into your policy.
On a `secure` domain, a policy rule does not store a key. Enroll the key with the tray or with `tb-allow-permanent` (see [Keys](#keys-security-level-secure)).

See [Policy Reference](policy.md#thunderbolt-and-usb4-devices) for all keys.

## Temporary and Permanent Approvals

| | Temporary (`Allow 1h`, `tb-override`) | Permanent (`Allow Permanently`, `tb-allow-permanent`) |
| --- | --- | --- |
| Saved | No. In memory only. | Yes. A `[[thunderbolt_rules]]` entry in `policy.d/90-gui-allowed.toml` (or in `policy.toml`). |
| Identity | The device hash. | `unique_id`, `vendor_id` and `device_id`. |
| Key check (`secure`) | No. | Yes. A key is enrolled if the device supports it. |
| End | After the TTL. If the computer cannot take PCIe access away, at unplug. | When you remove the rule. |
| Polkit action | `org.usbguardrs1.Manager.SetThunderboltOverride` | `org.usbguardrs1.Manager.AllowThunderboltPermanently` |

- A permanent approval removes a temporary allow or block for the same device.
- If a rule already allows the device, a permanent approval adds no rule. On a `secure` domain, it enrolls a key if no key is stored.
- If two connected devices report the same identity, the daemon refuses all approvals for that identity. Disconnect all but one. One of them can be a copy.

## Keys (Security Level `secure`)

At level `secure`, a rule with `key = "required"` (the default) authorizes a device only after a key check.

- **Enroll.** Use `Allow Permanently + enroll key` in the tray, or `tb-allow-permanent`. The device must be connected and not authorized.
  The daemon makes a random 32-byte key, stores it in `/var/lib/usbguard-rs/thunderbolt/keys/<unique_id>.key`, and writes it into the device.
- **Next connection.** The daemon writes the stored key. The kernel sends a challenge to the device. If the answer is correct, the device gets PCIe access.
- **Failed key check.** The device stays blocked until you disconnect it. The tray shows "Key check failed". The daemon refuses a temporary allow for this device, because it can be a copy of the enrolled device.
- **No stored key.** The device stays blocked (`key_missing`) until you enroll it. Policy rules never enroll keys.
- **Replace a key.** Delete the stored key, then enroll the device again:

  ```bash
  sudo usbguard-cli thunderbolt forget <unique_id>
  ```

- **Device without key support.** `Allow Permanently` writes a rule with `key = "none"`. This device is authorized without a key check.

## Block or Remove a Device

- **Block temporarily.** Click `Block 1h` in the tray (shown only if the computer can take PCIe access away), or:

  ```bash
  sudo usbguard-cli ctl --socket /run/usbguard-rs/control.sock tb-override sha256:<hash> block 3600
  ```

- **Remove a permanent approval.** Delete the `[[thunderbolt_rules]]` entry from the policy file (for example `/etc/usbguard-rs/policy.d/90-gui-allowed.toml`), then reload:

  ```bash
  sudo systemctl reload usbguard-rs-desktop.service
  ```

  On a `secure` domain, also delete the key with `usbguard-cli thunderbolt forget <unique_id>`.

> **Note:** Blocking a device that is connected and authorized works only if the domain shows `deauthorization=1`.
> Otherwise the device keeps PCIe access until you disconnect it. The audit log records `revoke_unsupported`, and the tray shows "authorized until unplugged".

## Firmware Boot ACL

Some firmware keeps a boot ACL: a list of device UUIDs that the firmware authorizes at power-on, before Linux starts.
These devices do not get a key check.
`usbguard-cli thunderbolt list` shows `boot_acl=<used>/<slots> used`, or `boot_acl=n/a` if the firmware has no boot ACL.

Set `boot_acl` in the `[thunderbolt]` section of the policy:

| Value | Result |
| --- | --- |
| `"keep"` (default) | The daemon does not change the boot ACL. The daemon and `validate` give a warning if it is not empty. |
| `"clear"` | The daemon empties the boot ACL. Use this value if you do not boot from a Thunderbolt device. |
| `"sync"` | The daemon writes the UUIDs of your `allow` rules. On a `secure` domain, it writes only rules with `key = "none"`. |

## Check Status and Logs

- Domains, devices, stored keys and warnings: `usbguard-cli thunderbolt list`
- Devices with the policy decision, overrides and key state: `sudo usbguard-cli ctl --socket /run/usbguard-rs/control.sock tb-list`
- Audit records:

  ```bash
  sudo journalctl -t usbguard-rs USBGUARD_EVENT=thunderbolt_evaluated
  sudo journalctl -t usbguard-rs USBGUARD_EVENT=thunderbolt_domain_state
  ```

The daemon writes a `thunderbolt_evaluated` record when the result for a device changes. The `outcome` field shows the result:

| Outcome | Meaning |
| --- | --- |
| `authorized` | The daemon gave the device PCIe access. |
| `key_verified` | The device passed the key check and got PCIe access. |
| `key_enrolled` | A key was enrolled. The device has PCIe access. |
| `already_authorized` | The device is allowed and already has PCIe access. |
| `authorized_without_key` | A `secure` device has PCIe access without a key check (usually from the firmware at boot). It stays allowed. |
| `kept_present` | The device had PCIe access at startup and `present_device_action = "keep"`. |
| `blocked` | The device has no PCIe access. |
| `deauthorized` | The daemon took PCIe access away. |
| `revoke_unsupported` | The policy blocks the device, but the computer cannot take PCIe access away. It keeps access until you disconnect it. |
| `parent_not_authorized` | The device is allowed, but the device before it in the chain is not. |
| `key_missing` | The device is allowed with a key, but no key is stored, or the device has no key support. |
| `challenge_failed` | The device failed the key check. |

Other Thunderbolt records: `thunderbolt_override_set`, `thunderbolt_key_enrolled`, `thunderbolt_boot_acl_written`, `thunderbolt_error`.

## Troubleshooting

| Problem | Cause | Action |
| --- | --- | --- |
| The tray shows `NOT ENFORCED` with "the firmware authorizes every device". | The security level is `none`. | Set "User Authorization" in the firmware setup, if available. Otherwise the IOMMU is the only protection. |
| `NOT ENFORCED` with "boltd is running". | `boltd` runs. | `sudo systemctl mask --now bolt.service` |
| `NOT ENFORCED` with `enforce = "off"`. | The policy turns Thunderbolt control off. | Remove `enforce = "off"` from `[thunderbolt]`. |
| A dock is approved, but its USB devices do not work. | The USB policy controls USB devices behind the dock. | Approve the USB devices (USB section of the tray, or `[[rules]]`). |
| A device behind a dock stays blocked (`parent_not_authorized`). | The dock is not authorized. | Approve the dock first. |
| `key_missing` on a `secure` domain. | No key is stored for the device. | `Allow Permanently + enroll key`, or `tb-allow-permanent`. |
| `challenge_failed` for your own device. | The stored key and the key in the device are different (for example, after a key was enrolled on another computer). | Disconnect the device. `sudo usbguard-cli thunderbolt forget <unique_id>`. Connect it again and enroll it. |
| A blocked device keeps PCIe access (`revoke_unsupported`). | The computer cannot take PCIe access away (`deauthorization=0`). | Disconnect the device. |
| "N attached Thunderbolt devices report the same identity". | Two connected devices have the same identity. One can be a copy. | Disconnect all but one. |
| `tb-override` gives "thunderbolt modify access denied". | Your user is not in the Varlink Thunderbolt ACL. | Use `sudo`, or add `--allow-thunderbolt-uid <UID>` to the daemon. |
