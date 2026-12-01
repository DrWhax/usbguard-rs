# Design: Thunderbolt / USB4 Device Authorization

Status: all six phases implemented. Open: the hardware checks under "Facts to Verify".

## Goal

`usbguard-rs` takes over Thunderbolt and USB4 device authorization from `boltd`.
A Thunderbolt device gets PCIe tunnels only when the policy, a temporary override or a permanent approval allows it.
In `secure` mode, the daemon verifies the device with the kernel's key challenge, not only its self-reported UUID.

Decisions already made:

| Topic | Decision |
| --- | --- |
| Security levels | `user` and `secure`. |
| `boltd` | `usbguard-rs` replaces it. The daemon does not enforce Thunderbolt policy while `boltd` is active. |
| Approval | Policy rules, plus the same temporary-allow and allow-permanently flow that USB devices have (tray, D-Bus, Varlink, CLI). |

## Background: Kernel Interface

Source: `Documentation/admin-guide/thunderbolt.rst` and `drivers/thunderbolt/`.

### Domains

Each Thunderbolt or USB4 host controller is a domain: `/sys/bus/thunderbolt/devices/domainN`.

| Attribute | Meaning |
| --- | --- |
| `security` | `none`, `user`, `secure`, `dponly`, `usbonly` or `nopcie`. |
| `iommu_dma_protection` | `1` when the IOMMU is enabled and the firmware supports kernel DMA protection. |
| `deauthorization` | `1` when writing `0` to a device's `authorized` attribute tears down its PCIe tunnels. Usually only with the USB4 software connection manager. |
| `boot_acl` | Comma-separated UUIDs that the firmware authorizes at boot, before the OS runs. Firmware connection manager only. |

Only `user` and `secure` give the OS a decision.
With `none`, the firmware creates PCIe tunnels by itself.
With `dponly`, `usbonly` and `nopcie`, there are no PCIe tunnels to authorize.

### Devices

Devices are `/sys/bus/thunderbolt/devices/N-R` (domain `N`, route string `R`).
`N-0` is the host router and is never a target.

| Attribute | Meaning |
| --- | --- |
| `authorized` | `0` = no PCIe tunnels. Write `1` to authorize. Write `2` to authorize with a key challenge. |
| `key` | 32 bytes as 64 hex characters, mode `0600`. Exists only when the domain is `secure` and the device supports secure connect. |
| `unique_id` | UUID that the device reports. Attacker-controlled. |
| `vendor`, `device` | Numeric IDs (hex). Attacker-controlled. |
| `vendor_name`, `device_name` | Strings. Attacker-controlled. |
| `boot` | `1` when the firmware authorized the device at boot and it stayed connected. |
| `generation` | Thunderbolt generation (1–4). |

### Secure-Mode Flow

1. Enrollment: write a new random key to `key`, then write `1` to `authorized`. The device stores the key in its NVM and gets PCIe tunnels.
2. Later connections: write the stored key to `key`, then write `2` to `authorized`. The kernel sends a challenge. The device must answer with an HMAC of the key. If the answer is wrong, the write fails and no tunnels are created.
3. Writing `1` with an empty `key` authorizes the device without a key.

A device with a cloned UUID cannot pass step 2 without the key.
This is real authentication, which USB does not have.

## Threat Model

This feature protects against:

- PCIe devices that the user has not approved. These devices expose PCIe drivers (NVMe, NIC, GPU) that mostly trust hardware. Without the IOMMU, they can also do arbitrary DMA.
- In `secure` mode: a device that copies the UUID and IDs of an approved device.

This feature does not protect against:

- Devices in the firmware `boot_acl`. The firmware authorizes them by UUID only, without a key challenge, before the daemon starts.
- DMA from authorized devices. The IOMMU (`intel_iommu=on`, `iommu.strict=1`, kernel DMA protection) handles this.
- Security level `none`. The daemon cannot change the level. It reports it.
- Attacks that rewrite the host controller's firmware (Thunderspy class).
- XDomain host-to-host links (`thunderbolt-net`). Out of scope. Document `thunderbolt.xdomain=0` for users who do not need them.
- DisplayPort and USB traffic. USB devices behind a dock appear on the USB bus. The existing USB policy and `usbcore.authorized_default=0` handle them.

## Interaction with USB Enforcement

- Thunderbolt 3 docks usually have their own xHCI controller. It appears only after the PCIe tunnel is authorized. Then the existing controller and device path handles it.
- USB4 and Thunderbolt 4 docks usually tunnel USB3 to the host's own xHCI. Thunderbolt authorization might not gate this traffic (see "Facts to Verify"). The USB policy stays the only gate for USB devices.

Thunderbolt authorization and USB authorization are independent layers.
Neither one replaces the other.

## Policy Format

The change is additive. `version = 1` stays.
Older daemons reject files that use the new sections, because the parser rejects unknown sections.

```toml
version = 1

[thunderbolt]
enforce = "auto"                 # "auto" | "off"
implicit_action = "block"        # "block" only
present_device_action = "apply_policy"   # "apply_policy" | "keep"
boot_acl = "keep"                # "keep" | "clear" | "sync"

[[thunderbolt_rules]]
id = "allow-desk-dock"
action = "allow"                 # "allow" | "block"
unique_id = "d4030000-0080-7708-2297-b11c0a20b021"
vendor_id = "0108"
device_id = "2031"
# device_name = "TB4 Dock"
# vendor_name = "Example Corp"
key = "required"                 # "required" | "none"
```

### `[thunderbolt]` Section

Only the first file in a drop-in directory may contain it, the same as `[defaults]`.

| Key | Values | Default | Meaning |
| --- | --- | --- | --- |
| `enforce` | `"auto"`, `"off"` | `"auto"` | `"auto"` enforces on every domain with security level `user` or `secure`, and reports the other levels. `"off"` ignores Thunderbolt completely. |
| `implicit_action` | `"block"` | `"block"` | Action for devices that match no rule. There is no `reject`: Thunderbolt devices cannot be removed through sysfs. |
| `present_device_action` | `"apply_policy"`, `"keep"` | `"apply_policy"` | Action for devices that are already authorized when the daemon starts. Deauthorization works only if the domain has `deauthorization=1`. Otherwise the daemon writes an audit record. |
| `boot_acl` | `"keep"`, `"clear"`, `"sync"` | `"keep"` | `"keep"` never writes the firmware list. `"clear"` empties it at startup. `"sync"` writes the UUIDs of `allow` rules that pin a `unique_id`, up to the firmware's slot count. Listed devices get PCIe tunnels at boot by UUID only, without a key challenge. With `"keep"`, the daemon and `usbguard-cli validate` warn and list the UUIDs when the list is not empty. Ignored on domains without `boot_acl`. |

### `[[thunderbolt_rules]]` Array

Rules are checked top to bottom. The first match wins, the same as `[[rules]]`.
Rule `id` values are unique across `[[rules]]` and `[[thunderbolt_rules]]`.

| Key | Type | Meaning |
| --- | --- | --- |
| `id` | String | Required. |
| `action` | String | Required. `"allow"` or `"block"`. |
| `unique_id` | UUID string | Exact match on `unique_id`. Lowercase. |
| `vendor_id`, `device_id` | 4 hex digits | Exact match. |
| `vendor_name`, `device_name` | String | Exact match. |
| `key` | String | `secure` domains only. `"required"` (default): allow only with a stored key that passes the challenge. `"none"`: authorize with `1` and no key. Policy rules never enroll keys. Enrollment happens only through an interactive approval (tray, CLI, D-Bus or Varlink). |

Validation:

- An `allow` rule must set `unique_id`. A rule that matches only vendor and device IDs would allow every device of that model. `usbguard-cli validate --strict` rejects it, and plain `validate` warns.
- `key = "none"` on a `secure` domain gets a warning.

## Device Identity and Hash

A Thunderbolt device hash uses the existing length-prefixed SHA-256 scheme with its own domain prefix (`usbguard-rs:thunderbolt-device:v1`).
The input fields are `vendor`, `device`, `vendor_name`, `device_name` and `unique_id`. A missing `vendor` or `device` attribute (the kernel hides them when they are zero) is encoded differently from the value `0`. Route, domain and authorization state are not part of the hash, so a device keeps its hash on another port.
Because of the separate prefix, a Thunderbolt hash can never equal a USB hash.

Temporary overrides and the tray use this hash, the same as for USB.
The `unique_id` is the policy identity. In `secure` mode, the stored key is the proof.

## Key Store

Implemented in `crates/usbguard-sysfs/src/tb_keys.rs` (`ThunderboltKeyStore` trait, `FileKeyStore`, `DisabledKeyStore`; `MemoryKeyStore` in the mock module).

- Path: `<state_dir>/thunderbolt/keys/<unique_id>.key`. The daemon's `--state-dir` defaults to `/var/lib/usbguard-rs`; the systemd units create it with `StateDirectory=usbguard-rs` and `StateDirectoryMode=0700`.
- The key directory is created with mode `0700`. Loading and storing refuse a directory that is a symlink, is accessible by group or others, or (outside tests) is not owned by root. Key files must be owner-only (`0600`/`0400`), regular, root-owned, and are opened with `O_NOFOLLOW | O_CLOEXEC` and checked with `fstat`.
- Contents: 64 lowercase hex characters and a newline. A corrupt file is an error, and the device stays blocked.
- Generation: 32 bytes from `/dev/urandom`, which must be a character device. This avoids new FFI; `DevicePolicy=closed` and `PrivateDevices=yes` still allow `/dev/urandom`.
- Writes use the policy writer: temporary file `0600` plus `sync_all()` plus atomic rename plus directory sync.
- `unique_id` is validated as a UUID before it becomes part of a path.
- `ThunderboltKey` has a redacted `Debug` and clears its bytes on drop (best effort).
- Enrollment stores the new key before writing it to the device. If the device write fails, the previous key is restored (or the new one deleted when there was none).
- Keys never appear in audit records or logs (tested). The mock backend logs key writes as `<key>`.
- Until the daemon configures a store, `DisabledKeyStore` holds no keys and refuses enrollment.
- `usbguard-cli thunderbolt forget <unique_id> [--state-dir P]` deletes a key file directly. The daemon reads keys at challenge time and caches nothing, so this needs no daemon call. The device stays blocked until it is enrolled again. `usbguard-cli thunderbolt list` shows `stored_key=yes|no|unknown` (unknown without permission to read the directory).

### Challenge and Enrollment in the Reconciler

- `allow` + `key = "required"` + `secure` domain + device not authorized: no key attribute or no stored key → `key_missing`. Stored key → write `key`, then `authorized = 2`. `EKEYREJECTED` → `challenge_failed`; other errors are errors.
- A failed challenge is remembered for that device (path and hash) until it disappears. Later passes report `challenge_failed` without writing. There is no fallback to `authorized = 1` and no automatic re-enrollment.
- `Reconciler::enroll_thunderbolt(actor, hash)` is the only enrollment path. It requires an enforced `secure` domain, a device that is not authorized and supports secure connect, an authorized parent, and a policy decision of `allow` with `key = "required"`. It audits `thunderbolt_key_enrolled` with the actor, clears a remembered challenge failure, and runs a Thunderbolt pass (outcome `key_enrolled`). Users reach it through `AllowThunderboltPermanently` (D-Bus, Varlink, `ctl tb-allow-permanent`, the tray).

## Reconciliation

Thunderbolt uses the same level-triggered model as USB.
The source of truth is `/sys/bus/thunderbolt/devices`. Netlink events only wake the daemon up.

### Uevents

`recv_verified_uevent_bounded()` also accepts:

- `SUBSYSTEM=thunderbolt`, `DEVTYPE=thunderbolt_device`: reconcile Thunderbolt devices.
- `SUBSYSTEM=thunderbolt`, `DEVTYPE=thunderbolt_domain`: read the domains again, then reconcile.

On `ENOBUFS`, the daemon reconciles both USB and Thunderbolt.
`change` events also trigger a pass, so the daemon notices authorization by another writer.

### Pass

1. Read every domain. Skip domains that are not `user` or `secure`, and write one audit record per domain and level change.
2. Read every device except host routers.
3. Sort parents before children (route-string depth). The kernel requires an authorized parent before a child can be authorized.
4. Decide: active temporary override first, then `[[thunderbolt_rules]]`, then `implicit_action`.
5. Enforce:

| Decision | Current state | Domain | Action |
| --- | --- | --- | --- |
| allow | `authorized=0` | `user` | Write `1`. |
| allow, `key="required"` | `authorized=0` | `secure` | Key stored: write key, write `2`. No key: stay blocked and audit `key_missing`. |
| allow, `key="none"` or temporary override | `authorized=0` | `secure` | Empty `key`, write `1`. |
| allow | `authorized=1/2` | any | Nothing. |
| block | `authorized=0` | any | Nothing. |
| block | `authorized=1/2` | `deauthorization=1` | Write `0`. |
| block | `authorized=1/2` | `deauthorization=0` | Cannot revoke. Audit `revoke_unsupported`. Mark the device "authorized until unplugged" in listings. |

6. A failed challenge is final for this connection. The daemon never falls back to `1` or to a new enrollment. It audits `challenge_failed`. The user can enroll again explicitly with the CLI or tray.
7. If an error occurs for one device, the daemon audits it and keeps that device in its current state. The pass continues with the remaining devices, the same as the USB pass.

### Temporary Overrides

- Phase 2: the Thunderbolt pass ignores temporary overrides. The existing USB override API (`SetTemporaryOverride`) accepts any hash and must not become a way to authorize PCIe devices under the USB Polkit action. A test checks this.
- Phase 4: Thunderbolt overrides get their own store and their own Polkit action.
- An `allow` override authorizes without a key and never enrolls.
- When an override expires on a domain without `deauthorization`, the tunnel stays up until unplug. The tray and the CLI show "until unplugged" for these devices, not a countdown.

## `boltd` Coexistence

Both daemons write the same `authorized` attributes. The daemon therefore refuses to enforce Thunderbolt policy while `boltd` is active.

- Detection on every Thunderbolt pass, cached for 2 seconds: a process whose `/proc/<pid>/comm` is `boltd` and whose real and effective UID (from `/proc/<pid>/status`) are 0. Processes of other users do not count (security review finding). The planned D-Bus owner check for `org.freedesktop.bolt` was not implemented: the `/proc` check works in both modes.
- When `boltd` is detected, the daemon writes a warning and an audit record, and treats Thunderbolt as `enforce = "off"`. USB enforcement continues.
- The installation guide tells users to run `systemctl mask --now bolt.service`. `boltd` is D-Bus activated, so masking it is required.
- `usbguard-cli validate` warns when `bolt.service` is not masked.
- No import of bolt's database (`/var/lib/boltd`) in the first version. `usbguard-cli generate-policy --thunderbolt` builds rules from the devices that are connected and authorized.

## Control Plane

Implemented in phase 4. New methods, so that existing clients and Polkit rules do not change:

| Interface | Method | Polkit action |
| --- | --- | --- |
| D-Bus (`ListThunderboltDevicesJson`), Varlink | `ListThunderboltDevices` | `org.usbguardrs1.Manager.ListDevices` (existing); Varlink read access |
| D-Bus, Varlink | `SetThunderboltOverride(hash, action, ttl_secs, reason)` | `org.usbguardrs1.Manager.SetThunderboltOverride`, `auth_admin`; Varlink modify access |
| D-Bus, Varlink | `AllowThunderboltPermanently(hash)` | `org.usbguardrs1.Manager.AllowThunderboltPermanently`, `auth_admin`; Varlink modify access |

- The Polkit prompts name the device as Thunderbolt, with sanitized IDs and names, the start of its UUID, the domain and its security level, and say that it gets PCIe access.
- `SetThunderboltOverride`: `allow` or `block`, 1 to 86400 seconds, for an attached device only. It uses its own override store and audit record (`thunderbolt_override_set`). An `allow` override authorizes without a key and never enrolls. The USB `SetTemporaryOverride` now refuses Thunderbolt hashes.
- `AllowThunderboltPermanently` replaces the planned `key_mode` parameter with a fixed choice: `key = "required"`, or `key = "none"` when the device is on a `secure` domain but has no secure-connect support. It writes a rule pinned to `unique_id`, `vendor_id` and `device_id` (id `allow-gui-tb-<first UUID group>`) into `90-gui-allowed.toml` or the single policy file, unless a rule already allows the device. It clears any temporary override for the device, reloads, runs a pass, and on an enforced `secure` domain enrolls a key when none is stored. Calling it again after `thunderbolt forget` therefore re-enrolls without adding a rule.
- `ListThunderboltDevices` returns every device on every domain: hash, path, domain, security level, `enforced` and `not_enforced_reason`, `unique_id`, IDs, names, generation, `authorized` (0/1/2), `boot`, `key_supported`, `key_stored`, `revocable`, the current decision (action, key mode, source), an active override with seconds left, and `challenge_failed`. It never contains key material (tested).
- No separate `ThunderboltDeviceChanged` signal: Thunderbolt uevents already emit the existing `DeviceChanged` signal, and the tray polls.

### CLI

```text
usbguard-cli thunderbolt list [--sysfs-root P] [--state-dir P]
usbguard-cli thunderbolt forget <unique_id> [--state-dir P]
usbguard-cli ctl --socket P tb-list
usbguard-cli ctl --socket P tb-override <hash> <allow|block> <ttl_secs> [reason]
usbguard-cli ctl --socket P tb-allow-permanent <hash>
usbguard-cli generate-policy --thunderbolt
usbguard-cli validate         # Thunderbolt host and rule warnings
```

The planned `thunderbolt allow/block` subcommands became `ctl tb-*` commands, next to the existing USB `ctl` commands, because they need the daemon.
`generate-policy --thunderbolt` adds allow rules for devices that are authorized now; for devices on `secure` domains it prints a note to enroll them before they reconnect.

`validate` warnings:

- A domain has security level `none` (enforcement is impossible).
- `iommu_dma_protection` is `0`.
- `boot_acl` is not empty.
- `bolt.service` is not masked, or `boltd` is running.
- An `allow` rule has no `unique_id`, or uses `key = "none"`.

### Tray

- A "Thunderbolt / USB4 (PCIe access)" section at the top of the Devices tab, with badges `ALLOWED`, `BLOCKED` or `NOT ENFORCED` (with the reason and no buttons).
- Blocked device: `Allow 1h`, or `Allow until unplugged` (5-minute override) when the domain cannot deauthorize; and `Allow Permanently`, labelled `+ enroll key` on a `secure` domain without a stored key.
- Allowed device that can be revoked: `Block 1h`.
- Notes for a failed key check, the key state on `secure` domains, an active override, and "authorized until unplugged" when the policy blocks a device the domain cannot revoke.
- The menubar menu lists blocked Thunderbolt devices with the same two actions, and the icon and counts include them.
- Desktop notifications for newly blocked Thunderbolt devices (D-Bus mode).

## Audit Records

Implemented in phase 2 as three `AuditEventKind` variants. The outcome of a pass is a field, not a separate event kind, so that one record type covers every device decision.

| Kind (`type` in JSON) | Fields |
| --- | --- |
| `ThunderboltEvaluated` (`thunderbolt_evaluated`) | path, `unique_id`, device ID (`vvvv:dddd`, `----` when missing), vendor and device names, hash, action, decision source, outcome |
| `ThunderboltError` (`thunderbolt_error`) | path, error |
| `ThunderboltDomainState` (`thunderbolt_domain_state`) | domain, security level, `iommu_dma_protection`, `deauthorization`, `boot_acl` entry count (`null` without a boot ACL), `enforced`, `not_enforced_reason` |

Outcomes: `authorized`, `already_authorized`, `authorized_without_key`, `blocked`, `deauthorized`, `revoke_unsupported`, `key_missing`, `parent_not_authorized`, `kept_present`, `key_verified`, `challenge_failed`, `key_enrolled`. Phase 3 also added the `ThunderboltKeyEnrolled` (`thunderbolt_key_enrolled`) record: path, `unique_id`, hash, and the actor who enrolled.

Not-enforced reasons: `enforce = "off"` in the policy, `boltd` running, or the security level (`none`, `dponly`, `usbonly`, `nopcie`, unknown).

The daemon keeps the last record per domain and device path, and writes a new record only when it changes. `authorized` followed by `already_authorized` (and `deauthorized` followed by `blocked`) count as no change. Without this, every `change` uevent that follows the daemon's own write would add a record for every device.

With `hide_pii`, the daemon redacts `unique_id` and the hash, the same as USB serial numbers and hashes. Names are kept, as for USB.

## Code Changes

| Crate | Change |
| --- | --- |
| `usbguard-core` | New `thunderbolt` module: `SecurityLevel`, `ThunderboltDomain`, `ThunderboltDevice`, raw-attribute parsing and validation, hash. Policy types `ThunderboltDefaults`, `ThunderboltRule`, matching. TOML parser for the new sections. New audit variants. Varlink codec for the new methods. |
| `usbguard-sysfs` | New `ThunderboltBackend` trait: `list_domains`, `list_devices`, `read_device`, `authorize(path, mode)`, `deauthorize`, `write_boot_acl`. Linux implementation and mock implementation. Key store and `getrandom`. Uevent filter change. `boltd` detection through `/proc`. |
| `usbguard-daemon` | `Reconciler<B: SysFsBackend + ThunderboltBackend>` gains a Thunderbolt pass. Overrides, permanent rules, D-Bus and Varlink methods, startup checks. |
| `usbguard-cli` | `thunderbolt` subcommands, `generate-policy --thunderbolt`, `validate` warnings. |
| `usbguard-tray` | Thunderbolt section. |
| `packaging` | `ReadWritePaths` gains `/sys/bus/thunderbolt` (device writes resolve under `/sys/devices`, which is already listed). `StateDirectory=usbguard-rs` and `StateDirectoryMode=0700` for the key store. New Polkit actions. |
| `fuzz` | Thunderbolt attribute parsing and `[[thunderbolt_rules]]` TOML. |
| `docs` | `policy.md`, `security.md`, `installation.md` (firmware security level, masking `bolt.service`, `thunderbolt.xdomain=0`), `operations.md`, `architecture.md`. |

Constraints that stay in place: no unsafe code outside the isolated FFI in `usbguard-sysfs`, and no new external crates in `usbguard-core`.

## Phases

Each phase ends with tests passing and can be merged on its own.

1. **Read-only.** Core types and parsing, sysfs reads, `usbguard-cli thunderbolt list`, `validate` warnings, startup domain report. No writes. **Done** (`usbguard-core/src/thunderbolt.rs`, `usbguard-sysfs/src/thunderbolt.rs`, `ThunderboltBackend` trait with Linux and mock implementations). The `validate` warnings about Thunderbolt rules come with phase 2, together with the rules.
2. **`user` enforcement.** Policy sections, reconciler pass, uevents, audit, `boltd` detection, systemd changes. **Done.** On `secure` domains, `key = "none"` rules work; `key = "required"` rules leave the device blocked with outcome `key_missing` until phase 3. No systemd change was needed: writes resolve under `/sys/devices`, which is already in `ReadWritePaths`. USB permanent-rule writes keep `[thunderbolt]` and `[[thunderbolt_rules]]` (they re-render the whole file or drop-in), with a test.
3. **`secure` mode.** Key store, enrollment, challenge, `forget`. **Done**; enrollment is reachable through phase 4's `AllowThunderboltPermanently`.
4. **Control plane.** D-Bus, Varlink, Polkit, CLI `allow`/`block`, `generate-policy --thunderbolt`, tray. **Done.**
5. **`boot_acl`.** `clear` and `sync`. **Done.** The daemon writes one entry per firmware slot (the kernel rejects other counts), only on enforced domains, and only when the set of UUIDs differs, so the firmware NVM is not rewritten on every pass. `sync` takes the UUIDs of `allow` rules in rule order (the first rule for a UUID decides) and records dropped UUIDs in `thunderbolt_boot_acl_written`. Host warnings about a non-empty ACL appear only with `keep`; `validate` warns about `sync`.
6. **Docs.** **Done**: installation guide (firmware level, IOMMU, masking `bolt.service`, enrollment, `boot_acl`, `thunderbolt.xdomain=0`), security model, architecture, policy reference, operations guide, README.

## Tests

Mock backend, no hardware needed:

- Host routers are never written.
- A child is never authorized before its parent.
- An unmatched device stays blocked. A matched device in `user` mode gets `1`.
- `secure` + `required` + no key: blocked, `ThunderboltKeyMissing`.
- Interactive enrollment in `secure` mode: the key is stored before `authorized=1`, and deleted when the sysfs write fails.
- No policy rule ever enrolls a key.
- A failed challenge never falls back to `1` and never enrolls again.
- Block on a domain without `deauthorization` writes nothing and audits `revoke_unsupported`.
- An active `boltd` disables Thunderbolt enforcement and leaves USB enforcement running.
- Domains with `none`, `dponly`, `usbonly` and `nopcie` are never written.
- Keys never appear in audit records or listings.
- Overrides with Thunderbolt hashes never match USB devices, and the reverse.
- Hostile attribute values: overlong names, non-UTF-8, bad UUIDs, `unique_id` with `/` or `..`.

Hardware tests (after the firmware is set to "User Authorization"):

- Dock connect and disconnect, approve from the tray, approve permanently, reboot, reconnect.
- Behaviour after suspend and resume.
- If the firmware offers "Secure Connect": enrollment, reconnection, and `forget` followed by reconnection (must stay blocked).

## Reference Hardware

Test machine (2026-11-30): Intel Tiger Lake-LP integrated Thunderbolt 4 (NHI `8086:9a1b`), kernel 7.3.6.

| Item | Value |
| --- | --- |
| `domain0/security` | `none` (firmware setting; must change to "User Authorization" before enforcement can be tested) |
| `domain0/iommu_dma_protection` | `1` |
| `domain0/deauthorization` | `0`: blocks cannot revoke a live tunnel, and temporary allows last until unplug |
| `domain0/boot_acl` | Not present. The code must handle a missing `boot_acl`. |
| `0-0` (host router) | `authorized=1`, no `vendor`, `device`, `*_name`, `boot` or `key` attributes |
| Connection manager | Very likely the firmware connection manager (security `none`, no deauthorization support) |
| `thunderbolt` module parameters | `xdomain=Y`, `start_icm=N`, `host_reset=Y` |
| `bolt.service` | Not installed |

## Facts to Verify Against Kernel Source or Hardware

These must be confirmed before or during phase 2:

1. Which `errno` a failed challenge returns from writing `2` to `authorized`.
2. Whether writing `authorized` or `key` needs a capability beyond file ownership. The service has `CapabilityBoundingSet=CAP_AUDIT_WRITE` today.
3. Whether the USB4 software connection manager creates USB3 and DisplayPort tunnels before PCIe authorization.
4. Whether the kernel sends a `change` uevent when `authorized` changes.
5. ~~That `thunderbolt.xdomain` is the right module parameter for turning off host-to-host links.~~ Confirmed: `/sys/module/thunderbolt/parameters/xdomain` exists on the reference machine.
6. Whether firmware-authorized `boot_acl` devices show `boot=1`, and whether they appear before `usbguard-rs` starts on a typical boot.
7. How Intel TB4 (firmware connection manager) and USB4 software connection manager systems differ in `deauthorization` support.
8. That writing `"\n"` to `key` clears a key the kernel holds (used for `key = "none"` on `secure` domains).
9. Whether writing `0` to `authorized` of a device that is already `0` is an error. The backend avoids it by reading `authorized` first.

## Decisions

1. `boot_acl` defaults to `"keep"`. `[thunderbolt] boot_acl = "clear"` or `"sync"` is an explicit configuration choice. The daemon writes a startup warning and `usbguard-cli validate` writes a warning that list the UUIDs whenever `boot_acl` is not empty and the setting is `"keep"`. The installation guide explains the trade-off and recommends `"clear"` for systems that do not boot from Thunderbolt devices.
2. Key enrollment happens only interactively. There is no `key = "enroll"` rule option.
3. Listings show devices on domains that are not enforced, marked "not enforced".
4. A device on a `secure` domain that is already authorized without a key (`authorized = 1`) while its rule says `key = "required"` counts as allowed. The daemon writes nothing and audits `authorized_without_key`. Reason: such a device was almost always authorized by the firmware (`boot_acl` or preboot), for example a Thunderbolt boot disk, and deauthorizing it could take away the root filesystem. The `boot_acl` warnings and `boot_acl = "clear"` address the remaining risk (a copied UUID in the boot ACL).

## Security Review (2026-12-01)

An independent review of `main..thunderbolt-authorization` (read-only, plus the author's own review) found no high-severity bypass. Findings and fixes:

| # | Severity | Finding | Fix |
| --- | --- | --- | --- |
| 1 | Medium | Any local user could switch off Thunderbolt enforcement by naming a process `boltd`. | Only root processes count; probe cached for 2 s. |
| 2 | Medium | A device that just failed its key check (a likely copy) was one click away from PCIe access through a temporary allow. | The daemon refuses allow overrides for it; the tray hides the buttons; the Polkit prompt warns. |
| 3 | Low/Medium | `boot_acl = "sync"` used simpler rules than the runtime decision, and put key-only devices in the ACL on `secure` domains. | Sync leaves out UUIDs an earlier `block` rule could match, and `key = "required"` rules on `secure` domains. |
| 4 | Low | With two attached devices of the same identity, an action could hit either. | Overrides, enrollment and permanent allows refuse an ambiguous hash. |
| 5 | Low | Polkit prompt text was built (before authorization) with a full listing and `/proc` scan under the lock. | Lightweight lookup for the prompt; probe cached. |
| 6 | Low | Bidi/zero-width characters in device names could fake prompt or tray text; notification bodies could carry markup. | Printable ASCII only in prompts, tray and notifications. |
| 7 | Low | Varlink modify access silently included PCIe approvals. | Separate `--allow-thunderbolt-uid/gid` ACL. |
| 8 | Low | Some identifiers were logged with `hide_pii`. | UUIDs redacted in Thunderbolt error records; `PermanentRuleAdded` hash redacted for Thunderbolt. Rule ids still contain the first UUID group. |
| 9 | Info | Key buffers were cleared, not overwritten. | Overwritten (best effort); docs say best effort. |
| 10 | Info | Challenge errors other than `EKEYREJECTED` were retried on every event. | Any challenge error is final for that connection. (`EKEYREJECTED = 129` is correct on every architecture the crate builds for.) |
| 11 | Info | Docs described a D-Bus `boltd` check that does not exist. | Docs corrected. |
| 12 | Info | `generate-policy --thunderbolt` could emit duplicate rule ids. | Ids de-duplicated; note for devices on unenforced domains. |

Also fixed from the author's review: firmware `boot_acl` is written at most once per target per run (no NVM rewrite loop if the firmware does not keep it), and the key store refuses a parent directory that others could write.

Decision: at startup, devices without an allow rule are deauthorized where supported, including firmware-authorized boot disks. This stays; the policy reference and installation guide tell users to add an allow rule for a Thunderbolt boot disk or to use `present_device_action = "keep"`.
