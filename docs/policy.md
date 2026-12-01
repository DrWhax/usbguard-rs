# Policy Reference

`usbguard-rs` uses a strict version 1 TOML policy format.
It does not read legacy USBGuard `rules.conf` files.

## File Security Rules

The daemon rejects unsafe policy files before it parses them.
Every policy file and policy directory must follow these rules:

- Regular file only. The daemon opens files with `O_NOFOLLOW | O_CLOEXEC` and rejects symlinks.
- Owned by `root` (UID `0`).
- File mode `0600` or `0400`. The daemon rejects group-readable, group-writable, world-readable, and world-writable files.
- Parent directory is not group-writable or world-writable.
- File size is 1 MiB or less.
- Rule count is 4,096 or less.

## Policy Directories (Drop-Ins)

You can pass a directory to `--policy`.
The daemon loads all `.toml` files in that directory in ASCII lexical order.

- Only the first file may contain a `[defaults]` or `[thunderbolt]` section.
- All files must have `version = 1`.
- Rule `id` values must be unique across all merged files, and across `[[rules]]` and `[[thunderbolt_rules]]`.

## Top-Level Structure

Every policy file starts with the schema version:

```toml
version = 1
```

The parser rejects unknown sections, unknown keys, duplicate keys, and duplicate rule IDs.

## The `[defaults]` Section

The `[defaults]` section sets system-wide fallback behavior.

| Key | Allowed Values | Default | Meaning |
| --- | --- | --- | --- |
| `controller_authorized_default` | `"none"`, `"internal"`, `"keep"` | `"none"` | Value written to controller `authorized_default`. `"internal"` falls back to `"none"` if the kernel rejects `2`. `"keep"` keeps the kernel default, so new devices get drivers before the daemon checks them. `usbguard-cli validate` warns about `"keep"`. |
| `interface_authorized_default` | `"none"`, `"all"` | `"none"` | Value written to controller `interface_authorized_default` when the kernel exposes it. With `"all"`, the kernel binds drivers on every interface the moment a device is authorized, before per-interface restrictions apply. The daemon therefore forces `"none"` whenever any rule uses `allow_interfaces`. |
| `implicit_action` | `"block"`, `"reject"` | `"block"` | Action for devices that match no rule. `"allow"` is forbidden. |
| `present_device_action` | `"apply_policy"`, `"keep"`, `"block"`, `"reject"` | `"apply_policy"` | Action for devices already present when the daemon starts. |
| `present_controller_action` | `"keep"`, `"block"`, `"reject"`, `"apply_policy"` | `"keep"` | Action for USB host controllers present when the daemon starts. |

## The `[[rules]]` Array

The daemon checks rules from top to bottom.
The first matching rule sets the action.

### Required Keys

| Key | Type | Values |
| --- | --- | --- |
| `id` | String | Unique non-empty rule name. |
| `action` | String | `"allow"`, `"block"`, or `"reject"`. |

- `allow`: Authorize the device (`authorized = 1`).
- `block`: Keep the device deauthorized (`authorized = 0`).
- `reject`: Remove the device from the kernel (`remove = 1`).

### Match Criteria Keys

All specified criteria in a rule must match the device.

| Key | Format | Description |
| --- | --- | --- |
| `vendor_id` | 4 hex digits | Matches the USB vendor ID (for example, `"1050"`). |
| `product_id` | 4 hex digits | Matches the USB product ID. Requires `vendor_id`. |
| `name` | String | Exact match against the sysfs `product` string. |
| `serial` | String | Exact match against the sysfs `serial` string. |
| `hash` | `"sha256:<64 hex>"` | Matches the domain-separated device fingerprint. A copy of the device with the same descriptors, strings and serial number has the same hash. The hash does not include the HID report descriptor. |
| `parent_hash` | `"sha256:<64 hex>"` | Matches the hash of the parent USB port or device. |
| `via_port` | String | Exact match against the USB port path (for example, `"1-2"`). |
| `connect_type` | `"hotplug"`, `"hardwired"`, `"not_used"`, `"unknown"` | Matches sysfs `port/connect_type`. |
| `interfaces` | Inline table | Matches the USB interface classes of the device. |
| `allow_interfaces` | Array of patterns | Authorizes only matching interfaces on an `"allow"` rule. |

## Interface Matching

An interface pattern has the form `CC:SS:PP`.
Each field is two hex digits or `*` for a wildcard.
Valid wildcard forms are `CC:*:*`, `CC:SS:*`, and `CC:SS:PP`.
You cannot use `*` in the class field.

The `interfaces` table requires `mode` and a non-empty `patterns` array:

```toml
interfaces = { mode = "exact", patterns = ["03:01:01", "0b:00:00"] }
```

The parser supports three modes:

- `"exact"`: The device must have the same number of interfaces as `patterns`.
  The daemon computes a 1-to-1 bipartite match between interfaces and patterns.
  An attacker cannot add duplicate interfaces or extra interfaces to bypass an `exact` rule.
- `"subset"`: The device must have at least one interface.
  Every interface on the device must match at least one pattern in `patterns`.
- `"contains_any"`: At least one interface on the device must match at least one pattern in `patterns`.
  Use this mode for `block` or `reject` rules.

## Per-Interface Authorization (`allow_interfaces`)

You can add `allow_interfaces` to an `"allow"` rule to authorize only specific interfaces of a composite device.

Example: allow a YubiKey smartcard interface (`0b:00:00`) while keeping its HID keyboard interface (`03:01:01`) blocked.

```toml
[[rules]]
id = "allow-work-yubikey-ccid-only"
action = "allow"
vendor_id = "1050"
product_id = "0407"
serial = "12345678"
interfaces = { mode = "exact", patterns = ["03:01:01", "0b:00:00"] }
allow_interfaces = ["0b:00:00"]
```

When the device matches:

1. The daemon writes `1` to `<device>/authorized`.
2. The daemon writes `1` to each matching interface `<device>:<cfg>.<iface>/authorized`.
3. The daemon writes `0` to every non-matching interface `<device>:<cfg>.<iface>/authorized`.

## Thunderbolt and USB4 Devices

The `[thunderbolt]` section and the `[[thunderbolt_rules]]` array decide which Thunderbolt and USB4 devices get PCIe tunnels.
See the [Thunderbolt guide](thunderbolt.md) for setup and approval procedures.
USB devices behind a dock are separate: `[[rules]]` decides those.

The daemon enforces Thunderbolt policy only on domains whose firmware security level is `user` or `secure`.
At level `none`, the firmware gives every device PCIe access and the daemon cannot change that.
Run `usbguard-cli thunderbolt list` to see each domain's level.
The daemon also does not enforce Thunderbolt policy while `boltd` is running, because both would write the same attributes.
Run `systemctl mask --now bolt.service`.

### The `[thunderbolt]` Section

| Key | Allowed Values | Default | Meaning |
| --- | --- | --- | --- |
| `enforce` | `"auto"`, `"off"` | `"auto"` | `"auto"` enforces on every domain at security level `user` or `secure`. `"off"` never writes to Thunderbolt devices. |
| `implicit_action` | `"block"` | `"block"` | Action for devices that match no rule. |
| `present_device_action` | `"apply_policy"`, `"keep"` | `"apply_policy"` | Action at startup for devices that are already authorized. `"keep"` leaves them authorized until the next policy change or reconnect. With `"apply_policy"`, a device without an allow rule is deauthorized at startup where the domain supports it, including a device the firmware authorized at boot. **If you boot from a Thunderbolt disk (or it holds a mounted file system), give it an allow rule, or use `"keep"`.** Otherwise the daemon can disconnect it while it is in use. |
| `boot_acl` | `"keep"`, `"clear"`, `"sync"` | `"keep"` | The firmware boot ACL lists devices that the firmware authorizes at power-on, by UUID only and without a key check, before the daemon runs. `"keep"` never writes it; the daemon and `validate` warn while it is not empty. `"clear"` empties it. `"sync"` fills it with the `unique_id` of `allow` rules that pin one, but leaves out a UUID when an earlier `block` rule pins the same UUID or pins no UUID (it could block the device at runtime), and on a `secure` domain leaves out rules with `key = "required"` (the firmware does not check keys). UUIDs that do not fit in the firmware's slots are dropped and counted in the audit log. The daemon writes only on enforced domains, and only when the ACL differs. `validate` warns about `"sync"`. Ignored when the firmware has no boot ACL. |

### The `[[thunderbolt_rules]]` Array

Rules are checked from top to bottom. The first matching rule sets the action.
Every key that a rule sets must match the device.

| Key | Format | Description |
| --- | --- | --- |
| `id` | String | Required. Unique non-empty rule name. |
| `action` | `"allow"`, `"block"` | Required. There is no `reject`: Thunderbolt devices cannot be removed through sysfs. |
| `unique_id` | UUID | Matches the device's `unique_id` (case-insensitive). The device reports this value itself, so a device can copy it. |
| `vendor_id`, `device_id` | 4 hex digits | Match the Thunderbolt vendor and device IDs. A device that does not report an ID never matches a rule that sets it. |
| `vendor_name`, `device_name` | String | Exact match. |
| `key` | `"required"`, `"none"` | `allow` rules only. Applies on `secure` domains. `"required"` (default) authorizes only after the device passes a key challenge with the key stored for it. A device without a stored key stays blocked (`key_missing`) until it is enrolled interactively; rules never enroll keys. A device that fails the challenge stays blocked until it is reconnected, and a temporary allow for it is refused (it may be a copy of the enrolled device). `"none"` authorizes without a key. A device that is already authorized without a key (usually by the firmware at boot) stays authorized and is audited as `authorized_without_key`. |

`usbguard-cli validate` warns about an `allow` rule without `unique_id`, and about `key = "none"`.

```toml
[thunderbolt]
present_device_action = "apply_policy"

[[thunderbolt_rules]]
id = "allow-desk-dock"
action = "allow"
unique_id = "d4030000-0080-7708-2297-b11c0a20b021"
vendor_id = "0108"
device_id = "2031"
```

### Revoking Access

Blocking a device that is already authorized works only when the domain reports `deauthorization = 1` (usually USB4 systems with the kernel connection manager).
Otherwise the device keeps its PCIe tunnels until it is unplugged, and the audit log records `revoke_unsupported`.

## Complete Example

See [packaging/policy.toml.example](../packaging/policy.toml.example) for a working example policy.
