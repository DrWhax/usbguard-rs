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

- Only the first file may contain a `[defaults]` section.
- All files must have `version = 1`.
- Rule `id` values must be unique across all merged files.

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

## Complete Example

See [packaging/policy.toml.example](../packaging/policy.toml.example) for a working example policy.
