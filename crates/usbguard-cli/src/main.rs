#![forbid(unsafe_code)]

//! `usbguard-cli`: operator tool for validating strict TOML policies, inspecting
//! raw USB descriptors / Linux sysfs devices, and tracing policy decisions.

use std::env;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use usbguard_core::config::render_policy_toml;
use usbguard_core::decision::decide;
use usbguard_core::device::{ConnectType, DeviceSnapshot, InterfaceSnapshot};
use usbguard_core::hash::{DeviceHash, compute_device_hash, compute_parent_path_hash};
use usbguard_core::hid::inspect_report_descriptor;
use usbguard_core::policy::{Action, Policy, PolicyDefaults, PolicyRule};
use usbguard_core::usb::{InterfacePattern, UsbDeviceId, UsbInterfaceClass, parse_descriptors};
use usbguard_core::varlink::{MAX_VARLINK_MESSAGE_BYTES, VarlinkMethod, encode_request};
use usbguard_sysfs::policy_fs::{PolicyLoadOptions, load_policy_path, write_policy_atomic};

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("validate") => cmd_validate(args.get(1..).unwrap_or(&[])),
        Some("explain") => cmd_explain(args.get(1..).unwrap_or(&[])),
        Some("inspect") => cmd_inspect(args.get(1..).unwrap_or(&[])),
        Some("inspect-hid") => cmd_inspect_hid(args.get(1..).unwrap_or(&[])),
        Some("generate-policy") => cmd_generate_policy(args.get(1..).unwrap_or(&[])),
        Some("ctl") => cmd_ctl(args.get(1..).unwrap_or(&[])),
        Some("thunderbolt") => cmd_thunderbolt(args.get(1..).unwrap_or(&[])),
        Some("version") => {
            println!("usbguard-cli {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Some("--help" | "-h") | None => {
            print_help();
            ExitCode::SUCCESS
        }
        Some(other) => {
            eprintln!("error: unknown command '{other}'");
            print_help();
            ExitCode::FAILURE
        }
    }
}

fn print_help() {
    println!(
        "usbguard-cli <COMMAND> [OPTIONS]\n\n\
Commands:\n  \
validate        <policy.toml|dir> [--strict-perms]   Schema-check and security-lint a policy, and check the host's Thunderbolt setup\n  \
generate-policy [--sysfs-root P] [--with-port] [--no-hash] [--thunderbolt] [--output <file>]\n                                                     Generate strict v1 TOML policy from attached USB devices\n  \
explain         <policy.toml|dir> --id VVVV:PPPP [--interfaces cc:ss:pp,...] [--name S] [--serial S] [--port P] [--hash sha256:...]\n                                                     Deterministically trace device & per-interface decision\n  \
inspect         [--descriptor <file> --name S --serial S]\n                                                     Inspect Linux /sys USB devices or parse raw descriptor binary\n  \
inspect-hid     <report_descriptor_file>             Parse HID 1.11 Report Descriptor for Keyboard/Mouse usages\n  \
ctl             --socket <path> <list-devices|list-rules|audit-log|reload|override <hash> <allow|block|reject> <ttl> [reason]|allow-permanent <hash> [--with-port]\n                 |tb-list|tb-override <hash> <allow|block> <ttl> [reason]|tb-allow-permanent <hash>>\n                                                     Send a Varlink RPC request to usbguard-daemon\n  \
thunderbolt     list [--sysfs-root P] [--state-dir P]  List Thunderbolt/USB4 domains and devices, and check the host setup\n  \
thunderbolt     forget <unique_id> [--state-dir P]   Delete a device's stored secure-connect key (it must be enrolled again)\n  \
version                                              Show version"
    );
}

fn cmd_inspect_hid(args: &[String]) -> ExitCode {
    let Some(path) = args.first() else {
        eprintln!("usage: usbguard-cli inspect-hid <report_descriptor_file>");
        return ExitCode::FAILURE;
    };
    let raw = match fs::read(path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("error: failed to read {path}: {e}");
            return ExitCode::FAILURE;
        }
    };
    match inspect_report_descriptor(&raw) {
        Ok(caps) => {
            println!("report_descriptor: {path} ({} bytes)", raw.len());
            println!("  has_keyboard:         {}", caps.has_keyboard);
            println!("  has_mouse:            {}", caps.has_mouse);
            println!("  has_consumer_control: {}", caps.has_consumer_control);
            println!("  has_vendor_defined:   {}", caps.has_vendor_defined);
            println!(
                "  usage_pages:          {:?}",
                caps.usage_pages
                    .iter()
                    .map(|p| format!("0x{p:04x}"))
                    .collect::<Vec<_>>()
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: invalid HID report descriptor: {e}");
            ExitCode::FAILURE
        }
    }
}

fn cmd_generate_policy(args: &[String]) -> ExitCode {
    let mut sysfs_root = String::from("/sys");
    let mut with_port = false;
    let mut no_hash = false;
    let mut thunderbolt = false;
    let mut output_file: Option<String> = None;

    let mut i = 0usize;
    while let Some(arg) = args.get(i) {
        match arg.as_str() {
            "--with-port" => {
                with_port = true;
                i = i.saturating_add(1);
            }
            "--no-hash" => {
                no_hash = true;
                i = i.saturating_add(1);
            }
            "--thunderbolt" => {
                thunderbolt = true;
                i = i.saturating_add(1);
            }
            "--sysfs-root" => {
                let Some(v) = args.get(i.saturating_add(1)) else {
                    eprintln!("error: --sysfs-root requires a path");
                    return ExitCode::FAILURE;
                };
                sysfs_root = v.clone();
                i = i.saturating_add(2);
            }
            "--output" => {
                let Some(v) = args.get(i.saturating_add(1)) else {
                    eprintln!("error: --output requires a path");
                    return ExitCode::FAILURE;
                };
                output_file = Some(v.clone());
                i = i.saturating_add(2);
            }
            other => {
                eprintln!("error: unknown option '{other}'");
                return ExitCode::FAILURE;
            }
        }
    }

    use usbguard_sysfs::SysFsBackend;
    use usbguard_sysfs::linux::LinuxSysFs;

    let sysfs = LinuxSysFs::new(&sysfs_root);
    let paths = match sysfs.list_device_paths() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: failed to enumerate USB devices: {e}");
            return ExitCode::FAILURE;
        }
    };

    let mut rules = Vec::new();
    for (idx, p) in paths.iter().enumerate() {
        let dev = match sysfs.read_device(p) {
            Ok(d) => d,
            Err(e) => {
                eprintln!("warning: skipping {p}: {e}");
                continue;
            }
        };
        if dev.is_controller {
            continue;
        }
        let safe_port: String = dev
            .port
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let id = format!(
            "allow-{idx:02}-{}-{safe_port}",
            dev.device_id.to_string().replace(':', "-")
        );
        rules.push(PolicyRule::from_device_allow(&dev, id, with_port, !no_hash));
    }

    let mut policy = Policy {
        defaults: PolicyDefaults::default(),
        rules,
        ..Policy::default()
    };
    if thunderbolt {
        match thunderbolt_allow_rules(&sysfs) {
            Ok(tb_rules) => policy.thunderbolt.rules = tb_rules,
            Err(e) => {
                eprintln!("error: failed to enumerate Thunderbolt devices: {e}");
                return ExitCode::FAILURE;
            }
        }
    }
    let rendered = render_policy_toml(&policy);
    if let Some(out_path) = output_file {
        if let Err(e) = write_policy_atomic(Path::new(&out_path), &rendered) {
            eprintln!("error: failed to write {out_path}: {e}");
            return ExitCode::FAILURE;
        }
        println!("wrote {} rule(s) to {out_path} (mode 0600)", policy.rules.len());
    } else {
        print!("{rendered}");
    }
    ExitCode::SUCCESS
}

fn cmd_ctl(args: &[String]) -> ExitCode {
    let mut socket_path = String::from("/run/usbguard-rs/control.sock");
    let mut rest: Vec<&str> = Vec::new();
    let mut i = 0usize;
    while let Some(arg) = args.get(i) {
        if arg == "--socket" {
            let Some(p) = args.get(i.saturating_add(1)) else {
                eprintln!("error: --socket requires a path");
                return ExitCode::FAILURE;
            };
            socket_path = p.clone();
            i = i.saturating_add(2);
        } else {
            rest.push(arg.as_str());
            i = i.saturating_add(1);
        }
    }

    let method = match rest.first().copied() {
        Some("list-devices") => VarlinkMethod::ListDevices,
        Some("list-rules") => VarlinkMethod::ListRules,
        Some("audit-log") => VarlinkMethod::GetAuditLog,
        Some("reload") => VarlinkMethod::ReloadPolicy,
        Some("override") => {
            let (Some(&hash), Some(&act_str), Some(&ttl_str)) =
                (rest.get(1), rest.get(2), rest.get(3))
            else {
                eprintln!(
                    "usage: usbguard-cli ctl --socket <path> override <hash> <allow|block|reject> <ttl_secs> [reason]"
                );
                return ExitCode::FAILURE;
            };
            let action = match act_str {
                "allow" => Action::Allow,
                "block" => Action::Block,
                "reject" => Action::Reject,
                other => {
                    eprintln!("error: invalid action '{other}'");
                    return ExitCode::FAILURE;
                }
            };
            let Ok(ttl_secs) = ttl_str.parse::<u64>() else {
                eprintln!("error: invalid ttl_secs '{ttl_str}'");
                return ExitCode::FAILURE;
            };
            let reason = rest.get(4).copied().unwrap_or("cli").to_owned();
            VarlinkMethod::SetTemporaryOverride {
                hash: hash.to_owned(),
                action,
                ttl_secs,
                reason,
            }
        }
        Some("tb-list") => VarlinkMethod::ListThunderboltDevices,
        Some("tb-override") => {
            let (Some(&hash), Some(&act_str), Some(&ttl_str)) =
                (rest.get(1), rest.get(2), rest.get(3))
            else {
                eprintln!(
                    "usage: usbguard-cli ctl --socket <path> tb-override <hash> <allow|block> <ttl_secs> [reason]"
                );
                return ExitCode::FAILURE;
            };
            let action = match act_str {
                "allow" => Action::Allow,
                "block" => Action::Block,
                other => {
                    eprintln!("error: invalid action '{other}' (allow or block)");
                    return ExitCode::FAILURE;
                }
            };
            let Ok(ttl_secs) = ttl_str.parse::<u64>() else {
                eprintln!("error: invalid ttl_secs '{ttl_str}'");
                return ExitCode::FAILURE;
            };
            VarlinkMethod::SetThunderboltOverride {
                hash: hash.to_owned(),
                action,
                ttl_secs,
                reason: rest.get(4).copied().unwrap_or("cli").to_owned(),
            }
        }
        Some("tb-allow-permanent") => {
            let Some(&hash) = rest.get(1) else {
                eprintln!("usage: usbguard-cli ctl --socket <path> tb-allow-permanent <hash>");
                return ExitCode::FAILURE;
            };
            VarlinkMethod::AllowThunderboltPermanently { hash: hash.to_owned() }
        }
        Some("allow-permanent") => {
            let Some(&hash) = rest.get(1) else {
                eprintln!(
                    "usage: usbguard-cli ctl --socket <path> allow-permanent <hash> [--with-port]"
                );
                return ExitCode::FAILURE;
            };
            let include_port = rest.get(2).copied() == Some("--with-port");
            VarlinkMethod::AllowDevicePermanently {
                hash: hash.to_owned(),
                include_port,
            }
        }
        _ => {
            eprintln!(
                "usage: usbguard-cli ctl --socket <path> <list-devices|list-rules|audit-log|reload|override ...|allow-permanent <hash> [--with-port]|tb-list|tb-override <hash> <allow|block> <ttl> [reason]|tb-allow-permanent <hash>>"
            );
            return ExitCode::FAILURE;
        }
    };

    let mut stream = match UnixStream::connect(&socket_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: failed to connect to {socket_path}: {e}");
            return ExitCode::FAILURE;
        }
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let encoded = encode_request(&method);
    if let Err(e) = stream.write_all(&encoded) {
        eprintln!("error: write failed: {e}");
        return ExitCode::FAILURE;
    }

    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        match stream.read(&mut byte) {
            Ok(0) => break,
            Ok(_) if byte[0] == 0 => break,
            Ok(_) => {
                if buf.len() >= MAX_VARLINK_MESSAGE_BYTES {
                    eprintln!("error: response exceeded 64 KiB limit");
                    return ExitCode::FAILURE;
                }
                buf.push(byte[0]);
            }
            Err(e) => {
                eprintln!("error: read failed: {e}");
                return ExitCode::FAILURE;
            }
        }
    }

    let text = String::from_utf8_lossy(&buf);
    println!("{text}");
    if text.contains(r#""error":"#) {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

fn cmd_validate(args: &[String]) -> ExitCode {
    let Some(path) = args.first() else {
        eprintln!("usage: usbguard-cli validate <policy.toml|dir> [--strict-perms]");
        return ExitCode::FAILURE;
    };
    let strict_perms = args.iter().any(|a| a == "--strict-perms");
    let opts = PolicyLoadOptions {
        check_permissions: strict_perms,
        require_root_owned: strict_perms,
    };

    match load_policy_path(Path::new(path), opts) {
        Ok(policy) => {
            println!(
                "valid policy: {} rule(s), {} thunderbolt rule(s), implicit_action={:?}, interface_default={:?}",
                policy.rules.len(),
                policy.thunderbolt.rules.len(),
                policy.defaults.implicit_action,
                policy.defaults.interface_authorized_default
            );
            let warnings = policy.lint();
            for w in &warnings {
                println!("lint warning: {w:?}");
            }
            for w in thunderbolt_host_warnings(
                Path::new("/sys"),
                Path::new("/"),
                policy.thunderbolt.defaults.boot_acl,
            ) {
                println!("host warning: thunderbolt: {w}");
            }
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("policy invalid: {err}");
            ExitCode::FAILURE
        }
    }
}

fn cmd_explain(args: &[String]) -> ExitCode {
    let Some(path) = args.first() else {
        eprintln!(
            "usage: usbguard-cli explain <policy.toml|dir> --id VVVV:PPPP [--interfaces cc:ss:pp,...] [--name S] [--serial S] [--port P] [--hash sha256:...]"
        );
        return ExitCode::FAILURE;
    };

    let policy = match load_policy_path(
        Path::new(path),
        PolicyLoadOptions {
            check_permissions: false,
            require_root_owned: false,
        },
    ) {
        Ok(p) => p,
        Err(err) => {
            eprintln!("error: failed to load policy: {err}");
            return ExitCode::FAILURE;
        }
    };

    let mut device_id: Option<UsbDeviceId> = None;
    let mut name = String::new();
    let mut serial = String::new();
    let mut port = String::from("1-1");
    let mut interfaces_spec: Vec<UsbInterfaceClass> = Vec::new();
    let mut hash_override: Option<DeviceHash> = None;

    let mut i = 1usize;
    while let Some(arg) = args.get(i) {
        let next = args.get(i.saturating_add(1));
        match arg.as_str() {
            "--id" => {
                let Some(val) = next else {
                    eprintln!("error: --id requires VVVV:PPPP");
                    return ExitCode::FAILURE;
                };
                match UsbDeviceId::parse(val) {
                    Ok(id) => device_id = Some(id),
                    Err(e) => {
                        eprintln!("error: invalid --id '{val}': {e}");
                        return ExitCode::FAILURE;
                    }
                }
                i = i.saturating_add(2);
            }
            "--name" => {
                let Some(val) = next else {
                    eprintln!("error: --name requires value");
                    return ExitCode::FAILURE;
                };
                name = val.clone();
                i = i.saturating_add(2);
            }
            "--serial" => {
                let Some(val) = next else {
                    eprintln!("error: --serial requires value");
                    return ExitCode::FAILURE;
                };
                serial = val.clone();
                i = i.saturating_add(2);
            }
            "--port" => {
                let Some(val) = next else {
                    eprintln!("error: --port requires value");
                    return ExitCode::FAILURE;
                };
                port = val.clone();
                i = i.saturating_add(2);
            }
            "--hash" => {
                let Some(val) = next else {
                    eprintln!("error: --hash requires sha256:<hex>");
                    return ExitCode::FAILURE;
                };
                match DeviceHash::parse(val) {
                    Ok(h) => hash_override = Some(h),
                    Err(e) => {
                        eprintln!("error: invalid --hash '{val}': {e}");
                        return ExitCode::FAILURE;
                    }
                }
                i = i.saturating_add(2);
            }
            "--interfaces" => {
                let Some(val) = next else {
                    eprintln!("error: --interfaces requires comma-separated cc:ss:pp list");
                    return ExitCode::FAILURE;
                };
                for tok in val.split(',').filter(|s| !s.trim().is_empty()) {
                    match InterfacePattern::parse(tok.trim()) {
                        Ok(InterfacePattern {
                            class,
                            subclass: Some(subclass),
                            protocol: Some(protocol),
                        }) => interfaces_spec.push(UsbInterfaceClass::new(class, subclass, protocol)),
                        _ => {
                            eprintln!(
                                "error: concrete interface triple required (got '{tok}')"
                            );
                            return ExitCode::FAILURE;
                        }
                    }
                }
                i = i.saturating_add(2);
            }
            other => {
                eprintln!("error: unknown option '{other}'");
                return ExitCode::FAILURE;
            }
        }
    }

    let Some(device_id) = device_id else {
        eprintln!("error: --id VVVV:PPPP is required");
        return ExitCode::FAILURE;
    };

    let hash = hash_override
        .unwrap_or_else(|| compute_device_hash(&name, device_id, &serial, &[], false));
    let interfaces = interfaces_spec
        .into_iter()
        .enumerate()
        .map(|(idx, class)| InterfaceSnapshot {
            interface_number: u8::try_from(idx).unwrap_or(u8::MAX),
            alternate_setting: 0,
            class,
            authorized: false,
        })
        .collect();

    let snapshot = DeviceSnapshot {
        sysfs_path: format!("/devices/simulated/{port}"),
        port,
        device_id,
        name,
        serial,
        connect_type: ConnectType::Hotplug,
        hash,
        parent_hash: compute_parent_path_hash("/devices/simulated"),
        authorized: false,
        is_controller: false,
        interfaces,
    };

    let decision = decide(&policy, &snapshot, None);
    println!("device:   {} (hash={})", snapshot.device_id, snapshot.hash);
    println!("decision: {:?} (source={:?})", decision.action, decision.source);
    for iface in &decision.interface_decisions {
        println!(
            "  interface {}: {}",
            iface.interface_number,
            if iface.authorized { "ALLOW" } else { "BLOCK" }
        );
    }
    ExitCode::SUCCESS
}

fn cmd_inspect(args: &[String]) -> ExitCode {
    let mut descriptor_file: Option<String> = None;
    let mut name = String::new();
    let mut serial = String::new();

    let mut i = 0usize;
    while let Some(arg) = args.get(i) {
        let next = args.get(i.saturating_add(1));
        match arg.as_str() {
            "--descriptor" => {
                descriptor_file = next.cloned();
                i = i.saturating_add(2);
            }
            "--name" => {
                if let Some(v) = next {
                    name = v.clone();
                }
                i = i.saturating_add(2);
            }
            "--serial" => {
                if let Some(v) = next {
                    serial = v.clone();
                }
                i = i.saturating_add(2);
            }
            other => {
                eprintln!("error: unknown option '{other}'");
                return ExitCode::FAILURE;
            }
        }
    }

    let Some(path) = descriptor_file else {
        use usbguard_sysfs::SysFsBackend;
        use usbguard_sysfs::linux::LinuxSysFs;
        let sysfs = LinuxSysFs::new("/sys");
        return match sysfs.list_device_paths() {
            Ok(paths) => {
                for p in paths {
                    match sysfs.read_device(&p) {
                        Ok(d) => println!(
                            "{} id={} port={} name={:?} hash={} interfaces={:?}",
                            d.sysfs_path,
                            d.device_id,
                            d.port,
                            d.name,
                            d.hash,
                            d.interface_classes()
                        ),
                        Err(e) => eprintln!("warning: {p}: {e}"),
                    }
                }
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::FAILURE
            }
        };
    };

    let raw = match fs::read(&path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("error: failed to read {path}: {e}");
            return ExitCode::FAILURE;
        }
    };

    match parse_descriptors(&raw) {
        Ok(parsed) => {
            let hash = compute_device_hash(&name, parsed.device_id, &serial, &raw, false);
            println!("device_id:  {}", parsed.device_id);
            println!("bcd_device: 0x{:04x}", parsed.bcd_device);
            println!("hash:       {hash}");
            println!("interfaces ({}):", parsed.interfaces.len());
            for iface in &parsed.interfaces {
                println!(
                    "  #{} (alt {}): {} ({} endpoints)",
                    iface.interface_number, iface.alternate_setting, iface.class, iface.num_endpoints
                );
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: invalid USB descriptor stream: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Thunderbolt host warnings, or a single warning line when the domains cannot be read.
fn thunderbolt_host_warnings(
    sysfs_root: &Path,
    root: &Path,
    boot_acl_mode: usbguard_core::thunderbolt::BootAclMode,
) -> Vec<String> {
    use usbguard_sysfs::ThunderboltBackend;
    use usbguard_sysfs::linux::LinuxSysFs;
    use usbguard_sysfs::thunderbolt::bolt_status;

    match LinuxSysFs::new(sysfs_root).list_thunderbolt_domains() {
        Ok(domains) => usbguard_core::thunderbolt::host_warnings(&domains, &bolt_status(root), boot_acl_mode)
            .iter()
            .map(ToString::to_string)
            .collect(),
        Err(e) => vec![format!("cannot read Thunderbolt domains: {e}")],
    }
}

fn cmd_thunderbolt(args: &[String]) -> ExitCode {
    use usbguard_sysfs::ThunderboltBackend;
    use usbguard_sysfs::linux::LinuxSysFs;

    use usbguard_sysfs::tb_keys::{FileKeyStore, ThunderboltKeyStore};

    const USAGE: &str = "usage: usbguard-cli thunderbolt list [--sysfs-root P] [--state-dir P]\n       \
usbguard-cli thunderbolt forget <unique_id> [--state-dir P]";
    let mut sysfs_root = String::from("/sys");
    let mut state_dir = String::from("/var/lib/usbguard-rs");
    let (cmd, mut i) = match args.first().map(String::as_str) {
        Some("list") => ("list", 1usize),
        Some("forget") => ("forget", 2usize),
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::FAILURE;
        }
    };
    while let Some(arg) = args.get(i) {
        let value = args.get(i.saturating_add(1)).cloned();
        match (arg.as_str(), value) {
            ("--sysfs-root", Some(v)) => sysfs_root = v,
            ("--state-dir", Some(v)) => state_dir = v,
            (other, _) => {
                eprintln!("error: unknown or incomplete option '{other}'\n{USAGE}");
                return ExitCode::FAILURE;
            }
        }
        i = i.saturating_add(2);
    }
    let keys = FileKeyStore::in_state_dir(Path::new(&state_dir), true);

    if cmd == "forget" {
        let Some(unique_id) = args.get(1) else {
            eprintln!("{USAGE}");
            return ExitCode::FAILURE;
        };
        let mut keys = keys;
        return match keys.remove(unique_id) {
            Ok(true) => {
                println!(
                    "deleted the key for {unique_id}. The device stays blocked on secure domains until it is enrolled again."
                );
                ExitCode::SUCCESS
            }
            Ok(false) => {
                println!("no key stored for {unique_id}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::FAILURE
            }
        };
    }

    let sysfs = LinuxSysFs::new(&sysfs_root);
    let domains = match sysfs.list_thunderbolt_domains() {
        Ok(d) => d,
        Err(e) => {
            eprintln!("error: failed to read Thunderbolt domains: {e}");
            return ExitCode::FAILURE;
        }
    };
    if domains.is_empty() {
        println!("no Thunderbolt/USB4 domains");
        return ExitCode::SUCCESS;
    }
    let paths = match sysfs.list_thunderbolt_device_paths() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: failed to enumerate Thunderbolt devices: {e}");
            return ExitCode::FAILURE;
        }
    };

    let mut failed = false;
    for d in &domains {
        let enforce = match d.security.not_enforceable_reason() {
            None => String::from("enforceable"),
            Some(reason) => format!("not enforced: {reason}"),
        };
        let acl = match &d.boot_acl {
            None => String::from("n/a"),
            Some(acl) => format!(
                "{}/{} used",
                acl.entries.len().saturating_add(acl.invalid_entries),
                acl.slots
            ),
        };
        println!(
            "{}: security={} ({enforce}) iommu_dma_protection={} deauthorization={} boot_acl={acl}",
            d.name,
            d.security,
            u8::from(d.iommu_dma_protection),
            u8::from(d.deauthorization),
        );

        let prefix = format!("{}/", d.sysfs_path);
        let mut count = 0usize;
        for p in paths.iter().filter(|p| p.starts_with(&prefix)) {
            count = count.saturating_add(1);
            match sysfs.read_thunderbolt_device(p) {
                Ok(dev) => {
                    let id = |v: Option<u16>| v.map_or_else(|| String::from("----"), |v| format!("{v:04x}"));
                    println!(
                        "  {} authorized={} boot={} gen={} id={}:{} vendor={:?} device={:?} unique_id={} key={} stored_key={} hash={}",
                        dev.name,
                        dev.authorized.as_u8(),
                        u8::from(dev.boot),
                        dev.generation.map_or_else(|| String::from("?"), |g| g.to_string()),
                        id(dev.vendor),
                        id(dev.device),
                        dev.vendor_name,
                        dev.device_name,
                        dev.unique_id,
                        if dev.key_supported { "supported" } else { "no" },
                        match keys.has_key(&dev.unique_id) {
                            Ok(true) => "yes",
                            Ok(false) => "no",
                            Err(_) => "unknown",
                        },
                        dev.hash,
                    );
                }
                Err(e) => {
                    failed = true;
                    println!("  {p}: unreadable: {e}");
                }
            }
        }
        if count == 0 {
            println!("  (no devices connected)");
        }
    }

    // Without a policy, assume boot_acl = "keep" (the default).
    for w in thunderbolt_host_warnings(
        Path::new(&sysfs_root),
        Path::new("/"),
        usbguard_core::thunderbolt::BootAclMode::Keep,
    ) {
        println!("warning: {w}");
    }
    if failed { ExitCode::FAILURE } else { ExitCode::SUCCESS }
}

/// Allow rules for every Thunderbolt device that is authorized now, pinned to its
/// `unique_id` and IDs. Devices on `secure` domains get `key = "required"`; they need
/// an interactive enrollment (`ctl tb-allow-permanent`) before their next connection.
fn thunderbolt_allow_rules(
    sysfs: &usbguard_sysfs::linux::LinuxSysFs,
) -> Result<Vec<usbguard_core::thunderbolt::ThunderboltRule>, usbguard_sysfs::SysFsError> {
    use usbguard_core::thunderbolt::{KeyMode, SecurityLevel, ThunderboltRule};
    use usbguard_sysfs::ThunderboltBackend;

    let domains = sysfs.list_thunderbolt_domains()?;
    let mut rules: Vec<ThunderboltRule> = Vec::new();
    let mut noted_unenforced = false;
    for p in sysfs.list_thunderbolt_device_paths()? {
        let dev = match sysfs.read_thunderbolt_device(&p) {
            Ok(d) => d,
            Err(e) => {
                eprintln!("warning: skipping {p}: {e}");
                continue;
            }
        };
        if !dev.authorized.is_authorized() {
            continue;
        }
        let domain = domains.iter().find(|d| p.starts_with(&format!("{}/", d.sysfs_path)));
        let secure = domain.is_some_and(|d| d.security == SecurityLevel::Secure);
        if !noted_unenforced && domain.is_some_and(|d| !d.security.os_authorizes()) {
            noted_unenforced = true;
            eprintln!(
                "note: some devices are on a domain where the firmware authorizes every device; \
review the generated rules: they allow whatever is connected now"
            );
        }
        let key = if secure && !dev.key_supported {
            KeyMode::None
        } else {
            KeyMode::Required
        };
        if secure && dev.key_supported {
            eprintln!(
                "note: {} is on a secure domain: enroll it with 'usbguard-cli ctl tb-allow-permanent {}' before reconnecting it",
                dev.unique_id, dev.hash
            );
        }
        // The first UUID group often repeats across devices of one vendor.
        let base = format!("allow-tb-{}", dev.unique_id.split('-').next().unwrap_or("device"));
        let mut id = base.clone();
        let mut n = 1u32;
        while rules.iter().any(|r| r.id == id) {
            id = format!("{base}-{n}");
            n = n.saturating_add(1);
        }
        rules.push(ThunderboltRule::from_device_allow(&dev, id, key));
    }
    Ok(rules)
}
