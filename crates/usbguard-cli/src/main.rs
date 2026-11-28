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
use usbguard_core::policy::{Action, InterfaceMatcher, Policy, PolicyDefaults, PolicyRule};
use usbguard_core::usb::{
    DeviceIdPattern, InterfacePattern, UsbDeviceId, UsbInterfaceClass, parse_descriptors,
};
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
validate        <policy.toml|dir> [--strict-perms]   Schema-check and security-lint a policy\n  \
generate-policy [--sysfs-root P] [--with-port] [--no-hash] [--output <file>]\n                                                     Generate strict v1 TOML policy from attached USB devices\n  \
explain         <policy.toml|dir> --id VVVV:PPPP [--interfaces cc:ss:pp,...] [--name S] [--serial S] [--port P] [--hash sha256:...]\n                                                     Deterministically trace device & per-interface decision\n  \
inspect         [--descriptor <file> --name S --serial S]\n                                                     Inspect Linux /sys USB devices or parse raw descriptor binary\n  \
inspect-hid     <report_descriptor_file>             Parse HID 1.11 Report Descriptor for Keyboard/Mouse usages\n  \
ctl             --socket <path> <list-devices|list-rules|audit-log|reload|override <hash> <allow|block|reject> <ttl> [reason]|allow-permanent <hash> [--with-port]>\n                                                     Send a Varlink RPC request to usbguard-daemon\n  \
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

    #[cfg(not(target_os = "linux"))]
    {
        let _ = (&sysfs_root, with_port, no_hash, &output_file);
        let _ = (PolicyDefaults::default(), render_policy_toml(&Policy::default()), write_policy_atomic);
        let _ = (DeviceIdPattern::new, InterfaceMatcher::Exact, PolicyRule::matches);
        eprintln!("error: generate-policy reads Linux /sys/bus/usb/devices and must be run on Linux");
        ExitCode::FAILURE
    }

    #[cfg(target_os = "linux")]
    {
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
            let patterns: Vec<InterfacePattern> = dev
                .interface_classes()
                .into_iter()
                .map(|c| InterfacePattern {
                    class: c.class,
                    subclass: Some(c.subclass),
                    protocol: Some(c.protocol),
                })
                .collect();
            let safe_port: String = dev
                .port
                .chars()
                .map(|c| if c.is_ascii_alphanumeric() || c == '-' { c } else { '_' })
                .collect();
            let id = format!("allow-{idx:02}-{}-{safe_port}", dev.device_id.to_string().replace(':', "-"));
            rules.push(PolicyRule {
                id,
                action: Action::Allow,
                device_id: DeviceIdPattern::new(Some(dev.device_id.vendor), Some(dev.device_id.product)).ok(),
                name: if dev.name.is_empty() { None } else { Some(dev.name.clone()) },
                serial: if dev.serial.is_empty() { None } else { Some(dev.serial.clone()) },
                hash: if no_hash { None } else { Some(dev.hash) },
                parent_hash: Some(dev.parent_hash),
                via_port: if with_port { Some(dev.port.clone()) } else { None },
                connect_type: None,
                interfaces: if patterns.is_empty() { None } else { Some(InterfaceMatcher::Exact(patterns)) },
                allow_interfaces: None,
            });
        }

        let policy = Policy {
            defaults: PolicyDefaults::default(),
            rules,
        };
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
                "usage: usbguard-cli ctl --socket <path> <list-devices|list-rules|audit-log|reload|override ...|allow-permanent <hash> [--with-port]>"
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
                "valid policy: {} rule(s), implicit_action={:?}, interface_default={:?}",
                policy.rules.len(),
                policy.defaults.implicit_action,
                policy.defaults.interface_authorized_default
            );
            let warnings = policy.lint();
            for w in &warnings {
                println!("lint warning: {w:?}");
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
        #[cfg(target_os = "linux")]
        {
            use usbguard_sysfs::SysFsBackend;
            use usbguard_sysfs::linux::LinuxSysFs;
            let sysfs = LinuxSysFs::new("/sys");
            match sysfs.list_device_paths() {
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
                    return ExitCode::SUCCESS;
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            eprintln!("usage: usbguard-cli inspect --descriptor <raw-descriptors.bin> [--name S] [--serial S]");
            return ExitCode::FAILURE;
        }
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
