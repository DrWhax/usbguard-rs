#![forbid(unsafe_code)]

//! `usbguard-daemon`: single-threaded, level-triggered USB authorization daemon.
//!
//! Supports:
//! - `--headless`: Minimal synchronous Linux `poll()` loop (`netlink_fd` + `signalfd`)
//! - `--varlink <path>`: Varlink Unix socket control plane (`SO_PEERCRED` + `SO_PEERGROUPS`)
//! - `--desktop` (`--features desktop`): Single-threaded Tokio runtime hosting D-Bus
//!   (`zbus`) + async Polkit + Varlink + netlink/signals on one thread.

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

use usbguard_core::audit::PeerIdentity;
use usbguard_daemon::control::ControlMode;
use usbguard_daemon::varlink_server::VarlinkAcl;
use usbguard_sysfs::policy_fs::{PolicyLoadOptions, load_policy_path};

struct CliConfig {
    mode: ControlMode,
    policy_path: PathBuf,
    varlink_socket: Option<PathBuf>,
    varlink_acl: VarlinkAcl,
    check_permissions: bool,
    hide_pii: bool,
    dry_run: bool,
    session_bus: bool,
}

fn main() -> ExitCode {
    let mut cfg = CliConfig {
        mode: ControlMode::Headless,
        policy_path: PathBuf::from("/etc/usbguard-rs/policy.toml"),
        varlink_socket: None,
        varlink_acl: VarlinkAcl::default(),
        check_permissions: true,
        hide_pii: false,
        dry_run: false,
        session_bus: false,
    };

    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--headless" => cfg.mode = ControlMode::Headless,
            "--desktop" => cfg.mode = ControlMode::Desktop,
            "--session-bus" => cfg.session_bus = true,
            "--no-check-permissions" => cfg.check_permissions = false,
            "--hide-pii" => cfg.hide_pii = true,
            "--dry-run" => cfg.dry_run = true,
            "--policy" => {
                let Some(p) = args.next() else {
                    eprintln!("error: --policy requires a path");
                    return ExitCode::FAILURE;
                };
                cfg.policy_path = PathBuf::from(p);
            }
            "--varlink" => {
                let Some(p) = args.next() else {
                    eprintln!("error: --varlink requires a socket path");
                    return ExitCode::FAILURE;
                };
                cfg.varlink_socket = Some(PathBuf::from(p));
            }
            "--allow-read-uid" => {
                let Some(v) = args.next().and_then(|s| s.parse::<u32>().ok()) else {
                    eprintln!("error: --allow-read-uid requires a numeric UID");
                    return ExitCode::FAILURE;
                };
                cfg.varlink_acl.read_uids.push(v);
            }
            "--allow-modify-gid" => {
                let Some(v) = args.next().and_then(|s| s.parse::<u32>().ok()) else {
                    eprintln!("error: --allow-modify-gid requires a numeric GID");
                    return ExitCode::FAILURE;
                };
                cfg.varlink_acl.modify_gids.push(v);
            }
            "--help" | "-h" => {
                println!(
                    "usbguard-daemon [OPTIONS]\n  \
--headless               Sync poll() mode (SIGHUP reload only, default)\n  \
--desktop                Single-thread async D-Bus + async Polkit (+ Varlink) mode\n  \
--session-bus            Use D-Bus session bus instead of system bus (testing)\n  \
--varlink <PATH>         Bind Varlink Unix socket (SO_PEERCRED + SO_PEERGROUPS)\n  \
--allow-read-uid <UID>   Grant Varlink read access to UID\n  \
--allow-modify-gid <GID> Grant Varlink modify access to GID\n  \
--policy <PATH>          Path to strict TOML policy file or directory\n  \
--no-check-permissions   Disable 0600/root ownership check (dev/testing only)\n  \
--hide-pii               Redact serial numbers and device hashes from audit logs\n  \
--dry-run                Load and validate policy, then exit without modifying /sys"
                );
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("error: unknown argument: {other}");
                return ExitCode::FAILURE;
            }
        }
    }

    let load_opts = PolicyLoadOptions {
        check_permissions: cfg.check_permissions,
        require_root_owned: cfg.check_permissions,
    };

    let policy = match load_policy_path(&cfg.policy_path, load_opts) {
        Ok(p) => p,
        Err(err) => {
            eprintln!("error: failed to load policy: {err}");
            return ExitCode::FAILURE;
        }
    };

    for warning in policy.lint() {
        eprintln!("warning: {warning:?}");
    }

    if cfg.dry_run {
        println!(
            "dry-run ok: loaded {} rule(s) from {} (mode={:?}, varlink={:?}, hide_pii={})",
            policy.rules.len(),
            cfg.policy_path.display(),
            cfg.mode,
            cfg.varlink_socket,
            cfg.hide_pii
        );
        return ExitCode::SUCCESS;
    }

    let daemon_identity = PeerIdentity {
        uid: 0,
        gid: 0,
        pid: std::process::id(),
    };

    run_platform(&cfg, load_opts, policy, daemon_identity)
}

#[cfg(all(target_os = "linux", feature = "desktop"))]
fn run_desktop_linux(
    cfg: &CliConfig,
    load_opts: PolicyLoadOptions,
    policy: usbguard_core::policy::Policy,
    daemon_identity: PeerIdentity,
) -> ExitCode {
    use std::sync::{Arc, Mutex};
    use std::time::Instant;
    use usbguard_daemon::dbus::DbusManager;
    use usbguard_daemon::reconciler::{ReconcileMode, Reconciler};
    use usbguard_daemon::varlink_server::run_async_varlink;
    use usbguard_sysfs::linux::{LinuxSysFs, sd_notify_ready};

    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("error: failed to build single-threaded tokio runtime: {e}");
            return ExitCode::FAILURE;
        }
    };

    rt.block_on(async move {
        let backend = LinuxSysFs::new("/sys");
        let mut rec = Reconciler::new(backend, policy, daemon_identity, cfg.hide_pii);
        if let Err(err) = rec.reconcile_all(ReconcileMode::InitialEnumeration, Instant::now()) {
            eprintln!("error: initial sysfs enumeration failed: {err}");
            return ExitCode::FAILURE;
        }
        let shared = Arc::new(Mutex::new(rec));

        let conn_res = if cfg.session_bus {
            zbus::Connection::session().await
        } else {
            zbus::Connection::system().await
        };
        let conn = match conn_res {
            Ok(c) => c,
            Err(e) => {
                eprintln!("error: failed to connect to D-Bus: {e}");
                return ExitCode::FAILURE;
            }
        };

        let dbus_mgr = DbusManager::new(
            Arc::clone(&shared),
            cfg.policy_path.clone(),
            load_opts,
            conn.clone(),
        );
        if let Err(e) = conn
            .object_server()
            .at("/org/usbguardrs1/Manager", dbus_mgr)
            .await
        {
            eprintln!("error: failed to register D-Bus object: {e}");
            return ExitCode::FAILURE;
        }
        if let Err(e) = conn.request_name("org.usbguardrs1").await {
            eprintln!("error: failed to acquire D-Bus name org.usbguardrs1: {e}");
            return ExitCode::FAILURE;
        }

        if let Some(ref sock_path) = cfg.varlink_socket {
            let sock = sock_path.clone();
            let shared_vl = Arc::clone(&shared);
            let acl = cfg.varlink_acl.clone();
            let ppath = cfg.policy_path.clone();
            tokio::task::spawn(async move {
                if let Err(e) = run_async_varlink(&sock, shared_vl, acl, ppath, load_opts).await {
                    eprintln!("error: varlink server exited: {e}");
                }
            });
        }

        sd_notify_ready();
        let _ = tokio::signal::ctrl_c().await;
        ExitCode::SUCCESS
    })
}

#[cfg(target_os = "linux")]
fn run_platform(
    cfg: &CliConfig,
    load_opts: PolicyLoadOptions,
    policy: usbguard_core::policy::Policy,
    daemon_identity: PeerIdentity,
) -> ExitCode {
    if cfg.mode == ControlMode::Desktop {
        #[cfg(feature = "desktop")]
        {
            return run_desktop_linux(cfg, load_opts, policy, daemon_identity);
        }
        #[cfg(not(feature = "desktop"))]
        {
            eprintln!("error: --desktop requires building usbguard-daemon with `--features desktop`");
            return ExitCode::FAILURE;
        }
    }

    use std::time::Instant;
    use usbguard_core::uevent::UEventAction;
    use usbguard_daemon::reconciler::{ReconcileMode, Reconciler};
    use usbguard_sysfs::UEventWakeup;
    use usbguard_sysfs::linux::{LinuxEventLoop, LinuxSysFs, sd_notify_ready};

    let event_loop = match LinuxEventLoop::new() {
        Ok(el) => el,
        Err(err) => {
            eprintln!("error: failed to initialize netlink/signalfd event loop: {err}");
            return ExitCode::FAILURE;
        }
    };

    let backend = LinuxSysFs::new("/sys");
    let mut reconciler = Reconciler::new(backend, policy, daemon_identity, cfg.hide_pii);

    if let Err(err) = reconciler.reconcile_all(ReconcileMode::InitialEnumeration, Instant::now()) {
        eprintln!("error: initial sysfs enumeration failed: {err}");
        return ExitCode::FAILURE;
    }
    for rec in reconciler.audit_log() {
        println!("{}", rec.to_json_line());
    }

    sd_notify_ready();

    let mut printed = reconciler.audit_log().len();
    loop {
        match event_loop.next_wakeup() {
            Ok(UEventWakeup::ShutdownSignal) => break,
            Ok(UEventWakeup::ReloadSignal) => match load_policy_path(&cfg.policy_path, load_opts) {
                Ok(new_policy) => {
                    if let Err(err) =
                        reconciler.reload_policy(new_policy, daemon_identity, Instant::now())
                    {
                        eprintln!("error: reconcile after reload failed: {err}");
                    }
                }
                Err(err) => {
                    eprintln!("error: SIGHUP policy reload rejected (keeping previous policy): {err}");
                }
            },
            Ok(UEventWakeup::Overflow) => {
                eprintln!("warning: netlink ENOBUFS overflow; running full sysfs reconciliation");
                if let Err(err) = reconciler.reconcile_all(ReconcileMode::Runtime, Instant::now()) {
                    eprintln!("error: overflow reconciliation failed: {err}");
                }
            }
            Ok(UEventWakeup::Device(ev)) => {
                if matches!(ev.action, UEventAction::Add | UEventAction::Change)
                    && let Err(err) = reconciler.reconcile_device(
                        &ev.devpath,
                        ReconcileMode::Runtime,
                        Instant::now(),
                    )
                {
                    eprintln!("warning: failed to reconcile {}: {err}", ev.devpath);
                }
            }
            Err(err) => {
                eprintln!("error: event loop error: {err}");
                return ExitCode::FAILURE;
            }
        }

        if let Some(new_records) = reconciler.audit_log().get(printed..) {
            for rec in new_records {
                println!("{}", rec.to_json_line());
            }
            printed = reconciler.audit_log().len();
        }
    }

    ExitCode::SUCCESS
}

#[cfg(not(target_os = "linux"))]
fn run_platform(
    cfg: &CliConfig,
    _load_opts: PolicyLoadOptions,
    policy: usbguard_core::policy::Policy,
    _daemon_identity: PeerIdentity,
) -> ExitCode {
    eprintln!(
        "usbguard-daemon requires Linux (/sys + NETLINK_KOBJECT_UEVENT) for live enforcement; use --dry-run on non-Linux hosts (loaded {} rule(s) from {}, mode={:?})",
        policy.rules.len(),
        cfg.policy_path.display(),
        cfg.mode
    );
    ExitCode::FAILURE
}
