#![forbid(unsafe_code)]

//! `usbguard-daemon`: single-threaded, level-triggered USB authorization daemon.
//!
//! Supports:
//! - `--headless`: Minimal synchronous Linux `poll()` loop (`netlink_fd` + `signalfd` + optional `--varlink`)
//! - `--varlink <path>`: Varlink Unix socket control plane (`SO_PEERCRED` + `SO_PEERGROUPS`)
//! - `--desktop` (`--features desktop`): Single-threaded Tokio runtime hosting D-Bus
//!   (`zbus`) + async Polkit + non-blocking async Varlink + `AsyncFd` netlink + signals + TTL timer.

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

use usbguard_core::audit::PeerIdentity;
use usbguard_daemon::control::ControlMode;
use usbguard_daemon::varlink_server::VarlinkAcl;
use usbguard_sysfs::policy_fs::{PolicyLoadOptions, load_policy_path};
use usbguard_sysfs::tb_keys::FileKeyStore;

struct CliConfig {
    mode: ControlMode,
    policy_path: PathBuf,
    sysfs_root: PathBuf,
    state_dir: PathBuf,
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
        sysfs_root: PathBuf::from("/sys"),
        state_dir: PathBuf::from("/var/lib/usbguard-rs"),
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
            "--sysfs-root" => {
                let Some(p) = args.next() else {
                    eprintln!("error: --sysfs-root requires a path");
                    return ExitCode::FAILURE;
                };
                cfg.sysfs_root = PathBuf::from(p);
            }
            "--state-dir" => {
                let Some(p) = args.next() else {
                    eprintln!("error: --state-dir requires a path");
                    return ExitCode::FAILURE;
                };
                cfg.state_dir = PathBuf::from(p);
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
            "--allow-read-gid" => {
                let Some(v) = args.next().and_then(|s| s.parse::<u32>().ok()) else {
                    eprintln!("error: --allow-read-gid requires a numeric GID");
                    return ExitCode::FAILURE;
                };
                cfg.varlink_acl.read_gids.push(v);
            }
            "--allow-modify-uid" => {
                let Some(v) = args.next().and_then(|s| s.parse::<u32>().ok()) else {
                    eprintln!("error: --allow-modify-uid requires a numeric UID");
                    return ExitCode::FAILURE;
                };
                cfg.varlink_acl.modify_uids.push(v);
            }
            "--allow-thunderbolt-uid" => {
                let Some(v) = args.next().and_then(|s| s.parse::<u32>().ok()) else {
                    eprintln!("error: --allow-thunderbolt-uid requires a numeric UID");
                    return ExitCode::FAILURE;
                };
                cfg.varlink_acl.thunderbolt_uids.push(v);
            }
            "--allow-thunderbolt-gid" => {
                let Some(v) = args.next().and_then(|s| s.parse::<u32>().ok()) else {
                    eprintln!("error: --allow-thunderbolt-gid requires a numeric GID");
                    return ExitCode::FAILURE;
                };
                cfg.varlink_acl.thunderbolt_gids.push(v);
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
--headless               Sync poll() mode (SIGHUP reload + optional --varlink, default)\n  \
--desktop                Single-thread async D-Bus + async Polkit + async Varlink + netlink\n  \
--session-bus            Use D-Bus session bus instead of system bus (testing)\n  \
--varlink <PATH>         Bind Varlink Unix socket (SO_PEERCRED + SO_PEERGROUPS)\n  \
--allow-read-uid <UID>   Grant Varlink read access to UID\n  \
--allow-read-gid <GID>   Grant Varlink read access to GID\n  \
--allow-modify-uid <UID> Grant Varlink modify access to UID\n  \
--allow-modify-gid <GID> Grant Varlink modify access to GID\n  \
--allow-thunderbolt-uid <UID> Grant Varlink Thunderbolt approval (PCIe access) to UID\n  \
--allow-thunderbolt-gid <GID> Grant Varlink Thunderbolt approval (PCIe access) to GID\n  \
--policy <PATH>          Path to strict TOML policy file or directory\n  \
--sysfs-root <PATH>      Sysfs root directory (default: /sys)\n  \
--state-dir <PATH>       State directory for Thunderbolt keys (default: /var/lib/usbguard-rs)\n  \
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
    warn_if_kernel_authorizes_by_default(&cfg.sysfs_root);
    report_thunderbolt_state(&cfg.sysfs_root, policy.thunderbolt.defaults.boot_acl);

    if cfg.dry_run {
        println!(
            "dry-run ok: loaded {} rule(s) and {} thunderbolt rule(s) from {} (mode={:?}, sysfs={}, varlink={:?}, hide_pii={})",
            policy.rules.len(),
            policy.thunderbolt.rules.len(),
            cfg.policy_path.display(),
            cfg.mode,
            cfg.sysfs_root.display(),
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

#[cfg(feature = "desktop")]
fn run_desktop_linux(
    cfg: &CliConfig,
    load_opts: PolicyLoadOptions,
    policy: usbguard_core::policy::Policy,
    daemon_identity: PeerIdentity,
) -> ExitCode {
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};
    use tokio::signal::unix::{SignalKind, signal};
    use usbguard_core::uevent::UEventAction;
    use usbguard_daemon::dbus::DbusManager;
    use usbguard_daemon::reconciler::{ReconcileMode, Reconciler};
    use usbguard_daemon::varlink_server::run_async_varlink;
    use usbguard_sysfs::UEventWakeup;
    use usbguard_sysfs::journald::AuditSink;
    use usbguard_sysfs::linux::{AsyncLinuxUEventSocket, LinuxSysFs, sd_notify_ready};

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
        let audit_sink = AuditSink::new();
        // Open and bind the netlink uevent socket BEFORE initial enumeration (matching
        // headless mode) so devices plugged in during startup or D-Bus setup are queued
        // rather than missed.
        let uevent_async = match AsyncLinuxUEventSocket::open() {
            Ok(fd) => fd,
            Err(e) => {
                eprintln!("error: failed to open async netlink uevent socket: {e}");
                return ExitCode::FAILURE;
            }
        };

        let backend = LinuxSysFs::new(&cfg.sysfs_root);
        let mut rec = Reconciler::new(backend, policy, daemon_identity, cfg.hide_pii);
        rec.set_key_store(Box::new(FileKeyStore::in_state_dir(&cfg.state_dir, cfg.check_permissions)));
        if let Err(err) = initial_enumeration(&mut rec) {
            eprintln!("error: initial sysfs enumeration failed: {err}");
            return ExitCode::FAILURE;
        }
        for r in rec.audit_log() {
            audit_sink.emit(r);
        }
        let mut emitted = rec.audit_next_seq();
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

        let mut sighup = match signal(SignalKind::hangup()) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("error: failed to register SIGHUP handler: {e}");
                return ExitCode::FAILURE;
            }
        };
        let mut sigterm = match signal(SignalKind::terminate()) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("error: failed to register SIGTERM handler: {e}");
                return ExitCode::FAILURE;
            }
        };
        let mut sigint = match signal(SignalKind::interrupt()) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("error: failed to register SIGINT handler: {e}");
                return ExitCode::FAILURE;
            }
        };
        let mut ttl_tick = tokio::time::interval(Duration::from_secs(2));

        sd_notify_ready();

        loop {
            tokio::select! {
                _ = sigterm.recv() => break,
                _ = sigint.recv() => break,
                _ = sighup.recv() => {
                    match load_policy_path(&cfg.policy_path, load_opts) {
                        Ok(new_policy) => {
                            if let Ok(mut guard) = shared.lock()
                                && let Err(e) = guard.reload_policy(new_policy, daemon_identity, Instant::now())
                            {
                                eprintln!("error: reconcile after SIGHUP failed: {e}");
                            }
                        }
                        Err(e) => {
                            eprintln!("error: SIGHUP policy reload rejected (keeping previous policy): {e}");
                        }
                    }
                }
                _ = ttl_tick.tick() => {
                    if let Ok(mut guard) = shared.lock()
                        && let Err(e) = guard.expire_overrides_if_needed(Instant::now())
                    {
                        eprintln!("warning: override expiration reconcile failed: {e}");
                    }
                }
                ev = uevent_async.next_wakeup() => {
                    match ev {
                        Ok(UEventWakeup::Overflow) => {
                            eprintln!("warning: netlink ENOBUFS; running full sysfs reconciliation");
                            if let Ok(mut rec_guard) = shared.lock()
                                && let Err(e) = rec_guard.reconcile_all(ReconcileMode::Runtime, Instant::now())
                            {
                                eprintln!("error: overflow reconciliation failed: {e}");
                            }
                            if let Ok(iface_ref) = conn
                                .object_server()
                                .interface::<_, DbusManager<LinuxSysFs>>("/org/usbguardrs1/Manager")
                                .await
                            {
                                let _ = DbusManager::<LinuxSysFs>::device_changed(
                                    iface_ref.signal_emitter(),
                                    "*",
                                )
                                .await;
                            }
                        }
                        Ok(UEventWakeup::Device(dev_ev)) => {
                            if dev_ev.subsystem == "thunderbolt" {
                                if let Ok(mut rec_guard) = shared.lock()
                                    && let Err(e) = rec_guard.reconcile_thunderbolt(ReconcileMode::Runtime, Instant::now())
                                {
                                    eprintln!("warning: thunderbolt reconciliation: {e}");
                                }
                            } else if matches!(dev_ev.action, UEventAction::Add | UEventAction::Change)
                                && let Ok(mut rec_guard) = shared.lock()
                                && let Err(e) = rec_guard.reconcile_device(&dev_ev.devpath, ReconcileMode::Runtime, Instant::now())
                            {
                                eprintln!("warning: failed to reconcile {}: {e}", dev_ev.devpath);
                            }
                            if let Ok(iface_ref) = conn
                                .object_server()
                                .interface::<_, DbusManager<LinuxSysFs>>("/org/usbguardrs1/Manager")
                                .await
                            {
                                let _ = DbusManager::<LinuxSysFs>::device_changed(
                                    iface_ref.signal_emitter(),
                                    &dev_ev.devpath,
                                )
                                .await;
                            }
                        }
                        Ok(_) => {}
                        Err(e) => {
                            eprintln!("warning: netlink recv error: {e}");
                            // Brief backoff prevents a tight log/CPU spin if an unrecoverable
                            // socket error occurs while EPOLLET readiness remains asserted.
                            tokio::time::sleep(Duration::from_millis(50)).await;
                        }
                    }
                }
            }

            if let Ok(rec_guard) = shared.lock() {
                for r in rec_guard.audit_since(emitted) {
                    audit_sink.emit(r);
                }
                emitted = rec_guard.audit_next_seq();
            }
        }

        // Flush any remaining audit records emitted by D-Bus/Varlink right before shutdown.
        if let Ok(rec_guard) = shared.lock() {
            for r in rec_guard.audit_since(emitted) {
                audit_sink.emit(r);
            }
        }

        ExitCode::SUCCESS
    })
}

/// Warns when the kernel authorizes new USB devices by default.
///
/// Until the daemon has written `authorized_default` to every controller, the kernel
/// default (`usbcore.authorized_default`) decides. With `1` or `-1`, devices present at
/// boot, and devices behind a controller that appears at runtime (Thunderbolt/USB4
/// docks, PCIe hotplug), get drivers bound before the daemon can deauthorize them.
fn warn_if_kernel_authorizes_by_default(sysfs_root: &std::path::Path) {
    let p = sysfs_root.join("module/usbcore/parameters/authorized_default");
    let Ok(raw) = std::fs::read_to_string(&p) else {
        return;
    };
    let value = raw.trim();
    if value != "0" && value != "2" {
        eprintln!(
            "warning: usbcore.authorized_default={value}: the kernel authorizes USB devices \
before usbguard-rs runs (at boot and behind hot-added controllers). Add \
usbcore.authorized_default=0 (or 2 to trust internal ports) to the kernel command line."
        );
    }
}

/// Reports each Thunderbolt/USB4 domain and warns about host settings that weaken
/// Thunderbolt protection (security level `none`, no IOMMU DMA protection, a firmware
/// `boot_acl`, `boltd`). Read-only: the daemon does not authorize Thunderbolt devices.
fn report_thunderbolt_state(
    sysfs_root: &std::path::Path,
    boot_acl_mode: usbguard_core::thunderbolt::BootAclMode,
) {
    use usbguard_sysfs::ThunderboltBackend;
    use usbguard_sysfs::linux::LinuxSysFs;

    let domains = match LinuxSysFs::new(sysfs_root).list_thunderbolt_domains() {
        Ok(d) => d,
        Err(e) => {
            eprintln!("warning: thunderbolt: cannot read domains: {e}");
            return;
        }
    };
    for d in &domains {
        let acl = d.boot_acl.as_ref().map_or_else(
            || String::from("n/a"),
            |a| a.entries.len().saturating_add(a.invalid_entries).to_string(),
        );
        eprintln!(
            "thunderbolt: {} security={} iommu_dma_protection={} deauthorization={} boot_acl_entries={acl}",
            d.name,
            d.security,
            u8::from(d.iommu_dma_protection),
            u8::from(d.deauthorization),
        );
    }
    let bolt = usbguard_sysfs::thunderbolt::bolt_status(std::path::Path::new("/"));
    for w in usbguard_core::thunderbolt::host_warnings(&domains, &bolt, boot_acl_mode) {
        eprintln!("warning: thunderbolt: {w}");
    }
}

/// Runs the startup reconciliation pass.
///
/// Per-device failures are NOT fatal: those devices have already been handled
/// fail-closed by the reconciler, and exiting here would leave every other device
/// in whatever state the kernel authorized it at boot (and stop enforcement
/// entirely under `Restart=on-failure` start limits). Only a failure to enumerate
/// `/sys/bus/usb/devices` at all is fatal.
fn initial_enumeration<B: usbguard_sysfs::SysFsBackend + usbguard_sysfs::ThunderboltBackend>(
    rec: &mut usbguard_daemon::reconciler::Reconciler<B>,
) -> Result<(), usbguard_sysfs::SysFsError> {
    use usbguard_daemon::reconciler::ReconcileMode;
    match rec.reconcile_all(ReconcileMode::InitialEnumeration, std::time::Instant::now()) {
        Err(usbguard_sysfs::SysFsError::PartialFailure(detail)) => {
            eprintln!(
                "warning: some devices failed initial reconciliation and were deauthorized: {detail}"
            );
            Ok(())
        }
        other => other,
    }
}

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

    use std::os::fd::AsRawFd;
    use std::time::Instant;
    use usbguard_core::uevent::UEventAction;
    use usbguard_daemon::reconciler::{ReconcileMode, Reconciler};
    use usbguard_daemon::varlink_server::{bind_varlink_socket, handle_varlink_stream};
    use usbguard_sysfs::UEventWakeup;
    use usbguard_sysfs::journald::AuditSink;
    use usbguard_sysfs::linux::{LinuxEventLoop, LinuxSysFs, sd_notify_ready};

    let audit_sink = AuditSink::new();
    let varlink_listener = match cfg.varlink_socket {
        Some(ref p) => match bind_varlink_socket(p) {
            Ok(l) => {
                if let Err(e) = l.set_nonblocking(true) {
                    eprintln!("error: failed to set varlink listener nonblocking: {e}");
                    return ExitCode::FAILURE;
                }
                Some(l)
            }
            Err(e) => {
                eprintln!("error: failed to bind varlink socket {}: {e}", p.display());
                return ExitCode::FAILURE;
            }
        },
        None => None,
    };

    let event_loop = match LinuxEventLoop::new(varlink_listener.as_ref().map(AsRawFd::as_raw_fd)) {
        Ok(el) => el,
        Err(err) => {
            eprintln!("error: failed to initialize netlink/signalfd event loop: {err}");
            return ExitCode::FAILURE;
        }
    };

    let backend = LinuxSysFs::new(&cfg.sysfs_root);
    let mut reconciler = Reconciler::new(backend, policy, daemon_identity, cfg.hide_pii);
    reconciler.set_key_store(Box::new(FileKeyStore::in_state_dir(&cfg.state_dir, cfg.check_permissions)));

    if let Err(err) = initial_enumeration(&mut reconciler) {
        eprintln!("error: initial sysfs enumeration failed: {err}");
        return ExitCode::FAILURE;
    }
    for rec in reconciler.audit_log() {
        audit_sink.emit(rec);
    }

    sd_notify_ready();

    let mut emitted = reconciler.audit_next_seq();
    loop {
        match event_loop.next_wakeup() {
            Ok(UEventWakeup::ShutdownSignal) => break,
            Ok(UEventWakeup::Tick) => {
                if let Err(err) = reconciler.expire_overrides_if_needed(Instant::now()) {
                    eprintln!("warning: override expiration reconcile failed: {err}");
                }
            }
            Ok(UEventWakeup::VarlinkReady) => {
                if let Some(ref listener) = varlink_listener
                    && let Ok((mut stream, _)) = listener.accept()
                {
                    let _ = stream.set_nonblocking(false);
                    if let Err(e) = handle_varlink_stream(
                        &mut stream,
                        &mut reconciler,
                        &cfg.varlink_acl,
                        &cfg.policy_path,
                        load_opts,
                        Instant::now(),
                    ) {
                        eprintln!("warning: varlink client error: {e}");
                    }
                }
            }
            Ok(UEventWakeup::ReloadSignal) => match load_policy_path(&cfg.policy_path, load_opts) {
                Ok(new_policy) => {
                    if let Err(err) =
                        reconciler.reload_policy(new_policy, daemon_identity, Instant::now())
                    {
                        eprintln!("error: reconcile after reload failed: {err}");
                    }
                }
                Err(err) => {
                    eprintln!(
                        "error: SIGHUP policy reload rejected (keeping previous policy): {err}"
                    );
                }
            },
            Ok(UEventWakeup::Overflow) => {
                eprintln!("warning: netlink ENOBUFS overflow; running full sysfs reconciliation");
                if let Err(err) = reconciler.reconcile_all(ReconcileMode::Runtime, Instant::now()) {
                    eprintln!("error: overflow reconciliation failed: {err}");
                }
            }
            Ok(UEventWakeup::Device(ev)) => {
                if ev.subsystem == "thunderbolt" {
                    if let Err(err) = reconciler.reconcile_thunderbolt(ReconcileMode::Runtime, Instant::now()) {
                        eprintln!("warning: thunderbolt reconciliation: {err}");
                    }
                } else if matches!(ev.action, UEventAction::Add | UEventAction::Change)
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

        for rec in reconciler.audit_since(emitted) {
            audit_sink.emit(rec);
        }
        emitted = reconciler.audit_next_seq();
    }

    ExitCode::SUCCESS
}
