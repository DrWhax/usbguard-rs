#![forbid(unsafe_code)]

//! `usbguard-tray`: menubar tray icon (Linux StatusNotifierItem via `ksni`) and compact
//! `egui` popup window for reviewing and approving USB devices.
//!
//! On Wayland compositors such as Niri, Hyprland, and Sway, `--start-hidden` runs a
//! zero-GPU headless tray process and spawns `usbguard-tray --popup` on demand when the
//! user clicks the menubar icon, avoiding Wayland `xdg_toplevel` hide limitations.

mod app;
mod client;
mod icon;
mod tray;
mod wm;

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::mpsc;

use eframe::egui;

use crate::app::UsbGuardApp;
use crate::client::{DaemonTransport, spawn_daemon_worker};
use crate::icon::{ICON_SIZE, shield_icon_rgba};
use crate::tray::{TrayHandle, UiCommand};
use crate::wm::{APP_ID, WindowManager, detect_window_manager};

fn main() -> ExitCode {
    let mut transport = DaemonTransport::DbusSystem;
    let mut start_hidden = false;
    let mut popup_only = false;

    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--session-bus" => transport = DaemonTransport::DbusSession,
            "--varlink" => {
                let Some(path) = args.next() else {
                    eprintln!("error: --varlink requires a socket path");
                    return ExitCode::FAILURE;
                };
                transport = DaemonTransport::Varlink(PathBuf::from(path));
            }
            "--start-hidden" => start_hidden = true,
            "--popup" => popup_only = true,
            "--help" | "-h" => {
                println!(
                    "usbguard-tray [OPTIONS]\n  \
--session-bus        Connect to D-Bus session bus instead of system bus\n  \
--varlink <PATH>     Connect to usbguard-daemon Varlink Unix socket\n  \
--start-hidden       Run menubar tray in background and spawn popup window on click\n  \
--popup              Open only the egui popup window (no tray icon; Esc closes)"
                );
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("error: unknown argument: {other}");
                return ExitCode::FAILURE;
            }
        }
    }

    let wm = detect_window_manager();

    // With `--start-hidden`, run a lightweight StatusNotifierItem tray host without
    // creating a hidden Wayland/OpenGL window. Clicking the tray icon spawns `--popup`.
    if start_hidden && !popup_only {
        return run_tray_host_linux(&transport, wm);
    }

    run_egui_window(&transport, wm, popup_only)
}

fn run_egui_window(transport: &DaemonTransport, wm: WindowManager, popup_only: bool) -> ExitCode {
    let icon_data = egui::IconData {
        rgba: shield_icon_rgba(false),
        width: u32::try_from(ICON_SIZE).unwrap_or(32),
        height: u32::try_from(ICON_SIZE).unwrap_or(32),
    };

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("usbguard-rs")
            .with_app_id(APP_ID)
            .with_inner_size([520.0, 580.0])
            .with_min_inner_size([400.0, 380.0])
            .with_icon(icon_data),
        ..eframe::NativeOptions::default()
    };

    let transport_owned = transport.clone();
    let res = eframe::run_native(
        "usbguard-rs",
        options,
        Box::new(move |cc| {
            cc.egui_ctx.set_visuals(egui::Visuals::dark());
            let ctx_worker = cc.egui_ctx.clone();
            let ctx_tray = cc.egui_ctx.clone();

            let (cmd_tx, ev_rx) = spawn_daemon_worker(
                transport_owned.clone(),
                Box::new(move || ctx_worker.request_repaint()),
            );
            let (ui_tx, ui_rx) = mpsc::channel::<UiCommand>();
            let tray = if popup_only {
                None
            } else {
                Some(TrayHandle::spawn(
                    cmd_tx.clone(),
                    ui_tx,
                    Box::new(move || ctx_tray.request_repaint()),
                ))
            };

            Ok(Box::new(UsbGuardApp::new(
                &transport_owned,
                wm,
                popup_only,
                cmd_tx,
                ev_rx,
                ui_rx,
                tray,
            )))
        }),
    );

    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: failed to start usbguard-tray: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Lightweight Linux menubar host (`--start-hidden`): keeps the StatusNotifierItem tray
/// active with zero GPU/Wayland surface overhead, and spawns `usbguard-tray --popup`
/// on demand when clicked (ideal for Niri, Hyprland, Sway, Waybar, and KDE).
enum InstanceLockError {
    AlreadyRunning,
    Unavailable(String),
}

fn acquire_instance_lock() -> Result<std::fs::File, InstanceLockError> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    // No O_NOFOLLOW needed: the directory was verified to be private (0700, ours).

    let runtime_dir = env::var_os("XDG_RUNTIME_DIR")
        .map(std::path::PathBuf::from)
        .ok_or_else(|| InstanceLockError::Unavailable(String::from("XDG_RUNTIME_DIR is not set")))?;
    let meta = std::fs::metadata(&runtime_dir)
        .map_err(|e| InstanceLockError::Unavailable(format!("{}: {e}", runtime_dir.display())))?;
    let self_uid = std::fs::metadata("/proc/self").map(|m| m.uid()).unwrap_or(u32::MAX);
    if meta.uid() != self_uid || meta.permissions().mode() & 0o077 != 0 {
        return Err(InstanceLockError::Unavailable(format!(
            "{} is not a private per-user directory",
            runtime_dir.display()
        )));
    }
    let lock_path = runtime_dir.join("usbguard-tray.lock");
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(&lock_path)
        .map_err(|e| InstanceLockError::Unavailable(format!("{}: {e}", lock_path.display())))?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(std::fs::TryLockError::WouldBlock) => Err(InstanceLockError::AlreadyRunning),
        Err(std::fs::TryLockError::Error(e)) => {
            Err(InstanceLockError::Unavailable(format!("{}: {e}", lock_path.display())))
        }
    }
}

fn run_tray_host_linux(transport: &DaemonTransport, wm: WindowManager) -> ExitCode {
    use std::process::{Child, Command};
    use std::time::Duration;

    use crate::client::DaemonEvent;
    use crate::wm::try_focus_existing_popup;

    // Single-instance guard: an exclusive `flock` on a file inside the per-user
    // `$XDG_RUNTIME_DIR` (mode 0700). Unlike an abstract socket name (a namespace
    // shared by every local user), another user cannot pre-claim this lock and make
    // the victim's tray exit silently. The kernel drops the lock when we exit.
    let _instance_lock = match acquire_instance_lock() {
        Ok(lock) => lock,
        Err(InstanceLockError::AlreadyRunning) => {
            eprintln!("usbguard-tray is already running in this session; exiting duplicate instance");
            return ExitCode::SUCCESS;
        }
        Err(InstanceLockError::Unavailable(reason)) => {
            eprintln!("warning: single-instance lock unavailable ({reason}); opening popup window directly");
            return run_egui_window(transport, wm, false);
        }
    };

    let (cmd_tx, ev_rx) = spawn_daemon_worker(transport.clone(), Box::new(|| {}));
    let (ui_tx, ui_rx) = mpsc::channel::<UiCommand>();
    let tray = TrayHandle::spawn(cmd_tx, ui_tx, Box::new(|| {}));

    if !tray.is_active() {
        eprintln!(
            "warning: no StatusNotifierItem tray host found ({}); opening popup window directly",
            wm.label()
        );
        return run_egui_window(transport, wm, false);
    }

    let mut popup_child: Option<Child> = None;

    let spawn_popup = |transport: &DaemonTransport| -> Option<Child> {
        let exe = env::current_exe().ok()?;
        let mut cmd = Command::new(exe);
        cmd.arg("--popup");
        match transport {
            DaemonTransport::DbusSystem => {}
            DaemonTransport::DbusSession => {
                cmd.arg("--session-bus");
            }
            DaemonTransport::Varlink(path) => {
                cmd.arg("--varlink").arg(path);
            }
        }
        match cmd.spawn() {
            Ok(child) => Some(child),
            Err(e) => {
                eprintln!("warning: failed to launch usbguard-tray --popup: {e}");
                None
            }
        }
    };

    loop {
        // Reap finished popup process if closed by the user.
        if let Some(ref mut child) = popup_child
            && let Ok(Some(_)) = child.try_wait()
        {
            popup_child = None;
        }

        // Forward daemon snapshots to the StatusNotifierItem tray icon & menu.
        while let Ok(ev) = ev_rx.try_recv() {
            if let DaemonEvent::Snapshot {
                devices, thunderbolt, ..
            } = ev
            {
                tray.update_devices(devices, thunderbolt);
            }
        }

        match ui_rx.recv_timeout(Duration::from_millis(150)) {
            Ok(UiCommand::ShowWindow) => {
                if popup_child.is_some() {
                    let _ = try_focus_existing_popup(wm);
                } else {
                    popup_child = spawn_popup(transport);
                }
            }
            Ok(UiCommand::ToggleWindow) => {
                if let Some(mut child) = popup_child.take() {
                    let _ = child.kill();
                    let _ = child.wait();
                } else {
                    popup_child = spawn_popup(transport);
                }
            }
            Ok(UiCommand::Quit) => {
                if let Some(mut child) = popup_child.take() {
                    let _ = child.kill();
                    let _ = child.wait();
                }
                return ExitCode::SUCCESS;
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => return ExitCode::SUCCESS,
        }
    }
}
