#![forbid(unsafe_code)]

//! `usbguard-tray`: menubar tray icon (Linux StatusNotifierItem via `ksni`) and compact
//! `egui` popup window for reviewing and approving USB devices.

mod app;
mod client;
mod icon;
mod tray;

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::mpsc;

use eframe::egui;

use crate::app::UsbGuardApp;
use crate::client::{DaemonTransport, spawn_daemon_worker};
use crate::icon::{ICON_SIZE, shield_icon_rgba};
use crate::tray::{TrayHandle, UiCommand};

fn main() -> ExitCode {
    let mut transport = DaemonTransport::DbusSystem;
    let mut start_hidden = false;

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
            "--help" | "-h" => {
                println!(
                    "usbguard-tray [OPTIONS]\n  \
--session-bus        Connect to D-Bus session bus instead of system bus\n  \
--varlink <PATH>     Connect to usbguard-daemon Varlink Unix socket\n  \
--start-hidden       Start minimized to the menubar tray icon"
                );
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("error: unknown argument: {other}");
                return ExitCode::FAILURE;
            }
        }
    }

    let icon_data = egui::IconData {
        rgba: shield_icon_rgba(false),
        width: u32::try_from(ICON_SIZE).unwrap_or(32),
        height: u32::try_from(ICON_SIZE).unwrap_or(32),
    };

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("usbguard-rs")
            .with_inner_size([500.0, 560.0])
            .with_min_inner_size([400.0, 380.0])
            .with_visible(!start_hidden)
            .with_icon(icon_data),
        ..eframe::NativeOptions::default()
    };

    let res = eframe::run_native(
        "usbguard-rs",
        options,
        Box::new(move |cc| {
            cc.egui_ctx.set_visuals(egui::Visuals::dark());
            let ctx_worker = cc.egui_ctx.clone();
            let ctx_tray = cc.egui_ctx.clone();

            let (cmd_tx, ev_rx) = spawn_daemon_worker(
                transport.clone(),
                Box::new(move || ctx_worker.request_repaint()),
            );
            let (ui_tx, ui_rx) = mpsc::channel::<UiCommand>();
            let tray = TrayHandle::spawn(
                cmd_tx.clone(),
                ui_tx,
                Box::new(move || ctx_tray.request_repaint()),
            );

            Ok(Box::new(UsbGuardApp::new(
                &transport,
                cmd_tx,
                ev_rx,
                ui_rx,
                tray,
                start_hidden,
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
