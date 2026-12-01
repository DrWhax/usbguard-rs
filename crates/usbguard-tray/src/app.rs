//! Compact `egui` / `eframe` popup window for browsing USB devices, approving
//! temporary or permanent access, and inspecting active policy rules.

use std::sync::mpsc::{Receiver, Sender};

use eframe::egui::{self, Color32, CornerRadius, RichText, Stroke, ViewportCommand};
use usbguard_core::policy::Action;

use crate::client::{DaemonCommand, DaemonEvent, DaemonTransport, DeviceInfo, RuleInfo, ThunderboltInfo};
use crate::icon::{describe_interface, has_keyboard_risk};
use crate::tray::{TrayHandle, UiCommand};
use crate::wm::WindowManager;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveTab {
    Devices,
    Rules,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DeviceFilter {
    All,
    BlockedOnly,
}

pub struct UsbGuardApp {
    transport_label: String,
    wm: WindowManager,
    popup_only: bool,
    cmd_tx: Sender<DaemonCommand>,
    ev_rx: Receiver<DaemonEvent>,
    ui_rx: Receiver<UiCommand>,
    tray: Option<TrayHandle>,

    devices: Vec<DeviceInfo>,
    thunderbolt: Vec<ThunderboltInfo>,
    rules: Vec<RuleInfo>,
    tab: ActiveTab,
    filter: DeviceFilter,
    search: String,
    show_controllers: bool,
    pin_permanent_to_port: bool,

    status_banner: Option<(bool, String)>,
    window_visible: bool,
    quitting: bool,
}

impl UsbGuardApp {
    #[must_use]
    pub fn new(
        transport: &DaemonTransport,
        wm: WindowManager,
        popup_only: bool,
        cmd_tx: Sender<DaemonCommand>,
        ev_rx: Receiver<DaemonEvent>,
        ui_rx: Receiver<UiCommand>,
        tray: Option<TrayHandle>,
    ) -> Self {
        Self {
            transport_label: transport.label(),
            wm,
            popup_only,
            cmd_tx,
            ev_rx,
            ui_rx,
            tray,
            devices: Vec::new(),
            thunderbolt: Vec::new(),
            rules: Vec::new(),
            tab: ActiveTab::Devices,
            filter: DeviceFilter::All,
            search: String::new(),
            show_controllers: false,
            pin_permanent_to_port: false,
            status_banner: None,
            window_visible: true,
            quitting: false,
        }
    }

    fn tray_is_active(&self) -> bool {
        self.tray.as_ref().is_some_and(TrayHandle::is_active)
    }

    fn drain_events(&mut self, ctx: &egui::Context) {
        while let Ok(ev) = self.ev_rx.try_recv() {
            match ev {
                DaemonEvent::Snapshot {
                    devices,
                    rules,
                    thunderbolt,
                } => {
                    if let Some(ref tray) = self.tray {
                        tray.update_devices(devices.clone(), thunderbolt.clone());
                    }
                    self.devices = devices;
                    self.thunderbolt = thunderbolt;
                    if let Some(r) = rules {
                        self.rules = r;
                    }
                }
                DaemonEvent::ActionOk(msg) => {
                    self.status_banner = Some((false, msg));
                }
                DaemonEvent::Error(err) => {
                    self.status_banner = Some((true, err));
                }
            }
        }

        while let Ok(cmd) = self.ui_rx.try_recv() {
            match cmd {
                UiCommand::ShowWindow => {
                    self.window_visible = true;
                    ctx.send_viewport_cmd(ViewportCommand::Visible(true));
                    ctx.send_viewport_cmd(ViewportCommand::Focus);
                    let _ = self.cmd_tx.send(DaemonCommand::Refresh);
                }
                UiCommand::ToggleWindow => {
                    self.window_visible = !self.window_visible;
                    ctx.send_viewport_cmd(ViewportCommand::Visible(self.window_visible));
                    if self.window_visible {
                        ctx.send_viewport_cmd(ViewportCommand::Focus);
                        let _ = self.cmd_tx.send(DaemonCommand::Refresh);
                    }
                }
                UiCommand::Quit => {
                    self.quitting = true;
                    ctx.send_viewport_cmd(ViewportCommand::Close);
                }
            }
        }
    }

    fn blocked_count(&self) -> usize {
        self.devices
            .iter()
            .filter(|d| !d.is_controller && !d.authorized)
            .count()
            .saturating_add(self.thunderbolt.iter().filter(|t| t.is_blocked()).count())
    }

    fn allowed_count(&self) -> usize {
        self.devices
            .iter()
            .filter(|d| !d.is_controller && d.authorized)
            .count()
            .saturating_add(self.thunderbolt.iter().filter(|t| t.is_authorized()).count())
    }

    /// Thunderbolt/USB4 devices: PCIe access, separate actions and Polkit prompts.
    fn render_thunderbolt_section(&mut self, ui: &mut egui::Ui) {
        if self.thunderbolt.is_empty() {
            return;
        }
        ui.label(
            RichText::new("Thunderbolt / USB4 (PCIe access)")
                .strong()
                .size(13.0)
                .color(Color32::from_rgb(170, 190, 235)),
        );
        ui.add_space(2.0);
        let mut list = self.thunderbolt.clone();
        list.sort_by(|a, b| b.is_blocked().cmp(&a.is_blocked()).then_with(|| a.name.cmp(&b.name)));
        for tb in &list {
            if self.filter == DeviceFilter::BlockedOnly && !tb.is_blocked() {
                continue;
            }
            self.render_thunderbolt_card(ui, tb);
            ui.add_space(6.0);
        }
        ui.add_space(4.0);
        ui.separator();
        ui.add_space(4.0);
    }

    fn render_thunderbolt_card(&mut self, ui: &mut egui::Ui, tb: &ThunderboltInfo) {
        let (badge, badge_bg, border, fill) = if !tb.enforced {
            (
                "NOT ENFORCED",
                Color32::from_rgb(95, 100, 110),
                Color32::from_rgb(80, 86, 96),
                Color32::from_rgb(30, 32, 36),
            )
        } else if tb.is_authorized() {
            (
                "ALLOWED",
                Color32::from_rgb(32, 140, 94),
                Color32::from_rgb(46, 130, 96),
                Color32::from_rgb(28, 34, 34),
            )
        } else {
            (
                "BLOCKED",
                Color32::from_rgb(212, 118, 20),
                Color32::from_rgb(218, 128, 28),
                Color32::from_rgb(42, 32, 24),
            )
        };
        let muted = Color32::from_rgb(155, 160, 170);

        egui::Frame::NONE
            .fill(fill)
            .stroke(Stroke::new(1.0_f32, border))
            .corner_radius(CornerRadius::same(6))
            .inner_margin(10.0)
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    egui::Frame::NONE
                        .fill(badge_bg)
                        .corner_radius(CornerRadius::same(4))
                        .inner_margin(egui::Margin::symmetric(6, 2))
                        .show(ui, |ui| {
                            ui.label(RichText::new(badge).size(10.5).strong().color(Color32::WHITE));
                        });
                    ui.label(RichText::new(tb.display_name()).strong().size(14.0));
                });
                ui.add_space(3.0);
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new(format!("ID {}", tb.device_id)).monospace().size(11.5));
                    ui.label(RichText::new(format!("UUID {}…", tb.short_uuid())).monospace().size(11.5));
                    if let Some(g) = tb.generation {
                        ui.label(RichText::new(format!("Gen {g}")).size(11.5));
                    }
                    ui.label(
                        RichText::new(format!("{} · security {}", tb.domain, tb.security))
                            .size(11.0)
                            .color(muted),
                    );
                });

                // Status notes.
                if let Some(reason) = &tb.not_enforced_reason {
                    ui.label(
                        RichText::new(format!("Not enforced: {reason}."))
                            .size(11.5)
                            .color(muted),
                    );
                }
                if tb.challenge_failed {
                    ui.label(
                        RichText::new(
                            "Key check failed: this may not be the device you enrolled. It stays blocked until reconnected.",
                        )
                        .size(11.5)
                        .strong()
                        .color(Color32::from_rgb(240, 110, 110)),
                    );
                }
                if tb.enforced && tb.is_secure() {
                    let key_text = match (tb.key_supported, tb.key_stored) {
                        (false, _) => "Device does not support secure connect.",
                        (true, Some(true)) if tb.authorized == 2 => "Key verified.",
                        (true, Some(true)) => "Key enrolled.",
                        (true, Some(false)) => "No key enrolled.",
                        (true, None) => "Key state unknown.",
                    };
                    ui.label(RichText::new(key_text).size(11.5).color(muted));
                }
                if let Some(ov) = &tb.override_info {
                    ui.label(
                        RichText::new(format!(
                            "Temporary {} for {} more min.",
                            ov.action,
                            ov.expires_in_secs.div_ceil(60)
                        ))
                        .size(11.5)
                        .color(muted),
                    );
                }
                let blocked_by_policy = tb.decision.as_ref().is_some_and(|d| d.action == "block");
                if tb.enforced && tb.is_authorized() && blocked_by_policy && !tb.revocable {
                    ui.label(
                        RichText::new("Blocked by policy, but this computer cannot revoke it: authorized until unplugged.")
                            .size(11.5)
                            .color(Color32::from_rgb(240, 160, 50)),
                    );
                }

                if !tb.enforced {
                    return;
                }
                if tb.challenge_failed {
                    // No allow buttons: the daemon refuses them for a device that
                    // failed its key check (it may be a copy).
                    return;
                }
                ui.add_space(6.0);
                ui.horizontal_wrapped(|ui| {
                    let permanent_label = if tb.is_secure() && tb.key_supported && tb.key_stored != Some(true) {
                        "Allow Permanently + enroll key"
                    } else {
                        "Allow Permanently"
                    };
                    if !tb.is_authorized() {
                        let temp_label = if tb.revocable { "Allow 1h" } else { "Allow until unplugged" };
                        if ui
                            .button(temp_label)
                            .on_hover_text("Gives the device PCIe access without a key check. Nothing is saved.")
                            .clicked()
                        {
                            let _ = self.cmd_tx.send(DaemonCommand::SetThunderboltOverride {
                                hash: tb.hash.clone(),
                                action: Action::Allow,
                                // Without deauthorization support the tunnel stays until
                                // unplug; the override only covers this connection.
                                ttl_secs: if tb.revocable { 3600 } else { 300 },
                                reason: String::from("gui-tb"),
                            });
                        }
                    }
                    let needs_permanent = !tb.is_authorized()
                        || tb.decision.as_ref().is_none_or(|d| d.action != "allow" || d.source.starts_with("TemporaryOverride"));
                    if needs_permanent
                        && ui
                            .button(
                                RichText::new(permanent_label)
                                    .strong()
                                    .color(Color32::from_rgb(110, 230, 170)),
                            )
                            .clicked()
                    {
                        let _ = self.cmd_tx.send(DaemonCommand::AllowThunderboltPermanently { hash: tb.hash.clone() });
                    }
                    if tb.is_authorized()
                        && tb.revocable
                        && ui
                            .button(RichText::new("Block 1h").color(Color32::from_rgb(240, 120, 120)))
                            .clicked()
                    {
                        let _ = self.cmd_tx.send(DaemonCommand::SetThunderboltOverride {
                            hash: tb.hash.clone(),
                            action: Action::Block,
                            ttl_secs: 3600,
                            reason: String::from("gui-tb-block"),
                        });
                    }
                });
            });
    }

    fn render_devices_tab(&mut self, ui: &mut egui::Ui) {
        let blocked_count = self.blocked_count();
        ui.horizontal_wrapped(|ui| {
            ui.selectable_value(&mut self.filter, DeviceFilter::All, "All");
            ui.selectable_value(
                &mut self.filter,
                DeviceFilter::BlockedOnly,
                format!("Blocked ({blocked_count})"),
            );
            ui.separator();
            ui.add(
                egui::TextEdit::singleline(&mut self.search)
                    .hint_text("Filter by name, ID, port...")
                    .desired_width(170.0),
            );
            ui.checkbox(&mut self.show_controllers, "Controllers");
        });

        ui.horizontal(|ui| {
            ui.checkbox(
                &mut self.pin_permanent_to_port,
                "Pin permanent rules to current USB port (via_port)",
            );
        });
        ui.add_space(4.0);

        let query = self.search.trim().to_ascii_lowercase();
        let mut filtered: Vec<DeviceInfo> = self
            .devices
            .iter()
            .filter(|d| self.show_controllers || !d.is_controller)
            .filter(|d| self.filter == DeviceFilter::All || !d.authorized)
            .filter(|d| {
                query.is_empty()
                    || d.name.to_ascii_lowercase().contains(&query)
                    || d.device_id.to_ascii_lowercase().contains(&query)
                    || d.port.to_ascii_lowercase().contains(&query)
                    || d.hash.to_ascii_lowercase().contains(&query)
            })
            .cloned()
            .collect();

        // Show blocked devices first so pending approvals are immediately visible.
        filtered.sort_by(|a, b| a.authorized.cmp(&b.authorized).then_with(|| a.port.cmp(&b.port)));

        if filtered.is_empty() && self.thunderbolt.is_empty() {
            ui.add_space(16.0);
            ui.centered_and_justified(|ui| {
                ui.label(
                    RichText::new("No matching USB devices.")
                        .color(Color32::from_rgb(150, 155, 165)),
                );
            });
            return;
        }

        egui::ScrollArea::vertical()
            .auto_shrink([false; 2])
            .show(ui, |ui| {
                self.render_thunderbolt_section(ui);
                for dev in filtered {
                    self.render_device_card(ui, &dev);
                    ui.add_space(6.0);
                }
            });
    }

    fn render_device_card(&mut self, ui: &mut egui::Ui, dev: &DeviceInfo) {
        let border_color = if dev.authorized {
            Color32::from_rgb(46, 130, 96)
        } else {
            Color32::from_rgb(218, 128, 28)
        };
        let fill_color = if dev.authorized {
            Color32::from_rgb(28, 34, 34)
        } else {
            Color32::from_rgb(42, 32, 24)
        };

        egui::Frame::NONE
            .fill(fill_color)
            .stroke(Stroke::new(1.0_f32, border_color))
            .corner_radius(CornerRadius::same(6))
            .inner_margin(10.0)
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    let (badge_text, badge_bg) = if dev.authorized {
                        ("ALLOWED", Color32::from_rgb(32, 140, 94))
                    } else {
                        ("BLOCKED", Color32::from_rgb(212, 118, 20))
                    };
                    egui::Frame::NONE
                        .fill(badge_bg)
                        .corner_radius(CornerRadius::same(4))
                        .inner_margin(egui::Margin::symmetric(6, 2))
                        .show(ui, |ui| {
                            ui.label(
                                RichText::new(badge_text)
                                    .size(10.5)
                                    .strong()
                                    .color(Color32::WHITE),
                            );
                        });

                    ui.label(RichText::new(dev.display_name()).strong().size(14.0));

                    if !dev.authorized && has_keyboard_risk(&dev.interfaces) {
                        egui::Frame::NONE
                            .fill(Color32::from_rgb(175, 42, 42))
                            .corner_radius(CornerRadius::same(4))
                            .inner_margin(egui::Margin::symmetric(5, 2))
                            .show(ui, |ui| {
                                ui.label(
                                    RichText::new("HID Keyboard")
                                        .size(10.0)
                                        .strong()
                                        .color(Color32::WHITE),
                                );
                            });
                    }
                });

                ui.add_space(3.0);
                ui.horizontal_wrapped(|ui| {
                    ui.label(
                        RichText::new(format!("ID {}", dev.device_id))
                            .monospace()
                            .size(11.5),
                    );
                    if !dev.port.is_empty() {
                        ui.label(
                            RichText::new(format!("Port {}", dev.port))
                                .monospace()
                                .size(11.5),
                        );
                    }
                    if !dev.serial.is_empty() {
                        ui.label(RichText::new(format!("S/N {}", dev.serial)).size(11.5));
                    }
                    ui.label(
                        RichText::new(dev.short_hash())
                            .monospace()
                            .size(11.0)
                            .color(Color32::from_rgb(155, 160, 170)),
                    );
                });

                if !dev.interfaces.is_empty() {
                    ui.add_space(2.0);
                    ui.horizontal_wrapped(|ui| {
                        for iface in &dev.interfaces {
                            let desc = describe_interface(iface);
                            ui.label(
                                RichText::new(format!("[{iface} {desc}]"))
                                    .size(11.0)
                                    .color(Color32::from_rgb(185, 195, 210)),
                            );
                        }
                    });
                }

                if !dev.is_controller {
                    ui.add_space(6.0);
                    ui.horizontal_wrapped(|ui| {
                        if !dev.authorized {
                            if ui.button("Allow 15m").clicked() {
                                let _ = self.cmd_tx.send(DaemonCommand::SetTemporaryOverride {
                                    hash: dev.hash.clone(),
                                    action: Action::Allow,
                                    ttl_secs: 900,
                                    reason: String::from("gui-15m"),
                                });
                            }
                            if ui.button("Allow 1h").clicked() {
                                let _ = self.cmd_tx.send(DaemonCommand::SetTemporaryOverride {
                                    hash: dev.hash.clone(),
                                    action: Action::Allow,
                                    ttl_secs: 3600,
                                    reason: String::from("gui-1h"),
                                });
                            }
                            if ui.button("Allow 24h").clicked() {
                                let _ = self.cmd_tx.send(DaemonCommand::SetTemporaryOverride {
                                    hash: dev.hash.clone(),
                                    action: Action::Allow,
                                    ttl_secs: 86_400,
                                    reason: String::from("gui-24h"),
                                });
                            }
                            if ui
                                .button(
                                    RichText::new("Allow Permanently")
                                        .strong()
                                        .color(Color32::from_rgb(110, 230, 170)),
                                )
                                .clicked()
                            {
                                let _ = self.cmd_tx.send(DaemonCommand::AllowDevicePermanently {
                                    hash: dev.hash.clone(),
                                    include_port: self.pin_permanent_to_port,
                                });
                            }
                        } else {
                            if ui.button("Allow Permanently").clicked() {
                                let _ = self.cmd_tx.send(DaemonCommand::AllowDevicePermanently {
                                    hash: dev.hash.clone(),
                                    include_port: self.pin_permanent_to_port,
                                });
                            }
                            if ui.button("Block (1h)").clicked() {
                                let _ = self.cmd_tx.send(DaemonCommand::SetTemporaryOverride {
                                    hash: dev.hash.clone(),
                                    action: Action::Block,
                                    ttl_secs: 3600,
                                    reason: String::from("gui-block"),
                                });
                            }
                        }

                        if ui
                            .button(RichText::new("Reject").color(Color32::from_rgb(240, 120, 120)))
                            .clicked()
                        {
                            let _ = self.cmd_tx.send(DaemonCommand::SetTemporaryOverride {
                                hash: dev.hash.clone(),
                                action: Action::Reject,
                                ttl_secs: 3600,
                                reason: String::from("gui-reject"),
                            });
                        }
                    });
                }
            });
    }

    fn render_rules_tab(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            if ui.button("Refresh Rules").clicked() {
                let _ = self.cmd_tx.send(DaemonCommand::Refresh);
            }
            if ui.button("Reload Policy from Disk").clicked() {
                let _ = self.cmd_tx.send(DaemonCommand::ReloadPolicy);
            }
            ui.label(
                RichText::new(format!("{} active rule(s)", self.rules.len()))
                    .color(Color32::from_rgb(160, 165, 175)),
            );
        });
        ui.add_space(6.0);

        if self.rules.is_empty() {
            ui.label("No rules loaded (or click 'Refresh Rules' to authorize rule listing).");
            return;
        }

        egui::ScrollArea::vertical()
            .auto_shrink([false; 2])
            .show(ui, |ui| {
                for rule in &self.rules {
                    egui::Frame::NONE
                        .fill(Color32::from_rgb(30, 34, 40))
                        .stroke(Stroke::new(1.0_f32, Color32::from_rgb(60, 68, 80)))
                        .corner_radius(CornerRadius::same(5))
                        .inner_margin(8.0)
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                let action_color = match rule.action.as_str() {
                                    "Allow" => Color32::from_rgb(90, 210, 150),
                                    "Reject" => Color32::from_rgb(235, 100, 100),
                                    _ => Color32::from_rgb(235, 175, 80),
                                };
                                ui.label(RichText::new(&rule.action).strong().color(action_color));
                                ui.label(RichText::new(&rule.id).monospace().strong());
                            });
                            ui.horizontal_wrapped(|ui| {
                                if !rule.device_id.is_empty() {
                                    ui.label(
                                        RichText::new(format!("ID {}", rule.device_id))
                                            .monospace()
                                            .size(11.5),
                                    );
                                }
                                if !rule.name.is_empty() {
                                    ui.label(RichText::new(&rule.name).size(11.5));
                                }
                                if !rule.interfaces.is_empty() {
                                    ui.label(
                                        RichText::new(format!("interfaces: {}", rule.interfaces))
                                            .size(11.5)
                                            .color(Color32::from_rgb(155, 165, 180)),
                                    );
                                }
                            });
                        });
                    ui.add_space(4.0);
                }
            });
    }
}

impl eframe::App for UsbGuardApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.drain_events(ctx);

        // Press Escape to close a spawned `--popup` window cleanly (great on Niri/Wayland).
        if self.popup_only && ctx.input(|i| i.key_pressed(egui::Key::Escape)) {
            self.quitting = true;
            ctx.send_viewport_cmd(ViewportCommand::Close);
            return;
        }

        // On non-tiling desktops with an embedded tray, closing hides to the tray.
        // On tiling Wayland compositors (Niri/Hyprland/Sway) or `--popup` mode, close cleanly.
        if ctx.input(|i| i.viewport().close_requested())
            && self.tray_is_active()
            && !self.popup_only
            && !self.wm.is_tiling_wayland()
            && !self.quitting
        {
            ctx.send_viewport_cmd(ViewportCommand::CancelClose);
            self.window_visible = false;
            ctx.send_viewport_cmd(ViewportCommand::Visible(false));
            return;
        }

        egui::TopBottomPanel::top("header").show(ctx, |ui| {
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new("usbguard-rs").strong().size(16.0));
                let blocked = self.blocked_count();
                let allowed = self.allowed_count();
                if blocked > 0 {
                    ui.label(
                        RichText::new(format!("• {blocked} blocked, {allowed} allowed"))
                            .strong()
                            .color(Color32::from_rgb(240, 160, 50)),
                    );
                } else {
                    ui.label(
                        RichText::new(format!("• {allowed} allowed"))
                            .color(Color32::from_rgb(90, 210, 150)),
                    );
                }

                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if self.popup_only {
                        if ui.button("Close").clicked() {
                            self.quitting = true;
                            ctx.send_viewport_cmd(ViewportCommand::Close);
                        }
                    } else if self.tray_is_active()
                        && !self.wm.is_tiling_wayland()
                        && ui.button("Hide").clicked()
                    {
                        self.window_visible = false;
                        ctx.send_viewport_cmd(ViewportCommand::Visible(false));
                    }
                    if ui.button("Refresh").clicked() {
                        let _ = self.cmd_tx.send(DaemonCommand::Refresh);
                    }
                });
            });

            ui.horizontal(|ui| {
                ui.selectable_value(&mut self.tab, ActiveTab::Devices, "Devices");
                if ui
                    .selectable_value(&mut self.tab, ActiveTab::Rules, "Rules")
                    .clicked()
                    && self.rules.is_empty()
                {
                    let _ = self.cmd_tx.send(DaemonCommand::Refresh);
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    ui.label(
                        RichText::new(format!("{} · {}", self.wm.label(), self.transport_label))
                            .size(11.0)
                            .color(Color32::from_rgb(130, 140, 150)),
                    );
                });
            });
            ui.add_space(2.0);
        });

        egui::TopBottomPanel::bottom("status_bar").show(ctx, |ui| {
            if let Some((is_err, ref msg)) = self.status_banner {
                let color = if is_err {
                    Color32::from_rgb(240, 110, 110)
                } else {
                    Color32::from_rgb(100, 215, 155)
                };
                ui.label(RichText::new(msg).color(color).size(12.0));
            } else {
                ui.label(
                    RichText::new(
                        "Temporary overrides expire automatically. Permanent allow writes a 0600 drop-in rule.",
                    )
                    .size(11.0)
                    .color(Color32::from_rgb(140, 145, 155)),
                );
            }
        });

        egui::CentralPanel::default().show(ctx, |ui| match self.tab {
            ActiveTab::Devices => self.render_devices_tab(ui),
            ActiveTab::Rules => self.render_rules_tab(ui),
        });
    }
}
