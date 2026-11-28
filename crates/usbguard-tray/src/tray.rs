//! Linux StatusNotifierItem (SNI) menubar tray integration using pure-Rust `ksni`.

use std::sync::mpsc::Sender;

use ksni::blocking::TrayMethods;
use ksni::menu::{StandardItem, SubMenu};
use ksni::{Icon, MenuItem, ToolTip, Tray};
use usbguard_core::policy::Action;

use crate::client::{DaemonCommand, DeviceInfo};
use crate::icon::{ICON_SIZE, shield_icon_argb32};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UiCommand {
    ShowWindow,
    ToggleWindow,
    Quit,
}

struct UsbGuardTray {
    devices: Vec<DeviceInfo>,
    cmd_tx: Sender<DaemonCommand>,
    ui_tx: Sender<UiCommand>,
    wake_ui: Box<dyn Fn() + Send + Sync>,
}

    impl UsbGuardTray {
        fn blocked_devices(&self) -> Vec<&DeviceInfo> {
            self.devices
                .iter()
                .filter(|d| !d.is_controller && !d.authorized)
                .collect()
        }

        fn allowed_devices(&self) -> Vec<&DeviceInfo> {
            self.devices
                .iter()
                .filter(|d| !d.is_controller && d.authorized)
                .collect()
        }
    }

    impl Tray for UsbGuardTray {
        fn id(&self) -> String {
            String::from("org.usbguardrs.tray")
        }

        fn title(&self) -> String {
            let blocked = self.blocked_devices().len();
            if blocked > 0 {
                format!("usbguard-rs ({blocked} blocked)")
            } else {
                String::from("usbguard-rs")
            }
        }

        fn icon_pixmap(&self) -> Vec<Icon> {
            let has_blocked = !self.blocked_devices().is_empty();
            vec![Icon {
                width: i32::try_from(ICON_SIZE).unwrap_or(32),
                height: i32::try_from(ICON_SIZE).unwrap_or(32),
                data: shield_icon_argb32(has_blocked),
            }]
        }

    fn tool_tip(&self) -> ToolTip {
        let blocked = self.blocked_devices().len();
        let allowed = self.allowed_devices().len();
        ToolTip {
            title: String::from("usbguard-rs"),
            description: format!("{allowed} authorized, {blocked} blocked"),
            ..ToolTip::default()
        }
    }

    fn activate(&mut self, _x: i32, _y: i32) {
        let _ = self.ui_tx.send(UiCommand::ToggleWindow);
        (self.wake_ui)();
    }

    fn menu(&self) -> Vec<MenuItem<Self>> {
        let blocked = self.blocked_devices();
        let allowed = self.allowed_devices();

        let mut items: Vec<MenuItem<Self>> = vec![
            StandardItem {
                label: String::from("Open USBGuard Window"),
                activate: Box::new(|this: &mut Self| {
                    let _ = this.ui_tx.send(UiCommand::ShowWindow);
                    (this.wake_ui)();
                }),
                ..StandardItem::default()
            }
            .into(),
            StandardItem {
                label: format!("Status: {} authorized, {} blocked", allowed.len(), blocked.len()),
                enabled: false,
                ..StandardItem::default()
            }
            .into(),
            MenuItem::Separator,
        ];

        if blocked.is_empty() {
            items.push(
                StandardItem {
                    label: String::from("No blocked USB devices"),
                    enabled: false,
                    ..StandardItem::default()
                }
                .into(),
            );
        } else {
            for dev in blocked {
                let hash_15 = dev.hash.clone();
                let hash_60 = dev.hash.clone();
                let hash_24 = dev.hash.clone();
                let hash_perm = dev.hash.clone();
                let hash_rej = dev.hash.clone();
                let label = format!("Blocked: {} ({})", dev.display_name(), dev.device_id);
                items.push(
                    SubMenu {
                        label,
                        submenu: vec![
                            StandardItem {
                                label: String::from("Allow for 15 minutes"),
                                activate: Box::new(move |this: &mut Self| {
                                    let _ = this.cmd_tx.send(
                                        DaemonCommand::SetTemporaryOverride {
                                            hash: hash_15.clone(),
                                            action: Action::Allow,
                                            ttl_secs: 900,
                                            reason: String::from("tray-15m"),
                                        },
                                    );
                                }),
                                ..StandardItem::default()
                            }
                            .into(),
                            StandardItem {
                                label: String::from("Allow for 1 hour"),
                                activate: Box::new(move |this: &mut Self| {
                                    let _ = this.cmd_tx.send(
                                        DaemonCommand::SetTemporaryOverride {
                                            hash: hash_60.clone(),
                                            action: Action::Allow,
                                            ttl_secs: 3600,
                                            reason: String::from("tray-1h"),
                                        },
                                    );
                                }),
                                ..StandardItem::default()
                            }
                            .into(),
                            StandardItem {
                                label: String::from("Allow for 24 hours"),
                                activate: Box::new(move |this: &mut Self| {
                                    let _ = this.cmd_tx.send(
                                        DaemonCommand::SetTemporaryOverride {
                                            hash: hash_24.clone(),
                                            action: Action::Allow,
                                            ttl_secs: 86_400,
                                            reason: String::from("tray-24h"),
                                        },
                                    );
                                }),
                                ..StandardItem::default()
                            }
                            .into(),
                            StandardItem {
                                label: String::from("Allow permanently"),
                                activate: Box::new(move |this: &mut Self| {
                                    let _ = this.cmd_tx.send(
                                        DaemonCommand::AllowDevicePermanently {
                                            hash: hash_perm.clone(),
                                            include_port: false,
                                        },
                                    );
                                }),
                                ..StandardItem::default()
                            }
                            .into(),
                            StandardItem {
                                label: String::from("Reject device"),
                                activate: Box::new(move |this: &mut Self| {
                                    let _ = this.cmd_tx.send(
                                        DaemonCommand::SetTemporaryOverride {
                                            hash: hash_rej.clone(),
                                            action: Action::Reject,
                                            ttl_secs: 3600,
                                            reason: String::from("tray-reject"),
                                        },
                                    );
                                }),
                                ..StandardItem::default()
                            }
                            .into(),
                        ],
                        ..SubMenu::default()
                    }
                    .into(),
                );
            }
        }

        if !allowed.is_empty() {
            let mut allowed_sub: Vec<MenuItem<Self>> = Vec::with_capacity(allowed.len());
            for dev in allowed {
                let hash_perm = dev.hash.clone();
                let hash_blk = dev.hash.clone();
                let hash_rej = dev.hash.clone();
                allowed_sub.push(
                    SubMenu {
                        label: format!("{} ({})", dev.display_name(), dev.device_id),
                        submenu: vec![
                            StandardItem {
                                label: String::from("Allow permanently"),
                                activate: Box::new(move |this: &mut Self| {
                                    let _ = this.cmd_tx.send(
                                        DaemonCommand::AllowDevicePermanently {
                                            hash: hash_perm.clone(),
                                            include_port: false,
                                        },
                                    );
                                }),
                                ..StandardItem::default()
                            }
                            .into(),
                            StandardItem {
                                label: String::from("Block for 1 hour"),
                                activate: Box::new(move |this: &mut Self| {
                                    let _ = this.cmd_tx.send(
                                        DaemonCommand::SetTemporaryOverride {
                                            hash: hash_blk.clone(),
                                            action: Action::Block,
                                            ttl_secs: 3600,
                                            reason: String::from("tray-block"),
                                        },
                                    );
                                }),
                                ..StandardItem::default()
                            }
                            .into(),
                            StandardItem {
                                label: String::from("Reject device"),
                                activate: Box::new(move |this: &mut Self| {
                                    let _ = this.cmd_tx.send(
                                        DaemonCommand::SetTemporaryOverride {
                                            hash: hash_rej.clone(),
                                            action: Action::Reject,
                                            ttl_secs: 3600,
                                            reason: String::from("tray-reject"),
                                        },
                                    );
                                }),
                                ..StandardItem::default()
                            }
                            .into(),
                        ],
                        ..SubMenu::default()
                    }
                    .into(),
                );
            }
            items.push(
                SubMenu {
                    label: format!("Allowed Devices ({})", allowed_sub.len()),
                    submenu: allowed_sub,
                    ..SubMenu::default()
                }
                .into(),
            );
        }

            items.push(MenuItem::Separator);
            items.push(
                StandardItem {
                    label: String::from("Reload Policy"),
                    activate: Box::new(|this: &mut Self| {
                        let _ = this.cmd_tx.send(DaemonCommand::ReloadPolicy);
                    }),
                    ..StandardItem::default()
                }
                .into(),
            );
            items.push(
                StandardItem {
                    label: String::from("Quit"),
                    activate: Box::new(|this: &mut Self| {
                        let _ = this.ui_tx.send(UiCommand::Quit);
                        (this.wake_ui)();
                    }),
                    ..StandardItem::default()
                }
                .into(),
            );
            items
        }
    }

    pub struct TrayHandle {
        inner: Option<ksni::blocking::Handle<UsbGuardTray>>,
    }

    impl TrayHandle {
        #[must_use]
        pub fn spawn(
            cmd_tx: Sender<DaemonCommand>,
            ui_tx: Sender<UiCommand>,
            wake_ui: Box<dyn Fn() + Send + Sync>,
        ) -> Self {
            let tray = UsbGuardTray {
                devices: Vec::new(),
                cmd_tx,
                ui_tx,
                wake_ui,
            };
            let inner = match tray.spawn() {
                Ok(h) => Some(h),
                Err(e) => {
                    eprintln!("warning: StatusNotifierItem tray unavailable: {e}");
                    None
                }
            };
            Self { inner }
        }

        #[must_use]
        pub fn is_active(&self) -> bool {
            self.inner.is_some()
        }

        pub fn update_devices(&self, devices: Vec<DeviceInfo>) {
            if let Some(ref handle) = self.inner {
                handle.update(move |tray| {
                    tray.devices = devices;
                });
            }
        }
    }
