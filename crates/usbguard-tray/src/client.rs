//! Background daemon client supporting both D-Bus (`org.usbguardrs1` + Polkit)
//! and Varlink Unix sockets (`org.usbguardrs.Manager`).

use std::collections::HashSet;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;
use std::time::Duration;

use serde::Deserialize;
use usbguard_core::policy::Action;
use usbguard_core::varlink::{MAX_VARLINK_MESSAGE_BYTES, VarlinkMethod, encode_request};
use zbus::Connection;
use zbus::proxy::{Builder, MethodFlags};

#[derive(Debug, Clone)]
pub enum DaemonTransport {
    DbusSystem,
    DbusSession,
    Varlink(PathBuf),
}

impl DaemonTransport {
    #[must_use]
    pub fn label(&self) -> String {
        match self {
            Self::DbusSystem => String::from("D-Bus (system)"),
            Self::DbusSession => String::from("D-Bus (session)"),
            Self::Varlink(p) => format!("Varlink ({})", p.display()),
        }
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct DeviceInfo {
    pub sysfs_path: String,
    #[serde(default)]
    pub port: String,
    pub device_id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub serial: String,
    pub hash: String,
    pub authorized: bool,
    #[serde(default)]
    pub is_controller: bool,
    #[serde(default)]
    pub interfaces: Vec<String>,
}

impl DeviceInfo {
    #[must_use]
    pub fn display_name(&self) -> String {
        if self.name.trim().is_empty() {
            format!("USB Device {}", self.device_id)
        } else {
            self.name.clone()
        }
    }

    #[must_use]
    pub fn short_hash(&self) -> String {
        match self.hash.get(..19) {
            Some(prefix) => format!("{prefix}..."),
            None => self.hash.clone(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct RuleInfo {
    pub id: String,
    pub action: String,
    #[serde(default)]
    pub device_id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub interfaces: String,
}

#[derive(Debug, Deserialize)]
struct DevicesEnvelope {
    devices: Vec<DeviceInfo>,
}

#[derive(Debug, Deserialize)]
struct RulesEnvelope {
    rules: Vec<RuleInfo>,
}

#[derive(Debug, Deserialize)]
struct VarlinkResponse<T> {
    parameters: Option<T>,
    error: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RuleIdParams {
    rule_id: String,
}

#[derive(Debug, Deserialize)]
struct RuleCountParams {
    rule_count: usize,
}

#[derive(Debug, Clone)]
pub enum DaemonCommand {
    Refresh,
    SetTemporaryOverride {
        hash: String,
        action: Action,
        ttl_secs: u64,
        reason: String,
    },
    AllowDevicePermanently {
        hash: String,
        include_port: bool,
    },
    ReloadPolicy,
}

#[derive(Debug, Clone)]
pub enum DaemonEvent {
    Snapshot {
        devices: Vec<DeviceInfo>,
        rules: Option<Vec<RuleInfo>>,
    },
    ActionOk(String),
    Error(String),
}

/// Spawns the background daemon worker thread and returns `(command_tx, event_rx)`.
#[must_use]
pub fn spawn_daemon_worker(
    transport: DaemonTransport,
    wake_ui: Box<dyn Fn() + Send + Sync>,
) -> (Sender<DaemonCommand>, Receiver<DaemonEvent>) {
    let (cmd_tx, cmd_rx) = mpsc::channel::<DaemonCommand>();
    let (ev_tx, ev_rx) = mpsc::channel::<DaemonEvent>();

    thread::spawn(move || {
        match transport {
            DaemonTransport::Varlink(path) => {
                run_varlink_worker(&path, &cmd_rx, &ev_tx, wake_ui.as_ref());
            }
            DaemonTransport::DbusSystem => {
                run_dbus_worker(false, cmd_rx, ev_tx, wake_ui);
            }
            DaemonTransport::DbusSession => {
                run_dbus_worker(true, cmd_rx, ev_tx, wake_ui);
            }
        }
    });

    (cmd_tx, ev_rx)
}

fn run_varlink_worker(
    socket_path: &Path,
    cmd_rx: &Receiver<DaemonCommand>,
    ev_tx: &Sender<DaemonEvent>,
    wake_ui: &(dyn Fn() + Send + Sync),
) {
    // Initial refresh immediately on startup
    emit_varlink_refresh(socket_path, ev_tx, wake_ui);

    loop {
        match cmd_rx.recv_timeout(Duration::from_secs(3)) {
            Ok(DaemonCommand::Refresh) | Err(mpsc::RecvTimeoutError::Timeout) => {
                emit_varlink_refresh(socket_path, ev_tx, wake_ui);
            }
            Ok(DaemonCommand::SetTemporaryOverride {
                hash,
                action,
                ttl_secs,
                reason,
            }) => {
                let method = VarlinkMethod::SetTemporaryOverride {
                    hash,
                    action,
                    ttl_secs,
                    reason,
                };
                match varlink_call(socket_path, &method) {
                    Ok(_) => {
                        let _ = ev_tx.send(DaemonEvent::ActionOk(format!(
                            "Applied temporary {:?} override ({ttl_secs}s)",
                            action
                        )));
                        emit_varlink_refresh(socket_path, ev_tx, wake_ui);
                    }
                    Err(e) => {
                        let _ = ev_tx.send(DaemonEvent::Error(e));
                        wake_ui();
                    }
                }
            }
            Ok(DaemonCommand::AllowDevicePermanently { hash, include_port }) => {
                let method = VarlinkMethod::AllowDevicePermanently { hash, include_port };
                match varlink_call(socket_path, &method) {
                    Ok(raw) => {
                        let msg = serde_json::from_str::<VarlinkResponse<RuleIdParams>>(&raw)
                            .ok()
                            .and_then(|r| r.parameters)
                            .map_or_else(
                                || String::from("Added permanent allow rule"),
                                |p| format!("Added permanent rule '{}'", p.rule_id),
                            );
                        let _ = ev_tx.send(DaemonEvent::ActionOk(msg));
                        emit_varlink_refresh(socket_path, ev_tx, wake_ui);
                    }
                    Err(e) => {
                        let _ = ev_tx.send(DaemonEvent::Error(e));
                        wake_ui();
                    }
                }
            }
            Ok(DaemonCommand::ReloadPolicy) => match varlink_call(socket_path, &VarlinkMethod::ReloadPolicy) {
                Ok(raw) => {
                    let msg = serde_json::from_str::<VarlinkResponse<RuleCountParams>>(&raw)
                        .ok()
                        .and_then(|r| r.parameters)
                        .map_or_else(
                            || String::from("Reloaded policy"),
                            |p| format!("Reloaded policy ({} rule(s))", p.rule_count),
                        );
                    let _ = ev_tx.send(DaemonEvent::ActionOk(msg));
                    emit_varlink_refresh(socket_path, ev_tx, wake_ui);
                }
                Err(e) => {
                    let _ = ev_tx.send(DaemonEvent::Error(e));
                    wake_ui();
                }
            },
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
}

fn emit_varlink_refresh(
    socket_path: &Path,
    ev_tx: &Sender<DaemonEvent>,
    wake_ui: &(dyn Fn() + Send + Sync),
) {
    let devices_res = varlink_call(socket_path, &VarlinkMethod::ListDevices).and_then(|raw| {
        let resp: VarlinkResponse<DevicesEnvelope> =
            serde_json::from_str(&raw).map_err(|e| format!("invalid devices JSON: {e}"))?;
        if let Some(err) = resp.error {
            return Err(err);
        }
        Ok(resp.parameters.map(|p| p.devices).unwrap_or_default())
    });

    let rules = varlink_call(socket_path, &VarlinkMethod::ListRules)
        .ok()
        .and_then(|raw| serde_json::from_str::<VarlinkResponse<RulesEnvelope>>(&raw).ok())
        .and_then(|r| r.parameters.map(|p| p.rules));

    match devices_res {
        Ok(devices) => {
            let _ = ev_tx.send(DaemonEvent::Snapshot { devices, rules });
        }
        Err(e) => {
            let _ = ev_tx.send(DaemonEvent::Error(e));
        }
    }
    wake_ui();
}

fn varlink_call(socket_path: &Path, method: &VarlinkMethod) -> Result<String, String> {
    let mut stream = UnixStream::connect(socket_path)
        .map_err(|e| format!("cannot connect to {}: {e}", socket_path.display()))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let encoded = encode_request(method);
    stream
        .write_all(&encoded)
        .map_err(|e| format!("varlink write failed: {e}"))?;

    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        match stream.read(&mut byte) {
            Ok(0) => break,
            Ok(_) if byte[0] == 0 => break,
            Ok(_) => {
                if buf.len() >= MAX_VARLINK_MESSAGE_BYTES {
                    return Err(String::from("varlink response exceeded 64 KiB limit"));
                }
                buf.push(byte[0]);
            }
            Err(e) => return Err(format!("varlink read failed: {e}")),
        }
    }

    let text = String::from_utf8(buf).map_err(|_| String::from("invalid UTF-8 response"))?;
    if let Ok(err_env) = serde_json::from_str::<serde_json::Value>(&text)
        && let Some(err_name) = err_env.get("error").and_then(serde_json::Value::as_str)
    {
        let msg = err_env
            .get("parameters")
            .and_then(|p| p.get("message"))
            .and_then(serde_json::Value::as_str)
            .unwrap_or(err_name);
        return Err(format!("{err_name}: {msg}"));
    }
    Ok(text)
}

fn run_dbus_worker(
    session_bus: bool,
    cmd_rx: Receiver<DaemonCommand>,
    ev_tx: Sender<DaemonEvent>,
    wake_ui: Box<dyn Fn() + Send + Sync>,
) {
    let Ok(rt) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        let _ = ev_tx.send(DaemonEvent::Error(String::from(
            "failed to start async runtime",
        )));
        wake_ui();
        return;
    };

    rt.block_on(async move {
        let conn_res = if session_bus {
            Connection::session().await
        } else {
            Connection::system().await
        };
        let conn = match conn_res {
            Ok(c) => c,
            Err(e) => {
                let _ = ev_tx.send(DaemonEvent::Error(format!("D-Bus connection failed: {e}")));
                wake_ui();
                return;
            }
        };

        // Optional session bus connection for Freedesktop desktop notifications on new blocked devices.
        let notify_conn = Connection::session().await.ok();
        let mut seen_blocked: HashSet<String> = HashSet::new();

        // Initial refresh
        emit_dbus_refresh(
            &conn,
            notify_conn.as_ref(),
            &mut seen_blocked,
            false,
            &ev_tx,
            wake_ui.as_ref(),
        )
        .await;

        let mut tick = tokio::time::interval(Duration::from_secs(2));
        loop {
            while let Ok(cmd) = cmd_rx.try_recv() {
                handle_dbus_cmd(
                    &conn,
                    notify_conn.as_ref(),
                    &mut seen_blocked,
                    cmd,
                    &ev_tx,
                    wake_ui.as_ref(),
                )
                .await;
            }

            tick.tick().await;
            while let Ok(cmd) = cmd_rx.try_recv() {
                handle_dbus_cmd(
                    &conn,
                    notify_conn.as_ref(),
                    &mut seen_blocked,
                    cmd,
                    &ev_tx,
                    wake_ui.as_ref(),
                )
                .await;
            }
            emit_dbus_refresh(
                &conn,
                notify_conn.as_ref(),
                &mut seen_blocked,
                false,
                &ev_tx,
                wake_ui.as_ref(),
            )
            .await;
        }
    });
}

async fn handle_dbus_cmd(
    conn: &Connection,
    notify_conn: Option<&Connection>,
    seen_blocked: &mut HashSet<String>,
    cmd: DaemonCommand,
    ev_tx: &Sender<DaemonEvent>,
    wake_ui: &(dyn Fn() + Send + Sync),
) {
    match cmd {
        DaemonCommand::Refresh => {
            emit_dbus_refresh(conn, notify_conn, seen_blocked, true, ev_tx, wake_ui).await;
        }
        DaemonCommand::SetTemporaryOverride {
            hash,
            action,
            ttl_secs,
            reason,
        } => {
            let act_str = match action {
                Action::Allow => "allow",
                Action::Block => "block",
                Action::Reject => "reject",
            };
            let res: Result<(), String> = dbus_call_interactive(
                conn,
                "SetTemporaryOverride",
                &(hash.as_str(), act_str, ttl_secs, reason.as_str()),
            )
            .await;
            match res {
                Ok(()) => {
                    let _ = ev_tx.send(DaemonEvent::ActionOk(format!(
                        "Applied temporary {act_str} override ({ttl_secs}s)"
                    )));
                    emit_dbus_refresh(conn, notify_conn, seen_blocked, false, ev_tx, wake_ui).await;
                }
                Err(e) => {
                    let _ = ev_tx.send(DaemonEvent::Error(e));
                    wake_ui();
                }
            }
        }
        DaemonCommand::AllowDevicePermanently { hash, include_port } => {
            let res: Result<String, String> = dbus_call_interactive(
                conn,
                "AllowDevicePermanently",
                &(hash.as_str(), include_port),
            )
            .await;
            match res {
                Ok(rule_id) => {
                    let _ = ev_tx.send(DaemonEvent::ActionOk(format!(
                        "Added permanent rule '{rule_id}'"
                    )));
                    emit_dbus_refresh(conn, notify_conn, seen_blocked, true, ev_tx, wake_ui).await;
                }
                Err(e) => {
                    let _ = ev_tx.send(DaemonEvent::Error(e));
                    wake_ui();
                }
            }
        }
        DaemonCommand::ReloadPolicy => {
            let res: Result<u32, String> =
                dbus_call_interactive(conn, "ReloadPolicy", &()).await;
            match res {
                Ok(count) => {
                    let _ = ev_tx.send(DaemonEvent::ActionOk(format!(
                        "Reloaded policy ({count} rule(s))"
                    )));
                    emit_dbus_refresh(conn, notify_conn, seen_blocked, true, ev_tx, wake_ui).await;
                }
                Err(e) => {
                    let _ = ev_tx.send(DaemonEvent::Error(e));
                    wake_ui();
                }
            }
        }
    }
}

async fn emit_dbus_refresh(
    conn: &Connection,
    notify_conn: Option<&Connection>,
    seen_blocked: &mut HashSet<String>,
    include_rules: bool,
    ev_tx: &Sender<DaemonEvent>,
    wake_ui: &(dyn Fn() + Send + Sync),
) {
    let proxy = match Builder::<zbus::Proxy<'_>>::new(conn)
        .destination("org.usbguardrs1")
        .and_then(|b| b.path("/org/usbguardrs1/Manager"))
        .and_then(|b| b.interface("org.usbguardrs1.Manager"))
    {
        Ok(b) => match b.build().await {
            Ok(p) => p,
            Err(e) => {
                let _ = ev_tx.send(DaemonEvent::Error(format!("D-Bus proxy failed: {e}")));
                wake_ui();
                return;
            }
        },
        Err(e) => {
            let _ = ev_tx.send(DaemonEvent::Error(format!("D-Bus setup error: {e}")));
            wake_ui();
            return;
        }
    };

    let devices_json: Result<String, zbus::Error> = proxy.call("ListDevicesJson", &()).await;
    let devices = match devices_json {
        Ok(raw) => match serde_json::from_str::<DevicesEnvelope>(&raw) {
            Ok(env) => env.devices,
            Err(e) => {
                let _ = ev_tx.send(DaemonEvent::Error(format!("invalid devices JSON: {e}")));
                wake_ui();
                return;
            }
        },
        Err(e) => {
            let _ = ev_tx.send(DaemonEvent::Error(format!("ListDevicesJson failed: {e}")));
            wake_ui();
            return;
        }
    };

    // Emit a desktop notification for any newly blocked USB device.
    let current_blocked: HashSet<String> = devices
        .iter()
        .filter(|d| !d.is_controller && !d.authorized)
        .map(|d| d.hash.clone())
        .collect();
    if let Some(sconn) = notify_conn {
        for dev in devices.iter().filter(|d| !d.is_controller && !d.authorized) {
            if !seen_blocked.contains(&dev.hash) {
                notify_blocked_device(sconn, dev).await;
            }
        }
    }
    *seen_blocked = current_blocked;

    // Only fetch rules without prompting Polkit on background ticks; on explicit refresh allow interactive auth if needed.
    let rules = if include_rules {
        proxy
            .call::<_, _, String>("ListRulesJson", &())
            .await
            .ok()
            .and_then(|raw| serde_json::from_str::<RulesEnvelope>(&raw).ok())
            .map(|e| e.rules)
    } else {
        None
    };

    let _ = ev_tx.send(DaemonEvent::Snapshot { devices, rules });
    wake_ui();
}

async fn notify_blocked_device(session_conn: &Connection, dev: &DeviceInfo) {
    let Ok(builder) = Builder::<zbus::Proxy<'_>>::new(session_conn)
        .destination("org.freedesktop.Notifications")
        .and_then(|b| b.path("/org/freedesktop/Notifications"))
        .and_then(|b| b.interface("org.freedesktop.Notifications"))
    else {
        return;
    };
    let Ok(proxy) = builder.build().await else {
        return;
    };
    let summary = format!("USB device blocked: {}", dev.display_name());
    let body = format!(
        "ID {} on port {}. Open usbguard-rs in the menubar to allow temporarily or permanently.",
        dev.device_id, dev.port
    );
    let actions: Vec<&str> = Vec::new();
    let hints: std::collections::HashMap<&str, zbus::zvariant::Value<'_>> =
        std::collections::HashMap::new();
    let _ = proxy
        .call::<_, _, u32>(
            "Notify",
            &(
                "usbguard-rs",
                0u32,
                "security-medium",
                summary.as_str(),
                body.as_str(),
                actions,
                hints,
                8000i32,
            ),
        )
        .await;
}

async fn dbus_call_interactive<B, R>(
    conn: &Connection,
    method: &str,
    body: &B,
) -> Result<R, String>
where
    B: serde::Serialize + zbus::zvariant::DynamicType,
    R: for<'d> zbus::zvariant::DynamicDeserialize<'d>,
{
    let proxy = Builder::<zbus::Proxy<'_>>::new(conn)
        .destination("org.usbguardrs1")
        .and_then(|b| b.path("/org/usbguardrs1/Manager"))
        .and_then(|b| b.interface("org.usbguardrs1.Manager"))
        .map_err(|e| e.to_string())?
        .build()
        .await
        .map_err(|e| e.to_string())?;

    let reply: Option<R> = proxy
        .call_with_flags(method, MethodFlags::AllowInteractiveAuth.into(), body)
        .await
        .map_err(|e| format!("D-Bus {method} failed: {e}"))?;
    reply.ok_or_else(|| format!("D-Bus {method} returned empty reply"))
}
