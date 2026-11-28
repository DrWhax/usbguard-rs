//! Window manager and Wayland compositor detection (Niri, Hyprland, Sway, KDE, GNOME).

use std::env;

/// Wayland `app_id` / X11 `WM_CLASS` used for compositor window rules (e.g., Niri `open-floating`).
pub const APP_ID: &str = "org.usbguardrs.tray";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowManager {
    Niri,
    Hyprland,
    Sway,
    Kde,
    Gnome,
    GenericWayland,
    GenericX11,
    Other,
}

impl WindowManager {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Niri => "Niri (Wayland)",
            Self::Hyprland => "Hyprland (Wayland)",
            Self::Sway => "Sway (Wayland)",
            Self::Kde => "KDE Plasma",
            Self::Gnome => "GNOME",
            Self::GenericWayland => "Wayland",
            Self::GenericX11 => "X11",
            Self::Other => "Desktop",
        }
    }

    /// Returns `true` for tiling Wayland compositors where hiding a mapped `xdg_toplevel`
    /// is unreliable and spawning a dedicated `--popup` window on click is preferred.
    #[must_use]
    pub const fn is_tiling_wayland(self) -> bool {
        matches!(self, Self::Niri | Self::Hyprland | Self::Sway)
    }
}

/// Detects the active desktop environment or Wayland compositor from standard environment variables.
#[must_use]
pub fn detect_window_manager() -> WindowManager {
    if env::var_os("NIRI_SOCKET").is_some() {
        return WindowManager::Niri;
    }
    if env::var_os("HYPRLAND_INSTANCE_SIGNATURE").is_some() {
        return WindowManager::Hyprland;
    }
    if env::var_os("SWAYSOCK").is_some() {
        return WindowManager::Sway;
    }

    let desktop = env::var("XDG_CURRENT_DESKTOP")
        .or_else(|_| env::var("XDG_SESSION_DESKTOP"))
        .unwrap_or_default()
        .to_ascii_lowercase();

    if desktop.contains("niri") {
        return WindowManager::Niri;
    }
    if desktop.contains("hyprland") {
        return WindowManager::Hyprland;
    }
    if desktop.contains("sway") {
        return WindowManager::Sway;
    }
    if desktop.contains("kde") || desktop.contains("plasma") {
        return WindowManager::Kde;
    }
    if desktop.contains("gnome") {
        return WindowManager::Gnome;
    }

    if env::var_os("WAYLAND_DISPLAY").is_some() {
        return WindowManager::GenericWayland;
    }
    if env::var_os("DISPLAY").is_some() {
        return WindowManager::GenericX11;
    }
    WindowManager::Other
}

/// On Niri, attempts to focus an already-open `org.usbguardrs.tray` window using `niri msg`.
/// Best-effort only; silently ignored on other compositors or if `niri` CLI is unavailable.
#[cfg(target_os = "linux")]
pub fn try_focus_existing_popup(wm: WindowManager) -> bool {
    if wm != WindowManager::Niri {
        return false;
    }
    let Ok(output) = std::process::Command::new("niri")
        .args(["msg", "--json", "windows"])
        .output()
    else {
        return false;
    };
    if !output.status.success() {
        return false;
    }
    let Ok(windows) = serde_json::from_slice::<Vec<serde_json::Value>>(&output.stdout) else {
        return false;
    };
    for win in windows {
        if win.get("app_id").and_then(serde_json::Value::as_str) == Some(APP_ID)
            && let Some(id) = win.get("id").and_then(serde_json::Value::as_u64)
        {
            let id_str = id.to_string();
            return std::process::Command::new("niri")
                .args(["msg", "action", "focus-window", "--id", &id_str])
                .status()
                .is_ok_and(|s| s.success());
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tiling_wayland_compositors_are_flagged() {
        assert!(WindowManager::Niri.is_tiling_wayland());
        assert!(WindowManager::Hyprland.is_tiling_wayland());
        assert!(WindowManager::Sway.is_tiling_wayland());
        assert!(!WindowManager::Kde.is_tiling_wayland());
        assert!(!WindowManager::GenericX11.is_tiling_wayland());
    }
}
