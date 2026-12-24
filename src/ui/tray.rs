//! System tray integration powered by `cpui-desktop`.
//!
//! `cpui_desktop::Tray` is `!Send` (macOS requires it on the event-loop thread),
//! so it is created inside `App::update` and wakes `App::update` directly via
//! `Tray::wake_with(app.waker())`. When no system tray host is available (e.g.
//! legacy X11 WMs without SNI, GNOME without AppIndicator, or elevated Linux
//! without a user D-Bus session), creation degrades gracefully.

use cpui::{Bitmap, Waker};
use cpui_desktop::{Tray, TrayEvent, TrayItem, TrayMenu};

use crate::ui::bridge::TrayUiAction;

const TRAY_APP_ID: &str = "zju-connect-gui";
const ITEM_SHOW: &str = "show";
const ITEM_TOGGLE: &str = "toggle";
const ITEM_OPEN_EIP: &str = "open-eip";
const ITEM_QUIT: &str = "quit";

/// Embedded app icon shared by the main window and the tray icon.
pub const APP_ICON_PNG: &[u8] = include_bytes!("../../assets/gemini.png");

/// Decode the embedded PNG into an RGBA8 `cpui::Bitmap`.
pub fn load_app_icon() -> Option<Bitmap> {
    let img = image::load_from_memory(APP_ICON_PNG).ok()?.to_rgba8();
    let (w, h) = img.dimensions();
    Bitmap::from_rgba(w, h, img.into_raw())
}

/// Manages the lifetime, tooltip, menu state, and events of `cpui_desktop::Tray`.
pub struct TrayManager {
    tray: Tray,
    last_running: Option<bool>,
    last_ready: Option<bool>,
}

impl TrayManager {
    /// Attempt to register a system tray icon on the UI thread.
    pub fn try_create(icon: &Bitmap, waker: Waker) -> Result<Self, cpui_desktop::Error> {
        let tray = Tray::new(TRAY_APP_ID, icon)?;
        tray.wake_with(waker);
        let mut manager = Self {
            tray,
            last_running: None,
            last_ready: None,
        };
        manager.sync_state(false, false);
        Ok(manager)
    }

    /// Update tooltip and dynamic menu items whenever connection state changes.
    pub fn sync_state(&mut self, running: bool, ready: bool) {
        if self.last_running == Some(running) && self.last_ready == Some(ready) {
            return;
        }
        self.last_running = Some(running);
        self.last_ready = Some(ready);

        let tooltip = if !running {
            "ZJU Connect — 未连接"
        } else if ready {
            "ZJU Connect — 已连接"
        } else {
            "ZJU Connect — 连接中..."
        };
        self.tray.set_tooltip(tooltip);

        let toggle_label = if running {
            "断开连接"
        } else {
            "立即连接"
        };
        let menu = TrayMenu::new()
            .item(TrayItem::new(ITEM_SHOW, "显示主窗口"))
            .item(TrayItem::new(ITEM_TOGGLE, toggle_label))
            .item(TrayItem::new(ITEM_OPEN_EIP, "打开 EIP"))
            .separator()
            .item(TrayItem::new(ITEM_QUIT, "退出"));
        self.tray.set_menu(&menu);
    }

    /// Drain pending tray clicks and menu selections into [`TrayUiAction`]s.
    pub fn drain_actions(&self) -> Vec<TrayUiAction> {
        self.tray
            .events()
            .filter_map(|event| match event {
                TrayEvent::Clicked => Some(TrayUiAction::ShowWindow),
                TrayEvent::Menu(id) => match id.as_str() {
                    ITEM_SHOW => Some(TrayUiAction::ShowWindow),
                    ITEM_TOGGLE => Some(TrayUiAction::ToggleConnect),
                    ITEM_OPEN_EIP => Some(TrayUiAction::OpenEip),
                    ITEM_QUIT => Some(TrayUiAction::Quit),
                    _ => None,
                },
                _ => None,
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_app_icon_decodes_cleanly() {
        assert!(
            load_app_icon().is_some(),
            "assets/gemini.png must decode into a valid RGBA cpui::Bitmap"
        );
    }
}
