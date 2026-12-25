//! Native desktop UI built on `cpui` (CPU-rendered immediate-mode GUI) and
//! `cpui-desktop` (system tray).

pub mod app;
pub mod bridge;
pub mod captcha;
pub mod linux_display;
pub mod tray;

pub use app::{run_app, AppContext};
pub use bridge::{CpuiBridge, DrainedUpdates, TrayUiAction, UiNotification, MAX_LOG_LINES};
#[cfg(target_os = "linux")]
pub use linux_display::{configure_linux_display_backend, recover_root_display_env};
