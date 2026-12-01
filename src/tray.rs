//! System tray icon, split by platform.
//!
//! Linux uses `ksni` (StatusNotifierItem over D-Bus, pure Rust).
//! Windows uses `tray-icon`.
//! Other platforms (including macOS and *BSD) use a stub implementation.
//!
//! Behaviour:
//!   * Left-click opens the web UI in the system browser.
//!   * Right-click opens a context menu: "打开网页" / "退出".
//!
//! A `tokio::sync::oneshot` sender is fired when the user selects "退出",
//! signalling the main loop to begin graceful shutdown.

#[derive(Debug, thiserror::Error)]
pub enum TrayError {
    #[error("failed to decode tray icon: {0}")]
    #[allow(dead_code)]
    Icon(String),
    #[error("failed to build tray icon: {0}")]
    #[allow(dead_code)]
    Build(String),
}

#[cfg(any(target_os = "linux", target_os = "windows"))]
const ICON_BYTES: &[u8] = include_bytes!("../assets/gemini.png");

#[cfg(target_os = "linux")]
mod linux_impl;
#[cfg(target_os = "linux")]
pub use linux_impl::TrayController;

#[cfg(target_os = "windows")]
mod desktop_impl;
#[cfg(target_os = "windows")]
pub use desktop_impl::TrayController;

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
mod unsupported_impl {
    use tokio::sync::oneshot;

    use super::TrayError;

    pub struct TrayController;

    impl TrayController {
        pub fn new(
            _port: u16,
            _bootstrap: zju_connect_gui::web::server::BootstrapIssuer,
        ) -> Result<(Self, oneshot::Receiver<()>), TrayError> {
            Err(TrayError::Build(
                "system tray is not supported on this platform yet".to_string(),
            ))
        }

        #[allow(dead_code)]
        pub fn set_connected(&self, _connected: bool) {}
    }
}
#[cfg(not(any(target_os = "linux", target_os = "windows")))]
pub use unsupported_impl::TrayController;

#[cfg(any(target_os = "linux", target_os = "windows"))]
fn open_web_ui(port: u16, bootstrap: &zju_connect_gui::web::server::BootstrapIssuer) {
    let code = bootstrap.issue_code();
    let url = format!("http://127.0.0.1:{port}/?code={code}");
    // Shared launcher: this process usually runs elevated, and a browser started as
    // root is refused on Unix (and gets a High-integrity token on Windows). It also
    // reaps the launcher so clicking the tray icon does not leave `<defunct>`
    // processes behind. The token is never logged.
    if let Err(err) = zju_connect_gui::backend::external_links::open_url_in_default_browser(&url) {
        log::warn!("could not open the web UI from the tray: {err}");
    }
}
