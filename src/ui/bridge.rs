//! Thread-safe bridge from `ProxyManager` and background Tokio tasks into the
//! `cpui` event loop.
//!
//! Log lines go into a bounded ring buffer (`MAX_LOG_LINES`) so noisy debug
//! dumps never exhaust memory or evict control events. Non-log events (state
//! transitions, SMS/callback prompts, captcha images, per-process proxy
//! verdicts, elevation outcomes, tray actions, and OS termination signals) sit
//! in a separate lossless queue. Events emitted before frame 1 (such as during
//! post-elevation `resume_pending_connect`) stay queued until `App::update`
//! drains them.

use std::collections::VecDeque;
use std::sync::Mutex;

use crate::backend::browser_detect::DetectedBrowser;
use crate::backend::proxy::{ProxyEvent, UiBridge};

/// Maximum number of log lines retained by the bridge and log viewer.
pub const MAX_LOG_LINES: usize = 1000;

/// Actions originating from the `cpui-desktop` system tray.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayUiAction {
    ShowWindow,
    ToggleConnect,
    OpenEip,
    Quit,
}

/// Asynchronous notifications pushed from background tasks into the UI thread.
#[derive(Debug, Clone)]
pub enum UiNotification {
    /// Non-log `ProxyEvent` (`State`, `NeedInput`, `NeedCaptcha`, `ProcessProxy`, `Error`).
    ProxyControl(ProxyEvent),
    /// Result of `browser_detect::detect_installed_browsers`.
    BrowsersDetected(Vec<DetectedBrowser>),
    /// Result of `browser_detect::pick_browser_file_dialog` fallback.
    BrowserFilePicked(Result<Option<String>, String>),
    /// Result of `external_links::open_eip`.
    OpenEipFinished(Result<(), String>),
    /// Result of `platform::relaunch_self_elevated`.
    /// `Ok(())` means the elevated copy was launched and this process must exit.
    ElevationFinished(Result<(), String>),
    /// Action triggered from the system tray icon or context menu.
    TrayAction(TrayUiAction),
    /// OS termination signal (`SIGINT`, `SIGTERM`, `CTRL_CLOSE`, etc.).
    ExternalQuit(&'static str),
}

/// Snapshot of queued updates returned by [`CpuiBridge::drain`].
#[derive(Debug, Default)]
pub struct DrainedUpdates {
    pub logs: Vec<String>,
    pub notifications: Vec<UiNotification>,
    pub show_window_requested: bool,
}

impl DrainedUpdates {
    pub fn is_empty(&self) -> bool {
        self.logs.is_empty() && self.notifications.is_empty() && !self.show_window_requested
    }
}

struct BridgeInner {
    logs: VecDeque<String>,
    notifications: VecDeque<UiNotification>,
    show_window_requested: bool,
    waker: Option<cpui::Waker>,
}

pub struct CpuiBridge {
    inner: Mutex<BridgeInner>,
}

impl Default for CpuiBridge {
    fn default() -> Self {
        Self::new()
    }
}

impl CpuiBridge {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(BridgeInner {
                logs: VecDeque::new(),
                notifications: VecDeque::new(),
                show_window_requested: false,
                waker: None,
            }),
        }
    }

    /// Register (or replace) the `cpui::Waker` used to wake `App::update`.
    /// If updates arrived before the waker was attached, immediately wake once.
    pub fn set_waker(&self, waker: cpui::Waker) {
        let should_wake = {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            inner.waker = Some(waker.clone());
            !inner.logs.is_empty() || !inner.notifications.is_empty() || inner.show_window_requested
        };
        if should_wake {
            waker.wake();
        }
    }

    /// Append a log line (evicting the oldest if over [`MAX_LOG_LINES`]) and wake the UI.
    pub fn push_log(&self, line: String) {
        let waker = {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if inner.logs.len() >= MAX_LOG_LINES {
                let overflow = inner.logs.len() + 1 - MAX_LOG_LINES;
                inner.logs.drain(..overflow);
            }
            inner.logs.push_back(line);
            inner.waker.clone()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    /// Push a lossless notification and wake the UI.
    pub fn push_notification(&self, notification: UiNotification) {
        let waker = {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if matches!(
                notification,
                UiNotification::ProxyControl(
                    ProxyEvent::NeedInput { .. } | ProxyEvent::NeedCaptcha { .. }
                ) | UiNotification::TrayAction(TrayUiAction::ShowWindow)
            ) {
                inner.show_window_requested = true;
            }
            inner.notifications.push_back(notification);
            inner.waker.clone()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    /// Request that the main window be shown and brought forward.
    pub fn request_show_window(&self) {
        self.show_window();
    }

    /// Trigger a UI wakeup without enqueueing a notification (used by timers).
    pub fn wake(&self) {
        let waker = self
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .waker
            .clone();
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    /// Atomically drain all buffered logs, control notifications, and any
    /// pending show-window flag.
    pub fn drain(&self) -> DrainedUpdates {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let logs = inner.logs.drain(..).collect();
        let notifications = inner.notifications.drain(..).collect();
        let show_window_requested = std::mem::take(&mut inner.show_window_requested);
        DrainedUpdates {
            logs,
            notifications,
            show_window_requested,
        }
    }
}

impl UiBridge for CpuiBridge {
    fn emit_event(&self, event: ProxyEvent) {
        match event {
            ProxyEvent::Log(line) => self.push_log(line),
            other => self.push_notification(UiNotification::ProxyControl(other)),
        }
    }

    fn show_window(&self) {
        let waker = {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            inner.show_window_requested = true;
            inner.waker.clone()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::proxy::{InputKind, ProxyState};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    #[test]
    fn pre_waker_events_are_retained_and_wake_on_register() {
        let bridge = CpuiBridge::new();
        bridge.emit_event(ProxyEvent::NeedInput {
            kind: InputKind::Sms,
            prompt: "Enter SMS".into(),
        });

        let wake_count = Arc::new(AtomicUsize::new(0));
        let counter = wake_count.clone();
        bridge.set_waker(cpui::Waker::new(move || {
            counter.fetch_add(1, Ordering::Relaxed);
        }));

        assert_eq!(wake_count.load(Ordering::Relaxed), 1);
        let drained = bridge.drain();
        assert!(drained.show_window_requested);
        assert_eq!(drained.notifications.len(), 1);
        assert!(matches!(
            &drained.notifications[0],
            UiNotification::ProxyControl(ProxyEvent::NeedInput {
                kind: InputKind::Sms,
                prompt,
            }) if prompt == "Enter SMS"
        ));
    }

    #[test]
    fn log_overflow_caps_at_max_without_dropping_control_events() {
        let bridge = CpuiBridge::new();
        for i in 0..2500 {
            bridge.emit_event(ProxyEvent::Log(format!("line {i}")));
            if i == 10 {
                bridge.emit_event(ProxyEvent::State {
                    state: ProxyState::Connecting,
                    message: None,
                    awaiting: None,
                    running: true,
                    retry_attempt: 0,
                    retry_delay_ms: 0,
                });
            }
            if i == 500 {
                bridge.emit_event(ProxyEvent::NeedCaptcha {
                    base64: "abc".into(),
                    updated_at_ms: 1,
                });
            }
            if i == 2000 {
                bridge.emit_event(ProxyEvent::ProcessProxy {
                    error: Some("failed".into()),
                });
            }
        }

        let drained = bridge.drain();
        assert_eq!(drained.logs.len(), MAX_LOG_LINES);
        assert_eq!(drained.logs.first().map(String::as_str), Some("line 1500"));
        assert_eq!(drained.logs.last().map(String::as_str), Some("line 2499"));
        assert_eq!(drained.notifications.len(), 3);
        assert!(matches!(
            &drained.notifications[0],
            UiNotification::ProxyControl(ProxyEvent::State {
                state: ProxyState::Connecting,
                ..
            })
        ));
        assert!(matches!(
            &drained.notifications[1],
            UiNotification::ProxyControl(ProxyEvent::NeedCaptcha { .. })
        ));
        assert!(matches!(
            &drained.notifications[2],
            UiNotification::ProxyControl(ProxyEvent::ProcessProxy { error: Some(err) })
                if err == "failed"
        ));
    }

    #[test]
    fn need_input_captcha_and_show_window_set_show_flag() {
        let bridge = CpuiBridge::new();
        bridge.emit_event(ProxyEvent::NeedInput {
            kind: InputKind::Callback,
            prompt: "cb".into(),
        });
        assert!(bridge.drain().show_window_requested);
        assert!(!bridge.drain().show_window_requested);

        bridge.emit_event(ProxyEvent::NeedCaptcha {
            base64: "xyz".into(),
            updated_at_ms: 2,
        });
        assert!(bridge.drain().show_window_requested);

        bridge.show_window();
        assert!(bridge.drain().show_window_requested);
    }
}
