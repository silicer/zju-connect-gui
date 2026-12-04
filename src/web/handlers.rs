//! Axum HTTP handlers for the web UI API.

use std::sync::Arc;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Json;
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

use crate::backend::browser_detect::{self, DetectedBrowser};
use crate::backend::launch_options::LaunchOptions;
use crate::backend::proxy::ProxyManager;
use crate::backend::settings_store::{prepare_options, UserSettingsStore};

/// Shared application state passed to every handler via axum `State`.
#[derive(Clone)]
pub struct AppState {
    pub manager: ProxyManager,
    pub settings: Arc<UserSettingsStore>,
    pub bridge: Arc<crate::web::bridge::WebUiBridge>,
    /// Bound port; also used by the auth middleware for the Host check.
    pub port: u16,
    /// Per-launch auth token; required (header or `?token=`) on all /api routes.
    pub auth_token: String,
    /// Elevation requests from the web UI, consumed by the main event loop.
    /// Capacity-1 channel: requests are single-flight.
    pub elevate_tx: mpsc::Sender<Vec<String>>,
    /// True while an elevation attempt is queued or showing a UAC prompt.
    pub elevation_in_flight: Arc<std::sync::atomic::AtomicBool>,
    /// One-time bootstrap codes exchangeable for an HttpOnly session cookie.
    pub bootstrap: crate::web::server::BootstrapIssuer,
    /// Signals the main loop to perform graceful shutdown (for platforms/states
    /// without a system tray, such as macOS and elevated Linux).
    pub quit_tx: Arc<std::sync::Mutex<Option<tokio::sync::oneshot::Sender<()>>>>,
    /// Becomes `true` once graceful proxy teardown has completed.
    pub quit_done_rx: tokio::sync::watch::Receiver<bool>,
    /// Serializes the native file-picker dialog: only one dialog may be open
    /// at a time (a second concurrent request is rejected with 409).
    pub dialog_lock: Arc<tokio::sync::Mutex<()>>,
}

// ── Settings ──────────────────────────────────────────────────────────

/// Returns the current LaunchOptions from the settings store, augmented
/// with any live overrides the caller wants (currently none).
pub async fn get_settings(State(state): State<AppState>) -> impl IntoResponse {
    match state.settings.load() {
        Ok(opts) => Json(opts).into_response(),
        Err(err) => {
            log::error!("get_settings: {err}");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// Saves settings and returns the normalized result.
///
/// `LaunchOptions` is `#[serde(default)]`, so a partial payload deserializes
/// missing fields to empty strings/false — and this handler writes the whole
/// object back. A client that posts only the fields it changed would therefore
/// wipe the stored password (and every other omitted field). Treat an empty
/// password in the request as "keep the stored one": the UI always sends the
/// value it loaded, so a deliberate clear would be indistinguishable from an
/// omission and is not a case worth supporting.
pub async fn save_settings(
    State(state): State<AppState>,
    Json(raw): Json<LaunchOptions>,
) -> impl IntoResponse {
    let mut prepared = prepare_options(raw);
    if prepared.password.is_empty() {
        match state.settings.load() {
            Ok(stored) => prepared.password = stored.password,
            Err(err) => log::warn!("save_settings: settings load: {err}"),
        }
    }
    if let Err(err) = state.settings.save(prepared.clone()) {
        log::error!("save_settings: {err}");
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    Json(prepared).into_response()
}

// ── Proxy control ─────────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct StartRequest {
    /// If present, use these options. Otherwise load from settings store.
    #[serde(default)]
    pub options: Option<LaunchOptions>,
}

pub async fn start_proxy(
    State(state): State<AppState>,
    Json(req): Json<StartRequest>,
) -> impl IntoResponse {
    let options = match req.options {
        Some(opts) => prepare_options(opts),
        None => match state.settings.load() {
            Ok(opts) => opts,
            Err(err) => {
                log::error!("start_proxy: settings load: {err}");
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "读取设置失败，请查看日志".to_string(),
                )
                    .into_response();
            }
        },
    };

    if let Err(err) = options.validate() {
        return (StatusCode::BAD_REQUEST, err.to_string()).into_response();
    }

    // Save before starting so the next cold-start picks up the latest.
    if let Err(err) = state.settings.save(options.clone()) {
        log::warn!("start_proxy: settings save: {err}");
    }

    match state.manager.start(options) {
        Ok(()) => StatusCode::OK.into_response(),
        Err(err) => {
            let code = match &err {
                crate::backend::proxy::StartError::AlreadyRunning => StatusCode::CONFLICT,
                crate::backend::proxy::StartError::SessionStopped => StatusCode::CONFLICT,
                crate::backend::proxy::StartError::Validation(_) => StatusCode::BAD_REQUEST,
                crate::backend::proxy::StartError::NeedsElevation => {
                    StatusCode::PRECONDITION_FAILED
                }
                _ => StatusCode::INTERNAL_SERVER_ERROR,
            };
            if code == StatusCode::INTERNAL_SERVER_ERROR {
                log::error!("start_proxy: {err}");
                (code, "启动失败，请查看日志".to_string()).into_response()
            } else {
                (code, err.to_string()).into_response()
            }
        }
    }
}

pub async fn quit_app(State(state): State<AppState>) -> impl IntoResponse {
    let mut alive = true;
    if let Some(tx) = state
        .quit_tx
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
    {
        alive = tx.send(()).is_ok();
    }
    if alive {
        let mut rx = state.quit_done_rx.clone();
        let _ = tokio::time::timeout(
            std::time::Duration::from_secs(15),
            rx.wait_for(|&done| done),
        )
        .await;
    }
    StatusCode::OK.into_response()
}

pub async fn stop_proxy(State(state): State<AppState>) -> impl IntoResponse {
    match state.manager.stop() {
        Ok(()) => StatusCode::OK.into_response(),
        Err(err) => {
            log::error!("stop_proxy: {err}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "停止失败，请查看日志".to_string(),
            )
                .into_response()
        }
    }
}

// ── Elevate (UAC for TUN mode) ────────────────────────────────────────

#[derive(Deserialize)]
pub struct ElevateRequest {
    /// The options that require elevation (TUN mode).
    pub options: LaunchOptions,
}

pub async fn elevate(
    State(state): State<AppState>,
    Json(req): Json<ElevateRequest>,
) -> impl IntoResponse {
    let options = prepare_options(req.options);
    if let Err(err) = options.validate() {
        return (StatusCode::BAD_REQUEST, err.to_string()).into_response();
    }

    use std::sync::atomic::Ordering;
    if state
        .elevation_in_flight
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return (
            StatusCode::CONFLICT,
            "已有提权请求正在处理中，请稍候".to_string(),
        )
            .into_response();
    }

    if let Err(err) = state.settings.save(options) {
        state.elevation_in_flight.store(false, Ordering::Release);
        log::error!("elevate: settings save: {err}");
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            "保存设置失败，请查看日志".to_string(),
        )
            .into_response();
    }

    use crate::backend::relaunch_args::build_elevated_relaunch_args;
    let parent_pid = std::process::id();
    let args = build_elevated_relaunch_args(parent_pid);

    match state.elevate_tx.try_send(args) {
        Ok(()) => StatusCode::OK.into_response(),
        Err(mpsc::error::TrySendError::Full(_)) => (
            StatusCode::CONFLICT,
            "已有提权请求正在处理中，请稍候".to_string(),
        )
            .into_response(),
        Err(mpsc::error::TrySendError::Closed(_)) => {
            state.elevation_in_flight.store(false, Ordering::Release);
            log::error!("elevate: elevation channel closed");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "提权通道不可用，请重启应用后重试".to_string(),
            )
                .into_response()
        }
    }
}

// ── Interactive input ─────────────────────────────────────────────────

#[derive(Deserialize)]
pub struct SubmitInputRequest {
    pub value: String,
    /// Optional input kind ("sms" / "callback" / "captcha") so the backend
    /// can reject submissions that answer a different pending prompt.
    #[serde(default)]
    pub kind: Option<String>,
}

pub async fn submit_input(
    State(state): State<AppState>,
    Json(req): Json<SubmitInputRequest>,
) -> impl IntoResponse {
    match state.manager.submit_input(&req.value, req.kind.as_deref()) {
        Ok(()) => StatusCode::OK.into_response(),
        Err(err) => (StatusCode::BAD_REQUEST, err.to_string()).into_response(),
    }
}

// ── Status snapshot ───────────────────────────────────────────────────

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StatusSnapshot {
    pub session_active: bool,
    pub ready: bool,
    pub awaiting: Option<String>,
    /// `windows` / `linux` / `macos` / other, so the UI does not have to guess the
    /// platform from `navigator.platform` (deprecated, and it reports `Win32` for
    /// ARM64 Windows where the per-process proxy is not available).
    pub os: String,
    /// Whether this build can actually do per-process proxying.
    pub process_proxy_supported: bool,
    /// The default process list for this OS, so the UI does not have to hardcode a
    /// second copy of `default_process_proxy_processes()`.
    pub default_process_proxy_processes: Vec<String>,
    /// Why the per-process proxy is not running although the session wants it, if
    /// that is the case. Without this the UI only showed "connected" and whatever
    /// the user believed was proxied went out directly.
    pub process_proxy_error: Option<String>,
    /// Pending graphical captcha image (base64-encoded PNG) if awaiting captcha input.
    pub pending_captcha_base64: Option<String>,
}

pub async fn get_status(State(state): State<AppState>) -> impl IntoResponse {
    let snap = state.manager.snapshot();
    let os = if cfg!(target_os = "windows") {
        "windows"
    } else if cfg!(target_os = "linux") {
        "linux"
    } else if cfg!(target_os = "macos") {
        "macos"
    } else {
        "other"
    };
    Json(StatusSnapshot {
        session_active: snap.session_active,
        ready: snap.ready,
        awaiting: snap.awaiting,
        os: os.to_string(),
        process_proxy_supported: crate::backend::proxy::perproc::is_supported(),
        default_process_proxy_processes:
            crate::backend::launch_options::default_process_proxy_processes(),
        process_proxy_error: snap.process_proxy_error,
        pending_captcha_base64: state.manager.pending_captcha_base64(),
    })
    .into_response()
}

// ── Browser detection / picker / EIP ─────────────────────────────────

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BrowserListResponse {
    pub browsers: Vec<DetectedBrowser>,
}

/// List locally installed browsers for the settings dropdown.
pub async fn list_browsers() -> impl IntoResponse {
    // Registry / PATH scans do filesystem I/O; keep them off the workers.
    let browsers = tokio::task::spawn_blocking(browser_detect::detect_installed_browsers)
        .await
        .unwrap_or_default();
    Json(BrowserListResponse { browsers }).into_response()
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SelectBrowserResponse {
    /// `null` when the user cancelled the dialog.
    pub path: Option<String>,
}

/// Open a native file-picker dialog and return the chosen executable path.
///
/// The dialog must be opened by this process (browsers hide real paths from
/// web pages), and only one can be open at a time.
pub async fn select_browser_file(State(state): State<AppState>) -> impl IntoResponse {
    let Ok(guard) = state.dialog_lock.clone().try_lock_owned() else {
        return (
            StatusCode::CONFLICT,
            "已有文件选择对话框打开，请先处理".to_string(),
        )
            .into_response();
    };
    // Move the owned mutex guard into the blocking task so disconnecting the
    // HTTP request does not release the lock while the native dialog is open.
    let result = tokio::task::spawn_blocking(move || {
        let _guard = guard;
        browser_detect::pick_browser_file_dialog()
    })
    .await;
    match result {
        Ok(Ok(path)) => Json(SelectBrowserResponse { path }).into_response(),
        Ok(Err(err)) => {
            log::error!("select_browser_file: dialog failed: {err}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "打开文件选择对话框失败，请查看日志".to_string(),
            )
                .into_response()
        }
        Err(err) => {
            log::error!("select_browser_file: blocking task failed: {err}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "文件选择对话框任务异常退出".to_string(),
            )
                .into_response()
        }
    }
}

#[derive(Deserialize, Default)]
pub struct OpenEipRequest {
    /// The UI's live settings. When present they win over the settings store,
    /// so a browser picked a second ago takes effect without reconnecting;
    /// a bodyless call falls back to the stored settings.
    #[serde(default)]
    pub options: Option<LaunchOptions>,
}

/// Open the EIP portal on demand (the "打开 EIP" button) in the browser.
/// Independent of the session: no proxy is attached, so it also works before
/// connecting.
pub async fn open_eip_now(
    State(state): State<AppState>,
    body: Option<Json<OpenEipRequest>>,
) -> impl IntoResponse {
    let options = match body.and_then(|Json(req)| req.options) {
        Some(opts) => prepare_options(opts),
        None => match state.settings.load() {
            Ok(opts) => opts,
            Err(err) => {
                log::error!("open_eip_now: settings load: {err}");
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "读取设置失败，请查看日志".to_string(),
                )
                    .into_response();
            }
        },
    };
    let manager = state.manager.clone();
    let res = tokio::task::spawn_blocking(move || manager.open_eip_manual(&options)).await;
    match res {
        Ok(Ok(())) => StatusCode::OK.into_response(),
        Ok(Err(err)) => {
            log::warn!("open_eip_now: {err}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "打开 EIP 失败，请检查浏览器配置或查看日志".to_string(),
            )
                .into_response()
        }
        Err(err) => {
            log::error!("open_eip_now: blocking task failed: {err}");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "打开 EIP 任务异常退出".to_string(),
            )
                .into_response()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The UI reads these as `processProxySupported` / `defaultProcessProxyProcesses`
    /// / `os`. Rust-side renames are invisible to the frontend — a mismatched key
    /// just yields `undefined`, and the feature silently disappears (that is exactly
    /// how `processProxySupported` would have hidden the checkbox for everyone).
    #[test]
    fn status_snapshot_serialises_as_camel_case() {
        let snapshot = StatusSnapshot {
            session_active: true,
            ready: false,
            awaiting: Some("需要短信验证码".to_string()),
            os: "linux".to_string(),
            process_proxy_supported: true,
            default_process_proxy_processes: vec!["xfreerdp".to_string()],
            process_proxy_error: Some("WinDivert64.sys is missing".to_string()),
            pending_captcha_base64: Some("iVBORw0KGgo=".to_string()),
        };
        let json = serde_json::to_value(&snapshot).expect("snapshot must serialise");
        let object = json.as_object().expect("snapshot is an object");
        for key in [
            "sessionActive",
            "ready",
            "awaiting",
            "os",
            "processProxySupported",
            "defaultProcessProxyProcesses",
            "processProxyError",
            "pendingCaptchaBase64",
        ] {
            assert!(object.contains_key(key), "missing key {key} in {json}");
        }
        assert!(
            object.keys().all(|key| !key.contains('_')),
            "snake_case leaked into {json}"
        );
    }
}
