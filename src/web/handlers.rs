//! Axum HTTP handlers for the web UI API.

use std::sync::Arc;

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::Json;
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

use crate::backend::browser_detect::{self, DetectedBrowser};
use crate::backend::launch_options::{normalize_launch_options, LaunchOptions};
use crate::backend::proxy::ProxyManager;
use crate::backend::settings_store::UserSettingsStore;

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
pub async fn save_settings(
    State(state): State<AppState>,
    Json(raw): Json<LaunchOptions>,
) -> impl IntoResponse {
    let normalized = normalize_launch_options(raw);
    if let Err(err) = state.settings.save(normalized.clone()) {
        log::error!("save_settings: {err}");
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    Json(normalized).into_response()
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
        Some(opts) => normalize_launch_options(opts),
        None => match state.settings.load() {
            Ok(opts) => opts,
            Err(err) => {
                log::error!("start_proxy: settings load: {err}");
                return (StatusCode::INTERNAL_SERVER_ERROR, err.to_string()).into_response();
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
            let msg = err.to_string();
            let code = match &err {
                crate::backend::proxy::StartError::AlreadyRunning => StatusCode::CONFLICT,
                crate::backend::proxy::StartError::SessionStopped => StatusCode::CONFLICT,
                crate::backend::proxy::StartError::Validation(_) => StatusCode::BAD_REQUEST,
                crate::backend::proxy::StartError::NeedsElevation => {
                    StatusCode::PRECONDITION_FAILED
                }
                _ => StatusCode::INTERNAL_SERVER_ERROR,
            };
            (code, msg).into_response()
        }
    }
}

pub async fn stop_proxy(State(state): State<AppState>) -> impl IntoResponse {
    match state.manager.stop() {
        Ok(()) => StatusCode::OK.into_response(),
        Err(err) => {
            log::error!("stop_proxy: {err}");
            (StatusCode::INTERNAL_SERVER_ERROR, err.to_string()).into_response()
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
    let options = normalize_launch_options(req.options);

    if let Err(err) = state.settings.save(options) {
        log::error!("elevate: settings save: {err}");
        return (StatusCode::INTERNAL_SERVER_ERROR, err.to_string()).into_response();
    }

    use crate::backend::relaunch_args::build_elevated_relaunch_args;
    let parent_pid = std::process::id();
    let args = build_elevated_relaunch_args(parent_pid);

    // The main event loop consumes this and performs the elevated relaunch. It
    // keeps listening afterwards, so a failed relaunch (UAC denied / platform
    // unsupported) can simply be retried from the UI. try_send: while a request
    // is already queued, additional clicks are dropped (single-flight).
    let _ = state.elevate_tx.try_send(args);

    StatusCode::OK.into_response()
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
    let Ok(_guard) = state.dialog_lock.try_lock() else {
        return (
            StatusCode::CONFLICT,
            "已有文件选择对话框打开，请先处理".to_string(),
        )
            .into_response();
    };
    let path = tokio::task::spawn_blocking(browser_detect::pick_browser_file_dialog)
        .await
        .unwrap_or_else(|err| Err(format!("文件对话框任务失败: {err}")));
    match path {
        Ok(path) => Json(SelectBrowserResponse { path }).into_response(),
        Err(err) => (StatusCode::INTERNAL_SERVER_ERROR, err).into_response(),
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
        Some(opts) => normalize_launch_options(opts),
        None => match state.settings.load() {
            Ok(opts) => opts,
            Err(err) => {
                log::error!("open_eip_now: settings load: {err}");
                return (StatusCode::INTERNAL_SERVER_ERROR, err.to_string()).into_response();
            }
        },
    };
    match state.manager.open_eip_manual(&options) {
        Ok(()) => StatusCode::OK.into_response(),
        Err(err) => (StatusCode::INTERNAL_SERVER_ERROR, err.to_string()).into_response(),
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
        ] {
            assert!(object.contains_key(key), "missing key {key} in {json}");
        }
        assert!(
            object.keys().all(|key| !key.contains('_')),
            "snake_case leaked into {json}"
        );
    }
}
