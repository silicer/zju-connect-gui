//! Main `cpui::App` implementation providing 1:1 parity with the former web UI
//! plus native tray integration, debounced auto-save across all fields, and
//! dual-fallback browser file picking.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use cpui::{
    App, AppControl, Appearance, Color, FileDialog, FileDialogOutcome, Font, Locale, Options, Rect,
    Scrollbar, Style, Tone, Ui, Window,
};

use crate::backend::browser_detect::{self, BrowserKind, DetectedBrowser};
use crate::backend::external_links;
use crate::backend::launch_options::{default_process_proxy_processes, LaunchOptions};
use crate::backend::pending_connect_store::PendingConnectStore;
use crate::backend::platform;
use crate::backend::proxy::{self, InputKind, ProxyEvent, ProxyManager, ProxyState};
use crate::backend::relaunch_args::build_elevated_relaunch_args;
use crate::backend::settings_store::{default_launch_options, prepare_options, UserSettingsStore};
use crate::ui::bridge::{CpuiBridge, TrayUiAction, UiNotification, MAX_LOG_LINES};
use crate::ui::captcha::{
    decode_captcha_png, fit_display_size, format_captcha_payload, map_click_to_point, CaptchaPoint,
    DecodedCaptcha,
};
use crate::ui::linux_display::apply_cjk_font_fallbacks;
use crate::ui::tray::{load_app_icon, TrayManager};

const WINDOW_TITLE: &str = "ZJU Connect";
const APP_ID: &str = "zju-connect-gui";
const WINDOW_SIZE: (f32, f32) = (720.0, 640.0);
const WINDOW_MIN_SIZE: (f32, f32) = (560.0, 480.0);
const PERSIST_DEBOUNCE: Duration = Duration::from_millis(400);

const DIALOG_INPUT: &str = "zju-input-dialog";
const DIALOG_CAPTCHA: &str = "zju-captcha-dialog";
const DIALOG_QUIT: &str = "zju-quit-dialog";
const FILE_DIALOG_BROWSER: &str = "zju-browser-picker";

const CAPTCHA_MAX_DRAW_W: f32 = 460.0;
const CAPTCHA_MAX_DRAW_H: f32 = 300.0;
const CAPTCHA_MARKER_RADIUS: f32 = 9.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Settings,
    Logs,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ActiveModal {
    None,
    Input {
        kind: InputKind,
        title: String,
        prompt: String,
    },
    Captcha {
        base64: String,
    },
    QuitConfirm,
}

/// Dependencies handed from `main()` to the `cpui` UI thread.
pub struct AppContext {
    pub runtime: tokio::runtime::Handle,
    pub manager: ProxyManager,
    pub settings: Arc<UserSettingsStore>,
    pub pending: Arc<PendingConnectStore>,
    pub bridge: Arc<CpuiBridge>,
    pub elevation_in_flight: Arc<AtomicBool>,
}

/// Outcome returned from [`run_app`] so `main()` can distinguish a normal exit
/// from an elevated-process handoff.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RunOutcome {
    pub relaunched_elevated: bool,
}

/// Build the shared window options for initial launch and tray re-open.
fn build_window_options(icon: Option<cpui::Bitmap>) -> Options {
    let mut options = Options::new(WINDOW_TITLE)
        .size(WINDOW_SIZE.0, WINDOW_SIZE.1)
        .min_size(WINDOW_MIN_SIZE.0, WINDOW_MIN_SIZE.1)
        .centered()
        .app_id(APP_ID)
        .appearance(Appearance::System)
        .locale(Locale::zh_cn());
    if let Some(icon) = icon {
        options = options.icon(icon);
    }
    apply_cjk_font_fallbacks(options)
}

/// Run the `cpui` event loop on the calling (main) thread.
pub fn run_app(ctx: AppContext) -> Result<RunOutcome, cpui::Error> {
    let icon = load_app_icon();
    let window_options = build_window_options(icon.clone());
    let relaunched_flag = Arc::new(AtomicBool::new(false));
    let app = ZjuConnectApp::new(ctx, icon, window_options.clone(), relaunched_flag.clone());
    cpui::run(window_options, app)?;
    Ok(RunOutcome {
        relaunched_elevated: relaunched_flag.load(Ordering::Acquire),
    })
}

struct ZjuConnectApp {
    runtime: tokio::runtime::Handle,
    manager: ProxyManager,
    settings: Arc<UserSettingsStore>,
    pending: Arc<PendingConnectStore>,
    bridge: Arc<CpuiBridge>,
    elevation_in_flight: Arc<AtomicBool>,
    relaunched_flag: Arc<AtomicBool>,

    icon: Option<cpui::Bitmap>,
    window_options: Options,
    tray: Option<TrayManager>,
    tray_tried: bool,
    waker_registered: bool,
    main_window_seen: bool,
    shutting_down: bool,
    relaunched_elevated: bool,

    tab: Tab,
    options: LaunchOptions,
    process_proxy_text: String,
    eip_browser_args_text: String,
    eip_browser_choice: String,
    detected_browsers: Vec<DetectedBrowser>,
    advanced_browser_open: bool,

    dirty_since: Option<Instant>,
    save_generation: u64,
    pending_reconnect_hint: bool,

    running: bool,
    ready: bool,
    starting: bool,
    stopping: bool,
    status_message: String,
    process_proxy_error: String,

    loading_browsers: bool,
    browsing: bool,
    opening_eip: bool,

    logs: VecDeque<(u64, String)>,
    next_log_seq: u64,

    modal: ActiveModal,
    modal_needs_sync: bool,
    modal_input_value: String,
    modal_submitting: bool,
    decoded_captcha: Option<DecodedCaptcha>,
    captcha_error: Option<String>,
    captcha_points: Vec<CaptchaPoint>,
}

impl ZjuConnectApp {
    fn new(
        ctx: AppContext,
        icon: Option<cpui::Bitmap>,
        window_options: Options,
        relaunched_flag: Arc<AtomicBool>,
    ) -> Self {
        let options = ctx.settings.load().unwrap_or_else(|err| {
            log::warn!("settings load failed: {err}; using defaults");
            default_launch_options()
        });
        let process_proxy_text = options.process_proxy_processes.join("\n");
        let eip_browser_args_text = options.eip_browser_args.join("\n");
        let eip_browser_choice = options.eip_browser_program.clone();

        let snap = ctx.manager.snapshot();
        let running = snap.session_active;
        let ready = snap.ready;
        let process_proxy_error = snap.process_proxy_error.unwrap_or_default();

        let mut modal = ActiveModal::None;
        let mut decoded_captcha = None;
        let mut captcha_error = None;
        let mut modal_needs_sync = false;
        if let Some(awaiting) = snap.awaiting.as_deref() {
            match awaiting {
                "sms" => {
                    modal = ActiveModal::Input {
                        kind: InputKind::Sms,
                        title: "短信验证码".to_string(),
                        prompt: "Please enter the SMS code".to_string(),
                    };
                    modal_needs_sync = true;
                }
                "callback" => {
                    modal = ActiveModal::Input {
                        kind: InputKind::Callback,
                        title: "输入需求".to_string(),
                        prompt: "Please enter the callback URL".to_string(),
                    };
                    modal_needs_sync = true;
                }
                "captcha" => {
                    if let Some(b64) = ctx.manager.pending_captcha_base64() {
                        match decode_captcha_png(&b64) {
                            Ok(decoded) => decoded_captcha = Some(decoded),
                            Err(err) => captcha_error = Some(err),
                        }
                        modal = ActiveModal::Captcha { base64: b64 };
                        modal_needs_sync = true;
                    }
                }
                _ => {}
            }
        }

        Self {
            runtime: ctx.runtime,
            manager: ctx.manager,
            settings: ctx.settings,
            pending: ctx.pending,
            bridge: ctx.bridge,
            elevation_in_flight: ctx.elevation_in_flight,
            relaunched_flag,
            icon,
            window_options,
            tray: None,
            tray_tried: false,
            waker_registered: false,
            main_window_seen: false,
            shutting_down: false,
            relaunched_elevated: false,
            tab: Tab::Settings,
            options,
            process_proxy_text,
            eip_browser_args_text,
            eip_browser_choice,
            detected_browsers: Vec::new(),
            advanced_browser_open: false,
            dirty_since: None,
            save_generation: 0,
            pending_reconnect_hint: false,
            running,
            ready,
            starting: false,
            stopping: false,
            status_message: String::new(),
            process_proxy_error,
            loading_browsers: true,
            browsing: false,
            opening_eip: false,
            logs: VecDeque::new(),
            next_log_seq: 0,
            modal,
            modal_needs_sync,
            modal_input_value: String::new(),
            modal_submitting: false,
            decoded_captcha,
            captcha_error,
            captcha_points: Vec::new(),
        }
    }

    fn parse_lines(raw: &str) -> Vec<String> {
        raw.split('\n')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect()
    }

    fn mark_dirty(&mut self, affects_connection: bool) {
        self.dirty_since = Some(Instant::now());
        self.save_generation = self.save_generation.wrapping_add(1);
        if self.running && affects_connection {
            self.pending_reconnect_hint = true;
        }
        let gen = self.save_generation;
        let bridge = self.bridge.clone();
        self.runtime.spawn(async move {
            tokio::time::sleep(PERSIST_DEBOUNCE).await;
            let _ = gen;
            bridge.wake();
        });
    }

    fn persist_now(&mut self, affects_connection: bool) {
        self.dirty_since = None;
        self.save_generation = self.save_generation.wrapping_add(1);
        if self.running && affects_connection {
            self.pending_reconnect_hint = true;
        }
        let prepared = prepare_options(self.options.clone());
        let settings = self.settings.clone();
        if let Err(err) = settings.save(prepared) {
            log::warn!("settings save failed: {err}");
        }
    }

    fn flush_dirty_settings(&mut self) {
        if self.dirty_since.is_some() {
            self.persist_now(false);
        }
    }

    fn append_logs(&mut self, lines: Vec<String>) {
        if lines.is_empty() {
            return;
        }
        for line in lines {
            if self.logs.len() >= MAX_LOG_LINES {
                self.logs.pop_front();
            }
            let seq = self.next_log_seq;
            self.next_log_seq = self.next_log_seq.wrapping_add(1);
            self.logs.push_back((seq, line));
        }
    }

    fn clear_modal(&mut self) {
        self.modal = ActiveModal::None;
        self.modal_input_value.clear();
        self.modal_submitting = false;
        self.decoded_captcha = None;
        self.captcha_error = None;
        self.captcha_points.clear();
        self.modal_needs_sync = true;
    }

    fn handle_proxy_event(&mut self, event: ProxyEvent) {
        match event {
            ProxyEvent::Log(line) => self.append_logs(vec![line]),
            ProxyEvent::State {
                state,
                message,
                awaiting,
                running,
                ..
            } => {
                self.running = running;
                self.ready = state == ProxyState::Connected;
                if let Some(msg) = message {
                    self.status_message = msg;
                } else if let Some(awaiting) = awaiting {
                    self.status_message = format!("等待输入: {awaiting}");
                } else {
                    self.status_message.clear();
                }

                if state == ProxyState::Stopped && !running {
                    self.process_proxy_error.clear();
                    self.pending_reconnect_hint = false;
                }
                if (state == ProxyState::Stopped || state == ProxyState::Connected)
                    && !matches!(self.modal, ActiveModal::QuitConfirm)
                {
                    self.clear_modal();
                }
                self.starting = false;
                self.stopping = false;
            }
            ProxyEvent::NeedInput { kind, prompt } => {
                let title = match kind {
                    InputKind::Sms => "短信验证码",
                    InputKind::Callback => "输入需求",
                };
                self.modal = ActiveModal::Input {
                    kind,
                    title: title.to_string(),
                    prompt,
                };
                self.modal_input_value.clear();
                self.modal_submitting = false;
                self.decoded_captcha = None;
                self.captcha_error = None;
                self.captcha_points.clear();
                self.modal_needs_sync = true;
                self.status_message.clear();
            }
            ProxyEvent::NeedCaptcha { base64, .. } => {
                let same_image = matches!(
                    &self.modal,
                    ActiveModal::Captcha { base64: cur } if cur == &base64
                );
                if !same_image {
                    self.captcha_points.clear();
                    match decode_captcha_png(&base64) {
                        Ok(decoded) => {
                            self.decoded_captcha = Some(decoded);
                            self.captcha_error = None;
                        }
                        Err(err) => {
                            self.decoded_captcha = None;
                            self.captcha_error = Some(err);
                        }
                    }
                }
                self.modal = ActiveModal::Captcha { base64 };
                self.modal_submitting = false;
                self.modal_needs_sync = true;
                self.status_message.clear();
            }
            ProxyEvent::ProcessProxy { error } => {
                self.process_proxy_error = error.unwrap_or_default();
            }
            ProxyEvent::Error(msg) => {
                self.status_message = msg;
                self.starting = false;
                self.stopping = false;
            }
        }
    }

    fn process_notifications(&mut self, app: &mut AppControl<'_>) {
        let drained = self.bridge.drain();
        let mut need_open_main = drained.show_window_requested || app.reopened();

        self.append_logs(drained.logs);

        let mut tray_actions = self
            .tray
            .as_ref()
            .map(TrayManager::drain_actions)
            .unwrap_or_default();

        for notification in drained.notifications {
            match notification {
                UiNotification::ProxyControl(event) => {
                    if matches!(
                        event,
                        ProxyEvent::NeedInput { .. } | ProxyEvent::NeedCaptcha { .. }
                    ) {
                        need_open_main = true;
                    }
                    self.handle_proxy_event(event);
                }
                UiNotification::BrowsersDetected(browsers) => {
                    self.detected_browsers = browsers;
                    self.loading_browsers = false;
                }
                UiNotification::BrowserFilePicked(result) => {
                    self.browsing = false;
                    match result {
                        Ok(Some(path)) => {
                            self.options.eip_browser_program = path.clone();
                            self.eip_browser_choice = path;
                            self.persist_now(false);
                        }
                        Ok(None) => {}
                        Err(err) => {
                            self.status_message = format!("打开文件对话框失败：{err}");
                        }
                    }
                }
                UiNotification::OpenEipFinished(result) => {
                    self.opening_eip = false;
                    match result {
                        Ok(()) => self.status_message = "已请求打开 EIP".to_string(),
                        Err(err) => self.status_message = format!("打开 EIP 失败：{err}"),
                    }
                }
                UiNotification::ElevationFinished(result) => match result {
                    Ok(()) => {
                        log::info!(
                            "elevated process launched; closing UI for single-instance handoff"
                        );
                        self.flush_dirty_settings();
                        self.relaunched_elevated = true;
                        self.relaunched_flag.store(true, Ordering::Release);
                        self.shutting_down = true;
                        app.quit();
                        return;
                    }
                    Err(err) => {
                        let _ = self.pending.clear();
                        self.elevation_in_flight.store(false, Ordering::Release);
                        self.starting = false;
                        self.status_message = err;
                        need_open_main = true;
                    }
                },
                UiNotification::TrayAction(action) => tray_actions.push(action),
                UiNotification::ExternalQuit(sig) => {
                    log::info!("received {sig}; shutting down UI");
                    self.flush_dirty_settings();
                    self.shutting_down = true;
                    app.quit();
                    return;
                }
            }
        }

        for action in tray_actions {
            match action {
                TrayUiAction::ShowWindow => need_open_main = true,
                TrayUiAction::ToggleConnect => {
                    if self.running {
                        self.on_stop();
                    } else if self.on_start() {
                        need_open_main = true;
                    }
                }
                TrayUiAction::OpenEip => self.on_open_eip(),
                TrayUiAction::Quit => {
                    log::info!("quit requested from tray menu");
                    self.flush_dirty_settings();
                    self.shutting_down = true;
                    app.quit();
                    return;
                }
            }
        }

        if need_open_main {
            let was_open = app.windows().contains(&Window::MAIN);
            app.open_window(Window::MAIN, self.window_options.clone());
            if !was_open {
                self.modal_needs_sync = true;
            }
        }
    }

    fn needs_elevation(&self) -> bool {
        self.options.tun_mode
            || (proxy::perproc::is_supported()
                && self.options.process_proxy_enabled
                && !self.options.process_proxy_processes.is_empty())
    }

    /// Start the proxy. Returns `true` if the main window should be brought
    /// forward (e.g. validation error or elevation prompt).
    fn on_start(&mut self) -> bool {
        if self.starting {
            return false;
        }
        self.starting = true;
        self.status_message = "正在启动...".to_string();
        self.process_proxy_error.clear();
        self.pending_reconnect_hint = false;

        let prepared = prepare_options(self.options.clone());
        if let Err(err) = prepared.validate() {
            self.starting = false;
            self.status_message = format!("启动失败：{err}");
            return true;
        }
        self.options = prepared.clone();
        self.persist_now(false);

        match self.manager.start(prepared) {
            Ok(()) => false,
            Err(proxy::StartError::NeedsElevation) => {
                self.request_elevation();
                true
            }
            Err(err) => {
                self.starting = false;
                self.status_message = format!("启动失败：{err}");
                true
            }
        }
    }

    fn request_elevation(&mut self) {
        let reason = if self.options.tun_mode {
            "全局模式"
        } else {
            "进程代理"
        };

        if self
            .elevation_in_flight
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            self.starting = false;
            self.status_message = "已有提权请求正在处理中，请稍候".to_string();
            return;
        }

        if let Err(err) = self.pending.mark_resume_connect() {
            log::error!("failed to mark resume connect: {err}");
        }

        self.status_message = format!("{reason}需要管理员权限，正在请求提权...");
        let args = build_elevated_relaunch_args(std::process::id());
        let bridge = self.bridge.clone();
        let reason_str = reason.to_string();

        self.runtime.spawn_blocking(move || {
            let outcome = match platform::relaunch_self_elevated(&args) {
                Ok(()) => Ok(()),
                Err(platform::ElevationError::Unsupported) => Err(format!(
                    "{reason_str}需要管理员/root 权限（Linux 下请使用 sudo -E 启动本程序）"
                )),
                Err(err) => Err(format!("提权失败：{err}")),
            };
            bridge.push_notification(UiNotification::ElevationFinished(outcome));
        });
    }

    fn on_stop(&mut self) {
        if self.stopping {
            return;
        }
        self.stopping = true;
        self.status_message = "正在停止...".to_string();
        if let Err(err) = self.manager.stop() {
            self.stopping = false;
            self.status_message = format!("停止失败：{err}");
        }
    }

    fn on_open_eip(&mut self) {
        if self.opening_eip {
            return;
        }
        self.opening_eip = true;
        self.persist_now(false);
        let live_options = prepare_options(self.options.clone());
        let bridge = self.bridge.clone();
        self.runtime.spawn_blocking(move || {
            let res = external_links::open_eip(&live_options).map_err(|e| e.to_string());
            bridge.push_notification(UiNotification::OpenEipFinished(res));
        });
    }

    fn refresh_browsers(&mut self) {
        if self.loading_browsers {
            return;
        }
        self.loading_browsers = true;
        let bridge = self.bridge.clone();
        self.runtime.spawn_blocking(move || {
            let browsers = browser_detect::detect_installed_browsers();
            bridge.push_notification(UiNotification::BrowsersDetected(browsers));
        });
    }

    fn spawn_fallback_file_picker(&mut self) {
        let bridge = self.bridge.clone();
        self.runtime.spawn_blocking(move || {
            let res = browser_detect::pick_browser_file_dialog();
            bridge.push_notification(UiNotification::BrowserFilePicked(res));
        });
    }

    fn on_submit_text_modal(&mut self, kind: InputKind) {
        if self.modal_submitting || self.modal_input_value.trim().is_empty() {
            return;
        }
        self.modal_submitting = true;
        let value = self.modal_input_value.clone();
        match self.manager.submit_input(&value, Some(kind.as_str())) {
            Ok(()) => self.clear_modal(),
            Err(err) => {
                self.modal_submitting = false;
                self.status_message = format!("提交失败：{err}");
            }
        }
    }

    fn on_submit_captcha(&mut self) {
        if self.modal_submitting || self.captcha_points.is_empty() {
            return;
        }
        let Some(decoded) = &self.decoded_captcha else {
            return;
        };
        self.modal_submitting = true;
        let payload = format_captcha_payload(
            &self.captcha_points,
            decoded.natural_width,
            decoded.natural_height,
        );
        match self.manager.submit_input(&payload, Some("captcha")) {
            Ok(()) => self.clear_modal(),
            Err(err) => {
                self.modal_submitting = false;
                self.status_message = format!("提交失败：{err}");
            }
        }
    }

    fn browser_select_options(&self) -> Vec<(String, String)> {
        let mut choices = Vec::with_capacity(self.detected_browsers.len() + 2);
        choices.push((String::new(), "系统默认浏览器".to_string()));
        let cur = self.options.eip_browser_program.trim();
        let has_current = !cur.is_empty() && self.detected_browsers.iter().any(|b| b.path == cur);
        if !cur.is_empty() && !has_current {
            choices.push((cur.to_string(), format!("已配置 — {cur}")));
        }
        for b in &self.detected_browsers {
            let family = match b.kind {
                BrowserKind::Firefox => "Firefox 系",
                BrowserKind::Chrome => "Chrome 系",
            };
            choices.push((
                b.path.clone(),
                format!("{}（{family}）— {}", b.name, b.path),
            ));
        }
        choices
    }

    fn render_header(&mut self, ui: &mut Ui<'_>) {
        ui.row()
            .w_fill()
            .items_center()
            .justify_between()
            .gap(8)
            .children(|ui| {
                ui.heading("ZJU Connect");
                ui.row().items_center().gap(8).children(|ui| {
                    let (label, tone) = if !self.running {
                        ("未连接", Tone::Neutral)
                    } else if self.ready {
                        ("已连接", Tone::Success)
                    } else {
                        ("连接中...", Tone::Warning)
                    };
                    ui.badge(label).tone(tone);
                    if !self.status_message.is_empty() {
                        ui.text(&self.status_message).text_sm().muted();
                    }
                });
            });

        if self.running && !self.process_proxy_error.is_empty() {
            ui.alert(format!(
                "{}（当前为直连，指定进程的流量不会经由 VPN）",
                self.process_proxy_error
            ))
            .title("进程代理未启动")
            .danger();
        }

        if self.running && self.pending_reconnect_hint {
            ui.alert("设置已自动保存，部分连接参数需断开重连后生效。")
                .warning();
        }
    }

    fn render_settings_tab(&mut self, ui: &mut Ui<'_>) {
        ui.scroll()
            .w_fill()
            .h_fill()
            .scrollbar(Scrollbar::Auto)
            .gap(10)
            .pr(4)
            .children(|ui| {
                // Username & password
                ui.grid_cols(2).gap(12).children(|ui| {
                    ui.column().w_fill().gap(4).children(|ui| {
                        ui.text("用户名").text_sm().font_medium();
                        if ui
                            .text_input(&mut self.options.username)
                            .placeholder("ZJU 学号/工号")
                            .changed()
                        {
                            self.mark_dirty(true);
                        }
                    });
                    ui.column().w_fill().gap(4).children(|ui| {
                        ui.text("密码").text_sm().font_medium();
                        if ui
                            .text_input(&mut self.options.password)
                            .placeholder("ZJU 密码")
                            .password()
                            .revealable()
                            .changed()
                        {
                            self.mark_dirty(true);
                        }
                    });
                });

                // Bind addresses
                ui.grid_cols(2).gap(12).children(|ui| {
                    ui.column().w_fill().gap(4).children(|ui| {
                        ui.text("SOCKS5 监听").text_sm().font_medium();
                        if ui
                            .text_input(&mut self.options.socks_bind)
                            .placeholder("127.0.0.1:1080")
                            .changed()
                        {
                            self.mark_dirty(true);
                        }
                    });
                    ui.column().w_fill().gap(4).children(|ui| {
                        ui.text("HTTP 监听").text_sm().font_medium();
                        if ui
                            .text_input(&mut self.options.http_bind)
                            .placeholder("127.0.0.1:8888")
                            .changed()
                        {
                            self.mark_dirty(true);
                        }
                    });
                });

                // Proxy-only / per-process proxy section
                let mut proxy_only = !self.options.tun_mode;
                if ui
                    .checkbox(&mut proxy_only, "仅代理（不启用全局 VPN）")
                    .changed()
                {
                    self.options.tun_mode = !proxy_only;
                    self.persist_now(true);
                }

                let is_macos = cfg!(target_os = "macos");
                let perproc_supported = proxy::perproc::is_supported();
                if !is_macos && proxy_only {
                    if perproc_supported {
                        let border_color = ui.theme().border;
                        ui.column()
                            .w_fill()
                            .ml(16)
                            .pl(12)
                            .gap(6)
                            .border(1, border_color)
                            .rounded_md()
                            .py(8)
                            .pr(8)
                            .children(|ui| {
                                if ui
                                    .checkbox(
                                        &mut self.options.process_proxy_enabled,
                                        "启用进程代理（仅代理指定进程）",
                                    )
                                    .changed()
                                {
                                    if self.options.process_proxy_enabled
                                        && self.options.process_proxy_processes.is_empty()
                                    {
                                        let typed = Self::parse_lines(&self.process_proxy_text);
                                        if typed.is_empty() {
                                            let defaults = default_process_proxy_processes();
                                            self.process_proxy_text = defaults.join("\n");
                                            self.options.process_proxy_processes = defaults;
                                        } else {
                                            self.options.process_proxy_processes = typed;
                                        }
                                    }
                                    self.persist_now(true);
                                }

                                if self.options.process_proxy_enabled {
                                    ui.text("代理进程列表（每行一个进程名，支持通配符 *）：")
                                        .text_sm()
                                        .muted();
                                    if ui
                                        .textarea(&mut self.process_proxy_text)
                                        .multiline(4)
                                        .mono()
                                        .no_wrap()
                                        .placeholder("chrome.exe\nfirefox.exe\nsteam*.exe")
                                        .changed()
                                    {
                                        self.options.process_proxy_processes =
                                            Self::parse_lines(&self.process_proxy_text);
                                        self.mark_dirty(true);
                                    }
                                    ui.text("💡 修改进程列表后，需停止并重新连接才生效；代理 TCP + UDP（DNS 查询仍走本地解析）")
                                        .text_sm()
                                        .muted();
                                    if self.needs_elevation() && !platform::is_process_elevated() {
                                        let warn = ui.theme().warning;
                                        ui.text("⚠️ 此功能需要管理员/root 权限")
                                            .text_sm()
                                            .text_color(warn);
                                    }
                                    if cfg!(target_os = "windows") {
                                        ui.text("💡 缺少 WinDivert 驱动时会自动安装（需要管理员权限）")
                                            .text_sm()
                                            .muted();
                                    }
                                    if cfg!(target_os = "linux") {
                                        ui.text("💡 通过 eBPF 在 socket 层重写目标地址，需要内核支持 cgroup/eBPF（内核 5.8+）")
                                            .text_sm()
                                            .muted();
                                    }
                                }
                            });
                    } else {
                        ui.text("💡 当前平台不支持进程代理（Windows 仅提供 x86_64 版本，macOS 无可用拦截机制）")
                            .text_sm()
                            .muted();
                    }
                }

                // Debug dump & login mode
                if ui
                    .checkbox(&mut self.options.debug_dump, "调试转储")
                    .changed()
                {
                    self.persist_now(true);
                }

                if ui
                    .checkbox(&mut self.options.login_mode_device, "客户端模式")
                    .changed()
                {
                    self.persist_now(true);
                }
                ui.text("💡 不勾选时以浏览器门户身份登录（-login-mode browser）；勾选后以原生客户端身份登录（-login-mode device），网关可能要求设备注册")
                    .text_sm()
                    .muted();

                ui.separator();

                // EIP settings
                if ui
                    .checkbox(
                        &mut self.options.eip_auto_open,
                        "首次连接成功后自动打开 EIP（本次运行仅一次，断开重连不再打开）",
                    )
                    .changed()
                {
                    self.persist_now(false);
                }

                ui.column().w_fill().gap(4).children(|ui| {
                    ui.text("EIP 浏览器（留空使用系统默认浏览器）")
                        .text_sm()
                        .muted();
                    let choices = self.browser_select_options();
                    ui.row().w_fill().gap(8).items_center().children(|ui| {
                        if ui
                            .select(&mut self.eip_browser_choice, &choices)
                            .w_fill()
                            .changed()
                        {
                            self.options.eip_browser_program = self.eip_browser_choice.clone();
                            self.persist_now(false);
                        }
                        if ui
                            .button(if self.loading_browsers { "检测中" } else { "检测" })
                            .outline()
                            .disabled(self.loading_browsers)
                            .clicked()
                        {
                            self.refresh_browsers();
                        }
                        if ui
                            .button(if self.browsing { "等待选择" } else { "浏览…" })
                            .outline()
                            .disabled(self.browsing)
                            .clicked()
                        {
                            self.browsing = true;
                            if platform::is_process_elevated() {
                                self.spawn_fallback_file_picker();
                            } else {
                                ui.show_file_dialog(
                                    FILE_DIALOG_BROWSER,
                                    FileDialog::open_file().title("选择浏览器可执行文件"),
                                );
                            }
                        }
                    });
                });

                let mut advanced_open = self.advanced_browser_open;
                ui.collapsible("高级：浏览器启动参数")
                    .open(&mut advanced_open)
                    .children(|ui| {
                        ui.text("浏览器参数（每行一个，追加在 EIP 地址之前）")
                            .text_sm()
                            .muted();
                        if ui
                            .textarea(&mut self.eip_browser_args_text)
                            .multiline(3)
                            .mono()
                            .no_wrap()
                            .placeholder("--kiosk\n--new-window")
                            .changed()
                        {
                            self.options.eip_browser_args =
                                Self::parse_lines(&self.eip_browser_args_text);
                            self.mark_dirty(false);
                        }
                    });
                self.advanced_browser_open = advanced_open;
            });

        // Bottom action bar kept pinned outside scroll area
        ui.separator();
        ui.row().w_fill().gap(8).items_center().children(|ui| {
            if !self.running {
                if ui
                    .button(if self.starting {
                        "启动中..."
                    } else {
                        "立即连接"
                    })
                    .primary()
                    .loading(self.starting)
                    .clicked()
                {
                    let _ = self.on_start();
                }
            } else if ui
                .button(if self.stopping {
                    "停止中..."
                } else {
                    "断开连接"
                })
                .loading(self.stopping)
                .clicked()
            {
                self.on_stop();
            }

            if ui
                .button(if self.opening_eip {
                    "正在打开..."
                } else {
                    "打开 EIP"
                })
                .outline()
                .loading(self.opening_eip)
                .tooltip("用设置的浏览器打开 EIP 门户")
                .clicked()
            {
                self.on_open_eip();
            }

            ui.spacer();

            if ui
                .button("退出程序")
                .outline()
                .tooltip("停止代理并退出程序")
                .clicked()
            {
                if self.running || self.starting {
                    self.modal = ActiveModal::QuitConfirm;
                    self.modal_needs_sync = true;
                } else {
                    self.flush_dirty_settings();
                    self.shutting_down = true;
                    ui.quit();
                }
            }
        });
    }

    fn render_logs_tab(&mut self, ui: &mut Ui<'_>) {
        ui.row()
            .w_fill()
            .items_center()
            .justify_between()
            .children(|ui| {
                ui.text(format!(
                    "共 {} 条（最多保留 {} 条）",
                    self.logs.len(),
                    MAX_LOG_LINES
                ))
                .text_sm()
                .muted();
                if ui.button("清空").outline().small().clicked() {
                    self.logs.clear();
                }
            });

        let log_count = self.logs.len();
        let bg = ui.theme().surface;
        let border = ui.theme().border;
        let radius = ui.theme().radius;
        let style = Style::column()
            .fill()
            .p(8)
            .bg(bg)
            .border(1, border)
            .rounded(radius);
        ui.list(log_count)
            .estimated_row_height(20)
            .style(style)
            .scrollbar(Scrollbar::Auto)
            .stick_to_end()
            .row_key(|row| self.logs.get(row).map_or(row as u64, |(seq, _)| *seq))
            .show(|ui, row| {
                if let Some((_, line)) = self.logs.get(row) {
                    ui.text(line).mono().text_sm().selectable().w_fill();
                }
            });
    }

    fn sync_and_render_modals(&mut self, ui: &mut Ui<'_>) {
        if self.modal_needs_sync {
            self.modal_needs_sync = false;
            match &self.modal {
                ActiveModal::None => {
                    ui.close_dialog(DIALOG_INPUT);
                    ui.close_dialog(DIALOG_CAPTCHA);
                    ui.close_dialog(DIALOG_QUIT);
                }
                ActiveModal::Input { .. } => {
                    ui.close_dialog(DIALOG_CAPTCHA);
                    ui.close_dialog(DIALOG_QUIT);
                    ui.open_dialog(DIALOG_INPUT);
                }
                ActiveModal::Captcha { .. } => {
                    ui.close_dialog(DIALOG_INPUT);
                    ui.close_dialog(DIALOG_QUIT);
                    ui.open_dialog(DIALOG_CAPTCHA);
                }
                ActiveModal::QuitConfirm => {
                    ui.close_dialog(DIALOG_INPUT);
                    ui.close_dialog(DIALOG_CAPTCHA);
                    ui.open_dialog(DIALOG_QUIT);
                }
            }
        }

        // Handle cpui native FileDialog outcome (non-elevated path)
        if let Some(outcome) = ui.file_dialog_outcome(FILE_DIALOG_BROWSER) {
            match outcome {
                FileDialogOutcome::Chosen([path, ..]) => {
                    let text = path.to_string_lossy().into_owned();
                    self.options.eip_browser_program = text.clone();
                    self.eip_browser_choice = text;
                    self.browsing = false;
                    self.persist_now(false);
                }
                FileDialogOutcome::Chosen([]) | FileDialogOutcome::Cancelled => {
                    self.browsing = false;
                }
                FileDialogOutcome::Unavailable => {
                    log::info!(
                        "native cpui file dialog unavailable; falling back to system helper"
                    );
                    self.spawn_fallback_file_picker();
                }
                _ => {
                    self.spawn_fallback_file_picker();
                }
            }
        }

        // Input modal (SMS / callback)
        if let ActiveModal::Input {
            kind,
            title,
            prompt,
        } = self.modal.clone()
        {
            let mut submit_now = false;
            let mut cancel_now = false;
            ui.dialog(DIALOG_INPUT).title(title).children(|ui| {
                ui.text(prompt).muted();
                let placeholder = match kind {
                    InputKind::Sms => "短信验证码",
                    InputKind::Callback => "回调地址",
                };
                if ui
                    .text_input(&mut self.modal_input_value)
                    .placeholder(placeholder)
                    .autofocus()
                    .submitted()
                {
                    submit_now = true;
                }
                ui.row().w_fill().gap(8).justify_end().children(|ui| {
                    if ui.button("取消").outline().clicked() {
                        cancel_now = true;
                    }
                    let disabled =
                        self.modal_input_value.trim().is_empty() || self.modal_submitting;
                    if ui
                        .button("确认")
                        .primary()
                        .disabled(disabled)
                        .loading(self.modal_submitting)
                        .clicked()
                    {
                        submit_now = true;
                    }
                });
            });
            if ui.dialog_dismissed(DIALOG_INPUT) || cancel_now {
                self.clear_modal();
            } else if submit_now {
                self.on_submit_text_modal(kind);
            }
        }

        // Graphical captcha modal
        if matches!(self.modal, ActiveModal::Captcha { .. }) {
            let mut submit_now = false;
            let mut cancel_now = false;
            let mut undo_now = false;
            let mut clear_now = false;
            let mut new_point: Option<CaptchaPoint> = None;

            ui.dialog(DIALOG_CAPTCHA)
                .title("图形验证码")
                .children(|ui| {
                    ui.text("请在图片上按顺序点击对应位置，然后提交").muted();

                    if let Some(err) = &self.captcha_error {
                        ui.alert(err).danger();
                    } else if let Some(decoded) = self.decoded_captcha.clone() {
                        let (draw_w, draw_h) = fit_display_size(
                            decoded.natural_width,
                            decoded.natural_height,
                            CAPTCHA_MAX_DRAW_W,
                            CAPTCHA_MAX_DRAW_H,
                        );
                        let points = self.captcha_points.clone();
                        let pointer = ui.pointer();
                        let mut overlay_resp = None;

                        ui.stack().w(draw_w).h(draw_h).children(|ui| {
                            ui.image(&decoded.bitmap)
                                .size(draw_w, draw_h)
                                .alt("图形验证码");
                            let resp = ui.canvas(draw_w, draw_h).track_pointer().paint(|p| {
                                let (cw, ch) = p.size();
                                let red = Color::hex(0xef4444);
                                let white = Color::hex(0xffffff);
                                let font = Font::ui(11.0).bold();
                                for (idx, pt) in points.iter().enumerate() {
                                    let cx = pt.norm_x * cw;
                                    let cy = pt.norm_y * ch;
                                    p.rounded(
                                        Rect::new(
                                            cx - CAPTCHA_MARKER_RADIUS,
                                            cy - CAPTCHA_MARKER_RADIUS,
                                            CAPTCHA_MARKER_RADIUS * 2.0,
                                            CAPTCHA_MARKER_RADIUS * 2.0,
                                        ),
                                        CAPTCHA_MARKER_RADIUS,
                                        red,
                                    );
                                    let label = (idx + 1).to_string();
                                    let tw = p.measure(font, &label);
                                    p.text(font, (cx - tw * 0.5, cy - 6.5), label, white);
                                }
                            });
                            if resp.hovered() {
                                ui.set_cursor(cpui::CursorIcon::Crosshair);
                            }
                            overlay_resp = Some(resp);
                        });

                        if let (Some(resp), Some((px, py))) = (overlay_resp, pointer) {
                            if resp.clicked() {
                                let r = resp.rect();
                                new_point = map_click_to_point(
                                    px - r.x,
                                    py - r.y,
                                    r.w,
                                    r.h,
                                    decoded.natural_width,
                                    decoded.natural_height,
                                );
                            }
                        }
                    }

                    ui.row().w_fill().gap(6).items_center().children(|ui| {
                        if ui
                            .button("撤销")
                            .outline()
                            .small()
                            .disabled(self.captcha_points.is_empty())
                            .clicked()
                        {
                            undo_now = true;
                        }
                        if ui
                            .button("清除")
                            .outline()
                            .small()
                            .disabled(self.captcha_points.is_empty())
                            .clicked()
                        {
                            clear_now = true;
                        }
                        ui.spacer();
                        if ui.button("取消").outline().clicked() {
                            cancel_now = true;
                        }
                        let disabled = self.captcha_points.is_empty()
                            || self.decoded_captcha.is_none()
                            || self.modal_submitting;
                        if ui
                            .button("确认")
                            .primary()
                            .disabled(disabled)
                            .loading(self.modal_submitting)
                            .clicked()
                        {
                            submit_now = true;
                        }
                    });
                });

            if let Some(pt) = new_point {
                self.captcha_points.push(pt);
            }
            if undo_now {
                self.captcha_points.pop();
            }
            if clear_now {
                self.captcha_points.clear();
            }
            if ui.dialog_dismissed(DIALOG_CAPTCHA) || cancel_now {
                self.clear_modal();
            } else if submit_now {
                self.on_submit_captcha();
            }
        }

        // Quit confirmation dialog (only when quitting from window while running/starting)
        if matches!(self.modal, ActiveModal::QuitConfirm) {
            let confirmed = ui
                .alert_dialog(DIALOG_QUIT, "退出程序")
                .description("退出程序将断开当前连接，确定吗？")
                .cancel("取消")
                .confirm("确认退出")
                .danger()
                .confirmed();
            if confirmed {
                self.flush_dirty_settings();
                self.shutting_down = true;
                ui.quit();
            } else if ui.dialog_dismissed(DIALOG_QUIT) {
                self.modal = ActiveModal::None;
            }
        }
    }
}

impl Drop for ZjuConnectApp {
    fn drop(&mut self) {
        self.flush_dirty_settings();
        // Dropping `self.tray` here unregisters the tray icon cleanly before
        // `main()` shuts down `ProxyManager` and releases `instance.lock`.
        self.tray = None;
    }
}

impl App for ZjuConnectApp {
    fn update(&mut self, app: &mut AppControl<'_>) {
        if !self.waker_registered {
            self.waker_registered = true;
            self.bridge.set_waker(app.waker());
        }

        if !self.tray_tried {
            self.tray_tried = true;
            if let Some(icon) = self.icon.as_ref() {
                match TrayManager::try_create(icon, app.waker()) {
                    Ok(mut tray) => {
                        tray.sync_state(self.running, self.ready);
                        self.tray = Some(tray);
                    }
                    Err(err) => {
                        log::warn!("tray icon disabled: {err}");
                        self.append_logs(vec![format!(
                            "[tray] 系统托盘不可用：{err}（关闭窗口将直接退出程序）"
                        )]);
                    }
                }
            }
        }

        if app.windows().contains(&Window::MAIN) {
            self.main_window_seen = true;
        }

        if let Some(since) = self.dirty_since {
            if since.elapsed() >= PERSIST_DEBOUNCE {
                self.persist_now(false);
            }
        }

        self.process_notifications(app);

        if let Some(tray) = self.tray.as_mut() {
            tray.sync_state(self.running, self.ready);
        }

        if self.shutting_down || self.relaunched_elevated {
            app.quit();
            return;
        }

        // Without a tray icon, closing the main window exits the program.
        if self.tray.is_none() && self.main_window_seen && app.windows().is_empty() {
            self.flush_dirty_settings();
            self.shutting_down = true;
            app.quit();
        }
    }

    fn close_requested(&mut self, _window: Window) -> bool {
        if self.shutting_down || self.relaunched_elevated {
            return true;
        }
        if self.tray.is_some() {
            // Closing the window destroys the surface across X11, Wayland,
            // Windows, and macOS while keeping `App::update` and the tray icon
            // running in the background. `open_window(Window::MAIN, ...)` brings
            // the window back with full state preserved.
            self.flush_dirty_settings();
            true
        } else {
            self.flush_dirty_settings();
            self.shutting_down = true;
            true
        }
    }

    fn ui(&mut self, ui: &mut Ui<'_>) {
        // Guard against stray edge case where `close_requested` happened right
        // before a frame or `dialog_open` was lost across window reopen.
        ui.column().fill().p(16).gap(10).children(|ui| {
            self.render_header(ui);

            ui.tabs(
                &mut self.tab,
                &[(Tab::Settings, "设置"), (Tab::Logs, "日志")],
            )
            .line();

            match self.tab {
                Tab::Settings => self.render_settings_tab(ui),
                Tab::Logs => self.render_logs_tab(ui),
            }
        });

        self.sync_and_render_modals(ui);
    }
}
