// Use the windows GUI subsystem so launching from Explorer doesn't flash a
// console window. The hidden console we still need for CTRL_BREAK signaling
// is allocated explicitly via `platform::init_console_for_signaling()` below.
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;

use zju_connect_gui::backend::browser_detect;
use zju_connect_gui::backend::paths::{resolve_app_dir, resolve_data_dir};
use zju_connect_gui::backend::pending_connect_store::PendingConnectStore;
use zju_connect_gui::backend::platform;
use zju_connect_gui::backend::proxy::{self, ProxyManager, ProxyManagerConfig, UiBridge};
use zju_connect_gui::backend::relaunch_args::{parse_elevated_relaunch_args, ElevatedRelaunchArgs};
use zju_connect_gui::backend::settings_store::{default_launch_options, UserSettingsStore};
use zju_connect_gui::ui::{self, AppContext, CpuiBridge, UiNotification};

const INSTANCE_LOCK_FILE: &str = "instance.lock";

/// How long the elevated child polls for the instance lock before giving up.
/// The parent only releases the lock after `ShellExecuteW("runas")` returns,
/// which can be delayed by a slow UAC consent prompt — allow several minutes.
const ELEVATED_LOCK_WAIT: Duration = Duration::from_secs(300);

#[cfg(unix)]
async fn recv_unix_signal(sig: Option<&mut tokio::signal::unix::Signal>) {
    match sig {
        Some(s) => {
            s.recv().await;
        }
        None => std::future::pending::<()>().await,
    }
}

#[cfg(unix)]
async fn wait_for_termination_signal() -> &'static str {
    use tokio::signal::unix::{signal, SignalKind};
    let mut sigint = signal(SignalKind::interrupt()).ok();
    let mut sigterm = signal(SignalKind::terminate()).ok();
    let mut sighup = signal(SignalKind::hangup()).ok();
    tokio::select! {
        _ = recv_unix_signal(sigint.as_mut()) => "SIGINT",
        _ = recv_unix_signal(sigterm.as_mut()) => "SIGTERM",
        _ = recv_unix_signal(sighup.as_mut()) => "SIGHUP",
    }
}

#[cfg(windows)]
async fn wait_for_termination_signal() -> &'static str {
    let mut c = tokio::signal::windows::ctrl_c().ok();
    let mut brk = tokio::signal::windows::ctrl_break().ok();
    let mut close = tokio::signal::windows::ctrl_close().ok();
    let mut logoff = tokio::signal::windows::ctrl_logoff().ok();
    let mut shutdown = tokio::signal::windows::ctrl_shutdown().ok();
    tokio::select! {
        _ = async {
            match c.as_mut() {
                Some(s) => { s.recv().await; }
                None => std::future::pending::<()>().await,
            }
        } => "CTRL_C",
        _ = async {
            match brk.as_mut() {
                Some(s) => { s.recv().await; }
                None => std::future::pending::<()>().await,
            }
        } => "CTRL_BREAK",
        _ = async {
            match close.as_mut() {
                Some(s) => { s.recv().await; }
                None => std::future::pending::<()>().await,
            }
        } => "CTRL_CLOSE",
        _ = async {
            match logoff.as_mut() {
                Some(s) => { s.recv().await; }
                None => std::future::pending::<()>().await,
            }
        } => "CTRL_LOGOFF",
        _ = async {
            match shutdown.as_mut() {
                Some(s) => { s.recv().await; }
                None => std::future::pending::<()>().await,
            }
        } => "CTRL_SHUTDOWN",
    }
}

#[cfg(not(any(unix, windows)))]
async fn wait_for_termination_signal() -> &'static str {
    std::future::pending::<&'static str>().await
}

enum InstanceLockOutcome {
    AlreadyRunning,
    Unavailable(std::io::Error),
}

fn acquire_lock(
    data_dir: &std::path::Path,
) -> Result<Option<platform::SingleInstanceGuard>, InstanceLockOutcome> {
    let lock_path = data_dir.join(INSTANCE_LOCK_FILE);
    match platform::acquire_single_instance(&lock_path) {
        Ok(guard) => Ok(Some(guard)),
        Err(platform::SingleInstanceError::AlreadyRunning) => {
            Err(InstanceLockOutcome::AlreadyRunning)
        }
        Err(platform::SingleInstanceError::Io(err)) => Err(InstanceLockOutcome::Unavailable(err)),
    }
}

struct PreparedApp {
    instance_guard: Option<platform::SingleInstanceGuard>,
    activation_listener: Option<platform::InstanceActivationListener>,
    manager: ProxyManager,
    app_ctx: AppContext,
}

async fn prepare_backend(
    relaunch: ElevatedRelaunchArgs,
) -> Result<Option<PreparedApp>, Box<dyn std::error::Error>> {
    let app_dir = resolve_app_dir()?;
    // Mutable per-user state (`gui_settings.json`, the pending-connect marker,
    // `instance.lock`) lives in the OS user directory, never next to the
    // executable. Falls back to `app_dir` when no user directory is available.
    let data_dir = resolve_data_dir(&app_dir);

    // ── Single-instance lock ───────────────────────────────────────
    let mut instance_guard: Option<platform::SingleInstanceGuard> = None;
    if relaunch.wait_parent_pid > 0 {
        let parent_pid = relaunch.wait_parent_pid;
        let deadline = tokio::time::Instant::now() + ELEVATED_LOCK_WAIT;
        let mut lock_unavailable = false;
        while tokio::time::Instant::now() < deadline {
            match acquire_lock(&data_dir) {
                Ok(guard) => {
                    instance_guard = guard;
                    break;
                }
                Err(InstanceLockOutcome::AlreadyRunning) => {
                    let parent_gone = tokio::task::block_in_place(|| {
                        platform::wait_for_process_exit(parent_pid, Duration::from_millis(100))
                            .is_ok()
                    });
                    if parent_gone {
                        match acquire_lock(&data_dir) {
                            Ok(guard) => {
                                instance_guard = guard;
                                break;
                            }
                            Err(InstanceLockOutcome::Unavailable(err)) => {
                                log::warn!("single-instance lock unavailable: {err}");
                                lock_unavailable = true;
                                break;
                            }
                            Err(InstanceLockOutcome::AlreadyRunning) => {
                                log::warn!(
                                    "parent instance exited but the lock is held elsewhere; exiting"
                                );
                                return Ok(None);
                            }
                        }
                    }
                }
                Err(InstanceLockOutcome::Unavailable(err)) => {
                    log::warn!("single-instance lock unavailable: {err}");
                    lock_unavailable = true;
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        if instance_guard.is_none() && !lock_unavailable {
            log::warn!("parent instance never released the instance lock; exiting");
            return Ok(None);
        }
    } else {
        instance_guard = match acquire_lock(&data_dir) {
            Ok(guard) => guard,
            Err(InstanceLockOutcome::AlreadyRunning) => {
                let dir = data_dir.clone();
                let notify_res =
                    tokio::task::spawn_blocking(move || platform::notify_running_instance(&dir))
                        .await;
                if matches!(notify_res, Ok(Ok(()))) {
                    log::info!(
                        "zju-connect-gui is already running; requested window activation in existing instance"
                    );
                    return Ok(None);
                }
                log::info!(
                    "existing instance did not respond to activation; waiting briefly for lock"
                );
                let wait_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
                let mut acquired = None;
                let mut lock_unavailable = false;
                while tokio::time::Instant::now() < wait_deadline {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    match acquire_lock(&data_dir) {
                        Ok(guard) => {
                            acquired = guard;
                            break;
                        }
                        Err(InstanceLockOutcome::AlreadyRunning) => {}
                        Err(InstanceLockOutcome::Unavailable(err)) => {
                            log::warn!("single-instance lock unavailable: {err}");
                            lock_unavailable = true;
                            break;
                        }
                    }
                }
                if acquired.is_none() && !lock_unavailable {
                    log::warn!("zju-connect-gui is already running; exiting");
                    return Ok(None);
                }
                acquired
            }
            Err(InstanceLockOutcome::Unavailable(err)) => {
                log::warn!("single-instance lock unavailable: {err}");
                None
            }
        };
    }

    // ── Second-instance activation & stale core cleanup ───────────
    let (activation_listener, activate_rx) = if instance_guard.is_some() {
        match platform::InstanceActivationListener::start(&data_dir) {
            Ok((listener, rx)) => (Some(listener), Some(rx)),
            Err(err) => {
                log::warn!("second-instance activation listener disabled: {err}");
                (None, None)
            }
        }
    } else {
        (None, None)
    };

    let stale_core_report = if instance_guard.is_some() {
        match tokio::task::spawn_blocking(platform::cleanup_stale_core_processes).await {
            Ok(report) => Some(report),
            Err(err) => {
                log::warn!("stale core cleanup task panicked: {err}");
                None
            }
        }
    } else {
        None
    };

    // ── Core subsystems ───────────────────────────────────────────
    proxy::cleanup_stale_child_configs(&app_dir);
    let settings = Arc::new(UserSettingsStore::with_legacy_dir(&data_dir, &app_dir));
    let pending = Arc::new(PendingConnectStore::new(&data_dir));

    let rt_handle = tokio::runtime::Handle::current();
    let cfg = ProxyManagerConfig::default();
    let manager = ProxyManager::with_config(app_dir, rt_handle.clone(), cfg);

    let bridge = Arc::new(CpuiBridge::new());
    manager.set_ui(bridge.clone());

    if let Some(report) = stale_core_report {
        if !report.killed.is_empty() {
            let pids = report
                .killed
                .iter()
                .map(|p| p.to_string())
                .collect::<Vec<_>>()
                .join(", ");
            log::info!("cleaned up stale zju-connect core process(es): {pids}");
            bridge.emit_event(proxy::ProxyEvent::Log(format!(
                "[startup] 检测到并清理了残留的 zju-connect 核心进程（PID: {pids}）"
            )));
        }
        for (pid, reason) in report.failed {
            log::warn!("could not clean up stale zju-connect process {pid}: {reason}");
            bridge.emit_event(proxy::ProxyEvent::Log(format!(
                "[startup] 发现残留的 zju-connect 核心进程（PID: {pid}），但清理失败：{reason}"
            )));
        }
    }

    // Forward second-instance activation signals to the UI bridge.
    if let Some(mut rx) = activate_rx {
        let bridge_for_activate = bridge.clone();
        tokio::spawn(async move {
            while rx.recv().await.is_some() {
                log::info!("raising main window on activation from second launch");
                bridge_for_activate.request_show_window();
            }
        });
    }

    // Forward OS termination signals to the UI loop for graceful shutdown.
    let bridge_for_sig = bridge.clone();
    tokio::spawn(async move {
        let sig = wait_for_termination_signal().await;
        bridge_for_sig.push_notification(UiNotification::ExternalQuit(sig));
    });

    // Scan installed browsers off the UI thread at startup.
    let bridge_for_browsers = bridge.clone();
    tokio::task::spawn_blocking(move || {
        let browsers = browser_detect::detect_installed_browsers();
        bridge_for_browsers.push_notification(UiNotification::BrowsersDetected(browsers));
    });

    // ── Resume pending connect (elevation flow) ──────────────────
    if relaunch.resume_pending_connect {
        let resume = match pending.has_resume_connect() {
            Ok(flag) => flag,
            Err(err) => {
                log::warn!("pending resume read failed: {err}");
                false
            }
        };
        let _ = pending.clear();

        if resume {
            let elevated = platform::is_process_elevated();
            log::info!("resuming pending connect after elevation (elevated={elevated})");
            if !elevated {
                log::error!(
                    "Process is NOT elevated after UAC. UAC may be disabled. \
                     Please enable UAC or run this program as Administrator."
                );
                bridge.emit_event(proxy::ProxyEvent::Error(
                    "提权失败：系统未授予管理员权限。请启用 UAC 或以管理员身份运行本程序。"
                        .to_string(),
                ));
                let mut options = settings.load().unwrap_or_else(|err| {
                    log::warn!("settings load failed: {err}; using defaults");
                    default_launch_options()
                });
                let needs_elev = options.tun_mode || proxy::perproc::is_active(&options);
                if needs_elev {
                    log::warn!(
                        "disabling TUN mode / per-process proxying because process is not elevated"
                    );
                    options.tun_mode = false;
                    options.process_proxy_enabled = false;
                }
                if let Err(err) = manager.start(options) {
                    log::error!("resume connect failed: {err}");
                }
            } else {
                let options = settings.load().unwrap_or_else(|err| {
                    log::warn!("settings load failed: {err}; using defaults");
                    default_launch_options()
                });
                if let Err(err) = manager.start(options) {
                    log::error!("resume connect failed: {err}");
                }
            }
        }
    }

    let app_ctx = AppContext {
        runtime: rt_handle,
        manager: manager.clone(),
        settings,
        pending,
        bridge,
        elevation_in_flight: Arc::new(AtomicBool::new(false)),
    };

    Ok(Some(PreparedApp {
        instance_guard,
        activation_listener,
        manager,
        app_ctx,
    }))
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();

    // On Windows, allocate a hidden console so we can deliver CTRL_BREAK to children.
    platform::init_console_for_signaling();

    // On Linux running as root (e.g. plain `sudo`), recover display env vars
    // and select the preferred display backend before creating the Tokio
    // runtime or spawning any background threads.
    #[cfg(target_os = "linux")]
    ui::recover_root_display_env();
    #[cfg(target_os = "linux")]
    ui::configure_linux_display_backend();

    let argv: Vec<String> = std::env::args().skip(1).collect();
    let relaunch = parse_elevated_relaunch_args(&argv).unwrap_or_default();

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;

    let prepared = match runtime.block_on(prepare_backend(relaunch)) {
        Ok(Some(p)) => p,
        Ok(None) => {
            runtime.shutdown_timeout(Duration::from_secs(2));
            return Ok(());
        }
        Err(err) => {
            runtime.shutdown_timeout(Duration::from_secs(2));
            return Err(err);
        }
    };

    let PreparedApp {
        instance_guard,
        activation_listener,
        manager,
        app_ctx,
    } = prepared;

    // Run cpui on the main thread (required by macOS and desktop event loops).
    let ui_result = ui::run_app(app_ctx);

    // ── Graceful shutdown (all exit paths) ───────────────────────
    if let Some(listener) = activation_listener {
        listener.shutdown();
    }
    log::info!("stopping proxy before exit");
    runtime.block_on(manager.shutdown());
    drop(instance_guard);
    runtime.shutdown_timeout(Duration::from_secs(2));

    match ui_result {
        Ok(outcome) => {
            if outcome.relaunched_elevated {
                log::info!("goodbye (relaunch)");
            } else {
                log::info!("goodbye");
            }
            Ok(())
        }
        Err(err) => {
            log::error!("UI event loop failed: {err}");
            #[cfg(target_os = "linux")]
            if platform::is_process_elevated() {
                eprintln!(
                    "无法创建图形窗口：{err}\n\
                     提示：以 root 运行时请保留显示环境变量，例如：\n\
                       sudo -E ./zju-connect-gui\n\
                     若使用 X11 且仍无法连接，请先在普通用户终端执行：\n\
                       xhost +SI:localuser:root"
                );
            }
            Err(Box::new(err))
        }
    }
}
