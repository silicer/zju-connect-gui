// Use the windows GUI subsystem so launching from Explorer doesn't flash a
// console window. The hidden console we still need for CTRL_BREAK signaling
// is allocated explicitly via `platform::init_console_for_signaling()` below.
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

mod tray;

use std::sync::Arc;
use std::time::Duration;

use zju_connect_gui::backend::paths::{resolve_app_dir, resolve_data_dir};
use zju_connect_gui::backend::platform;
use zju_connect_gui::backend::relaunch_args::{parse_elevated_relaunch_args, ElevatedRelaunchArgs};
use zju_connect_gui::backend::{
    pending_connect_store::PendingConnectStore,
    proxy::{self, ProxyManager, ProxyManagerConfig, UiBridge},
    settings_store::{default_launch_options, UserSettingsStore},
};
use zju_connect_gui::web::bridge::WebUiBridge;
use zju_connect_gui::web::server;

const INSTANCE_LOCK_FILE: &str = "instance.lock";

/// How long the elevated child polls for the instance lock before giving up.
/// The parent only releases the lock after `ShellExecuteW("runas")` returns,
/// which can be delayed by a slow UAC consent prompt — allow several minutes.
const ELEVATED_LOCK_WAIT: Duration = Duration::from_secs(300);

/// Gracefully shut down the web server (giving in-flight responses like
/// `/api/quit` a short window to flush) before aborting remaining SSE tasks.
async fn shutdown_server(
    handle: &mut Option<tokio::task::JoinHandle<()>>,
    shutdown_notify: &tokio::sync::Notify,
) {
    if let Some(mut handle) = handle.take() {
        shutdown_notify.notify_waiters();
        if tokio::time::timeout(Duration::from_millis(300), &mut handle)
            .await
            .is_err()
        {
            handle.abort();
            let _ = handle.await;
        }
    }
}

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

fn main() -> Result<(), Box<dyn std::error::Error>> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();

    // On Windows, allocate a hidden console so we can deliver CTRL_BREAK to children.
    platform::init_console_for_signaling();

    let argv: Vec<String> = std::env::args().skip(1).collect();
    let relaunch = parse_elevated_relaunch_args(&argv).unwrap_or_default();

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;

    let res = runtime.block_on(async_main(relaunch));
    // Bound shutdown so an orphaned blocking native file-picker dialog cannot
    // hang `Runtime::drop` indefinitely after `instance.lock` is released.
    runtime.shutdown_timeout(Duration::from_secs(2));
    res
}

enum InstanceLockOutcome {
    AlreadyRunning,
    Unavailable(std::io::Error),
}

fn acquire_lock(
    app_dir: &std::path::Path,
) -> Result<Option<platform::SingleInstanceGuard>, InstanceLockOutcome> {
    let lock_path = app_dir.join(INSTANCE_LOCK_FILE);
    match platform::acquire_single_instance(&lock_path) {
        Ok(guard) => Ok(Some(guard)),
        Err(platform::SingleInstanceError::AlreadyRunning) => {
            Err(InstanceLockOutcome::AlreadyRunning)
        }
        Err(platform::SingleInstanceError::Io(err)) => Err(InstanceLockOutcome::Unavailable(err)),
    }
}

async fn async_main(relaunch: ElevatedRelaunchArgs) -> Result<(), Box<dyn std::error::Error>> {
    let app_dir = resolve_app_dir()?;
    // Mutable per-user state (`gui_settings.json`, the pending-connect marker,
    // `web_port.txt`, `instance.lock`) lives in the OS user directory, never next
    // to the executable: an install directory is often shared or read-only, and
    // it must not hold plaintext credentials. Falls back to `app_dir` when no
    // user directory is available (e.g. a portable run with HOME unset).
    let data_dir = resolve_data_dir(&app_dir);

    // ── Single-instance lock ───────────────────────────────────────
    // Elevated child: the parent drops the lock right before relaunching us,
    // but `ShellExecuteW("runas")` can sit on the UAC consent prompt for a
    // long time — so poll for the lock instead of trusting a fixed delay.
    // Normal launch: refuse if another instance is already running.
    let mut _instance_guard: Option<platform::SingleInstanceGuard> = None;
    if relaunch.wait_parent_pid > 0 {
        let parent_pid = relaunch.wait_parent_pid;
        let deadline = tokio::time::Instant::now() + ELEVATED_LOCK_WAIT;
        let mut lock_unavailable = false;
        while tokio::time::Instant::now() < deadline {
            match acquire_lock(&data_dir) {
                Ok(guard) => {
                    _instance_guard = guard;
                    break;
                }
                Err(InstanceLockOutcome::AlreadyRunning) => {
                    // The parent drops the lock before exiting. If it is already
                    // gone while the lock is still busy, another instance owns
                    // it — nothing left to wait for.
                    let parent_gone = tokio::task::block_in_place(|| {
                        platform::wait_for_process_exit(parent_pid, Duration::from_millis(100))
                            .is_ok()
                    });
                    if parent_gone {
                        // Re-check once after observing parent exit to close the
                        // TOCTOU window where the parent released the lock and
                        // exited between our previous `acquire_lock` and
                        // `wait_for_process_exit`.
                        match acquire_lock(&data_dir) {
                            Ok(guard) => {
                                _instance_guard = guard;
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
                                return Ok(());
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
        if _instance_guard.is_none() && !lock_unavailable {
            log::warn!("parent instance never released the instance lock; exiting");
            return Ok(());
        }
    } else {
        _instance_guard = match acquire_lock(&data_dir) {
            Ok(guard) => guard,
            Err(InstanceLockOutcome::AlreadyRunning) => {
                let dir = data_dir.clone();
                let notify_res =
                    tokio::task::spawn_blocking(move || platform::notify_running_instance(&dir))
                        .await;
                if matches!(notify_res, Ok(Ok(()))) {
                    log::info!(
                        "zju-connect-gui is already running; opened control page in existing instance"
                    );
                    return Ok(());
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
                    return Ok(());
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
    // Only the lock-owning primary instance listens for second-launch
    // activation signals and cleans up leftover zju-connect cores.
    let (mut activation_listener, mut activate_rx) = if _instance_guard.is_some() {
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

    let stale_core_report = if _instance_guard.is_some() {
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
    // Settings live in `data_dir`, but an install upgraded in place still has its
    // old `gui_settings.json` next to the executable — read that once so the
    // first launch after the move does not silently reset everything.
    let settings = Arc::new(UserSettingsStore::with_legacy_dir(&data_dir, &app_dir));
    let pending = Arc::new(PendingConnectStore::new(&data_dir));

    let cfg = ProxyManagerConfig::default();
    // The manager keeps `app_dir`: it locates the bundled `bin/zju-connect`, the
    // captcha PNG both sides exchange, and the child's working directory.
    let manager =
        ProxyManager::with_config(app_dir.clone(), tokio::runtime::Handle::current(), cfg);

    // ── UI bridge + SSE channel ──────────────────────────────────
    let bridge = Arc::new(WebUiBridge::new(256));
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

    // ── Web server ───────────────────────────────────────────────
    // `data_dir` (not `app_dir`): the last-used port is per-user state, and two
    // installs of different versions must not fight over one port file.
    let server = server::run(
        data_dir.clone(),
        manager.clone(),
        settings.clone(),
        bridge.clone(),
    )
    .await?;
    let port = server.port;
    let bootstrap = server.bootstrap.clone();
    server::persist_port(&data_dir, port).await;
    let mut server_handle = Some(server.handle);
    let mut elevate_rx = server.elevate_rx;
    let elevation_in_flight = server.elevation_in_flight;
    let web_quit_rx = server.quit_rx;
    let quit_done_tx = server.quit_done_tx;
    let server_shutdown = server.shutdown_notify;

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
                // Don't attempt TUN mode or per-process proxying if we're not
                // elevated — they will just fail. Disable both before retrying.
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

    // ── Tray icon (best-effort) ─────────────────────────────────
    let (mut tray_handle, tray_quit_rx) = match spawn_tray(port, bootstrap.clone(), bridge.clone())
    {
        Ok((handle, rx)) => (Some(handle), Some(rx)),
        Err(err) => {
            log::warn!("tray icon disabled: {err}");
            (None, None)
        }
    };

    // ── Open browser ─────────────────────────────────────────────
    open_browser(port, &bootstrap);
    let mut last_browser_open = tokio::time::Instant::now();

    // ── Event loop: elevation request, activation, quit, signals ────────────
    // A failed elevation (UAC denied / unsupported platform) keeps the app
    // running and surfaces the error via SSE; only a successful relaunch
    // exits this process.
    //
    // Quit can come from the tray menu, from `POST /api/quit` (the only way out
    // on platforms without a tray, i.e. macOS, and a convenience everywhere
    // else), or from a signal. Each source is folded into one future; a source
    // that never arrives must not end the loop, so a closed channel parks
    // instead of resolving.
    let quit_fut = async move {
        let tray_fut = async {
            match tray_quit_rx {
                Some(rx) => {
                    if rx.await.is_err() {
                        // The tray thread ended without a quit click (e.g. tray
                        // creation failed on a desktop without a StatusNotifier
                        // host). Keep running — only an explicit quit ends us.
                        std::future::pending::<()>().await;
                    }
                }
                None => std::future::pending::<()>().await,
            }
        };
        let web_fut = async {
            if web_quit_rx.await.is_err() {
                std::future::pending::<()>().await;
            }
        };
        // Whichever fires first ends the GUI; `select!` (not `join!`) because
        // the other one may never resolve at all.
        tokio::select! {
            _ = tray_fut => {}
            _ = web_fut => {}
        }
    };
    tokio::pin!(quit_fut);

    let signal_fut = wait_for_termination_signal();
    tokio::pin!(signal_fut);

    let mut relaunched = false;
    loop {
        let activate_fut = async {
            match activate_rx.as_mut() {
                Some(rx) => match rx.recv().await {
                    Some(()) => (),
                    None => {
                        activate_rx = None;
                        std::future::pending::<()>().await;
                    }
                },
                None => std::future::pending::<()>().await,
            }
        };
        tokio::select! {
            Some(args) = elevate_rx.recv() => {
                log::info!("elevation requested from web UI");
                // Coalesce: if another request arrived while we were busy,
                // only handle the latest one.
                let mut args = args;
                while let Ok(latest) = elevate_rx.try_recv() {
                    args = latest;
                }
                if let Err(err) = pending.mark_resume_connect() {
                    log::error!("failed to mark resume connect: {err}");
                }
                server::persist_port(&data_dir, port).await;
                let relaunch_res =
                    tokio::task::spawn_blocking(move || platform::relaunch_self_elevated(&args))
                        .await
                        .unwrap_or_else(|err| {
                            Err(platform::ElevationError::Failed(format!(
                                "elevation task panicked: {err}"
                            )))
                        });
                match relaunch_res {
                    Ok(()) => {
                        log::info!("elevated process launched, stopping active session before handoff");
                        // Tear down listener, HTTP server, proxy child/interceptor,
                        // and tray BEFORE dropping `instance.lock` so the elevated
                        // child never collides on ports or tray registration.
                        if let Some(listener) = activation_listener.take() {
                            listener.shutdown();
                        }
                        shutdown_server(&mut server_handle, &server_shutdown).await;
                        manager.shutdown().await;
                        if let Some(handle) = tray_handle.take() {
                            let _ = tokio::time::timeout(
                                Duration::from_secs(2),
                                tokio::task::spawn_blocking(move || handle.shutdown()),
                            )
                            .await;
                        }
                        drop(_instance_guard.take());
                        elevation_in_flight
                            .store(false, std::sync::atomic::Ordering::Release);
                        relaunched = true;
                        break;
                    }
                    Err(err) => {
                        log::error!("elevation failed: {err}");
                        // Don't leave a stale resume marker behind: a later
                        // normal launch would otherwise auto-connect without
                        // the user asking for it.
                        let _ = pending.clear();
                        // Stale elevation clicks queued while this attempt was
                        // in flight are just repeat UAC prompts; drop them.
                        while elevate_rx.try_recv().is_ok() {}
                        elevation_in_flight
                            .store(false, std::sync::atomic::Ordering::Release);
                        bridge.emit_event(proxy::ProxyEvent::Error(format!("提权失败：{err}")));
                    }
                }
            }
            _ = activate_fut => {
                if last_browser_open.elapsed() >= Duration::from_millis(500) {
                    last_browser_open = tokio::time::Instant::now();
                    log::info!("opening web UI on activation from second launch");
                    open_browser(port, &bootstrap);
                }
            }
            _ = &mut quit_fut => {
                log::info!("quit requested from tray menu or web UI");
                break;
            }
            sig = &mut signal_fut => {
                log::info!("received {sig}, shutting down");
                break;
            }
        }
    }

    if relaunched {
        // Lock, listener, server, proxy, and tray were already torn down above.
        log::info!("goodbye (relaunch)");
        return Ok(());
    }

    // ── Graceful shutdown ────────────────────────────────────────
    if let Some(listener) = activation_listener.take() {
        listener.shutdown();
    }

    log::info!("stopping proxy before exit");
    manager.shutdown().await;

    // Notify any pending `POST /api/quit` request that the child and
    // per-process interceptor are now fully stopped, then shut down the server.
    let _ = quit_done_tx.send(true);
    shutdown_server(&mut server_handle, &server_shutdown).await;

    if let Some(handle) = tray_handle {
        let _ = tokio::time::timeout(
            Duration::from_secs(2),
            tokio::task::spawn_blocking(move || handle.shutdown()),
        )
        .await;
    }
    drop(_instance_guard.take());
    log::info!("goodbye");
    Ok(())
}

struct TrayHandle {
    stop_tx: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl TrayHandle {
    fn shutdown(mut self) {
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(());
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Create the tray icon on a dedicated OS thread.
///
/// On Linux, ksni's blocking API builds its own current-thread tokio runtime
/// and calls `block_on` internally, which panics when invoked from inside an
/// existing runtime — so the tray must be created on a plain (non-tokio)
/// thread on every platform. Returns a [`TrayHandle`] for clean shutdown plus
/// a oneshot that fires when the user picks "退出".
fn spawn_tray(
    port: u16,
    bootstrap: zju_connect_gui::web::server::BootstrapIssuer,
    bridge: Arc<WebUiBridge>,
) -> std::io::Result<(TrayHandle, tokio::sync::oneshot::Receiver<()>)> {
    let (quit_tx, quit_rx) = tokio::sync::oneshot::channel();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel();
    let rt_handle = tokio::runtime::Handle::current();
    let thread = std::thread::Builder::new()
        .name("zju-connect-tray".into())
        .spawn(move || match tray::TrayController::new(port, bootstrap) {
            Ok((_tray, tray_quit_rx)) => {
                // Forward the tray's quit signal to the main loop. `_tray` is
                // only bound to keep the controller — and therefore the icon —
                // alive until either the user clicks "退出" or the main loop
                // requests shutdown.
                let user_quit = rt_handle.block_on(async {
                    tokio::select! {
                        res = tray_quit_rx => res.is_ok(),
                        _ = stop_rx => false,
                    }
                });
                if user_quit {
                    let _ = quit_tx.send(());
                }
                // `tray` is intentionally left to drop at the end of this arm:
                // it must outlive the wait above so the icon stays registered
                // until shutdown is actually requested. An explicit `drop(tray)`
                // would be equivalent but trips `clippy::drop_non_drop` on the
                // platforms whose `TrayController` is the empty stub. (On those,
                // `TrayController::new` returns `Err`, so this arm is dead code
                // that only has to type-check.)
            }
            Err(err) => {
                log::warn!("tray icon disabled: {err}");
                // Make the failure user-visible in the logs tab (and note that
                // quitting then requires Ctrl+C / task manager).
                bridge.emit_event(proxy::ProxyEvent::Log(format!(
                    "[tray] 系统托盘不可用：{err}（退出需通过 Ctrl+C 或任务管理器）"
                )));
            }
        })?;
    Ok((
        TrayHandle {
            stop_tx: Some(stop_tx),
            thread: Some(thread),
        },
        quit_rx,
    ))
}

/// Open the web UI in the browser.
///
/// The URL carries a **one-time bootstrap code**, not the session token: the
/// page exchanges it for an `HttpOnly` cookie and then strips it from the
/// address bar. A local process that reads `/proc/<pid>/cmdline`, the browser's
/// history, or a session-restore file therefore gets a code that is already
/// spent (or expires in 60 s) instead of a replayable credential.
fn open_browser(port: u16, bootstrap: &zju_connect_gui::web::server::BootstrapIssuer) {
    let code = bootstrap.issue_code();
    let url = format!("http://127.0.0.1:{port}/?code={code}");
    // Neither the code nor the token is logged: it would end up in terminal
    // history and journald.
    log::info!("opening browser at http://127.0.0.1:{port}");
    // Go through the shared launcher rather than spawning a browser here: this
    // process is usually elevated, and a browser started as root refuses to run on
    // Unix and gets a High-integrity token on Windows. It also reaps the launcher,
    // which would otherwise linger as `<defunct>` after every click.
    if let Err(err) = zju_connect_gui::backend::external_links::open_url_in_default_browser(&url) {
        log::warn!("could not open the web UI in a browser: {err}");
    }
}
