use crate::backend::external_links::{open_eip, OpenEipError};
use crate::backend::launch_options::LaunchOptions;
use crate::backend::proxy::captcha::{
    encode_captcha, monitor_captcha_file, poll_for_stable_captcha,
};
use crate::backend::proxy::logs::{
    classify_prompt, consume_stream, is_route_added, is_vpn_started, DetectedPrompt, LineOrigin,
};
use crate::backend::proxy::perproc::{self, is_active as perproc_is_active, PerProcProxy};
use crate::backend::proxy::readiness::{check_tcp_connect, readiness_dial_address};
use crate::backend::proxy::retry::{
    default_jitter, format_retry_delay, next_retry_delay, JitterFn, DEFAULT_RETRY_BASE_DELAY,
    DEFAULT_RETRY_MAX_DELAY,
};
use rand::Rng;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio::io::AsyncWriteExt;
use tokio::process::{Child, ChildStdin};
use tokio::runtime::Handle;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

const HTTP_READY_POLL_INTERVAL: Duration = Duration::from_millis(100);
const HTTP_READY_DIAL_TIMEOUT: Duration = Duration::from_millis(200);
const MIN_EIP_AUTO_OPEN_DELAY: Duration = Duration::from_secs(3);
const MAX_EIP_AUTO_OPEN_DELAY: Duration = Duration::from_secs(5);
const STOP_GRACE_PERIOD: Duration = Duration::from_secs(5);
const CAPTCHA_FILE_NAME: &str = "gui_captcha.png";

/// File that carries the VPN password to the child, passed as `--config`.
///
/// Deliberately not `gui_settings.json`: that is the user's own store and lives
/// between runs. This file exists only for the lifetime of a session and is
/// deleted as soon as the child exits, because the password must not sit in argv
/// (world-readable via `/proc/<pid>/cmdline`, `ps`, WMI) and should not sit on
/// disk any longer than the child needs it.
const CHILD_CONFIG_PREFIX: &str = "gui_child.";
const CHILD_CONFIG_SUFFIX: &str = ".toml";

fn child_config_path_for(app_dir: &Path, generation: u64) -> PathBuf {
    app_dir.join(format!(
        "{CHILD_CONFIG_PREFIX}{generation}.{:016x}{CHILD_CONFIG_SUFFIX}",
        rand::random::<u64>()
    ))
}

/// Remove leftover private child config files from previous crashed runs
/// (including the legacy fixed `gui_child.toml` name). Call only at startup
/// before any session is active.
pub fn cleanup_stale_child_configs(app_dir: &Path) {
    let Ok(entries) = std::fs::read_dir(app_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        if name == "gui_child.toml"
            || (name.starts_with(CHILD_CONFIG_PREFIX) && name.ends_with(CHILD_CONFIG_SUFFIX))
        {
            remove_child_config(&entry.path());
        }
    }
}

/// Events the proxy manager emits to the UI side. The UI converts these into
/// state updates, dialog prompts, and status messages.
#[derive(Debug, Clone)]
pub enum ProxyEvent {
    Log(String),
    State {
        state: ProxyState,
        message: Option<String>,
        awaiting: Option<String>,
        running: bool,
        retry_attempt: u32,
        retry_delay_ms: u64,
    },
    NeedInput {
        kind: InputKind,
        prompt: String,
    },
    NeedCaptcha {
        base64: String,
        updated_at_ms: i64,
    },
    /// The per-process proxy's verdict changed.
    ///
    /// Its start runs *after* `Connected` is emitted, so a failure cannot ride along
    /// with the state transition: without an event of its own the UI would keep
    /// showing a healthy session (and the user's traffic would keep going out
    /// unproxied) until someone reloaded the page. `None` clears a previous warning.
    ProcessProxy {
        error: Option<String>,
    },
    Error(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyState {
    Stopped,
    Running,
    Connected,
    Awaiting,
    Retrying,
    Connecting,
}

impl ProxyState {
    pub fn as_str(&self) -> &'static str {
        match self {
            ProxyState::Stopped => "stopped",
            ProxyState::Running => "running",
            ProxyState::Connected => "connected",
            ProxyState::Awaiting => "awaiting",
            ProxyState::Retrying => "retrying",
            ProxyState::Connecting => "connecting",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputKind {
    Sms,
    Callback,
}

impl InputKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            InputKind::Sms => "sms",
            InputKind::Callback => "callback",
        }
    }
}

/// Bridge from manager → UI. Implementations forward events onto the UI event loop.
pub trait UiBridge: Send + Sync + 'static {
    fn emit_event(&self, event: ProxyEvent);
    fn show_window(&self);
}

/// Function that opens the EIP browser. Returned errors propagate to the log stream.
pub type EipOpener = Arc<dyn Fn(&LaunchOptions) -> Result<(), OpenEipError> + Send + Sync>;

/// Test/runtime knobs that influence manager behavior. The default is the production
/// config; tests override fields to inject deterministic timing.
pub struct ProxyManagerConfig {
    pub retry_base_delay: Duration,
    pub retry_max_delay: Duration,
    pub retry_jitter: JitterFn,
    pub eip_auto_open_delay: fn() -> Duration,
    pub binary_path: Option<PathBuf>,
    pub eip_opener: EipOpener,
    pub stop_grace_period: Duration,
}

impl Default for ProxyManagerConfig {
    fn default() -> Self {
        Self {
            retry_base_delay: DEFAULT_RETRY_BASE_DELAY,
            retry_max_delay: DEFAULT_RETRY_MAX_DELAY,
            retry_jitter: default_jitter,
            eip_auto_open_delay: default_eip_auto_open_delay,
            binary_path: None,
            eip_opener: Arc::new(default_eip_opener),
            stop_grace_period: STOP_GRACE_PERIOD,
        }
    }
}

fn default_eip_auto_open_delay() -> Duration {
    let secs = rand::thread_rng().gen_range(3..=5);
    Duration::from_secs(secs)
}

fn default_eip_opener(options: &LaunchOptions) -> Result<(), OpenEipError> {
    open_eip(options)
}

#[derive(Debug, Error)]
pub enum StartError {
    #[error("zju-connect is already running")]
    AlreadyRunning,
    #[error("zju-connect binary not found: {0}")]
    BinaryMissing(PathBuf),
    #[error("invalid options: {0}")]
    Validation(crate::backend::launch_options::ValidationError),
    #[error("failed to spawn child: {0}")]
    Spawn(std::io::Error),
    #[error("tun mode requires elevated application restart")]
    NeedsElevation,
    #[error("session is no longer active")]
    SessionStopped,
}

#[derive(Debug, Error)]
pub enum StopError {
    #[error("io error during stop: {0}")]
    Io(#[from] std::io::Error),
    #[error("timeout waiting for process to stop")]
    Timeout,
}

#[derive(Debug, Error)]
pub enum SubmitInputError {
    #[error("input cannot be empty")]
    Empty,
    #[error("process is not running")]
    NotRunning,
    #[error("waiting for {awaiting}, not {requested}")]
    KindMismatch { awaiting: String, requested: String },
    #[error("input kind is required (sms/callback/captcha)")]
    MissingKind,
    #[error("no input is currently requested")]
    NotAwaiting,
    #[error("input contains newline or control characters")]
    InvalidValue,
    #[error("input is too long (max 4096 bytes)")]
    TooLong,
    #[error("io error: {0}")]
    Io(std::io::Error),
}

struct State {
    session_active: bool,
    awaiting: Option<String>,
    captcha_polling: bool,
    /// Monotonic sequence number for the active captcha poll task; bumped on
    /// every start and cancel so a cancelled poll within the same session
    /// generation can never overwrite a newer captcha.
    captcha_poll_seq: u64,
    captcha_poll_handle: Option<JoinHandle<()>>,
    captcha_path: PathBuf,
    pending_captcha_base64: Option<String>,
    eip_options: LaunchOptions,
    /// One-shot latch for the automatic EIP open: it flips to `true` only after
    /// the browser was actually launched and is **never** cleared again for the
    /// lifetime of this GUI process. The portal therefore opens at most once —
    /// at the first successful connection — and neither a manual stop/restart
    /// nor an automatic retry may arm it a second time.
    eip_opened: bool,
    last_options: LaunchOptions,
    ready: bool,
    ready_wait_gen: u64,
    retry_attempt: u32,
    retry_generation: u64,
    /// Bumped only by [`ProxyManager::start`], i.e. once per user-requested
    /// session. `retry_generation` cannot serve this purpose: an automatic
    /// reconnect bumps it while the session continues, which made a start that
    /// was in flight across a reconnect tear itself down *and* leave its handle
    /// behind, so the new generation's `mark_ready` saw a "still starting"
    /// handle and never started a proxy at all.
    session_id: u64,
    child_pid: Option<u32>,
    stdin_tx: Option<mpsc::UnboundedSender<String>>,
    stop_tx: Option<oneshot::Sender<()>>,
    delayed_eip: Option<JoinHandle<()>>,
    retry_handle: Option<JoinHandle<()>>,
    readiness_handle: Option<JoinHandle<()>>,
    /// The running per-process proxy session, if one was started.
    process_proxy: Option<PerProcProxy>,
    /// Handle of the task that starts the per-process proxy, so a stop can
    /// abort a start that is still in flight.
    process_proxy_handle: Option<JoinHandle<()>>,
    /// Last per-process proxy failure, if the current session wanted one and it
    /// could not start.
    ///
    /// A failure used to be a single log line while the UI stayed green and
    /// "connected", so traffic the user believed was proxied went out directly. The
    /// value is surfaced through `/api/status` and cleared when a start succeeds or
    /// the session ends.
    process_proxy_error: Option<String>,
    /// Set once [`ProxyManager::shutdown`] begins so new starts and in-flight
    /// spawns cannot outlive shutdown.
    shutting_down: bool,
    /// Number of [`ProxyManager::spawn_child`] calls currently in progress.
    spawning_count: usize,
    /// Active [`supervise_child`] task handle so shutdown can await full child
    /// and interceptor teardown instead of polling `child_pid`.
    supervisor_handle: Option<JoinHandle<()>>,
}

impl State {
    fn new() -> Self {
        Self {
            session_active: false,
            awaiting: None,
            captcha_polling: false,
            captcha_poll_seq: 0,
            captcha_poll_handle: None,
            captcha_path: PathBuf::new(),
            pending_captcha_base64: None,
            eip_options: LaunchOptions::default(),
            eip_opened: false,
            last_options: LaunchOptions::default(),
            ready: false,
            ready_wait_gen: 0,
            retry_attempt: 0,
            retry_generation: 0,
            session_id: 0,
            child_pid: None,
            stdin_tx: None,
            stop_tx: None,
            delayed_eip: None,
            retry_handle: None,
            readiness_handle: None,
            process_proxy: None,
            process_proxy_handle: None,
            process_proxy_error: None,
            shutting_down: false,
            spawning_count: 0,
            supervisor_handle: None,
        }
    }

    fn cancel_delayed_eip(&mut self) {
        if let Some(handle) = self.delayed_eip.take() {
            handle.abort();
        }
    }

    fn cancel_retry(&mut self) {
        if let Some(handle) = self.retry_handle.take() {
            handle.abort();
        }
    }

    fn cancel_readiness(&mut self) {
        if let Some(handle) = self.readiness_handle.take() {
            handle.abort();
        }
    }

    fn cancel_captcha_poll(&mut self) {
        if let Some(handle) = self.captcha_poll_handle.take() {
            handle.abort();
        }
        self.captcha_polling = false;
        self.captcha_poll_seq = self.captcha_poll_seq.wrapping_add(1);
    }

    /// Record a per-process proxy failure for the UI, logging it at the same time.
    ///
    /// Kept on the state rather than only in the log because a session that is
    /// connected but not proxying looks identical to a working one: the process list
    /// matched nothing, the driver was missing, the eBPF attach was refused. The UI
    /// turns this into a visible warning.
    fn record_process_proxy_error(&mut self, reason: String) {
        self.process_proxy_error = Some(reason);
    }
}

/// Record the per-process proxy verdict and tell the UI about it.
///
/// The state field alone is not enough: the proxy starts *after* `Connected` is
/// emitted and the frontend only re-reads `/api/status` when the SSE stream
/// reconnects, so a failure would stay invisible (green session, traffic going
/// out directly) until the user reloaded the page.
///
/// A failure is dropped when the session has ended in the meantime: `stop()` may
/// have run while the caller was still assembling its message, and recording it
/// afterwards would re-raise a warning on a session that is already stopped (the
/// status endpoint would keep reporting a failure that no longer exists).
fn note_process_proxy_error(inner: &Arc<Inner>, error: Option<String>) {
    {
        let mut state = inner.state.lock().expect("state mutex poisoned");
        if error.is_some() && !state.session_active {
            return;
        }
        match &error {
            Some(reason) => state.record_process_proxy_error(reason.clone()),
            None => state.process_proxy_error = None,
        }
    }
    inner.emit_event(ProxyEvent::ProcessProxy { error });
}

struct Inner {
    app_dir: PathBuf,
    ui: Mutex<Option<Arc<dyn UiBridge>>>,
    state: Mutex<State>,
    config: ProxyManagerConfig,
    runtime: Handle,
    spawn_done_notify: tokio::sync::Notify,
}

impl Inner {
    fn emit_event(&self, event: ProxyEvent) {
        let ui = self.ui.lock().expect("ui mutex poisoned").clone();
        if let Some(ui) = ui {
            ui.emit_event(event);
        }
    }

    fn show_window(&self) {
        let ui = self.ui.lock().expect("ui mutex poisoned").clone();
        if let Some(ui) = ui {
            ui.show_window();
        }
    }

    fn emit_log(&self, line: impl Into<String>) {
        self.emit_event(ProxyEvent::Log(line.into()));
    }

    fn emit_state(self: &Arc<Self>, state: ProxyState, message: Option<String>) {
        let payload = {
            let s = self.state.lock().expect("state mutex poisoned");
            if (state != ProxyState::Stopped && !s.session_active)
                || (state == ProxyState::Stopped && s.session_active)
            {
                return;
            }
            ProxyEvent::State {
                state,
                awaiting: s.awaiting.clone(),
                running: s.session_active,
                message,
                retry_attempt: 0,
                retry_delay_ms: 0,
            }
        };
        self.emit_event(payload);
    }

    fn emit_state_with_details(
        self: &Arc<Self>,
        state: ProxyState,
        message: Option<String>,
        retry_attempt: u32,
        retry_delay: Duration,
    ) {
        let payload = {
            let s = self.state.lock().expect("state mutex poisoned");
            if (state != ProxyState::Stopped && !s.session_active)
                || (state == ProxyState::Stopped && s.session_active)
            {
                return;
            }
            ProxyEvent::State {
                state,
                awaiting: s.awaiting.clone(),
                running: s.session_active,
                message,
                retry_attempt,
                retry_delay_ms: retry_delay.as_millis() as u64,
            }
        };
        self.emit_event(payload);
    }
}

#[derive(Clone)]
pub struct ProxyManager {
    inner: Arc<Inner>,
}

impl ProxyManager {
    pub fn new(app_dir: PathBuf, runtime: Handle) -> Self {
        Self::with_config(app_dir, runtime, ProxyManagerConfig::default())
    }

    pub fn with_config(app_dir: PathBuf, runtime: Handle, config: ProxyManagerConfig) -> Self {
        Self {
            inner: Arc::new(Inner {
                app_dir,
                ui: Mutex::new(None),
                state: Mutex::new(State::new()),
                config,
                runtime,
                spawn_done_notify: tokio::sync::Notify::new(),
            }),
        }
    }

    pub fn set_ui(&self, ui: Arc<dyn UiBridge>) {
        *self.inner.ui.lock().expect("ui mutex poisoned") = Some(ui);
    }

    pub fn is_running(&self) -> bool {
        self.inner
            .state
            .lock()
            .expect("state mutex poisoned")
            .session_active
    }

    /// Is there anything left that shutdown has to tear down?
    ///
    /// `is_running()` alone is not enough: a session that ended on its own (the
    /// child exited while awaiting input) sets `session_active = false` *before*
    /// the teardown finishes, so a shutdown racing it would skip `stop()` and leave
    /// the interceptor, the relay listener and the VPN client behind.
    pub fn needs_cleanup(&self) -> bool {
        let state = self.inner.state.lock().expect("state mutex poisoned");
        state.session_active
            || state.child_pid.is_some()
            || state.spawning_count > 0
            || state
                .supervisor_handle
                .as_ref()
                .is_some_and(|h| !h.is_finished())
            || state.process_proxy.is_some()
            || state.process_proxy_handle.is_some()
    }

    pub fn pending_captcha_base64(&self) -> Option<String> {
        self.inner
            .state
            .lock()
            .expect("state mutex poisoned")
            .pending_captcha_base64
            .clone()
    }

    pub fn start(&self, options: LaunchOptions) -> Result<(), StartError> {
        use crate::backend::launch_options::normalize_launch_options;
        let mut options = normalize_launch_options(options);
        // Validate the *user-supplied* form first: `client_data_file` is stored
        // relative (see `settings_store`) and `validate()` rejects absolute
        // paths and `..` traversal so a crafted setting cannot point the child
        // at an arbitrary location. Only after that passes is the relative name
        // resolved against `app_dir` — validating afterwards would reject every
        // start, because by then the field is absolute by construction.
        options.validate().map_err(StartError::Validation)?;
        if !Path::new(&options.client_data_file).is_absolute() {
            options.client_data_file = self
                .inner
                .app_dir
                .join(&options.client_data_file)
                .to_string_lossy()
                .into_owned();
        }

        // TUN mode and per-process proxying both need privileged kernel access:
        // a WinDivert handle on Windows, BPF program attachment on Linux.
        // `perproc_is_active` already folds in platform support, so a macOS or
        // ARM64-Windows build never asks for administrator rights it cannot use.
        #[cfg(any(target_os = "windows", target_os = "linux"))]
        if (options.tun_mode || perproc_is_active(&options))
            && !crate::backend::platform::is_process_elevated()
        {
            return Err(StartError::NeedsElevation);
        }

        // The user asked for per-process proxying on a platform that has no
        // interceptor: say so once instead of silently running without it.
        #[cfg(not(any(
            target_os = "linux",
            all(target_os = "windows", target_arch = "x86_64")
        )))]
        if perproc::is_requested(&options) {
            log::warn!(
                "per-process proxy requested but unavailable: {}",
                perproc::unsupported_message()
            );
        }

        // Bump generation and take any leftover interceptor before tearing it
        // down outside the lock.
        let (expected_gen, leftover) = {
            let mut state = self.inner.state.lock().expect("state mutex poisoned");
            if state.shutting_down {
                return Err(StartError::SessionStopped);
            }
            if state.child_pid.is_some() {
                return Err(StartError::AlreadyRunning);
            }
            state.retry_generation = state.retry_generation.wrapping_add(1);
            let gen_now = state.retry_generation;
            state.cancel_retry();
            state.cancel_readiness();
            state.cancel_delayed_eip();
            // Defensive: a previous session that ended without `stop()` (an exit
            // while awaiting input, a failed start) must not leave an interceptor
            // behind. `start_process_proxy` would see it as already installed, reuse
            // a process list that may have been edited since, and point it at a
            // SOCKS5 listener that is about to be replaced.
            (
                gen_now,
                (
                    state.process_proxy.take(),
                    state.process_proxy_handle.take(),
                ),
            )
        };
        stop_process_proxy(leftover.0, leftover.1);

        let captcha_path = self.inner.app_dir.join(CAPTCHA_FILE_NAME);

        let generation = {
            let mut state = self.inner.state.lock().expect("state mutex poisoned");
            // Re-validate after re-acquiring the lock: a concurrent `stop()` or
            // `start()` may have superseded our generation while we waited on
            // `stop_process_proxy`.
            if state.child_pid.is_some() {
                return Err(StartError::AlreadyRunning);
            }
            if state.shutting_down || state.retry_generation != expected_gen {
                return Err(StartError::SessionStopped);
            }
            state.captcha_path = captcha_path.clone();
            let mut eip_options = options.clone();
            eip_options.password.clear();
            state.eip_options = eip_options;
            // Note: eip_opened is deliberately NOT reset here. The automatic
            // open happens once per GUI process, not once per connection, so
            // stopping and connecting again must not reopen the portal.
            state.last_options = options.clone();
            state.ready = false;
            state.ready_wait_gen = 0;
            state.session_active = true;
            state.retry_attempt = 0;
            state.awaiting = None;
            state.pending_captcha_base64 = None;
            state.cancel_captcha_poll();
            // One per user-requested session; an automatic reconnect must not
            // change it, or an in-flight proxy start would consider itself stale.
            state.session_id = state.session_id.wrapping_add(1);
            // A new session gets a fresh verdict: the previous session's failure must
            // not keep warning about a proxy that has not been attempted yet.
            state.process_proxy_error = None;
            state.retry_generation
        };

        let _ = std::fs::remove_file(&captcha_path);
        // Clears a banner left over from the previous session; the value was reset
        // under the lock above, so this only has to tell the UI.
        self.inner
            .emit_event(ProxyEvent::ProcessProxy { error: None });

        match self.spawn_child(options.clone(), captcha_path.clone(), generation) {
            Ok(()) => Ok(()),
            Err(err) => {
                self.cleanup_failed_start(generation);
                Err(err)
            }
        }
    }

    fn cleanup_failed_start(&self, generation: u64) {
        let (proxy, proxy_handle) = {
            let mut state = self.inner.state.lock().expect("state mutex poisoned");
            // Only tear the session down if it still belongs to this start
            // attempt: a concurrent start() (or a retry) may have taken over
            // in the meantime and must not be clobbered.
            if cleanup_failed_start_should_skip(&state, generation) {
                return;
            }
            state.session_active = false;
            state.awaiting = None;
            state.pending_captcha_base64 = None;
            state.cancel_captcha_poll();
            state.last_options.password.clear();
            state.eip_options.password.clear();
            state.child_pid = None;
            sync_vpn_pid(&state);
            state.stdin_tx = None;
            state.stop_tx = None;
            (
                state.process_proxy.take(),
                state.process_proxy_handle.take(),
            )
        };
        stop_process_proxy(proxy, proxy_handle);
        self.inner.emit_state(ProxyState::Stopped, None);
    }

    fn spawn_child(
        &self,
        options: LaunchOptions,
        captcha_path: PathBuf,
        generation: u64,
    ) -> Result<(), StartError> {
        struct SpawnInFlightGuard {
            inner: Arc<Inner>,
        }
        impl Drop for SpawnInFlightGuard {
            fn drop(&mut self) {
                {
                    let mut state = self.inner.state.lock().expect("state mutex poisoned");
                    state.spawning_count = state.spawning_count.saturating_sub(1);
                }
                self.inner.spawn_done_notify.notify_waiters();
            }
        }

        {
            let mut state = self.inner.state.lock().expect("state mutex poisoned");
            if state.shutting_down {
                return Err(StartError::SessionStopped);
            }
            state.spawning_count += 1;
        }
        let _spawn_guard = SpawnInFlightGuard {
            inner: self.inner.clone(),
        };

        let bin_path = self
            .inner
            .config
            .binary_path
            .clone()
            .unwrap_or_else(|| binary_path_under(&self.inner.app_dir));
        if !bin_path.exists() {
            return Err(StartError::BinaryMissing(bin_path));
        }
        let _ = std::fs::remove_file(&captcha_path);
        // The password goes in a private file, not argv (see
        // `child_config_path_for` and `LaunchOptions::write_private_config`). The
        // name is unique per attempt so a losing concurrent `start()` deletes only
        // its own file, never the winner's.
        let child_config_path = child_config_path_for(&self.inner.app_dir, generation);
        if let Err(err) = options.write_private_config(&child_config_path) {
            return Err(StartError::Spawn(std::io::Error::other(format!(
                "failed to write the private child config {}: {err}",
                child_config_path.display()
            ))));
        }

        let mut command = tokio::process::Command::new(&bin_path);
        command
            .args(options.build_args(captcha_path.to_string_lossy().as_ref()))
            .arg("--config")
            .arg(&child_config_path)
            .current_dir(&self.inner.app_dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            // Safety net so an aborted supervise_child task (e.g. process exit
            // without a graceful manager.stop()) doesn't leak the proxy child.
            // The normal stop path still drives a SIGINT / CTRL_BREAK first
            // and only falls back to start_kill on grace-period expiry.
            .kill_on_drop(true);
        configure_child_process(&mut command);
        // `tokio::process::Command::spawn` registers Unix SIGCHLD / pipe I/O on the
        // calling thread's ambient Tokio reactor. `ProxyManager::start` is called
        // from the `cpui` main thread (outside the runtime), so enter our owned
        // runtime handle strictly for `spawn()`. Keeping the guard scoped ensures
        // teardown helpers like `stop_proxy_blocking` never mistake the UI thread
        // for a Tokio worker thread.
        let mut child = {
            let _rt_guard = self.inner.runtime.enter();
            command.spawn()
        }
        .map_err(|err| {
            remove_child_config(&child_config_path);
            StartError::Spawn(err)
        })?;
        let pid = child.id();
        let job_guard = crate::backend::platform::attach_child_to_job(&child);

        let stdout = child.stdout.take().expect("piped stdout");
        let stderr = child.stderr.take().expect("piped stderr");
        let child_stdin = child.stdin.take().expect("piped stdin");

        let (stdin_tx, stdin_rx) = mpsc::unbounded_channel::<String>();
        let (stop_tx, stop_rx) = oneshot::channel::<()>();

        {
            let mut state = self.inner.state.lock().expect("state mutex poisoned");
            // Guard against the stop()/retry/start races: a session that ended
            // (stop), was taken over by a newer generation (a concurrent
            // start() or retry that bumped retry_generation), already owns a
            // child (concurrent start() that registered first), or is shutting
            // down must not leave this child running — it would hold the SOCKS
            // port outside any supervised session. First-registration wins: the
            // loser kills its child here and reports SessionStopped.
            if spawn_guard_violated(&state, generation) {
                drop(state);
                let _ = child.start_kill();
                if let Some(ref guard) = job_guard {
                    crate::backend::platform::terminate_child_job(guard);
                }
                if let Some(pid) = pid {
                    crate::backend::platform::force_kill_child_tree(pid);
                }
                if let Some(guard) = job_guard {
                    guard.close();
                }
                self.inner.runtime.spawn(async move {
                    let _ = child.wait().await;
                });
                remove_child_config(&child_config_path);
                return Err(StartError::SessionStopped);
            }
            state.child_pid = pid;
            // Before the child can send its first packet: this is the earliest
            // point the pid is known, and a reconnect happens exactly here.
            sync_vpn_pid(&state);
            state.stdin_tx = Some(stdin_tx);
            state.stop_tx = Some(stop_tx);

            let inner = self.inner.clone();
            let captcha_for_supervise = captcha_path.clone();
            let stop_grace_period = self.inner.config.stop_grace_period;
            let handle = self.inner.runtime.spawn(supervise_child(
                inner,
                child,
                job_guard,
                stdout,
                stderr,
                child_stdin,
                stdin_rx,
                stop_rx,
                captcha_for_supervise,
                child_config_path,
                generation,
                stop_grace_period,
            ));
            state.supervisor_handle = Some(handle);
        }

        self.inner.emit_state(ProxyState::Running, None);

        Ok(())
    }

    pub fn stop(&self) -> Result<(), StopError> {
        let (
            stop_tx,
            retry_handle,
            readiness_handle,
            delayed_eip,
            proxy,
            proxy_handle,
            child_pid_present,
        ) = {
            let mut state = self.inner.state.lock().expect("state mutex poisoned");
            state.retry_generation = state.retry_generation.wrapping_add(1);
            state.session_active = false;
            state.retry_attempt = 0;
            state.ready = false;
            state.ready_wait_gen = 0;
            state.awaiting = None;
            state.pending_captcha_base64 = None;
            state.cancel_captcha_poll();
            state.last_options.password.clear();
            state.eip_options.password.clear();
            // A stopped session has no per-process verdict: leaving the last
            // session's failure in place would keep `/api/status` reporting it, and
            // the UI would warn about a proxy that is not even supposed to run.
            state.process_proxy_error = None;
            (
                state.stop_tx.take(),
                state.retry_handle.take(),
                state.readiness_handle.take(),
                state.delayed_eip.take(),
                state.process_proxy.take(),
                state.process_proxy_handle.take(),
                state.child_pid.is_some(),
            )
        };

        // Stop the per-process proxy first (before zju-connect) so kernel-level
        // interception is lifted while the SOCKS proxy is still alive.
        stop_process_proxy(proxy, proxy_handle);
        // The UI only learns the verdict changed through an event; a plain field
        // reset would leave a stale banner up until the page was reloaded.
        self.inner
            .emit_event(ProxyEvent::ProcessProxy { error: None });

        if let Some(handle) = retry_handle {
            handle.abort();
        }
        if let Some(handle) = readiness_handle {
            handle.abort();
        }
        if let Some(handle) = delayed_eip {
            handle.abort();
        }

        if !child_pid_present {
            self.inner.emit_state(ProxyState::Stopped, None);
            return Ok(());
        }
        if let Some(tx) = stop_tx {
            let _ = tx.send(());
        }
        Ok(())
    }

    /// Shut down the proxy manager completely before process exit or elevation
    /// handoff: blocks new starts, waits for any in-flight spawn to resolve,
    /// awaits the active `supervise_child` task (including grace period,
    /// force-kill fallback, and per-process proxy teardown), and kills any
    /// remaining child PID as a final backstop.
    pub async fn shutdown(&self) {
        let grace = self.inner.config.stop_grace_period;
        {
            let mut state = self.inner.state.lock().expect("state mutex poisoned");
            state.shutting_down = true;
        }
        if let Err(err) = self.stop() {
            log::warn!("manager.stop during shutdown returned {err}");
        }

        let spawn_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        loop {
            let notified = self.inner.spawn_done_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let remaining = {
                let state = self.inner.state.lock().expect("state mutex poisoned");
                state.spawning_count
            };
            if remaining == 0 {
                break;
            }
            let _ = self.stop();
            if tokio::time::timeout_at(spawn_deadline, notified)
                .await
                .is_err()
            {
                log::warn!("timed out waiting for {remaining} in-flight spawn(s) during shutdown");
                break;
            }
        }

        let supervisor_handle = {
            let mut state = self.inner.state.lock().expect("state mutex poisoned");
            state.supervisor_handle.take()
        };
        if let Some(mut handle) = supervisor_handle {
            // Re-issue stop in case a spawn finished registering right after
            // our initial stop() call.
            let _ = self.stop();
            let wait_budget = grace.saturating_add(Duration::from_secs(5));
            if tokio::time::timeout(wait_budget, &mut handle)
                .await
                .is_err()
            {
                log::error!("supervisor task did not finish within {wait_budget:?}; aborting");
                handle.abort();
                let _ = handle.await;
            }
        }

        let leftover_pid = {
            let mut state = self.inner.state.lock().expect("state mutex poisoned");
            let pid = state.child_pid.take();
            sync_vpn_pid(&state);
            state.stdin_tx = None;
            state.stop_tx = None;
            pid
        };
        if let Some(pid) = leftover_pid {
            log::warn!("force-killing leftover zju-connect child pid {pid} during shutdown");
            let _ = tokio::task::spawn_blocking(move || {
                crate::backend::platform::force_kill_pid(pid);
            })
            .await;
        }

        let (leftover_proxy, leftover_proxy_handle) = {
            let mut state = self.inner.state.lock().expect("state mutex poisoned");
            (
                state.process_proxy.take(),
                state.process_proxy_handle.take(),
            )
        };
        stop_process_proxy(leftover_proxy, leftover_proxy_handle);
    }

    /// Submit a line to the child's stdin. `kind` ("sms" / "callback" /
    /// "captcha") identifies the prompt the caller is answering; while the
    /// child is waiting for input the kind is *required* and must match, so a
    /// stale SMS code cannot be fed to a captcha prompt. Values containing
    /// newlines or control characters are rejected so a single submission
    /// cannot smuggle extra lines into the child's stdin.
    pub fn submit_input(&self, value: &str, kind: Option<&str>) -> Result<(), SubmitInputError> {
        let value = value.trim();
        if value.is_empty() {
            return Err(SubmitInputError::Empty);
        }
        if value.len() > 4096 {
            return Err(SubmitInputError::TooLong);
        }
        // Reject newlines and (Unicode) line/paragraph separators: a single
        // submission must not smuggle extra lines into the child's stdin.
        if value.contains(['\n', '\r', '\u{2028}', '\u{2029}'])
            || value.chars().any(|c| c.is_control())
        {
            return Err(SubmitInputError::InvalidValue);
        }
        let inner = self.inner.clone();
        {
            let mut state = inner.state.lock().expect("state mutex poisoned");
            match state.awaiting.as_deref() {
                Some(awaiting) => {
                    let kind = kind.ok_or(SubmitInputError::MissingKind)?;
                    if awaiting != kind {
                        return Err(SubmitInputError::KindMismatch {
                            awaiting: awaiting.to_string(),
                            requested: kind.to_string(),
                        });
                    }
                }
                None => {
                    // Nothing is waiting for input; writing anyway would sit in
                    // the child's stdin buffer and poison its next prompt.
                    return Err(SubmitInputError::NotAwaiting);
                }
            }
            let tx = state.stdin_tx.clone().ok_or(SubmitInputError::NotRunning)?;
            if tx.is_closed() {
                return Err(SubmitInputError::NotRunning);
            }
            // Clear awaiting while still holding the lock so two concurrent
            // submissions cannot both pass the kind check, then remove the old
            // captcha file BEFORE sending input to the child so a fast retry
            // cannot have its newly written captcha deleted.
            let was_captcha = state.awaiting.as_deref() == Some("captcha");
            let captcha_path = was_captcha.then(|| state.captcha_path.clone());
            state.awaiting = None;
            state.pending_captcha_base64 = None;
            state.cancel_captcha_poll();
            drop(state);
            if let Some(path) = captcha_path {
                let _ = std::fs::remove_file(path);
            }
            tx.send(value.to_string())
                .map_err(|_| SubmitInputError::NotRunning)?;
        }
        inner.emit_state(ProxyState::Running, None);
        Ok(())
    }

    /// Snapshot of internal state for diagnostics / tests.
    pub fn snapshot(&self) -> StateSnapshot {
        let s = self.inner.state.lock().expect("state mutex poisoned");
        StateSnapshot {
            session_active: s.session_active,
            ready: s.ready,
            retry_attempt: s.retry_attempt,
            awaiting: s.awaiting.clone(),
            child_pid: s.child_pid,
            process_proxy_error: s.process_proxy_error.clone(),
        }
    }

    /// Open the EIP portal on demand (the "打开 EIP" button). Independent of
    /// the session state: the caller resolves `options` from the current
    /// settings, so the button works before a connection even exists.
    pub fn open_eip_manual(&self, options: &LaunchOptions) -> Result<(), OpenEipError> {
        self.inner.emit_log("[eip] manual EIP open requested");
        let result = (self.inner.config.eip_opener)(options);
        match &result {
            Ok(()) => self.inner.emit_log("[eip] EIP page opened"),
            Err(err) => self
                .inner
                .emit_log(format!("[eip] failed to open EIP URL: {err}")),
        }
        result
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateSnapshot {
    pub session_active: bool,
    pub ready: bool,
    pub retry_attempt: u32,
    pub awaiting: Option<String>,
    pub child_pid: Option<u32>,
    /// Why the per-process proxy this session wanted is not running, if it failed.
    /// `None` while it is running, was never wanted, or has not been attempted yet.
    pub process_proxy_error: Option<String>,
}

/// Delete the private child config, tolerating the "already gone" case.
///
/// Called after the child exits (every exit path) and when a session loses the
/// registration race before the child is supervised. A leftover file is not a
/// security hole — it is `0o600` / user-only-DACL and overwritten by the next
/// session — but it does keep the password on disk, so removal failures other
/// than "not found" are logged rather than ignored.
fn remove_child_config(path: &Path) {
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => log::warn!(
            "failed to remove the private child config {}: {err}",
            path.display()
        ),
    }
}

fn binary_path_under(app_dir: &Path) -> PathBuf {
    if cfg!(target_os = "windows") {
        app_dir.join("bin").join("zju-connect.exe")
    } else {
        app_dir.join("bin").join("zju-connect")
    }
}

#[cfg(target_os = "windows")]
fn configure_child_process(command: &mut tokio::process::Command) {
    // CREATE_NEW_PROCESS_GROUP (0x00000200): the child becomes the lead of its own
    // process group, which lets us target it with `GenerateConsoleCtrlEvent` for
    // graceful shutdown without affecting our own group. We deliberately do NOT set
    // CREATE_NO_WINDOW — that flag detaches the child from any console handle, which
    // also blocks console-signal delivery. Instead we allocate a hidden console for
    // ourselves at startup (see `platform::init_console_for_signaling`) which the
    // child inherits via the spawn.
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x00000200;
    command.creation_flags(CREATE_NEW_PROCESS_GROUP);
}

#[cfg(not(target_os = "windows"))]
fn configure_child_process(command: &mut tokio::process::Command) {
    // Isolate zju-connect in its own process group so shutdown signals and
    // SIGKILL cover any helper subprocesses it spawns without affecting us.
    command.process_group(0);
}

#[allow(clippy::too_many_arguments)]
async fn supervise_child(
    inner: Arc<Inner>,
    mut child: Child,
    job_guard: Option<crate::backend::platform::ChildProcessGuard>,
    stdout: tokio::process::ChildStdout,
    stderr: tokio::process::ChildStderr,
    mut child_stdin: ChildStdin,
    mut stdin_rx: mpsc::UnboundedReceiver<String>,
    stop_rx: oneshot::Receiver<()>,
    captcha_path: PathBuf,
    child_config_path: PathBuf,
    generation: u64,
    stop_grace_period: Duration,
) {
    let child_pid = child.id();

    // Stdout / stderr readers
    let stdout_inner = inner.clone();
    let mut stdout_task: JoinHandle<std::io::Result<()>> = tokio::spawn(async move {
        consume_stream(
            stdout,
            |line, origin| handle_log_line(&stdout_inner, line, origin),
            |partial| handle_partial_line(&stdout_inner, partial),
        )
        .await
    });

    let stderr_inner = inner.clone();
    let mut stderr_task: JoinHandle<std::io::Result<()>> = tokio::spawn(async move {
        consume_stream(
            stderr,
            |line, origin| handle_log_line(&stderr_inner, line, origin),
            |partial| handle_partial_line(&stderr_inner, partial),
        )
        .await
    });

    // Stdin forwarder
    let stdin_task = tokio::spawn(async move {
        while let Some(line) = stdin_rx.recv().await {
            let payload = format!("{line}\n");
            if child_stdin.write_all(payload.as_bytes()).await.is_err() {
                break;
            }
            let _ = child_stdin.flush().await;
        }
    });

    // Captcha file monitor
    let captcha_inner = inner.clone();
    let captcha_path_for_monitor = captcha_path.clone();
    let captcha_task = tokio::spawn(async move {
        monitor_captcha_file(captcha_path_for_monitor, |path| {
            log::info!("captcha file updated: {}", path.display());
            request_captcha(captcha_inner.clone());
        })
        .await;
    });

    // Wait for child exit or graceful stop request.
    const FORCE_KILL_WAIT: Duration = Duration::from_secs(3);
    let exit_status = tokio::select! {
        result = child.wait() => result,
        _ = stop_rx => {
            // Try to deliver an OS-appropriate graceful-stop signal (SIGINT on unix,
            // CTRL_BREAK on windows). If that fails, or if the child doesn't exit
            // within stop_grace_period, fall back to start_kill + job/process-tree kill.
            if let Err(err) = crate::backend::platform::signal_child_to_quit(&child) {
                log::warn!("graceful signal failed: {err}; falling back to kill");
                let _ = child.start_kill();
                if let Some(ref guard) = job_guard {
                    crate::backend::platform::terminate_child_job(guard);
                }
                if let Some(pid) = child_pid {
                    crate::backend::platform::force_kill_child_tree(pid);
                }
            }
            match tokio::time::timeout(stop_grace_period, child.wait()).await {
                Ok(res) => res,
                Err(_) => {
                    log::warn!("child did not exit within {stop_grace_period:?}; force killing");
                    let _ = child.start_kill();
                    if let Some(ref guard) = job_guard {
                        crate::backend::platform::terminate_child_job(guard);
                    }
                    if let Some(pid) = child_pid {
                        crate::backend::platform::force_kill_child_tree(pid);
                    }
                    match tokio::time::timeout(FORCE_KILL_WAIT, child.wait()).await {
                        Ok(res) => res,
                        Err(_) => Err(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "timed out waiting for child exit after force kill",
                        )),
                    }
                }
            }
        }
    };

    // Drop the Job Object handle right after wait() finishes so any surviving
    // grandchildren holding stdout/stderr pipes are terminated before pipe drain.
    if let Some(guard) = job_guard {
        guard.close();
    }

    captcha_task.abort();
    stdin_task.abort();
    if tokio::time::timeout(Duration::from_millis(500), async {
        let _ = tokio::join!(&mut stdout_task, &mut stderr_task);
    })
    .await
    .is_err()
    {
        stdout_task.abort();
        stderr_task.abort();
    }

    // The child has exited, so nothing needs the password on disk any more. Done
    // here rather than in `handle_process_exit` so every exit path (clean stop,
    // crash, kill) removes it exactly once.
    remove_child_config(&child_config_path);
    let _ = std::fs::remove_file(inner.app_dir.join("gui_captcha.png"));

    {
        let mut state = inner.state.lock().expect("state mutex poisoned");
        state.child_pid = None;
        sync_vpn_pid(&state);
        state.stdin_tx = None;
        state.stop_tx = None;
        // captcha polling cleanup is left to handle_process_exit, which knows
        // whether this exit belongs to the current session or is stale.
    }

    handle_process_exit(inner, exit_status, generation).await;
}

fn handle_log_line(inner: &Arc<Inner>, line: &str, origin: LineOrigin) {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return;
    }
    inner.emit_log(trimmed);
    // A line that only repeats bytes already reported through the partial-line
    // path has had prompt detection run on it: the raw child output usually
    // prints the prompt without a trailing newline and then waits, so the bytes
    // arrive through `on_partial` first and through `on_line` only when the user
    // answers. Detecting again there would immediately re-open the modal for a
    // prompt that was just satisfied.
    if origin == LineOrigin::New {
        detect_prompt_and_react(inner, trimmed);
    }

    // Readiness wiring depends on the active mode.
    let (tun_mode, http_bind) = {
        let state = inner.state.lock().expect("state mutex poisoned");
        (
            state.eip_options.tun_mode,
            state.eip_options.http_bind.clone(),
        )
    };
    if tun_mode {
        if is_route_added(trimmed) {
            begin_http_ready_wait(inner.clone(), http_bind);
        }
        return;
    }
    if is_vpn_started(trimmed) {
        begin_http_ready_wait(inner.clone(), http_bind);
    }
}

fn handle_partial_line(inner: &Arc<Inner>, partial: &str) {
    detect_prompt_and_react(inner, partial);
}

fn detect_prompt_and_react(inner: &Arc<Inner>, line: &str) {
    let Some(prompt) = classify_prompt(line) else {
        return;
    };
    match prompt {
        DetectedPrompt::Sms => {
            request_input(inner.clone(), InputKind::Sms, "Please enter the SMS code")
        }
        DetectedPrompt::Callback => request_input(
            inner.clone(),
            InputKind::Callback,
            "Please enter the callback URL",
        ),
        DetectedPrompt::Captcha => request_captcha(inner.clone()),
    }
}

fn request_input(inner: Arc<Inner>, kind: InputKind, prompt: &str) {
    let kind_str = kind.as_str();
    let changed = {
        let mut state = inner.state.lock().expect("state mutex poisoned");
        if !state.session_active || state.ready {
            return;
        }
        let already = state.awaiting.as_deref() == Some(kind_str);
        if !already {
            state.awaiting = Some(kind_str.to_string());
            state.pending_captcha_base64 = None;
            state.cancel_captcha_poll();
        }
        !already
    };
    if !changed {
        return;
    }
    inner.show_window();
    inner.emit_event(ProxyEvent::NeedInput {
        kind,
        prompt: prompt.to_string(),
    });
    inner.emit_state(ProxyState::Awaiting, None);
}

fn request_captcha(inner: Arc<Inner>) {
    {
        let mut state = inner.state.lock().expect("state mutex poisoned");
        if !state.session_active
            || state.ready
            || state.captcha_polling
            || matches!(state.awaiting.as_deref(), Some("sms" | "callback"))
        {
            return;
        }
        state.awaiting = Some("captcha".to_string());
        state.pending_captcha_base64 = None;
        state.captcha_polling = true;
        state.captcha_poll_seq = state.captcha_poll_seq.wrapping_add(1);
        let poll_seq = state.captcha_poll_seq;
        let captcha_path = state.captcha_path.clone();
        let inner_for_poll = inner.clone();
        let handle = inner.runtime.spawn(async move {
            match poll_for_stable_captcha(&captcha_path).await {
                Ok(Some(bytes)) => {
                    let encoded = encode_captcha(&bytes);
                    // The session may have ended while we were polling (stop(), or
                    // the child exited), a newer poll may have superseded us, or
                    // the prompt may have already been answered; never surface a
                    // captcha unless this exact poll still owns the slot.
                    let should_surface = {
                        let mut state = inner_for_poll.state.lock().expect("state mutex poisoned");
                        if state.session_active
                            && state.captcha_poll_seq == poll_seq
                            && state.awaiting.as_deref() == Some("captcha")
                        {
                            state.pending_captcha_base64 = Some(encoded.clone());
                            true
                        } else {
                            false
                        }
                    };
                    if should_surface {
                        inner_for_poll.show_window();
                        inner_for_poll.emit_event(ProxyEvent::NeedCaptcha {
                            base64: encoded,
                            updated_at_ms: chrono::Utc::now().timestamp_millis(),
                        });
                    }
                }
                _ => {
                    let mut state = inner_for_poll.state.lock().expect("state mutex poisoned");
                    if state.session_active
                        && state.captcha_poll_seq == poll_seq
                        && state.awaiting.as_deref() == Some("captcha")
                    {
                        state.awaiting = None;
                        state.pending_captcha_base64 = None;
                        drop(state);
                        inner_for_poll.emit_state(ProxyState::Running, None);
                    }
                }
            }
            let mut state = inner_for_poll.state.lock().expect("state mutex poisoned");
            // Only clear the flag if this task still owns it.
            if state.captcha_poll_seq == poll_seq {
                state.captcha_polling = false;
            }
        });
        state.captcha_poll_handle = Some(handle);
    }
    inner.emit_state(ProxyState::Awaiting, None);
}

fn begin_http_ready_wait(inner: Arc<Inner>, bind: String) {
    let dial = readiness_dial_address(&bind);
    let immediate_gen = {
        let mut state = inner.state.lock().expect("state mutex poisoned");
        if !state.session_active || state.ready || state.ready_wait_gen == state.retry_generation {
            return;
        }
        state.ready_wait_gen = state.retry_generation;
        let generation = state.retry_generation;
        if dial.is_empty() {
            Some(generation)
        } else {
            let inner_for_wait = inner.clone();
            let handle = inner.runtime.spawn(async move {
                loop {
                    if !should_continue_ready_wait(&inner_for_wait, generation) {
                        return;
                    }
                    if check_tcp_connect(&dial, HTTP_READY_DIAL_TIMEOUT).await {
                        mark_ready(inner_for_wait.clone(), generation);
                        return;
                    }
                    tokio::time::sleep(HTTP_READY_POLL_INTERVAL).await;
                }
            });
            state.cancel_readiness();
            state.readiness_handle = Some(handle);
            None
        }
    };
    if let Some(generation) = immediate_gen {
        mark_ready(inner, generation);
    }
}

fn should_continue_ready_wait(inner: &Arc<Inner>, generation: u64) -> bool {
    let state = inner.state.lock().expect("state mutex poisoned");
    state.session_active
        && !state.ready
        && state.retry_generation == generation
        && state.ready_wait_gen == generation
}

fn mark_ready(inner: Arc<Inner>, generation: u64) {
    let (should_open_eip, should_start_process_proxy, proxy_options) = {
        let mut state = inner.state.lock().expect("state mutex poisoned");
        if generation != state.retry_generation || !state.session_active || state.ready {
            return;
        }
        state.ready = true;
        state.ready_wait_gen = 0;
        state.retry_attempt = 0;
        state.awaiting = None;
        state.pending_captcha_base64 = None;
        state.cancel_captcha_poll();
        (
            state.eip_options.eip_auto_open && !state.eip_opened,
            perproc_is_active(&state.eip_options),
            state.eip_options.clone(),
        )
    };
    inner.emit_state(ProxyState::Connected, Some("已启动".into()));
    if should_open_eip {
        schedule_delayed_eip_open(inner.clone(), generation);
    }
    if should_start_process_proxy {
        start_process_proxy(inner, proxy_options);
    }
}

/// True when a freshly spawned child must be killed immediately: the session
/// ended (stop), a newer session/start bumped `retry_generation` while we
/// were spawning, or a concurrent start() already registered its child
/// (first-registration wins).
/// True when a failed-start cleanup must leave the state alone: the session
/// no longer belongs to this start attempt (generation moved on), or a
/// concurrent start() already registered its child (first-registration wins;
/// on any spawn_child error path we never registered one ourselves, so a
/// present child_pid belongs to the winner).
fn cleanup_failed_start_should_skip(state: &State, generation: u64) -> bool {
    state.retry_generation != generation || state.child_pid.is_some()
}

fn spawn_guard_violated(state: &State, generation: u64) -> bool {
    state.shutting_down
        || !state.session_active
        || generation != state.retry_generation
        || state.child_pid.is_some()
}

/// True when a finished proxy start must throw its proxy away: the session it was
/// started for is over.
///
/// Deliberately keyed on `session_id`, not `retry_generation`: an automatic
/// reconnect bumps the retry generation while the user's session continues, and the
/// SOCKS address does not change, so such a start is still wanted.
fn proxy_start_is_stale(state: &State, session_id: u64) -> bool {
    !state.session_active || state.session_id != session_id
}

/// True when another start already installed a proxy for this session.
///
/// Overwriting it would drop a live interceptor without stopping it (WinDivert
/// threads, BPF programs and the relay listener would survive) and leave two of
/// them fighting over the same firewall rule and relay port.
fn proxy_already_installed(state: &State) -> bool {
    state.process_proxy.is_some()
}

fn schedule_delayed_eip_open(inner: Arc<Inner>, generation: u64) {
    let delay = clamp_eip_open_delay((inner.config.eip_auto_open_delay)());
    let mut state = inner.state.lock().expect("state mutex poisoned");
    if state.retry_generation != generation || !state.session_active || !state.ready {
        return;
    }
    let options = state.eip_options.clone();
    let inner_for_open = inner.clone();
    let handle = inner.runtime.spawn(async move {
        tokio::time::sleep(delay).await;
        let still_valid = {
            let state = inner_for_open.state.lock().expect("state mutex poisoned");
            state.retry_generation == generation && state.session_active && state.ready
        };
        if !still_valid {
            return;
        }
        if let Err(err) = (inner_for_open.config.eip_opener)(&options) {
            inner_for_open.emit_log(format!("[eip] failed to open EIP URL: {err}"));
            return;
        }
        // Mark as opened only after the browser was actually launched. If the
        // session drops during the delay (or the opener fails), eip_opened
        // stays false and the next successful reconnect retries the open.
        let mut state = inner_for_open.state.lock().expect("state mutex poisoned");
        state.eip_opened = true;
    });
    state.cancel_delayed_eip();
    state.delayed_eip = Some(handle);
}

fn clamp_eip_open_delay(delay: Duration) -> Duration {
    if delay < MIN_EIP_AUTO_OPEN_DELAY {
        MIN_EIP_AUTO_OPEN_DELAY
    } else if delay > MAX_EIP_AUTO_OPEN_DELAY {
        MAX_EIP_AUTO_OPEN_DELAY
    } else {
        delay
    }
}

async fn handle_process_exit(
    inner: Arc<Inner>,
    exit_status: std::io::Result<std::process::ExitStatus>,
    generation: u64,
) {
    // After exit, decide whether to retry, surface a blocked-awaiting message, or
    // simply transition to stopped.
    let (action, retry_gen, teardown) = {
        let mut state = inner.state.lock().expect("state mutex poisoned");
        let action = decide_exit_action(&mut state, generation);
        let retry_gen = state.retry_generation;
        // The two terminal branches end the session without going through `stop()`,
        // so the per-process proxy has to be taken out here: `stop()` is not the only
        // way out. Leaving it installed would keep WinDivert/eBPF hijacking the
        // configured processes and forward them to a SOCKS5 listener that no longer
        // exists — the applications lose their network while the UI says "stopped".
        // A retry, in contrast, deliberately keeps the proxy: the SOCKS address does
        // not change across a reconnect.
        let teardown = if exit_action_ends_session(&action) {
            state.process_proxy_error = None;
            Some((
                state.process_proxy.take(),
                state.process_proxy_handle.take(),
            ))
        } else {
            None
        };
        (action, retry_gen, teardown)
    };

    if let Some((proxy, handle)) = teardown {
        stop_process_proxy(proxy, handle);
        // The UI only learns the verdict changed through an event; the field was
        // cleared above, this tells the page so a stale banner does not survive a
        // session that ended by itself.
        inner.emit_event(ProxyEvent::ProcessProxy { error: None });
    }

    match action {
        ExitAction::Ignore => {
            // A stale exit from a previous session; the new session owns the
            // state. Nothing to emit.
        }
        ExitAction::EmitStopped => {
            inner.emit_state(ProxyState::Stopped, None);
        }
        ExitAction::AwaitingBlocked(reason) => {
            inner.emit_log(format!(
                "[reconnect] process exited while awaiting {reason}; automatic reconnect paused until manual restart",
            ));
            inner.emit_state(
                ProxyState::Stopped,
                Some(format!("连接在等待 {reason} 时中断，请手动重新连接")),
            );
        }
        ExitAction::ScheduleRetry => {
            let Some((attempt, delay)) = schedule_retry(inner.clone(), retry_gen) else {
                return;
            };
            let exit_descr = match exit_status {
                Ok(status) => format!("{status}"),
                Err(err) => format!("{err}"),
            };
            inner.emit_log(format!(
                "[reconnect] process exited ({exit_descr}), retrying in {} (attempt {attempt})",
                format_retry_delay(delay)
            ));
            inner.emit_state_with_details(
                ProxyState::Retrying,
                Some(format!(
                    "连接已断开，将在 {} 后重试（第 {attempt} 次）",
                    format_retry_delay(delay)
                )),
                attempt,
                delay,
            );
        }
    }
}

enum ExitAction {
    /// Exit belongs to a previous session; do nothing.
    Ignore,
    EmitStopped,
    AwaitingBlocked(String),
    ScheduleRetry,
}

/// Does this action end the session (as opposed to retrying or being stale)?
///
/// The session-ending branches do not go through [`ProxyManager::stop`], so they
/// are the only places besides it that have to tear the per-process proxy down.
fn exit_action_ends_session(action: &ExitAction) -> bool {
    matches!(
        action,
        ExitAction::EmitStopped | ExitAction::AwaitingBlocked(_)
    )
}

/// Decide what to do after the supervised child exited, mutating `state`.
///
/// `generation` is the session generation the exiting child belonged to. A
/// stale exit — the previous child's supervise task finishing its teardown
/// after a new session already started — must not touch the new session's
/// state, so it yields `Ignore`. Without this guard a stale exit would bump
/// `retry_generation` and silently abort the new session's readiness polling
/// (UI stuck on "connecting" despite a working VPN).
fn decide_exit_action(state: &mut State, generation: u64) -> ExitAction {
    if state.session_active && generation != state.retry_generation {
        return ExitAction::Ignore;
    }
    state.cancel_delayed_eip();
    state.cancel_captcha_poll();
    state.pending_captcha_base64 = None;
    state.ready = false;
    // `eip_opened` is never cleared here: the automatic EIP open is a
    // once-per-GUI-process event, so neither a stop, nor an awaiting block, nor
    // an automatic reconnect may arm it again.
    if !state.session_active {
        state.ready_wait_gen = 0;
        state.retry_attempt = 0;
        state.last_options.password.clear();
        state.eip_options.password.clear();
        ExitAction::EmitStopped
    } else if let Some(reason) = state.awaiting.clone() {
        state.session_active = false;
        state.awaiting = None;
        state.ready_wait_gen = 0;
        state.retry_attempt = 0;
        state.last_options.password.clear();
        state.eip_options.password.clear();
        ExitAction::AwaitingBlocked(reason)
    } else {
        state.retry_generation = state.retry_generation.wrapping_add(1);
        ExitAction::ScheduleRetry
    }
}

fn schedule_retry(inner: Arc<Inner>, expected_generation: u64) -> Option<(u32, Duration)> {
    let mut state = inner.state.lock().expect("state mutex poisoned");
    if !state.session_active || state.retry_generation != expected_generation {
        return None;
    }
    state.retry_attempt = state.retry_attempt.saturating_add(1);
    let attempt = state.retry_attempt;
    let delay = next_retry_delay(
        attempt,
        inner.config.retry_base_delay,
        inner.config.retry_max_delay,
        inner.config.retry_jitter,
    );
    let generation = state.retry_generation;
    let inner_for_timer = inner.clone();
    let handle = inner.runtime.spawn(async move {
        tokio::time::sleep(delay).await;
        run_retry_attempt(inner_for_timer, generation).await;
    });
    state.cancel_retry();
    state.retry_handle = Some(handle);
    Some((attempt, delay))
}

async fn run_retry_attempt(inner: Arc<Inner>, generation: u64) {
    let captcha_path = inner.app_dir.join(CAPTCHA_FILE_NAME);
    let options = {
        let mut state = inner.state.lock().expect("state mutex poisoned");
        if generation != state.retry_generation
            || !state.session_active
            || state.awaiting.is_some()
            || state.child_pid.is_some()
        {
            return;
        }
        let options = state.last_options.clone();
        state.captcha_path = captcha_path.clone();
        let mut eip_options = options.clone();
        eip_options.password.clear();
        state.eip_options = eip_options;
        // Note: eip_opened is deliberately NOT reset here either — the
        // automatic open is once per GUI process, not once per reconnect.
        options
    };

    inner.emit_state(ProxyState::Connecting, Some("正在重新连接...".into()));

    // Spawn child afresh; we re-enter the same path as Start::spawn_child but without
    // touching `session_active` (already true).
    let manager = ProxyManager {
        inner: inner.clone(),
    };
    if let Err(err) = manager.spawn_child(options, captcha_path, generation) {
        if matches!(err, StartError::SessionStopped) {
            // The session ended (stop) or a newer session/start took over
            // while we were spawning; step aside — the winner owns the state.
            return;
        }
        let Some((attempt, delay)) = schedule_retry(inner.clone(), generation) else {
            return;
        };
        inner.emit_log(format!(
            "[reconnect] retry start failed: {err}; retrying in {} (attempt {attempt})",
            format_retry_delay(delay)
        ));
        inner.emit_state_with_details(
            ProxyState::Retrying,
            Some(format!(
                "重新连接失败，将在 {} 后重试（第 {attempt} 次）",
                format_retry_delay(delay)
            )),
            attempt,
            delay,
        );
    }
}

// ── per-process proxy integration ──────────────────────────────────────

/// Run a blocking teardown from async context.
///
/// Tearing down an interceptor blocks for a moment (WinDivert shutdown + thread
/// joins, BPF program unload), so `block_in_place` is the right tool on the
/// multi-threaded runtime the app uses. It *panics* on a `current_thread`
/// runtime (unit tests, potential embedders), so check the flavour first and fall
/// back to stopping inline there.
fn stop_proxy_blocking(proxy: PerProcProxy) {
    // `Handle::current()` panics when there is no runtime on the current thread —
    // `cleanup_failed_start` and the elevate path can be reached that way, and a
    // panic during teardown would leak the relay listener and the WinDivert threads.
    let multi_thread = Handle::try_current()
        .map(|handle| handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread)
        .unwrap_or(false);
    if multi_thread {
        tokio::task::block_in_place(|| proxy.stop());
    } else {
        // No runtime, or a current-thread one where `block_in_place` would panic.
        proxy.stop();
    }
}

/// Point the interceptor's exclusion at the current child pid.
///
/// The VPN client must never be proxied: it connects to the gateway to build the
/// tunnel, and reflecting that connection into our relay deadlocks it — the relay
/// forwards to a SOCKS listener that only exists once the tunnel is up. So the
/// exclusion has to be updated the moment `child_pid` changes, not when the tunnel
/// becomes ready: on an automatic reconnect the new client starts dialling immediately,
/// while `mark_ready()` (which is where this used to be updated) only fires after the
/// tunnel is up. That ordering made a reconnect with a `*` pattern a permanent loop.
///
/// Called with the state lock held; the interceptor only touches its own pid slot.
fn sync_vpn_pid(state: &State) {
    if let Some(proxy) = state.process_proxy.as_ref() {
        proxy.set_vpn_pid(state.child_pid);
    }
}

/// Stop the per-process proxy (if started) and abort its start task.
///
/// The resources are taken out of `State` by the caller first, so this runs
/// without the state lock: tearing down an interceptor can block for a moment
/// (WinDivert shutdown, BPF program unload).
fn stop_process_proxy(proxy: Option<PerProcProxy>, handle: Option<JoinHandle<()>>) {
    if let Some(handle) = handle {
        handle.abort();
    }
    if let Some(proxy) = proxy {
        stop_proxy_blocking(proxy);
    }
}

/// Start the per-process proxy. Called once zju-connect reports ready, because
/// until then there is no SOCKS5 listener to forward to.
///
/// Idempotent: on auto-reconnects the SOCKS address does not change, so a
/// running session is left alone. Changing the process list needs a full
/// stop/start cycle, which tears everything down in `stop()`.
fn start_process_proxy(inner: Arc<Inner>, options: LaunchOptions) {
    let Some(socks_bind) = parse_socks_bind(&options.socks_bind) else {
        let reason = format!(
            "socks-bind {:?} is not a usable address",
            options.socks_bind
        );
        inner.emit_log(format!("[perproc] cannot start: {reason}"));
        note_process_proxy_error(&inner, Some(reason));
        return;
    };

    let policy = perproc::ProcessPolicy::parse(options.process_proxy_processes.clone());
    let observer = Arc::new(ManagerObserver::new(inner.clone()));
    let app_dir = inner.app_dir.clone();

    // Everything below happens under one lock acquisition. The idempotence check,
    // the generation capture and storing the handle must be atomic with respect to
    // a concurrent `stop()`: if `stop()` ran between the check and the store it
    // would take `None` out of the slot, miss the abort, and leave a proxy running
    // in a session that is already gone — the listener, both WinDivert threads and
    // the attached BPF programs would survive until process exit.
    let mut state = inner.state.lock().expect("state mutex poisoned");
    // A handle whose task already finished must not block a retry: the task clears
    // the slot itself, but it can finish before we store the handle, which would
    // otherwise leave a dead handle behind and keep a failed start from being
    // retried after the next reconnect.
    let starting = state
        .process_proxy_handle
        .as_ref()
        .is_some_and(|handle| !handle.is_finished());
    if let Some(proxy) = state.process_proxy.as_ref() {
        // Already running. A reconnect replaced the VPN client without changing the
        // SOCKS address, so the proxy keeps running — but the exclusion must follow
        // the new pid, or the client's own tunnel connection would be proxied on the
        // next attempt.
        proxy.set_vpn_pid(state.child_pid);
        return;
    }
    if starting || !state.session_active {
        return;
    }
    // Only the *session* matters here, not the retry generation. An automatic
    // reconnect bumps `retry_generation` while the user's session continues: the
    // SOCKS address does not change, so a start that was in flight when the client
    // was replaced must still install its proxy. Comparing `retry_generation`
    // instead made such a start discard itself and clear its own handle, so the
    // reconnected generation saw "no proxy, no handle" and, because `mark_ready` only
    // fires once per generation, silently ran without a per-process proxy.
    let session_id = state.session_id;
    // The VPN client's pid is registered right here, under the same lock, because it
    // is the only process that must never be proxied: it is the SOCKS server this
    // proxy forwards to, and it also dials the gateway directly to build the tunnel.
    let vpn_pid = state.child_pid;

    let inner_for_task = inner.clone();
    let handle = inner.runtime.spawn(async move {
        let result = PerProcProxy::start_with_vpn_pid(
            socks_bind,
            app_dir,
            policy,
            observer.clone(),
            vpn_pid,
        )
        .await;

        let mut state = inner_for_task.state.lock().expect("state mutex poisoned");
        // A concurrent stop() or a newer start() ended this session while we were
        // setting up; install nothing into a dead session and tear the fresh proxy
        // down again instead of leaking its listener.
        if proxy_start_is_stale(&state, session_id) {
            drop(state);
            if let Ok(proxy) = result {
                stop_proxy_blocking(proxy);
            }
            // The session that owns the handle slot is gone; clearing only our own
            // slot keeps a newer session's handle intact.
            let mut state = inner_for_task.state.lock().expect("state mutex poisoned");
            if state.session_id == session_id {
                state.process_proxy_handle = None;
            }
            return;
        }

        // A reconnect may have happened meanwhile (new client pid, same session), and
        // a second start may have been spawned for it. Never overwrite a proxy that is
        // already installed: ours would be dropped without its interceptor being
        // stopped first, and two of them would fight over the same relay firewall rule
        // and relay port.
        if proxy_already_installed(&state) {
            drop(state);
            if let Ok(proxy) = result {
                stop_proxy_blocking(proxy);
            }
            let mut state = inner_for_task.state.lock().expect("state mutex poisoned");
            if state.session_id == session_id {
                state.process_proxy_handle = None;
            }
            return;
        }

        match result {
            Ok(proxy) => {
                let message = format!(
                    "[perproc] started: {} via {} (relay port {})",
                    proxy.describe(),
                    proxy.kind(),
                    proxy.port()
                );
                // The child may have been restarted while we were starting up (the
                // whole attach runs on a blocking thread), so re-sync instead of
                // trusting the pid captured before the spawn.
                proxy.set_vpn_pid(state.child_pid);
                state.process_proxy = Some(proxy);
                // A later success clears the warning a previous attempt left behind.
                let cleared = state.process_proxy_error.take().is_some();
                state.process_proxy_handle = None;
                drop(state);
                // Emitted after the lock is released: `emit_log` reaches the UI bridge
                // and calling it under the state lock risks a deadlock with a handler
                // that inspects the status.
                inner_for_task.emit_log(message);
                if cleared {
                    inner_for_task.emit_event(ProxyEvent::ProcessProxy { error: None });
                }
            }
            Err(err) => {
                let message = format!("[perproc] failed to start: {err}");
                let error = err.to_string();
                state.process_proxy_error = Some(error.clone());
                state.process_proxy_handle = None;
                drop(state);
                inner_for_task.emit_log(message);
                inner_for_task.emit_event(ProxyEvent::ProcessProxy { error: Some(error) });
            }
        }
    });
    state.process_proxy_handle = Some(handle);
}

/// Parse the `socks-bind` setting into the address the relay forwards to.
///
/// `zju-connect -socks-bind` takes `ip:port`, so an IP literal is the only form
/// that can appear here; anything else is reported instead of guessed at.
///
/// An unspecified address is normalised to loopback: `0.0.0.0:1080` is a bind
/// address, and connecting a client to it fails on Windows with
/// `WSAEADDRNOTAVAIL (10049)`. `src/backend/proxy/readiness.rs` already does the
/// same for the readiness probe; both paths must agree or the dial succeeds while
/// the proxied connections fail.
fn parse_socks_bind(text: &str) -> Option<std::net::SocketAddr> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return None;
    }
    let addr = if let Ok(addr) = trimmed.parse::<std::net::SocketAddr>() {
        addr
    } else {
        trimmed.rsplit_once(':').and_then(|(host, port)| {
            let ip: std::net::IpAddr = host.trim_matches(['[', ']']).parse().ok()?;
            let port: u16 = port.parse().ok()?;
            Some(std::net::SocketAddr::new(ip, port))
        })?
    };
    Some(normalize_dial_address(addr))
}

fn normalize_dial_address(addr: std::net::SocketAddr) -> std::net::SocketAddr {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    if !addr.ip().is_unspecified() {
        return addr;
    }
    let loopback = if addr.is_ipv4() {
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    } else {
        IpAddr::V6(Ipv6Addr::LOCALHOST)
    };
    std::net::SocketAddr::new(loopback, addr.port())
}

/// Bridges relay/flow events into the log stream.
struct ManagerObserver {
    inner: Arc<Inner>,
    /// Last time a refused connection was reported, plus how many were hidden
    /// since then. The relay listens on every interface on Windows, so a port
    /// scanner or a security product can produce these in bursts; the UI would
    /// otherwise flood its 4000-line log buffer.
    refusals: Mutex<RefusalLog>,
}

#[derive(Default)]
struct RefusalLog {
    last: Option<Instant>,
    suppressed: u32,
}

impl ManagerObserver {
    fn new(inner: Arc<Inner>) -> Self {
        Self {
            inner,
            refusals: Mutex::new(RefusalLog::default()),
        }
    }
}

impl perproc::relay::RelayObserver for ManagerObserver {
    fn flow_opened(&self, entry: &perproc::relay::NatEntry) {
        self.inner.emit_log(format!(
            "[perproc] {} -> {} (proxied)",
            entry.process_name(),
            entry.target
        ));
    }

    fn flow_failed(&self, entry: &perproc::relay::NatEntry, error: &perproc::socks5::SocksError) {
        self.inner.emit_log(format!(
            "[perproc] {} -> {} failed: {error}",
            entry.process_name(),
            entry.target
        ));
    }

    fn flow_closed(&self, entry: &perproc::relay::NatEntry, up: u64, down: u64) {
        log::debug!(
            "per-process proxy: {} -> {} closed after {up} B up / {down} B down",
            entry.process_name(),
            entry.target
        );
    }

    fn flow_refused(&self, local: std::net::SocketAddr, peer: std::net::SocketAddr) {
        // At most one line per interval; everything dropped in between is counted
        // and reported on the next line so nothing is silently lost.
        const REFUSAL_LOG_INTERVAL: Duration = Duration::from_secs(30);
        let suppressed = {
            let mut state = self.refusals.lock().unwrap_or_else(|e| e.into_inner());
            let due = state
                .last
                .is_none_or(|last| last.elapsed() >= REFUSAL_LOG_INTERVAL);
            if !due {
                state.suppressed = state.suppressed.saturating_add(1);
                return;
            }
            state.last = Some(Instant::now());
            std::mem::take(&mut state.suppressed)
        };
        let hidden = if suppressed == 0 {
            String::new()
        } else {
            format!(" ({suppressed} more in the last {REFUSAL_LOG_INTERVAL:?} not shown)")
        };
        self.inner.emit_log(format!(
            "[perproc] refused a connection from {peer} to {local}: no redirect entry (this is \
             usually another program probing the relay port){hidden}"
        ));
    }

    fn log(&self, line: String) {
        self.inner.emit_log(format!("[perproc] {line}"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state_with_session(generation: u64) -> State {
        let mut state = State::new();
        state.session_active = true;
        state.retry_generation = generation;
        state.session_id = generation;
        state
    }

    #[test]
    fn proxy_start_survives_an_automatic_reconnect() {
        // A reconnect bumps `retry_generation` but the user's session continues, and
        // the SOCKS address does not change — so a start that was in flight must still
        // install its proxy. Comparing the retry generation instead discarded it, and
        // because `mark_ready` fires once per generation the reconnected session then
        // ran without any per-process proxy while looking connected.
        let mut state = state_with_session(1);
        let session_id = state.session_id;
        state.retry_generation = 2;
        assert!(!proxy_start_is_stale(&state, session_id));
    }

    #[test]
    fn proxy_start_is_discarded_after_stop_or_restart() {
        let mut state = state_with_session(1);
        let session_id = state.session_id;
        state.session_id = 2;
        assert!(proxy_start_is_stale(&state, session_id));

        let mut state = state_with_session(1);
        let session_id = state.session_id;
        state.session_active = false;
        assert!(proxy_start_is_stale(&state, session_id));
    }

    #[test]
    fn a_second_start_never_overwrites_an_installed_proxy() {
        // `process_proxy` is `Option<PerProcProxy>`, which owns live OS resources;
        // replacing it would drop the interceptor without stopping it. The guard is
        // the cheap half of that check that can be tested without a real proxy.
        assert!(!proxy_already_installed(&State::new()));
    }

    #[test]
    fn spawn_guard_rejects_inactive_session() {
        let mut state = state_with_session(1);
        state.session_active = false;
        assert!(spawn_guard_violated(&state, 1));
    }

    #[test]
    fn spawn_guard_rejects_stale_generation() {
        // A concurrent start() bumped the generation while we were spawning.
        let state = state_with_session(3);
        assert!(spawn_guard_violated(&state, 2));
    }

    #[test]
    fn spawn_guard_rejects_occupied_child_slot() {
        // Concurrent double start(): the other call registered first. The
        // generation alone cannot distinguish the loser (both calls bumped it
        // before either spawned), so the registered child_pid is the tiebreak.
        let mut state = state_with_session(2);
        state.child_pid = Some(1234);
        assert!(spawn_guard_violated(&state, 2));
    }

    #[test]
    fn spawn_guard_accepts_clean_session() {
        let state = state_with_session(5);
        assert!(!spawn_guard_violated(&state, 5));
    }

    #[test]
    fn cleanup_skips_when_winner_registered() {
        // The losing start() must not tear down the winner's session: even
        // with a matching generation (both calls bumped it before either
        // spawned), a registered child_pid means the session belongs to the
        // concurrent winner.
        let mut state = state_with_session(2);
        state.child_pid = Some(5678);
        assert!(cleanup_failed_start_should_skip(&state, 2));
    }

    #[test]
    fn cleanup_proceeds_when_no_winner() {
        // Normal failed start: nobody else registered, cleanup must run.
        let state = state_with_session(2);
        assert!(!cleanup_failed_start_should_skip(&state, 2));
        let state = state_with_session(3);
        assert!(cleanup_failed_start_should_skip(&state, 2));
    }

    #[test]
    fn exit_action_ignores_stale_generation() {
        // A stale exit from the previous session must not disturb the new one.
        let mut state = state_with_session(2);
        let action = decide_exit_action(&mut state, 1);
        assert!(matches!(action, ExitAction::Ignore));
        assert!(state.session_active);
        assert_eq!(state.retry_generation, 2);
        assert_eq!(state.retry_attempt, 0);
    }

    #[test]
    fn exit_action_schedules_retry_for_current_generation() {
        let mut state = state_with_session(7);
        let action = decide_exit_action(&mut state, 7);
        assert!(matches!(action, ExitAction::ScheduleRetry));
        assert_eq!(state.retry_generation, 8);
        assert!(state.session_active);
    }

    #[test]
    fn exit_action_emits_stopped_when_session_inactive_even_if_stale() {
        // The stop() path must still emit Stopped regardless of generation.
        let mut state = state_with_session(9);
        state.session_active = false;
        let action = decide_exit_action(&mut state, 3);
        assert!(matches!(action, ExitAction::EmitStopped));
    }

    #[test]
    fn exit_action_awaiting_blocked_ends_session() {
        let mut state = state_with_session(1);
        state.awaiting = Some("sms".into());
        let action = decide_exit_action(&mut state, 1);
        assert!(matches!(
            action,
            ExitAction::AwaitingBlocked(reason) if reason == "sms"
        ));
        assert!(!state.session_active);
        assert!(state.awaiting.is_none());
    }

    #[test]
    fn exit_action_schedule_retry_preserves_eip_opened() {
        // Automatic reconnect must NOT reopen the EIP browser tab.
        let mut state = state_with_session(1);
        state.eip_opened = true;
        assert!(matches!(
            decide_exit_action(&mut state, 1),
            ExitAction::ScheduleRetry
        ));
        assert!(state.eip_opened);
    }

    #[test]
    fn exit_action_stopped_preserves_eip_opened() {
        // The automatic open is once per GUI process: stopping the session must
        // not re-arm it for the next connect.
        let mut state = state_with_session(1);
        state.session_active = false;
        state.eip_opened = true;
        assert!(matches!(
            decide_exit_action(&mut state, 1),
            ExitAction::EmitStopped
        ));
        assert!(state.eip_opened);
    }

    #[test]
    fn exit_action_awaiting_blocked_preserves_eip_opened() {
        let mut state = state_with_session(1);
        state.awaiting = Some("sms".into());
        state.eip_opened = true;
        assert!(matches!(
            decide_exit_action(&mut state, 1),
            ExitAction::AwaitingBlocked(_)
        ));
        assert!(state.eip_opened);
    }

    #[test]
    fn exit_action_ends_session_picks_the_terminal_branches() {
        // The branch that decides whether the per-process proxy has to be torn
        // down: a retry keeps it (the SOCKS address survives a reconnect), the two
        // session-ending branches must not.
        assert!(exit_action_ends_session(&ExitAction::EmitStopped));
        assert!(exit_action_ends_session(&ExitAction::AwaitingBlocked(
            "sms".into()
        )));
        assert!(!exit_action_ends_session(&ExitAction::ScheduleRetry));
        assert!(!exit_action_ends_session(&ExitAction::Ignore));
    }

    #[test]
    fn needs_cleanup_sees_a_session_that_ended_on_its_own() {
        // `is_running()` is false here, yet the child and the interceptor are still
        // there — shutdown must not skip `stop()` in that state.
        let mut state = State::new();
        assert!(!state.session_active);
        let manager_rt = tokio::runtime::Runtime::new().unwrap();
        let manager = ProxyManager::new(PathBuf::from("/tmp"), manager_rt.handle().clone());
        assert!(!manager.needs_cleanup());
        state.child_pid = Some(4242);
        *manager.inner.state.lock().unwrap() = state;
        assert!(manager.needs_cleanup());
    }

    #[test]
    fn manual_restart_does_not_rearm_the_automatic_eip_open() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let manager = ProxyManager::new(PathBuf::from("/tmp"), rt.handle().clone());
        {
            let mut state = manager.inner.state.lock().unwrap();
            state.eip_opened = true;
        }
        // The start fails (no zju-connect binary under /tmp), but start()'s
        // state-reset path has already run by then — and it must leave the
        // latch alone so a stop/connect cycle never reopens the portal.
        let options = LaunchOptions {
            username: "u".into(),
            password: "p".into(),
            tun_mode: false,
            ..LaunchOptions::default()
        };
        assert!(manager.start(options).is_err());
        assert!(manager.inner.state.lock().unwrap().eip_opened);
    }

    /// A manager whose child is freshly spawned (ready to flip to Connected),
    /// with the automatic EIP open switch in the requested position. The opener
    /// is a no-op so a test can never launch a real browser.
    fn session_awaiting_readiness(eip_auto_open: bool) -> (tokio::runtime::Runtime, ProxyManager) {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let cfg = ProxyManagerConfig {
            eip_opener: Arc::new(|_options: &LaunchOptions| Ok(())),
            ..ProxyManagerConfig::default()
        };
        let manager = ProxyManager::with_config(PathBuf::from("/tmp"), rt.handle().clone(), cfg);
        {
            let mut state = manager.inner.state.lock().unwrap();
            state.session_active = true;
            state.retry_generation = 7;
            state.ready_wait_gen = 7;
            state.eip_options = LaunchOptions {
                eip_auto_open,
                ..LaunchOptions::default()
            };
        }
        (rt, manager)
    }

    #[test]
    fn auto_open_switch_gates_the_delayed_eip_open() {
        // Switch off: reaching Connected must not schedule the open at all.
        let (_rt, manager) = session_awaiting_readiness(false);
        mark_ready(manager.inner.clone(), 7);
        {
            let state = manager.inner.state.lock().unwrap();
            assert!(state.ready);
            assert!(
                state.delayed_eip.is_none(),
                "switch off must not schedule an EIP open"
            );
        }

        // Switch on (the same path, so the check above cannot pass vacuously).
        let (_rt, manager) = session_awaiting_readiness(true);
        mark_ready(manager.inner.clone(), 7);
        {
            let state = manager.inner.state.lock().unwrap();
            assert!(state.ready);
            assert!(
                state.delayed_eip.is_some(),
                "switch on must schedule an EIP open"
            );
        }
    }

    #[test]
    fn socks_bind_wildcard_is_normalised_to_loopback() {
        // `0.0.0.0:1080` is what zju-connect is *told to bind*, not an address a
        // client can connect to: Windows rejects it with WSAEADDRNOTAVAIL (10049).
        assert_eq!(
            parse_socks_bind("0.0.0.0:1080"),
            Some(std::net::SocketAddr::from(([127, 0, 0, 1], 1080)))
        );
        assert_eq!(
            parse_socks_bind("[::]:1080"),
            Some("[::1]:1080".parse().unwrap())
        );
    }

    #[test]
    fn socks_bind_keeps_concrete_addresses_and_rejects_junk() {
        assert_eq!(
            parse_socks_bind("127.0.0.1:1080"),
            Some(std::net::SocketAddr::from(([127, 0, 0, 1], 1080)))
        );
        assert_eq!(
            parse_socks_bind("192.168.1.5:8888"),
            Some(std::net::SocketAddr::from(([192, 168, 1, 5], 8888)))
        );
        assert_eq!(
            parse_socks_bind("[::1]:1080"),
            Some("[::1]:1080".parse().unwrap())
        );
        assert_eq!(parse_socks_bind(""), None);
        assert_eq!(parse_socks_bind("127.0.0.1"), None);
        assert_eq!(parse_socks_bind("localhost:1080"), None);
        assert_eq!(parse_socks_bind("127.0.0.1:99999"), None);
    }

    #[test]
    fn submit_input_rejects_kind_mismatch() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let manager = ProxyManager::new(PathBuf::from("/tmp"), rt.handle().clone());
        {
            let mut state = manager.inner.state.lock().unwrap();
            state.session_active = true;
            state.awaiting = Some("captcha".to_string());
        }
        let err = manager.submit_input("1234", Some("sms")).unwrap_err();
        assert!(
            matches!(err, SubmitInputError::KindMismatch { .. }),
            "got {err:?}"
        );
        assert_eq!(err.to_string(), "waiting for captcha, not sms");
    }

    #[test]
    fn submit_input_requires_kind_when_awaiting() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let manager = ProxyManager::new(PathBuf::from("/tmp"), rt.handle().clone());
        {
            let mut state = manager.inner.state.lock().unwrap();
            state.session_active = true;
            state.awaiting = Some("sms".to_string());
        }
        let err = manager.submit_input("1234", None).unwrap_err();
        assert!(matches!(err, SubmitInputError::MissingKind), "got {err:?}");
    }

    #[test]
    fn submit_input_rejects_when_nothing_awaiting() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let manager = ProxyManager::new(PathBuf::from("/tmp"), rt.handle().clone());
        let err = manager.submit_input("1234", Some("sms")).unwrap_err();
        assert!(matches!(err, SubmitInputError::NotAwaiting), "got {err:?}");
    }

    #[test]
    fn submit_input_rejects_control_characters() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let manager = ProxyManager::new(PathBuf::from("/tmp"), rt.handle().clone());
        {
            let mut state = manager.inner.state.lock().unwrap();
            state.session_active = true;
            state.awaiting = Some("sms".to_string());
            let (tx, _rx) = mpsc::unbounded_channel::<String>();
            state.stdin_tx = Some(tx);
        }
        let err = manager.submit_input("123\n456", Some("sms")).unwrap_err();
        assert!(matches!(err, SubmitInputError::InvalidValue), "got {err:?}");
    }

    #[test]
    fn submit_input_rejects_unicode_line_separators() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let manager = ProxyManager::new(PathBuf::from("/tmp"), rt.handle().clone());
        {
            let mut state = manager.inner.state.lock().unwrap();
            state.session_active = true;
            state.awaiting = Some("sms".to_string());
            let (tx, _rx) = mpsc::unbounded_channel::<String>();
            state.stdin_tx = Some(tx);
        }
        // U+2028 (LINE SEPARATOR) / U+2029 (PARAGRAPH SEPARATOR) are not C0/C1
        // controls, but must not be smuggled into the child's stdin either.
        for value in ["12\u{2028}34", "12\u{2029}34"] {
            let err = manager.submit_input(value, Some("sms")).unwrap_err();
            assert!(matches!(err, SubmitInputError::InvalidValue), "got {err:?}");
        }
    }

    #[test]
    fn submit_input_rejects_oversized_value() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let manager = ProxyManager::new(PathBuf::from("/tmp"), rt.handle().clone());
        {
            let mut state = manager.inner.state.lock().unwrap();
            state.session_active = true;
            state.awaiting = Some("sms".to_string());
            let (tx, _rx) = mpsc::unbounded_channel::<String>();
            state.stdin_tx = Some(tx);
        }
        let big = "x".repeat(5000);
        let err = manager.submit_input(&big, Some("sms")).unwrap_err();
        assert!(matches!(err, SubmitInputError::TooLong), "got {err:?}");
    }

    #[test]
    fn submit_input_matching_kind_proceeds_when_running() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let manager = ProxyManager::new(PathBuf::from("/tmp"), rt.handle().clone());
        {
            let mut state = manager.inner.state.lock().unwrap();
            state.session_active = true;
            state.awaiting = Some("sms".to_string());
        }
        // Kind matches, but there is no child → NotRunning (kind check passed).
        let err = manager.submit_input("1234", Some("sms")).unwrap_err();
        assert!(matches!(err, SubmitInputError::NotRunning), "got {err:?}");
    }

    #[test]
    fn open_eip_manual_forwards_options_and_reports_errors() {
        use std::sync::Mutex as StdMutex;

        let rt = tokio::runtime::Runtime::new().unwrap();
        let seen: Arc<StdMutex<Vec<LaunchOptions>>> = Arc::new(StdMutex::new(Vec::new()));
        let seen_for_opener = seen.clone();
        let cfg = ProxyManagerConfig {
            eip_opener: Arc::new(move |options: &LaunchOptions| {
                seen_for_opener.lock().unwrap().push(options.clone());
                // Second call simulates a launcher failure.
                if seen_for_opener.lock().unwrap().len() > 1 {
                    Err(OpenEipError::Spawn(std::io::Error::other("boom")))
                } else {
                    Ok(())
                }
            }),
            ..ProxyManagerConfig::default()
        };
        let manager = ProxyManager::with_config(PathBuf::from("/tmp"), rt.handle().clone(), cfg);
        // No session at all: the manual open must still work.
        let options = LaunchOptions {
            tun_mode: false,
            eip_browser_program: "/usr/bin/firefox".into(),
            ..LaunchOptions::default()
        };

        manager
            .open_eip_manual(&options)
            .expect("first open succeeds");
        let opened = seen.lock().unwrap();
        assert_eq!(opened.len(), 1);
        assert_eq!(opened[0].eip_browser_program, "/usr/bin/firefox");
        drop(opened);

        // Opener failures surface to the caller (and into the log stream).
        let err = manager.open_eip_manual(&options).unwrap_err();
        assert!(matches!(err, OpenEipError::Spawn(_)), "got {err:?}");
    }

    #[derive(Clone, Default)]
    struct TestBridge(Arc<std::sync::Mutex<Vec<ProxyEvent>>>);

    impl UiBridge for TestBridge {
        fn emit_event(&self, event: ProxyEvent) {
            self.0.lock().unwrap().push(event);
        }
        fn show_window(&self) {}
    }

    #[test]
    fn submit_input_clears_awaiting_and_emits_running() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let manager = ProxyManager::new(PathBuf::from("/tmp"), rt.handle().clone());
        let bridge = Arc::new(TestBridge::default());
        manager.set_ui(bridge.clone());
        let (tx, _rx) = mpsc::unbounded_channel::<String>();
        {
            let mut state = manager.inner.state.lock().unwrap();
            state.session_active = true;
            state.awaiting = Some("sms".to_string());
            state.stdin_tx = Some(tx);
        }
        manager.submit_input("1234", Some("sms")).unwrap();
        {
            let state = manager.inner.state.lock().unwrap();
            assert!(state.awaiting.is_none());
        }
        let events = bridge.0.lock().unwrap();
        assert!(matches!(
            events.last(),
            Some(ProxyEvent::State {
                state: ProxyState::Running,
                ..
            })
        ));
    }

    #[test]
    fn needs_cleanup_sees_in_flight_process_proxy_handle() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let manager = ProxyManager::new(PathBuf::from("/tmp"), rt.handle().clone());
        assert!(!manager.needs_cleanup());

        let handle = rt.spawn(std::future::pending::<()>());
        {
            let mut state = manager.inner.state.lock().unwrap();
            state.process_proxy_handle = Some(handle);
        }
        assert!(manager.needs_cleanup());

        let handle = manager
            .inner
            .state
            .lock()
            .unwrap()
            .process_proxy_handle
            .take();
        if let Some(h) = handle {
            h.abort();
        }
        assert!(!manager.needs_cleanup());
    }

    #[test]
    fn schedule_retry_rejects_generation_mismatch() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let manager = ProxyManager::new(PathBuf::from("/tmp"), rt.handle().clone());
        {
            let mut state = manager.inner.state.lock().unwrap();
            state.session_active = true;
            state.retry_generation = 5;
        }
        assert!(schedule_retry(manager.inner.clone(), 4).is_none());
        assert!(manager.inner.state.lock().unwrap().retry_handle.is_none());

        let scheduled = schedule_retry(manager.inner.clone(), 5);
        assert!(matches!(scheduled, Some((1, _))));
        let mut state = manager.inner.state.lock().unwrap();
        assert!(state.retry_handle.is_some());
        state.cancel_retry();
    }

    #[test]
    fn pending_captcha_base64_lifecycle_clears_on_submit_and_stop() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let manager = ProxyManager::new(PathBuf::from("/tmp"), rt.handle().clone());
        assert_eq!(manager.pending_captcha_base64(), None);

        let (tx, _rx) = mpsc::unbounded_channel::<String>();
        {
            let mut state = manager.inner.state.lock().unwrap();
            state.session_active = true;
            state.awaiting = Some("captcha".to_string());
            state.pending_captcha_base64 = Some("aGk=".to_string());
            state.stdin_tx = Some(tx);
        }
        assert_eq!(manager.pending_captcha_base64().as_deref(), Some("aGk="));

        manager.submit_input("ABCD", Some("captcha")).unwrap();
        assert_eq!(manager.pending_captcha_base64(), None);

        {
            let mut state = manager.inner.state.lock().unwrap();
            state.session_active = true;
            state.awaiting = Some("captcha".to_string());
            state.pending_captcha_base64 = Some("bG9s".to_string());
            state.last_options.password = "secret".to_string();
            state.eip_options.password = "secret".to_string();
        }
        manager.stop().unwrap();
        assert_eq!(manager.pending_captcha_base64(), None);
        let state = manager.inner.state.lock().unwrap();
        assert!(state.last_options.password.is_empty());
        assert!(state.eip_options.password.is_empty());
    }

    #[test]
    fn child_config_path_is_unique_and_cleanup_removes_stale_files() {
        let dir = tempfile::tempdir().unwrap();
        let p1 = child_config_path_for(dir.path(), 1);
        let p2 = child_config_path_for(dir.path(), 1);
        assert_ne!(p1, p2);

        let legacy = dir.path().join("gui_child.toml");
        let keep = dir.path().join("gui_settings.json");
        std::fs::write(&p1, "password = \"a\"\n").unwrap();
        std::fs::write(&legacy, "password = \"b\"\n").unwrap();
        std::fs::write(&keep, "{}").unwrap();

        cleanup_stale_child_configs(dir.path());

        assert!(!p1.exists());
        assert!(!legacy.exists());
        assert!(keep.exists());
    }

    #[test]
    fn terminal_exit_and_failed_start_clear_in_memory_passwords() {
        let mut state = state_with_session(1);
        state.awaiting = Some("sms".into());
        state.last_options.password = "secret".into();
        state.eip_options.password = "secret".into();
        assert!(matches!(
            decide_exit_action(&mut state, 1),
            ExitAction::AwaitingBlocked(_)
        ));
        assert!(state.last_options.password.is_empty());
        assert!(state.eip_options.password.is_empty());

        let rt = tokio::runtime::Runtime::new().unwrap();
        let manager = ProxyManager::new(PathBuf::from("/tmp"), rt.handle().clone());
        {
            let mut state = manager.inner.state.lock().unwrap();
            state.session_active = true;
            state.retry_generation = 3;
            state.last_options.password = "secret".into();
            state.eip_options.password = "secret".into();
        }
        manager.cleanup_failed_start(3);
        let state = manager.inner.state.lock().unwrap();
        assert!(state.last_options.password.is_empty());
        assert!(state.eip_options.password.is_empty());
    }
}
