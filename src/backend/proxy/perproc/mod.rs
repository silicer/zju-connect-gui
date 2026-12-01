//! First-party per-process proxying.
//!
//! This replaces the in-process ProxyBridge integration. The reason for the
//! replacement is the root cause of a real, reported bug: the bundled
//! ProxyBridge build decided a connection's fate once per *source port* and
//! cached that verdict for up to 30 minutes without invalidating it on a fresh
//! SYN, which produced exactly the reported symptom — proxying works right after
//! a restart and degrades over hours, with a VPN-side log line that proves the
//! first connection got through while the application still cannot connect. The
//! full analysis is in `README.md` (section "Per-process proxy") and in the
//! module docs of `windows.rs` / `linux.rs`, which list every failure mode this
//! design removes.
//!
//! Shape of the new implementation:
//!
//! ```text
//!   app --connect(dst)--> [interceptor] --redirect--> relay (loopback)
//!                                                        |
//!                                                        +--SOCKS5--> zju-connect --> VPN
//! ```
//!
//! The interceptor is platform specific and only responsible for two things:
//! making the kernel deliver the connection to our relay, and recording what the
//! application actually wanted to reach.
//!
//! * **Windows** — WinDivert network layer. The application's SYN is rewritten
//!   (addresses swapped, destination port replaced with the relay port) and
//!   re-injected as *inbound*, so the app's own TCP stack continues to believe
//!   it talks to the real server.
//! * **Linux** — `cgroup/connect4` rewrites the `sockaddr` handed to
//!   `connect()`, so the kernel simply connects to the loopback relay instead.
//!   A `sock_ops` program records the source port once the kernel has picked one,
//!   because `connect4` runs before that happens.
//!
//! Everything in `relay.rs`, `socks5.rs` and `packet.rs` is platform independent
//! and unit tested; the platform files hold the parts that need a real kernel.
//!
//! macOS keeps the previous behaviour: no per-process proxying (no supported
//! kernel hook without a signed system extension).

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use relay::{FlowResolver, Relay, RelayObserver};
use socks5::Proxy;

use crate::backend::launch_options::LaunchOptions;

pub mod packet;
pub mod relay;
pub mod socks5;
pub mod udp;

#[cfg(target_os = "linux")]
pub mod linux;
// WinDivert ships a driver for x86_64 Windows only, so the packet layer is
// compiled for that arch alone. Other Windows arches build fine and simply
// report the feature as unsupported instead of failing with "driver file
// missing" at start-up.
#[cfg(all(target_os = "windows", target_arch = "x86_64"))]
pub mod windows;

/// How often the flow bookkeeping is swept.
const SWEEP_INTERVAL: Duration = Duration::from_secs(10);

/// File name of the VPN client this GUI supervises.
///
/// It must never be proxied on either platform: it dials the VPN gateway to build
/// the tunnel, and a process pattern like `*` would capture that dial and feed it
/// back into our own relay, which forwards to a SOCKS listener that only exists
/// once the tunnel is up — a deadlock. The pid exclusion is the primary guard (it
/// is exact and cannot be spoofed by a renamed binary), but it is only known after
/// the child is spawned, so the name is a second line of defence for the window
/// between the client starting and the pid reaching the interceptor.
///
/// Gated to the platforms that actually have an interceptor: macOS and
/// Windows-ARM64 compile the whole per-process feature out, and an ungated
/// constant there is dead code that `-D warnings` would reject.
#[cfg(any(
    target_os = "linux",
    all(target_os = "windows", target_arch = "x86_64")
))]
pub(crate) const VPN_CLIENT_NAME: &str = "zju-connect";

/// Whether an executable name belongs to the VPN client.
///
/// `zju-connect.exe` on Windows, `zju-connect` on Linux; compared by file name,
/// without the extension and case-insensitively so a user's own build still
/// matches. Process lists may hold a full path (the UI tells people to paste one),
/// so only the last component is compared — a directory called `zju-connect` must
/// not make an unrelated binary look like the client.
///
/// Gated like [`VPN_CLIENT_NAME`]: only the Linux and Windows-x86_64 interceptors
/// call it, and both are compiled out everywhere else.
#[cfg(any(
    target_os = "linux",
    all(target_os = "windows", target_arch = "x86_64")
))]
pub(crate) fn is_vpn_client(name: &str) -> bool {
    let file_name = name.rsplit(['/', '\\']).next().unwrap_or(name);
    let stem = file_name
        .rsplit_once('.')
        .map(|(stem, _)| stem)
        .unwrap_or(file_name);
    stem.eq_ignore_ascii_case(VPN_CLIENT_NAME)
}

/// Whether this build has any intercept mechanism at all.
///
/// Linux (cgroup/eBPF) and x86_64 Windows (WinDivert) do; macOS has no supported
/// per-process hook without a signed system extension, and WinDivert ships an
/// x86_64 driver only. Everything downstream — the elevation prompt in
/// `ProxyManager::start`, the start-up path, the settings UI — keys off
/// [`is_active`], which folds this in, so an unsupported platform never asks for
/// administrator rights it cannot use.
pub const fn is_supported() -> bool {
    cfg!(target_os = "linux") || cfg!(all(target_os = "windows", target_arch = "x86_64"))
}

/// Whether per-process proxying applies to this launch.
///
/// Same predicate as before the rewrite: enabled, a non-empty process list, and
/// not in TUN mode (in TUN mode the VPN client already carries everything, and
/// intercepting on top of that would fight the tunnel's own routing) — plus a
/// platform that can actually intercept.
pub fn is_active(options: &LaunchOptions) -> bool {
    is_supported()
        && is_active_for(
            options.process_proxy_enabled,
            &options.process_proxy_processes,
            options.tun_mode,
        )
}

/// Whether the user asked for per-process proxying, regardless of support.
///
/// Used to explain *why* nothing happens on macOS instead of silently ignoring
/// the setting.
pub fn is_requested(options: &LaunchOptions) -> bool {
    is_active_for(
        options.process_proxy_enabled,
        &options.process_proxy_processes,
        options.tun_mode,
    )
}

/// The platform-independent form of [`is_active`], for unit tests.
pub fn is_active_for(enabled: bool, processes: &[String], tun_mode: bool) -> bool {
    enabled && processes.iter().any(|p| !p.trim().is_empty()) && !tun_mode
}

/// One entry of the process list, matched against an executable name.
///
/// The list is the same UX as before the rewrite: one name per line in the
/// settings UI, `*` and `?` allowed. Matching is case-insensitive — Windows
/// process names are `mstsc.exe`, and a user typing `MSTSC.EXE` should not have
/// to care.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessPattern {
    raw: String,
    normalized: String,
    has_sep: bool,
}

impl ProcessPattern {
    pub fn new(pattern: impl Into<String>) -> Self {
        let raw = pattern.into().trim().to_string();
        let has_sep = raw.contains('/') || raw.contains('\\');
        let normalized = raw.replace('\\', "/").to_lowercase();
        Self {
            raw,
            normalized,
            has_sep,
        }
    }

    pub fn as_str(&self) -> &str {
        &self.raw
    }

    fn is_match(&self, executable: &str) -> bool {
        if self.has_sep {
            if executable.contains('/') || executable.contains('\\') {
                let norm_exe = executable.replace('\\', "/").to_lowercase();
                wildcard_eq(&self.normalized, &norm_exe)
            } else {
                // Do not downgrade a path-qualified rule to a bare basename
                // match: on Linux any unprivileged process can spoof `comm` via
                // `prctl(PR_SET_NAME)`.
                false
            }
        } else {
            let name = executable_name(executable);
            wildcard_eq(&self.normalized, &name.to_lowercase())
        }
    }
}

/// `*` matches any sequence, `?` any single character. Everything else is
/// literal, which is all the settings UI advertises.
fn wildcard_eq(pattern: &str, name: &str) -> bool {
    let pattern: Vec<char> = pattern.chars().collect();
    let name: Vec<char> = name.chars().collect();
    let (mut p, mut n) = (0usize, 0usize);
    let (mut star, mut resume) = (usize::MAX, 0usize);
    while n < name.len() {
        if p < pattern.len() && (pattern[p] == '?' || pattern[p] == name[n]) {
            p += 1;
            n += 1;
        } else if p < pattern.len() && pattern[p] == '*' {
            star = p;
            resume = n;
            p += 1;
        } else if star != usize::MAX {
            p = star + 1;
            resume += 1;
            n = resume;
        } else {
            return false;
        }
    }
    while p < pattern.len() && pattern[p] == '*' {
        p += 1;
    }
    p == pattern.len()
}

/// The configured process list, resolved once per session.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProcessPolicy {
    patterns: Vec<ProcessPattern>,
}

impl ProcessPolicy {
    pub fn parse<I, S>(patterns: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let patterns: Vec<ProcessPattern> = patterns
            .into_iter()
            .map(ProcessPattern::new)
            .filter(|pattern| !pattern.as_str().is_empty())
            .collect();
        Self { patterns }
    }

    pub fn is_empty(&self) -> bool {
        self.patterns.is_empty()
    }

    pub fn len(&self) -> usize {
        self.patterns.len()
    }

    /// Does this executable name or path match any configured pattern?
    pub fn matches(&self, executable: &str) -> bool {
        self.patterns
            .iter()
            .any(|pattern| pattern.is_match(executable))
    }

    pub fn describe(&self) -> String {
        self.patterns
            .iter()
            .map(|pattern| pattern.as_str().to_string())
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// Reduce a path or a `comm` value to the executable name we compare against.
fn executable_name(text: &str) -> &str {
    text.rsplit(['/', '\\']).next().unwrap_or(text)
}

/// Handle to a running per-process proxy session.
pub struct PerProcProxy {
    resolver: Arc<dyn FlowResolver>,
    relay: Relay,
    interceptor: Box<dyn Interceptor>,
    sweeper: tokio::task::JoinHandle<()>,
}

impl PerProcProxy {
    /// Start the relay and the platform interceptor.
    ///
    /// `socks_bind` is the VPN client's SOCKS5 listener, `app_dir` is where the
    /// bundled driver lives (Windows only; the Linux backend ignores it), and
    /// `observer` receives the per-connection events that end up in the log tab.
    pub async fn start(
        socks_bind: SocketAddr,
        app_dir: PathBuf,
        policy: ProcessPolicy,
        observer: Arc<dyn RelayObserver>,
    ) -> Result<Self, StartError> {
        Self::start_with_vpn_pid(socks_bind, app_dir, policy, observer, None).await
    }

    /// Start with the VPN client's PID excluded from interception.
    ///
    /// The child PID is only known once `ProxyManager` has spawned the client, so
    /// it cannot be read from the options. Callers that have it should prefer this
    /// entry point: without it a broad process pattern can capture the client's
    /// own tunnel connection and deadlock the VPN.
    pub async fn start_with_vpn_pid(
        socks_bind: SocketAddr,
        app_dir: PathBuf,
        policy: ProcessPolicy,
        observer: Arc<dyn RelayObserver>,
        vpn_pid: Option<u32>,
    ) -> Result<Self, StartError> {
        if policy.is_empty() {
            return Err(StartError::NoProcesses);
        }

        let resolver = Arc::new(make_resolver(policy.clone(), observer.clone()));

        // Bind the relay before the interceptor exists so that no redirected SYN
        // can arrive before there is a listener: the port is allocated by the
        // kernel here, not guessed beforehand.
        let relay = Relay::start_on(
            &relay_binds(),
            0,
            resolver.clone(),
            Proxy::new(socks_bind),
            observer.clone(),
        )
        .map_err(StartError::Relay)?;
        observer.log(format!(
            "per-process proxy: relay listening on {}:{} (socks5 {socks_bind})",
            relay_bind_label(),
            relay.port()
        ));

        // Interceptor start-up is synchronous and slow: it may install and start a
        // kernel driver, shell out to `netsh` for the firewall rule, load and attach
        // eBPF programs, and scan `/proc`. None of that belongs on a tokio worker
        // thread, where it would stall unrelated tasks (the SSE fan-out and the
        // child-process supervision share this runtime).
        let interceptor = {
            struct CancelGuard(Arc<std::sync::atomic::AtomicBool>);
            impl Drop for CancelGuard {
                fn drop(&mut self) {
                    self.0.store(true, std::sync::atomic::Ordering::Release);
                }
            }

            let cancelled = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let cancel_guard = CancelGuard(cancelled.clone());
            let app_dir = app_dir.clone();
            let policy = policy.clone();
            let resolver = resolver.clone();
            let observer = observer.clone();
            let relay_port = relay.port();
            // Whether an IPv6 listener survived: attaching `connect6` without one
            // turns "IPv6 stays direct" into a connection refused.
            let relay_has_v6 = relay.has_v6();
            // The UDP pump spawns its flow tasks on the GUI runtime, and this closure
            // runs inside `spawn_blocking`, where `Handle::current()` panics. A
            // missing handle makes the platform skip UDP rather than fail to start.
            let udp_runtime = tokio::runtime::Handle::try_current().ok();
            let res = tokio::task::spawn_blocking(move || {
                let started = start_interceptor(
                    relay_port,
                    socks_bind,
                    &app_dir,
                    &policy,
                    resolver,
                    observer,
                    vpn_pid,
                    relay_has_v6,
                    udp_runtime,
                );
                if cancelled.load(std::sync::atomic::Ordering::Acquire) {
                    if let Ok(interceptor) = started {
                        interceptor.stop();
                    }
                    return Err(StartError::Platform(
                        "interceptor start-up was cancelled".to_string(),
                    ));
                }
                started
            })
            .await;
            std::mem::forget(cancel_guard);
            match res {
                Ok(Ok(interceptor)) => interceptor,
                Ok(Err(err)) => {
                    relay.stop();
                    return Err(err);
                }
                Err(err) => {
                    relay.stop();
                    return Err(StartError::Platform(format!(
                        "the interceptor start-up task did not finish: {err}"
                    )));
                }
            }
        };
        observer.log(format!(
            "per-process proxy: intercepting {} via {}",
            interceptor.describe(),
            interceptor.kind()
        ));

        let sweep_resolver = resolver.clone();
        let sweep_interceptor = interceptor.clone_handle();
        let sweeper = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(SWEEP_INTERVAL);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                ticker.tick().await;
                let resolver = sweep_resolver.clone();
                let interceptor = sweep_interceptor.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    let dropped = resolver.sweep();
                    if dropped > 0 {
                        log::debug!("per-process proxy: swept {dropped} stale flow(s)");
                    }
                    interceptor.sweep();
                })
                .await;
            }
        });

        Ok(Self {
            resolver,
            relay,
            interceptor,
            sweeper,
        })
    }

    pub fn port(&self) -> u16 {
        self.relay.port()
    }

    /// Update the excluded VPN client pid (it changes on every reconnect).
    ///
    /// Exposed because the interceptor outlives the child: on an automatic
    /// reconnect the SOCKS address does not change, so the proxy keeps running while
    /// the client comes back with a new pid.
    pub fn set_vpn_pid(&self, pid: Option<u32>) {
        self.interceptor.set_vpn_pid(pid);
    }

    /// Live flow bookkeeping, for diagnostics and the status API.
    pub fn resolver(&self) -> &Arc<dyn FlowResolver> {
        &self.resolver
    }

    pub fn kind(&self) -> &'static str {
        self.interceptor.kind()
    }

    pub fn describe(&self) -> String {
        self.interceptor.describe()
    }

    pub fn stop(&self) {
        self.sweeper.abort();
        // Lift the interception first: while the relay is still listening, an
        // in-flight accept can be completed instead of being refused.
        self.interceptor.stop();
        self.relay.stop();
    }
}

/// Tear everything down even when `stop()` was never called.
///
/// The start path runs on a spawned task that can be aborted (`handle.abort()` in
/// `manager::stop_process_proxy`), and an aborted task drops its locals instead of
/// reaching the end — so without this the listener, the WinDivert threads and the
/// attached eBPF programs would outlive the session. Every `stop()` in the chain is
/// idempotent, so this is safe after an explicit stop too.
impl Drop for PerProcProxy {
    fn drop(&mut self) {
        self.sweeper.abort();
        self.interceptor.stop();
        self.relay.stop();
    }
}

impl fmt::Debug for PerProcProxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PerProcProxy")
            .field("kind", &self.kind())
            .field("describe", &self.describe())
            .field("port", &self.port())
            .finish()
    }
}

/// Where the relay listens.
///
/// On Windows the reflected packet is addressed to the application's *own*
/// interface address, so the listener has to be reachable on every interface (and
/// the filter captures IPv4 only).
///
/// On Linux the kernel programs rewrite the destination to loopback, so the relay
/// listens on loopback only and is unreachable from the network. Both families are
/// needed: `connect4` sends IPv4 sockets to `127.0.0.1` and `connect6` sends IPv6
/// sockets to `::1` (the v4-mapped form is not usable for an `IPV6_V6ONLY`
/// socket, and the hook cannot change the family).
fn relay_binds() -> Vec<IpAddr> {
    if cfg!(target_os = "windows") {
        vec![IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)]
    } else {
        vec![
            IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
        ]
    }
}

/// Human-readable form of [`relay_binds`] for the start-up log line.
fn relay_bind_label() -> &'static str {
    if cfg!(target_os = "windows") {
        "0.0.0.0"
    } else {
        "127.0.0.1 and [::1]"
    }
}

/// A started interceptor: packet capture on Windows, eBPF programs on Linux.
pub trait Interceptor: Send + Sync {
    /// Short name for the settings/log UI, e.g. `windivert` or `cgroup/connect4`.
    fn kind(&self) -> &'static str;
    /// What is being intercepted, for the log line after start.
    fn describe(&self) -> String;
    /// A handle the sweeper task can use without keeping the whole interceptor
    /// alive.
    fn clone_handle(&self) -> Arc<dyn Sweepable>;
    /// Point the exclusion at the VPN client's current pid.
    ///
    /// The client is restarted on every automatic reconnect with a new pid, and the
    /// interceptor is *not* restarted (the SOCKS address does not change), so the
    /// exclusion has to be updated in place. `None` clears it.
    fn set_vpn_pid(&self, _pid: Option<u32>) {}
    /// Detach everything and join the threads.
    fn stop(&self);
}

/// Periodic maintenance the platform layer needs (expiring process/PID caches).
pub trait Sweepable: Send + Sync {
    fn sweep(&self);
}

// --- platform wiring -------------------------------------------------------
//
// Each platform provides two things: the resolver that turns an accepted
// connection into a flow entry, and the interceptor that puts that flow into the
// resolver. They are built in that order because the relay needs the resolver at
// construction time, while the interceptor needs the relay's port.

#[cfg(target_os = "linux")]
mod platform {
    use super::*;

    pub type Resolver = linux::PortResolver;

    pub fn make_resolver(policy: ProcessPolicy, observer: Arc<dyn RelayObserver>) -> Resolver {
        linux::PortResolver::new(policy, observer)
    }

    // The argument list is plain plumbing from `PerProcProxy::start_with_vpn_pid`,
    // which already owns every one of these values; grouping them into a struct
    // would only move the same fields one level down.
    #[allow(clippy::too_many_arguments)]
    pub fn start_interceptor(
        relay_port: u16,
        socks_bind: SocketAddr,
        _app_dir: &Path,
        _policy: &ProcessPolicy,
        resolver: Arc<Resolver>,
        observer: Arc<dyn RelayObserver>,
        vpn_pid: Option<u32>,
        relay_has_v6: bool,
        udp_runtime: Option<tokio::runtime::Handle>,
    ) -> Result<Box<dyn Interceptor>, StartError> {
        linux::LinuxInterceptor::start(
            relay_port,
            socks_bind,
            &resolver,
            observer,
            vpn_pid,
            relay_has_v6,
            udp_runtime,
        )
        .map(|interceptor| Box::new(interceptor) as Box<dyn Interceptor>)
    }
}

#[cfg(all(target_os = "windows", target_arch = "x86_64"))]
mod platform {
    use super::*;

    pub type Resolver = relay::TableResolver;

    pub fn make_resolver(_policy: ProcessPolicy, _observer: Arc<dyn RelayObserver>) -> Resolver {
        relay::TableResolver::new(Arc::new(relay::NatTable::new()))
    }

    // The argument list is plain plumbing from `PerProcProxy::start_with_vpn_pid`,
    // which already owns every one of these values; grouping them into a struct
    // would only move the same fields one level down.
    #[allow(clippy::too_many_arguments)]
    pub fn start_interceptor(
        relay_port: u16,
        socks_bind: SocketAddr,
        app_dir: &Path,
        policy: &ProcessPolicy,
        resolver: Arc<Resolver>,
        observer: Arc<dyn RelayObserver>,
        vpn_pid: Option<u32>,
        _relay_has_v6: bool,
        udp_runtime: Option<tokio::runtime::Handle>,
    ) -> Result<Box<dyn Interceptor>, StartError> {
        windows::WindowsInterceptor::start(
            relay_port,
            socks_bind,
            app_dir,
            policy.clone(),
            observer,
            resolver.table().clone(),
            vpn_pid,
            udp_runtime,
        )
        .map(|interceptor| Box::new(interceptor) as Box<dyn Interceptor>)
    }
}

#[cfg(not(any(
    all(target_os = "windows", target_arch = "x86_64"),
    target_os = "linux"
)))]
mod platform {
    use super::*;

    pub type Resolver = relay::TableResolver;

    pub fn make_resolver(_policy: ProcessPolicy, _observer: Arc<dyn RelayObserver>) -> Resolver {
        relay::TableResolver::new(Arc::new(relay::NatTable::new()))
    }

    // The argument list is plain plumbing from `PerProcProxy::start_with_vpn_pid`,
    // which already owns every one of these values; grouping them into a struct
    // would only move the same fields one level down.
    #[allow(clippy::too_many_arguments)]
    pub fn start_interceptor(
        _relay_port: u16,
        _socks_bind: SocketAddr,
        _app_dir: &Path,
        _policy: &ProcessPolicy,
        _resolver: Arc<Resolver>,
        _observer: Arc<dyn RelayObserver>,
        _vpn_pid: Option<u32>,
        _relay_has_v6: bool,
        _udp_runtime: Option<tokio::runtime::Handle>,
    ) -> Result<Box<dyn Interceptor>, StartError> {
        Err(StartError::Unsupported)
    }
}

use platform::{make_resolver, start_interceptor};

/// Why per-process proxying could not be started.
#[derive(Debug)]
pub enum StartError {
    NoProcesses,
    /// The relay could not be bound.
    Relay(std::io::Error),
    /// The platform interceptor failed. The message is user-facing: it ends up
    /// in the log tab.
    Platform(String),
    /// No supported intercept mechanism on this OS.
    Unsupported,
}

impl fmt::Display for StartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StartError::NoProcesses => f.write_str("no processes configured"),
            StartError::Relay(err) => write!(f, "cannot start relay: {err}"),
            StartError::Platform(message) => f.write_str(message),
            StartError::Unsupported => f.write_str(unsupported_message()),
        }
    }
}

/// Why there is no interceptor here, specific enough to act on.
pub fn unsupported_message() -> &'static str {
    #[cfg(all(target_os = "windows", target_arch = "aarch64"))]
    {
        "per-process proxying is not available on Windows ARM64: WinDivert ships an x86_64 driver only"
    }
    #[cfg(target_os = "macos")]
    {
        "per-process proxying is not available on macOS: there is no supported per-process intercept mechanism"
    }
    #[cfg(not(any(
        target_os = "macos",
        all(target_os = "windows", target_arch = "aarch64")
    )))]
    {
        "per-process proxying is not supported on this platform"
    }
}

impl std::error::Error for StartError {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_active_requires_enabled_processes_and_no_tun() {
        let processes = vec!["mstsc.exe".to_string()];
        assert!(is_active_for(true, &processes, false));
        assert!(!is_active_for(false, &processes, false));
        assert!(!is_active_for(true, &[], false));
        assert!(!is_active_for(
            true,
            &["   ".to_string(), "\t".to_string()],
            false
        ));
        assert!(!is_active_for(true, &processes, true));
    }

    #[test]
    fn is_active_reads_the_launch_options() {
        let mut options = crate::backend::launch_options::LaunchOptions {
            process_proxy_enabled: true,
            process_proxy_processes: vec!["mstsc.exe".to_string()],
            ..Default::default()
        };
        assert!(is_active(&options));
        options.tun_mode = true;
        assert!(!is_active(&options));
    }

    #[test]
    fn patterns_match_names_case_insensitively() {
        let policy = ProcessPolicy::parse(["mstsc.exe"]);
        assert!(policy.matches("mstsc.exe"));
        assert!(policy.matches("MSTSC.EXE"));
        assert!(policy.matches(r"C:\Windows\System32\mstsc.exe"));
        assert!(!policy.matches("mstsc"));
        assert!(!policy.matches("notepad.exe"));
    }

    #[test]
    fn wildcards_match_the_way_the_ui_promises() {
        let policy = ProcessPolicy::parse(["*chrome*", "ss?m.exe"]);
        assert!(policy.matches("chrome.exe"));
        assert!(policy.matches("Google Chrome.exe"));
        assert!(policy.matches("ssvm.exe"));
        assert!(!policy.matches("ssvvm.exe"));
        assert!(!policy.matches("firefox.exe"));
    }

    #[test]
    fn trailing_star_and_multiple_stars_agree() {
        assert!(wildcard_eq("ms*", "mstsc.exe"));
        assert!(wildcard_eq("*mstsc*", "mstsc.exe"));
        assert!(wildcard_eq("*", "anything"));
        assert!(wildcard_eq("a*b*c", "axxbyyc"));
        assert!(!wildcard_eq("a*b*c", "axxbyy"));
        assert!(wildcard_eq("?", "x"));
        assert!(!wildcard_eq("?", "xy"));
    }

    #[test]
    fn empty_and_blank_entries_are_dropped() {
        let policy = ProcessPolicy::parse(["", "   ", "xfreerdp"]);
        assert_eq!(policy.len(), 1);
        assert!(policy.matches("/usr/bin/xfreerdp"));
        assert!(ProcessPolicy::parse(Vec::<String>::new()).is_empty());
    }

    #[cfg(any(
        target_os = "linux",
        all(target_os = "windows", target_arch = "x86_64")
    ))]
    #[test]
    fn the_vpn_client_is_recognised_by_name() {
        // Both spellings, and the full path form the UI tells people to paste.
        assert!(is_vpn_client("zju-connect"));
        assert!(is_vpn_client("zju-connect.exe"));
        assert!(is_vpn_client("ZJU-Connect.EXE"));
        assert!(is_vpn_client("/opt/zju/bin/zju-connect"));
        // A dotted version suffix must not turn the stem check into a prefix check.
        assert!(!is_vpn_client("zju-connect-wrapper"));
        assert!(!is_vpn_client("not-zju-connect"));
        assert!(!is_vpn_client("zju-connect-helper.sh"));
        assert!(!is_vpn_client(""));
    }

    #[test]
    fn describe_lists_the_configured_patterns() {
        let policy = ProcessPolicy::parse(["mstsc.exe", "xfreerdp"]);
        assert_eq!(policy.describe(), "mstsc.exe, xfreerdp");
    }

    #[tokio::test]
    async fn starting_without_processes_is_an_error() {
        let err = PerProcProxy::start(
            "127.0.0.1:1080".parse().unwrap(),
            PathBuf::from("."),
            ProcessPolicy::default(),
            Arc::new(relay::NoopObserver),
        )
        .await
        .expect_err("must refuse an empty process list");
        assert!(matches!(err, StartError::NoProcesses));
    }

    #[test]
    fn process_pattern_matches_unix_windows_and_basenames() {
        let unix = ProcessPattern::new("/usr/bin/xfreerdp");
        assert!(unix.is_match("/usr/bin/xfreerdp"));
        assert!(unix.is_match("/usr/bin/XFreeRDP"));
        assert!(!unix.is_match("/opt/bin/xfreerdp"));
        // Path-qualified patterns must not match a bare process name (`comm`).
        assert!(!unix.is_match("xfreerdp"));
        assert!(!unix.is_match("rdesktop"));

        let win = ProcessPattern::new(r"C:\Windows\System32\mstsc.exe");
        assert!(win.is_match(r"C:\Windows\System32\mstsc.exe"));
        assert!(win.is_match(r"c:\windows\system32\MSTSC.EXE"));
        assert!(win.is_match("C:/Windows/System32/mstsc.exe"));
        assert!(!win.is_match(r"D:\Windows\System32\mstsc.exe"));
        assert!(!win.is_match("mstsc.exe"));

        let bare = ProcessPattern::new("mstsc.exe");
        assert!(bare.is_match("mstsc.exe"));
        assert!(bare.is_match(r"C:\Windows\System32\mstsc.exe"));
        assert!(bare.is_match("/usr/local/bin/MSTSC.EXE"));
        assert!(!bare.is_match("/usr/local/bin/other.exe"));
    }
}
