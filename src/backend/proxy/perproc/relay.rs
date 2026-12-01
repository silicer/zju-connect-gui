//! The userspace half of per-process proxying, shared by both platforms.
//!
//! Whatever the interception mechanism, the shape is the same:
//!
//! 1. The application's `connect()` is redirected to a loopback listener we own
//!    (the "relay").
//! 2. The relay learns the connection's *original* destination from the platform
//!    layer — never by guessing.
//! 3. If the destination belongs to a process the user selected, the relay opens
//!    a SOCKS5 `CONNECT` through the VPN client and splices the two sockets.
//!    Otherwise it dials the original destination itself, so a process that is
//!    not selected keeps working exactly as before.
//!
//! Everything in this file is platform independent and unit tested on Linux. The
//! platform layers differ only in how they put a flow into the resolver and how
//! they make the kernel send the connection to the relay.
//!
//! Deliberate omissions, all of them things the previous ProxyBridge integration
//! got wrong: there is no per-source-port decision cache that outlives a
//! connection, the relay's own upstream sockets are never redirected, and every
//! failure is logged with the destination and the SOCKS5 reply code instead of
//! being swallowed.

use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use tokio::net::{TcpListener, TcpStream};

use super::socks5::{self, Proxy, SocksError};

/// A connection target as the application asked for it.
///
/// `host` is set when the platform layer saw the name. When present the SOCKS5
/// request uses `ATYP=domain`, so the VPN client resolves the name itself — which
/// matters because zju-connect returns split-horizon answers the local resolver
/// does not have.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    pub host: Option<String>,
    pub ip: IpAddr,
    pub port: u16,
}

impl Target {
    pub fn new(ip: IpAddr, port: u16) -> Self {
        Self {
            host: None,
            ip,
            port,
        }
    }

    pub fn with_host(mut self, host: impl Into<String>) -> Self {
        let host = host.into();
        if !host.is_empty() {
            self.host = Some(host);
        }
        self
    }

    /// The name to show in logs: `name (ip:port)` or just `ip:port`.
    pub fn describe(&self) -> String {
        match &self.host {
            Some(host) => format!("{host} ({}:{})", self.ip, self.port),
            None => format!("{}:{}", self.ip, self.port),
        }
    }
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.describe())
    }
}

/// Identity of a redirected flow, as visible from both sides.
///
/// On Windows the application's SYN `L:sp -> R:dp` is reflected so the relay
/// accepts a connection from `R:sp` on local address `L`, which makes
/// `(L, R, sp)` available to both sides. On Linux the rewritten destination is
/// loopback, so `local` and `remote` are both `127.0.0.1` and the client port is
/// the key.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct NatKey {
    pub local: IpAddr,
    pub remote: IpAddr,
    pub client_port: u16,
}

impl NatKey {
    pub fn new(local: IpAddr, remote: IpAddr, client_port: u16) -> Self {
        Self {
            local,
            remote,
            client_port,
        }
    }

    /// Build the key from an accepted socket: the relay's own local address and
    /// the peer that connected to it.
    pub fn from_accepted(local: SocketAddr, peer: SocketAddr) -> Self {
        Self {
            local: local.ip(),
            remote: peer.ip(),
            client_port: peer.port(),
        }
    }
}

/// How a redirected flow should reach its destination.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Route {
    /// Through the VPN client's SOCKS5 listener.
    Proxy,
    /// Straight out, unchanged behaviour for a process the user did not select.
    Direct,
}

const STATE_PENDING: u8 = 0;
const STATE_ACCEPTED: u8 = 1;
const STATE_CLOSED: u8 = 2;

/// One redirected flow.
pub struct NatEntry {
    pub key: NatKey,
    /// The original destination the application asked for.
    pub target: Target,
    /// Whether to go through the proxy.
    pub route: Route,
    /// Process name for logging, when the platform layer knows it.
    pub process: Option<String>,
    created: Instant,
    /// Milliseconds between `created` and `mark_closed()`, or 0 while the flow
    /// is still open. Kept relative to `created` so no clock is read on the hot
    /// path; [`NatEntry::closed_age`] turns it back into an age.
    closed_after_ms: AtomicU64,
    state: AtomicU8,
    syn_seq: Option<u32>,
}

impl NatEntry {
    pub fn new(key: NatKey, target: Target, route: Route, process: Option<String>) -> Self {
        Self {
            key,
            target,
            route,
            process,
            created: Instant::now(),
            closed_after_ms: AtomicU64::new(0),
            state: AtomicU8::new(STATE_PENDING),
            syn_seq: None,
        }
    }

    pub fn with_syn_seq(mut self, seq: u32) -> Self {
        self.syn_seq = Some(seq);
        self
    }

    pub fn is_expired_pending(&self) -> bool {
        self.state_code() == STATE_PENDING && self.age() >= PENDING_TIMEOUT
    }

    pub fn matches_syn_seq(&self, seq: u32) -> bool {
        self.syn_seq.is_none_or(|recorded| recorded == seq)
    }

    pub fn process_name(&self) -> &str {
        self.process.as_deref().unwrap_or("(unknown)")
    }

    /// Mark the entry accepted. Only `NatTable::take_for_accept` should call
    /// this: it does so with a compare-and-swap so two relay accepts can never
    /// consume the same entry.
    pub fn mark_accepted(&self) {
        self.state.store(STATE_ACCEPTED, Ordering::Release);
    }

    pub fn mark_closed(&self) {
        // The timestamp must be visible before the state says "closed", hence
        // the store order and the release/acquire pairing with `closed_age`.
        self.closed_after_ms
            .store(elapsed_ms(self.created), Ordering::Relaxed);
        self.state.store(STATE_CLOSED, Ordering::Release);
    }

    pub fn is_accepted(&self) -> bool {
        self.state.load(Ordering::Acquire) == STATE_ACCEPTED
    }

    pub fn is_closed(&self) -> bool {
        self.state.load(Ordering::Acquire) == STATE_CLOSED
    }

    fn state_code(&self) -> u8 {
        self.state.load(Ordering::Acquire)
    }

    pub fn age(&self) -> Duration {
        self.created.elapsed()
    }

    /// How long ago the flow closed, or `None` while it is still open.
    ///
    /// The grace period has to run from the moment the flow closed, not from the
    /// moment it opened: an RDP session that lived for an hour must still get its
    /// full grace period for the trailing FIN/ACK.
    pub fn closed_age(&self) -> Option<Duration> {
        if self.state_code() != STATE_CLOSED {
            return None;
        }
        let closed_after = Duration::from_millis(self.closed_after_ms.load(Ordering::Acquire));
        Some(self.created.elapsed().saturating_sub(closed_after))
    }
}

impl fmt::Debug for NatEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NatEntry")
            .field("key", &self.key)
            .field("target", &self.target)
            .field("route", &self.route)
            .field("process", &self.process)
            .field("accepted", &self.is_accepted())
            .field("closed", &self.is_closed())
            .finish()
    }
}

fn elapsed_ms(since: Instant) -> u64 {
    since.elapsed().as_millis() as u64
}

/// A redirected flow that was never accepted.
const PENDING_TIMEOUT: Duration = Duration::from_secs(30);
/// How long a closed entry stays so trailing packets still map.
const CLOSED_GRACE: Duration = Duration::from_secs(60);
/// How long a *direct* dial may take.
///
/// The proxied path is bounded by the SOCKS5 handshake timeout, but a direct dial
/// to a host the VPN cannot reach would otherwise sit in the kernel's own connect
/// timeout (over two minutes), holding a relay task and the table entry that whole
/// time. The whole point of `Route::Direct` is to behave like the connection would
/// have without us, so it must fail roughly as fast as the application would.
const DIRECT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Result of [`NatTable::insert_if_absent`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InsertOutcome {
    /// The entry was installed (no live entry for this destination existed).
    Installed,
    /// A live entry for the same key and destination was left in place.
    AlreadyTracked,
}

/// Hard upper bound on tracked NAT entries so a SYN flood cannot grow the
/// table without limit between periodic sweeps.
const MAX_NAT_ENTRIES: usize = 8192;

fn sweep_entries(entries: &mut HashMap<NatKey, Arc<NatEntry>>) -> usize {
    let before = entries.len();
    entries.retain(|_, entry| match entry.state_code() {
        STATE_CLOSED => entry
            .closed_age()
            .is_some_and(|closed| closed < CLOSED_GRACE),
        STATE_PENDING => entry.age() < PENDING_TIMEOUT,
        // STATE_ACCEPTED: never evict on age.
        _ => true,
    });
    before - entries.len()
}

fn enforce_nat_capacity(entries: &mut HashMap<NatKey, Arc<NatEntry>>) {
    if entries.len() < MAX_NAT_ENTRIES {
        return;
    }
    sweep_entries(entries);
    if entries.len() < MAX_NAT_ENTRIES {
        return;
    }
    // Evict a small batch (up to 64 entries) when full so sustained SYN bursts
    // do not rescan all `MAX_NAT_ENTRIES` entries on every single insert.
    // Prefer the earliest-closed `STATE_CLOSED` entries (largest `closed_age`),
    // then the oldest `STATE_PENDING` entries; live accepted flows stay intact.
    const EVICT_BATCH: usize = 64;
    let target_len = MAX_NAT_ENTRIES.saturating_sub(EVICT_BATCH);
    let need = entries.len().saturating_sub(target_len);

    let mut closed_victims: Vec<(NatKey, Duration)> = entries
        .iter()
        .filter(|(_, e)| e.state_code() == STATE_CLOSED)
        .map(|(k, e)| (*k, e.closed_age().unwrap_or_default()))
        .collect();
    closed_victims.sort_by_key(|&(_, age)| std::cmp::Reverse(age));
    let mut removed = 0usize;
    for (key, _) in closed_victims.into_iter().take(need) {
        entries.remove(&key);
        removed += 1;
    }
    if removed < need {
        let mut pending_victims: Vec<(NatKey, Instant)> = entries
            .iter()
            .filter(|(_, e)| e.state_code() == STATE_PENDING)
            .map(|(k, e)| (*k, e.created))
            .collect();
        pending_victims.sort_by_key(|(_, created)| *created);
        for (key, _) in pending_victims.into_iter().take(need - removed) {
            entries.remove(&key);
            removed += 1;
        }
    }
    if removed < need {
        // Every entry is `STATE_ACCEPTED`: the semaphore bounds how many of those
        // can exist, but a future change to that limit (or a permit leaked by a
        // panicking task) must not turn the table into an unbounded allocation. The
        // oldest live flows are the least likely to still be transferring, so they
        // go first — and loudly, because killing a live connection is a real
        // regression compared with every path above.
        let mut live_victims: Vec<(NatKey, Instant)> =
            entries.iter().map(|(k, e)| (*k, e.created)).collect();
        live_victims.sort_by_key(|(_, created)| *created);
        let extra = (need - removed).min(live_victims.len());
        if extra > 0 {
            log::warn!(
                "per-process relay: NAT table full of live connections; dropping the {extra} oldest"
            );
        }
        for (key, _) in live_victims.into_iter().take(extra) {
            entries.remove(&key);
        }
    }
}

/// The redirect table kept by packet-capture platforms (Windows).
///
/// A plain `RwLock<HashMap>` is enough: the packet thread inserts a handful of
/// entries per second and the relay removes them. `sweep()` bounds growth even if
/// a client never connects.
#[derive(Default)]
pub struct NatTable {
    entries: RwLock<HashMap<NatKey, Arc<NatEntry>>>,
}

impl NatTable {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a flow. Replaces a stale entry for the same key — a fresh
    /// `connect()` to the same 4-tuple is a *new* connection, and inheriting an
    /// old decision is exactly the ProxyBridge bug this design avoids.
    pub fn insert(&self, entry: Arc<NatEntry>) -> Arc<NatEntry> {
        let mut guard = self.entries.write().unwrap_or_else(|e| e.into_inner());
        if !guard.contains_key(&entry.key) {
            enforce_nat_capacity(&mut guard);
        }
        if let Some(previous) = guard.insert(entry.key, entry.clone()) {
            if !previous.is_closed() {
                previous.mark_closed();
            }
        }
        entry
    }

    /// Register a flow unless the same connection is already tracked.
    ///
    /// Two deciders can reach the same 4-tuple: the client retransmits its SYN, the
    /// retransmission is attributed inline and reflected, and only then does the
    /// deferred retry thread get to the *original* SYN. `insert()` would replace the
    /// accepted entry with a fresh `PENDING` one — but the relay has already accepted
    /// this 4-tuple and the server ignores the duplicate SYN, so nothing ever accepts
    /// the new entry. It would sit at `PENDING` and be swept after `PENDING_TIMEOUT`,
    /// taking the NAT mapping away from a live connection mid-transfer.
    ///
    /// A live entry for the same destination therefore wins and is left untouched; a
    /// closed entry, or one pointing at a different destination (recycled ephemeral
    /// port), is replaced as usual.
    pub fn insert_if_absent(&self, entry: Arc<NatEntry>) -> InsertOutcome {
        let mut guard = self.entries.write().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = guard.get(&entry.key) {
            let state = existing.state_code();
            let expired_pending = state == STATE_PENDING && existing.age() >= PENDING_TIMEOUT;
            if state != STATE_CLOSED
                && !expired_pending
                && existing.target.ip == entry.target.ip
                && existing.target.port == entry.target.port
            {
                return InsertOutcome::AlreadyTracked;
            }
            if state != STATE_CLOSED {
                existing.mark_closed();
            }
        }
        if !guard.contains_key(&entry.key) {
            enforce_nat_capacity(&mut guard);
        }
        guard.insert(entry.key, entry);
        InsertOutcome::Installed
    }

    pub fn get(&self, key: &NatKey) -> Option<Arc<NatEntry>> {
        self.entries
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(key)
            .cloned()
    }

    /// Look up an entry for an accepted socket.
    ///
    /// Claiming an entry is a compare-and-swap from `PENDING` to `ACCEPTED`, so
    /// two relay accepts racing on the same key cannot both consume it. A closed
    /// entry is never claimable: reviving it would let a stale redirect carry a
    /// brand-new connection to the previous connection's destination.
    pub fn take_for_accept(&self, key: &NatKey) -> Option<Arc<NatEntry>> {
        let entry = self.get(key)?;
        entry
            .state
            .compare_exchange(
                STATE_PENDING,
                STATE_ACCEPTED,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .ok()
            .map(|_| entry)
    }

    pub fn remove(&self, key: &NatKey) -> Option<Arc<NatEntry>> {
        self.entries
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .remove(key)
    }

    /// Remove the entry only if it is still the one the caller owns.
    ///
    /// Without the identity check a slow teardown of an old flow can delete the
    /// entry a *new* connection on the same 4-tuple just installed, which would
    /// cut the new connection loose mid-flight.
    pub fn remove_if_same(&self, entry: &Arc<NatEntry>) -> bool {
        let mut guard = self.entries.write().unwrap_or_else(|e| e.into_inner());
        match guard.get(&entry.key) {
            Some(current) if Arc::ptr_eq(current, entry) => {
                guard.remove(&entry.key);
                true
            }
            _ => false,
        }
    }

    pub fn len(&self) -> usize {
        self.entries.read().unwrap_or_else(|e| e.into_inner()).len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Drop entries that can no longer be matched.
    ///
    /// An accepted entry is *live*: on Windows every packet of the connection,
    /// in both directions, is rewritten through this table, so an hour-long RDP
    /// session must stay. Only a closed entry is evicted, and only once its own
    /// grace period has passed since it closed.
    pub fn sweep(&self) -> usize {
        let mut guard = self.entries.write().unwrap_or_else(|e| e.into_inner());
        sweep_entries(&mut guard)
    }

    /// Forget everything (session teardown).
    pub fn clear(&self) {
        self.entries
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }

    /// Snapshot for the UI / diagnostics.
    pub fn snapshot(&self) -> Vec<Arc<NatEntry>> {
        let mut flows: Vec<_> = self
            .entries
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect();
        flows.sort_by_key(|entry| entry.created);
        flows
    }
}

/// How the relay finds out what an accepted connection was originally for.
///
/// Windows pre-fills a [`NatTable`] from the packet thread and looks entries up.
/// Linux has no packet thread: the eBPF map is consulted when the relay accepts
/// the connection, so the lookup *is* the resolution step.
pub trait FlowResolver: Send + Sync + 'static {
    /// Called once per accepted connection. Creates the entry for a redirected
    /// flow, or returns `None` when the connection is not one we redirected.
    fn accept(&self, key: NatKey, local: SocketAddr, peer: SocketAddr) -> Option<Arc<NatEntry>>;
    /// The flow finished; release whatever the platform kept for it.
    fn finish(&self, entry: &NatEntry);
    /// Session teardown.
    fn clear(&self);
    /// Periodic maintenance; returns how many entries were dropped.
    fn sweep(&self) -> usize {
        0
    }
}

/// Resolver backed by a [`NatTable`] (Windows).
pub struct TableResolver {
    table: Arc<NatTable>,
}

impl TableResolver {
    pub fn new(table: Arc<NatTable>) -> Self {
        Self { table }
    }

    pub fn table(&self) -> &Arc<NatTable> {
        &self.table
    }
}

impl FlowResolver for TableResolver {
    fn accept(&self, key: NatKey, _local: SocketAddr, _peer: SocketAddr) -> Option<Arc<NatEntry>> {
        self.table.take_for_accept(&key)
    }

    fn finish(&self, entry: &NatEntry) {
        // Keep the entry as CLOSED instead of deleting it: the tail of the
        // connection (the relay's own FIN, a late RST, a retransmission) still has
        // to be rewritten back to the application's view, and `sweep()` will drop
        // it after `CLOSED_GRACE`. `handle_client` marks it closed before calling
        // this, so the grace period starts from the right instant.
        if !entry.is_closed() {
            entry.mark_closed();
        }
    }

    fn clear(&self) {
        self.table.clear();
    }

    fn sweep(&self) -> usize {
        self.table.sweep()
    }
}

/// Everything the relay reports back to the manager.
pub trait RelayObserver: Send + Sync + 'static {
    /// A redirected connection is being proxied through the VPN.
    fn flow_opened(&self, entry: &NatEntry);
    /// The upstream connection failed; the application sees the connection close.
    fn flow_failed(&self, entry: &NatEntry, error: &SocksError);
    /// The splice finished. `up` is app->server, `down` is server->app.
    fn flow_closed(&self, entry: &NatEntry, up: u64, down: u64);
    /// A connection was refused because no redirect entry existed.
    fn flow_refused(&self, local: SocketAddr, peer: SocketAddr);
    /// Something noteworthy that is not tied to one flow.
    fn log(&self, message: String);
}

/// Observer used by unit tests and by the manager before a UI exists.
pub struct NoopObserver;

impl RelayObserver for NoopObserver {
    fn flow_opened(&self, _entry: &NatEntry) {}
    fn flow_failed(&self, _entry: &NatEntry, _error: &SocksError) {}
    fn flow_closed(&self, _entry: &NatEntry, _up: u64, _down: u64) {}
    fn flow_refused(&self, _local: SocketAddr, _peer: SocketAddr) {}
    fn log(&self, _message: String) {}
}

/// Upper bound on concurrent TCP flows accepted by the relay so a local flood
/// or misconfiguration cannot exhaust file descriptors.
const MAX_CONCURRENT_CONNECTIONS: usize = 1024;

struct RelayInner {
    relay_port: u16,
    resolver: Arc<dyn FlowResolver>,
    proxy: Proxy,
    observer: Arc<dyn RelayObserver>,
    conn_limit: Arc<tokio::sync::Semaphore>,
    /// Cancellation for the accept loop *and* every in-flight splice.
    ///
    /// `watch` rather than `Notify`: a task that starts after `stop()` must still
    /// see the cancellation, which `Notify` would have consumed. Every consumer
    /// waits with `wait_for(|stopped| *stopped)` rather than `changed()` — `changed()`
    /// only reports *future* transitions, so a connection accepted a moment before
    /// `stop()` subscribed and would then never observe it (the task holds the
    /// `Arc<RelayInner>`, so the sender is never dropped either, and the splice would
    /// outlive the session).
    shutdown: tokio::sync::watch::Sender<bool>,
}

/// Handle to the running relay listeners (one per address family on Linux).
pub struct Relay {
    port: u16,
    local: SocketAddr,
    resolver: Arc<dyn FlowResolver>,
    inner: Arc<RelayInner>,
    tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
    stopped: std::sync::atomic::AtomicBool,
    /// Whether an IPv6 listener came up. The Linux interceptor only attaches
    /// `connect6` when it did: attaching it against a listener that failed to bind
    /// would redirect every IPv6 `connect()` to a closed port, i.e. turn "IPv6 is
    /// not proxied" into "IPv6 is broken".
    has_v6: bool,
}

impl Relay {
    /// Bind one listener and start accepting.
    pub fn start(
        bind: SocketAddr,
        resolver: Arc<dyn FlowResolver>,
        proxy: Proxy,
        observer: Arc<dyn RelayObserver>,
    ) -> std::io::Result<Self> {
        Self::start_on(&[bind.ip()], bind.port(), resolver, proxy, observer)
    }

    /// Bind every address in `hosts` on one shared port and start accepting on all
    /// of them.
    ///
    /// More than one listener is needed on Linux: `connect4` sends IPv4 sockets to
    /// `127.0.0.1` and `connect6` sends IPv6 sockets to `::1`. Rewriting an IPv6
    /// socket to the v4-mapped `::ffff:127.0.0.1` instead does *not* work for a
    /// socket created with `IPV6_V6ONLY`, and `user_family` is read-only in the
    /// connect hook, so a separate v6 loopback listener is the only portable
    /// answer.
    ///
    /// The port is picked by the kernel on the first bind (`port == 0`) and reused
    /// for the rest. A host that cannot be bound is reported and skipped; only a
    /// failure to bind *anything* is an error.
    ///
    /// When a later host fails with `EADDRINUSE` the whole set is retried on a fresh
    /// kernel-chosen port a few times before giving up on that host: a port can be
    /// taken on one family while free on the other, which would otherwise silently
    /// reduce the relay to a single family every time it happens.
    pub fn start_on(
        hosts: &[IpAddr],
        port: u16,
        resolver: Arc<dyn FlowResolver>,
        proxy: Proxy,
        observer: Arc<dyn RelayObserver>,
    ) -> std::io::Result<Self> {
        /// How many kernel-chosen ports to try before accepting a family gap.
        const PORT_ATTEMPTS: u32 = 5;

        let mut listeners: Vec<TcpListener> = Vec::with_capacity(hosts.len());
        let mut last_error: Option<std::io::Error> = None;
        for _ in 0..PORT_ATTEMPTS {
            listeners = Vec::with_capacity(hosts.len());
            let mut chosen = port;
            last_error = None;
            let mut collision = false;
            for host in hosts {
                match bind_listener(SocketAddr::new(*host, chosen)) {
                    Ok(listener) => {
                        let bound = listener.local_addr()?.port();
                        if let Some(first) = listeners.first() {
                            // Every listener must share one port: the kernel side
                            // rewrites to a single port number for both families.
                            let shared: u16 = first.local_addr()?.port();
                            if bound != shared {
                                drop(listener);
                                collision = true;
                                last_error = Some(std::io::Error::new(
                                    std::io::ErrorKind::AddrInUse,
                                    "the relay could not be bound on one shared port for all \
                                     address families",
                                ));
                                break;
                            }
                        }
                        chosen = bound;
                        listeners.push(listener);
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::AddrInUse && port == 0 => {
                        // The port the first family got is taken for this one. Retry
                        // the whole set on another kernel-chosen port instead of
                        // dropping a family.
                        collision = true;
                        last_error = Some(err);
                        break;
                    }
                    Err(err) => {
                        if listeners.is_empty() {
                            // Nothing bound at all: a real failure, not a family gap.
                            return Err(err);
                        }
                        // Reported once at the end, with the port that was actually
                        // used: logging here would repeat the same line on every
                        // retry attempt.
                        last_error = Some(err);
                    }
                }
            }
            if !collision {
                break;
            }
            // Do not burn an attempt on a fixed port the caller asked for.
            if port != 0 {
                return Err(last_error.unwrap_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::AddrInUse,
                        "the relay port is already in use",
                    )
                }));
            }
        }
        if listeners.is_empty() {
            return Err(last_error.unwrap_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::AddrNotAvailable,
                    "the relay could not bind any listening address",
                )
            }));
        }
        let local = listeners[0].local_addr()?;
        let port = local.port();
        let bound: Vec<IpAddr> = listeners
            .iter()
            .filter_map(|listener| listener.local_addr().ok())
            .map(|addr| addr.ip())
            .collect();
        // A host that ran out of attempts is silently absent from `listeners`, which
        // would leave a family looking proxied while every connection on it fails.
        // Say so here rather than relying on the caller to notice.
        for host in hosts {
            if !bound.contains(host) {
                // `last_error` is the last bind failure, which is the useful part:
                // `[::1]` failing with `EADDRNOTAVAIL` means IPv6 is disabled and no
                // number of retries will help, while a collision is just bad luck.
                let detail = match &last_error {
                    Some(err) => format!(", last error: {err}"),
                    None => String::new(),
                };
                observer.log(format!(
                    "per-process relay: could not bind [{host}]:{port}{detail}; {} connections \
                     will not be proxied",
                    if host.is_ipv6() { "IPv6" } else { "IPv4" }
                ));
            }
        }
        let has_v6 = listeners.iter().any(|listener| {
            listener
                .local_addr()
                .map(|addr| addr.is_ipv6())
                .unwrap_or(false)
        });

        let (shutdown, _) = tokio::sync::watch::channel(false);
        let inner = Arc::new(RelayInner {
            relay_port: port,
            resolver: resolver.clone(),
            proxy,
            observer,
            conn_limit: Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_CONNECTIONS)),
            shutdown,
        });
        let tasks: Vec<_> = listeners
            .into_iter()
            .map(|listener| tokio::spawn(accept_loop(listener, inner.clone())))
            .collect();
        Ok(Self {
            port,
            local,
            resolver,
            inner,
            tasks: Mutex::new(tasks),
            stopped: std::sync::atomic::AtomicBool::new(false),
            has_v6,
        })
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// Whether an IPv6 listener is actually accepting.
    ///
    /// The Linux interceptor attaches `connect6` only when this is true; attaching
    /// it without a listener would make every IPv6 connection fail instead of
    /// leaving it unproxied.
    pub fn has_v6(&self) -> bool {
        self.has_v6
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }

    pub fn resolver(&self) -> &Arc<dyn FlowResolver> {
        &self.resolver
    }

    /// Stop accepting and cancel in-flight splices.
    ///
    /// Idempotent, and safe to call from `Drop`: the manager's start-up task can
    /// be aborted at any await point, and without this the listener and the
    /// accepted sockets would outlive the session.
    pub fn stop(&self) {
        if self.stopped.swap(true, Ordering::AcqRel) {
            return;
        }
        let _ = self.inner.shutdown.send(true);
        let tasks = std::mem::take(&mut *self.tasks.lock().unwrap_or_else(|e| e.into_inner()));
        for task in tasks {
            task.abort();
        }
        self.resolver.clear();
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.stop();
    }
}

fn bind_listener(bind: SocketAddr) -> std::io::Result<TcpListener> {
    use socket2::{Domain, Protocol, Socket, Type};
    let socket = Socket::new(Domain::for_address(bind), Type::STREAM, Some(Protocol::TCP))?;
    set_listener_ownership(&socket)?;
    socket.bind(&bind.into())?;
    socket.listen(512)?;
    socket.set_nonblocking(true)?;
    TcpListener::from_std(socket.into())
}

/// Make sure nobody else can bind the relay's port, and that a restart can rebind it.
///
/// The relay port is how a reflected connection finds its way back: the app's SYN is
/// rewritten to `<local ip>:<relay port>` and re-injected as inbound, so whatever
/// listens on that port receives traffic the app meant for a remote server. Two
/// different hazards, hence two different options:
///
/// - **Unix: `SO_REUSEADDR`.** Without it a restart can fail while old sockets sit in
///   `TIME_WAIT`. It also lets another local process bind the same port, but it cannot
///   *steal* it — a later bind of the exact same address is refused while ours is live.
/// - **Windows: `SO_EXCLUSIVEADDRUSE`.** Merely not setting `SO_REUSEADDR` is not
///   enough there: any other process can set `SO_REUSEADDR` itself and bind the more
///   specific `192.168.x.y:<port>` while we hold `0.0.0.0:<port>` — and the specific
///   address is exactly the destination of every reflected packet, so that process
///   would receive every proxied connection. `SO_EXCLUSIVEADDRUSE` is the only way to
///   refuse that. Safe here because the relay always binds port 0 (the kernel picks a
///   fresh port each session), so there is no `TIME_WAIT` rebind to preserve.
#[cfg(unix)]
fn set_listener_ownership(socket: &socket2::Socket) -> std::io::Result<()> {
    socket.set_reuse_address(true)
}

#[cfg(windows)]
fn set_listener_ownership(socket: &socket2::Socket) -> std::io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    use windows::Win32::Networking::WinSock::{
        setsockopt, SOCKET, SOL_SOCKET, SO_EXCLUSIVEADDRUSE,
    };
    let enable: u32 = 1;
    // `setsockopt` takes a byte slice; passing the `u32` through raw parts keeps the
    // expected `int` width the Winsock documentation specifies.
    let value = unsafe {
        std::slice::from_raw_parts(
            (&enable as *const u32).cast::<u8>(),
            std::mem::size_of::<u32>(),
        )
    };
    let result = unsafe {
        setsockopt(
            SOCKET(socket.as_raw_socket() as usize),
            SOL_SOCKET,
            SO_EXCLUSIVEADDRUSE,
            Some(value),
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// Resolves once the relay has been stopped.
///
/// `watch::Receiver::wait_for` returns a `Result<Ref<'_, bool>, _>`: the `Ref` borrows
/// the receiver, which is neither `Send` nor allowed to cross an `await`, and the
/// `select!` arms here are inside tasks that must stay `Send`. Wrapping the wait in an
/// async block and discarding the outcome keeps the arm `Send` and makes cancellation
/// observation unconditional.
async fn shutdown_stopped(shutdown: &mut tokio::sync::watch::Receiver<bool>) {
    let _ = shutdown.wait_for(|stopped| *stopped).await;
}

async fn accept_loop(listener: TcpListener, inner: Arc<RelayInner>) {
    let mut shutdown = inner.shutdown.subscribe();
    let mut last_limit_log: Option<Instant> = None;
    loop {
        tokio::select! {
            biased;
            _ = shutdown_stopped(&mut shutdown) => break,
            accepted = listener.accept() => match accepted {
                Ok((stream, peer)) => {
                    match inner.conn_limit.clone().try_acquire_owned() {
                        Ok(permit) => {
                            tokio::spawn(handle_client(stream, peer, inner.clone(), permit));
                        }
                        Err(_) => {
                            if let Ok(local) = stream.local_addr() {
                                let key = NatKey::from_accepted(local, peer);
                                if let Some(entry) = inner.resolver.accept(key, local, peer) {
                                    entry.mark_closed();
                                    inner.resolver.finish(&entry);
                                }
                            }
                            let should_log = last_limit_log
                                .is_none_or(|t| t.elapsed() >= Duration::from_secs(5));
                            if should_log {
                                last_limit_log = Some(Instant::now());
                                inner.observer.log(format!(
                                    "per-process relay: rejected connection from {peer} \
                                     (at {MAX_CONCURRENT_CONNECTIONS} concurrent connection limit)"
                                ));
                            }
                            reset_on_close(&stream);
                            drop(stream);
                        }
                    }
                }
                Err(err) => {
                    inner
                        .observer
                        .log(format!("per-process relay: accept failed: {err}"));
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }
    }
}

pub(crate) fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 => v4,
    }
}

fn is_self_or_proxy_target(
    target: &Target,
    relay_port: u16,
    local_ip: IpAddr,
    proxy_addr: Option<SocketAddr>,
) -> bool {
    let canon_target = canonical_ip(target.ip);
    let canon_local = canonical_ip(local_ip);
    let host_trimmed = target
        .host
        .as_deref()
        .map(|h| h.trim().trim_end_matches('.'))
        .map(|h| {
            h.strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .unwrap_or(h)
        });
    let host_ip = host_trimmed.and_then(|h| h.parse::<IpAddr>().ok().map(canonical_ip));
    let host_is_local = host_trimmed.is_some_and(|h| {
        h.eq_ignore_ascii_case("localhost")
            || (h.len() > ".localhost".len()
                && h[h.len() - ".localhost".len()..].eq_ignore_ascii_case(".localhost"))
    }) || host_ip
        .is_some_and(|ip| ip == canon_local || ip.is_loopback() || ip.is_unspecified());
    if target.port == relay_port
        && (host_is_local
            || canon_target == canon_local
            || canon_target.is_loopback()
            || canon_target.is_unspecified())
    {
        return true;
    }
    if let Some(p) = proxy_addr {
        let canon_proxy = canonical_ip(p.ip());
        if target.port == p.port()
            && (host_is_local
                || host_ip == Some(canon_proxy)
                || canon_target == canon_proxy
                || (canon_proxy.is_unspecified()
                    && (canon_target == canon_local
                        || canon_target.is_loopback()
                        || canon_target.is_unspecified()))
                || (canon_proxy.is_loopback()
                    && (canon_target.is_loopback() || canon_target.is_unspecified())))
        {
            return true;
        }
    }
    false
}

async fn handle_client(
    client: TcpStream,
    peer: SocketAddr,
    inner: Arc<RelayInner>,
    _permit: tokio::sync::OwnedSemaphorePermit,
) {
    let mut shutdown = inner.shutdown.subscribe();
    let local = match client.local_addr() {
        Ok(local) => local,
        Err(_) => return,
    };
    let key = NatKey::from_accepted(local, peer);
    let Some(entry) = inner.resolver.accept(key, local, peer) else {
        // Not a flow we redirected: something on the machine reached our port, or
        // the platform lost the mapping. Refusing loudly is better than proxying
        // an unknown connection to an unknown destination.
        inner.observer.flow_refused(local, peer);
        reset_on_close(&client);
        drop(client);
        return;
    };

    let _ = client.set_nodelay(true);

    if is_self_or_proxy_target(
        &entry.target,
        inner.relay_port,
        local.ip(),
        inner.proxy.addr,
    ) {
        inner.observer.log(format!(
            "per-process relay: refused self-loop connection to {}",
            entry.target
        ));
        entry.mark_closed();
        reset_on_close(&client);
        inner.resolver.finish(&entry);
        return;
    }

    if entry.route == Route::Proxy {
        inner.observer.flow_opened(&entry);
    }

    let upstream = tokio::select! {
        biased;
        _ = shutdown_stopped(&mut shutdown) => {
            entry.mark_closed();
            if entry.route == Route::Proxy {
                inner.observer.flow_closed(&entry, 0, 0);
            }
            inner.resolver.finish(&entry);
            return;
        }
        upstream = connect_upstream(&inner.proxy, &entry) => upstream,
    };
    let upstream = match upstream {
        Ok(upstream) => upstream,
        Err(err) => {
            if entry.route == Route::Proxy {
                inner.observer.flow_failed(&entry, &err);
            } else {
                inner.observer.log(format!(
                    "per-process relay: direct connection to {} failed: {err}",
                    entry.target
                ));
            }
            entry.mark_closed();
            // Close with RST so the application fails immediately instead of
            // waiting for its own connect timeout.
            reset_on_close(&client);
            inner.resolver.finish(&entry);
            return;
        }
    };
    let _ = upstream.set_nodelay(true);

    let (up, down) = tokio::select! {
        biased;
        _ = shutdown_stopped(&mut shutdown) => {
            entry.mark_closed();
            if entry.route == Route::Proxy {
                inner.observer.flow_closed(&entry, 0, 0);
            }
            inner.resolver.finish(&entry);
            return;
        }
        bytes = splice(client, upstream) => match bytes {
            Ok(bytes) => bytes,
            Err(err) => {
                // A splice error is almost always the peer closing, and a RDP or
                // browser session closes connections constantly. Only report the
                // ones that say something went wrong; a reset or a half-closed
                // pipe is normal traffic and would flood the user-visible log.
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::ConnectionAborted
                        | std::io::ErrorKind::BrokenPipe
                        | std::io::ErrorKind::UnexpectedEof
                ) {
                    log::debug!("per-process relay: {} ended with {err}", entry.target);
                } else {
                    inner
                        .observer
                        .log(format!("per-process relay: {}: {err}", entry.target));
                }
                (0, 0)
            }
        },
    };
    entry.mark_closed();
    if entry.route == Route::Proxy {
        inner.observer.flow_closed(&entry, up, down);
    }
    inner.resolver.finish(&entry);
}

async fn connect_upstream(proxy: &Proxy, entry: &NatEntry) -> Result<TcpStream, SocksError> {
    match entry.route {
        Route::Proxy => socks5::connect(proxy, &entry.target).await,
        Route::Direct => {
            let addr = crate::backend::proxy::perproc::socks5::socket_addr(
                canonical_ip(entry.target.ip),
                entry.target.port,
            );
            match tokio::time::timeout(DIRECT_CONNECT_TIMEOUT, TcpStream::connect(addr)).await {
                Ok(stream) => Ok(stream?),
                Err(_) => Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    format!("direct connection timed out after {DIRECT_CONNECT_TIMEOUT:?}"),
                )
                .into()),
            }
        }
    }
}

fn reset_on_close(stream: &TcpStream) {
    let _ = socket2::SockRef::from(stream).set_linger(Some(Duration::ZERO));
}

fn enable_keepalive(stream: &TcpStream, ka: &socket2::TcpKeepalive) {
    let sock = socket2::SockRef::from(stream);
    let _ = sock.set_keepalive(true);
    let _ = sock.set_tcp_keepalive(ka);
}

async fn splice(mut client: TcpStream, mut upstream: TcpStream) -> std::io::Result<(u64, u64)> {
    // Enable TCP keepalive so silently dropped half-closed peers are eventually
    // reaped instead of holding the task and NAT entry open indefinitely.
    let ka = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(60))
        .with_interval(Duration::from_secs(10));
    enable_keepalive(&client, &ka);
    enable_keepalive(&upstream, &ka);
    match tokio::io::copy_bidirectional(&mut client, &mut upstream).await {
        Ok((up, down)) => Ok((up, down)),
        Err(err) => {
            if matches!(
                err.kind(),
                std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
            ) {
                reset_on_close(&client);
                reset_on_close(&upstream);
            }
            Err(err)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::sync::atomic::AtomicUsize;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[derive(Default)]
    struct Recorder {
        opened: AtomicUsize,
        failed: AtomicUsize,
        closed: AtomicUsize,
        refused: AtomicUsize,
        logs: Mutex<Vec<String>>,
    }

    impl RelayObserver for Recorder {
        fn flow_opened(&self, _entry: &NatEntry) {
            self.opened.fetch_add(1, Ordering::Relaxed);
        }
        fn flow_failed(&self, _entry: &NatEntry, _error: &SocksError) {
            self.failed.fetch_add(1, Ordering::Relaxed);
        }
        fn flow_closed(&self, _entry: &NatEntry, _up: u64, _down: u64) {
            self.closed.fetch_add(1, Ordering::Relaxed);
        }
        fn flow_refused(&self, _local: SocketAddr, _peer: SocketAddr) {
            self.refused.fetch_add(1, Ordering::Relaxed);
        }
        fn log(&self, message: String) {
            self.logs.lock().unwrap().push(message);
        }
    }

    #[test]
    fn nat_key_is_derived_from_both_sides() {
        let local: SocketAddr = "192.168.1.10:34010".parse().unwrap();
        let peer: SocketAddr = "10.1.2.3:50000".parse().unwrap();
        let key = NatKey::from_accepted(local, peer);
        assert_eq!(key.local, "192.168.1.10".parse::<IpAddr>().unwrap());
        assert_eq!(key.remote, "10.1.2.3".parse::<IpAddr>().unwrap());
        assert_eq!(key.client_port, 50000);
    }

    fn entry(key: NatKey, port: u16, process: &str, route: Route) -> Arc<NatEntry> {
        Arc::new(NatEntry::new(
            key,
            Target::new("10.1.2.3".parse().unwrap(), port),
            route,
            Some(process.to_string()),
        ))
    }

    #[test]
    fn a_new_flow_replaces_a_stale_entry_for_the_same_key() {
        let table = NatTable::new();
        let key = NatKey::new(
            "127.0.0.1".parse().unwrap(),
            "10.0.0.1".parse().unwrap(),
            4000,
        );
        let first = entry(key, 3389, "a.exe", Route::Proxy);
        table.insert(first.clone());
        let second = entry(key, 443, "b.exe", Route::Proxy);
        table.insert(second.clone());
        assert!(
            first.is_closed(),
            "the superseded flow must be marked closed"
        );
        let stored = table.get(&key).expect("entry");
        assert_eq!(stored.target.port, 443);
        assert_eq!(table.len(), 1);
    }

    #[test]
    fn sweep_keeps_fresh_pending_entries() {
        let table = NatTable::new();
        let key = NatKey::new(
            "127.0.0.1".parse().unwrap(),
            "10.0.0.1".parse().unwrap(),
            4000,
        );
        table.insert(entry(key, 3389, "a.exe", Route::Proxy));
        assert_eq!(table.sweep(), 0);
        assert_eq!(table.len(), 1);
    }

    #[test]
    fn take_for_accept_is_single_use() {
        let table = NatTable::new();
        let key = NatKey::new(
            "127.0.0.1".parse().unwrap(),
            "10.0.0.1".parse().unwrap(),
            4000,
        );
        table.insert(entry(key, 3389, "a.exe", Route::Proxy));
        let taken = table.take_for_accept(&key).expect("matchable");
        assert!(taken.is_accepted());
        assert!(table.take_for_accept(&key).is_none());
        table.remove(&key);
        assert!(table.is_empty());
    }

    #[test]
    fn a_retransmitted_syn_does_not_replace_an_accepted_flow() {
        let table = NatTable::new();
        let key = NatKey::new(
            "127.0.0.1".parse().unwrap(),
            "10.0.0.1".parse().unwrap(),
            4000,
        );
        let original = entry(key, 3389, "mstsc.exe", Route::Proxy);
        assert_eq!(
            table.insert_if_absent(original.clone()),
            InsertOutcome::Installed
        );
        let accepted = table.take_for_accept(&key).expect("matchable");
        assert!(accepted.is_accepted());

        // The deferred thread finally resolves the same SYN and tries to install the
        // flow again. Replacing the accepted entry would drop the live connection's
        // mapping and the next packet would fall through to a direct send.
        let duplicate = entry(key, 3389, "mstsc.exe", Route::Proxy);
        assert_eq!(
            table.insert_if_absent(duplicate.clone()),
            InsertOutcome::AlreadyTracked
        );
        assert!(!duplicate.is_accepted(), "the duplicate must stay unused");
        let stored = table.get(&key).expect("entry");
        assert!(
            Arc::ptr_eq(&stored, &accepted),
            "the live entry must survive"
        );
        assert!(stored.is_accepted());
    }

    #[test]
    fn a_different_destination_on_a_reused_port_replaces_the_flow() {
        let table = NatTable::new();
        let key = NatKey::new(
            "127.0.0.1".parse().unwrap(),
            "10.0.0.1".parse().unwrap(),
            4000,
        );
        let first = entry(key, 3389, "mstsc.exe", Route::Proxy);
        assert_eq!(
            table.insert_if_absent(first.clone()),
            InsertOutcome::Installed
        );
        let accepted = table.take_for_accept(&key).expect("matchable");

        // Windows reuses ephemeral ports quickly; the new connection happens to pick
        // the same source port for a different server. The old entry has to go, or the
        // new flow would be reflected to the previous destination.
        let second = entry(key, 443, "chrome.exe", Route::Proxy);
        assert_eq!(
            table.insert_if_absent(second.clone()),
            InsertOutcome::Installed
        );
        assert!(accepted.is_closed(), "the superseded flow must be closed");
        let stored = table.get(&key).expect("entry");
        assert!(Arc::ptr_eq(&stored, &second));
        assert_eq!(stored.target.port, 443);
    }

    #[test]
    fn a_closed_entry_is_always_replaceable() {
        let table = NatTable::new();
        let key = NatKey::new(
            "127.0.0.1".parse().unwrap(),
            "10.0.0.1".parse().unwrap(),
            4000,
        );
        let first = entry(key, 3389, "mstsc.exe", Route::Proxy);
        first.mark_closed();
        table.insert(first);
        // Same destination as the closed entry: still replaceable, because the earlier
        // connection is gone and this SYN is a new one.
        let second = entry(key, 3389, "mstsc.exe", Route::Proxy);
        assert_eq!(
            table.insert_if_absent(second.clone()),
            InsertOutcome::Installed
        );
        assert!(Arc::ptr_eq(&table.get(&key).expect("entry"), &second));
    }

    #[test]
    fn target_describe_prefers_the_host_name() {
        let target = Target::new("10.1.2.3".parse().unwrap(), 3389).with_host("rdp.example.com");
        assert_eq!(target.describe(), "rdp.example.com (10.1.2.3:3389)");
        assert_eq!(
            Target::new("10.1.2.3".parse().unwrap(), 3389).describe(),
            "10.1.2.3:3389"
        );
    }

    /// A scripted SOCKS5 server that accepts one CONNECT and then echoes bytes.
    async fn socks_server_ok() -> (SocketAddr, tokio::task::JoinHandle<()>) {
        // Bind through tokio rather than `TcpListener::from_std`: registering a
        // blocking socket with the reactor panics unless tokio is built with
        // `--cfg tokio_allow_from_blocking_fd`. The listener is created inside
        // the task so the runtime is already current.
        let (tx, rx) = tokio::sync::oneshot::channel();
        let handle = tokio::spawn(async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            tx.send(listener.local_addr().unwrap()).unwrap();
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut head = [0u8; 2];
            socket.read_exact(&mut head).await.unwrap();
            let mut methods = vec![0u8; head[1] as usize];
            socket.read_exact(&mut methods).await.unwrap();
            socket.write_all(&[0x05, 0x00]).await.unwrap();
            let mut verb = [0u8; 4];
            socket.read_exact(&mut verb).await.unwrap();
            let mut rest = [0u8; 6];
            socket.read_exact(&mut rest).await.unwrap();
            socket
                .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                .await
                .unwrap();
            let mut body = [0u8; 4];
            let n = socket.read(&mut body).await.unwrap();
            socket.write_all(&body[..n]).await.unwrap();
            let mut sink = [0u8; 16];
            while let Ok(n) = socket.read(&mut sink).await {
                if n == 0 {
                    break;
                }
            }
        });
        (rx.await.expect("server address"), handle)
    }

    /// Connect to the relay from a known local port, as the interceptor does.
    async fn connect_from(local_port: u16, relay_port: u16) -> TcpStream {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket
            .bind(SocketAddr::new("127.0.0.1".parse().unwrap(), local_port))
            .unwrap();
        socket
            .connect(SocketAddr::new("127.0.0.1".parse().unwrap(), relay_port))
            .await
            .unwrap()
    }

    async fn free_port() -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        listener.local_addr().unwrap().port()
    }

    #[tokio::test]
    async fn relay_splices_a_selected_process_through_socks5() {
        let (socks_addr, socks_task) = socks_server_ok().await;
        let nat = Arc::new(NatTable::new());
        let resolver = Arc::new(TableResolver::new(nat.clone()));
        let recorder = Arc::new(Recorder::default());
        let relay = Relay::start(
            "127.0.0.1:0".parse().unwrap(),
            resolver,
            Proxy::new(socks_addr),
            recorder.clone(),
        )
        .unwrap();

        let app_port = free_port().await;
        let key = NatKey::new(
            "127.0.0.1".parse().unwrap(),
            "127.0.0.1".parse().unwrap(),
            app_port,
        );
        nat.insert(entry(key, 3389, "xfreerdp", Route::Proxy));

        let mut client = connect_from(app_port, relay.port()).await;
        client.write_all(b"ping").await.unwrap();
        let mut echo = [0u8; 4];
        client.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"ping");
        drop(client);

        assert_eq!(recorder.opened.load(Ordering::Relaxed), 1);
        assert_eq!(recorder.failed.load(Ordering::Relaxed), 0);
        relay.stop();
        let _ = socks_task.await;
    }

    #[tokio::test]
    async fn relay_dials_directly_for_an_unselected_process() {
        // The original destination is a real listener; Route::Direct must reach
        // it without touching the SOCKS proxy (which points nowhere).
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin.local_addr().unwrap();
        let origin_task = tokio::spawn(async move {
            let (mut socket, _) = origin.accept().await.unwrap();
            let mut body = [0u8; 5];
            socket.read_exact(&mut body).await.unwrap();
            socket.write_all(b"world").await.unwrap();
        });

        let nat = Arc::new(NatTable::new());
        let resolver = Arc::new(TableResolver::new(nat.clone()));
        let recorder = Arc::new(Recorder::default());
        let relay = Relay::start(
            "127.0.0.1:0".parse().unwrap(),
            resolver,
            Proxy::new("127.0.0.1:1".parse().unwrap()),
            recorder.clone(),
        )
        .unwrap();

        let app_port = free_port().await;
        let key = NatKey::new(
            "127.0.0.1".parse().unwrap(),
            "127.0.0.1".parse().unwrap(),
            app_port,
        );
        nat.insert(Arc::new(NatEntry::new(
            key,
            Target::new(origin_addr.ip(), origin_addr.port()),
            Route::Direct,
            Some("bash".into()),
        )));

        let mut client = connect_from(app_port, relay.port()).await;
        client.write_all(b"hello").await.unwrap();
        let mut reply = [0u8; 5];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"world");
        // A direct flow is not reported as proxied.
        assert_eq!(recorder.opened.load(Ordering::Relaxed), 0);
        relay.stop();
        let _ = origin_task.await;
    }

    #[tokio::test]
    async fn both_loopback_families_share_one_relay_port() {
        // Linux redirects IPv4 sockets to 127.0.0.1 and IPv6 sockets to ::1, so the
        // relay has to listen on both with the *same* port (the eBPF side stores one
        // port in RELAY_PORT). Bind both, then connect over each family and check
        // that both connections reach the resolver.
        let nat = Arc::new(NatTable::new());
        let resolver = Arc::new(TableResolver::new(nat.clone()));
        let recorder = Arc::new(Recorder::default());
        let relay = Relay::start_on(
            &[
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V6(Ipv6Addr::LOCALHOST),
            ],
            0,
            resolver,
            Proxy::new("127.0.0.1:1".parse().unwrap()),
            recorder.clone(),
        )
        .unwrap();
        let port = relay.port();

        // No NAT entries: both connections must be refused, which is what proves the
        // v6 listener exists at all (a missing listener would fail to connect).
        for target in [
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), port),
        ] {
            let mut client = match TcpStream::connect(target).await {
                Ok(client) => client,
                // An IPv6-disabled kernel is a valid configuration; skip that half.
                Err(_) if target.is_ipv6() => continue,
                Err(err) => panic!("cannot reach the relay on {target}: {err}"),
            };
            let mut sink = [0u8; 4];
            assert!(matches!(client.read(&mut sink).await, Ok(0) | Err(_)));
        }
        // Some kernels/containers have no IPv6; only insist on "at least the IPv4 one
        // was refused" in that case.
        assert!(recorder.refused.load(Ordering::Relaxed) >= 1);
        relay.stop();
    }

    #[tokio::test]
    async fn relay_refuses_connections_without_a_redirect_entry() {
        let nat = Arc::new(NatTable::new());
        let resolver = Arc::new(TableResolver::new(nat));
        let recorder = Arc::new(Recorder::default());
        let relay = Relay::start(
            "127.0.0.1:0".parse().unwrap(),
            resolver,
            Proxy::new("127.0.0.1:1".parse().unwrap()),
            recorder.clone(),
        )
        .unwrap();
        let mut client = TcpStream::connect(("127.0.0.1", relay.port()))
            .await
            .unwrap();
        let mut sink = [0u8; 4];
        let result = client.read(&mut sink).await;
        assert!(matches!(result, Ok(0) | Err(_)));
        assert_eq!(recorder.refused.load(Ordering::Relaxed), 1);
        relay.stop();
    }

    #[tokio::test]
    async fn socks_failure_is_reported_and_rst_is_sent() {
        let nat = Arc::new(NatTable::new());
        let resolver = Arc::new(TableResolver::new(nat.clone()));
        let recorder = Arc::new(Recorder::default());
        let relay = Relay::start(
            "127.0.0.1:0".parse().unwrap(),
            resolver,
            Proxy::new("127.0.0.1:1".parse().unwrap()),
            recorder.clone(),
        )
        .unwrap();

        let app_port = free_port().await;
        let key = NatKey::new(
            "127.0.0.1".parse().unwrap(),
            "127.0.0.1".parse().unwrap(),
            app_port,
        );
        // Insert before connecting: the accept loop runs concurrently, so a client
        // that connects first can be accepted (and refused) before the entry exists.
        nat.insert(entry(key, 3389, "xfreerdp", Route::Proxy));
        let mut client = connect_from(app_port, relay.port()).await;

        let mut sink = [0u8; 8];
        let result = client.read(&mut sink).await;
        assert!(matches!(result, Ok(0) | Err(_)), "app must see the failure");
        assert_eq!(recorder.failed.load(Ordering::Relaxed), 1);
        relay.stop();
    }

    #[test]
    fn self_or_proxy_target_canonicalizes_v4_mapped_and_wildcards() {
        let local_v4: IpAddr = "192.168.1.10".parse().unwrap();
        let proxy_loopback = Some("127.0.0.1:1080".parse().unwrap());
        let proxy_wildcard = Some("0.0.0.0:1080".parse().unwrap());
        let check = |ip: &str, port: u16, proxy: Option<SocketAddr>| {
            let target = Target::new(ip.parse().unwrap(), port);
            is_self_or_proxy_target(&target, 40000, local_v4, proxy)
        };

        // IPv4-mapped IPv6 loopback and unspecified targeting relay port.
        assert!(check("::ffff:127.0.0.1", 40000, proxy_loopback));
        assert!(check("::ffff:0.0.0.0", 40000, proxy_loopback));

        // Non-loopback local_ip targeting relay port (plain IPv4 and IPv4-mapped IPv6).
        assert!(check("192.168.1.10", 40000, proxy_loopback));
        assert!(check("::ffff:192.168.1.10", 40000, proxy_loopback));
        assert!(!check("10.1.2.3", 40000, proxy_loopback));

        // Wildcard proxy_addr (0.0.0.0:1080) rejects loopback/mapped-loopback on port 1080,
        // while allowing unrelated remote hosts on port 1080.
        assert!(check("127.0.0.1", 1080, proxy_wildcard));
        assert!(check("::ffff:127.0.0.1", 1080, proxy_wildcard));
        assert!(!check("10.1.2.3", 1080, proxy_wildcard));
    }
    #[test]
    fn nat_table_enforces_capacity_cap() {
        let table = NatTable::new();
        for i in 0..MAX_NAT_ENTRIES {
            let key = NatKey::new(
                "127.0.0.1".parse().unwrap(),
                "10.0.0.1".parse().unwrap(),
                (i + 1) as u16,
            );
            let e = entry(key, 3389, "mstsc.exe", Route::Proxy);
            if i == 0 {
                e.mark_closed();
            }
            table.insert(e);
        }
        assert_eq!(table.len(), MAX_NAT_ENTRIES);
        let closed_key = NatKey::new("127.0.0.1".parse().unwrap(), "10.0.0.1".parse().unwrap(), 1);

        let extra_key = NatKey::new(
            "127.0.0.1".parse().unwrap(),
            "10.0.0.2".parse().unwrap(),
            60000,
        );
        table.insert(entry(extra_key, 443, "mstsc.exe", Route::Proxy));
        // A full table evicts a batch rather than a single entry, so one insert
        // frees headroom for the next 63 SYNs instead of rescanning all
        // `MAX_NAT_ENTRIES` entries under the write lock on every packet.
        assert!(table.len() < MAX_NAT_ENTRIES);
        assert!(table.get(&extra_key).is_some());
        // The only closed entry is evicted first: it is the earliest-closed one
        // and closed flows are the ones whose trailing packets matter least.
        assert!(table.get(&closed_key).is_none());
    }

    #[test]
    fn syn_seq_matching_tells_a_retransmission_from_a_recycled_port() {
        // A client that RSTs and immediately reconnects reuses the same 4-tuple
        // with a different initial sequence number. Reflecting the new SYN as if
        // it were a retransmission would leave the fresh connection waiting on a
        // relay accept that can never happen, so the sequence number is the only
        // signal that separates the two cases.
        let key = NatKey::from_accepted(
            "192.168.1.10:34010".parse().unwrap(),
            "10.1.2.3:50000".parse().unwrap(),
        );
        let tracked = NatEntry::new(
            key,
            Target::new("10.1.2.3".parse().unwrap(), 443),
            Route::Proxy,
            Some("chrome.exe".to_string()),
        )
        .with_syn_seq(1000);
        assert!(
            tracked.matches_syn_seq(1000),
            "same seq is a retransmission"
        );
        assert!(
            !tracked.matches_syn_seq(2000),
            "new seq is a new connection"
        );

        // Entries created without a recorded sequence (UDP flows, tests) fall
        // back to the old behaviour rather than rejecting every packet.
        let untracked = entry(key, 443, "chrome.exe", Route::Proxy);
        assert!(untracked.matches_syn_seq(0));
        assert!(untracked.matches_syn_seq(12345));
    }

    #[test]
    fn expired_pending_entries_are_not_treated_as_live() {
        let key = NatKey::from_accepted(
            "192.168.1.10:34010".parse().unwrap(),
            "10.1.2.3:50000".parse().unwrap(),
        );
        // Fresh entry: not expired, so a retransmitted SYN keeps it alive.
        let pending = entry(key, 443, "chrome.exe", Route::Proxy);
        assert!(!pending.is_expired_pending());
        assert!(!pending.is_accepted());
        assert!(!pending.is_closed());

        // Age it past the pending timeout. `created` is a plain field in this
        // module, so a test can rewind it instead of sleeping for the timeout.
        let mut aged = NatEntry::new(
            key,
            Target::new("10.1.2.3".parse().unwrap(), 443),
            Route::Proxy,
            None,
        );
        aged.created = Instant::now() - (PENDING_TIMEOUT + Duration::from_secs(1));
        assert!(aged.is_expired_pending());

        // An accepted flow is never "expired pending" — its lifetime is the
        // relay's business, not the SYN-tracking heuristic's.
        aged.mark_accepted();
        assert!(!aged.is_expired_pending());
    }
}
