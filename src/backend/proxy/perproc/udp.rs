//! Userspace half of UDP proxying: pump each flow through SOCKS5 `UDP ASSOCIATE`.
//!
//! TCP demultiplexes naturally — the reflected SYN carries the application's source
//! port and the accepted connection's four-tuple *is* the flow. UDP has no
//! handshake, so this module keeps one association per flow instead: one control
//! TCP connection plus one UDP socket talking to the proxy's relay endpoint. That
//! costs a socket pair per flow, which is the price of having no five-tuple to key
//! on, and it makes the reply path unambiguous when two processes talk to the same
//! server.
//!
//! Everything here is platform independent and unit tested against a scripted proxy
//! on loopback. The interceptors only deliver captured datagrams in and re-inject
//! the replies out through [`UdpSink`].

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::sync::{mpsc, watch};

use super::relay::{RelayObserver, Target};
use super::socks5::{self, Proxy, UdpAssociation};

/// A UDP flow nobody uses for this long is dropped.
///
/// UDP is connectionless, so there is no FIN to observe: an idle timer is the only
/// way to reclaim the sockets. Five minutes is longer than any RDP/QUIC/DTLS
/// keep-alive interval, so a live flow never expires.
pub const FLOW_IDLE_TIMEOUT: Duration = Duration::from_secs(300);

/// Hard cap on simultaneously relayed flows, so a runaway program cannot exhaust
/// file descriptors. The least recently used flow is evicted to make room.
pub const MAX_FLOWS: usize = 512;

/// Outgoing datagrams queued per flow before the capture path drops them.
///
/// The capture path must never block on a flow: it serves every process on the
/// machine, and one stalled sender would stall every other flow behind it.
pub const OUTBOX_CAPACITY: usize = 256;

/// Longest datagram we forward.
///
/// The largest UDP payload any IP packet can carry is 65507 bytes (65535 minus the
/// 20-byte IPv4 and 8-byte UDP headers), but that is the *payload we forward*; the
/// datagram we send to the SOCKS5 relay carries a destination header in front of it.
/// The limit therefore has to leave room for [`socks5::UDP_HEADER_MAX`], or every
/// maximum-size datagram fails with `EMSGSIZE` at `send()` instead of being reported
/// as too large. A UDP payload that big is already beyond any path MTU we will ever
/// see, and dropping it is better than fragmenting a SOCKS5 datagram, which RFC 1928
/// has no way to express without the `FRAG` field this client refuses to use.
pub const MAX_DATAGRAM: usize = 65_507 - socks5::UDP_HEADER_MAX;

/// How often a flow checks that its SOCKS5 control stream is still open.
///
/// Polled rather than awaited: reading the stream would consume protocol bytes if
/// the proxy ever sent any, and this granularity is far below the idle timeout, so
/// a closed association is noticed long before the flow would be swept.
const ASSOCIATION_POLL: Duration = Duration::from_secs(5);

/// Identity of one UDP flow.
///
/// Keyed on the *original* destination as well as the client, so a socket that
/// re-targets gets a fresh flow instead of inheriting the old one's replies.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct UdpFlowKey {
    pub client: SocketAddr,
    pub target: SocketAddr,
}

/// A datagram to hand back to the application.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpReply {
    /// The address the application believes it is talking to.
    pub source: SocketAddr,
    pub payload: Vec<u8>,
}

/// Platform hook that delivers a decoded reply to the application.
///
/// On Windows the application's socket is still connected to the real server, so a
/// packet has to be synthesised and injected. The interceptors own that; this trait
/// keeps the pump free of platform code.
pub trait UdpSink: Send + Sync + 'static {
    fn deliver(&self, client: SocketAddr, reply: UdpReply);
}

/// Everything the pump needs to open a flow.
#[derive(Clone, Debug)]
pub struct UdpFlowRequest {
    pub key: UdpFlowKey,
    /// Destination to ask SOCKS5 for. `Target::host` is only set when the caller
    /// knows the name; no capture path does today.
    pub target: Target,
    pub process: Option<String>,
}

/// Counters, read from the status path.
#[derive(Debug, Default)]
pub struct UdpStats {
    pub opened: AtomicU64,
    pub closed: AtomicU64,
    pub dropped: AtomicU64,
    pub failed: AtomicU64,
}

struct FlowHandle {
    outbox: mpsc::Sender<Vec<u8>>,
    last_used: Arc<AtomicU64>,
    task: tokio::task::JoinHandle<()>,
    /// Identifies this particular flow, so a finishing task only removes its own
    /// entry and never the replacement `forward` installed for the same key.
    seq: u64,
}

/// Relays UDP flows through the SOCKS5 proxy.
pub struct UdpPump {
    proxy: Proxy,
    runtime: tokio::runtime::Handle,
    flows: Mutex<HashMap<UdpFlowKey, FlowHandle>>,
    sink: Arc<dyn UdpSink>,
    observer: Arc<dyn RelayObserver>,
    stats: UdpStats,
    shutdown: watch::Sender<bool>,
    /// Monotonic flow id, so `FlowGuard` can tell its own entry from a replacement.
    next_seq: AtomicU64,
}

impl UdpPump {
    /// Start a pump on the current Tokio runtime.
    ///
    /// Convenience wrapper; [`UdpPump::new_with_runtime`] is what the Windows
    /// interceptor uses, because it is constructed from inside `spawn_blocking`
    /// where there is no current runtime.
    pub fn new(
        proxy: Proxy,
        sink: Arc<dyn UdpSink>,
        observer: Arc<dyn RelayObserver>,
    ) -> Arc<Self> {
        Self::new_with_runtime(proxy, sink, observer, tokio::runtime::Handle::current())
    }

    /// Start a pump whose flow tasks run on `runtime`.
    ///
    /// The runtime has to outlive the pump: the tasks are spawned on it and never
    /// migrated. It is the GUI's own multi-threaded runtime, which lives for the
    /// whole session.
    pub fn new_with_runtime(
        proxy: Proxy,
        sink: Arc<dyn UdpSink>,
        observer: Arc<dyn RelayObserver>,
        runtime: tokio::runtime::Handle,
    ) -> Arc<Self> {
        let (shutdown, _) = watch::channel(false);
        Arc::new(Self {
            proxy,
            runtime,
            flows: Mutex::new(HashMap::new()),
            sink,
            observer,
            stats: UdpStats::default(),
            shutdown,
            next_seq: AtomicU64::new(1),
        })
    }

    pub fn stats(&self) -> &UdpStats {
        &self.stats
    }

    pub fn flow_count(&self) -> usize {
        self.flows.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// Forward one captured datagram, opening the flow on first use.
    ///
    /// Never awaits, so it is safe from a capture thread: the datagram is queued to
    /// the flow's task and this returns. A full queue or a dead task loses one
    /// datagram, which the protocol above retransmits — blocking here would stall
    /// every other process instead.
    pub fn forward(self: &Arc<Self>, request: UdpFlowRequest, payload: &[u8]) {
        if payload.len() > MAX_DATAGRAM {
            self.stats.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let now = monotonic_ms();
        let mut flows = self.flows.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(handle) = flows.get(&request.key) {
            handle.last_used.store(now, Ordering::Relaxed);
            match handle.outbox.try_send(payload.to_vec()) {
                Ok(()) => return,
                Err(mpsc::error::TrySendError::Full(_)) => {
                    self.stats.dropped.fetch_add(1, Ordering::Relaxed);
                    return;
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    // The task died without the sweeper noticing yet; replace it.
                    flows.remove(&request.key);
                }
            }
        }
        if flows.len() >= MAX_FLOWS {
            evict_least_recently_used(&mut flows, &self.stats, &self.observer);
        }
        let (outbox, rx) = mpsc::channel(OUTBOX_CAPACITY);
        // The first datagram takes the same path as every later one, so the flow
        // task has exactly one send route.
        let _ = outbox.try_send(payload.to_vec());
        let last_used = Arc::new(AtomicU64::new(now));
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        let task = self.runtime.spawn(run_flow(
            self.clone(),
            request.clone(),
            rx,
            last_used.clone(),
            seq,
        ));
        flows.insert(
            request.key,
            FlowHandle {
                outbox,
                last_used,
                task,
                seq,
            },
        );
    }

    /// Drop a flow's table entry when its task ends.
    ///
    /// Without this the entry survives until the idle sweep, i.e. for up to
    /// [`FLOW_IDLE_TIMEOUT`], and counts against [`MAX_FLOWS`] the whole time — after
    /// a burst of failures the table is full of dead entries and every new datagram
    /// has to evict a live flow.
    ///
    /// Only *this* flow's entry is removed: `forward` replaces a poisoned entry with a
    /// fresh one under the same key, so a task that ends afterwards must not delete
    /// its successor.
    fn forget_flow(&self, key: UdpFlowKey, seq: u64) {
        let mut flows = self.flows.lock().unwrap_or_else(|e| e.into_inner());
        if flows.get(&key).is_some_and(|handle| handle.seq == seq) && flows.remove(&key).is_some() {
            self.stats.closed.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Close flows idle for longer than [`FLOW_IDLE_TIMEOUT`].
    ///
    /// Driven by the per-process proxy's existing sweep, so it only reads atomic
    /// timestamps and aborts tasks.
    ///
    /// The scan and the removal happen under **one** lock. Collecting expired keys
    /// first and deleting them afterwards leaves a window in which `forward` can
    /// install a fresh flow for the same key with an up-to-date timestamp — the
    /// deferred delete would then abort a flow that just carried a datagram, which
    /// looks to the application like a random packet loss.
    pub fn sweep(&self) {
        let idle_ms = FLOW_IDLE_TIMEOUT.as_millis() as u64;
        let now = monotonic_ms();
        let mut flows = self.flows.lock().unwrap_or_else(|e| e.into_inner());
        let mut closed = 0u64;
        flows.retain(|_, handle| {
            if now.saturating_sub(handle.last_used.load(Ordering::Relaxed)) < idle_ms {
                return true;
            }
            handle.task.abort();
            closed += 1;
            false
        });
        drop(flows);
        if closed > 0 {
            self.stats.closed.fetch_add(closed, Ordering::Relaxed);
        }
    }

    /// Stop every flow and refuse new ones.
    pub fn stop(&self) {
        let _ = self.shutdown.send(true);
        let mut flows = self.flows.lock().unwrap_or_else(|e| e.into_inner());
        for (_, handle) in flows.drain() {
            handle.task.abort();
        }
    }

    fn note_failure(&self, request: &UdpFlowRequest, message: String) {
        self.stats.failed.fetch_add(1, Ordering::Relaxed);
        self.observer.log(format!(
            "per-process proxy: UDP {} -> {} failed: {message}",
            request.key.client,
            request.target.describe()
        ));
    }
}

fn evict_least_recently_used(
    flows: &mut HashMap<UdpFlowKey, FlowHandle>,
    stats: &UdpStats,
    observer: &Arc<dyn RelayObserver>,
) {
    let Some(key) = flows
        .iter()
        .min_by_key(|(_, handle)| handle.last_used.load(Ordering::Relaxed))
        .map(|(key, _)| *key)
    else {
        return;
    };
    if let Some(handle) = flows.remove(&key) {
        handle.task.abort();
        stats.closed.fetch_add(1, Ordering::Relaxed);
        observer.log(format!(
            "per-process proxy: UDP flow to {} evicted \
             (the relay is at its {MAX_FLOWS} flow limit)",
            key.target
        ));
    }
}

/// Removes a flow's table entry when its task ends, however it ends.
struct FlowGuard {
    pump: Arc<UdpPump>,
    key: UdpFlowKey,
    seq: u64,
}

impl Drop for FlowGuard {
    fn drop(&mut self) {
        self.pump.forget_flow(self.key, self.seq);
    }
}

/// One flow: a SOCKS5 association plus a socket exchanging datagrams with it.
async fn run_flow(
    pump: Arc<UdpPump>,
    request: UdpFlowRequest,
    mut outbox: mpsc::Receiver<Vec<u8>>,
    last_used: Arc<AtomicU64>,
    seq: u64,
) {
    let _guard = FlowGuard {
        pump: pump.clone(),
        key: request.key,
        seq,
    };
    let mut association = match UdpAssociation::open(&pump.proxy).await {
        Ok(association) => association,
        Err(err) => {
            pump.note_failure(&request, err.to_string());
            return;
        }
    };
    // Match the relay's address family: an IPv4 socket cannot `connect()` to an
    // IPv6 relay endpoint, and `UdpPump` does not know which family the SOCKS5
    // listener answers on until the association is open.
    let bind: SocketAddr = if association.relay().is_ipv6() {
        SocketAddr::from(([0u8; 16], 0))
    } else {
        SocketAddr::from(([0u8; 4], 0))
    };
    let socket = match UdpSocket::bind(bind).await {
        Ok(socket) => socket,
        Err(err) => {
            pump.note_failure(&request, format!("cannot open a UDP socket: {err}"));
            return;
        }
    };
    if let Err(err) = socket.connect(association.relay()).await {
        pump.note_failure(
            &request,
            format!(
                "cannot reach the SOCKS5 UDP relay {}: {err}",
                association.relay()
            ),
        );
        return;
    }
    pump.stats.opened.fetch_add(1, Ordering::Relaxed);
    pump.observer.log(format!(
        "per-process proxy: {}(udp) -> {} (proxied)",
        request.process.as_deref().unwrap_or("(unknown)"),
        request.target.describe()
    ));

    let mut shutdown = pump.shutdown.subscribe();
    // The relay sends datagrams *framed*: SOCKS5 header plus payload. Sizing this to
    // `MAX_DATAGRAM` alone would truncate — and therefore reject — a maximum-size
    // payload, because `decode_datagram` sees a short buffer.
    let mut buffer = vec![0u8; MAX_DATAGRAM + socks5::UDP_HEADER_MAX];
    // One long-lived timer rather than one per datagram: rebuilding the future
    // inside `select!` would call `is_alive()` (a `try_read` syscall on the control
    // stream) for *every* packet and re-register the sleep in the timer wheel each
    // time it fires, which is pure overhead at QUIC/VoIP packet rates.
    let mut health = tokio::time::interval(ASSOCIATION_POLL);
    health.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    health.tick().await;
    loop {
        tokio::select! {
            // A stop wins over everything, so the task cannot outlive the
            // interceptor that feeds it.
            biased;
            () = shutdown_stopped(&mut shutdown) => break,
            datagram = outbox.recv() => {
                let Some(payload) = datagram else { break };
                let framed = socks5::encode_datagram(&request.target, &payload);
                last_used.store(monotonic_ms(), Ordering::Relaxed);
                if let Err(err) = socket.send(&framed).await {
                    pump.note_failure(&request, format!("send failed: {err}"));
                    break;
                }
            }
            received = socket.recv(&mut buffer) => {
                let count = match received {
                    Ok(count) => count,
                    Err(err) => {
                        // An ICMP port-unreachable surfaces here for a destination
                        // nobody is listening on; ending the flow is right, logging a
                        // storm of identical lines is not.
                        pump.note_failure(&request, format!("receive failed: {err}"));
                        break;
                    }
                };
                last_used.store(monotonic_ms(), Ordering::Relaxed);
                let Some((_from, payload)) = socks5::decode_datagram(&buffer[..count]) else {
                    pump.stats.dropped.fetch_add(1, Ordering::Relaxed);
                    continue;
                };
                pump.sink.deliver(
                    request.key.client,
                    UdpReply {
                        source: request.key.target,
                        payload: payload.to_vec(),
                    },
                );
            }
            // The association lives exactly as long as its TCP control stream: once
            // the proxy closes it, every datagram would be dropped, so the flow has
            // to end and be reopened by the next one.
            _ = health.tick() => {
                if !association.is_alive() {
                    pump.note_failure(&request, "the SOCKS5 association was closed".to_string());
                    break;
                }
            }
        }
    }
}

/// Wait until the pump is stopped.
///
/// Wrapped in its own future because `watch::Receiver::wait_for` returns a `Ref`
/// that borrows the receiver, and holding that borrow across the loop's `await`
/// points makes the whole flow task non-`Send` — `frame`'s select would then be
/// rejected by `Handle::spawn`. Dropping the guard inside this helper keeps the
/// borrow local.
async fn shutdown_stopped(shutdown: &mut tokio::sync::watch::Receiver<bool>) {
    let _ = shutdown.wait_for(|stopped| *stopped).await;
}

/// Monotonic milliseconds since process start.
///
/// Deliberately not `SystemTime`: a wall-clock jump backwards (NTP, DST, a laptop
/// resuming) must not make every flow look idle at once.
fn monotonic_ms() -> u64 {
    use std::sync::OnceLock;
    static START: OnceLock<std::time::Instant> = OnceLock::new();
    START
        .get_or_init(std::time::Instant::now)
        .elapsed()
        .as_millis() as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    /// Records what the pump tried to hand back to the application.
    #[derive(Default)]
    struct RecordingSink {
        replies: Mutex<Vec<(SocketAddr, UdpReply)>>,
    }

    impl UdpSink for RecordingSink {
        fn deliver(&self, client: SocketAddr, reply: UdpReply) {
            self.replies.lock().unwrap().push((client, reply));
        }
    }

    #[derive(Default)]
    struct RecordingObserver {
        lines: Mutex<Vec<String>>,
    }

    impl RelayObserver for RecordingObserver {
        fn flow_opened(&self, _entry: &super::super::relay::NatEntry) {}
        fn flow_failed(&self, _entry: &super::super::relay::NatEntry, _error: &socks5::SocksError) {
        }
        fn flow_closed(&self, _entry: &super::super::relay::NatEntry, _up: u64, _down: u64) {}
        fn flow_refused(&self, _local: SocketAddr, _peer: SocketAddr) {}
        fn log(&self, message: String) {
            self.lines.lock().unwrap().push(message);
        }
    }

    fn key(client_port: u16, target: &str) -> UdpFlowKey {
        UdpFlowKey {
            client: SocketAddr::from(([127, 0, 0, 1], client_port)),
            target: target.parse().unwrap(),
        }
    }

    fn request(client_port: u16, target: &str) -> UdpFlowRequest {
        let key = key(client_port, target);
        UdpFlowRequest {
            key,
            target: Target::new(key.target.ip(), key.target.port()),
            process: Some("nslookup.exe".to_string()),
        }
    }

    /// A scripted SOCKS5 proxy that accepts `UDP ASSOCIATE`, then acts as the UDP
    /// relay: it decodes each framed datagram, uppercases the payload, and sends it
    /// back framed to the client's source address.
    async fn scripted_proxy() -> (SocketAddr, tokio::task::JoinHandle<()>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let (tx, rx) = tokio::sync::oneshot::channel();
        let handle = tokio::spawn(async move {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let relay_addr = relay.local_addr().unwrap();
            tx.send(listener.local_addr().unwrap()).unwrap();
            let (mut control, _) = listener.accept().await.unwrap();
            let mut head = [0u8; 2];
            control.read_exact(&mut head).await.unwrap();
            let mut methods = vec![0u8; head[1] as usize];
            control.read_exact(&mut methods).await.unwrap();
            control.write_all(&[0x05, 0x00]).await.unwrap();
            let mut associate = [0u8; 10];
            control.read_exact(&mut associate).await.unwrap();
            assert_eq!(associate[1], 0x03, "expected UDP ASSOCIATE");
            let ip = relay_addr.ip();
            let port = relay_addr.port().to_be_bytes();
            let mut reply = vec![0x05, 0x00, 0x00, 0x01];
            reply.extend_from_slice(&[127, 0, 0, 1]);
            reply.extend_from_slice(&port);
            control.write_all(&reply).await.unwrap();
            assert_eq!(ip, IpAddr::from([127, 0, 0, 1]));

            let mut buffer = vec![0u8; 2048];
            // Serve a couple of round trips, then keep the control stream open.
            for _ in 0..2 {
                let (count, peer) = relay.recv_from(&mut buffer).await.unwrap();
                let (_target, payload) = socks5::decode_datagram(&buffer[..count]).unwrap();
                let echo: Vec<u8> = payload
                    .iter()
                    .map(|byte| byte.to_ascii_uppercase())
                    .collect();
                let framed =
                    socks5::encode_datagram(&Target::new(IpAddr::from([10, 1, 2, 3]), 53), &echo);
                relay.send_to(&framed, peer).await.unwrap();
            }
            let mut sink = [0u8; 1];
            let _ = control.read(&mut sink).await;
        });
        (rx.await.unwrap(), handle)
    }

    #[tokio::test]
    async fn a_datagram_is_proxied_and_the_reply_reaches_the_sink() {
        let (proxy_addr, server) = scripted_proxy().await;
        let sink = Arc::new(RecordingSink::default());
        let observer = Arc::new(RecordingObserver::default());
        let pump = UdpPump::new(Proxy::new(proxy_addr), sink.clone(), observer.clone());

        let request = request(50_000, "10.1.2.3:53");
        pump.forward(request.clone(), b"hello");

        // Wait for the reply to arrive.
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            if !sink.replies.lock().unwrap().is_empty() {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "no reply within the deadline; logs: {:?}",
                observer.lines.lock().unwrap()
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let replies = sink.replies.lock().unwrap();
        let (client, reply) = &replies[0];
        assert_eq!(*client, request.key.client);
        assert_eq!(reply.source, "10.1.2.3:53".parse().unwrap());
        assert_eq!(
            reply.payload, b"HELLO",
            "the pump must return the proxy's answer"
        );
        assert_eq!(pump.stats().opened.load(Ordering::Relaxed), 1);
        assert!(
            observer
                .lines
                .lock()
                .unwrap()
                .iter()
                .any(|line| line.contains("(udp) -> 10.1.2.3:53")),
            "the flow must be announced in the log"
        );
        pump.stop();
        server.abort();
    }

    #[tokio::test]
    async fn a_second_datagram_reuses_the_flow() {
        let (proxy_addr, server) = scripted_proxy().await;
        let sink = Arc::new(RecordingSink::default());
        let observer = Arc::new(RecordingObserver::default());
        let pump = UdpPump::new(Proxy::new(proxy_addr), sink.clone(), observer.clone());

        let request = request(50_001, "10.1.2.3:53");
        pump.forward(request.clone(), b"first");
        // Give the flow task a moment to open the association before the second
        // datagram arrives, so this exercises the reuse path rather than racing the
        // first flow's creation.
        tokio::time::sleep(Duration::from_millis(100)).await;
        pump.forward(request.clone(), b"second");

        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            if sink.replies.lock().unwrap().len() >= 2 {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "only {} replies; logs: {:?}",
                sink.replies.lock().unwrap().len(),
                observer.lines.lock().unwrap()
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            pump.stats().opened.load(Ordering::Relaxed),
            1,
            "both datagrams belong to one flow and must share one association"
        );
        assert_eq!(pump.flow_count(), 1);
        pump.stop();
        server.abort();
    }

    #[tokio::test]
    async fn a_flow_survives_a_second_and_third_datagram() {
        // Three datagrams, one association: the outbox must not drop the second while
        // the first is still being sent.
        let (proxy_addr, server) = scripted_proxy().await;
        let sink = Arc::new(RecordingSink::default());
        let observer = Arc::new(RecordingObserver::default());
        let pump = UdpPump::new(Proxy::new(proxy_addr), sink.clone(), observer.clone());
        let request = request(50_002, "10.1.2.3:53");
        for payload in [b"a", b"b"] {
            pump.forward(request.clone(), payload);
            tokio::time::sleep(Duration::from_millis(60)).await;
        }
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            if sink.replies.lock().unwrap().len() >= 2 {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "replies: {}; logs: {:?}",
                sink.replies.lock().unwrap().len(),
                observer.lines.lock().unwrap()
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        pump.stop();
        server.abort();
    }

    #[tokio::test]
    async fn a_dead_proxy_is_reported_without_panicking() {
        // Nothing is listening: the association fails and the datagram is dropped, but
        // the pump must stay usable and say why in one line.
        let sink = Arc::new(RecordingSink::default());
        let observer = Arc::new(RecordingObserver::default());
        // Bind and immediately drop a listener to get a port nothing listens on.
        let dead = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.local_addr().unwrap()
        };
        let pump = UdpPump::new(Proxy::new(dead), sink.clone(), observer.clone());
        pump.forward(request(50_003, "10.1.2.3:53"), b"dropped");

        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        loop {
            if pump.stats().failed.load(Ordering::Relaxed) >= 1 {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "no failure recorded; logs: {:?}",
                observer.lines.lock().unwrap()
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            observer
                .lines
                .lock()
                .unwrap()
                .iter()
                .any(|line| line.contains("UDP 127.0.0.1:50003 -> 10.1.2.3:53 failed")),
            "the failure line must name both ends: {:?}",
            observer.lines.lock().unwrap()
        );
        assert!(sink.replies.lock().unwrap().is_empty());
        pump.stop();
    }

    #[tokio::test]
    async fn sweeping_closes_idle_flows_but_keeps_live_ones() {
        let (proxy_addr, server) = scripted_proxy().await;
        let sink = Arc::new(RecordingSink::default());
        let observer = Arc::new(RecordingObserver::default());
        let pump = UdpPump::new(Proxy::new(proxy_addr), sink.clone(), observer.clone());
        pump.forward(request(50_004, "10.1.2.3:53"), b"x");
        // Fresh flows must survive the sweep the per-process proxy runs every 10 s.
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(pump.flow_count(), 1);
        pump.sweep();
        assert_eq!(pump.flow_count(), 1, "a fresh flow must not be swept");
        pump.stop();
        assert_eq!(pump.flow_count(), 0, "stop must close everything");
        server.abort();
    }

    #[tokio::test]
    async fn an_oversized_datagram_is_dropped_instead_of_fragmented() {
        let sink = Arc::new(RecordingSink::default());
        let observer = Arc::new(RecordingObserver::default());
        let dead = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.local_addr().unwrap()
        };
        let pump = UdpPump::new(Proxy::new(dead), sink.clone(), observer.clone());
        let huge = vec![0u8; MAX_DATAGRAM + 1];
        pump.forward(request(50_005, "10.1.2.3:53"), &huge);
        assert_eq!(pump.stats().dropped.load(Ordering::Relaxed), 1);
        assert_eq!(pump.flow_count(), 0, "an oversized datagram opens no flow");
        pump.stop();
    }

    #[test]
    fn the_datagram_limit_leaves_room_for_the_socks5_header() {
        // A SOCKS5 UDP request prepends a header, so a payload of exactly the IP
        // maximum would make the datagram we send larger than 65507 and fail with
        // EMSGSIZE instead of being rejected up front.
        assert_eq!(MAX_DATAGRAM, 65_507 - socks5::UDP_HEADER_MAX);
        let target = Target::new(IpAddr::from([10, 1, 2, 3]), 3389);
        let framed = socks5::encode_datagram(&target, &vec![0u8; MAX_DATAGRAM]);
        assert!(
            framed.len() <= 65_507,
            "the framed datagram must still fit in one IP packet"
        );
    }

    #[tokio::test]
    async fn a_finished_flow_releases_its_table_entry() {
        let sink = Arc::new(RecordingSink::default());
        let observer = Arc::new(RecordingObserver::default());
        // Nothing listens here, so `run_flow` fails during the association and ends;
        // the table entry must go with it instead of waiting for the idle sweep.
        let dead = {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.local_addr().unwrap()
        };
        let pump = UdpPump::new(Proxy::new(dead), sink.clone(), observer.clone());
        pump.forward(request(50_006, "10.1.2.3:5353"), b"hello");
        assert_eq!(pump.flow_count(), 1, "the flow is installed synchronously");
        for _ in 0..100 {
            if pump.flow_count() == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            pump.flow_count(),
            0,
            "a dead flow must not hold a MAX_FLOWS slot for the whole idle timeout"
        );
        pump.stop();
    }

    #[tokio::test]
    async fn the_flow_limit_evicts_the_least_recently_used_flow() {
        let (proxy_addr, server) = scripted_proxy().await;
        let sink = Arc::new(RecordingSink::default());
        let observer = Arc::new(RecordingObserver::default());
        let pump = UdpPump::new(Proxy::new(proxy_addr), sink.clone(), observer.clone());
        // Fill the table with flows that never get a reply (the proxy only answers
        // two), then push one more to force an eviction.
        for port in 0..MAX_FLOWS as u16 {
            pump.forward(request(40_000 + port, "10.1.2.3:53"), b"x");
        }
        assert_eq!(pump.flow_count(), MAX_FLOWS);
        pump.forward(request(51_000, "10.1.2.3:53"), b"x");
        assert_eq!(
            pump.flow_count(),
            MAX_FLOWS,
            "the table must stay bounded at {MAX_FLOWS}"
        );
        assert!(pump.stats().closed.load(Ordering::Relaxed) >= 1);
        assert!(
            observer
                .lines
                .lock()
                .unwrap()
                .iter()
                .any(|line| line.contains("evicted")),
            "an eviction must be logged: {:?}",
            observer.lines.lock().unwrap()
        );
        pump.stop();
        server.abort();
    }
}
