//! eBPF programs for per-process proxying on Linux.
//!
//! **TCP: five hooks, all attached to a cgroup.**
//!
//! * `cgroup/connect4` and `cgroup/connect6` — rewrite the `sockaddr` the
//!   application passed to `connect()` so the kernel connects to our loopback
//!   relay instead. `user_ip4` / `user_port` are writable (network byte order);
//!   `user_family` is not, so an IPv6 socket is redirected to `::1` and userspace
//!   binds a real `[::1]` listener next to the IPv4 one.
//! * `sockops` at `BPF_SOCK_OPS_TCP_CONNECT_CB` — fires *after* the ephemeral
//!   source port has been assigned and before the SYN is built. The connect
//!   hook cannot record the source port (it does not exist yet), so the original
//!   destination is stashed in `COOKIE_DST` under the socket cookie by the
//!   connect hook, and this hook moves it into `PORT_DST` keyed by the source
//!   port, together with the caller's `tgid`. Userspace reads `PORT_DST` when
//!   the relay accepts the connection.
//!
//! **UDP: five more hooks.** A datagram socket has no handshake, so the flow has to
//! be identified by its source port and the original destination has to survive as
//! long as the socket keeps sending:
//!
//! * `cgroup/connect4` also handles `SOCK_DGRAM`, but there the source port does
//!   not exist yet *and* never will unless we pick it: `inet_dgram_connect` runs
//!   the hook before `inet_autobind`. So it reserves a port out of
//!   `PORT_POOL_BASE..+PORT_POOL_COUNT` with `bpf_bind` and records
//!   `UDP_PORT_DST[port]`. A socket the application already bound reuses its port
//!   instead — `__inet_bind` refuses a second bind with `-EINVAL`.
//! * `cgroup/sendmsg4` — the path for unconnected `sendto` sockets, which never
//!   reach `connect4`. By now `inet_send_prepare` has autobound a port, so the key
//!   can be read from `bpf_sock.src_port` and no bind is needed (`bpf_bind` is only
//!   available to the connect hooks anyway).
//! * `cgroup/recvmsg4` and `cgroup/getpeername4` — restore the real source address
//!   so a QUIC stack validating the peer does not reject the reply.
//! * Port 53 stays direct: the SOCKS5 server would dial the resolver through the
//!   tunnel, and the VPN client refuses destinations outside its resource whitelist,
//!   so the association would be rejected and turn into a resolver timeout.
//!
//! Only processes in `PROXY_TGIDS` are redirected. Userspace fills that map from
//! the configured process list, so nothing outside the list is ever touched —
//! an unselected process keeps its sockets, its source ports and its
//! `getsockname()` results exactly as before. `SELF_TGIDS` is a hard exclusion
//! that wins over the allowlist, so a `*` process pattern can never redirect the
//! relay or the VPN client into itself.
//!
//! **Three scheduler tracepoints** keep the allowlist current without polling:
//! `sched_process_exec` streams the tgid of every newly executed thread group into
//! the `NEW_EVENTS` ring buffer, `sched_process_exit` drops an exited group
//! immediately, and `sched_process_fork` reports children that never `exec()`ed
//! (a shell spawning a binary it was already running). Userspace consumes the ring
//! buffer through `epoll` and decides whether a new pid belongs in `PROXY_TGIDS`
//! **before** it makes its first connection, so a process started mid-session is
//! proxied from its very first `connect()` rather than from the next periodic
//! `/proc` scan.
//!
//! The kernel side deliberately makes no policy decision about *which* process is
//! proxied — it only asks "is this tgid in the allowlist". Matching executable
//! names in BPF is not workable regardless of which helpers a given kernel exposes:
//! `comm` is truncated to 15 bytes, which breaks the wildcard patterns the UI
//! advertises, so the name → SOCKS5-or-direct decision stays in userspace where the
//! process list lives.

#![no_std]
#![no_main]

use aya_ebpf::{
    bindings::{bpf_sock_addr, sockaddr},
    helpers::generated as helpers,
    macros::{cgroup_sock_addr, map, sock_ops, tracepoint},
    maps::{Array, HashMap, RingBuf},
    programs::{SockAddrContext, SockOpsContext, TracePointContext},
    EbpfContext,
};

/// Original destination of a redirected connection, as recorded by the connect
/// hook. Layout is mirrored exactly in `src/backend/proxy/perproc/linux.rs`.
///
/// Addresses are stored in *canonical* (big-endian-meaning) form, so userspace
/// can hand them straight to `Ipv4Addr::from`/`Ipv6Addr::from` regardless of the
/// host's endianness.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct OrigDst {
    /// `bpf_ktime_get_ns()` at redirect time. Userspace expires entries for
    /// connections that never reached the relay (a failed `connect()` leaves the
    /// port behind with nobody to consume it).
    pub ts_ns: u64,
    /// IPv4 destination, canonical order. Valid when `family == AF_INET`.
    pub ip4: u32,
    /// Destination port, host byte order.
    pub port: u32,
    pub family: u32,
    /// Thread group of the caller, resolved to a name in userspace.
    pub tgid: u32,
    /// IPv6 destination, canonical order. Valid when `family == AF_INET6`.
    pub ip6: [u32; 4],
}

pub const AF_INET: u32 = 2;
pub const AF_INET6: u32 = 10;
/// `SOCK_STREAM`.
const SOCK_STREAM: u32 = 1;
/// `SOCK_DGRAM`, handled by its own branch in the connect hooks.
const SOCK_DGRAM: u32 = 2;
/// `IPPROTO_UDP`, the second opinion on a datagram socket's protocol field.
const IPPROTO_UDP: u32 = 17;
/// `IPPROTO_TCP`, used as a second opinion on the hook's `protocol` field.
const IPPROTO_TCP: u32 = 6;

/// `BPF_SOCK_OPS_TCP_CONNECT_CB` — right before an active connection is
/// initialised, i.e. after the source port exists.
const BPF_SOCK_OPS_TCP_CONNECT_CB: u32 = 3;

/// How many hard-excluded thread groups fit (the GUI itself, the VPN client).
const MAX_SELF_TGIDS: u32 = 8;

/// Socket cookie -> original destination, written by the connect hook.
#[map]
static COOKIE_DST: HashMap<u64, OrigDst> = HashMap::with_max_entries(16384, 0);

/// (address family, source port) -> original destination, written before the SYN
/// goes out. Userspace removes the entry when the relay accepts the connection.
///
/// The family is part of the key on purpose: an IPv4 and an IPv6 socket can hold
/// the same ephemeral port number at the same time, and keying on the port alone
/// would let one connection inherit the other's destination.
#[map]
static PORT_DST: HashMap<u64, OrigDst> = HashMap::with_max_entries(16384, 0);

/// Thread groups that may be redirected. Anything not listed is left alone.
///
/// Sized for the `*` pattern: a desktop with a few hundred processes plus a build
/// job (`make -j`, `cargo build`) can easily create a thousand thread groups at
/// once, and a process whose insert fails is silently *not* proxied — the worst
/// possible failure mode, because nothing reports it. Dead entries are removed by
/// the exit tracepoint and the userspace rescan, so the map does not accumulate
/// stale pids either.
#[map]
static PROXY_TGIDS: HashMap<u32, u8> = HashMap::with_max_entries(8192, 0);

/// Single-slot array holding the relay port.
#[map]
static RELAY_PORT: Array<u32> = Array::with_max_entries(1, 0);

/// Thread groups that must never be redirected, whatever the allowlist says.
///
/// Slot 0 is the GUI's own pid, slot 1 is the VPN client child process (rewritten
/// on every reconnect), slots 2.. are spares.
#[map]
static SELF_TGIDS: Array<u32> = Array::with_max_entries(MAX_SELF_TGIDS, 0);

/// Single-slot array holding the UDP relay port.
///
/// Kept apart from [`RELAY_PORT`]: the TCP relay is a userspace listener that
/// cannot serve datagrams, and a shared slot would let a failed UDP start-up
/// disable TCP proxying (or the reverse).
#[map]
static UDP_RELAY_PORT: Array<u32> = Array::with_max_entries(1, 0);

/// First port of the source-port pool handed to proxied datagram sockets.
///
/// A UDP flow cannot be identified by its source port the way TCP can: the
/// `sockops` callback that reports it is TCP-only, and `connect4` runs before the
/// kernel autobinds one. So the hook *chooses* the port itself with `bpf_bind`
/// (a non-zero `sin_port` makes the kernel reserve exactly that port and skip the
/// post-bind hook), which makes the port known at connect time and lets the flow
/// record its destination in [`UDP_PORT_DST`] under that port. Userspace picks a
/// range that is currently free and writes the base here; [`PORT_POOL_COUNT`] says
/// how many consecutive ports may be tried.
#[map]
static PORT_POOL_BASE: Array<u32> = Array::with_max_entries(1, 0);

/// How many ports starting at [`PORT_POOL_BASE`] the hook may try.
#[map]
static PORT_POOL_COUNT: Array<u32> = Array::with_max_entries(1, 0);

/// Source port -> original datagram destination, for proxied UDP sockets.
///
/// Separate from [`PORT_DST`] because the lifetime differs: the TCP entry is
/// single-use (the relay removes it on accept, so a reused source port can never
/// inherit a stale destination), while a UDP entry has to stay for as long as the
/// socket sends datagrams. A UDP flow's freshness is therefore bounded by a
/// timestamp plus the socket's own exclusive port ownership, not by consumption.
#[map]
static UDP_PORT_DST: HashMap<u64, OrigDst> = HashMap::with_max_entries(16384, 0);

/// tgid of every thread group that just called `execve()`, as a ring buffer.
///
/// A ring buffer rather than a hash map because userspace must be *woken* by the
/// event: an insert into a plain map is invisible until somebody polls it, which
/// would put this back on the 10-second sweep and defeat the whole point. The
/// consumer blocks in `epoll` on this map's fd and reacts in microseconds, so a
/// process that connects immediately after starting is already in the allowlist.
///
/// 64 KiB rather than 4 KiB: `BPF_MAP_TYPE_RINGBUF` requires `max_entries` to be a
/// power of two that is at least `PAGE_SIZE`, and arm64 kernels are routinely built
/// with 16 KiB or 64 KiB pages. A 4 KiB ring makes `BPF_MAP_CREATE` fail with
/// `EINVAL` on those kernels, which would take the whole eBPF object (and therefore
/// per-process proxying) down with it. 64 KiB is also large enough to absorb an exec
/// storm (~4,000 records) instead of dropping events that the sweep then has to
/// rediscover.
#[map]
static NEW_EVENTS: RingBuf = RingBuf::with_byte_size(64 * 1024, 0);

/// `127.0.0.1` in memory order.
const LOOPBACK_V4_BYTES: [u8; 4] = [127, 0, 0, 1];
/// `::1`, one word per four bytes, in the memory (network) order the kernel
/// expects in `user_ip6`.
///
/// The v4-mapped `::ffff:127.0.0.1` would be a tempting alternative (a plain IPv4
/// listener accepts it), but a socket created with `IPV6_V6ONLY` refuses to connect
/// to a v4-mapped destination with `ENETUNREACH`, and `user_family` is read-only in
/// this hook, so the family cannot be changed. Userspace therefore binds a real
/// `[::1]` listener alongside the IPv4 one.
const LOOPBACK_V6_WORDS: [u32; 4] = [0, 0, 0, u32::from_ne_bytes([0, 0, 0, 1])];

/// `127.0.0.1` in the numeric form [`read_port`]-style readers compare against.
///
/// The write side stores raw memory-order bytes and the read side goes through
/// `u32::from_be`, so the two are *not* the same number on a little-endian host
/// (`[127,0,0,1]` is `0x0100_007F` in memory but `0x7F00_0001` canonically).
/// Comparisons against a received `user_ip4` must use this constant, or every check
/// silently misses and the reply addresses are never restored.
const LOOPBACK_V4_CANONICAL: u32 = u32::from_be(u32::from_ne_bytes(LOOPBACK_V4_BYTES));

/// The `sockaddr` fields a connect hook needs, copied out of the context.
///
/// Reading them into locals first (instead of holding a `&bpf_sock_addr`) keeps the
/// rewrite below free of aliasing questions: the pointer the kernel hands us is the
/// same memory a later `(*ptr).user_ip4 = …` writes to, and a live shared reference
/// across that write would be undefined behaviour as far as Rust is concerned, while
/// the verifier does not care either way.
#[derive(Clone, Copy)]
struct Fields {
    type_: u32,
    protocol: u32,
    user_port: u32,
    /// Set by [`read_v4_fields`] only; `connect6` leaves it zero.
    user_ip4: u32,
    /// Set by [`read_v6_fields`] only; `connect4` leaves it zero.
    ip6: [u32; 4],
}

/// Read the fields a `BPF_CGROUP_INET4_CONNECT` program may touch.
///
/// The two families are split on purpose. `sock_addr_is_valid_access()`
/// (net/core/filter.c) rejects `user_ip6` from an IPv4 attach type and `user_ip4`
/// from an IPv6 one — a shared reader that loads both only works because LLVM drops
/// the unused loads, which would break the moment the field is used or the code is
/// built without optimisation. Keeping the accesses in separate functions makes the
/// verifier's rule structural instead of accidental.
#[inline(always)]
fn read_v4_fields(ptr: *mut bpf_sock_addr) -> Option<Fields> {
    if ptr.is_null() {
        return None;
    }
    Some(Fields {
        type_: unsafe { (*ptr).type_ },
        protocol: unsafe { (*ptr).protocol },
        user_port: unsafe { (*ptr).user_port },
        user_ip4: unsafe { (*ptr).user_ip4 },
        ip6: [0; 4],
    })
}

/// Read the fields a `BPF_CGROUP_INET6_CONNECT` program may touch (see
/// [`read_v4_fields`] for why the families are not merged).
#[inline(always)]
fn read_v6_fields(ptr: *mut bpf_sock_addr) -> Option<Fields> {
    if ptr.is_null() {
        return None;
    }
    Some(Fields {
        type_: unsafe { (*ptr).type_ },
        protocol: unsafe { (*ptr).protocol },
        user_port: unsafe { (*ptr).user_port },
        user_ip4: 0,
        ip6: unsafe { (*ptr).user_ip6 },
    })
}

#[inline(always)]
fn current_tgid() -> u32 {
    (unsafe { helpers::bpf_get_current_pid_tgid() } >> 32) as u32
}

/// A usable TCP relay port, or `None` while the kernel has not been told one.
///
/// A BPF `Array` is zero-filled at creation and `get(0)` therefore yields
/// `Some(&0)` before userspace publishes the port — *not* `None`. Returning that
/// zero would rewrite a connection to `127.0.0.1:0`, which silently black-holes it,
/// so every port getter filters zero (and anything that cannot be a port) here.
#[inline(always)]
fn relay_port() -> Option<u32> {
    RELAY_PORT.get(0).copied().filter(|port| usable_port(*port))
}

#[inline(always)]
fn udp_relay_port() -> Option<u32> {
    UDP_RELAY_PORT
        .get(0)
        .copied()
        .filter(|port| usable_port(*port))
}

#[inline(always)]
fn port_pool_base() -> Option<u32> {
    PORT_POOL_BASE
        .get(0)
        .copied()
        .filter(|port| usable_port(*port))
}

#[inline(always)]
fn port_pool_count() -> u32 {
    PORT_POOL_COUNT.get(0).copied().unwrap_or(0)
}

/// Whether a value read out of a port map can be used as a destination port.
#[inline(always)]
fn usable_port(port: u32) -> bool {
    port != 0 && port <= u32::from(u16::MAX)
}

/// The UDP relay port as a plain `u32`, or 0 when it is not published yet.
///
/// Used by the reply hooks, which compare it against the `user_port` of a received
/// packet. There the comparison is only a filter (the hook already returns 1 either
/// way), so a zero is harmless and saves the callers an `Option`.
#[inline(always)]
fn dst_relay_port() -> u32 {
    udp_relay_port().unwrap_or(0)
}

/// Hard exclusion: the GUI process and the VPN client it spawns.
#[inline(always)]
fn is_excluded(tgid: u32) -> bool {
    let mut index = 0;
    while index < MAX_SELF_TGIDS {
        match SELF_TGIDS.get(index) {
            Some(entry) => {
                let entry = *entry;
                if entry != 0 && entry == tgid {
                    return true;
                }
            }
            None => break,
        }
        index += 1;
    }
    false
}

#[inline(always)]
fn is_selected(tgid: u32) -> bool {
    unsafe { PROXY_TGIDS.get(&tgid) }.is_some()
}

#[inline(always)]
fn now_ns() -> u64 {
    unsafe { helpers::bpf_ktime_get_ns() }
}

/// The socket's source port, if the kernel has already assigned one.
///
/// Read through the context's `sk` pointer (`struct bpf_sock.src_port`, host byte
/// order). Zero means unbound, which is the normal state inside `connect4` and a
/// hard "not yet" everywhere else.
#[inline(always)]
fn socket_source_port(sock_addr: *mut bpf_sock_addr) -> Option<u16> {
    let sk = unsafe { (*sock_addr).__bindgen_anon_1.sk };
    if sk.is_null() {
        return None;
    }
    let port = u32::from(unsafe { (*sk).src_port } & 0xffff);
    if port == 0 {
        return None;
    }
    u16::try_from(port).ok()
}

/// True when an IPv4 socket is bound to a specific interface (`SO_BINDTODEVICE`)
/// or a non-loopback local IPv4 address. Redirecting such a socket to
/// `127.0.0.1` fails under strict `rp_filter` / `SO_BINDTODEVICE` or is dropped
/// by the userspace UDP relay's loopback check.
#[inline(always)]
fn has_non_loopback_bound_source_v4(sock_addr: *mut bpf_sock_addr) -> bool {
    let sk = unsafe { (*sock_addr).__bindgen_anon_1.sk };
    if sk.is_null() {
        return false;
    }
    if unsafe { (*sk).bound_dev_if } != 0 {
        return true;
    }
    let saddr = u32::from_be(unsafe { (*sk).src_ip4 });
    saddr != 0 && (saddr >> 24) != 127
}

/// IPv6 counterpart of [`has_non_loopback_bound_source_v4`].
#[inline(always)]
fn has_non_loopback_bound_source_v6(sock_addr: *mut bpf_sock_addr) -> bool {
    let sk = unsafe { (*sock_addr).__bindgen_anon_1.sk };
    if sk.is_null() {
        return false;
    }
    if unsafe { (*sk).bound_dev_if } != 0 {
        return true;
    }
    let s = unsafe { (*sk).src_ip6 };
    let is_zero = s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0;
    let is_loopback = s[0] == 0 && s[1] == 0 && s[2] == 0 && u32::from_be(s[3]) == 1;
    !is_zero && !is_loopback
}

#[inline(always)]
fn socket_cookie(sock_addr: *mut bpf_sock_addr) -> u64 {
    unsafe { helpers::bpf_get_socket_cookie(sock_addr.cast()) }
}

#[inline(always)]
fn read_port(user_port: u32) -> u32 {
    // The kernel converter copies `sin_port` (network order) into the low two
    // bytes of a `u32`; reading that as a host integer on a little-endian host
    // byte-swaps it, so `from_be` gives back the port number.
    u32::from(u16::from_be((user_port & 0xffff) as u16))
}

#[inline(always)]
fn write_port(port: u16) -> u32 {
    u32::from(u16::to_be(port))
}

/// Key of [`PORT_DST`]: the address family in the high half, the port in the low.
#[inline(always)]
fn port_key(family: u32, port: u32) -> u64 {
    ((family as u64) << 32) | (port as u64)
}

/// `struct sockaddr_in`, built by hand for `bpf_bind`.
///
/// `aya_ebpf::bindings` only exposes the generic 16-byte `sockaddr`, which has the
/// same size and layout as `sockaddr_in` (`sa_family` then `sa_data[14]`), so the
/// fields are laid out here and the pointer is cast at the call site.
#[repr(C)]
struct SockaddrIn {
    family: u16,
    port: u16,
    addr: u32,
    zero: [u8; 8],
}

/// Reserve `port` as this socket's source port.
///
/// Needed because a UDP flow cannot be identified by a source port the kernel
/// chose: `sockops` is TCP-only and `connect4` runs before `inet_autobind`. A
/// non-zero `sin_port` makes `__inet_bind` reserve exactly that port and set
/// `inet_sport`, so the port is known here and can key [`UDP_PORT_DST`].
/// `BIND_FROM_BPF` also skips the post-bind hook, so this cannot recurse.
#[inline(always)]
fn bind_source_port(sock_addr: *mut bpf_sock_addr, port: u16) -> bool {
    let mut addr = SockaddrIn {
        family: AF_INET as u16,
        port: u16::to_be(port),
        addr: 0,
        zero: [0; 8],
    };
    let ret = unsafe {
        helpers::bpf_bind(
            sock_addr,
            (&mut addr as *mut SockaddrIn).cast::<sockaddr>(),
            core::mem::size_of::<SockaddrIn>() as i32,
        )
    };
    ret == 0
}

/// How many ports one `connect4` may probe before giving up.
///
/// This bound is what makes the loop verifiable. `count` comes from a map, so to
/// the verifier it is an unknown 32-bit scalar: a `while offset < count` loop around
/// a helper call would be symbolically executed up to 65,535 times and blow the
/// 1M-instruction limit on kernels older than 5.17 (`bpf_loop` is unavailable before
/// that, and the stated floor here is 5.8), so `connect4` would simply refuse to
/// load. A compile-time constant keeps the unrolled body small.
///
/// 32 probes with a random start is plenty in practice: the pool holds 1000 ports
/// and only *connected* datagram sockets draw from it, so a collision streak that
/// long means the pool is effectively full.
const MAX_PORT_PROBES: u32 = 32;

/// Minimum age before a `recvmsg4` rewrites a flow's record.
///
/// The receive path runs once per inbound datagram, so an unconditional write would
/// take the map bucket lock per packet for a timestamp that only has to stay below
/// the userspace TTL (360 s).
const REFRESH_INTERVAL_NS: u64 = 5_000_000_000;

/// Try a random slice of the pool until the kernel accepts a port.
///
/// Returns the reserved port. Every failure is an ordinary "that port is in use"
/// (`EADDRINUSE`), so the loop simply moves on; running out means the pool is
/// exhausted and the socket stays direct.
///
/// The start is randomised so that N concurrent connects do not all begin at the
/// same offset and collide `N` times before finding distinct ports.
#[inline(always)]
fn reserve_pool_port(sock_addr: *mut bpf_sock_addr) -> Option<u16> {
    let base = port_pool_base()?;
    let count = port_pool_count();
    if count == 0 {
        return None;
    }
    // Only the low bits are used, so the modulo below stays cheap and exact.
    let start = (unsafe { helpers::bpf_get_prandom_u32() }) % count;
    let mut probe = 0u32;
    while probe < MAX_PORT_PROBES {
        if probe >= count {
            break;
        }
        let offset = start.wrapping_add(probe) % count;
        let port = base.wrapping_add(offset);
        if port != 0 && port <= u32::from(u16::MAX) {
            let port = port as u16;
            if bind_source_port(sock_addr, port) {
                return Some(port);
            }
        }
        probe += 1;
    }
    None
}

/// Proxy a datagram socket, or leave it direct.
///
/// Returns `true` when the destination was rewritten (the caller then returns
/// without falling through to the TCP path). Anything that cannot be done safely —
/// no UDP relay, no free pool port, no cookie — leaves the socket direct, which
/// costs one unproxied datagram but never a broken one.
fn redirect_udp(ptr: *mut bpf_sock_addr, fields: &Fields, destination: u32) -> bool {
    let Some(relay) = udp_relay_port() else {
        return false;
    };
    let destination_port = read_port(fields.user_port);
    // DNS stays direct, and the check runs *before* a port is reserved: the SOCKS5
    // server would dial the resolver through the tunnel, and zju-connect refuses
    // destinations outside the sangfor resource whitelist — a refused association
    // turns into a resolver timeout, which is worse than the local resolution the
    // README already documents. Returning early also avoids pinning a pool port for
    // a socket that will never use the relay.
    if destination_port == 53 {
        return false;
    }
    // A socket that is already bound has no port left to reserve: `__inet_bind`
    // returns `-EINVAL` as soon as `inet_num != 0`, so every probe would fail and
    // the socket would silently stay direct. Rust's `UdpSocket::bind` + `connect`,
    // Go's `DialUDP` and Chromium/quinn all bind before connecting, so this is the
    // common case, not an edge one — reuse the port the application already owns.
    let source_port = match socket_source_port(ptr) {
        Some(port) => port,
        None => {
            let Some(reserved) = reserve_pool_port(ptr) else {
                return false;
            };
            reserved
        }
    };
    let dst = OrigDst {
        ts_ns: now_ns(),
        ip4: destination,
        port: destination_port,
        family: AF_INET,
        tgid: current_tgid(),
        ip6: [0; 4],
    };
    if UDP_PORT_DST
        .insert(&port_key(AF_INET, u32::from(source_port)), &dst, 0)
        .is_err()
    {
        return false;
    }
    unsafe {
        (*ptr).user_ip4 = u32::from_ne_bytes(LOOPBACK_V4_BYTES);
        (*ptr).user_port = write_port(relay as u16);
    }
    true
}

#[inline(always)]
fn should_redirect(destination: u32) -> bool {
    let tgid = current_tgid();
    if is_excluded(tgid) || !is_selected(tgid) {
        return false;
    }
    // Loopback (the SOCKS listener and the relay), the whole 0/8 placeholder
    // block, broadcast and the whole reserved/experimental 240/4 block (which
    // contains the limited broadcast address) are not real TCP targets for us.
    // The `>> 24 == 0` test rather than `destination == 0` keeps this in lockstep
    // with `should_leave_v6_alone`, which already refuses all of `::ffff:0.0.0.0/8`:
    // both hooks must treat the same four v4 blocks the same way or a socket that
    // changed family would get different treatment.
    // Loopback (127/8), unspecified (0/8), and RFC 3927 link-local (169.254/16).
    if destination >> 24 == 127 || destination >> 24 == 0 || destination >> 16 == 0xa9fe {
        return false;
    }
    destination & 0xf000_0000 != 0xe000_0000 && destination & 0xf000_0000 != 0xf000_0000
}

/// IPv6 destinations that must keep their direct behaviour.
///
/// `canonical` is the address in reading order (word 0 = most significant 32 bits),
/// which is also how `Ipv6Addr` displays it, so the checks below read like the text
/// form of the address rather than a pile of masks. Everything here is either not
/// routable, not a real TCP peer, or already ours:
///
/// * `::` and `::1` — unspecified and loopback.
/// * `::ffff:127.0.0.0/8` — the IPv4 loopback range in mapped form (the relay and
///   the SOCKS listener).
/// * `::ffff:0.0.0.0`, `::ffff:224.0.0.0/4`, `::ffff:240.0.0.0/4` — the v4
///   unspecified placeholder, multicast and the reserved/broadcast block, all of
///   which `connect4` already refuses; a v4-mapped socket takes this hook instead.
/// * `fe80::/10` — link-local, where a redirect to loopback would break neighbour
///   discovery and device-local services.
/// * `ff00::/8` — IPv6 multicast.
///
/// A v6 target outside these ranges is a plain unicast address and gets proxied.
#[inline(always)]
fn should_leave_v6_alone(canonical: [u32; 4]) -> bool {
    let unspecified_v6 = canonical == [0, 0, 0, 0];
    let loopback_v6 = canonical == [0, 0, 0, 1];
    if unspecified_v6 || loopback_v6 {
        return true;
    }
    let v4_mapped = canonical[0] == 0 && canonical[1] == 0 && canonical[2] == 0x0000_ffff;
    if v4_mapped {
        let v4 = canonical[3];
        let first_octet = v4 >> 24;
        // 0/8 placeholder, 127/8 loopback, 169.254/16 link-local, 224/4 multicast, 240/4 reserved.
        if first_octet == 0 || first_octet == 127 || (v4 >> 16) == 0xa9fe {
            return true;
        }
        if v4 & 0xf000_0000 == 0xe000_0000 || v4 & 0xf000_0000 == 0xf000_0000 {
            return true;
        }
    }
    // fe80::/10 link-local, ff00::/8 multicast.
    if canonical[0] & 0xffc0_0000 == 0xfe80_0000 || canonical[0] & 0xff00_0000 == 0xff00_0000 {
        return true;
    }
    false
}

/// Is this a TCP socket?
///
/// `cgroup/connect4` and `cgroup/connect6` fire for **every** `connect()` in the
/// cgroup, including `SOCK_DGRAM` sockets. TCP and UDP take different paths
/// ([`redirect_udp`] versus the cookie/sockops handshake), so the transport has to be
/// distinguished before anything is recorded — the TCP path would stash a
/// `COOKIE_DST` entry that nothing ever consumes, because `sockops`
/// `BPF_SOCK_OPS_TCP_CONNECT_CB` never fires for a datagram socket.
#[inline(always)]
fn is_tcp(fields: &Fields) -> bool {
    // `type` maps to `sk->sk_type`, i.e. the value from `socket()`. Mask off the
    // `SOCK_*` flag bits so `SOCK_STREAM | SOCK_NONBLOCK` still counts.
    fields.type_ & 0xf == SOCK_STREAM && fields.protocol == IPPROTO_TCP
}

/// Is this a datagram socket we can hand to the UDP relay?
///
/// The type check alone is not enough: an unconnected `SOCK_DGRAM` socket that
/// omits the protocol resolves to `IPPROTO_UDP` and reports it in `protocol`, so
/// both fields agreeing is the honest test.
#[inline(always)]
fn is_udp(fields: &Fields) -> bool {
    fields.type_ & 0xf == SOCK_DGRAM && fields.protocol == IPPROTO_UDP
}

#[cgroup_sock_addr(connect4)]
pub fn connect4(ctx: SockAddrContext) -> i32 {
    let ptr = ctx.sock_addr;
    let Some(fields) = read_v4_fields(ptr) else {
        return 1;
    };
    let destination = u32::from_be(fields.user_ip4);
    // A zero port is not a real connect() target — the kernel keeps such a socket
    // unconnected — and recording it would hand the relay a destination it cannot
    // dial.
    if read_port(fields.user_port) == 0
        || !should_redirect(destination)
        || has_non_loopback_bound_source_v4(ptr)
    {
        return 1;
    }
    if is_udp(&fields) {
        // A datagram socket is handled by its own path: it needs a reserved source
        // port and the datagram relay, neither of which the TCP reflection below
        // can produce.
        redirect_udp(ptr, &fields, destination);
        return 1;
    }
    if !is_tcp(&fields) {
        return 1;
    }
    let Some(port) = relay_port() else {
        return 1;
    };

    // Record the original destination *before* rewriting. Without a cookie the
    // relay cannot know where the connection was meant to go, so a rewrite would
    // send it to a listener that immediately drops it; a failed insert is treated
    // the same way and the connection stays direct.
    if !record_destination(
        ptr,
        OrigDst {
            ts_ns: now_ns(),
            ip4: destination,
            port: read_port(fields.user_port),
            family: AF_INET,
            tgid: current_tgid(),
            ip6: [0; 4],
        },
    ) {
        return 1;
    }

    unsafe {
        (*ptr).user_ip4 = u32::from_ne_bytes(LOOPBACK_V4_BYTES);
        (*ptr).user_port = write_port(port as u16);
    }
    1
}

#[cgroup_sock_addr(connect6)]
pub fn connect6(ctx: SockAddrContext) -> i32 {
    let ptr = ctx.sock_addr;
    let Some(fields) = read_v6_fields(ptr) else {
        return 1;
    };
    let Some(port) = relay_port() else {
        return 1;
    };
    let tgid = current_tgid();
    // A zero port is not a real `connect()` target — the kernel keeps such a socket
    // unconnected — and recording it would hand the relay a destination it cannot
    // dial. Same guard as `connect4`.
    if read_port(fields.user_port) == 0
        || !is_tcp(&fields)
        || is_excluded(tgid)
        || !is_selected(tgid)
        || has_non_loopback_bound_source_v6(ptr)
    {
        return 1;
    }

    let words = fields.ip6;
    // Canonical form: word 0 is the most significant 32 bits.
    let canonical = [
        u32::from_be(words[0]),
        u32::from_be(words[1]),
        u32::from_be(words[2]),
        u32::from_be(words[3]),
    ];
    if should_leave_v6_alone(canonical) {
        return 1;
    }

    if !record_destination(
        ptr,
        OrigDst {
            ts_ns: now_ns(),
            ip4: 0,
            port: read_port(fields.user_port),
            family: AF_INET6,
            tgid,
            ip6: canonical,
        },
    ) {
        return 1;
    }

    unsafe {
        (*ptr).user_ip6 = LOOPBACK_V6_WORDS;
        (*ptr).user_port = write_port(port as u16);
    }
    1
}

/// Stash the original destination under the socket cookie.
///
/// Returns whether the record is in place. A socket without a cookie (or a full
/// map) must not be redirected: the relay looks the destination up by source port
/// and would drop the connection, which is a much worse outcome than leaving it
/// unproxied.
#[inline(always)]
fn record_destination(sock_addr: *mut bpf_sock_addr, dst: OrigDst) -> bool {
    let cookie = socket_cookie(sock_addr);
    if cookie == 0 {
        return false;
    }
    COOKIE_DST.insert(&cookie, &dst, 0).is_ok()
}

#[sock_ops]
pub fn record_source_port(ctx: SockOpsContext) -> u32 {
    if ctx.op() != BPF_SOCK_OPS_TCP_CONNECT_CB {
        return 0;
    }
    let cookie = unsafe { helpers::bpf_get_socket_cookie(ctx.as_ptr().cast()) };
    if cookie == 0 {
        return 0;
    }
    let Some(dst) = (unsafe { COOKIE_DST.get(&cookie) }).copied() else {
        return 0;
    };
    // `local_port` is the raw `skc_num`, i.e. already in host byte order.
    let source_port = ctx.local_port() & 0xffff;
    let _ = PORT_DST.insert(&port_key(ctx.family(), source_port), &dst, 0);
    let _ = COOKIE_DST.remove(&cookie);
    0
}

/// Proxy an unconnected datagram sent with `sendto`.
///
/// `connect4` never runs for such a socket, so this hook is the only chance to
/// intercept it. By the time `udp_sendmsg` reaches here the kernel has autobound a
/// source port (`inet_send_prepare` does that before calling into the protocol), so
/// [`socket_source_port`] gives us the key without needing `bpf_bind` — which is
/// unavailable outside the connect hooks anyway.
///
/// **Returns 1 in every path, including the paths that change nothing.** For
/// `BPF_CGROUP_UDP4_SENDMSG` the return value is a verdict, not an error code:
/// `__cgroup_bpf_run_filter_sock_addr` turns anything other than 1 into `-EPERM`
/// for the caller. Returning 0 from the "leave it alone" branches would therefore
/// reject every IPv4 datagram of every process in the cgroup — including the ones
/// we deliberately keep direct, such as DNS on port 53.
///
/// Both `user_ip4` and `user_port` are rewritten, exactly as in the connect path:
/// the datagram has to land on the relay's loopback listener. The reply's source
/// address is what [`recvmsg4`] restores, so the application never sees the relay.
#[cgroup_sock_addr(sendmsg4)]
pub fn sendmsg4(ctx: SockAddrContext) -> i32 {
    let ptr = ctx.sock_addr;
    let Some(fields) = read_v4_fields(ptr) else {
        return 1;
    };
    if !is_udp(&fields) {
        return 1;
    }
    let destination = u32::from_be(fields.user_ip4);
    let destination_port = read_port(fields.user_port);
    // An unspecified destination port is `sendto()` with `sin_port = 0`, which the
    // kernel rejects anyway; recording it would only poison the flow table.
    if destination_port == 0
        || !should_redirect(destination)
        || has_non_loopback_bound_source_v4(ptr)
    {
        return 1;
    }
    let Some(relay) = udp_relay_port() else {
        return 1;
    };
    if destination_port == 53 {
        return 1;
    }
    let Some(source_port) = socket_source_port(ptr) else {
        return 1;
    };
    let dst = OrigDst {
        ts_ns: now_ns(),
        ip4: destination,
        port: destination_port,
        family: AF_INET,
        tgid: current_tgid(),
        ip6: [0; 4],
    };
    if UDP_PORT_DST
        .insert(&port_key(AF_INET, u32::from(source_port)), &dst, 0)
        .is_err()
    {
        return 1;
    }
    unsafe {
        (*ptr).user_ip4 = u32::from_ne_bytes(LOOPBACK_V4_BYTES);
        (*ptr).user_port = write_port(relay as u16);
    }
    1
}

/// Restore the real source address on a datagram read by an unconnected socket.
///
/// A `sendto`/`recvfrom` socket sees whatever the kernel put in the received
/// `sockaddr` — with our relay that is the relay's own address, so a QUIC client
/// checking the peer address would reject the packet. Rewriting it back to the
/// original destination makes the socket believe the reply came from where it was
/// sent.
///
/// **Returns 1 in every path.** `check_return_code()` in the verifier restricts
/// `BPF_CGROUP_UDP4_RECVMSG` to `retval_range(1, 1)`; returning 0 fails to load with
/// "R0 has value (0x0; 0x0) should have been in (0x1; 0x0)", and since this program
/// is loaded as part of start-up the whole Linux per-process proxy would refuse to
/// start.
#[cgroup_sock_addr(recvmsg4)]
pub fn recvmsg4(ctx: SockAddrContext) -> i32 {
    let ptr = ctx.sock_addr;
    let Some(fields) = read_v4_fields(ptr) else {
        return 1;
    };
    let Some(source_port) = socket_source_port(ptr) else {
        return 1;
    };
    let key = port_key(AF_INET, u32::from(source_port));
    let Some(entry_ptr) = UDP_PORT_DST.get_ptr_mut(&key) else {
        return 1;
    };
    let dst = unsafe { *entry_ptr };
    // Only touch a source address that is actually ours: the hook is also reached
    // for sockets we never redirected (any UDP socket in the cgroup, connected or
    // not), and rewriting those would corrupt unrelated traffic. The port check
    // matters just as much — a loopback listener on the same port as our relay is
    // indistinguishable by address alone.
    if dst.tgid != current_tgid() {
        return 1;
    }
    let received = u32::from_be(fields.user_ip4);
    if received != LOOPBACK_V4_CANONICAL || read_port(fields.user_port) != dst_relay_port() {
        return 1;
    }
    // Refresh the record. A `connect()`ed datagram socket that reads with
    // `recv()`/`read()` fires no hook at all, so userspace also refreshes on receipt;
    // this keeps a `recvfrom()` flow alive without depending on userspace (see
    // `LinuxUdpRelay::read_loop` for the path that has no hook to lean on).
    //
    // Throttled: a busy flow is one datagram in and one out, and a map write per
    // packet would take the bucket lock on the receive path for nothing. Five
    // seconds is far below the userspace TTL, so the record never ages out.
    let now = now_ns();
    if now.saturating_sub(dst.ts_ns) >= REFRESH_INTERVAL_NS {
        // Update `ts_ns` in place so a concurrent `sendmsg4`/`connect4` target
        // update or userspace sweep deletion cannot be overwritten or resurrected.
        unsafe {
            (*entry_ptr).ts_ns = now;
        }
    }
    unsafe {
        (*ptr).user_ip4 = u32::from_be(dst.ip4);
        (*ptr).user_port = write_port(dst.port as u16);
    }
    1
}

/// Make `getpeername()` report the real server again.
///
/// A proxied datagram socket was `connect()`ed to the relay, so without this the
/// application would be told its peer is `127.0.0.1:<relay port>` — which a QUIC
/// stack uses to validate the connection and would therefore reject.
///
/// **Returns 1 in every path** for the same verifier reason as [`recvmsg4`]. The
/// hook also fires for TCP sockets, whose port space is disjoint from UDP: without
/// the `is_udp` check a TCP connection that happens to hold the same local port as a
/// proxied datagram socket would have its peer rewritten to an unrelated UDP
/// destination.
#[cgroup_sock_addr(getpeername4)]
pub fn getpeername4(ctx: SockAddrContext) -> i32 {
    let ptr = ctx.sock_addr;
    let Some(fields) = read_v4_fields(ptr) else {
        return 1;
    };
    if !is_udp(&fields) {
        return 1;
    }
    let Some(source_port) = socket_source_port(ptr) else {
        return 1;
    };
    let Some(dst) =
        (unsafe { UDP_PORT_DST.get(&port_key(AF_INET, u32::from(source_port))) }).copied()
    else {
        return 1;
    };
    if dst.tgid != current_tgid()
        || u32::from_be(fields.user_ip4) != LOOPBACK_V4_CANONICAL
        || read_port(fields.user_port) != dst_relay_port()
    {
        return 1;
    }
    unsafe {
        (*ptr).user_ip4 = u32::from_be(dst.ip4);
        (*ptr).user_port = write_port(dst.port as u16);
    }
    1
}

/// Report every successful `execve()` so userspace can extend the allowlist
/// immediately instead of waiting for its next periodic scan.
///
/// The tracepoint's payload is not read at all: only the fact that *some* process
/// just started matters, and `bpf_get_current_pid_tgid` gives us its tgid. A
/// false positive is harmless (userspace re-reads `/proc` and either adds the pid
/// or drops it again), while missing the event costs the first proxied connection
/// of that process.
///
/// The write goes to a ring buffer so userspace is woken by `epoll` on the map fd.
/// A full ring buffer (a `make -j64` storm) drops the event rather than blocking;
/// the periodic `/proc` scan is still there as the backstop for exactly that case.
#[tracepoint(name = "sched_process_exec", category = "sched")]
pub fn note_exec(_ctx: TracePointContext) -> u32 {
    let tgid = current_tgid();
    if tgid != 0 {
        let _ = NEW_EVENTS.output::<u32>(&tgid, 0);
    }
    0
}

/// Drop an exited thread group from the allowlist.
///
/// The periodic `/proc` scan does this too, but only every 10 s: with a `*`
/// pattern and a build job creating and destroying thousands of processes, that is
/// long enough for the 8192-entry map to fill with the dead, and the next process
/// that *should* be proxied then fails to insert — silently going out unproxied.
///
/// The payload is not read: the exiting thread group is the current one, which
/// makes this immune to the tracepoint's field offsets changing between kernels.
///
/// The tracepoint fires for **every thread**, not only for the process: a browser or
/// an RDP client exiting one worker thread would otherwise drop the whole process
/// from the allowlist while it is still running. `bpf_get_current_pid_tgid` returns
/// the thread id in the low half and the thread group id in the high half, so
/// `pid == tgid` identifies the group leader, i.e. a real process exit. (A process
/// whose *leader* exits first while other threads keep running — `pthread_exit` in
/// `main` — would still be dropped early; the periodic `/proc` scan puts it back.)
///
/// `SELF_TGIDS` is deliberately **not** touched here. It is written by userspace
/// (`assign_vpn_pid`, `reconcile_vpn_pid`) and only ever means "never proxy this
/// tgid". Clearing a matching slot from kernel space raced a reconnect: the
/// exiting old client's tgid equals the slot's stale value, the reconnect stored the
/// *new* pid in the same slot, and this program then zeroed the slot that now held
/// the live child — leaving the VPN client's own tunnel connection proxied into our
/// relay, which deadlocks the tunnel. A dead pid is harmless in the array (it can
/// never appear on a socket again), while a cleared live one is not.
#[tracepoint(name = "sched_process_exit", category = "sched")]
pub fn note_exit(_ctx: TracePointContext) -> u32 {
    let id = unsafe { helpers::bpf_get_current_pid_tgid() };
    let pid = id as u32;
    let tgid = (id >> 32) as u32;
    if tgid == 0 || pid != tgid {
        return 0;
    }
    let _ = PROXY_TGIDS.remove(&tgid);
    0
}

/// Hand a forked child of an already-selected process to userspace.
///
/// `fork()` without a following `exec()` never fires `sched_process_exec`, so a
/// daemon that forks workers which then connect (rather than exec a new image) would
/// stay invisible until the next `/proc` scan — and its first connection would go
/// out unproxied.
///
/// The parent is `current`: this tracepoint runs in the parent's context, so its
/// thread group is exactly `bpf_get_current_pid_tgid() >> 32` and no record field is
/// needed for it.
///
/// The child is *reported*, not inserted. This tracepoint also fires for plain
/// thread creation (the kernel calls it unconditionally from `kernel_clone()`), and
/// `child_pid` is then a thread id rather than a thread group id. Writing those into
/// `PROXY_TGIDS` would fill the map with ids that can never own a socket, and a full
/// map makes later selections silently fail. Userspace has the means to tell them
/// apart, so the decision belongs there.
///
/// Shared body for [`note_fork_off20`] and [`note_fork_off44`].
///
/// The two offsets cannot live in a single program: the kernel's tracepoint
/// attach check validates `max_ctx_offset` statically across every branch in the
/// program, so a single program containing a `read_at(44)` branch is rejected
/// with `-EACCES` on kernels whose `sched_process_fork` record is shorter
/// (dynamic `__data_loc` comm fields, where `child_pid` is at offset 20).
/// Userspace reads the kernel's tracepoint format and attaches only the matching
/// variant.
#[inline(always)]
fn note_fork_record(child_pid: i32) -> u32 {
    let parent = current_tgid();
    if parent == 0 || is_excluded(parent) || !is_selected(parent) {
        return 0;
    }
    if child_pid <= 0 || child_pid as u32 == parent {
        return 0;
    }
    let _ = NEW_EVENTS.output::<u32>(&(child_pid as u32), 0);
    0
}

/// `sched_process_fork` variant for kernels with dynamic `__data_loc` comm
/// fields (`child_pid` at offset 20).
#[tracepoint]
pub fn note_fork_off20(ctx: TracePointContext) -> u32 {
    let Ok(child_pid) = (unsafe { ctx.read_at::<i32>(20) }) else {
        return 0;
    };
    note_fork_record(child_pid)
}

/// `sched_process_fork` variant for kernels with fixed `char[16]` comm fields
/// (`child_pid` at offset 44).
#[tracepoint]
pub fn note_fork_off44(ctx: TracePointContext) -> u32 {
    let Ok(child_pid) = (unsafe { ctx.read_at::<i32>(44) }) else {
        return 0;
    };
    note_fork_record(child_pid)
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    // BPF programs have nowhere to unwind to; the verifier rejects calls out of
    // a panic path anyway.
    loop {}
}
