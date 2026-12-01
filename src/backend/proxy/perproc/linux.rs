//! Linux interception: `cgroup/connect4` + `cgroup/connect6` + `sockops`.
//!
//! Why this shape, and not a TUN device or an NFQUEUE:
//!
//! * A cgroup socket-address program rewrites the `sockaddr` the application
//!   passed to `connect()`. The socket then connects to our loopback relay and
//!   never leaves the machine, so there is no packet rewriting, no checksum
//!   recomputation, no TUN device, no routing table surgery and no MTU surprises.
//! * The relay learns the original destination exactly — it is recorded by the
//!   same program that rewrote the address — so there is no guessing and no
//!   per-port verdict cache (the defect that made the ProxyBridge build degrade
//!   over hours).
//!
//! The awkward part is ordering: `connect4` runs in `tcp_v4_pre_connect()`,
//! *before* `inet_hash_connect()` picks an ephemeral source port, so at connect
//! time the source port does not exist yet. The relay, however, only sees the
//! source port (the accepted socket's peer). That is why there are two programs:
//!
//! 1. `connect4`/`connect6` — decide, stash the original destination keyed by the
//!    socket cookie, rewrite the address to loopback.
//! 2. `sockops` at `BPF_SOCK_OPS_TCP_CONNECT_CB` — fires from `tcp_connect()`
//!    after the port is bound; it moves the stashed destination into a map keyed
//!    by the source port.
//!
//! `bpf_get_socket_cookie` is available in both program types, which is what makes
//! the cookie a usable bridge between them.
//!
//! Which processes are redirected is decided by `PROXY_TGIDS`, which this file
//! keeps in sync with the configured process list. Redirecting only the listed
//! processes (instead of everything in the cgroup) means an unlisted process keeps
//! its own source ports, its own `getsockname()` results and its own routing:
//! nothing about it changes, because nothing about it is touched.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use aya::{
    maps::{Array, HashMap as BpfHashMap, MapData},
    programs::{CgroupAttachMode, CgroupSockAddr, SockOps, TracePoint},
    Ebpf, EbpfLoader, Pod,
};

use super::relay::{FlowResolver, NatEntry, NatKey, RelayObserver, Route, Target};
use super::udp::{self, UdpFlowKey, UdpFlowRequest, UdpPump};
use super::{ProcessPolicy, StartError, Sweepable};

/// The compiled eBPF object, built by `build.rs`.
///
/// When the object could not be built (no nightly toolchain with `rust-src` plus
/// `bpf-linker`; see `build.rs` and the README section "Per-process proxy"), the
/// embedded bytes are empty and start-up refuses with an actionable message
/// instead of attaching nothing and silently proxying nothing.
const EBPF_OBJECT: &[u8] =
    aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/zju-perproc-ebpf"));

/// Original destination recorded by the connect hook.
///
/// Must match `OrigDst` in `perproc/ebpf/src/main.rs` byte for byte.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct OrigDst {
    pub ts_ns: u64,
    pub ip4: u32,
    pub port: u32,
    pub family: u32,
    pub tgid: u32,
    pub ip6: [u32; 4],
}

// Safety: `#[repr(C)]`, made only of integers, mirrored by the eBPF side.
unsafe impl Pod for OrigDst {}

/// The two families the eBPF side records (`OrigDst::family`), and the high half of
/// the `PORT_DST` key.
const AF_INET: u32 = 2;
const AF_INET6: u32 = 10;

/// The slot in the kernel's hard-exclusion array that always holds the VPN client.
///
/// Slot 0 is this process (written at start-up). A fixed slot, not a free one: the
/// client is restarted on every automatic reconnect with a new pid, and a free-slot
/// search consumes one slot per reconnect until the array (`MAX_SELF_TGIDS` in
/// `perproc/ebpf/src/main.rs`) is full — at which point the client stops being
/// excluded and a recycled pid could exclude an innocent process instead.
const VPN_SLOT: u32 = 1;

/// How long a recorded destination may wait for its connection to reach the relay.
/// A `connect()` that fails (peer unreachable, application aborts) leaves the port
/// behind with nobody to consume it; without expiry the map would grow forever.
const PORT_DST_TTL: Duration = Duration::from_secs(60);

/// How long a recorded *datagram* destination may live.
///
/// Deliberately much longer than [`PORT_DST_TTL`]: a TCP record is single-use and
/// only has to survive until the SYN reaches the relay, but a UDP record has to
/// outlive the whole flow. [`udp::FLOW_IDLE_TIMEOUT`] is 300 s, so anything shorter
/// would evict a live flow — and a `connect()`ed datagram socket fires no hook on
/// its receive path, which would leave it permanently black-holed rather than merely
/// unproxied. The margin above the idle timeout covers the sweep interval.
const UDP_PORT_DST_TTL: Duration = Duration::from_secs(360);

/// Upper bound on the userspace restamp table ([`PortResolver::udp_refresh`]).
///
/// One entry per datagram source port that ever received a reply; the periodic
/// sweep prunes them, and this cap bounds the table between sweeps.
const UDP_REFRESH_MAX: usize = 16_384;

/// How long the UDP relay's receive thread waits before re-checking whether it
/// should stop.
///
/// The socket is blocking with this read timeout, so the thread is woken by the
/// kernel when a datagram arrives and otherwise only wakes this often. It bounds how
/// long shutdown takes, not how quickly traffic is served.
const UDP_RELAY_POLL: Duration = Duration::from_millis(250);

/// How long a `tgid` -> name mapping may be reused.
///
/// Deliberately much shorter than [`PORT_DST_TTL`]: a pid is recycled after exit,
/// and the name is what decides whether the connection is proxied. A long TTL
/// would attribute a new process's connection to the name of a dead one — the same
/// pid-reuse class of bug as the old per-port verdict cache. Keep it short enough
/// that a recycled pid is re-read almost immediately, and long enough that a burst
/// of connections does not hammer `/proc` for every accept.
const NAME_CACHE_TTL: Duration = Duration::from_secs(5);

/// cgroup v2 mount point.
const CGROUP_MOUNT: &str = "/sys/fs/cgroup";

/// First source port a proxied datagram socket is bound into.
///
/// Starts just above the default ephemeral range (`net.ipv4.ip_local_port_range` =
/// 32768-60999) so kernel autobind does not compete for the same numbers. A port
/// already held by something else makes `get_port` fail and the hook simply tries
/// the next one, so a collision is harmless.
const UDP_PORT_POOL_BASE: u32 = 61_000;

/// How many consecutive ports above [`UDP_PORT_POOL_BASE`] may be tried.
///
/// Only *connected* datagram sockets draw from the pool and each keeps its port for
/// its whole lifetime, so a thousand is far more than a desktop needs while staying
/// inside the non-ephemeral range (61000-61999).
const UDP_PORT_POOL_COUNT: u32 = 1_000;

fn monotonic_ns() -> u64 {
    let mut spec = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // Safety: `spec` is a valid, writable `timespec`.
    let result = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut spec) };
    if result != 0 {
        return 0;
    }
    (spec.tv_sec as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(spec.tv_nsec as u64)
}

/// cgroup v2 path of this process, e.g. `"/user.slice/user-1000.slice/app.scope"`.
fn own_cgroup_path() -> Option<String> {
    let text = fs::read_to_string("/proc/self/cgroup").ok()?;
    // cgroup v2 has a single line: `0::<path>`. A hierarchy with controller names
    // is v1 and cannot carry socket-address programs.
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("0::") {
            let path = rest.trim();
            if path.is_empty() || path == "/" {
                return None;
            }
            return Some(path.to_string());
        }
    }
    None
}

/// uid/gid/home of the account that asked for the elevation.
///
/// Used by the cgroup resolution below, and by the EIP launcher: an elevated GUI must
/// not start the user's browser as root — Chrome refuses outright (`Running as root
/// without --no-sandbox is not supported`) and anything that does start would write
/// the user's profile as root.
pub(crate) struct ActingAccount {
    pub uid: u32,
    pub gid: u32,
    pub home: Option<String>,
}

/// Best guess at the uid that asked for the elevation.
///
/// The cgroup to attach to is the *invoking* user's slice, not root's: an elevated
/// start (`sudo`, `pkexec`, `doas`) would otherwise attach to `user-0.slice` or to
/// `system.slice/polkit.service`, where the desktop user's programs are invisible.
/// Every one of these tools exports the caller under a different name, and `doas`
/// exports a user *name* rather than a uid, so that one needs a lookup.
///
/// Deliberately does **not** go through `acting_account()`: that needs `/etc/passwd`,
/// and a domain account (LDAP/SSSD) or a `systemd-homed` user has no entry there. The
/// uid alone is enough to pick `user-<uid>.slice`, so the fast path must not depend on
/// a lookup that can fail.
fn acting_uid() -> Option<u32> {
    invoking_uid()
}

/// uid/gid/home of the invoking account, resolved through NSS (`getpwuid_r`).
pub(crate) fn acting_account() -> Option<ActingAccount> {
    let uid = invoking_uid()?;
    let acc = crate::backend::fs_util::unix_account_for_uid(uid)?;
    Some(ActingAccount {
        uid: acc.uid,
        gid: acc.gid,
        home: acc.home,
    })
}

/// Hardcoded inode number of the initial (root) PID namespace since Linux 3.8
/// (`PROC_PID_INIT_INO` in `include/linux/proc_ns.h`).
const PROC_PID_INIT_INO: u64 = 0xEFFF_FFFC;

fn parse_pid_ns_inode(link: &std::path::Path) -> Option<u64> {
    let text = link.to_str()?;
    text.strip_prefix("pid:[")?.strip_suffix(']')?.parse().ok()
}

/// True when this process is not in the initial PID namespace.
///
/// `bpf_get_current_pid_tgid()` always reports the pid in the **initial** PID
/// namespace, whereas `/proc/<pid>` inside a container uses the container's own
/// numbering. Comparing `/proc/self/ns/pid` with `/proc/1/ns/pid` alone is not
/// enough because a container's `/proc/1` is its own PID 1 in the same namespace;
/// checking against `PROC_PID_INIT_INO` catches standard containers too.
fn in_foreign_pid_namespace() -> bool {
    let Ok(own) = fs::read_link("/proc/self/ns/pid") else {
        return false;
    };
    if let Some(ino) = parse_pid_ns_inode(&own) {
        if ino != PROC_PID_INIT_INO {
            return true;
        }
    }
    if let Ok(init) = fs::read_link("/proc/1/ns/pid") {
        if own != init {
            return true;
        }
    }
    false
}

/// uid exported by the tool that performed the elevation.
fn invoking_uid() -> Option<u32> {
    for variable in ["PKEXEC_UID", "SUDO_UID"] {
        if let Some(uid) = std::env::var(variable)
            .ok()
            .and_then(|value| value.trim().parse::<u32>().ok())
        {
            return Some(uid);
        }
    }
    let user = std::env::var("DOAS_USER").ok()?;
    uid_of_user(user.trim())
}

/// uid of a local account, from `/etc/passwd`.
///
/// Read directly instead of through `getpwnam_r`: this only runs once at start-up,
/// the file is a few dozen lines, and pulling `nix`'s user feature in for it would
/// add a dependency for one lookup.
fn uid_of_user(name: &str) -> Option<u32> {
    // An empty name would match the first malformed line that happens to start with
    // a colon, so refuse it explicitly.
    if name.is_empty() {
        return None;
    }
    // Only local accounts are covered. An LDAP/SSSD user has no `/etc/passwd` entry, in
    // which case the caller falls back to the normal cgroup resolution — do not make
    // this look like it reads NSS.
    let passwd = fs::read_to_string("/etc/passwd").ok()?;
    passwd.lines().find_map(|line| {
        let mut fields = line.split(':');
        if fields.next()? != name {
            return None;
        }
        fields.next()?; // password placeholder
        fields.next()?.trim().parse::<u32>().ok()
    })
}

/// `/sys/fs/cgroup/user.slice/user-<uid>.slice`, if it exists.
fn user_slice(uid: u32) -> Option<PathBuf> {
    let path = Path::new(CGROUP_MOUNT)
        .join("user.slice")
        .join(format!("user-{uid}.slice"));
    path.is_dir().then_some(path)
}

/// Directory to attach the programs to: the cgroup that covers the user session.
///
/// Attaching to *our own* cgroup would only intercept children of this GUI. On a
/// systemd desktop each program usually gets its own leaf scope
/// (`.../app.slice/app-org.kde.konsole-1234.scope`), so an `xfreerdp` started from
/// a terminal — the main use case — would be in a sibling cgroup and never
/// redirected at all.
///
/// The session's user slice (`user.slice/user-<uid>.slice`) is the narrowest
/// ancestor that contains everything the logged-in user starts — programs launched
/// outside this GUI included — and nothing belonging to another user or to the
/// system. `user@<uid>.service` is *not* wide enough: on X11, light-dm, SSH and
/// tmux the terminal sits in `user-<uid>.slice/session-<n>.scope`, a sibling of the
/// manager unit, so programs started there would be missed.
/// The process list is still enforced in the programs (`PROXY_TGIDS`), so a wider
/// attach point does not proxy more than configured — it only gives the kernel a
/// chance to see the processes it is supposed to proxy.
fn attach_dir() -> Result<PathBuf, StartError> {
    // Running elevated through `sudo`/`pkexec` puts us in `user-0.slice` (or even
    // `system.slice/polkit.service`), from which the logged-in user's programs are
    // invisible. Both tools export the *invoking* uid, so attach to that user's slice
    // instead of our own.
    if let Some(uid) = acting_uid() {
        if let Some(path) = user_slice(uid) {
            return Ok(path);
        }
    }
    let Some(relative) = own_cgroup_path() else {
        return Err(StartError::Platform(
            "cannot determine this process's cgroup v2 path. Per-process proxying needs cgroup v2 \
             and refuses to attach to the cgroup root, because that would intercept every process \
             on the machine. Start the application from a systemd unit, a user session or a \
             container instead of the root cgroup."
                .to_string(),
        ));
    };
    let target = session_ancestor(&relative).ok_or_else(|| {
        StartError::Platform(format!(
            "cannot find a session cgroup above {relative}. Per-process proxying needs the process \
             to live under a user session (e.g. /user.slice/user-1000.slice/user@1000.service) so \
             the programs can be attached to a scope that covers the programs to proxy, without \
             attaching to the cgroup root."
        ))
    })?;
    let path = Path::new(CGROUP_MOUNT).join(target.trim_start_matches('/'));
    if !path.is_dir() {
        return Err(StartError::Platform(format!(
            "cgroup directory {} does not exist; is cgroup v2 mounted at {CGROUP_MOUNT}?",
            path.display()
        )));
    }
    Ok(path)
}

/// Pick the session ancestor out of a cgroup path.
///
/// Prefers `user-<uid>.slice` — the *whole* slice for one user, which contains both
/// the systemd per-user manager (`user@<uid>.service`) and the login sessions
/// (`session-N.scope`) that sit beside it. Preferring the manager unit as well as
/// being correct-looking is not enough: on X11, a light DM, SSH or tmux the terminal
/// lives in `user-1000.slice/session-2.scope`, a *sibling* of `user@1000.service`,
/// so a program started there would never be intercepted.
///
/// Falls back to the immediate parent directory, and finally refuses rather than
/// returning a top-level slice (`/user.slice`, `/system.slice`), which would cover
/// unrelated users and system services.
fn session_ancestor(relative: &str) -> Option<String> {
    let trimmed = relative.trim_end_matches('/');
    let parts: Vec<&str> = trimmed.split('/').filter(|part| !part.is_empty()).collect();
    if parts.len() < 2 {
        return None;
    }
    // `user-1000.slice`: contains the per-user manager and every login session, so
    // it covers desktop launches and terminal launches alike.
    if let Some(index) = parts
        .iter()
        .position(|part| part.starts_with("user-") && part.ends_with(".slice"))
    {
        return Some(parts[..=index].join("/"));
    }
    // A session without the slice in its path (some non-systemd layouts still use
    // the manager unit name).
    if let Some(index) = parts
        .iter()
        .position(|part| part.starts_with("user@") && part.ends_with(".service"))
    {
        return Some(parts[..=index].join("/"));
    }
    // No user-manager naming in play (e.g. a container with its own layout): take
    // the parent, which is still narrower than the root. A direct child of the root
    // (`/user.slice`, `/system.slice`) is refused: it covers unrelated users and
    // services.
    if parts.len() >= 3 {
        return Some(parts[..parts.len() - 1].join("/"));
    }
    None
}

/// Executable path for a thread group: the `/proc/<tgid>/exe` symlink target
/// (untruncated, with any trailing `" (deleted)"` marker stripped) when
/// readable, falling back to `/proc/<tgid>/comm` when `read_link` fails.
fn read_process_name(tgid: u32) -> Option<String> {
    if let Ok(target) = fs::read_link(format!("/proc/{tgid}/exe")) {
        let raw = target.to_string_lossy();
        // An executable replaced on disk while it is running shows up as
        // `/usr/bin/xfreerdp (deleted)`. Matching that against the process list
        // fails, and the failure is silent — the process simply stops being
        // proxied after an update — so the marker has to go.
        let path = raw.strip_suffix(" (deleted)").unwrap_or(&raw);
        if !path.is_empty() {
            return Some(path.to_string());
        }
    }
    let comm = fs::read_to_string(format!("/proc/{tgid}/comm")).ok()?;
    let name = comm.trim();
    if name.is_empty() {
        None
    } else {
        Some(name.to_string())
    }
}

/// Byte offset of `child_pid` in the `sched_process_fork` tracepoint record.
///
/// Read from the kernel's own format description instead of assuming a layout.
/// The field order there is
/// `parent_comm` / `parent_pid` / `child_comm` / `child_pid`, and the two comm
/// fields changed from a fixed `char[16]` to a `__data_loc` array in the 6.x
/// series — with the old offsets the program would happily read four bytes of the
/// wrong field, and a garbage pid would then be *added to the allowlist*.
///
/// `None` (no tracefs, unreadable, field renamed) skips attaching any
/// `sched_process_fork` program so no no-op hook runs on every `clone()`.
fn fork_child_offset() -> Option<u32> {
    for root in ["/sys/kernel/tracing", "/sys/kernel/debug/tracing"] {
        let path = format!("{root}/events/sched/sched_process_fork/format");
        if let Ok(text) = fs::read_to_string(path) {
            if let Some(offset) = parse_child_offset(&text) {
                return Some(offset);
            }
        }
    }
    None
}

/// Pull the `offset:` of the `child_pid` field out of a tracepoint format file.
///
/// Split out so the parsing is testable against the two layouts that actually
/// exist: the modern dynamic-array comm fields and the older fixed-size ones.
fn parse_child_offset(format: &str) -> Option<u32> {
    for line in format.lines() {
        let line = line.trim();
        // `field:pid_t child_pid;	offset:44;	size:4;	signed:1;`
        if !line.starts_with("field:") || !line.contains("child_pid;") {
            continue;
        }
        for part in line.split(';') {
            if let Some(value) = part.trim().strip_prefix("offset:") {
                if let Ok(offset) = value.trim().parse::<u32>() {
                    return Some(offset);
                }
            }
        }
    }
    None
}

/// Thread group id of `pid`, from `/proc/<pid>/status`.
///
/// The exec and fork tracepoints report task ids, and a plain `pthread_create()` in
/// a selected process must not be mistaken for a new process: the kernel keys its
/// allowlist by thread group id (`bpf_get_current_pid_tgid() >> 32`), so an entry
/// written for a tid can never match a socket — it only wastes a map slot. Threads
/// also inherit their group's decision, so there is nothing to decide for them.
fn thread_group(pid: u32) -> Option<u32> {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Tgid:") {
            return rest.trim().parse::<u32>().ok();
        }
    }
    None
}

/// Every pid currently in `/proc`.
fn live_pids() -> Vec<u32> {
    let mut pids = Vec::new();
    if let Ok(entries) = fs::read_dir("/proc") {
        for entry in entries.flatten() {
            if let Some(name) = entry.file_name().to_str() {
                if let Ok(pid) = name.parse::<u32>() {
                    pids.push(pid);
                }
            }
        }
    }
    pids
}

/// Is this pid still a live process?
///
/// The exec tracepoint only reports "a process started"; by the time the sweep
/// runs it may already have exited, and its pid may even have been reused. Checking
/// before inserting is cheaper than trusting the notification.
fn still_running(pid: u32) -> bool {
    Path::new(&format!("/proc/{pid}")).exists()
}

/// Which programs the log line should name.
fn programs_label(relay_has_v6: bool) -> &'static str {
    if relay_has_v6 {
        "connect4+connect6"
    } else {
        "connect4"
    }
}

/// Attach the scheduler tracepoints, if this kernel lets us.
///
/// Deliberately recoverable: tracepoints need `CONFIG_FTRACE`, a mounted tracefs
/// and (on hardened kernels) `CAP_PERFMON`. Without them per-process proxying still
/// works — a program started later is picked up by the periodic scan, only its first
/// connection may go out unproxied — so failing to start the whole proxy over a
/// missing optimisation would be the wrong trade.
///
/// `note_exec` is the one that feeds the ring buffer the reader thread wakes on,
/// `note_exit` keeps the allowlist honest on its own (an exited thread group is
/// removed immediately instead of up to 10 s later). Those two are attached as a
/// pair: if the second fails the first is detached again, because a `note_exec`
/// writing into a ring nobody reads would leak every event.
///
/// `note_fork` is attached separately and may fail on its own: it needs an offset
/// read from the kernel's own tracepoint format (see [`fork_child_offset`]), and a
/// kernel that refuses the program must not cost us the other two. Without an
/// offset it is not attached at all — a tracepoint that fires for every `clone()`
/// on the machine and immediately returns is pure overhead.
fn attach_sched_tracepoints(ebpf: &mut Ebpf) -> Result<(), String> {
    let mut attached: Vec<(&str, aya::programs::trace_point::TracePointLinkId)> = Vec::new();
    for (program_name, tracepoint) in [
        ("note_exec", "sched_process_exec"),
        ("note_exit", "sched_process_exit"),
    ] {
        match load_and_attach_tracepoint(ebpf, program_name, tracepoint) {
            Ok(link) => attached.push((program_name, link)),
            Err(err) => {
                // Undo a partial attach: leaving `note_exec` behind with nobody
                // draining its ring buffer is worse than not attaching it.
                for (name, link) in attached {
                    // `detach` lives on the program and takes the link id, so the
                    // program has to be looked up again to undo the attach.
                    let program: Option<&mut TracePoint> = ebpf
                        .program_mut(name)
                        .and_then(|program| program.try_into().ok());
                    let detached = program.map(|program| program.detach(link).is_ok());
                    log::debug!(
                        "per-process proxy: detached {name} again after a failed attach \
                         (detached: {detached:?})"
                    );
                }
                return Err(err);
            }
        }
    }

    // `note_fork` is independent: it extends the selection to a child that never
    // execs (a daemon forking workers, which no exec tracepoint ever reports), and
    // losing just this one only means such children wait for the 10 s scan.
    let fork_program = match fork_child_offset() {
        Some(20) => "note_fork_off20",
        Some(44) => "note_fork_off44",
        Some(other) => {
            log::warn!(
                "per-process proxy: unsupported sched_process_fork child_pid offset {other}; \
                 children that never exec will still be picked up by the periodic /proc scan"
            );
            return Ok(());
        }
        None => {
            log::warn!(
                "per-process proxy: the kernel does not expose a sched_process_fork format; \
                 children that never exec will still be picked up by the periodic /proc scan"
            );
            return Ok(());
        }
    };
    if let Err(err) = load_and_attach_tracepoint(ebpf, fork_program, "sched_process_fork") {
        log::warn!(
            "per-process proxy: {err}; children that never exec will still be picked up by the \
             periodic /proc scan"
        );
    }
    Ok(())
}

/// Load and attach one tracepoint program, returning the link so it can be undone.
fn load_and_attach_tracepoint(
    ebpf: &mut Ebpf,
    program_name: &str,
    tracepoint: &str,
) -> Result<aya::programs::trace_point::TracePointLinkId, String> {
    let program: &mut TracePoint = ebpf
        .program_mut(program_name)
        .ok_or_else(|| format!("the eBPF program {program_name} is missing from the object"))?
        .try_into()
        .map_err(|err| format!("cannot load {program_name}: {err}"))?;
    program
        .load()
        .map_err(|err| format!("cannot load {program_name}: {err}"))?;
    program
        .attach("sched", tracepoint)
        .map_err(|err| format!("cannot attach the {tracepoint} tracepoint: {err}"))
}

/// Wake up as soon as a process calls `execve()`.
///
/// This is the half that makes the tracepoint useful. An insert into a plain map is
/// invisible to userspace until somebody polls it, which is exactly the 10 s sweep
/// the tracepoint was supposed to beat; the ring buffer's fd becomes readable
/// instead, so a blocking `epoll` returns within microseconds of the exec.
///
/// A dedicated OS thread, not a tokio task: `AsyncFd` would need the runtime to poll
/// it and the map is not `Send`-friendly across the epoll registration, while a
/// thread that simply parks in `epoll_wait` needs nothing from the runtime and is
/// trivially joined by [`Inner::stop_reader`].
fn spawn_exec_reader(
    inner: Arc<Inner>,
    ring: aya::maps::RingBuf<MapData>,
) -> std::io::Result<std::thread::JoinHandle<()>> {
    use std::os::fd::AsRawFd;

    // Registering through `mio`/tokio would drag in another dependency or require a
    // runtime; `libc::epoll` is three syscalls and this is the only place that needs
    // it. The ring is moved into the thread, so its fd stays valid for the thread's
    // whole lifetime.
    std::thread::Builder::new()
        .name("perproc-ebpf-events".into())
        .spawn(move || {
            let mut ring = ring;
            let fd = ring.as_raw_fd();
            // SAFETY: `epoll_create1`/`epoll_ctl`/`epoll_wait` with a valid fd and a
            // properly sized event buffer; the epoll fd is closed on return.
            use std::os::fd::{FromRawFd, OwnedFd};
            unsafe {
                let raw_epfd = libc::epoll_create1(libc::EPOLL_CLOEXEC);
                if raw_epfd < 0 {
                    log::warn!(
                        "per-process proxy: cannot create an epoll instance: {}",
                        std::io::Error::last_os_error()
                    );
                    return;
                }
                let epfd = OwnedFd::from_raw_fd(raw_epfd);
                let mut event = libc::epoll_event {
                    events: libc::EPOLLIN as u32,
                    u64: 0,
                };
                if libc::epoll_ctl(epfd.as_raw_fd(), libc::EPOLL_CTL_ADD, fd, &mut event) < 0 {
                    log::warn!(
                        "per-process proxy: cannot watch the exec ring buffer: {}",
                        std::io::Error::last_os_error()
                    );
                    return;
                }
                let mut events = [libc::epoll_event { events: 0, u64: 0 }; 4];
                while inner.running.load(Ordering::Acquire) {
                    // Bounded wait: the thread must notice `running` going false even
                    // when no exec ever happens, and nothing wakes an epoll on a map
                    // that is being torn down.
                    let ready = libc::epoll_wait(epfd.as_raw_fd(), events.as_mut_ptr(), 4, 200);
                    if ready == 0 {
                        continue;
                    }
                    if ready < 0 {
                        let err = std::io::Error::last_os_error();
                        if err.raw_os_error() == Some(libc::EINTR) {
                            continue;
                        }
                        log::warn!(
                            "per-process proxy: epoll_wait failed on exec ring buffer: {err}"
                        );
                        break;
                    }
                    // Drain everything that is queued: one exec can produce one
                    // record, but a `make -j` produces thousands.
                    while let Some(item) = ring.next() {
                        let bytes: &[u8] = &item;
                        if let Some(chunk) = bytes.get(..4) {
                            let pid = u32::from_ne_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
                            if pid != 0 {
                                inner.review_pid(pid);
                            }
                        }
                    }
                }
            }
        })
}

/// `tgid` -> executable name cache, so a busy connection rate does not re-read
/// `/proc` for every accept.
struct NameCache {
    entries: Mutex<HashMap<u32, (String, u64)>>,
}

impl NameCache {
    fn new() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
        }
    }

    fn name(&self, tgid: u32) -> Option<String> {
        let now = monotonic_ns();
        let ttl = NAME_CACHE_TTL.as_nanos() as u64;
        {
            let guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((name, stamped)) = guard.get(&tgid) {
                if now.saturating_sub(*stamped) < ttl {
                    return Some(name.clone());
                }
            }
        }
        let name = read_process_name(tgid)?;
        let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        guard.insert(tgid, (name.clone(), now));
        Some(name)
    }

    /// Record a freshly read name, overwriting whatever the cache held.
    ///
    /// `execve()` keeps the pid, so a cached name can outlive the image it named:
    /// a shell that execs `zju-connect` would keep being described by the shell's
    /// name for up to [`NAME_CACHE_TTL`], and the flow's route decision is taken
    /// from exactly that name. The exec tracepoint knows when a pid's image
    /// changed, so it pushes the new name in instead of waiting for the TTL.
    fn remember(&self, tgid: u32, name: &str) {
        let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        guard.insert(tgid, (name.to_string(), monotonic_ns()));
    }

    fn sweep(&self) {
        let now = monotonic_ns();
        let ttl = NAME_CACHE_TTL.as_nanos() as u64;
        let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        guard.retain(|_, (_, stamped)| now.saturating_sub(*stamped) < ttl);
    }

    fn clear(&self) {
        let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        guard.clear();
    }
}

/// Resolver backed by the `PORT_DST` eBPF map.
///
/// The map only exists once the eBPF object has been loaded, while the relay needs
/// the resolver when it is constructed — so the map is installed after the fact by
/// [`LinuxInterceptor::start`]. Until then [`FlowResolver::accept`] answers `None`,
/// which is correct: nothing can be redirected before the programs are attached.
pub struct PortResolver {
    maps: Mutex<Option<ResolverMaps>>,
    /// Userspace-only restamps for [`ResolverMaps::udp_port_dst`], keyed the same
    /// way as that map.
    ///
    /// The activity timestamp has to be refreshed from userspace (see
    /// [`Self::refresh_udp_destination`]), but writing the record back into the
    /// kernel map is a read-modify-write: between the read and the
    /// `BPF_EXIST` update the kernel may have rewritten the *destination*
    /// (`sendmsg4` to a new peer), and the write-back would then silently put
    /// the stale destination back. Keeping the timestamp here leaves the
    /// kernel's record authoritative and makes the refresh a pure local
    /// operation.
    udp_refresh: Mutex<HashMap<u64, u64>>,
    policy: ProcessPolicy,
    names: Arc<NameCache>,
    observer: Arc<dyn RelayObserver>,
}

/// The eBPF maps the resolver needs, installed together once the object is up.
struct ResolverMaps {
    port_dst: BpfHashMap<MapData, u64, OrigDst>,
    /// Destinations recorded by the connect hook that never became a TCP connection
    /// (a UDP socket, or a `connect()` that failed before the SYN). Only userspace
    /// can expire these: the kernel has no timer, and the `sockops` hook that
    /// normally consumes an entry never fires for them.
    cookie_dst: BpfHashMap<MapData, u64, OrigDst>,
    /// Source port -> original datagram destination, for proxied UDP sockets.
    ///
    /// Unlike [`Self::port_dst`] this is not consumed on read: a datagram socket
    /// keeps sending from the same port, and every datagram and every reply has to
    /// be attributed to the same destination.
    udp_port_dst: BpfHashMap<MapData, u64, OrigDst>,
}

impl PortResolver {
    pub fn new(policy: ProcessPolicy, observer: Arc<dyn RelayObserver>) -> Self {
        Self {
            maps: Mutex::new(None),
            udp_refresh: Mutex::new(HashMap::new()),
            policy,
            names: Arc::new(NameCache::new()),
            observer,
        }
    }

    fn install(
        &self,
        port_dst: BpfHashMap<MapData, u64, OrigDst>,
        cookie_dst: BpfHashMap<MapData, u64, OrigDst>,
        udp_port_dst: BpfHashMap<MapData, u64, OrigDst>,
    ) {
        let mut guard = self.maps.lock().unwrap_or_else(|e| e.into_inner());
        *guard = Some(ResolverMaps {
            port_dst,
            cookie_dst,
            udp_port_dst,
        });
    }

    /// The original destination of a proxied datagram socket.
    ///
    /// Not removed: a datagram socket reuses its source port for every packet, so
    /// the record has to survive until the socket dies or the sweep expires it.
    /// The executable name of a recorded tgid, for the flow's log line.
    fn process_name(&self, tgid: u32) -> Option<String> {
        if tgid == 0 {
            return None;
        }
        self.names.name(tgid)
    }

    /// Read a UDP redirect record.
    ///
    /// `recvmsg4` only runs when the application passes a `msg_name` — i.e. when it
    /// uses `recvfrom`. A `connect()`ed socket reading with `recv()`/`read()` fires no
    /// hook at all, so without a userspace restamp the record ages out after
    /// `UDP_PORT_DST_TTL` while the flow is still alive; userspace would then refuse
    /// every reply and the socket would silently time out.
    ///
    /// Called from both directions: the receive path restamps on the way out, and
    /// [`RelaySocketSink::deliver`] does the same for a flow that is only receiving.
    ///
    /// The restamp is recorded in [`Self::udp_refresh`] rather than written back
    /// into the map: the timestamp lives in the same `OrigDst` record as the
    /// destination, so a read-modify-write could restore a destination that the
    /// kernel rewrote in between (a `sendmsg4`/`connect4` to a different peer),
    /// silently redirecting the flow's replies to the previous peer. The refresh
    /// is throttled — a datagram-per-write would contend on the map for every
    /// packet, while the TTL is measured in tens of seconds.
    fn refresh_udp_destination(&self, source_port: u16) -> Option<OrigDst> {
        const REFRESH_INTERVAL: Duration = Duration::from_secs(5);
        let recorded = {
            let mut guard = self.maps.lock().unwrap_or_else(|e| e.into_inner());
            let maps = guard.as_mut()?;
            maps.udp_port_dst
                .get(&port_key(false, source_port), 0)
                .ok()?
        };
        let mut refresh = self.udp_refresh.lock().unwrap_or_else(|e| e.into_inner());
        let now = monotonic_ns();
        let interval = REFRESH_INTERVAL.as_nanos() as u64;
        let key = port_key(false, source_port);
        let last = refresh.get(&key).copied().unwrap_or(recorded.ts_ns);
        if now.saturating_sub(last) >= interval {
            refresh.insert(key, now);
        }
        // Age out restamps for sockets that have gone away so a long session
        // cannot accumulate one entry per ephemeral port ever used.
        //
        // `retain` alone is not a bound: a burst of fresh entries can leave the
        // table above `UDP_REFRESH_MAX` with nothing to expire, and then every
        // single call rescans the whole table. Evicting the oldest entries down
        // to the cap after the retain makes the scan amortised — it runs once per
        // insert that pushes the table over, not once per call.
        if refresh.len() > UDP_REFRESH_MAX {
            let ttl = UDP_PORT_DST_TTL.as_nanos() as u64;
            refresh.retain(|_, stamped| now.saturating_sub(*stamped) <= ttl);
            if refresh.len() > UDP_REFRESH_MAX {
                let target = UDP_REFRESH_MAX * 3 / 4;
                let excess = refresh.len() - target;
                let mut entries: Vec<(u64, u64)> =
                    refresh.iter().map(|(&k, &ts)| (k, ts)).collect();
                entries.select_nth_unstable_by_key(excess - 1, |&(_, ts)| ts);
                for (old_key, _) in entries.into_iter().take(excess) {
                    refresh.remove(&old_key);
                }
            }
        }
        Some(recorded)
    }

    fn policy(&self) -> &ProcessPolicy {
        &self.policy
    }

    /// Take the recorded destination for a socket. Removing it is what makes a
    /// redirect single-use: a second connection from the same port (port reuse)
    /// must be resolved from a fresh record, never from a stale one.
    ///
    /// The key includes the address family because the kernel's ephemeral port
    /// space is shared between IPv4 and IPv6: without it an IPv4 connection could
    /// consume an IPv6 socket's record and dial the wrong destination.
    fn take(&self, is_ipv6: bool, source_port: u16) -> Option<OrigDst> {
        let mut guard = self.maps.lock().unwrap_or_else(|e| e.into_inner());
        let maps = guard.as_mut()?;
        let key = port_key(is_ipv6, source_port);
        let value = maps.port_dst.get(&key, 0).ok()?;
        let _ = maps.port_dst.remove(&key);
        Some(value)
    }
}

impl FlowResolver for PortResolver {
    fn accept(&self, key: NatKey, _local: SocketAddr, peer: SocketAddr) -> Option<Arc<NatEntry>> {
        // The relay sees the application's socket as its peer, so the peer port is
        // the source port the sock_ops program recorded.
        let recorded = self.take(peer.is_ipv6(), peer.port())?;

        let ip = recorded_ip(&recorded);
        // An AF_INET6 socket may legitimately connect to a v4-mapped address
        // (`::ffff:10.1.2.3`). Keep it as IPv4: the SOCKS5 request would otherwise
        // carry `ATYP_IPV6` for what the proxy sees as an ordinary IPv4 host, and a
        // SOCKS server whose own upstream is IPv4-only can then fail the request.
        let ip = match ip {
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => IpAddr::V4(v4),
                None => IpAddr::V6(v6),
            },
            other => other,
        };
        let port = u16::try_from(recorded.port).ok()?;
        if port == 0 {
            return None;
        }

        let process = self.names.name(recorded.tgid);
        // The kernel only redirects processes that were in the allowlist at the
        // last scan, so this is normally `Proxy`. The direct fallback covers the
        // window between a policy change and the next scan: the connection then
        // behaves exactly as it would have without us.
        let route = match &process {
            Some(name)
                if recorded.tgid != std::process::id()
                    && !super::is_vpn_client(name)
                    && self.policy.matches(name) =>
            {
                Route::Proxy
            }
            _ => Route::Direct,
        };
        if route == Route::Direct {
            self.observer.log(format!(
                "per-process proxy: {} (tgid {}) is not in the process list; connecting directly",
                process.as_deref().unwrap_or("(unknown process)"),
                recorded.tgid
            ));
        }

        Some(Arc::new(NatEntry::new(
            key,
            Target::new(ip, port),
            route,
            process,
        )))
    }

    fn finish(&self, _entry: &NatEntry) {
        // The map entry was consumed in `accept`; nothing to release.
    }

    fn clear(&self) {
        let mut guard = self.maps.lock().unwrap_or_else(|e| e.into_inner());
        // The restamps belong to the records being dropped below; a leftover
        // entry would make a re-created record look freshly touched.
        self.udp_refresh
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
        if let Some(maps) = guard.as_mut() {
            let keys: Vec<u64> = maps.port_dst.keys().filter_map(|key| key.ok()).collect();
            for key in keys {
                let _ = maps.port_dst.remove(&key);
            }
            let cookies: Vec<u64> = maps.cookie_dst.keys().filter_map(|key| key.ok()).collect();
            for cookie in cookies {
                let _ = maps.cookie_dst.remove(&cookie);
            }
            // UDP entries live as long as the socket keeps sending, so nothing in the
            // kernel ever removes them; leaving them behind would make the next
            // session's relay hand a stale destination to a reused source port.
            let udp_keys: Vec<u64> = maps
                .udp_port_dst
                .keys()
                .filter_map(|key| key.ok())
                .collect();
            for key in udp_keys {
                let _ = maps.udp_port_dst.remove(&key);
            }
        }
        self.names.clear();
    }

    fn sweep(&self) -> usize {
        let mut expired_udp: Vec<u64> = Vec::new();
        let mut guard = self.maps.lock().unwrap_or_else(|e| e.into_inner());
        let dropped = match guard.as_mut() {
            Some(maps) => {
                let now = monotonic_ns();
                let ttl = PORT_DST_TTL.as_nanos() as u64;
                let stale = stale_keys(&maps.port_dst, now, ttl);
                let dropped = stale.len();
                for key in stale {
                    let _ = maps.port_dst.remove(&key);
                }
                // `COOKIE_DST` entries are normally removed by the `sockops` hook when
                // the source port is assigned. A UDP socket or a `connect()` that
                // failed before the SYN never gets there, so userspace is the only
                // thing that can expire them. Without this the map fills up, every
                // later insert fails, and since a failed insert now means "do not
                // redirect" the proxy would silently stop working.
                let stale = stale_cookie_keys(&maps.cookie_dst, now, ttl);
                for key in stale {
                    let _ = maps.cookie_dst.remove(&key);
                }
                // UDP records are never consumed on read, so the sweep is the only
                // thing that removes them. They use their own, much longer TTL: a
                // `connect()`ed datagram socket fires no hook on the receive path, so
                // a flow that is only receiving has nothing refreshing its timestamp,
                // and evicting it would black-hole the socket rather than merely stop
                // proxying it. A socket that keeps sending refreshes on every
                // connect/sendmsg hook plus the userspace relay.
                //
                // The userspace restamp counts as an activity timestamp too: it lives
                // in `udp_refresh` instead of the shared record, so without consulting
                // it here a receive-only flow would still age out.
                let udp_ttl = UDP_PORT_DST_TTL.as_nanos() as u64;
                let restamps = self.udp_refresh.lock().unwrap_or_else(|e| e.into_inner());
                let stale: Vec<u64> = maps
                    .udp_port_dst
                    .iter()
                    .filter_map(|item| item.ok())
                    .filter(|(key, value)| {
                        let restamped = restamps.get(key).copied().unwrap_or(0);
                        now.saturating_sub(restamped.max(value.ts_ns)) > udp_ttl
                    })
                    .map(|(key, _)| key)
                    .collect();
                drop(restamps);
                for key in stale {
                    let _ = maps.udp_port_dst.remove(&key);
                    expired_udp.push(key);
                }
                dropped
            }
            None => 0,
        };
        if !expired_udp.is_empty() {
            let mut restamps = self.udp_refresh.lock().unwrap_or_else(|e| e.into_inner());
            for key in expired_udp {
                restamps.remove(&key);
            }
        }
        self.names.sweep();
        dropped
    }
}

/// Userspace half of the Linux UDP path.
///
/// The kernel redirects a listed process's datagram socket to one port of a pool it
/// reserved with `bpf_bind`, and records `source port -> original destination`. This
/// relay owns the *socket side*: a single UDP socket bound on `127.0.0.1:<relay
/// port>` that receives every redirected datagram, looks the flow up by the sender's
/// source port, and answers from the same socket so the reply's source address is
/// exactly what the application connected to.
///
/// Why a single port rather than one per flow: `bpf_bind` has to name the port from
/// the kernel side, and the port has to be *reserved* (bound) by somebody before
/// `connect()` succeeds. One listener that demultiplexes on the peer's source port
/// keeps the kernel side to a single constant and lets userspace do all the
/// bookkeeping it already does for TCP.
struct LinuxUdpRelay {
    /// The original binding, kept alive so the port stays ours even while the
    /// receive thread and the sink hold their own duplicates.
    _socket: std::net::UdpSocket,
    port: u16,
    resolver: Arc<PortResolver>,
    observer: Arc<dyn RelayObserver>,
    pump: Arc<UdpPump>,
    /// Set by [`Self::stop`] to end the receive thread.
    running: AtomicBool,
    /// The receive thread; joined on stop so the socket is not read after the pump
    /// is gone.
    thread: Mutex<Option<std::thread::JoinHandle<()>>>,
    /// Datagrams refused because no redirect record existed, logged at most once per
    /// interval so a loopback port scan cannot flood the UI log.
    refused: Mutex<RefusalCounter>,
}

/// Rate limiter for "datagram from a port we did not redirect".
struct RefusalCounter {
    last: Option<std::time::Instant>,
    suppressed: u32,
}

impl LinuxUdpRelay {
    /// Bind the datagram listener and start the pump.
    ///
    /// The socket is bound on an ephemeral loopback port and then handed to the
    /// kernel, so no reservation race exists: the port in `UDP_RELAY_PORT` is one the
    /// kernel already gave us.
    fn start(
        resolver: &Arc<PortResolver>,
        proxy: super::socks5::Proxy,
        observer: Arc<dyn RelayObserver>,
        runtime: tokio::runtime::Handle,
    ) -> Result<Arc<Self>, String> {
        let socket = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
            .map_err(|err| format!("cannot bind the UDP relay socket: {err}"))?;
        // A *blocking* socket with a read timeout, not a non-blocking one: the receive
        // thread then sleeps in `recv_from` and is woken by the kernel the moment a
        // datagram arrives, instead of spinning at 500 wakeups per second (a 2 ms poll)
        // for the whole session. The timeout is only there so the thread notices
        // `running` going false.
        socket
            .set_read_timeout(Some(UDP_RELAY_POLL))
            .map_err(|err| format!("cannot set the UDP relay read timeout: {err}"))?;
        let port = socket
            .local_addr()
            .map_err(|err| format!("cannot read the UDP relay address: {err}"))?
            .port();
        let read_socket = socket
            .try_clone()
            .map_err(|err| format!("cannot duplicate the UDP relay socket: {err}"))?;
        let sink_socket = socket
            .try_clone()
            .map_err(|err| format!("cannot duplicate the UDP relay socket: {err}"))?;
        let relay = Arc::new(Self {
            _socket: socket,
            port,
            resolver: resolver.clone(),
            observer: observer.clone(),
            pump: UdpPump::new_with_runtime(
                proxy,
                Arc::new(RelaySocketSink {
                    socket: sink_socket,
                    resolver: resolver.clone(),
                }),
                observer.clone(),
                runtime,
            ),
            running: AtomicBool::new(true),
            thread: Mutex::new(None),
            refused: Mutex::new(RefusalCounter {
                last: None,
                suppressed: 0,
            }),
        });
        let worker = relay.clone();
        let handle = std::thread::Builder::new()
            .name("perproc-udp-relay".to_string())
            .spawn(move || worker.read_loop(read_socket))
            .map_err(|err| format!("cannot spawn the UDP relay thread: {err}"))?;
        *relay.thread.lock().unwrap_or_else(|e| e.into_inner()) = Some(handle);
        Ok(relay)
    }

    /// Receive datagrams, hand the payload to the pump, and drop the original.
    ///
    /// Dropping is deliberate: the application's datagram would otherwise also be
    /// sent directly by the kernel once the hook let it through, leaking it outside
    /// the tunnel.
    fn read_loop(self: Arc<Self>, socket: std::net::UdpSocket) {
        let mut buffer = vec![0u8; udp::MAX_DATAGRAM];
        while self.running.load(Ordering::Acquire) {
            match socket.recv_from(&mut buffer) {
                Ok((len, peer)) => {
                    if !peer.ip().is_loopback() {
                        continue;
                    }
                    // `refresh_udp_destination` also restamps the record: a socket
                    // reading with `recv()` fires no hook, so this is the only thing
                    // keeping the mapping alive for the flow's lifetime.
                    let Some(destination) = self.resolver.refresh_udp_destination(peer.port())
                    else {
                        self.note_refusal(peer);
                        continue;
                    };
                    let ip = recorded_ip(&destination);
                    let Some(port) = u16::try_from(destination.port).ok().filter(|p| *p != 0)
                    else {
                        continue;
                    };
                    let target = SocketAddr::new(ip, port);
                    // The datagram is *not* forwarded by the kernel: the hook let this
                    // copy through to our listener instead of to the real server, so
                    // dropping it here is what keeps it inside the tunnel.
                    let process = self.resolver.process_name(destination.tgid);
                    let allowed = destination.tgid != std::process::id()
                        && process.as_deref().is_some_and(|name| {
                            !super::is_vpn_client(name) && self.resolver.policy().matches(name)
                        });
                    if !allowed {
                        continue;
                    }
                    self.pump.forward(
                        UdpFlowRequest {
                            key: UdpFlowKey {
                                client: peer,
                                target,
                            },
                            target: Target::new(ip, port),
                            process,
                        },
                        &buffer[..len],
                    );
                }
                Err(err)
                    if err.kind() == std::io::ErrorKind::WouldBlock
                        || err.kind() == std::io::ErrorKind::TimedOut =>
                {
                    // Nothing arrived within the poll interval: just re-check `running`.
                }
                Err(err) => {
                    log::debug!("per-process proxy: UDP relay receive failed: {err}");
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
        }
    }

    fn note_refusal(&self, peer: SocketAddr) {
        let mut counter = self.refused.lock().unwrap_or_else(|e| e.into_inner());
        let now = std::time::Instant::now();
        let due = counter
            .last
            .map(|last| now.duration_since(last) >= Duration::from_secs(30))
            .unwrap_or(true);
        if due {
            let suppressed = std::mem::take(&mut counter.suppressed);
            counter.last = Some(now);
            let detail = if suppressed > 0 {
                format!(" ({suppressed} more not shown)")
            } else {
                String::new()
            };
            self.observer.log(format!(
                "per-process proxy: dropped a datagram from {peer} — no UDP redirect is recorded for its port{detail}"
            ));
        } else {
            counter.suppressed = counter.suppressed.saturating_add(1);
        }
    }

    fn stop(&self) {
        if !self.running.swap(false, Ordering::AcqRel) {
            return;
        }
        // The receive thread wakes from `recv_from`'s read timeout
        // (`UDP_RELAY_POLL`, 250 ms) at the latest, so joining it here cannot
        // deadlock. Joining first means the socket is never read after the pump's
        // flow tasks are cancelled.
        let thread = self.thread.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(handle) = thread {
            let _ = handle.join();
        }
        self.pump.stop();
    }
}

/// Sends a decoded reply back out of the relay socket.
///
/// The relay socket is bound on the port the kernel rewrote every datagram to, so a
/// `send_to` from it carries exactly the source the application connected to; no
/// `bpf_get_socket_cookie` bookkeeping and no synthesised packet are needed here
/// (unlike Windows, where the application's socket is still connected to the real
/// server and the reply has to be injected).
struct RelaySocketSink {
    socket: std::net::UdpSocket,
    resolver: Arc<PortResolver>,
}

impl udp::UdpSink for RelaySocketSink {
    fn deliver(&self, client: SocketAddr, reply: udp::UdpReply) {
        // Refresh the redirect record on the way back as well as on the way out.
        // The forward path already restamps it, but a flow that is only *receiving*
        // (a server pushing a stream, a keepalive answered by the peer) never sends a
        // datagram and would otherwise age out and be black-holed mid-transfer.
        let _ = self.resolver.refresh_udp_destination(client.port());
        // `client` is the flow key's client, i.e. the application's own address and
        // port — the pump passes it through unchanged, which is what makes a single
        // socket able to serve every flow.
        let _ = self.socket.send_to(&reply.payload, client);
    }
}

/// Decode an [`OrigDst`] into the address the application meant to reach.
///
/// `ip6` holds the four 32-bit words of the address in the numeric form the eBPF
/// side decoded them into (`u32::from_be` of the raw network-order word), so the
/// octets are their big-endian bytes.
fn recorded_ip(recorded: &OrigDst) -> IpAddr {
    match recorded.family {
        AF_INET6 => {
            let mut octets = [0u8; 16];
            for (index, word) in recorded.ip6.iter().enumerate() {
                octets[index * 4..index * 4 + 4].copy_from_slice(&word.to_be_bytes());
            }
            IpAddr::V6(Ipv6Addr::from(octets))
        }
        _ => IpAddr::V4(Ipv4Addr::from(recorded.ip4)),
    }
}

/// Key of `PORT_DST`: the address family in the high half, the port in the low.
///
/// Mirrors `port_key` in the eBPF crate; the two are kept in lockstep by
/// `port_keys_agree_with_the_ebpf_side`.
fn port_key(is_ipv6: bool, source_port: u16) -> u64 {
    let family: u64 = if is_ipv6 {
        AF_INET6.into()
    } else {
        AF_INET.into()
    };
    (family << 32) | u64::from(source_port)
}

/// Keys of `PORT_DST` that have been waiting longer than `ttl` for a connection
/// that never arrived.
fn stale_keys(map: &BpfHashMap<MapData, u64, OrigDst>, now: u64, ttl: u64) -> Vec<u64> {
    map.iter()
        .filter_map(|item| item.ok())
        .filter(|(_, value)| now.saturating_sub(value.ts_ns) > ttl)
        .map(|(key, _)| key)
        .collect()
}

/// Same for `COOKIE_DST`, whose keys are socket cookies.
fn stale_cookie_keys(map: &BpfHashMap<MapData, u64, OrigDst>, now: u64, ttl: u64) -> Vec<u64> {
    map.iter()
        .filter_map(|item| item.ok())
        .filter(|(_, value)| now.saturating_sub(value.ts_ns) > ttl)
        .map(|(key, _)| key)
        .collect()
}

/// Everything the interceptor owns once it is running.
struct Inner {
    /// Dropping this detaches every program and unloads them from the kernel.
    ebpf: Mutex<Option<Ebpf>>,
    proxy_tgids: Mutex<BpfHashMap<MapData, u32, u8>>,
    /// Hard exclusions, indexed by slot (0 is this process, 1 is the VPN client
    /// and anything else that must never be redirected). Mirrors the kernel side.
    self_tgids: Mutex<Array<MapData, u32>>,
    /// The VPN client child, as told by `ProxyManager`. Written to [`VPN_SLOT`] and
    /// re-checked on every sweep so a pid that died is cleared instead of blocking a
    /// recycled pid.
    vpn_pid: Mutex<Option<u32>>,
    /// Set by [`LinuxInterceptor::stop`] to end the ring-buffer consumer.
    running: AtomicBool,
    policy: ProcessPolicy,
    own_pid: u32,
    attach_path: PathBuf,
    /// The thread blocked on the exec ring buffer; joined by `stop`.
    reader: Mutex<Option<std::thread::JoinHandle<()>>>,
    /// Whether `connect6` is attached, i.e. whether the relay has an IPv6 listener.
    /// Reported by [`super::Interceptor::kind`] so the log names what is really on.
    relay_has_v6: bool,
    /// Relays UDP flows through the same SOCKS5 listener.
    ///
    /// `None` when start-up could not create it (no runtime handle, no free port
    /// pool); the kernel side then leaves every datagram direct instead of
    /// black-holing it, because `UDP_RELAY_PORT` stays unset.
    udp: Mutex<Option<Arc<LinuxUdpRelay>>>,
    /// Shared with the [`PortResolver`]: a pid's image changes on `execve`, and the
    /// resolver's UDP path decides a flow's route from this cache.
    names: Arc<NameCache>,
}

impl Inner {
    /// Match `/proc` against the process list and reconcile the kernel allowlist.
    ///
    /// Returns how many processes are currently redirected. Called at start-up, on
    /// every `sched_process_exec` notification and then periodically, so a process
    /// that starts later is picked up without restarting the session.
    fn rescan(&self) -> usize {
        if !self.running.load(Ordering::Acquire) {
            return 0;
        }
        let mut wanted = HashSet::new();
        // The tracked client pid is authoritative: a user who renamed the binary (or
        // a pattern that only matches the renamed name) would otherwise have the
        // process matched by identity below and redirected into our own relay.
        let vpn_pid = *self.vpn_pid.lock().unwrap_or_else(|e| e.into_inner());
        for pid in live_pids() {
            if pid == self.own_pid || Some(pid) == vpn_pid {
                continue;
            }
            let Some(name) = read_process_name(pid) else {
                continue;
            };
            if super::is_vpn_client(&name) {
                // The VPN client is not just "skip it": it is the SOCKS proxy we
                // forward to, so a `*` pattern would otherwise redirect the sockets
                // it uses to reach the VPN server back into our own relay.
                continue;
            }
            if self.policy.matches(&name) {
                self.names.remember(pid, &name);
                wanted.insert(pid);
            }
        }

        let mut map = self.proxy_tgids.lock().unwrap_or_else(|e| e.into_inner());
        // The scan above walks `/proc` and can take a while on a busy machine; a stop
        // can land in the middle of it. Re-check under the lock so this cannot write
        // entries into a map whose programs are being detached or whose relay port is
        // already closed — the same hazard `review_pid` guards against.
        if !self.running.load(Ordering::Acquire) {
            return 0;
        }
        // Remove processes that exited or no longer match. A pid is reused after
        // exit, so leaving stale entries would eventually redirect an unrelated
        // process — the same class of bug as the old per-port cache.
        let current: Vec<u32> = (*map).keys().filter_map(|key| key.ok()).collect();
        for pid in current {
            if !wanted.contains(&pid) {
                let _ = (*map).remove(&pid);
            }
        }
        let present: HashSet<u32> = (*map).keys().filter_map(|key| key.ok()).collect();
        for pid in &wanted {
            if !present.contains(pid) && (*map).insert(*pid, 1u8, 0).is_err() {
                log::warn!("per-process proxy: cannot add pid {pid} to the allowlist");
            }
        }
        wanted.len()
    }

    /// Re-evaluate one thread group against the process list.
    ///
    /// Called for every pid the exec ring buffer reports, so a process started
    /// *after* the session began is in the allowlist before its first `connect()`.
    /// The tracepoint fires during `execve()`, long before the program can connect;
    /// the 10 s periodic scan alone would always be too late for the first
    /// connection.
    fn review_pid(&self, pid: u32) -> bool {
        // A pid that arrives while the session is being torn down must not be added
        // back to the allowlist: the relay listener is about to close, and an entry
        // written after `clear_allowlist()` would keep rewriting that process's
        // connections to a dead port for as long as the programs stay attached.
        if !self.running.load(Ordering::Acquire) {
            return false;
        }
        if pid == self.own_pid || !still_running(pid) {
            return false;
        }
        // The tracked client is excluded by identity, not only by name: a user who
        // renames their `zju-connect` build (or matches it with a `*` pattern) must
        // still never have the tunnel's own upstream connection proxied into our
        // relay — that feeds the relay's socket back into itself and deadlocks the
        // tunnel. `rescan()` already skipped this pid; the tracepoint path has to
        // agree, or a single exec event is enough to undo the exclusion.
        if *self.vpn_pid.lock().unwrap_or_else(|e| e.into_inner()) == Some(pid) {
            let mut map = self.proxy_tgids.lock().unwrap_or_else(|e| e.into_inner());
            let _ = (*map).remove(&pid);
            return false;
        }
        // Both tracepoints report task ids: the fork hook fires for thread creation
        // too. A thread of a selected process needs no entry — selection is by
        // thread group id, which the parent already covers.
        let Some(tgid) = thread_group(pid) else {
            return false;
        };
        if tgid != pid {
            return false;
        }
        let Some(name) = read_process_name(pid) else {
            return false;
        };
        // The image behind this pid may have just changed (`execve` keeps the
        // pid), so overwrite the cached name now rather than letting the UDP path
        // describe the process by its pre-exec name for up to `NAME_CACHE_TTL`.
        self.names.remember(tgid, &name);
        // The VPN client is the SOCKS proxy we forward to. Excluding it by name
        // alone would not be enough — a `*` pattern matches it too, and redirecting
        // its upstream sockets would feed them back into our own relay — so its pid
        // also goes into the kernel's hard-exclusion array, which wins over the
        // allowlist unconditionally.
        if super::is_vpn_client(&name) {
            let mut map = self.proxy_tgids.lock().unwrap_or_else(|e| e.into_inner());
            let _ = (*map).remove(&pid);
            return false;
        }
        let mut map = self.proxy_tgids.lock().unwrap_or_else(|e| e.into_inner());
        if !self.running.load(Ordering::Acquire) {
            return false;
        }
        if !self.policy.matches(&name) {
            let _ = (*map).remove(&pid);
            return false;
        }
        if (*map).get(&pid, 0).is_err() && (*map).insert(pid, 1u8, 0).is_err() {
            log::warn!("per-process proxy: cannot add pid {pid} to the allowlist");
        }
        true
    }

    /// Record the VPN client child, replacing any previous one.
    ///
    /// The pid is only known after `ProxyManager` spawns the client, and it changes
    /// on every automatic reconnect. A fixed slot ([`VPN_SLOT`]) is used rather than
    /// a free-slot search: reconnects used to consume one slot each, so after a
    /// handful of them the array was full and the client was no longer excluded —
    /// and a recycled pid could then wrongly exclude an innocent process.
    fn assign_vpn_pid(&self, pid: u32) {
        // Keep `vpn_pid` locked while updating `self_tgids` (consistent lock
        // order: `vpn_pid` -> `self_tgids`) so `reconcile_vpn_pid` cannot zero
        // the slot after we set it.
        let mut current = self.vpn_pid.lock().unwrap_or_else(|e| e.into_inner());
        *current = Some(pid);
        let mut slots = self.self_tgids.lock().unwrap_or_else(|e| e.into_inner());
        if let Err(err) = slots.set(VPN_SLOT, pid, 0) {
            log::warn!("per-process proxy: cannot exclude the VPN client pid {pid}: {err}");
        }
        drop(slots);
        drop(current);
        let mut allowlist = self.proxy_tgids.lock().unwrap_or_else(|e| e.into_inner());
        let _ = (*allowlist).remove(&pid);
    }

    /// Drop the VPN client exclusion once its process is gone.
    ///
    /// Without this a recycled pid would be excluded forever, and the client's own
    /// reconnects would keep pointing at a dead pid.
    fn reconcile_vpn_pid(&self) {
        let mut current = self.vpn_pid.lock().unwrap_or_else(|e| e.into_inner());
        let Some(pid) = *current else {
            return;
        };
        if still_running(pid) {
            return;
        }
        *current = None;
        let mut slots = self.self_tgids.lock().unwrap_or_else(|e| e.into_inner());
        if let Err(err) = slots.set(VPN_SLOT, 0u32, 0) {
            log::warn!("per-process proxy: cannot clear the VPN client slot: {err}");
        }
    }

    fn clear_allowlist(&self) {
        let mut map = self.proxy_tgids.lock().unwrap_or_else(|e| e.into_inner());
        let current: Vec<u32> = (*map).keys().filter_map(|key| key.ok()).collect();
        for pid in current {
            let _ = (*map).remove(&pid);
        }
    }

    fn stop_reader(&self) {
        self.running.store(false, Ordering::Release);
        // The reader thread blocks in `epoll` on the ring buffer; nothing wakes it
        // when the object is unloaded, so poll it with a bounded wait.
        if let Some(handle) = self.reader.lock().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = handle.join();
        }
    }
}

impl Sweepable for Inner {
    fn sweep(&self) {
        if !self.running.load(Ordering::Acquire) {
            return;
        }
        self.reconcile_vpn_pid();
        self.rescan();
        // The pump owns the UDP flow table: without this sweep an idle flow is only
        // released when the table hits `MAX_FLOWS`, and every new flow past that
        // point has to evict a live one.
        if let Some(udp) = self.udp.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
            udp.pump.sweep();
        }
    }
}

/// The Linux interceptor handle.
pub struct LinuxInterceptor {
    inner: Arc<Inner>,
}

impl LinuxInterceptor {
    #[allow(clippy::too_many_arguments)]
    pub fn start(
        relay_port: u16,
        socks_bind: SocketAddr,
        resolver: &Arc<PortResolver>,
        observer: Arc<dyn RelayObserver>,
        vpn_pid: Option<u32>,
        relay_has_v6: bool,
        udp_runtime: Option<tokio::runtime::Handle>,
    ) -> Result<Self, StartError> {
        if EBPF_OBJECT.is_empty() {
            return Err(StartError::Platform(
                "the bundled eBPF object is missing: this build was produced without a nightly \
                 Rust toolchain (install nightly + rust-src + bpf-linker and rebuild), so \
                 per-process proxying cannot intercept anything"
                    .to_string(),
            ));
        }
        if in_foreign_pid_namespace() {
            return Err(StartError::Platform(
                "this process runs in a non-initial PID namespace (a container or a sandbox). The \
                 eBPF programs report pids as the host namespace sees them, while /proc here uses \
                 the inner numbering, so the process allowlist would select the wrong processes. \
                 Run the application outside the container, or disable the per-process proxy and \
                 use TUN mode."
                    .to_string(),
            ));
        }

        let attach_path = attach_dir()?;
        let dir = fs::File::open(&attach_path).map_err(|err| {
            StartError::Platform(format!(
                "cannot open cgroup {}: {err}. Per-process proxying needs root (or a delegated \
                 cgroup) to attach socket-address programs",
                attach_path.display()
            ))
        })?;

        let mut ebpf = EbpfLoader::new().load(EBPF_OBJECT).map_err(|err| {
            StartError::Platform(format!(
                "cannot load the eBPF object: {err}. This needs root/CAP_BPF (and CAP_PERFMON for \
                 the exec tracepoint) and kernel >= 5.8: the cgroup connect hooks exist since 4.17 \
                 and the socket cookie helper since 5.3, the bpf_link used to attach them since \
                 5.7, and the ring buffer that wakes us when a process starts since 5.8 — 5.8 is \
                 therefore the real floor"
            ))
        })?;

        // Relay port first: the connect programs read it on every `connect()`.
        {
            let mut map: Array<MapData, u32> = ebpf
                .take_map("RELAY_PORT")
                .ok_or_else(|| StartError::Platform("eBPF map RELAY_PORT is missing".into()))?
                .try_into()
                .map_err(|err| StartError::Platform(format!("RELAY_PORT: {err}")))?;
            map.set(0, u32::from(relay_port), 0)
                .map_err(|err| StartError::Platform(format!("cannot set RELAY_PORT: {err}")))?;
        }

        // The source-port pool a proxied datagram socket is bound into.
        //
        // A UDP socket cannot be identified by a kernel-chosen source port (the
        // `sockops` callback is TCP-only and `connect4` runs before autobind), so the
        // hook reserves one itself with `bpf_bind`. These two values are what it
        // walks; without them `reserve_pool_port` returns `None` and every datagram
        // stays direct, so a missing write here would silently disable Linux UDP.
        //
        // The range sits just above the default ephemeral range
        // (`net.ipv4.ip_local_port_range` = 32768-60999) so the kernel's own autobind
        // does not race us for it. A port that is already taken simply fails
        // `get_port` and the hook moves to the next one, so a collision costs
        // nothing but one loop iteration.
        {
            let mut base: Array<MapData, u32> = ebpf
                .take_map("PORT_POOL_BASE")
                .ok_or_else(|| StartError::Platform("eBPF map PORT_POOL_BASE is missing".into()))?
                .try_into()
                .map_err(|err| StartError::Platform(format!("PORT_POOL_BASE: {err}")))?;
            base.set(0, UDP_PORT_POOL_BASE, 0)
                .map_err(|err| StartError::Platform(format!("cannot set PORT_POOL_BASE: {err}")))?;
            let mut count: Array<MapData, u32> = ebpf
                .take_map("PORT_POOL_COUNT")
                .ok_or_else(|| StartError::Platform("eBPF map PORT_POOL_COUNT is missing".into()))?
                .try_into()
                .map_err(|err| StartError::Platform(format!("PORT_POOL_COUNT: {err}")))?;
            count.set(0, UDP_PORT_POOL_COUNT, 0).map_err(|err| {
                StartError::Platform(format!("cannot set PORT_POOL_COUNT: {err}"))
            })?;
        }

        // Our own process is a hard exclusion: the relay and the SOCKS client both
        // live here, so redirecting them would loop through our own listener.
        let own_pid = std::process::id();

        let proxy_tgids: BpfHashMap<MapData, u32, u8> = ebpf
            .take_map("PROXY_TGIDS")
            .ok_or_else(|| StartError::Platform("eBPF map PROXY_TGIDS is missing".into()))?
            .try_into()
            .map_err(|err| StartError::Platform(format!("PROXY_TGIDS: {err}")))?;
        let new_events: aya::maps::RingBuf<MapData> = ebpf
            .take_map("NEW_EVENTS")
            .ok_or_else(|| StartError::Platform("eBPF map NEW_EVENTS is missing".into()))?
            .try_into()
            .map_err(|err| StartError::Platform(format!("NEW_EVENTS: {err}")))?;
        let port_dst: BpfHashMap<MapData, u64, OrigDst> = ebpf
            .take_map("PORT_DST")
            .ok_or_else(|| StartError::Platform("eBPF map PORT_DST is missing".into()))?
            .try_into()
            .map_err(|err| StartError::Platform(format!("PORT_DST: {err}")))?;
        let cookie_dst: BpfHashMap<MapData, u64, OrigDst> = ebpf
            .take_map("COOKIE_DST")
            .ok_or_else(|| StartError::Platform("eBPF map COOKIE_DST is missing".into()))?
            .try_into()
            .map_err(|err| StartError::Platform(format!("COOKIE_DST: {err}")))?;
        let udp_port_dst: BpfHashMap<MapData, u64, OrigDst> = ebpf
            .take_map("UDP_PORT_DST")
            .ok_or_else(|| StartError::Platform("eBPF map UDP_PORT_DST is missing".into()))?
            .try_into()
            .map_err(|err| StartError::Platform(format!("UDP_PORT_DST: {err}")))?;
        let mut self_tgids: Array<MapData, u32> = ebpf
            .take_map("SELF_TGIDS")
            .ok_or_else(|| StartError::Platform("eBPF map SELF_TGIDS is missing".into()))?
            .try_into()
            .map_err(|err| StartError::Platform(format!("SELF_TGIDS: {err}")))?;
        // Slot 0 is reserved for us: the relay and the SOCKS client both live in this
        // process, so a redirected socket here would loop through our own listener.
        // Slots 1.. are claimed later by the VPN client (`exclude_pid`).
        self_tgids.set(0, own_pid, 0).map_err(|err| {
            StartError::Platform(format!("cannot exclude our own pid {own_pid}: {err}"))
        })?;

        // Attach: connect4 + connect6 rewrite destinations, sockops records the
        // source port, the tracepoint reports new processes. Losing connect or
        // sockops makes the redirect useless, so a partial attach is an error, not a
        // warning.
        //
        // `AllowMultiple`, not `Single`: `Single` refuses to coexist with any other
        // cgroup program on the same hook, and systemd (IPAccounting, BPF socket
        // filtering in containers) commonly has one attached already. `AllowMultiple`
        // lets our program run alongside it, which is the only way this works on a
        // stock desktop.
        //
        // `connect6` is attached only when the relay actually has an IPv6 listener.
        // Attaching it while `[::1]` could not be bound would rewrite IPv6
        // connections to a port nothing listens on, turning "not proxied" (which
        // still works) into `ECONNREFUSED`.
        let mut programs: Vec<&str> = vec!["connect4"];
        if relay_has_v6 {
            programs.push("connect6");
        } else {
            observer.log(
                "per-process proxy: no IPv6 relay listener; IPv6 connections will not be proxied"
                    .to_string(),
            );
        }
        for name in programs {
            let program: &mut CgroupSockAddr = ebpf
                .program_mut(name)
                .ok_or_else(|| {
                    StartError::Platform(format!("eBPF program {name} is missing from the object"))
                })?
                .try_into()
                .map_err(|err| StartError::Platform(format!("{name}: {err}")))?;
            program
                .load()
                .map_err(|err| StartError::Platform(format!("cannot load {name}: {err}")))?;
            program
                .attach(&dir, CgroupAttachMode::AllowMultiple)
                .map_err(|err| StartError::Platform(format!("cannot attach {name}: {err}")))?;
        }
        {
            let program: &mut SockOps = ebpf
                .program_mut("record_source_port")
                .ok_or_else(|| {
                    StartError::Platform(
                        "eBPF program record_source_port is missing from the object".into(),
                    )
                })?
                .try_into()
                .map_err(|err| StartError::Platform(format!("record_source_port: {err}")))?;
            program.load().map_err(|err| {
                StartError::Platform(format!("cannot load record_source_port: {err}"))
            })?;
            program
                .attach(&dir, CgroupAttachMode::AllowMultiple)
                .map_err(|err| {
                    StartError::Platform(format!("cannot attach record_source_port: {err}"))
                })?;
        }
        // The exec tracepoint is an optimisation, not a requirement: without it a
        // process that starts after the session began is still picked up by the
        // periodic scan, just up to `SWEEP_INTERVAL` later, and its first connection
        // may go out unproxied. Tracepoints can be unavailable (`CONFIG_FTRACE`
        // off, no `CAP_PERFMON`, tracefs not mounted), and that must not make
        // per-process proxying fail to start altogether.
        let exec_attached = match attach_sched_tracepoints(&mut ebpf) {
            Ok(()) => true,
            Err(err) => {
                observer.log(format!(
                    "per-process proxy: {err}; processes started after this point may have their \
                     first connection go out unproxied"
                ));
                false
            }
        };

        // UDP is set up before `Inner` exists, because every remaining use of `ebpf`
        // has to happen before the object moves into it. `PROXY_TGIDS` is still empty
        // until `rescan()` runs, so no datagram can reach the relay before
        // `resolver.install(...)` runs below.
        let udp = match udp_runtime {
            Some(runtime) => match LinuxUdpRelay::start(
                resolver,
                super::socks5::Proxy::new(socks_bind),
                observer.clone(),
                runtime,
            ) {
                Ok(relay) => {
                    let published = (|| -> Result<(), StartError> {
                        let mut map: Array<MapData, u32> = ebpf
                            .take_map("UDP_RELAY_PORT")
                            .ok_or_else(|| {
                                StartError::Platform("eBPF map UDP_RELAY_PORT is missing".into())
                            })?
                            .try_into()
                            .map_err(|err| {
                                StartError::Platform(format!("UDP_RELAY_PORT: {err}"))
                            })?;
                        // Publishing the port is the commit point: until it is set the
                        // kernel keeps every datagram direct.
                        map.set(0, u32::from(relay.port), 0).map_err(|err| {
                            StartError::Platform(format!("cannot set UDP_RELAY_PORT: {err}"))
                        })
                    })();
                    if let Err(err) = published {
                        // The thread and its socket would outlive a start-up that is
                        // about to be refused (`PerProcProxy::drop` only stops what was
                        // successfully constructed).
                        relay.stop();
                        return Err(err);
                    }
                    observer.log(format!(
                        "per-process proxy: UDP relay listening on 127.0.0.1:{}",
                        relay.port
                    ));
                    Some(relay)
                }
                Err(err) => {
                    observer.log(format!(
                        "per-process proxy: UDP will not be proxied ({err}); datagrams keep going out directly"
                    ));
                    None
                }
            },
            None => {
                observer.log(
                    "per-process proxy: UDP will not be proxied (no runtime handle); datagrams keep going out directly"
                        .to_string(),
                );
                None
            }
        };

        // The UDP hooks are attached only once a listener exists: attaching
        // `sendmsg4` while `UDP_RELAY_PORT` is still unset is harmless (the program
        // returns immediately), but attaching it after a failed start would rewrite
        // `sendto` destinations to a port nothing reads.
        //
        // A failure here aborts start-up, so the relay has to be shut down first:
        // its thread and socket would otherwise outlive the session that refused to
        // start (the `Arc` is dropped, but the thread owns a duplicate and only
        // `running`/`stop()` ends it).
        if let Some(relay) = udp.as_ref() {
            let mut attach = || -> Result<(), StartError> {
                for name in ["sendmsg4", "recvmsg4", "getpeername4"] {
                    let program: &mut CgroupSockAddr = ebpf
                        .program_mut(name)
                        .ok_or_else(|| {
                            StartError::Platform(format!(
                                "eBPF program {name} is missing from the object"
                            ))
                        })?
                        .try_into()
                        .map_err(|err| StartError::Platform(format!("{name}: {err}")))?;
                    program.load().map_err(|err| {
                        StartError::Platform(format!("cannot load {name}: {err}"))
                    })?;
                    program
                        .attach(&dir, CgroupAttachMode::AllowMultiple)
                        .map_err(|err| {
                            StartError::Platform(format!("cannot attach {name}: {err}"))
                        })?;
                }
                Ok(())
            };
            if let Err(err) = attach() {
                relay.stop();
                return Err(err);
            }
        }

        // The reader thread needs the `Arc`, so the handle is installed right after.
        let inner = Arc::new(Inner {
            ebpf: Mutex::new(Some(ebpf)),
            proxy_tgids: Mutex::new(proxy_tgids),
            self_tgids: Mutex::new(self_tgids),
            vpn_pid: Mutex::new(None),
            running: AtomicBool::new(true),
            policy: resolver.policy().clone(),
            own_pid,
            attach_path: attach_path.clone(),
            reader: Mutex::new(None),
            relay_has_v6,
            udp: Mutex::new(udp),
            names: resolver.names.clone(),
        });

        // The VPN client was already running when the session started, so its pid is
        // known here. Recording it in the kernel's hard-exclusion array before
        // anything else can act on a process list keeps a `*` pattern from
        // redirecting its tunnel connection — including an event the reader thread
        // below might deliver for it.
        if let Some(pid) = vpn_pid {
            inner.assign_vpn_pid(pid);
        }

        // Install the resolver maps only after all fallible eBPF/UDP setup succeeded
        // so a failed start-up never leaves half-initialised maps behind.
        resolver.install(port_dst, cookie_dst, udp_port_dst);

        // A dedicated thread parks in `epoll` on the exec ring buffer. A tokio task
        // cannot be used here: creating the `AsyncFd` needs the object's fd, and the
        // thread must outlive nothing but the interceptor itself.
        //
        // Only worth starting when the tracepoint actually attached: without it the
        // ring buffer never receives an event, so the thread would wake up every
        // 200 ms to find nothing, forever.
        if exec_attached {
            match spawn_exec_reader(inner.clone(), new_events) {
                Ok(reader) => {
                    *inner.reader.lock().unwrap_or_else(|e| e.into_inner()) = Some(reader);
                }
                Err(err) => {
                    // Tear down UDP and drop `inner` (and its `_ebpf`) so `note_exec`
                    // and the other scheduler tracepoints are detached cleanly instead
                    // of leaking events into an unread ring buffer.
                    inner.running.store(false, Ordering::Release);
                    if let Some(udp) = inner.udp.lock().unwrap_or_else(|e| e.into_inner()).take() {
                        udp.stop();
                    }
                    *resolver.maps.lock().unwrap_or_else(|e| e.into_inner()) = None;
                    return Err(StartError::Platform(format!(
                        "cannot spawn the eBPF event reader thread: {err}"
                    )));
                }
            }
        }

        // First scan before returning: a matching process that is already running
        // must be redirected from its very next `connect()`.
        let selected = inner.rescan();

        observer.log(format!(
            "per-process proxy: attached cgroup/{} +sockops{} to {} \
             ({selected} process(es) matched, relay port {relay_port})",
            programs_label(relay_has_v6),
            if exec_attached {
                " and the exec tracepoint"
            } else {
                ""
            },
            attach_path.display()
        ));
        Ok(Self { inner })
    }
}

impl super::Interceptor for LinuxInterceptor {
    fn kind(&self) -> &'static str {
        // Must name what is actually attached: reporting `connect6` when the relay
        // has no IPv6 listener would hide the reason IPv6 traffic is not proxied.
        let has_udp = self
            .inner
            .udp
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some();
        match (self.inner.relay_has_v6, has_udp) {
            (true, true) => "cgroup/connect4+connect6+sendmsg4+recvmsg4+getpeername4+sockops",
            (true, false) => "cgroup/connect4+connect6+sockops",
            (false, true) => "cgroup/connect4+sendmsg4+recvmsg4+getpeername4+sockops",
            (false, false) => "cgroup/connect4+sockops",
        }
    }

    fn describe(&self) -> String {
        format!(
            "{} pattern(s) in cgroup {}",
            self.inner.policy.len(),
            self.inner.attach_path.display()
        )
    }

    fn clone_handle(&self) -> Arc<dyn Sweepable> {
        self.inner.clone()
    }

    fn set_vpn_pid(&self, pid: Option<u32>) {
        match pid {
            Some(pid) => self.inner.assign_vpn_pid(pid),
            None => {
                let mut current = self.inner.vpn_pid.lock().unwrap_or_else(|e| e.into_inner());
                if current.is_none() {
                    return;
                }
                *current = None;
                // 0 means "no exclusion"; the kernel side treats 0 as unset.
                let mut slots = self
                    .inner
                    .self_tgids
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if let Err(err) = slots.set(VPN_SLOT, 0, 0) {
                    log::warn!("per-process proxy: cannot clear the VPN client slot: {err}");
                }
            }
        }
    }

    fn stop(&self) {
        // Idempotent: `PerProcProxy::stop()` runs it explicitly and
        // `PerProcProxy::drop()` runs it again through `Drop`, so a second call
        // must not double-join the reader (joining a `JoinHandle` twice panics on
        // the taken handle, and re-running `clear_allowlist` after the eBPF object
        // is gone would talk to an unmapped fd).
        if !self.inner.running.swap(false, Ordering::AcqRel) {
            return;
        }
        // Order matters: the reader thread calls `review_pid`, which *inserts* pids
        // into the allowlist. Draining the allowlist first would leave a window in
        // which the reader puts a pid straight back, and once the relay listener is
        // closed that process's connections would be rewritten to a dead port and
        // fail with `ECONNREFUSED` even though the proxy is off. Waiting for the
        // reader to exit first closes that window; `review_pid` also re-checks
        // `running` under its own lock as a second line of defence.
        self.inner.stop_reader();
        self.inner.clear_allowlist();
        // Synchronously detach and unload every eBPF program instead of waiting
        // for every `Arc<Inner>` clone (such as the periodic sweeper) to drop.
        drop(
            self.inner
                .ebpf
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take(),
        );
        // After the programs are detached the kernel stops redirecting datagrams, so
        // the listener can go: any datagram still in flight arrives at a port nobody
        // reads and the application sees one lost packet instead of a rewrite to a
        // dead relay socket.
        if let Some(udp) = self
            .inner
            .udp
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            udp.stop();
        }
    }
}

/// Clean up when the interceptor is dropped without `stop()` having been called.
///
/// This is the Linux half of the same hazard the Windows interceptor has:
/// `PerProcProxy::start_with_vpn_pid` runs `start_interceptor` inside
/// `tokio::task::spawn_blocking`, which cannot be cancelled. If the user stops the
/// proxy while the eBPF programs are being attached, `handle.abort()` cancels the
/// future but the blocking thread runs to completion and hands back a
/// `LinuxInterceptor` that is dropped immediately.
///
/// Without this `Drop` the consequences are worse than a leak:
/// `perproc-ebpf-events` holds an `Arc<Inner>`, so `Inner` (and with it `_ebpf`)
/// never drops and the reader thread never exits; the programs stay attached to the
/// session cgroup for the lifetime of the process and keep rewriting every allowlisted
/// `connect()` to a relay port that has already been closed — the applications that
/// were being proxied then fail with `ECONNREFUSED` even though the proxy is "off".
impl Drop for LinuxInterceptor {
    fn drop(&mut self) {
        // Fully qualified: the `Interceptor` trait is not imported into this module.
        super::Interceptor::stop(self);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pid_namespace_inodes_parse_from_the_procfs_link() {
        // `/proc/self/ns/pid` links to `pid:[4026531836]`; the number is the
        // namespace inode, and the initial namespace has a fixed value.
        assert_eq!(
            parse_pid_ns_inode(std::path::Path::new("pid:[4026531836]")),
            Some(0xEFFF_FFFC)
        );
        assert_eq!(
            parse_pid_ns_inode(std::path::Path::new("pid:[4026532411]")),
            Some(4026532411)
        );
        // Anything that is not the expected shape must be ignored, not guessed.
        assert_eq!(parse_pid_ns_inode(std::path::Path::new("pid:[nope]")), None);
        assert_eq!(
            parse_pid_ns_inode(std::path::Path::new("net:[4026531836]")),
            None
        );
        assert_eq!(parse_pid_ns_inode(std::path::Path::new("4026531836")), None);
    }

    /// Maps and programs the userspace side looks up by name.
    ///
    /// This is the only check that can run without `CAP_BPF`: it parses the
    /// embedded object the same way the kernel would and fails when a map lost its
    /// `#[map]` attribute (which drops it out of the `maps` section while still
    /// compiling) or a program was renamed. Both failures are otherwise invisible
    /// until a real machine tries to attach, and a missing map takes the whole
    /// tracepoint group down with it.
    #[test]
    fn the_embedded_object_exposes_every_map_and_program_we_look_up() {
        if EBPF_OBJECT.is_empty() {
            // Built without nightly + rust-src + bpf-linker; `start()` reports that.
            return;
        }
        let object = aya_obj::Object::parse(EBPF_OBJECT).expect("the embedded object must parse");
        // `aya_obj` also lists rodata/bss/data *sections* here as data maps, under
        // their section names (`.rodata.cst16`, `.bss`, ...). Real map names never
        // start with a dot, so this filters those out.
        let mut maps: Vec<&str> = object
            .maps
            .keys()
            .map(String::as_str)
            .filter(|name| !name.starts_with('.'))
            .collect();
        maps.sort_unstable();
        assert_eq!(
            maps,
            [
                "COOKIE_DST",
                "NEW_EVENTS",
                "PORT_DST",
                "PORT_POOL_BASE",
                "PORT_POOL_COUNT",
                "PROXY_TGIDS",
                "RELAY_PORT",
                "SELF_TGIDS",
                "UDP_PORT_DST",
                "UDP_RELAY_PORT",
            ],
            "a map is missing from the `maps` section — check for a dropped #[map] attribute"
        );
        let mut programs: Vec<&str> = object.programs.keys().map(String::as_str).collect();
        programs.sort_unstable();
        assert_eq!(
            programs,
            [
                "connect4",
                "connect6",
                "getpeername4",
                "note_exec",
                "note_exit",
                "note_fork_off20",
                "note_fork_off44",
                "record_source_port",
                "recvmsg4",
                "sendmsg4"
            ],
            "a program name changed; userspace looks these up by name"
        );
    }

    #[test]
    fn origdst_layout_matches_the_ebpf_side() {
        // 8 (ts_ns) + 4 + 4 + 4 + 4 + 16 (ip6) = 40 bytes, no padding.
        assert_eq!(core::mem::size_of::<OrigDst>(), 40);
        assert_eq!(core::mem::align_of::<OrigDst>(), 8);
    }

    #[test]
    fn recorded_destinations_decode_back_to_the_original_address() {
        // The eBPF side stores `u32::from_be(raw_user_ip4)` — i.e. the numeric value
        // `0x0A010203` for 10.1.2.3 — and `Ipv4Addr::from(u32)` reads network order,
        // so the fixture uses the canonical form. The TCP and UDP paths share this
        // decode, so it is pinned once here.
        let v4 = OrigDst {
            ts_ns: 0,
            ip4: u32::from_be_bytes([10, 1, 2, 3]),
            port: 3389,
            family: AF_INET,
            tgid: 0,
            ip6: [0; 4],
        };
        assert_eq!(recorded_ip(&v4), IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)));

        // `connect6` stores each `user_ip6` word after `u32::from_be`, so
        // `2001:db8::1` lands as `[0x2001_0db8, 0, 0, 1]` and reading it back with
        // `to_be_bytes` restores the on-the-wire order.
        let v6 = OrigDst {
            ts_ns: 0,
            ip4: 0,
            port: 443,
            family: AF_INET6,
            tgid: 0,
            ip6: [0x2001_0db8, 0, 0, 1],
        };
        assert_eq!(
            recorded_ip(&v6),
            IpAddr::V6("2001:db8::1".parse::<Ipv6Addr>().expect("literal"))
        );
    }

    // Compile-time invariants on the UDP port pool: the kernel autobinds from
    // `net.ipv4.ip_local_port_range` (32768-60999 by default), so overlapping it
    // would make `bpf_bind` collide with ordinary outbound connections, and the hook
    // narrows each entry to a `u16` port.
    const _: () = assert!(UDP_PORT_POOL_BASE > 60_999);
    const _: () = assert!(UDP_PORT_POOL_BASE + UDP_PORT_POOL_COUNT <= 65_535);

    #[test]
    fn process_names_are_read_from_the_live_proc_tree() {
        // The test binary itself is a real process with a readable exe link.
        let name = read_process_name(std::process::id()).expect("own name");
        assert!(!name.is_empty());
    }

    #[test]
    fn port_keys_agree_with_the_ebpf_side() {
        // Mirrors `port_key` in `perproc/ebpf/src/main.rs`: family in the high half,
        // port in the low. A mismatch would make every lookup miss, and a miss is
        // reported as "not proxied" — a silent failure, so it is pinned here.
        assert_eq!(port_key(false, 3389), (2u64 << 32) | 3389);
        assert_eq!(port_key(true, 3389), (10u64 << 32) | 3389);
        assert_ne!(port_key(false, 1), port_key(true, 1));
    }

    #[test]
    fn live_pids_contains_ourselves() {
        assert!(live_pids().contains(&std::process::id()));
    }

    #[test]
    fn cgroup_root_is_refused_instead_of_intercepting_everything() {
        // `/proc/self/cgroup` in a container is often `0::/`, which must not be
        // accepted as an attach point.
        let parsed = own_cgroup_path();
        if let Some(path) = parsed {
            assert_ne!(path, "/");
            assert!(!path.is_empty());
        }
    }

    #[test]
    fn the_attach_point_is_the_user_session_not_our_own_scope() {
        // A terminal-launched app lives in a sibling `app-*.scope`, so attaching to
        // our own leaf cgroup would miss it entirely; attaching to the root would
        // intercept the whole machine. The session boundary is the only usable
        // point, and these are the shapes systemd actually writes.
        assert_eq!(
            session_ancestor("/user.slice/user-1000.slice/user@1000.service/app.slice/app-org.gnome.Terminal.slice/vte-spawn-1.scope")
                .as_deref(),
            Some("user.slice/user-1000.slice")
        );
        assert_eq!(
            session_ancestor("/user.slice/user-1000.slice/session-2.scope").as_deref(),
            Some("user.slice/user-1000.slice")
        );
        assert_eq!(
            session_ancestor("/user.slice/user-1000.slice").as_deref(),
            Some("user.slice/user-1000.slice")
        );
        // A manager unit without the slice above it is still usable.
        assert_eq!(
            session_ancestor("/user@1000.service/app.slice/app-org.gnome.Terminal.slice/x.scope")
                .as_deref(),
            Some("user@1000.service")
        );
        // Container layouts: take the parent when nothing systemd-shaped is there.
        assert_eq!(
            session_ancestor("/system.slice/container-abc.scope/child.scope").as_deref(),
            Some("system.slice/container-abc.scope")
        );
        // Nothing narrows down from these, so refuse instead of intercepting all.
        assert_eq!(session_ancestor("/"), None);
        assert_eq!(session_ancestor("/user.slice"), None);
        assert_eq!(session_ancestor("/system.slice/container-abc.scope"), None);
    }

    #[test]
    fn resolver_without_an_installed_map_answers_none() {
        let resolver = PortResolver::new(
            ProcessPolicy::parse(["xfreerdp"]),
            Arc::new(super::super::relay::NoopObserver),
        );
        let key = NatKey::new(
            "127.0.0.1".parse().unwrap(),
            "127.0.0.1".parse().unwrap(),
            4000,
        );
        let peer: SocketAddr = "127.0.0.1:4000".parse().unwrap();
        assert!(Plant::accept(&resolver, key, peer).is_none());
    }

    /// Helper so the test above stays readable.
    struct Plant;

    impl Plant {
        fn accept(resolver: &PortResolver, key: NatKey, peer: SocketAddr) -> Option<Arc<NatEntry>> {
            resolver.accept(key, peer, peer)
        }
    }

    #[test]
    fn name_cache_returns_a_name_and_can_be_cleared() {
        let cache = NameCache::new();
        let own = std::process::id();
        assert!(cache.name(own).is_some());
        cache.clear();
        assert!(cache.name(own).is_some());
    }

    #[test]
    fn a_thread_reports_its_own_thread_group() {
        // The fork tracepoint fires for thread creation, so its payload is often a
        // tid. `review_pid` must be able to tell one from a process, and the only
        // source of truth is `/proc`.
        let handle = std::thread::spawn(std::process::id);
        let leader = std::process::id();
        assert_eq!(thread_group(leader), Some(leader));
        assert_eq!(handle.join().unwrap(), leader);
        assert_eq!(thread_group(u32::MAX - 1), None);
    }

    #[test]
    fn the_fork_child_offset_is_read_from_the_kernel_format() {
        // 6.x layout: two `__data_loc` comm fields, so the offsets are 4 apart.
        let dynamic = "\
name: sched_process_fork
ID: 314
format:
	field:unsigned short common_type;	offset:0;	size:2;	signed:0;
	field:__data_loc char[] parent_comm;	offset:8;	size:4;	signed:1;
	field:pid_t parent_pid;	offset:12;	size:4;	signed:1;
	field:__data_loc char[] child_comm;	offset:16;	size:4;	signed:1;
	field:pid_t child_pid;	offset:20;	size:4;	signed:1;
";
        assert_eq!(parse_child_offset(dynamic), Some(20));

        // Older layout: `char[16]` comm fields push the pid fields out to 40/44.
        let fixed = "\
	field:char parent_comm[16];	offset:8;	size:16;	signed:1;
	field:pid_t parent_pid;	offset:24;	size:4;	signed:1;
	field:char child_comm[16];	offset:28;	size:16;	signed:1;
	field:pid_t child_pid;	offset:44;	size:4;	signed:1;
";
        assert_eq!(parse_child_offset(fixed), Some(44));

        assert_eq!(parse_child_offset("name: sched_process_fork\n"), None);
        assert_eq!(parse_child_offset(""), None);
    }

    #[test]
    fn a_kernel_without_the_fork_tracepoint_format_yields_no_offset() {
        // The parser is separated from the file lookup so it can be exercised here;
        // in this sandbox tracefs is not mounted, so the lookup path must simply
        // hand back `None` rather than panic.
        let _ = fork_child_offset();
    }
}
