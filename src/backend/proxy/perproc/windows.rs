//! Windows interception: WinDivert network-layer redirect.
//!
//! The mechanism is the one proxifyre/Proxifier users are used to, but with the
//! failure modes of the old ProxyBridge integration designed out:
//!
//! * **No per-source-port decision cache.** Every fresh SYN (`SYN && !ACK`)
//!   re-resolves the owning process and re-decides. A port that was used by a
//!   direct connection five minutes ago therefore cannot poison this one — that
//!   stale-bitmap design is what made the previous integration "work at first
//!   and degrade over hours".
//! * **The relay's own sockets are never redirected.** Two independent guards:
//!   the SOCKS5 endpoint address is passed through unconditionally, and any
//!   packet from our own PID is passed through. Without them a relay upstream
//!   socket can be captured into the relay it belongs to and the application
//!   hangs while the VPN log still shows a connection.
//! * **Every failure is visible.** A SYN that cannot be attributed to a process
//!   is passed through instead of being silently dropped, and count of such
//!   packets is reported in the log so the user can tell "policy does not match
//!   the executable" from "the tunnel is broken".
//!
//! Flow of one proxied connection:
//!
//! ```text
//! app  L:sp -> R:dp   (outbound SYN, captured)
//!      swapped + dstport := relay   -> reinjected as INBOUND R:sp -> L:relay
//! relay accepts a socket whose peer is R:sp on L:relay  => NatKey{L, R, sp}
//! relay replies L:relay -> R:sp (outbound, captured)
//!      swapped + srcport := dp      -> reinjected as INBOUND R:dp -> L:sp
//! app  sees a normal answer from R:dp and never knows
//! ```

use std::collections::HashMap;
use std::ffi::c_void;
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use windows::core::PCSTR;
use windows::Win32::Foundation::{
    CloseHandle, FreeLibrary, GetLastError, ERROR_INSUFFICIENT_BUFFER, HANDLE, HMODULE, NO_ERROR,
};
use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID,
    MIB_TCP_STATE_DELETE_TCB, MIB_TCP_STATE_LISTEN, MIB_TCP_STATE_SYN_SENT,
    MIB_TCP_STATE_TIME_WAIT, MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
    UDP_TABLE_OWNER_PID,
};
use windows::Win32::Networking::WinSock::AF_INET;
use windows::Win32::System::LibraryLoader::{
    GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32,
};
use windows::Win32::System::Threading::{
    GetCurrentProcessId, GetProcessTimes, OpenProcess, QueryFullProcessImageNameW,
    PROCESS_NAME_FORMAT, PROCESS_QUERY_LIMITED_INFORMATION,
};

use super::packet::{self, PacketInfo};
use super::socks5::Proxy;
use super::udp::{self, UdpFlowKey, UdpFlowRequest, UdpPump};
use super::{Interceptor, ProcessPolicy, StartError, Sweepable};
use crate::backend::proxy::perproc::relay::{
    InsertOutcome, NatEntry, NatKey, NatTable, RelayObserver, Route, Target,
};

/// WinDivert filter. Loopback traffic is excluded: the SOCKS listener lives on
/// 127.0.0.1 and the relay's own upstream sockets must never be touched.
///
/// `ip` restricts the capture to IPv4 on purpose: process attribution uses
/// `GetExtendedTcpTable(AF_INET)` and the relay binds `0.0.0.0`, so an IPv6 SYNs
/// would be captured, fail to resolve an owner and then be forwarded unchanged
/// after burning every deferred retry. Until there is an `AF_INET6` lookup and a
/// dual-stack relay, IPv6 TCP simply keeps its unproxied behaviour.
const FILTER: &str = "outbound and !loopback and ip and (tcp or udp)";
const WINDIVERT_LAYER_NETWORK: u32 = 0;
const WINDIVERT_PRIORITY: i16 = 0;
const WINDIVERT_FLAG_NONE: u64 = 0;

const WINDIVERT_PARAM_QUEUE_LENGTH: u32 = 0;
const WINDIVERT_PARAM_QUEUE_SIZE: u32 = 2;
const QUEUE_LENGTH: u64 = 8192;
const QUEUE_SIZE: u64 = 8 * 1024 * 1024;
/// `WINDIVERT_SHUTDOWN_RECV` — makes a blocked `WinDivertRecv` return.
const WINDIVERT_SHUTDOWN_RECV: u32 = 1;

const MAX_PACKET_SIZE: usize = 0xFFFF;
/// WinDivert returns this when the handle was shut down; it is not an error.
const ERROR_NO_DATA: i32 = 232;

/// How long a SYN whose owner cannot be resolved yet is retried. The socket is
/// created before the TCP table is updated, so the very first SYN of a
/// connection occasionally has no owning row — retrying a few milliseconds later
/// resolves it. This is the "deferred SYN" pattern from proxidize and it is what
/// keeps a fast reconnect (RDP auto-reconnect) from falling out of the proxy.
const DEFERRED_RETRIES: usize = 15;
const DEFERRED_DELAY: Duration = Duration::from_millis(2);
const DEFERRED_QUEUE: usize = 4096;
/// How many queued SYNs one deferred round handles before sleeping. The thread is
/// shared by every process on the machine, so a batch bounds the head-of-line delay
/// a single unresolved handshake can impose on the others: without it, each packet
/// paid the full `DEFERRED_RETRIES × DEFERRED_DELAY` backoff on its own.
const DEFERRED_BATCH: usize = 256;

/// PID lookups are a syscall plus a linear scan of every TCP row; cache them.
///
/// Kept short: the cache is a positive-only hint for *one* connection's packets,
/// and it is dropped explicitly when a fresh SYN reuses the source port.
const PID_CACHE_TTL: Duration = Duration::from_secs(5);

/// How long a UDP owner lookup may be reused.
///
/// Much shorter than [`PID_CACHE_TTL`]: UDP has no connection to tie the verdict to,
/// so the entry is only there to keep one `GetExtendedUdpTable` call from being paid
/// per datagram. A port can genuinely change owner, and the timeout is the only bound
/// on how long that wrong answer can survive.
const UDP_CACHE_TTL: Duration = Duration::from_millis(500);

/// How long a pid -> executable name mapping may be reused.
///
/// Longer than the owner caches because the value cannot change while the same
/// process lives; the risk is pid *reuse* after exit, when a new process inherits
/// the number and inherits the old name with it. `GetProcessTimes`' creation time
/// is what actually distinguishes the two, so this TTL only bounds how long a
/// stale entry may sit in the map before [`ProcessResolver::sweep`] drops it.
const PID_NAME_TTL: Duration = Duration::from_secs(30);
/// A flow entry that never got a rule decision is remembered for this long so a
/// retransmitted SYN does not repeat the lookup.
const UNKNOWN_TTL: Duration = Duration::from_secs(2);

// ---------------------------------------------------------------------------
// WinDivert FFI, resolved at runtime
// ---------------------------------------------------------------------------

type FnOpen = unsafe extern "system" fn(*const u8, u32, i16, u64) -> HANDLE;
type FnRecv = unsafe extern "system" fn(HANDLE, *mut c_void, u32, *mut u32, *mut Address) -> i32;
type FnSend =
    unsafe extern "system" fn(HANDLE, *const c_void, u32, *mut u32, *const Address) -> i32;
type FnSetParam = unsafe extern "system" fn(HANDLE, u32, u64) -> i32;
type FnShutdown = unsafe extern "system" fn(HANDLE, u32) -> i32;
type FnClose = unsafe extern "system" fn(HANDLE) -> i32;

/// `WINDIVERT_ADDRESS`, 80 bytes, `#[repr(C)]` — the layout is part of the
/// driver ABI and has not changed since 1.0.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Address {
    timestamp: i64,
    bits: u32,
    reserved: u32,
    data: [u8; 64],
}

const BIT_OUTBOUND: u32 = 17;
const BIT_LOOPBACK: u32 = 18;
/// "Injected by another program" (bit 19). Never set by this implementation: the
/// driver decrements the TTL of impostor packets, which would drop a reflected
/// packet whose TTL is already 1. Named (test-only) so the invariant below stays
/// readable instead of a magic `0x0008_0000`.
#[cfg(test)]
const BIT_IMPOSTOR: u32 = 19;
const BIT_IPV6: u32 = 20;
const BIT_IP_CHECKSUM: u32 = 21;
const BIT_TCP_CHECKSUM: u32 = 22;
const BIT_UDP_CHECKSUM: u32 = 23;

impl Address {
    fn flag(&self, bit: u32) -> bool {
        self.bits & (1u32 << bit) != 0
    }

    fn set_flag(&mut self, bit: u32, value: bool) {
        if value {
            self.bits |= 1u32 << bit;
        } else {
            self.bits &= !(1u32 << bit);
        }
    }

    pub fn is_outbound(&self) -> bool {
        self.flag(BIT_OUTBOUND)
    }

    pub fn set_outbound(&mut self, value: bool) {
        self.set_flag(BIT_OUTBOUND, value);
    }

    pub fn is_ipv6(&self) -> bool {
        self.flag(BIT_IPV6)
    }

    pub fn is_loopback(&self) -> bool {
        self.flag(BIT_LOOPBACK)
    }

    /// Mark the packet's checksums as already valid.
    ///
    /// Captured outbound packets normally carry the "checksum not computed" state
    /// because the NIC does the work in hardware, so WinDivert reports bits 21-23
    /// clear. We recompute them in `packet::update_checksums`, and telling the
    /// driver they are valid keeps it from recomputing (or from rejecting) them on
    /// reinjection.
    ///
    /// The transport bit is picked from the protocol: TCP and UDP have separate
    /// flags, and setting the wrong one leaves the driver thinking the checksum we
    /// just wrote is still missing.
    pub fn set_checksums_valid(&mut self, is_ipv6: bool, protocol: u8) {
        if !is_ipv6 {
            self.set_flag(BIT_IP_CHECKSUM, true);
        }
        self.set_flag(BIT_TCP_CHECKSUM, protocol == packet::PROTO_TCP);
        self.set_flag(BIT_UDP_CHECKSUM, protocol == packet::PROTO_UDP);
    }

    /// The interface numbers an injected inbound packet must carry.
    ///
    /// `WINDIVERT_ADDRESS.Network.IfIdx` (offset 0) and `SubIfIdx` (offset 4) live at
    /// the start of `data`. WinDivert's documentation is explicit that an inbound
    /// injection *assumes* these hold valid interface numbers ("These may be
    /// retrieved from `WinDivertRecv()`") — with `0/0` the driver rejects the send
    /// with `ERROR_INVALID_PARAMETER`. TCP never hit this because `reflect()` reuses
    /// the address the packet was captured with; a synthesised reply has no captured
    /// address at all, so the interface has to be remembered from the outbound
    /// datagram and put back here.
    pub fn interface(&self) -> [u8; 8] {
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(&self.data[..8]);
        bytes
    }

    pub fn set_interface(&mut self, interface: [u8; 8]) {
        self.data[..8].copy_from_slice(&interface);
    }
}

struct Api {
    open: FnOpen,
    recv: FnRecv,
    send: FnSend,
    set_param: FnSetParam,
    shutdown: FnShutdown,
    close: FnClose,
}

// SAFETY: the fn pointers are plain code addresses in a DLL that lives for the
// whole process lifetime; WinDivert itself is documented as thread-safe.
unsafe impl Send for Api {}
unsafe impl Sync for Api {}

/// Load `WinDivert.dll` and resolve the entry points.
///
/// The DLL is loaded by absolute path from one of the places the package can put
/// it, in the same order `windivert::ensure_windivert_driver` looks for the
/// driver, with `LOAD_LIBRARY_SEARCH_SYSTEM32` so its own imports are resolved
/// strictly from `System32`. If none of the bundled paths can be loaded, the
/// final attempt loads `WinDivert.dll` from `System32` only.
fn load_api(app_dir: &Path) -> Result<&'static Api, String> {
    static API: Mutex<Option<&'static Api>> = Mutex::new(None);
    let mut guard = API.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(api) = *guard {
        return Ok(api);
    }
    let loaded = load_api_inner(app_dir)?;
    let leaked: &'static Api = Box::leak(Box::new(loaded));
    *guard = Some(leaked);
    Ok(leaked)
}

fn load_api_inner(app_dir: &Path) -> Result<Api, String> {
    let module = load_module(app_dir)?;

    unsafe fn symbol<T>(module: HMODULE, name: &str) -> Result<T, String> {
        let mut buffer = Vec::with_capacity(name.len() + 1);
        buffer.extend_from_slice(name.as_bytes());
        buffer.push(0);
        let address = unsafe { GetProcAddress(module, PCSTR(buffer.as_ptr())) }
            .ok_or_else(|| format!("WinDivert.dll is missing the export {name}"))?;
        // SAFETY: the caller knows the signature; WinDivert's ABI is stable.
        Ok(
            unsafe {
                std::mem::transmute_copy::<unsafe extern "system" fn() -> isize, T>(&address)
            },
        )
    }

    let result = (|| -> Result<Api, String> {
        // SAFETY: symbols are looked up by the exact names in the WinDivert header.
        unsafe {
            Ok(Api {
                open: symbol(module, "WinDivertOpen")?,
                recv: symbol(module, "WinDivertRecv")?,
                send: symbol(module, "WinDivertSend")?,
                set_param: symbol(module, "WinDivertSetParam")?,
                shutdown: symbol(module, "WinDivertShutdown")?,
                close: symbol(module, "WinDivertClose")?,
            })
        }
    })();
    if result.is_err() {
        // SAFETY: `module` was returned by `LoadLibraryExW` above and is not
        // stored anywhere on the error path.
        unsafe {
            let _ = FreeLibrary(module);
        }
    }
    result
}

/// Query the canonical NUL-terminated UTF-16 path of an open file handle.
fn final_path_wide(file: &std::fs::File) -> Option<Vec<u16>> {
    use std::os::windows::io::AsRawHandle;
    #[link(name = "kernel32")]
    extern "system" {
        fn GetFinalPathNameByHandleW(
            hfile: *mut std::ffi::c_void,
            lpszfilepath: *mut u16,
            cchfilepath: u32,
            dwflags: u32,
        ) -> u32;
    }
    const FILE_NAME_NORMALIZED: u32 = 0x0;
    let handle = file.as_raw_handle();
    let mut buf = vec![0u16; 512];
    let needed = unsafe {
        GetFinalPathNameByHandleW(
            handle,
            buf.as_mut_ptr(),
            buf.len() as u32,
            FILE_NAME_NORMALIZED,
        )
    };
    if needed == 0 {
        return None;
    }
    if needed as usize >= buf.len() {
        buf.resize(needed as usize + 1, 0);
        let written = unsafe {
            GetFinalPathNameByHandleW(
                handle,
                buf.as_mut_ptr(),
                buf.len() as u32,
                FILE_NAME_NORMALIZED,
            )
        };
        if written == 0 || written as usize >= buf.len() {
            return None;
        }
        buf[written as usize] = 0;
        buf.truncate(written as usize + 1);
    } else {
        buf[needed as usize] = 0;
        buf.truncate(needed as usize + 1);
    }
    Some(buf)
}

fn load_module(app_dir: &Path) -> Result<HMODULE, String> {
    use crate::backend::proxy::windivert::{is_reparse_point_in_chain, DLL_FILE_NAME};

    let abs_app_dir = if app_dir.is_absolute() {
        app_dir.to_path_buf()
    } else {
        match std::env::current_dir() {
            Ok(cwd) => cwd.join(app_dir),
            Err(_) => app_dir.to_path_buf(),
        }
    };
    let candidates = [
        abs_app_dir.join(DLL_FILE_NAME),
        abs_app_dir.join("windivert").join(DLL_FILE_NAME),
        abs_app_dir.join("proxybridge").join(DLL_FILE_NAME),
    ];
    for candidate in &candidates {
        if !candidate.is_absolute() || !candidate.is_file() {
            continue;
        }
        // Reject symlinks/reparse points anywhere in the chain from app_dir
        // through candidate, and resolve WinDivert.dll's imports strictly from
        // System32 so a stray DLL in app_dir cannot hijack its dependencies
        // under an elevated token.
        if is_reparse_point_in_chain(&abs_app_dir, candidate) {
            log::warn!(
                "skipping {} because it or a parent directory is a reparse point or unreadable",
                candidate.display()
            );
            continue;
        }
        // Refuse anything but the pinned upstream build. This process runs
        // elevated and the candidate sits in a directory the user can write to, so
        // loading an unverified DLL here would execute attacker code as
        // administrator. `install_user_dll` already checked the bundled copy, but
        // the file next to the exe is what the loader actually opens — verify that
        // too, at load time.
        // Open with `FILE_SHARE_READ` only (no write or delete sharing) and
        // keep `_locked_file` open across both SHA-256 verification and
        // `LoadLibraryExW` so no local user can swap or modify the DLL in the
        // window between verification and load.
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_SHARE_READ: u32 = 0x0000_0001;
        let mut locked_file = match std::fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(candidate)
        {
            Ok(f) => f,
            Err(err) => {
                log::warn!(
                    "cannot lock {} for verification: {err}",
                    candidate.display()
                );
                continue;
            }
        };
        if let Err(err) =
            crate::backend::proxy::windivert::verify_open_file_for_load(&mut locked_file, candidate)
        {
            log::error!("refusing to load {}: {err}", candidate.display());
            continue;
        }
        // Resolve the canonical final path from the already-locked file handle
        // and pass *that* path to `LoadLibraryExW`. While `locked_file` is open
        // without `FILE_SHARE_DELETE`, NTFS prevents deleting or renaming the
        // file or any real parent directory on its final path, closing the
        // junction-swap TOCTOU window between verification and load.
        let Some(wide) = final_path_wide(&locked_file) else {
            log::warn!(
                "cannot resolve canonical handle path for {}; skipping",
                candidate.display()
            );
            continue;
        };
        match unsafe {
            LoadLibraryExW(
                windows::core::PCWSTR(wide.as_ptr()),
                None,
                LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
        } {
            Ok(module) => return Ok(module),
            Err(err) => {
                log::warn!(
                    "cannot load {}: {err}; trying next location",
                    candidate.display()
                );
            }
        }
    }
    // Fallback: the system directory only. The default search order starts with
    // the *current* directory, and this process runs elevated from a folder the
    // user often controls, so a stray `WinDivert.dll` there would be executed with
    // administrator rights.
    unsafe {
        LoadLibraryExW(
            windows::core::w!("WinDivert.dll"),
            None,
            windows::Win32::System::LibraryLoader::LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
    }
    .map_err(|e| {
        format!(
            "cannot load WinDivert.dll: {e} (looked in {}, {}, {})",
            candidates[0].display(),
            candidates[1].display(),
            candidates[2].display()
        )
    })
}

/// Owned WinDivert handle. Dropping it shuts the capture down and waits for the
/// in-flight `recv` to return so the handle is not closed underneath it.
///
/// The handle is stored as a bare integer rather than `windows::HANDLE`:
/// `HANDLE` wraps `*mut c_void`, which is neither `Send` nor `Sync`, and the
/// interceptor is shared across threads. WinDivert documents its handle as safe
/// to use from concurrent `recv`/`send` calls; `WinDivertShutdown` exists
/// precisely to break a blocked `recv` from another thread.
struct Divert {
    api: &'static Api,
    handle: isize,
    in_flight: Arc<AtomicBool>,
    closing: Arc<AtomicBool>,
}

impl Divert {
    fn raw(&self) -> HANDLE {
        HANDLE(self.handle as *mut c_void)
    }

    fn open(app_dir: &Path) -> Result<Self, String> {
        let api = load_api(app_dir)?;
        let mut filter = Vec::with_capacity(FILTER.len() + 1);
        filter.extend_from_slice(FILTER.as_bytes());
        filter.push(0);
        let handle = unsafe {
            (api.open)(
                filter.as_ptr(),
                WINDIVERT_LAYER_NETWORK,
                WINDIVERT_PRIORITY,
                WINDIVERT_FLAG_NONE,
            )
        };
        if handle.is_invalid() {
            let code = unsafe { GetLastError() }.0 as i32;
            return Err(describe_open_error(code));
        }
        // The relay forwards RDP's bulk data; the default queue is far too small
        // and drops show up as stalled uploads, not as errors.
        unsafe {
            (api.set_param)(handle, WINDIVERT_PARAM_QUEUE_LENGTH, QUEUE_LENGTH);
            (api.set_param)(handle, WINDIVERT_PARAM_QUEUE_SIZE, QUEUE_SIZE);
        }
        Ok(Self {
            api,
            handle: handle.0 as isize,
            in_flight: Arc::new(AtomicBool::new(false)),
            closing: Arc::new(AtomicBool::new(false)),
        })
    }

    fn recv(&self, buffer: &mut [u8], length: &mut u32, addr: &mut Address) -> bool {
        self.in_flight.store(true, Ordering::Release);
        let ok = (unsafe {
            (self.api.recv)(
                self.raw(),
                buffer.as_mut_ptr().cast(),
                buffer.len() as u32,
                length,
                addr,
            )
        }) != 0;
        self.in_flight.store(false, Ordering::Release);
        ok
    }

    fn send(&self, buffer: &[u8], addr: &Address) -> bool {
        let Ok(length) = u32::try_from(buffer.len()) else {
            return false;
        };
        let mut sent = 0u32;
        (unsafe { (self.api.send)(self.raw(), buffer.as_ptr().cast(), length, &mut sent, addr) })
            != 0
    }

    fn shutdown(&self) {
        self.closing.store(true, Ordering::Release);
        // Break a blocked `recv` from this thread before the handle is closed.
        unsafe { (self.api.shutdown)(self.raw(), WINDIVERT_SHUTDOWN_RECV) };
        // Give the capture thread a moment to leave `recv` instead of closing a
        // handle with a pending call, which would fault inside the DLL.
        let deadline = Instant::now() + Duration::from_secs(3);
        while self.in_flight.load(Ordering::Acquire) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

impl Drop for Divert {
    fn drop(&mut self) {
        self.shutdown();
        unsafe { (self.api.close)(self.raw()) };
    }
}

fn describe_open_error(code: i32) -> String {
    match code {
        2 => "WinDivert: cannot open the driver (WinDivert.dll/WinDivert64.sys not found next to the executable)".to_string(),
        5 => "WinDivert: access denied (the proxy needs administrator rights to intercept packets)".to_string(),
        577 => "WinDivert: the driver image is not signed for this machine (reboot after a driver update, or reinstall WinDivert)".to_string(),
        1275 => "WinDivert: another copy of the driver is loaded with an incompatible version (close other WinDivert-based tools)".to_string(),
        _ => format!("WinDivert: cannot open the capture device (error {code})"),
    }
}

// ---------------------------------------------------------------------------
// Process resolution
// ---------------------------------------------------------------------------

struct PidCacheEntry {
    pid: u32,
    at: Instant,
}

/// Key of [`ProcessResolver`]'s cache: the full 4-tuple.
///
/// Never keyed by port, or by the local endpoint alone. Windows recycles
/// ephemeral ports within seconds, and `(local_ip, local_port)` is exactly what a
/// previous connection to a *different* server used — the class of mis-attribution
/// this rewrite exists to remove.
type OwnerKey = (IpAddr, u16, IpAddr, u16);

/// One cached pid -> name mapping; see [`ProcessResolver::name`].
struct NameCacheEntry {
    name: String,
    at: Instant,
    /// `GetProcessTimes` creation time of the process the name was read from.
    created: Option<u64>,
}

struct ProcessResolver {
    cache: Mutex<HashMap<OwnerKey, PidCacheEntry>>,
    /// UDP owner lookup, keyed by the local endpoint only (see [`Self::resolve_udp`]).
    udp_cache: Mutex<HashMap<(IpAddr, u16), PidCacheEntry>>,
    /// pid -> (executable name, when it was cached, process creation time).
    ///
    /// `OpenProcess` + `QueryFullProcessImageNameW` per datagram is two more syscalls
    /// on the capture path, which serves every process on the machine. The entry
    /// carries the creation time so a recycled pid cannot inherit the old name; see
    /// [`Self::name`].
    names: Mutex<HashMap<u32, NameCacheEntry>>,
    own_pid: u32,
}

impl ProcessResolver {
    fn new() -> Self {
        Self {
            cache: Mutex::new(HashMap::new()),
            udp_cache: Mutex::new(HashMap::new()),
            names: Mutex::new(HashMap::new()),
            // SAFETY: no arguments, always succeeds.
            own_pid: unsafe { GetCurrentProcessId() },
        }
    }

    /// The executable name of `pid`, cached.
    ///
    /// Returns `None` when the process has already exited or cannot be opened, which
    /// is not cached: the caller forwards the datagram either way, and a transient
    /// failure must not pin the flow to "unknown" for the rest of the session.
    ///
    /// The entry carries the process creation time. A cached name is only trusted
    /// while the pid still names the *same* process: Windows recycles pids within
    /// seconds on a busy machine, and without the creation-time check a recycled pid
    /// would inherit the old process's name — a recycled pid that happens to land on
    /// `zju-connect.exe` would have its tunnel traffic treated as the VPN client's
    /// and reflected into our own relay, which deadlocks the tunnel.
    fn name(&self, pid: u32) -> Option<String> {
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
        let now = process_creation_time_from_handle(handle);
        {
            let names = self.names.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = names.get(&pid) {
                if entry.at.elapsed() < PID_NAME_TTL
                    && entry.created.is_some()
                    && entry.created == now
                {
                    let _ = unsafe { CloseHandle(handle) };
                    return Some(entry.name.clone());
                }
            }
        }
        let name = process_name_from_handle(handle);
        let _ = unsafe { CloseHandle(handle) };
        let name = name?;
        let mut names = self.names.lock().unwrap_or_else(|e| e.into_inner());
        names.insert(
            pid,
            NameCacheEntry {
                name: name.clone(),
                at: Instant::now(),
                created: now,
            },
        );
        Some(name)
    }

    fn is_self(&self, pid: u32) -> bool {
        pid == self.own_pid
    }

    /// Resolve the process owning an outgoing local endpoint.
    ///
    /// Returns `None` when the kernel table has no row for it yet, which is the
    /// normal case for the very first SYN of a connection: the socket is bound
    /// before `connect()` but the table is refreshed lazily. The caller retries.
    ///
    /// A miss is never cached. Caching "no owner" would both defeat the retry
    /// (each retry would hit the negative entry) and reintroduce the class of bug
    /// this rewrite exists to remove: a source-port verdict from one connection
    /// applied to another. Positive entries are cached only within a single
    /// connection's lifetime, and [`ProcessResolver::forget`] drops them when the
    /// flow is torn down.
    fn resolve(
        &self,
        local: IpAddr,
        local_port: u16,
        remote: IpAddr,
        remote_port: u16,
    ) -> Option<u32> {
        let key = (local, local_port, remote, remote_port);
        {
            let cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = cache.get(&key) {
                if entry.at.elapsed() < PID_CACHE_TTL && entry.pid != 0 {
                    return Some(entry.pid);
                }
            }
        }
        let pid = query_tcp_table(local, local_port, remote, remote_port)?;
        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        cache.insert(
            key,
            PidCacheEntry {
                pid,
                at: Instant::now(),
            },
        );
        Some(pid)
    }

    /// Resolve the owner of a UDP socket by its local endpoint.
    ///
    /// UDP has no four-tuple to key on: an unconnected socket has one local port
    /// and many destinations, and the kernel's UDP table only records
    /// `(local_addr, local_port, pid)`. The result is cached for a much shorter time
    /// than a TCP owner ([`UDP_CACHE_TTL`]): a port really can change owner between
    /// datagrams, so the entry is only a way to avoid one syscall per packet, not a
    /// verdict that may outlive the socket.
    fn resolve_udp(&self, local: IpAddr, local_port: u16) -> Option<u32> {
        let key = (local, local_port);
        {
            let cache = self.udp_cache.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = cache.get(&key) {
                if entry.at.elapsed() < UDP_CACHE_TTL && entry.pid != 0 {
                    return Some(entry.pid);
                }
            }
        }
        let pid = query_udp_table(local, local_port)?;
        let mut cache = self.udp_cache.lock().unwrap_or_else(|e| e.into_inner());
        cache.insert(
            key,
            PidCacheEntry {
                pid,
                at: Instant::now(),
            },
        );
        Some(pid)
    }

    /// Drop a cached owner, because the connection that owned the source port is
    /// gone and the port can be reused by a different process.
    fn forget(&self, local: IpAddr, local_port: u16, remote: IpAddr, remote_port: u16) {
        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        cache.remove(&(local, local_port, remote, remote_port));
    }

    fn sweep(&self) {
        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        cache.retain(|_, entry| entry.at.elapsed() < PID_CACHE_TTL);
        drop(cache);
        let mut udp_cache = self.udp_cache.lock().unwrap_or_else(|e| e.into_inner());
        udp_cache.retain(|_, entry| entry.at.elapsed() < UDP_CACHE_TTL);
        drop(udp_cache);
        let mut names = self.names.lock().unwrap_or_else(|e| e.into_inner());
        names.retain(|_, entry| entry.at.elapsed() < PID_NAME_TTL);
    }
}

/// One `GetExtendedUdpTable` scan looking for the socket that owns a local port.
///
/// Matching only on the port is enough for UDP: the row carries no remote endpoint
/// (an unconnected socket has none), and `dwOwningPid` is always populated. A port
/// with several rows (one per local address) is resolved by preferring the row whose
/// local address matches exactly and only then falling back to a wildcard bind —
/// `SO_REUSEADDR` lets two processes share a port on different addresses, and the
/// row order is arbitrary.
/// Whether a UDP destination should be handed to the SOCKS5 relay.
///
/// Mirrors `should_redirect` in the eBPF program so both backends keep the same
/// policy: port 53 (see the caller), multicast/broadcast and the 0/8 placeholder
/// block stay direct. Those addresses have no proxied meaning — mDNS, SSDP and the
/// limited broadcast are link-local discovery, and tunnelling them would silently
/// break discovery while producing a refused SOCKS5 association per packet.
fn udp_destination_is_proxyable(destination: IpAddr, destination_port: u16) -> bool {
    if destination_port == 53 {
        return false;
    }
    match destination {
        IpAddr::V4(v4) => {
            let octets = v4.octets();
            // 0/8 is "this network"; 224/4 is multicast; 240/4 is reserved and holds
            // the limited broadcast address.
            octets[0] != 0 && octets[0] & 0xf0 != 0xe0 && octets[0] & 0xf0 != 0xf0
        }
        // The filter is IPv4-only, so this is unreachable today; being explicit keeps
        // the policy in one place if IPv6 is ever captured.
        IpAddr::V6(v6) => !v6.is_unspecified() && !v6.is_multicast() && !v6.is_loopback(),
    }
}

fn query_udp_table(local: IpAddr, local_port: u16) -> Option<u32> {
    const RETRIES: usize = 3;
    const SLACK: u32 = 16 * 1024;

    let want_local = match local {
        IpAddr::V4(v4) => u32::from_ne_bytes(v4.octets()),
        // The filter is IPv4-only and the table is queried with `AF_INET`.
        IpAddr::V6(_) => return None,
    };
    let mut size = 0u32;
    // Size probe: the expected failure is ERROR_INSUFFICIENT_BUFFER.
    unsafe {
        GetExtendedUdpTable(
            None,
            &mut size,
            false,
            AF_INET.0 as u32,
            UDP_TABLE_OWNER_PID,
            0,
        );
    }
    if size == 0 {
        return None;
    }
    for _ in 0..RETRIES {
        let allocation = size.saturating_add(SLACK);
        let mut words = vec![0u32; allocation.div_ceil(4) as usize];
        let mut written = allocation;
        let result = unsafe {
            GetExtendedUdpTable(
                Some(words.as_mut_ptr().cast()),
                &mut written,
                false,
                AF_INET.0 as u32,
                UDP_TABLE_OWNER_PID,
                0,
            )
        };
        if result == ERROR_INSUFFICIENT_BUFFER.0 {
            // The table grew between the probe and the fill.
            size = size.max(written);
            continue;
        }
        if result != NO_ERROR.0 {
            return None;
        }
        // The buffer is `u32`-aligned by construction; keep raw pointer
        // provenance intact across the flexible array member.
        let table_ptr = words.as_ptr() as *const MIB_UDPTABLE_OWNER_PID;
        let available = (words.len() * 4 - std::mem::offset_of!(MIB_UDPTABLE_OWNER_PID, table))
            / std::mem::size_of::<MIB_UDPROW_OWNER_PID>();
        let entries = (unsafe { std::ptr::addr_of!((*table_ptr).dwNumEntries).read() } as usize)
            .min(available);
        let rows_ptr =
            unsafe { std::ptr::addr_of!((*table_ptr).table) }.cast::<MIB_UDPROW_OWNER_PID>();
        let rows = unsafe { std::slice::from_raw_parts(rows_ptr, entries) };
        // Two passes: an exact local address wins over a wildcard bind. With
        // `SO_REUSEADDR` two processes can hold the same port — one on `0.0.0.0`, one
        // on a specific interface — and the table's row order does not say which one
        // owns *this* datagram, so a wildcard row found first would attribute the
        // packet to the wrong process.
        let mut wildcard = None;
        for row in rows {
            if (row.dwLocalPort & 0xFFFF) as u16 != local_port.to_be() {
                continue;
            }
            if row.dwOwningPid == 0 {
                continue;
            }
            if row.dwLocalAddr == want_local {
                return Some(row.dwOwningPid);
            }
            // A bound socket that has not sent anything yet reports `0.0.0.0` as its
            // local address; anything else belongs to a different interface.
            if row.dwLocalAddr == 0 && wildcard.is_none() {
                wildcard = Some(row.dwOwningPid);
            }
        }
        return wildcard;
    }
    None
}

/// One `GetExtendedTcpTable` scan looking for the row that owns a connection.
///
/// Match order matters. `TCP_TABLE_OWNER_PID_ALL` returns *every* state — LISTEN
/// sockets, `TIME_WAIT` leftovers (whose `dwOwningPid` is 0 or a stale process), a
/// parallel connection to the same server from the same source port — and the rows
/// are unordered. Matching on `(local_ip, local_port)` alone therefore returns
/// whoever happens to come first in the table, and a `TIME_WAIT` hit yields pid 0,
/// which used to make the connection silently fall through to a direct one.
///
/// So: require the exact 4-tuple first, ignoring states that cannot be the owner of
/// a fresh outbound SYN. Only when no such row exists fall back to a `SYN_SENT` row
/// on the local endpoint, which is what the kernel publishes for a connection whose
/// remote endpoint has not been written to the table yet.
fn query_tcp_table(
    local: IpAddr,
    local_port: u16,
    remote: IpAddr,
    remote_port: u16,
) -> Option<u32> {
    /// The table is queried with a size probe and then filled, and entries can be
    /// added in between: retry a few times with slack instead of reporting "no
    /// owner", which would make the connection fall through to a direct one.
    const RETRIES: usize = 3;
    /// Room for connections that appear between the probe and the fill.
    const SLACK: u32 = 16 * 1024;

    let mut size = 0u32;
    // First call with a zero buffer to learn the required size. ERROR_INSUFFICIENT_BUFFER
    // (122) is the expected result and is not a failure.
    unsafe {
        GetExtendedTcpTable(
            None,
            &mut size,
            false,
            2, // AF_INET
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if size == 0 {
        return None;
    }
    for _ in 0..RETRIES {
        // `Vec<u32>`, not `Vec<u8>`: `MIB_TCPTABLE_OWNER_PID` holds `u32` fields and
        // a byte vec is only 1-byte aligned, so casting its pointer to the table type
        // is undefined behaviour (and faults on strict-alignment targets).
        let words = (size as usize).div_ceil(4) + (SLACK as usize / 4);
        let mut buffer: Vec<u32> = vec![0; words];
        let mut capacity = (words * 4) as u32;
        let result = unsafe {
            GetExtendedTcpTable(
                Some(buffer.as_mut_ptr().cast()),
                &mut capacity,
                false,
                2,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        if result == ERROR_INSUFFICIENT_BUFFER.0 {
            // The table grew between the probe and the fill: probe again.
            size = capacity.max(size);
            continue;
        }
        if result != NO_ERROR.0 {
            return None;
        }
        // SAFETY: the kernel wrote a MIB_TCPTABLE_OWNER_PID into the buffer;
        // read via raw pointers to preserve provenance across the flexible array.
        let table_ptr = buffer.as_ptr() as *const MIB_TCPTABLE_OWNER_PID;
        let entries = unsafe { std::ptr::addr_of!((*table_ptr).dwNumEntries).read() } as usize;
        let available = (buffer.len() * 4 - std::mem::offset_of!(MIB_TCPTABLE_OWNER_PID, table))
            / std::mem::size_of::<MIB_TCPROW_OWNER_PID>();
        let rows_ptr =
            unsafe { std::ptr::addr_of!((*table_ptr).table) }.cast::<MIB_TCPROW_OWNER_PID>();
        // Never trust `dwNumEntries` blindly: a short read would run the slice past
        // the allocation.
        let rows = unsafe { std::slice::from_raw_parts(rows_ptr, entries.min(available)) };

        let want_local_port = local_port.to_be();
        let want_remote_port = remote_port.to_be();
        let want_local = match local {
            IpAddr::V4(addr) => u32::from_ne_bytes(addr.octets()),
            IpAddr::V6(_) => return None,
        };
        let want_remote = match remote {
            IpAddr::V4(addr) => u32::from_ne_bytes(addr.octets()),
            IpAddr::V6(_) => return None,
        };

        let mut syn_sent_match = None;
        for row in rows {
            // dwLocalPort/dwRemotePort are network byte order in a 32-bit field.
            if (row.dwLocalPort & 0xFFFF) as u16 != want_local_port || row.dwLocalAddr != want_local
            {
                continue;
            }
            // LISTEN has no remote endpoint (both fields zero), TIME_WAIT belongs to
            // the previous connection, and DELETE_TCB is on its way out. None of them
            // can own the SYN we are looking at.
            if row.dwState == MIB_TCP_STATE_LISTEN.0 as u32
                || row.dwState == MIB_TCP_STATE_TIME_WAIT.0 as u32
                || row.dwState == MIB_TCP_STATE_DELETE_TCB.0 as u32
                || row.dwOwningPid == 0
            {
                continue;
            }
            if (row.dwRemotePort & 0xFFFF) as u16 == want_remote_port
                && row.dwRemoteAddr == want_remote
            {
                return Some(row.dwOwningPid);
            }
            if row.dwState == MIB_TCP_STATE_SYN_SENT.0 as u32
                && row.dwRemoteAddr == 0
                && (row.dwRemotePort & 0xFFFF) == 0
                && syn_sent_match.is_none()
            {
                syn_sent_match = Some(row.dwOwningPid);
            }
        }
        // The remote endpoint is not in the table yet: a SYN_SENT row on the same
        // local endpoint is the same connection, and the only alternative is denying
        // attribution to a perfectly identifiable flow.
        return syn_sent_match;
    }
    None
}

/// Full executable path for a PID (e.g. `C:\Windows\System32\mstsc.exe`), with
/// any extended-length `\\?\` prefix stripped so both full-path and basename
/// patterns in [`ProcessPolicy`] match consistently.
/// The kernel's creation timestamp for `pid`, used to tell a live process from a
/// later one that inherited the same pid.
///
/// Returns `None` when the process cannot be opened (already exited), which
/// callers treat as "unknown": such a name is cached like any other and simply
/// re-resolved once the TTL expires.
fn process_creation_time_from_handle(handle: HANDLE) -> Option<u64> {
    let mut created = windows::Win32::Foundation::FILETIME::default();
    let mut exited = windows::Win32::Foundation::FILETIME::default();
    let mut kernel = windows::Win32::Foundation::FILETIME::default();
    let mut user = windows::Win32::Foundation::FILETIME::default();
    unsafe { GetProcessTimes(handle, &mut created, &mut exited, &mut kernel, &mut user) }.ok()?;
    Some(((created.dwHighDateTime as u64) << 32) | created.dwLowDateTime as u64)
}

fn process_name_from_handle(handle: HANDLE) -> Option<String> {
    const MAX_LEN: usize = 32_768;
    let mut buffer = vec![0u16; 512];
    loop {
        let mut length = buffer.len() as u32;
        let result = unsafe {
            QueryFullProcessImageNameW(
                handle,
                PROCESS_NAME_FORMAT(0),
                windows::core::PWSTR(buffer.as_mut_ptr()),
                &mut length,
            )
        };
        if result.is_ok() {
            if length == 0 {
                return None;
            }
            let raw = String::from_utf16_lossy(&buffer[..length as usize]);
            let path = if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
                format!(r"\\{unc}")
            } else {
                raw.strip_prefix(r"\\?\").unwrap_or(&raw).to_string()
            };
            return (!path.is_empty()).then_some(path);
        }
        let err = unsafe { GetLastError() };
        if err == ERROR_INSUFFICIENT_BUFFER && buffer.len() < MAX_LEN {
            buffer.resize((buffer.len() * 2).min(MAX_LEN), 0);
            continue;
        }
        return None;
    }
}

// ---------------------------------------------------------------------------
// The interceptor
// ---------------------------------------------------------------------------

struct State {
    /// Flows whose owner could not be resolved; retransmissions of their SYN
    /// within `UNKNOWN_TTL` skip the lookup. Recorded only once every deferred
    /// retry has failed.
    unknown: Mutex<HashMap<FlowKey, Instant>>,
}

impl State {
    fn new() -> Self {
        Self {
            unknown: Mutex::new(HashMap::new()),
        }
    }

    fn sweep(&self) {
        let mut unknown = self.unknown.lock().unwrap_or_else(|e| e.into_inner());
        unknown.retain(|_, at| at.elapsed() < UNKNOWN_TTL);
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
struct FlowKey {
    local: IpAddr,
    local_port: u16,
    remote: IpAddr,
    remote_port: u16,
}

struct Inner {
    divert: Arc<Divert>,
    nat: Arc<NatTable>,
    policy: ProcessPolicy,
    observer: Arc<dyn RelayObserver>,
    resolver: Arc<ProcessResolver>,
    state: State,
    relay_port: u16,
    socks: Option<IpAddr>,
    /// PID of the VPN client child, when known.
    ///
    /// It must never be proxied. The SOCKS endpoint is normally loopback (in
    /// which case the capture filter already skips it), but the client also
    /// connects *directly* to the VPN gateway to build the tunnel — that
    /// connection is outbound TCP on a non-loopback address, so a process
    /// pattern like `*` or `zju*` would reflect it into our relay and deadlock
    /// the tunnel. The capture filter cannot express "not this process", so the
    /// exclusion happens here.
    vpn_pid: Mutex<Option<u32>>,
    dropped: AtomicU64,
    unidentified: AtomicU64,
    /// SYNs that reached `try_new_connection` for a 4-tuple that was already
    /// tracked (a retransmission racing the deferred thread). Reflected anyway,
    /// but worth counting: a large number means attribution is stalling.
    duplicate_syn: AtomicU64,
    /// Relays UDP flows through the same SOCKS5 listener.
    ///
    /// `None` when the pump could not be created (no runtime handle), in which
    /// case UDP datagrams are forwarded untouched instead of disappearing.
    udp: Option<Arc<UdpPump>>,
    /// Kept separately from the pump: the capture path records the interface numbers
    /// of each outbound datagram here, because an inbound injection without them is
    /// refused by the driver. `None` together with `udp`.
    udp_sink: Option<Arc<WindowsUdpSink>>,
    /// UDP datagrams handed to the pump, and replies injected back. Diagnostics
    /// only; the pump keeps the per-flow counters.
    udp_sent: AtomicU64,
    /// Shared with `WindowsUdpSink`, which bumps it from the pump's tasks.
    udp_replied: Arc<AtomicU64>,
}

pub struct WindowsInterceptor {
    inner: Arc<Inner>,
    stop: Arc<AtomicBool>,
    threads: Mutex<Vec<JoinHandle<()>>>,
}

impl WindowsInterceptor {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn start(
        relay_port: u16,
        socks_bind: SocketAddr,
        app_dir: &Path,
        policy: ProcessPolicy,
        observer: Arc<dyn RelayObserver>,
        nat: Arc<NatTable>,
        vpn_pid: Option<u32>,
        udp_runtime: Option<tokio::runtime::Handle>,
    ) -> Result<Self, StartError> {
        // Install/start the signed WinDivert kernel driver before opening a
        // handle: on a fresh machine the service does not exist yet, and the
        // user should not have to run an installer by hand.
        crate::backend::proxy::windivert::ensure_windivert_driver(app_dir)
            .map_err(StartError::Platform)?;
        let divert = Divert::open(app_dir).map_err(StartError::Platform)?;

        // The relay receives redirected connections as inbound traffic, which a
        // Public-classified (VPN) adapter would otherwise block. Warn instead of
        // failing: a machine with a stricter firewall policy should still get a
        // proxy that works on the Private profile.
        if let Err(err) = crate::backend::proxy::windivert::ensure_relay_firewall_rule(relay_port) {
            observer.log(format!(
                "per-process proxy: {err} (proxied connections may be blocked on VPN networks; allow this program for all profiles)"
            ));
        }

        let divert = Arc::new(divert);
        let replied = Arc::new(AtomicU64::new(0));
        // The sink is built here rather than by the caller because it needs the
        // WinDivert handle, which `Divert` owns. It is also kept separately so the
        // capture path can hand it the interface numbers of each outbound datagram —
        // the reply cannot be injected without them.
        let udp_sink = udp_runtime
            .as_ref()
            .map(|_| Arc::new(WindowsUdpSink::new(divert.clone(), replied.clone())));
        // Without a runtime handle (a caller that is not on the GUI runtime) UDP
        // simply stays unproxied instead of the whole session failing.
        let udp = match (udp_runtime, udp_sink.clone()) {
            (Some(runtime), Some(sink)) => Some(UdpPump::new_with_runtime(
                Proxy::new(socks_bind),
                sink,
                observer.clone(),
                runtime,
            )),
            _ => None,
        };

        let inner = Arc::new(Inner {
            divert,
            nat,
            policy,
            observer,
            resolver: Arc::new(ProcessResolver::new()),
            state: State::new(),
            relay_port,
            socks: Self::non_loopback_ip(socks_bind.ip()),
            vpn_pid: Mutex::new(vpn_pid),
            dropped: AtomicU64::new(0),
            unidentified: AtomicU64::new(0),
            duplicate_syn: AtomicU64::new(0),
            udp,
            udp_sink,
            udp_sent: AtomicU64::new(0),
            udp_replied: replied,
        });

        let stop = Arc::new(AtomicBool::new(false));
        let (tx, rx) = sync_channel(DEFERRED_QUEUE);
        let capture = match spawn_capture(inner.clone(), stop.clone(), tx) {
            Ok(handle) => handle,
            Err(err) => {
                if let Some(udp) = &inner.udp {
                    udp.stop();
                }
                if let Err(rm_err) = crate::backend::proxy::windivert::remove_relay_firewall_rule()
                {
                    log::warn!("failed to remove the relay firewall rule: {rm_err}");
                }
                return Err(err);
            }
        };
        let deferred = match spawn_deferred(inner.clone(), stop.clone(), rx) {
            Ok(handle) => handle,
            Err(err) => {
                stop.store(true, Ordering::Release);
                if let Some(udp) = &inner.udp {
                    udp.stop();
                }
                inner.divert.shutdown();
                let _ = capture.join();
                if let Err(rm_err) = crate::backend::proxy::windivert::remove_relay_firewall_rule()
                {
                    log::warn!("failed to remove the relay firewall rule: {rm_err}");
                }
                return Err(err);
            }
        };

        Ok(Self {
            inner,
            stop,
            threads: Mutex::new(vec![capture, deferred]),
        })
    }

    /// The SOCKS5 endpoint, so its own traffic can be passed through even when
    /// it is not on loopback.
    ///
    /// Loopback endpoints need nothing: the capture filter already excludes
    /// loopback traffic, which is why the field is `None` for the default
    /// `127.0.0.1:1080` listener.
    fn non_loopback_ip(ip: IpAddr) -> Option<IpAddr> {
        if ip.is_loopback() || ip.is_unspecified() {
            None
        } else {
            Some(ip)
        }
    }
}

impl Interceptor for WindowsInterceptor {
    fn kind(&self) -> &'static str {
        "windivert"
    }

    fn describe(&self) -> String {
        let processes = self.inner.policy.describe();
        // The transport list is honest about the UDP pump: without a runtime handle
        // it does not exist and UDP goes out directly.
        let transports = if self.inner.udp.is_some() {
            "tcp+udp"
        } else {
            "tcp"
        };
        format!("{processes} (relay {transports}/{})", self.inner.relay_port)
    }

    fn clone_handle(&self) -> Arc<dyn Sweepable> {
        Arc::new(SweepHandle {
            inner: self.inner.clone(),
        })
    }

    fn set_vpn_pid(&self, pid: Option<u32>) {
        // Not an `AtomicU32`: the field is read once per new connection from the
        // capture thread and written once per reconnect, so a `Mutex` is simpler and
        // cannot tear the `Option`.
        let mut current = self.inner.vpn_pid.lock().unwrap_or_else(|e| e.into_inner());
        *current = pid;
    }

    fn stop(&self) {
        // Idempotent on purpose: `PerProcProxy::stop()` calls this directly and
        // `PerProcProxy::drop()` calls it again, and an aborted start can drop the
        // interceptor while its blocking start-up is still finishing. Re-entering
        // would shut the WinDivert handle down twice, join already-joined threads,
        // and run `netsh delete` twice — the second failure then shows up in the
        // UI as a spurious warning.
        if self.stop.swap(true, Ordering::AcqRel) {
            return;
        }
        // Cancel UDP flow tasks first so no background task continues injecting
        // packets while the WinDivert handle and firewall rule are torn down.
        if let Some(udp) = &self.inner.udp {
            udp.stop();
        }
        self.inner.divert.shutdown();
        let threads = std::mem::take(&mut *self.threads.lock().unwrap_or_else(|e| e.into_inner()));
        for thread in threads {
            let _ = thread.join();
        }
        // The relay is gone; leaving an inbound allow rule behind would keep a
        // firewall hole open for every session the user never re-creates.
        if let Err(err) = crate::backend::proxy::windivert::remove_relay_firewall_rule() {
            log::warn!("failed to remove the relay firewall rule: {err}");
        }
        let unidentified = self.inner.unidentified.load(Ordering::Relaxed);
        if unidentified > 0 {
            self.inner.observer.log(format!(
                "per-process proxy: {unidentified} connection(s) were not proxied because the owning executable could not be identified"
            ));
        }
        // Duplicate SYNs are normal (a retransmission racing the deferred thread),
        // so this is diagnostics only: if the count is large, attribution is
        // stalling behind a busy kernel table.
        let duplicates = self.inner.duplicate_syn.load(Ordering::Relaxed);
        if duplicates > 0 {
            log::debug!(
                "per-process proxy: reflected {duplicates} duplicate SYN(s) for flows that were already tracked"
            );
        }
        if let Some(udp) = &self.inner.udp {
            let stats = udp.stats();
            let sent = self.inner.udp_sent.load(Ordering::Relaxed);
            let replied = self.inner.udp_replied.load(Ordering::Relaxed);
            log::debug!(
                "per-process proxy: udp {sent} datagram(s) forwarded over {} flow(s), {replied} reply(s) injected ({} flow(s) closed, {} failed, {} dropped)",
                stats.opened.load(Ordering::Relaxed),
                stats.closed.load(Ordering::Relaxed),
                stats.failed.load(Ordering::Relaxed),
                stats.dropped.load(Ordering::Relaxed)
            );
        }
    }
}

/// Stopping is not optional: the capture and deferred threads own `Arc<Inner>`,
/// which owns the WinDivert handle. If the interceptor is dropped without
/// `stop()` — an aborted start drops it while the blocking start-up task is still
/// finishing, and `spawn_blocking` cannot be cancelled — those threads detach and
/// keep the handle (and the firewall rule) open until process exit. A later
/// session would then open a second handle that fights the zombie one.
impl Drop for WindowsInterceptor {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Injects a proxied UDP reply back into the application's socket.
///
/// The application's socket is still `connect()`ed to the real destination (it was
/// never redirected — there is no handshake to redirect), so the only way to
/// satisfy it is a synthesised inbound datagram carrying the destination's address
/// and port.
struct WindowsUdpSink {
    divert: Arc<Divert>,
    replied: Arc<AtomicU64>,
    /// Interface numbers seen on the outbound datagrams of each client, so an
    /// inbound injection can name the interface the application actually uses.
    ///
    /// Stamped with the time it was learned: a client that stops sending keeps its
    /// source port for as long as its socket lives, and an entry pruned while it is
    /// still receiving would make its replies un-injectable.
    interfaces: Mutex<HashMap<SocketAddr, ([u8; 8], Instant)>>,
    /// Injections the driver refused, so a persistent failure is visible in the log
    /// instead of being counted as a successful reply.
    failed: AtomicU64,
}

impl WindowsUdpSink {
    fn new(divert: Arc<Divert>, replied: Arc<AtomicU64>) -> Self {
        Self {
            divert,
            replied,
            interfaces: Mutex::new(HashMap::new()),
            failed: AtomicU64::new(0),
        }
    }

    /// Forget interfaces that have not been refreshed for a whole flow lifetime.
    ///
    /// Age-based rather than a size-triggered `clear()`: clearing a full table
    /// dropped the interface of *every* live client at once, and each of them then
    /// had its replies refused by the driver until it happened to send again. A UDP
    /// client's source port lives as long as its socket, so the stamp is refreshed on
    /// every outbound datagram and only genuinely dead sockets expire.
    fn sweep(&self) {
        let mut guard = self.interfaces.lock().unwrap_or_else(|e| e.into_inner());
        guard.retain(|_, (_, at)| at.elapsed() < udp::FLOW_IDLE_TIMEOUT);
    }

    fn remember_interface(&self, client: SocketAddr, interface: [u8; 8]) {
        let mut guard = self.interfaces.lock().unwrap_or_else(|e| e.into_inner());
        guard.insert(client, (interface, Instant::now()));
    }
}

impl udp::UdpSink for WindowsUdpSink {
    fn deliver(&self, client: SocketAddr, reply: udp::UdpReply) {
        if self.divert.closing.load(Ordering::Acquire) {
            return;
        }
        let Some(datagram) = packet::build_udp_datagram(
            reply.source.ip(),
            reply.source.port(),
            client.ip(),
            client.port(),
            &reply.payload,
        ) else {
            return;
        };
        let mut addr = Address {
            timestamp: 0,
            bits: 0,
            reserved: 0,
            data: [0; 64],
        };
        // Inbound, because the driver would otherwise treat it as another
        // application packet and the filter would capture it again.
        addr.set_outbound(false);
        addr.set_checksums_valid(false, packet::PROTO_UDP);
        // Without the interface the send is refused outright; the value comes from
        // the datagram this client sent, which is the only place it is known.
        //
        // The timestamp is refreshed here, not only on the receive side: a flow that
        // keeps receiving after its last send would otherwise have its interface entry
        // swept while `UdpPump` still considers the flow alive, and every later reply
        // would be dropped for a missing interface.
        let interface = self
            .interfaces
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get_mut(&client)
            .map(|(interface, at)| {
                *at = Instant::now();
                *interface
            });
        let Some(interface) = interface else {
            // Sending with a zeroed interface is guaranteed to fail; report it as
            // the loss it is instead of pretending to have replied.
            let failed = self.failed.fetch_add(1, Ordering::Relaxed) + 1;
            if failed == 1 || failed.is_multiple_of(1000) {
                log::warn!(
                    "per-process proxy: no interface is known for {client} yet; \
                     {failed} UDP replies dropped so far"
                );
            }
            return;
        };
        addr.set_interface(interface);
        if self.divert.send(&datagram, &addr) {
            self.replied.fetch_add(1, Ordering::Relaxed);
        } else {
            let failed = self.failed.fetch_add(1, Ordering::Relaxed) + 1;
            if failed == 1 || failed.is_multiple_of(1000) {
                log::warn!(
                    "per-process proxy: the driver refused {failed} UDP replies so far \
                     (last one to {client}); the application will see those datagrams as lost"
                );
            }
        }
    }
}

struct SweepHandle {
    inner: Arc<Inner>,
}

impl Sweepable for SweepHandle {
    fn sweep(&self) {
        self.inner.state.sweep();
        self.inner.resolver.sweep();
        if let Some(udp) = &self.inner.udp {
            udp.sweep();
        }
        if let Some(sink) = &self.inner.udp_sink {
            sink.sweep();
        }
    }
}

fn spawn_capture(
    inner: Arc<Inner>,
    stop: Arc<AtomicBool>,
    pending: SyncSender<(Vec<u8>, Address)>,
) -> Result<JoinHandle<()>, StartError> {
    std::thread::Builder::new()
        .name("perproc-windivert".into())
        .spawn(move || {
            let mut buffer = vec![0u8; MAX_PACKET_SIZE];
            loop {
                if stop.load(Ordering::Acquire) {
                    break;
                }
                let mut addr = Address {
                    timestamp: 0,
                    bits: 0,
                    reserved: 0,
                    data: [0; 64],
                };
                let mut length = 0u32;
                if !inner.divert.recv(&mut buffer, &mut length, &mut addr) {
                    if inner.divert.closing.load(Ordering::Acquire) {
                        break;
                    }
                    let code = unsafe { GetLastError() }.0 as i32;
                    if code == ERROR_NO_DATA {
                        inner.observer.log(
                            "per-process proxy: WinDivert handle closed unexpectedly (ERROR_NO_DATA); stopping capture"
                                .to_string(),
                        );
                        break;
                    }
                    inner.observer.log(format!(
                        "per-process proxy: WinDivert receive failed (error {code}); retrying"
                    ));
                    std::thread::sleep(Duration::from_millis(50));
                    continue;
                }
                if length as usize > buffer.len() {
                    continue;
                }
                inner.handle(&mut buffer[..length as usize], &mut addr, &pending);
            }
        })
        .map_err(|err| {
            StartError::Platform(format!("cannot spawn perproc-windivert thread: {err}"))
        })
}

fn spawn_deferred(
    inner: Arc<Inner>,
    stop: Arc<AtomicBool>,
    rx: Receiver<(Vec<u8>, Address)>,
) -> Result<JoinHandle<()>, StartError> {
    std::thread::Builder::new()
        .name("perproc-windivert-deferred".into())
        .spawn(move || {
            while let Ok(first) = rx.recv() {
                if stop.load(Ordering::Acquire) {
                    break;
                }
                // Work in batches, not one packet at a time. This thread serves every
                // process on the machine, so sleeping `DEFERRED_DELAY` while holding a
                // single packet would stall every other process's handshake behind it.
                // Everything already queued is retried together and the backoff is
                // paid once per round instead of once per connection.
                let mut pending: Vec<(Vec<u8>, Address)> = vec![first];
                while let Ok(next) = rx.try_recv() {
                    pending.push(next);
                    if pending.len() >= DEFERRED_BATCH {
                        break;
                    }
                }
                let mut attempts = 1;
                loop {
                    if stop.load(Ordering::Acquire) {
                        break;
                    }
                    // Try before sleeping: the table is usually populated by the time
                    // the next packet arrives, and sleeping first would delay every
                    // deferred connection by `DEFERRED_DELAY` for nothing.
                    pending.retain_mut(|(packet, addr)| !inner.try_new_connection(packet, addr));
                    if pending.is_empty() || attempts >= DEFERRED_RETRIES {
                        break;
                    }
                    attempts += 1;
                    std::thread::sleep(DEFERRED_DELAY);
                }
                // Out of retries: remember the flow as unattributable for a couple of
                // seconds so a retransmitted SYN does not cost a `GetExtendedTcpTable`
                // syscall each time, then forward it unchanged so the application
                // connects directly (or fails visibly) instead of hanging.
                for (packet, addr) in pending {
                    // A stop can land in the middle of the batch: the WinDivert handle
                    // is shut down before this thread is joined, so replaying a packet
                    // here would either fail or, worse, inject traffic after the
                    // firewall rule has been removed and the relay port closed.
                    if stop.load(Ordering::Acquire) {
                        break;
                    }
                    inner.unidentified.fetch_add(1, Ordering::Relaxed);
                    if let Some(info) = packet::parse(&packet) {
                        inner
                            .state
                            .unknown
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .insert(
                                FlowKey {
                                    local: info.source,
                                    local_port: info.source_port,
                                    remote: info.destination,
                                    remote_port: info.destination_port,
                                },
                                Instant::now(),
                            );
                    }
                    inner.divert.send(&packet, &addr);
                }
            }
        })
        .map_err(|err| {
            StartError::Platform(format!(
                "cannot spawn perproc-windivert-deferred thread: {err}"
            ))
        })
}

impl Inner {
    /// Whether a PID must never be proxied.
    ///
    /// Two processes have to be excluded:
    /// - this process, because the relay's own upstream sockets to the SOCKS
    ///   listener are ordinary outbound connections and would be re-captured;
    /// - the VPN client child, because it connects to the gateway to build the
    ///   tunnel. That connection is outbound TCP to a non-loopback address, so a
    ///   broad pattern (`*`, `zju*`) would reflect it into our relay and deadlock
    ///   the tunnel — the process list cannot be trusted to exclude it, since the
    ///   user may well want to proxy everything else.
    fn is_excluded_pid(&self, pid: u32) -> bool {
        if self.resolver.is_self(pid) {
            return true;
        }
        let vpn = self.vpn_pid.lock().unwrap_or_else(|e| e.into_inner());
        *vpn == Some(pid)
    }

    /// Decide a captured outbound UDP datagram: proxy it, or let it through.
    ///
    /// UDP has no handshake, so there is nothing to reflect. The datagram is
    /// consumed here (the application must not also send it directly, or a DNS
    /// query would leak outside the tunnel) and handed to the pump, which answers
    /// later through [`UdpSink::deliver`] — a synthesised inbound datagram that
    /// looks like a reply from the original destination.
    ///
    /// A datagram we cannot attribute is *forwarded*, not dropped: losing traffic
    /// is worse than leaking one datagram, and the process attribution may simply
    /// not have caught up yet.
    fn handle_udp(&self, packet: &mut [u8], addr: &mut Address, info: &PacketInfo) {
        let Some(udp) = self.udp.as_ref() else {
            self.divert.send(packet, addr);
            return;
        };
        // Keep the destinations that must not go through the tunnel, in lockstep
        // with `should_redirect` on the Linux side:
        //  - port 53: the SOCKS5 server would dial the resolver through the tunnel,
        //    and zju-connect refuses destinations outside the sangfor resource
        //    whitelist, so a refused association turns into a resolver timeout —
        //    worse than the local resolution the README documents.
        //  - multicast/broadcast and 0/8: mDNS (`224.0.0.251:5353`), SSDP
        //    (`239.255.255.250:1900`) and `255.255.255.255` have no proxy meaning;
        //    swallowing them silently breaks discovery and name resolution.
        if !udp_destination_is_proxyable(info.destination, info.destination_port) {
            self.divert.send(packet, addr);
            return;
        }
        // Never capture the relay's own traffic, the VPN client's tunnel, or
        // anything loopback; the filter already hides loopback, this covers a
        // non-loopback SOCKS endpoint.
        if let Some(socks) = self.socks {
            if info.destination == socks {
                self.divert.send(packet, addr);
                return;
            }
        }
        let key = FlowKey {
            local: info.source,
            local_port: info.source_port,
            remote: info.destination,
            remote_port: info.destination_port,
        };
        let pid = match self.resolver.resolve_udp(info.source, info.source_port) {
            Some(pid) => pid,
            None => {
                // Not attributable yet: forward, and let the next datagram of the
                // flow (DNS retries in well under a second) be captured instead.
                self.unidentified.fetch_add(1, Ordering::Relaxed);
                self.divert.send(packet, addr);
                return;
            }
        };
        if self.is_excluded_pid(pid) {
            self.divert.send(packet, addr);
            return;
        }
        let Some(name) = self.resolver.name(pid) else {
            self.divert.send(packet, addr);
            return;
        };
        if !self.policy.matches(&name) || super::is_vpn_client(&name) {
            self.divert.send(packet, addr);
            return;
        }
        let key = UdpFlowKey {
            client: SocketAddr::new(key.local, key.local_port),
            target: SocketAddr::new(key.remote, key.remote_port),
        };
        let payload = &packet[info.transport_offset + 8..info.total_len];
        self.udp_sent.fetch_add(1, Ordering::Relaxed);
        // Remember which interface the datagram left on. The reply is synthesized from
        // scratch, so this capture is the only place the inbound injection can learn
        // the interface numbers it must carry — with `0/0` the driver rejects it.
        if let Some(sink) = self.udp_sink.as_ref() {
            sink.remember_interface(key.client, addr.interface());
        }
        udp.forward(
            UdpFlowRequest {
                key,
                target: Target::new(key.target.ip(), key.target.port()),
                process: Some(name),
            },
            payload,
        );
    }

    fn handle(
        &self,
        packet: &mut [u8],
        addr: &mut Address,
        pending: &SyncSender<(Vec<u8>, Address)>,
    ) {
        let Some(info) = packet::parse_any(packet) else {
            // Fragments and unknown header chains: forward untouched rather than
            // drop, and count them.
            self.dropped.fetch_add(1, Ordering::Relaxed);
            self.divert.send(packet, addr);
            return;
        };
        if info.is_udp() {
            self.handle_udp(packet, addr, &info);
            return;
        }

        // 1) Relay -> application. The relay's reply packet has the relay port as
        //    its source port; un-swap and restore the application's destination
        //    port.
        if info.source_port == self.relay_port {
            let key = NatKey {
                local: info.source,
                remote: info.destination,
                client_port: info.destination_port,
            };
            if let Some(entry) = self.nat.get(&key) {
                packet::swap_addresses(packet, &info);
                packet::set_source_port(packet, &info, entry.target.port);
                packet::update_checksums(packet, &info);
                addr.set_outbound(false);
                addr.set_checksums_valid(info.is_v6, info.protocol);
                self.divert.send(packet, addr);
            }
            // Drop orphan packets from our exclusive `relay_port` (e.g. late
            // RST/FIN after the NAT entry expired) instead of leaking them out.
            return;
        }

        let is_new = info.is_new_connection();
        let key = NatKey {
            local: info.source,
            remote: info.destination,
            client_port: info.source_port,
        };

        // 2) Follow-up packets of a flow we already redirected.
        //
        // A fresh SYN on the same key is a *new* connection, whether or not it
        // targets the same port: the application got a new socket on a recycled
        // ephemeral port. The old entry must go, or a flow that was proxied keeps
        // a stale row that would mis-route the new connection.
        if let Some(entry) = self.nat.get(&key) {
            if is_new {
                if entry.is_closed()
                    || entry.is_expired_pending()
                    || entry.target.port != info.destination_port
                    || !entry.matches_syn_seq(info.tcp_seq)
                {
                    // Recycled port or expired pending flow: mark closed, forget
                    // the old verdict and cached owner, then decide from scratch.
                    if !entry.is_closed() {
                        entry.mark_closed();
                    }
                    self.nat.remove_if_same(&entry);
                    self.resolver.forget(
                        info.source,
                        info.source_port,
                        info.destination,
                        entry.target.port,
                    );
                } else {
                    // Retransmission of a SYN for an active (pending or already
                    // accepted) flow to the same destination port: keep the live
                    // NAT entry intact and reflect it again.
                    self.reflect(packet, &info, addr);
                    return;
                }
            } else if entry.target.port == info.destination_port {
                // Same-flow traffic, including the trailing ACK/FIN/RST of a flow
                // the relay has already closed. A closed entry must still be
                // reflected: forwarding it to the real destination would leak
                // packets to the public network and leave the relay's socket stuck
                // in FIN_WAIT_1/LAST_ACK, waiting for a peer that never answers.
                self.reflect(packet, &info, addr);
                return;
            }
        }

        // 3) Never touch the proxy's own traffic. Loopback is already excluded
        //    by the filter; this catches a non-loopback SOCKS endpoint.
        if let Some(socks) = self.socks {
            if info.destination == socks {
                self.divert.send(packet, addr);
                return;
            }
        }

        if !is_new {
            // A connection opened before interception started (or across a
            // restart) cannot be attributed retroactively; let it run.
            self.divert.send(packet, addr);
            return;
        }

        // 4) Fresh SYN: decide now, or hand it to the deferred thread.
        // Drop any cached owner first: this is a brand-new connection, and Windows
        // hands out ephemeral ports from a narrow range, so the previous holder of
        // this port may well have been another process. One syscall per connection
        // is cheap; attributing a connection to the wrong process is not. (A SYN
        // retransmission of an already-reflected flow never gets here — step 2
        // handles it — so this costs one lookup per connection, not per packet.)
        //
        // The query runs inline here, not on the deferred thread: that thread is a
        // single thread serving *every* process on the machine, so pushing the
        // first lookup to it would serialise all TCP handshakes behind one another.
        // The deferred path exists only for the case where the kernel table is not
        // populated yet, which is rare for a SYN that has already left the socket.
        self.resolver.forget(
            info.source,
            info.source_port,
            info.destination,
            info.destination_port,
        );
        if self.try_new_connection(packet, addr) {
            return;
        }
        match pending.try_send((packet.to_vec(), *addr)) {
            Ok(()) => {}
            Err(TrySendError::Full((packet, addr)))
            | Err(TrySendError::Disconnected((packet, addr))) => {
                // Under SYN pressure there is no queue slot. Try once inline, and
                // if the owner still cannot be identified forward the packet
                // unchanged: dropping it here would stall the application until a
                // retransmission, and the retransmission would be handled by the
                // same overloaded path.
                let mut packet = packet;
                let mut addr = addr;
                if !self.try_new_connection(&mut packet, &mut addr) {
                    self.dropped.fetch_add(1, Ordering::Relaxed);
                    self.divert.send(&packet, &addr);
                }
            }
        }
    }

    /// Resolve the owner of an outbound SYN and redirect it if the process list
    /// matches. Returns `false` when the owner is not known yet (retry later).
    fn try_new_connection(&self, packet: &mut [u8], addr: &mut Address) -> bool {
        let Some(info) = packet::parse(packet) else {
            return true;
        };
        let flow = FlowKey {
            local: info.source,
            local_port: info.source_port,
            remote: info.destination,
            remote_port: info.destination_port,
        };
        // A SYN we already gave up on (all deferred retries failed) is forwarded
        // unchanged. This is only ever recorded after the retries are exhausted:
        // recording it earlier would make the very first retry skip the lookup
        // and silently fall through to a direct connection.
        {
            let unknown = self.state.unknown.lock().unwrap_or_else(|e| e.into_inner());
            if unknown
                .get(&flow)
                .is_some_and(|at| at.elapsed() < UNKNOWN_TTL)
            {
                self.divert.send(packet, addr);
                return true;
            }
        }
        let Some(pid) = self.resolver.resolve(
            info.source,
            info.source_port,
            info.destination,
            info.destination_port,
        ) else {
            return false;
        };
        if self.is_excluded_pid(pid) {
            // Our own relay's upstream connection, or the VPN client building its
            // tunnel: always direct.
            self.divert.send(packet, addr);
            return true;
        }
        let Some(name) = self.resolver.name(pid) else {
            self.unidentified.fetch_add(1, Ordering::Relaxed);
            self.divert.send(packet, addr);
            return true;
        };
        if !self.policy.matches(&name) {
            self.divert.send(packet, addr);
            return true;
        }
        // Name fallback for the VPN client. The pid exclusion above is exact, but it
        // only becomes known after the child is spawned, and the client starts
        // dialling the gateway immediately — a `*` pattern would reflect that dial
        // into our relay and deadlock the tunnel before `set_vpn_pid` catches up.
        if super::is_vpn_client(&name) {
            self.divert.send(packet, addr);
            return true;
        }

        let entry = Arc::new(
            NatEntry::new(
                NatKey {
                    local: info.source,
                    remote: info.destination,
                    client_port: info.source_port,
                },
                Target::new(info.destination, info.destination_port),
                Route::Proxy,
                Some(name),
            )
            .with_syn_seq(info.tcp_seq),
        );
        // Never replace a live entry: this path also runs on the deferred thread,
        // which may be holding a copy of a SYN that the inline path has already
        // reflected *and* that the relay has already accepted. Overwriting the
        // accepted entry with a `PENDING` one would hand the live connection's NAT
        // mapping to an entry nothing will ever accept, so it would be swept away
        // after `PENDING_TIMEOUT` and the connection would die mid-transfer.
        // Reflecting the duplicate anyway is harmless: the client's stack ignores a
        // second SYN-ACK for a socket it has already established.
        let outcome = self.nat.insert_if_absent(entry);
        if outcome == InsertOutcome::AlreadyTracked {
            self.duplicate_syn.fetch_add(1, Ordering::Relaxed);
        }
        self.reflect(packet, &info, addr);
        true
    }

    /// Outbound `L:sp -> R:dp` becomes inbound `R:sp -> L:relay`.
    fn reflect(&self, packet: &mut [u8], info: &PacketInfo, addr: &mut Address) {
        packet::swap_addresses(packet, info);
        packet::set_destination_port(packet, info, self.relay_port);
        packet::update_checksums(packet, info);
        addr.set_outbound(false);
        // Deliberately *not* marked as an impostor: the packet is now inbound, and
        // the `outbound` filter can never pick it up again. Marking it would only
        // make the driver decrement the TTL, and drop the packet outright when the
        // application set TTL=1.
        addr.set_checksums_valid(info.is_v6, info.protocol);
        self.divert.send(packet, addr);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_flags_round_trip() {
        let mut addr = Address {
            timestamp: 0,
            bits: 0,
            reserved: 0,
            data: [0; 64],
        };
        assert!(!addr.is_outbound());
        addr.set_outbound(true);
        assert!(addr.is_outbound());
        assert!(!addr.is_loopback());
        // The reflected packet is reinjected as inbound with recomputed checksums;
        // it must never be marked impostor, because the driver would then decrement
        // the TTL and drop an incoming TTL=1 packet.
        addr.set_checksums_valid(false, packet::PROTO_TCP);
        assert!(addr.bits & (1 << BIT_IP_CHECKSUM) != 0);
        assert!(addr.bits & (1 << BIT_TCP_CHECKSUM) != 0);
        assert!(
            addr.bits & (1 << BIT_UDP_CHECKSUM) == 0,
            "a TCP packet must not claim a valid UDP checksum"
        );
        assert!(addr.bits & (1 << BIT_IMPOSTOR) == 0);
        addr.set_outbound(false);
        assert!(!addr.is_outbound());
    }

    #[test]
    fn flow_key_distinguishes_ports_and_addresses() {
        let a = FlowKey {
            local: "127.0.0.1".parse().unwrap(),
            local_port: 1000,
            remote: "10.0.0.1".parse().unwrap(),
            remote_port: 3389,
        };
        let b = FlowKey {
            local_port: 1001,
            ..a
        };
        assert_ne!(a, b);
    }

    #[test]
    fn open_error_messages_name_the_actual_cause() {
        assert!(describe_open_error(5).contains("administrator"));
        assert!(describe_open_error(2).contains("WinDivert64.sys"));
        assert!(describe_open_error(9999).contains("9999"));
    }

    #[test]
    fn loopback_socks_endpoint_is_excluded_by_the_filter() {
        assert!(FILTER.contains("!loopback"));
        assert!(FILTER.contains("outbound"));
        assert!(FILTER.contains("tcp"));
    }
}
