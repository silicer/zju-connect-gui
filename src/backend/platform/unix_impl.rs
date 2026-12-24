use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::time::Duration;

use tokio::process::Child;

use super::{
    is_stale_core_exe_unix, ElevationError, SingleInstanceError, StaleCoreCleanupReport, WaitError,
};

/// No-op on unix; the windows build attaches a hidden console here so CTRL_BREAK
/// can later be delivered to the child.
pub fn init_console_for_signaling() {}

/// True when running as root (euid 0).
///
/// TUN mode and the per-process proxy (loading and attaching eBPF programs to
/// a cgroup) both require root on Linux; zju-connect's non-TUN mode runs fine as
/// a regular user. The manager rejects TUN/per-process starts when this is
/// false, and the frontend offers an elevation flow (which is unsupported on
/// unix, so the start is then retried with those features disabled).
pub fn is_process_elevated() -> bool {
    unsafe { libc::geteuid() == 0 }
}

pub fn relaunch_self_elevated(_args: &[String]) -> Result<(), ElevationError> {
    Err(ElevationError::Unsupported)
}

/// Polls whether `pid` is still alive using `kill(pid, 0)` (works on Linux and macOS).
pub fn wait_for_process_exit(pid: u32, timeout: Duration) -> Result<(), WaitError> {
    use nix::errno::Errno;
    use nix::sys::signal::kill;
    use nix::unistd::Pid;

    if pid == 0 || pid > i32::MAX as u32 {
        return Ok(());
    }
    let target = Pid::from_raw(pid as i32);
    let deadline = std::time::Instant::now() + timeout;
    loop {
        match kill(target, None) {
            Err(Errno::ESRCH) => return Ok(()),
            Ok(()) | Err(Errno::EPERM) => {}
            Err(err) => {
                return Err(WaitError::Io(std::io::Error::other(format!(
                    "kill(0) failed: {err}"
                ))));
            }
        }
        if std::time::Instant::now() >= deadline {
            return Err(WaitError::Timeout);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Send SIGINT to the child's process group (falling back to the child PID if
/// the process group is gone). Returns Ok if the signal could be queued; the
/// caller is responsible for waiting for the process to actually exit.
pub fn signal_child_to_quit(child: &Child) -> std::io::Result<()> {
    use nix::errno::Errno;
    use nix::sys::signal::{kill, Signal};
    use nix::unistd::Pid;
    let Some(pid) = child.id() else {
        return Ok(());
    };
    if pid <= 1 || pid > i32::MAX as u32 {
        return Ok(());
    }
    let pgid = Pid::from_raw(-(pid as i32));
    match kill(pgid, Signal::SIGINT) {
        Ok(()) => Ok(()),
        Err(Errno::ESRCH) => {
            kill(Pid::from_raw(pid as i32), Signal::SIGINT)
                .map_err(|err| std::io::Error::other(format!("kill failed: {err}")))?;
            Ok(())
        }
        Err(err) => Err(std::io::Error::other(format!("kill failed: {err}"))),
    }
}

/// Placeholder guard on Unix (Windows attaches children to a Job Object).
pub struct ChildProcessGuard;

impl ChildProcessGuard {
    pub fn close(self) {}
}

pub fn attach_child_to_job(_child: &Child) -> Option<ChildProcessGuard> {
    None
}

pub fn terminate_child_job(_guard: &ChildProcessGuard) {}

pub fn force_kill_child_tree(pid: u32) {
    use nix::sys::signal::{kill, Signal};
    use nix::unistd::Pid;
    if pid <= 1 || pid > i32::MAX as u32 {
        return;
    }
    let _ = kill(Pid::from_raw(-(pid as i32)), Signal::SIGKILL);
    let _ = kill(Pid::from_raw(pid as i32), Signal::SIGKILL);
}

pub fn force_kill_pid(pid: u32) {
    force_kill_child_tree(pid);
}

/// Quote a single argv entry for the underlying OS. On unix we pass argv directly,
/// so this is a no-op that exists for API parity with the windows side.
pub fn escape_arg(arg: &str) -> String {
    arg.to_string()
}

/// RAII guard for the single-instance lock. The kernel releases the flock when the
/// underlying file descriptor is closed (i.e. when this guard is dropped or the
/// process exits, including via SIGKILL).
pub struct SingleInstanceGuard {
    _file: File,
}

/// Acquire an exclusive, non-blocking flock on `lock_path`. Returns
/// `SingleInstanceError::AlreadyRunning` if another process already holds it. Other
/// failures (file open / underlying flock errors) surface as `Io`.
pub fn acquire_single_instance(
    lock_path: &Path,
) -> Result<SingleInstanceGuard, SingleInstanceError> {
    use std::os::unix::fs::OpenOptionsExt;

    // `mode(0o644)` so a later non-elevated launch can still open the file
    // read-only after an elevated run created it (see the fallback below);
    // the file lives in the per-user `0o700` data directory, so it is not
    // exposed to other local users by being group/other-readable.
    let file = match OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o644)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(lock_path)
    {
        Ok(file) => {
            // When running elevated, only hand ownership back if the opened
            // descriptor is a single-link regular file owned by root or the
            // invoking user (preventing hardlink-based fchown abuse).
            if unsafe { libc::geteuid() == 0 } {
                use std::os::unix::fs::MetadataExt;
                if let (Some((uid, gid)), Ok(meta)) =
                    (crate::backend::fs_util::invoking_uid_gid(), file.metadata())
                {
                    if meta.file_type().is_file()
                        && meta.nlink() == 1
                        && (meta.uid() == 0 || meta.uid() == uid)
                    {
                        let rc = unsafe { libc::fchown(file.as_raw_fd(), uid, gid) };
                        if rc != 0 {
                            log::warn!(
                                "could not restore ownership of {} to uid {uid}: {}",
                                lock_path.display(),
                                std::io::Error::last_os_error()
                            );
                        }
                    }
                }
            }
            file
        }
        // A prior elevated run may have left `instance.lock` owned by root;
        // `flock(2)` works on a read-only descriptor when readable.
        Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(lock_path)?,
        Err(err) => return Err(SingleInstanceError::Io(err)),
    };
    let ret = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if ret == 0 {
        return Ok(SingleInstanceGuard { _file: file });
    }
    let err = std::io::Error::last_os_error();
    match err.raw_os_error() {
        Some(code) if code == libc::EWOULDBLOCK || code == libc::EAGAIN => {
            Err(SingleInstanceError::AlreadyRunning)
        }
        _ => Err(SingleInstanceError::Io(err)),
    }
}

const ACTIVATE_SOCKET_FILE: &str = "instance.sock";
const MAX_UNIX_SOCKET_PATH_BYTES: usize = 96;

/// Listens on `{data_dir}/instance.sock` for second-instance activation
/// signals so double-clicking while already running brings the main window forward.
pub struct InstanceActivationListener {
    sock_path: PathBuf,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl InstanceActivationListener {
    pub fn start(data_dir: &Path) -> io::Result<(Self, tokio::sync::mpsc::Receiver<()>)> {
        use std::os::unix::fs::{FileTypeExt, PermissionsExt};

        let sock_path = data_dir.join(ACTIVATE_SOCKET_FILE);
        if sock_path.as_os_str().as_encoded_bytes().len() > MAX_UNIX_SOCKET_PATH_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "activation socket path exceeds sun_path budget",
            ));
        }
        match std::fs::remove_file(&sock_path) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }

        let listener = tokio::net::UnixListener::bind(&sock_path)?;
        let meta = std::fs::symlink_metadata(&sock_path)?;
        if !meta.file_type().is_socket() {
            let _ = std::fs::remove_file(&sock_path);
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "activation path is not a unix socket",
            ));
        }
        if let Err(err) =
            std::fs::set_permissions(&sock_path, std::fs::Permissions::from_mode(0o600))
        {
            let _ = std::fs::remove_file(&sock_path);
            return Err(err);
        }

        let own_uid = unsafe { libc::geteuid() };
        let invoking_uid = if own_uid == 0 {
            if let Some((uid, gid)) = crate::backend::fs_util::invoking_uid_gid() {
                if let Ok(c_path) = std::ffi::CString::new(sock_path.as_os_str().as_encoded_bytes())
                {
                    let rc = unsafe { libc::lchown(c_path.as_ptr(), uid, gid) };
                    if rc != 0 {
                        log::warn!(
                            "could not restore ownership of {} to uid {uid}: {}",
                            sock_path.display(),
                            io::Error::last_os_error()
                        );
                    }
                }
                Some(uid)
            } else {
                None
            }
        } else {
            None
        };

        let (tx, rx) = tokio::sync::mpsc::channel(4);
        let task = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            loop {
                let (mut stream, _) = match listener.accept().await {
                    Ok(pair) => pair,
                    Err(err) => {
                        log::warn!("activation socket accept failed: {err}");
                        break;
                    }
                };
                let Ok(cred) = stream.peer_cred() else {
                    continue;
                };
                let peer_uid = cred.uid();
                let allowed =
                    peer_uid == own_uid || peer_uid == 0 || invoking_uid == Some(peer_uid);
                if !allowed {
                    continue;
                }
                let mut buf = [0u8; 16];
                if let Ok(Ok(n)) =
                    tokio::time::timeout(Duration::from_millis(500), stream.read(&mut buf)).await
                {
                    if buf[..n].trim_ascii() == b"open" {
                        let _ = tx.try_send(());
                        let _ = tokio::time::timeout(
                            Duration::from_millis(500),
                            stream.write_all(b"ok\n"),
                        )
                        .await;
                    }
                }
            }
        });

        Ok((
            Self {
                sock_path,
                task: Some(task),
            },
            rx,
        ))
    }

    pub fn shutdown(mut self) {
        self.cleanup();
    }

    fn cleanup(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
        let _ = std::fs::remove_file(&self.sock_path);
    }
}

impl Drop for InstanceActivationListener {
    fn drop(&mut self) {
        self.cleanup();
    }
}

pub fn notify_running_instance(data_dir: &Path) -> io::Result<()> {
    use std::io::{Read, Write};
    let sock_path = data_dir.join(ACTIVATE_SOCKET_FILE);
    let deadline = std::time::Instant::now() + Duration::from_millis(1500);
    let mut stream = loop {
        match std::os::unix::net::UnixStream::connect(&sock_path) {
            Ok(stream) => break stream,
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
                ) =>
            {
                if std::time::Instant::now() >= deadline {
                    return Err(err);
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(err) => return Err(err),
        }
    };
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    stream.write_all(b"open\n")?;
    stream.flush()?;
    let mut ack = [0u8; 16];
    let n = stream.read(&mut ack)?;
    if ack[..n].trim_ascii() == b"ok" {
        Ok(())
    } else {
        Err(io::Error::other("unexpected activation socket response"))
    }
}

#[cfg(target_os = "linux")]
fn is_linux_zombie(pid: u32) -> bool {
    let status_path = format!("/proc/{pid}/status");
    let Ok(text) = std::fs::read_to_string(status_path) else {
        return false;
    };
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("State:") {
            return rest.trim_start().starts_with(['Z', 'X']);
        }
    }
    false
}

#[cfg(target_os = "macos")]
fn macos_proc_bsdinfo(pid: u32) -> Option<libc::proc_bsdinfo> {
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
    let ret = unsafe {
        libc::proc_pidinfo(
            pid as libc::c_int,
            libc::PROC_PIDTBSDINFO,
            0,
            (&raw mut info).cast(),
            size,
        )
    };
    if ret == size {
        Some(info)
    } else {
        None
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn read_exe_path(pid: u32) -> Option<String> {
    #[cfg(target_os = "linux")]
    {
        std::fs::read_link(format!("/proc/{pid}/exe"))
            .ok()
            .map(|p| p.to_string_lossy().into_owned())
    }
    #[cfg(target_os = "macos")]
    {
        let mut buf = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
        let ret = unsafe {
            libc::proc_pidpath(
                pid as libc::c_int,
                buf.as_mut_ptr().cast(),
                buf.len() as u32,
            )
        };
        if ret > 0 {
            let len = (ret as usize).min(buf.len());
            Some(String::from_utf8_lossy(&buf[..len]).into_owned())
        } else {
            None
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn is_pid_alive_non_zombie(pid: u32) -> bool {
    use nix::errno::Errno;
    use nix::sys::signal::kill;
    use nix::unistd::Pid;
    if pid <= 1 || pid > i32::MAX as u32 {
        return false;
    }
    match kill(Pid::from_raw(pid as i32), None) {
        Err(Errno::ESRCH) => return false,
        Ok(()) | Err(Errno::EPERM) => {}
        Err(_) => return false,
    }
    #[cfg(target_os = "linux")]
    {
        if !Path::new(&format!("/proc/{pid}")).exists() || is_linux_zombie(pid) {
            return false;
        }
    }
    #[cfg(target_os = "macos")]
    {
        match macos_proc_bsdinfo(pid) {
            Some(info) if info.pbi_status == libc::SZOMB => return false,
            None => return false,
            Some(_) => {}
        }
    }
    true
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn terminate_unix_targets(targets: Vec<u32>, report: &mut StaleCoreCleanupReport) {
    use nix::errno::Errno;
    use nix::sys::signal::{kill, Signal};
    use nix::unistd::Pid;

    if targets.is_empty() {
        return;
    }

    let mut pending = Vec::new();
    for pid in targets {
        if pid <= 1 || pid > i32::MAX as u32 {
            continue;
        }
        match kill(Pid::from_raw(pid as i32), Signal::SIGINT) {
            Ok(()) => pending.push(pid),
            Err(Errno::ESRCH) => report.killed.push(pid),
            Err(Errno::EPERM) => report.failed.push((pid, "没有权限终止进程".to_string())),
            Err(err) => report.failed.push((pid, format!("SIGINT 失败: {err}"))),
        }
    }

    let sigint_deadline = std::time::Instant::now() + Duration::from_millis(2500);
    while !pending.is_empty() {
        let mut still_alive = Vec::with_capacity(pending.len());
        for pid in pending {
            if is_pid_alive_non_zombie(pid) {
                still_alive.push(pid);
            } else {
                report.killed.push(pid);
            }
        }
        pending = still_alive;
        if pending.is_empty() || std::time::Instant::now() >= sigint_deadline {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }

    if pending.is_empty() {
        return;
    }

    let mut force_pending = Vec::new();
    for pid in pending {
        if !is_pid_alive_non_zombie(pid) {
            report.killed.push(pid);
            continue;
        }
        // Re-verify the executable path right before SIGKILL to avoid killing
        // an unrelated process that recycled the PID during the wait window.
        let still_core = read_exe_path(pid).is_some_and(|p| is_stale_core_exe_unix(&p));
        if !still_core {
            continue;
        }
        match kill(Pid::from_raw(pid as i32), Signal::SIGKILL) {
            Ok(()) => force_pending.push(pid),
            Err(Errno::ESRCH) => report.killed.push(pid),
            Err(Errno::EPERM) => report
                .failed
                .push((pid, "没有权限强制终止进程".to_string())),
            Err(err) => report.failed.push((pid, format!("SIGKILL 失败: {err}"))),
        }
    }

    let sigkill_deadline = std::time::Instant::now() + Duration::from_millis(1500);
    while !force_pending.is_empty() {
        let mut still_alive = Vec::with_capacity(force_pending.len());
        for pid in force_pending {
            if is_pid_alive_non_zombie(pid) {
                still_alive.push(pid);
            } else {
                report.killed.push(pid);
            }
        }
        force_pending = still_alive;
        if force_pending.is_empty() || std::time::Instant::now() >= sigkill_deadline {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }

    for pid in force_pending {
        report
            .failed
            .push((pid, "SIGKILL 后进程仍未退出".to_string()));
    }
}

/// Find and terminate lingering `zju-connect` core processes left over from
/// an abrupt crash or forced exit.
#[cfg(target_os = "linux")]
pub fn cleanup_stale_core_processes() -> StaleCoreCleanupReport {
    use std::os::unix::fs::MetadataExt;

    let mut report = StaleCoreCleanupReport::default();
    let own_pid = std::process::id();
    let own_euid = unsafe { libc::geteuid() };
    let invoking_uid = if own_euid == 0 {
        crate::backend::fs_util::invoking_uid_gid().map(|(u, _)| u)
    } else {
        None
    };

    let Ok(entries) = std::fs::read_dir("/proc") else {
        return report;
    };

    let mut targets = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        let Ok(pid) = name_str.parse::<u32>() else {
            continue;
        };
        if pid <= 1 || pid == own_pid {
            continue;
        }
        let Ok(meta) = std::fs::metadata(entry.path()) else {
            continue;
        };
        let proc_uid = meta.uid();
        if is_linux_zombie(pid) {
            continue;
        }
        if own_euid == 0 {
            if proc_uid != 0 && invoking_uid != Some(proc_uid) {
                continue;
            }
            if read_exe_path(pid).is_some_and(|p| is_stale_core_exe_unix(&p)) {
                targets.push(pid);
            }
        } else if proc_uid == own_euid {
            if read_exe_path(pid).is_some_and(|p| is_stale_core_exe_unix(&p)) {
                targets.push(pid);
            }
        } else if proc_uid == 0 {
            if let Ok(cmdline) = std::fs::read(entry.path().join("cmdline")) {
                let first_arg = cmdline.split(|&b| b == 0).next().unwrap_or(&[]);
                let arg_str = String::from_utf8_lossy(first_arg);
                if is_stale_core_exe_unix(&arg_str) {
                    report
                        .failed
                        .push((pid, "权限不足（root 权限残留进程）".to_string()));
                }
            }
        }
    }

    terminate_unix_targets(targets, &mut report);
    report
}

#[cfg(target_os = "macos")]
pub fn cleanup_stale_core_processes() -> StaleCoreCleanupReport {
    let mut report = StaleCoreCleanupReport::default();
    let own_pid = std::process::id();
    let own_euid = unsafe { libc::geteuid() };
    let invoking_uid = if own_euid == 0 {
        crate::backend::fs_util::invoking_uid_gid().map(|(u, _)| u)
    } else {
        None
    };

    let count = unsafe { libc::proc_listallpids(std::ptr::null_mut(), 0) };
    if count <= 0 {
        return report;
    }
    let cap = (count as usize).saturating_add(64);
    let mut pids = vec![0 as libc::pid_t; cap];
    let bytes = (pids.len() * std::mem::size_of::<libc::pid_t>()) as libc::c_int;
    let filled = unsafe { libc::proc_listallpids(pids.as_mut_ptr().cast(), bytes) };
    if filled <= 0 {
        return report;
    }
    let n = (filled as usize).min(pids.len());

    let mut targets = Vec::new();
    for raw_pid in pids.into_iter().take(n) {
        if raw_pid <= 1 {
            continue;
        }
        let pid = raw_pid as u32;
        if pid == own_pid {
            continue;
        }
        let Some(info) = macos_proc_bsdinfo(pid) else {
            continue;
        };
        if info.pbi_status == libc::SZOMB {
            continue;
        }
        let proc_uid = info.pbi_uid;
        if own_euid == 0 {
            if proc_uid != 0 && invoking_uid != Some(proc_uid) {
                continue;
            }
            if read_exe_path(pid).is_some_and(|p| is_stale_core_exe_unix(&p)) {
                targets.push(pid);
            }
        } else if proc_uid == own_euid {
            if read_exe_path(pid).is_some_and(|p| is_stale_core_exe_unix(&p)) {
                targets.push(pid);
            }
        } else if proc_uid == 0 && read_exe_path(pid).is_some_and(|p| is_stale_core_exe_unix(&p)) {
            report
                .failed
                .push((pid, "权限不足（root 权限残留进程）".to_string()));
        }
    }

    terminate_unix_targets(targets, &mut report);
    report
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
pub fn cleanup_stale_core_processes() -> StaleCoreCleanupReport {
    StaleCoreCleanupReport::default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn activation_listener_receives_signal_and_cleans_socket_on_drop() {
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = tmp.path().to_path_buf();
        let sock_path = data_dir.join(ACTIVATE_SOCKET_FILE);

        let (listener, mut rx) = InstanceActivationListener::start(&data_dir).unwrap();
        assert!(sock_path.exists());

        let dir_for_notify = data_dir.clone();
        tokio::task::spawn_blocking(move || notify_running_instance(&dir_for_notify))
            .await
            .unwrap()
            .unwrap();

        let received = tokio::time::timeout(Duration::from_secs(2), rx.recv()).await;
        assert!(matches!(received, Ok(Some(()))));

        listener.shutdown();
        assert!(!sock_path.exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn cleanup_stale_core_kills_only_zju_connect_not_gui() {
        use std::os::unix::fs::PermissionsExt;
        use std::process::{Child, Command, Stdio};

        struct ChildGuard(Vec<Child>);
        impl Drop for ChildGuard {
            fn drop(&mut self) {
                for c in &mut self.0 {
                    let _ = c.kill();
                    let _ = c.wait();
                }
            }
        }

        let sleep_src = ["/bin/sleep", "/usr/bin/sleep"]
            .into_iter()
            .find(|p| Path::new(p).is_file())
            .expect("sleep binary present");

        let tmp = tempfile::tempdir().unwrap();
        let core_bin = tmp.path().join("zju-connect");
        let gui_bin = tmp.path().join("zju-connect-gui");
        std::fs::copy(sleep_src, &core_bin).unwrap();
        std::fs::copy(sleep_src, &gui_bin).unwrap();
        std::fs::set_permissions(&core_bin, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&gui_bin, std::fs::Permissions::from_mode(0o755)).unwrap();

        let core_child = Command::new(&core_bin)
            .arg("30")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let gui_child = Command::new(&gui_bin)
            .arg("30")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();

        let core_pid = core_child.id();
        let gui_pid = gui_child.id();
        let mut guard = ChildGuard(vec![core_child, gui_child]);

        let report = cleanup_stale_core_processes();
        assert!(
            report.killed.contains(&core_pid),
            "expected core pid {core_pid} in killed={:?}, failed={:?}",
            report.killed,
            report.failed
        );
        assert!(
            !report.killed.contains(&gui_pid),
            "must never kill zju-connect-gui pid {gui_pid}"
        );

        let core_status = guard.0[0].try_wait().unwrap();
        assert!(
            core_status.is_some(),
            "zju-connect should have exited, got {core_status:?}"
        );
        let gui_status = guard.0[1].try_wait().unwrap();
        assert!(
            gui_status.is_none(),
            "zju-connect-gui must remain alive, got {gui_status:?}"
        );
    }
}
