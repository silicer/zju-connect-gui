use std::fs::{File, OpenOptions};
use std::os::unix::io::AsRawFd;
use std::path::Path;
use std::time::Duration;

use tokio::process::Child;

use super::{ElevationError, SingleInstanceError, WaitError};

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

/// Send SIGINT to the child PID. Returns Ok if the signal could be queued;
/// the caller is responsible for waiting for the process to actually exit.
pub fn signal_child_to_quit(child: &Child) -> std::io::Result<()> {
    use nix::sys::signal::{kill, Signal};
    use nix::unistd::Pid;
    let Some(pid) = child.id() else {
        return Ok(());
    };
    kill(Pid::from_raw(pid as i32), Signal::SIGINT)
        .map_err(|err| std::io::Error::other(format!("kill failed: {err}")))?;
    Ok(())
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
            .custom_flags(libc::O_NOFOLLOW)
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
