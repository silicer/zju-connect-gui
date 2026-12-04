use thiserror::Error;

#[derive(Debug, Error)]
pub enum ElevationError {
    #[error("elevation is not supported on this platform")]
    Unsupported,
    #[error("user declined elevation prompt")]
    UserCancelled,
    #[error("io error during elevation: {0}")]
    Io(String),
    #[error("elevation failed: {0}")]
    Failed(String),
}

#[derive(Debug, Error)]
pub enum WaitError {
    #[error("io error during wait: {0}")]
    Io(#[from] std::io::Error),
    #[error("timed out waiting for process exit")]
    Timeout,
}

#[derive(Debug, Error)]
pub enum SingleInstanceError {
    #[error("another instance is already running")]
    AlreadyRunning,
    #[error("io error acquiring single-instance lock: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct StaleCoreCleanupReport {
    pub killed: Vec<u32>,
    pub failed: Vec<(u32, String)>,
}

/// Strictly match the `zju-connect` core executable path on Unix by exact
/// basename (stripping Linux's `" (deleted)"` `/proc/<pid>/exe` suffix).
/// Never uses prefix/substring matching so `zju-connect-gui` is never touched.
#[cfg(any(unix, test))]
pub(crate) fn is_stale_core_exe_unix(path: &str) -> bool {
    let trimmed = path.strip_suffix(" (deleted)").unwrap_or(path);
    let basename = trimmed.rsplit('/').next().unwrap_or(trimmed);
    basename == "zju-connect"
}

/// Strictly match the `zju-connect.exe` core executable path on Windows by
/// exact case-insensitive basename.
#[cfg(any(windows, test))]
pub(crate) fn is_stale_core_exe_windows(path: &str) -> bool {
    let trimmed = path.strip_prefix(r"\\?\").unwrap_or(path);
    let basename = trimmed.rsplit(['/', '\\']).next().unwrap_or(trimmed);
    basename.eq_ignore_ascii_case("zju-connect.exe")
}

#[cfg(windows)]
mod windows_impl;
#[cfg(windows)]
pub use windows_impl::{
    acquire_single_instance, attach_child_to_job, cleanup_stale_core_processes, escape_arg,
    force_kill_child_tree, force_kill_pid, init_console_for_signaling, is_process_elevated,
    notify_running_instance, relaunch_self_elevated, signal_child_to_quit, spawn_unelevated,
    spawn_unelevated_and_wait, terminate_child_job, wait_for_process_exit, ChildProcessGuard,
    InstanceActivationListener, SingleInstanceGuard,
};

#[cfg(unix)]
mod unix_impl;
#[cfg(unix)]
pub use unix_impl::{
    acquire_single_instance, attach_child_to_job, cleanup_stale_core_processes, escape_arg,
    force_kill_child_tree, force_kill_pid, init_console_for_signaling, is_process_elevated,
    notify_running_instance, relaunch_self_elevated, signal_child_to_quit, terminate_child_job,
    wait_for_process_exit, ChildProcessGuard, InstanceActivationListener, SingleInstanceGuard,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unix_core_matcher_requires_exact_basename() {
        assert!(is_stale_core_exe_unix("zju-connect"));
        assert!(is_stale_core_exe_unix("/opt/zju/bin/zju-connect"));
        assert!(is_stale_core_exe_unix(
            "/tmp/.mount_zjuabc/usr/bin/zju-connect"
        ));
        assert!(is_stale_core_exe_unix("/opt/zju/bin/zju-connect (deleted)"));

        assert!(!is_stale_core_exe_unix("zju-connect-gui"));
        assert!(!is_stale_core_exe_unix("/usr/bin/zju-connect-gui"));
        assert!(!is_stale_core_exe_unix(
            "/usr/bin/zju-connect-gui (deleted)"
        ));
        assert!(!is_stale_core_exe_unix("/usr/bin/zju-connect-wrapper"));
        assert!(!is_stale_core_exe_unix("/opt/zju-connect/bin/other"));
        assert!(!is_stale_core_exe_unix("zju-connect.sh"));
        assert!(!is_stale_core_exe_unix("/opt/zju/zju-connect/"));
        assert!(!is_stale_core_exe_unix(""));
    }

    #[test]
    fn windows_core_matcher_requires_exact_basename() {
        assert!(is_stale_core_exe_windows("zju-connect.exe"));
        assert!(is_stale_core_exe_windows(
            r"C:\Program Files\ZJU\bin\zju-connect.exe"
        ));
        assert!(is_stale_core_exe_windows(r"\\?\D:\Apps\ZJU-Connect.EXE"));
        assert!(is_stale_core_exe_windows("D:/Apps/bin/zju-connect.exe"));

        assert!(!is_stale_core_exe_windows("zju-connect-gui.exe"));
        assert!(!is_stale_core_exe_windows(r"C:\Apps\zju-connect-gui.exe"));
        assert!(!is_stale_core_exe_windows("zju-connect-wrapper.exe"));
        assert!(!is_stale_core_exe_windows(r"C:\zju-connect\bin\other.exe"));
        assert!(!is_stale_core_exe_windows("zju-connect.bat"));
        assert!(!is_stale_core_exe_windows("zju-connect"));
        assert!(!is_stale_core_exe_windows(""));
    }
}
