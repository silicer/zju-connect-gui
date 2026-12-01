use std::io;
#[cfg(unix)]
use std::path::Component;
use std::path::{Path, PathBuf};

const APP_DATA_DIR_NAME: &str = "zju-connect-gui";

pub fn resolve_app_dir() -> io::Result<PathBuf> {
    let exe = std::env::current_exe()?;
    exe.parent()
        .map(PathBuf::from)
        .ok_or_else(|| io::Error::other("executable has no parent directory"))
}

/// Resolve the per-user data/config directory for mutable state
/// (`gui_settings.json`, pending-connect marker, `web_port.txt`, `instance.lock`).
///
/// Keeping user state outside `resolve_app_dir()` avoids writing plaintext
/// credentials into a shared or portable install folder, while falling back to
/// `fallback_app_dir` if the OS user directory is unavailable or unwritable.
pub fn resolve_data_dir(fallback_app_dir: &Path) -> PathBuf {
    let Some(candidate) = os_data_dir() else {
        return fallback_app_dir.to_path_buf();
    };
    #[cfg(unix)]
    {
        if unsafe { libc::geteuid() == 0 } {
            if let Some((uid, gid)) = crate::backend::fs_util::invoking_uid_gid() {
                if let Some(home) = crate::backend::fs_util::unix_account_for_uid(uid)
                    .and_then(|acc| acc.home)
                    .map(PathBuf::from)
                {
                    match ensure_elevated_unix_dir(&home, &candidate, uid, gid) {
                        Ok(()) => return candidate,
                        Err(err) => {
                            log::warn!(
                                "refusing unsafe user data dir {}: {err}; falling back to {}",
                                candidate.display(),
                                fallback_app_dir.display()
                            );
                            return fallback_app_dir.to_path_buf();
                        }
                    }
                }
            }
        }
    }
    if let Err(err) = std::fs::create_dir_all(&candidate) {
        log::warn!(
            "cannot create user data dir {}: {err}; falling back to {}",
            candidate.display(),
            fallback_app_dir.display()
        );
        return fallback_app_dir.to_path_buf();
    }
    #[cfg(unix)]
    {
        let Ok(c_path) = std::ffi::CString::new(candidate.as_os_str().as_encoded_bytes()) else {
            return fallback_app_dir.to_path_buf();
        };
        let fd = unsafe {
            libc::open(
                c_path.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            let err = io::Error::last_os_error();
            log::warn!(
                "refusing unsafe user data dir {}: {err}; falling back to {}",
                candidate.display(),
                fallback_app_dir.display()
            );
            return fallback_app_dir.to_path_buf();
        }
        if unsafe { libc::fchmod(fd, 0o700) } != 0 {
            log::warn!(
                "failed to chmod user data dir {}: {}",
                candidate.display(),
                io::Error::last_os_error()
            );
        }
        unsafe { libc::close(fd) };
    }
    candidate
}

/// Walk from the invoking user's NSS home directory to `candidate` using
/// `openat(O_NOFOLLOW)` / `mkdirat` at every component so no intermediate
/// symlink or `..` traversal can trick root into `chmod`/`chown`-ing an
/// arbitrary directory, and newly created parents are owned by the user.
#[cfg(unix)]
fn ensure_elevated_unix_dir(home: &Path, candidate: &Path, uid: u32, gid: u32) -> io::Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let rel = candidate.strip_prefix(home).map_err(|_| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "data dir is outside invoking user home",
        )
    })?;
    let c_home = CString::new(home.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in home path"))?;
    let mut cur_fd = unsafe {
        libc::open(
            c_home.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if cur_fd < 0 {
        return Err(io::Error::last_os_error());
    }

    let components: Vec<&std::ffi::OsStr> = rel
        .components()
        .map(|c| match c {
            Component::Normal(name) => Ok(name),
            _ => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "invalid component in data dir path",
            )),
        })
        .collect::<io::Result<_>>()?;
    let total = components.len();
    for (idx, name) in components.into_iter().enumerate() {
        let is_leaf = idx + 1 == total;
        let c_name = match CString::new(name.as_bytes()) {
            Ok(c) => c,
            Err(_) => {
                unsafe { libc::close(cur_fd) };
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "NUL in path component",
                ));
            }
        };
        let mut created = false;
        let mode: libc::mode_t = if is_leaf { 0o700 } else { 0o755 };
        if unsafe { libc::mkdirat(cur_fd, c_name.as_ptr(), mode) } == 0 {
            created = true;
        } else {
            let err = io::Error::last_os_error();
            if err.raw_os_error() != Some(libc::EEXIST) {
                unsafe { libc::close(cur_fd) };
                return Err(err);
            }
        }
        let next_fd = unsafe {
            libc::openat(
                cur_fd,
                c_name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        unsafe { libc::close(cur_fd) };
        if next_fd < 0 {
            return Err(io::Error::last_os_error());
        }
        cur_fd = next_fd;

        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(cur_fd, &mut st) } != 0 {
            let err = io::Error::last_os_error();
            unsafe { libc::close(cur_fd) };
            return Err(err);
        }
        if !created && st.st_uid != uid && st.st_uid != 0 {
            unsafe { libc::close(cur_fd) };
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "existing directory is owned by another user",
            ));
        }
        if (created || (is_leaf && st.st_uid == 0))
            && unsafe { libc::fchown(cur_fd, uid, gid) } != 0
        {
            let err = io::Error::last_os_error();
            unsafe { libc::close(cur_fd) };
            return Err(err);
        }
        if is_leaf && unsafe { libc::fchmod(cur_fd, 0o700) } != 0 {
            let err = io::Error::last_os_error();
            unsafe { libc::close(cur_fd) };
            return Err(err);
        }
    }
    unsafe { libc::close(cur_fd) };
    Ok(())
}

#[cfg(target_os = "windows")]
fn os_data_dir() -> Option<PathBuf> {
    std::env::var_os("LOCALAPPDATA")
        .filter(|v| !v.is_empty())
        .map(|base| PathBuf::from(base).join(APP_DATA_DIR_NAME))
}

#[cfg(target_os = "macos")]
fn os_data_dir() -> Option<PathBuf> {
    let home = if unsafe { libc::geteuid() == 0 } {
        crate::backend::fs_util::invoking_uid_gid()
            .and_then(|(uid, _)| crate::backend::fs_util::unix_account_for_uid(uid))
            .and_then(|acc| acc.home)
            .map(PathBuf::from)
    } else {
        None
    }
    .or_else(|| {
        std::env::var_os("HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    })?;
    Some(
        home.join("Library")
            .join("Application Support")
            .join(APP_DATA_DIR_NAME),
    )
}

#[cfg(all(unix, not(target_os = "macos")))]
fn os_data_dir() -> Option<PathBuf> {
    // Under `sudo`/`pkexec`/`doas`, resolve the invoking desktop user's home
    // via NSS so elevated and non-elevated runs share the same settings file
    // rather than splitting between `/root/.config` and `$HOME/.config`.
    if unsafe { libc::geteuid() == 0 } {
        if let Some(home) = crate::backend::fs_util::invoking_uid_gid()
            .and_then(|(uid, _)| crate::backend::fs_util::unix_account_for_uid(uid))
            .and_then(|acc| acc.home)
        {
            let home_path = PathBuf::from(home);
            if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
                let xdg_path = PathBuf::from(xdg);
                if is_safe_xdg_dir(&xdg_path, Some(&home_path)) {
                    return Some(xdg_path.join(APP_DATA_DIR_NAME));
                }
            }
            return Some(home_path.join(".config").join(APP_DATA_DIR_NAME));
        }
    }
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        let xdg_path = PathBuf::from(xdg);
        if is_safe_xdg_dir(&xdg_path, None) {
            return Some(xdg_path.join(APP_DATA_DIR_NAME));
        }
    }
    std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(|home| PathBuf::from(home).join(".config").join(APP_DATA_DIR_NAME))
}

#[cfg(all(unix, not(target_os = "macos")))]
fn is_safe_xdg_dir(xdg: &Path, required_prefix: Option<&Path>) -> bool {
    if !xdg.is_absolute() || xdg.components().any(|c| matches!(c, Component::ParentDir)) {
        return false;
    }
    match required_prefix {
        Some(prefix) => xdg.starts_with(prefix),
        None => true,
    }
}

#[cfg(not(any(unix, target_os = "windows")))]
fn os_data_dir() -> Option<PathBuf> {
    None
}

#[cfg(test)]
mod tests {
    #[cfg(all(unix, not(target_os = "macos")))]
    mod safe_xdg {
        use super::super::*;

        #[test]
        fn absolute_paths_without_traversal_are_safe() {
            assert!(is_safe_xdg_dir(Path::new("/home/alice/.config"), None));
            assert!(is_safe_xdg_dir(Path::new("/"), None));
        }

        #[test]
        fn relative_and_empty_paths_are_rejected() {
            assert!(!is_safe_xdg_dir(Path::new("relative/.config"), None));
            assert!(!is_safe_xdg_dir(Path::new("."), None));
        }

        #[test]
        fn parent_components_are_rejected() {
            // `Path::starts_with` is a lexical prefix test, so without this
            // check `/home/alice/../../etc` would still "start with" the home
            // directory and let root fchown/fchmod `/etc`.
            assert!(!is_safe_xdg_dir(Path::new("/home/alice/../bob"), None));
            assert!(!is_safe_xdg_dir(
                Path::new("/home/alice/../../etc"),
                Some(Path::new("/home/alice"))
            ));
        }

        #[test]
        fn the_home_prefix_is_required_when_elevated() {
            let home = Path::new("/home/alice");
            assert!(is_safe_xdg_dir(
                Path::new("/home/alice/.config"),
                Some(home)
            ));
            assert!(!is_safe_xdg_dir(Path::new("/etc"), Some(home)));
            assert!(!is_safe_xdg_dir(Path::new("/home/alice2"), Some(home)));
        }
    }
}
