//! Linux elevated (`sudo`) display-environment recovery and cross-platform CJK
//! font fallback configuration (covering older `glibc 2.24` desktops).

use cpui::{FontSpec, Options};

/// Recover `XDG_RUNTIME_DIR`, `WAYLAND_DISPLAY`, `DISPLAY`, and `XAUTHORITY`
/// when launched as root on Linux without display variables (e.g. plain `sudo`
/// instead of `sudo -E`).
///
/// Safety: call once at the very beginning of `main()`, before starting the
/// Tokio runtime or spawning any background threads, so `std::env::set_var` is
/// strictly single-threaded.
#[cfg(target_os = "linux")]
pub fn recover_root_display_env() {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    use std::path::{Path, PathBuf};

    if !crate::backend::platform::is_process_elevated() {
        return;
    }

    let wayland_missing = std::env::var_os("WAYLAND_DISPLAY").is_none_or(|v| v.is_empty());
    let display_missing = std::env::var_os("DISPLAY").is_none_or(|v| v.is_empty());
    if !wayland_missing && !display_missing {
        return;
    }

    let Some((uid, _gid)) = crate::backend::fs_util::invoking_uid_gid() else {
        return;
    };
    if uid == 0 {
        return;
    }

    let runtime_dir = PathBuf::from(format!("/run/user/{uid}"));
    let runtime_dir_safe = validate_private_user_dir(&runtime_dir, uid);
    if runtime_dir_safe {
        if std::env::var_os("XDG_RUNTIME_DIR").is_none_or(|v| v.is_empty()) {
            std::env::set_var("XDG_RUNTIME_DIR", &runtime_dir);
        }
        if wayland_missing {
            for idx in 0..=9 {
                let name = format!("wayland-{idx}");
                let candidate = runtime_dir.join(&name);
                if let Ok(meta) = std::fs::symlink_metadata(&candidate) {
                    if !meta.file_type().is_symlink()
                        && meta.file_type().is_socket()
                        && meta.uid() == uid
                    {
                        log::info!(
                            "recovered WAYLAND_DISPLAY={name} from {}",
                            candidate.display()
                        );
                        std::env::set_var("WAYLAND_DISPLAY", &name);
                        break;
                    }
                }
            }
        }
    }

    if display_missing {
        for idx in 0..=9 {
            let candidate = Path::new("/tmp/.X11-unix").join(format!("X{idx}"));
            if let Ok(meta) = std::fs::symlink_metadata(&candidate) {
                if !meta.file_type().is_symlink()
                    && meta.file_type().is_socket()
                    && (meta.uid() == uid || meta.uid() == 0)
                {
                    let display = format!(":{idx}");
                    log::info!("recovered DISPLAY={display} from {}", candidate.display());
                    std::env::set_var("DISPLAY", &display);
                    break;
                }
            }
        }
    }

    if std::env::var_os("XAUTHORITY").is_none_or(|v| v.is_empty()) {
        if let Some(xauth) = find_safe_xauthority(uid, runtime_dir_safe.then_some(&runtime_dir)) {
            log::info!("recovered XAUTHORITY={}", xauth.display());
            std::env::set_var("XAUTHORITY", xauth);
        }
    }
}

#[cfg(target_os = "linux")]
fn validate_private_user_dir(path: &std::path::Path, expected_uid: u32) -> bool {
    use std::os::unix::fs::MetadataExt;
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            !meta.file_type().is_symlink()
                && meta.file_type().is_dir()
                && meta.uid() == expected_uid
                && (meta.mode() & 0o077) == 0
        }
        Err(_) => false,
    }
}

#[cfg(target_os = "linux")]
fn find_safe_xauthority(
    uid: u32,
    runtime_dir: Option<&std::path::PathBuf>,
) -> Option<std::path::PathBuf> {
    if let Some(dir) = runtime_dir {
        let gdm_auth = dir.join("gdm").join("Xauthority");
        if is_safe_user_file(&gdm_auth, uid) {
            return Some(gdm_auth);
        }
        if let Ok(entries) = std::fs::read_dir(dir) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let Some(name_str) = name.to_str() else {
                    continue;
                };
                if name_str.starts_with("xauth_") || name_str == ".Xauthority" {
                    let path = entry.path();
                    if is_safe_user_file(&path, uid) {
                        return Some(path);
                    }
                }
            }
        }
    }

    if let Some(home) = crate::backend::fs_util::unix_account_for_uid(uid).and_then(|a| a.home) {
        let home_auth = std::path::PathBuf::from(home).join(".Xauthority");
        if is_safe_user_file(&home_auth, uid) {
            return Some(home_auth);
        }
    }

    None
}

#[cfg(target_os = "linux")]
fn is_safe_user_file(path: &std::path::Path, expected_uid: u32) -> bool {
    use std::os::unix::fs::MetadataExt;
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            !meta.file_type().is_symlink()
                && meta.file_type().is_file()
                && meta.nlink() == 1
                && meta.uid() == expected_uid
                && (meta.mode() & 0o077) == 0
        }
        Err(_) => false,
    }
}

#[cfg(target_os = "linux")]
fn should_prefer_x11(
    backend_override: Option<&str>,
    has_display: bool,
    has_wayland: bool,
    default_prefer_x11: bool,
) -> bool {
    if !has_display || !has_wayland {
        return false;
    }
    match backend_override.map(str::trim) {
        Some(v) if v.eq_ignore_ascii_case("wayland") => false,
        Some(v) if v.eq_ignore_ascii_case("x11") => true,
        _ => default_prefer_x11,
    }
}

/// Prefer the X11 (Xorg / XWayland) display backend over Wayland when both
/// `DISPLAY` and Wayland variables are set and either `prefer-x11` is enabled
/// (used by the `legacy` ARM64 `glibc 2.24` build for UOS v20 scaling) or
/// `ZJU_GUI_BACKEND=x11` is set. Set `ZJU_GUI_BACKEND=wayland` to opt back in.
///
/// Safety: call once at the very beginning of `main()`, right after
/// [`recover_root_display_env`], before starting the Tokio runtime or spawning
/// any background threads, so `std::env::remove_var` is strictly
/// single-threaded.
#[cfg(target_os = "linux")]
pub fn configure_linux_display_backend() {
    let override_val = std::env::var("ZJU_GUI_BACKEND").ok();
    let display = std::env::var("DISPLAY").ok();
    let has_display = display.as_deref().is_some_and(|v| !v.is_empty());
    let has_wayland = std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty())
        || std::env::var_os("WAYLAND_SOCKET").is_some_and(|v| !v.is_empty());

    if should_prefer_x11(
        override_val.as_deref(),
        has_display,
        has_wayland,
        cfg!(feature = "prefer-x11"),
    ) {
        log::info!(
            "preferring X11 display backend (DISPLAY={}); clearing WAYLAND_DISPLAY/WAYLAND_SOCKET",
            display.unwrap_or_default()
        );
        std::env::remove_var("WAYLAND_DISPLAY");
        std::env::remove_var("WAYLAND_SOCKET");
    }
}

/// Append modern and legacy CJK fallback fonts so Chinese text renders cleanly
/// across Windows, macOS, modern Linux, and older `glibc 2.24` distributions.
pub fn apply_cjk_font_fallbacks(mut options: Options) -> Options {
    const UI_CJK_FONTS: &[&str] = &[
        "Noto Sans CJK SC",
        "Source Han Sans SC",
        "WenQuanYi Micro Hei",
        "WenQuanYi Zen Hei",
        "Droid Sans Fallback",
        "Microsoft YaHei",
        "PingFang SC",
        "Hiragino Sans GB",
    ];
    for name in UI_CJK_FONTS {
        options = options.font(FontSpec::Name((*name).to_string()));
    }

    const MONO_FONTS: &[&str] = &[
        "Cascadia Code",
        "Fira Code",
        "JetBrains Mono",
        "DejaVu Sans Mono",
        "Noto Sans Mono CJK SC",
        "WenQuanYi Micro Hei Mono",
        "Droid Sans Fallback",
        "Consolas",
        "Menlo",
    ];
    for name in MONO_FONTS {
        options = options.mono_font(FontSpec::Name((*name).to_string()));
    }
    options
}

/// Compatibility shim for `glibc < 2.27` (used by the `legacy` ARM64 `glibc 2.24`
/// build target): `cpui-render`'s X11/Wayland presentation backends call
/// `libc::memfd_create`, whose glibc C wrapper only appeared in `GLIBC_2.27`
/// even though `SYS_memfd_create` has existed in the kernel since Linux 3.17.
/// Routing it through `libc::syscall` (`GLIBC_2.17`) drops the `GLIBC_2.27`
/// symbol requirement.
///
/// # Safety
///
/// `name` must be a valid NUL-terminated C string pointer for the duration of
/// the syscall, and `flags` must follow the Linux `memfd_create(2)` contract.
#[cfg(target_os = "linux")]
#[no_mangle]
pub unsafe extern "C" fn memfd_create(
    name: *const libc::c_char,
    flags: libc::c_uint,
) -> libc::c_int {
    libc::syscall(libc::SYS_memfd_create, name, flags) as libc::c_int
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::should_prefer_x11;

    #[test]
    fn prefers_x11_according_to_feature_and_env_override() {
        assert!(!should_prefer_x11(None, true, true, false));
        assert!(should_prefer_x11(None, true, true, true));
        assert!(should_prefer_x11(Some("x11"), true, true, false));
        assert!(should_prefer_x11(Some(" X11 "), true, true, false));
        assert!(!should_prefer_x11(Some("wayland"), true, true, true));
        assert!(!should_prefer_x11(Some("WAYLAND"), true, true, true));
        // Fall back to Wayland when no X11 DISPLAY is present.
        assert!(!should_prefer_x11(None, false, true, true));
        assert!(!should_prefer_x11(Some("x11"), false, true, true));
        // Nothing to clear when Wayland is not set.
        assert!(!should_prefer_x11(None, true, false, true));
    }
}
