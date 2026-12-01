//! WinDivert kernel driver management (Windows only).
//!
//! The per-process proxy intercepts traffic through the WinDivert kernel
//! driver. Upstream publishes the driver as `WinDivert64.sys` + `WinDivert.dll`;
//! we ship both under `windivert/` in our own package so users never have to run
//! an installer by hand. The bundled driver is EV + WHQL signed (verified), so a
//! plain `CreateService` + `StartService` works on stock x64 Windows without test
//! mode or disabled signature enforcement.
//!
//! On non-Windows platforms this module is a no-op stub.

use std::path::Path;

#[cfg(target_os = "windows")]
use std::time::Duration;

#[cfg(target_os = "windows")]
use windows::core::{w, PCWSTR};
#[cfg(target_os = "windows")]
use windows::Win32::Foundation::ERROR_SERVICE_ALREADY_RUNNING;
#[cfg(target_os = "windows")]
use windows::Win32::System::Services::{
    CloseServiceHandle, CreateServiceW, DeleteService, OpenSCManagerW, OpenServiceW,
    QueryServiceStatus, StartServiceW, SC_HANDLE, SC_MANAGER_ALL_ACCESS, SERVICE_ALL_ACCESS,
    SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, SERVICE_KERNEL_DRIVER, SERVICE_QUERY_STATUS,
    SERVICE_RUNNING, SERVICE_START, SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STOPPED,
    SERVICE_STOP_PENDING,
};

/// Name of the WinDivert kernel service (shared with other WinDivert users,
/// e.g. Proxifier-style tools — never delete it, only ensure it runs).
#[cfg(target_os = "windows")]
const WIN_DIVERT_SERVICE: PCWSTR = w!("WinDivert");

#[cfg(target_os = "windows")]
const DRIVER_FILE_NAME: &str = "WinDivert64.sys";

/// SHA-256 of `WinDivert.dll` from the pinned upstream release
/// (WinDivert 2.2.2-A, `x64/WinDivert.dll`).
///
/// This DLL is loaded *by an elevated process* from a directory the user can
/// write to, so an unverified copy is a straightforward privilege escalation: a
/// local user replaces the file, the next start of the app loads it as
/// administrator. The hash comes from the official archive whose own checksum the
/// packaging workflow verifies before bundling it (`build-packages.yml`), so a
/// substituted file fails to load instead of running.
#[cfg(target_os = "windows")]
pub(crate) const DLL_SHA256: &str =
    "c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2";

/// SHA-256 of `WinDivert64.sys` from the same release. Installed into
/// `System32\drivers` and loaded by the kernel, so a swapped file would be a
/// bring-your-own-vulnerable-driver attack.
#[cfg(target_os = "windows")]
pub(crate) const DRIVER_SHA256: &str =
    "8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2";

#[cfg(target_os = "windows")]
pub(crate) const DLL_FILE_NAME: &str = "WinDivert.dll";

/// Fixed name for the relay's inbound firewall rule.
///
/// Deliberately independent of the relay port: the kernel picks a fresh ephemeral
/// port every session, so a port-derived name would accumulate one permanent
/// inbound rule per VPN connection.
#[cfg(target_os = "windows")]
const RELAY_FIREWALL_RULE: &str = "zju-connect-gui per-process relay";

/// Ensure the WinDivert kernel driver service exists and is running.
///
/// Resolution order:
/// 1. Service already installed and running → `Ok`.
/// 2. Service installed but stopped → start it and wait for RUNNING.
/// 3. Not installed → copy the bundled driver (`<app_dir>/windivert/`) into
///    `System32\drivers`, register a kernel service, start it. The user-mode
///    `WinDivert.dll` is copied next to our own exe so that the process-wide
///    loader finds it without depending on the current directory.
///
/// Fails with a descriptive error when the driver is missing and cannot be
/// obtained, or the service cannot be manipulated (e.g. not elevated).
#[cfg(target_os = "windows")]
pub fn ensure_windivert_driver(app_dir: &Path) -> Result<(), String> {
    let scm = unsafe { OpenSCManagerW(None, None, SC_MANAGER_ALL_ACCESS) }
        .map_err(|e| format!("cannot open service manager: {e} (requires administrator)"))?;
    let result = ensure_impl(scm, app_dir);
    let _ = unsafe { CloseServiceHandle(scm) };
    result
}

/// Returns `true` if `root` or any path component between `root` and `target`
/// (inclusive) is a Windows reparse point (symlink, junction, mount point) or
/// cannot be queried. A missing final path (`ErrorKind::NotFound`, e.g. a
/// destination file that has not been created yet) is not treated as a reparse
/// point.
#[cfg(target_os = "windows")]
pub(crate) fn is_reparse_point_in_chain(root: &Path, target: &Path) -> bool {
    let Ok(rel) = target.strip_prefix(root) else {
        return true;
    };
    let check = |path: &Path| -> Result<bool, std::io::ErrorKind> {
        match std::fs::symlink_metadata(path) {
            // `file_type().is_symlink()` on Windows checks `FILE_ATTRIBUTE_REPARSE_POINT`
            // together with the reparse tag, catching symlinks and junctions
            // (`IO_REPARSE_TAG_SYMLINK` / `IO_REPARSE_TAG_MOUNT_POINT`) without
            // false-positiving on cloud sync placeholders like OneDrive.
            Ok(meta) => Ok(meta.file_type().is_symlink()),
            Err(err) => Err(err.kind()),
        }
    };
    let mut cur = root.to_path_buf();
    match check(&cur) {
        Ok(true) => return true,
        Ok(false) => {}
        Err(_) => return true,
    }
    for comp in rel.components() {
        if matches!(comp, std::path::Component::ParentDir) {
            return true;
        }
        cur.push(comp);
        match check(&cur) {
            Ok(true) => return true,
            Ok(false) => {}
            Err(std::io::ErrorKind::NotFound) => return false,
            Err(_) => return true,
        }
    }
    false
}

/// Upper bound on WinDivert binary size (upstream DLL/SYS are < 200 KiB);
/// prevents an attacker from placing a multi-GB sparse file in `app_dir` to OOM
/// the elevated process during SHA-256 verification.
#[cfg(target_os = "windows")]
const MAX_WINDIVERT_BINARY_SIZE: u64 = 4 * 1024 * 1024;

#[cfg(target_os = "windows")]
fn read_bounded(file: &mut std::fs::File, path: &Path) -> Result<Vec<u8>, String> {
    use std::io::{Read, Seek, SeekFrom};
    file.seek(SeekFrom::Start(0))
        .map_err(|e| format!("cannot rewind {} for verification: {e}", path.display()))?;
    let mut bytes = Vec::new();
    file.take(MAX_WINDIVERT_BINARY_SIZE + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| format!("cannot read {} for verification: {e}", path.display()))?;
    if bytes.len() as u64 > MAX_WINDIVERT_BINARY_SIZE {
        return Err(format!(
            "{} exceeds maximum allowed WinDivert binary size ({MAX_WINDIVERT_BINARY_SIZE} bytes)",
            path.display()
        ));
    }
    Ok(bytes)
}

/// Read `path` and confirm its SHA-256 matches `expected`.
///
/// Returns the bytes that were hashed, so a caller that installs the file can
/// write *those bytes* instead of re-reading the path: re-reading would leave a
/// window between the check and the copy in which the source could be swapped, and
/// the source lives in a directory the user can write to.
#[cfg(target_os = "windows")]
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

#[cfg(target_os = "windows")]
fn open_regular_nofollow_read(path: &Path) -> Result<std::fs::File, String> {
    use std::os::windows::fs::OpenOptionsExt;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .map_err(|e| format!("cannot open {} for verification: {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("cannot stat {} for verification: {e}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!(
            "refusing to read non-regular file {}",
            path.display()
        ));
    }
    Ok(file)
}

#[cfg(target_os = "windows")]
fn final_path_string(file: &std::fs::File) -> Option<String> {
    use std::os::windows::io::AsRawHandle;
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
    let len = if needed as usize >= buf.len() {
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
        written as usize
    } else {
        needed as usize
    };
    Some(String::from_utf16_lossy(&buf[..len]))
}

#[cfg(target_os = "windows")]
fn read_verified(path: &Path, expected: &str) -> Result<Vec<u8>, String> {
    let mut file = open_regular_nofollow_read(path)?;
    let bytes = read_bounded(&mut file, path)?;
    let actual = crate::backend::digest::sha256_hex(&bytes);
    if actual != expected {
        return Err(format!(
            "{} is not the expected WinDivert binary (sha256 {actual}, expected {expected}); \
             it may have been replaced",
            path.display()
        ));
    }
    Ok(bytes)
}

/// Verify a `WinDivert.dll` that is about to be loaded by this (elevated) process.
///
/// Exposed for [`super::perproc::windows`], which loads the DLL from the
/// application directory: the copy there is writable by the user, so the hash has
/// to be checked at load time and not only when it was installed.
#[cfg(target_os = "windows")]
pub(crate) fn verify_open_file_for_load(
    file: &mut std::fs::File,
    path: &Path,
) -> Result<(), String> {
    let bytes = read_bounded(file, path)?;
    let actual = crate::backend::digest::sha256_hex(&bytes);
    if actual != DLL_SHA256 {
        return Err(format!(
            "SHA-256 mismatch for {}: expected {DLL_SHA256}, got {actual}",
            path.display()
        ));
    }
    Ok(())
}

/// Directories that may hold the bundled driver, in order of preference.
///
/// `proxybridge/` is the directory older packages used; it is still accepted so
/// an updated build keeps working over an in-place upgrade without the user
/// re-installing the driver by hand.
#[cfg(target_os = "windows")]
fn bundled_dirs(app_dir: &Path) -> [std::path::PathBuf; 2] {
    [app_dir.join("windivert"), app_dir.join("proxybridge")]
}

#[cfg(target_os = "windows")]
fn ensure_impl(scm: SC_HANDLE, app_dir: &Path) -> Result<(), String> {
    let access = SERVICE_QUERY_STATUS | SERVICE_START;
    match unsafe { OpenServiceW(scm, WIN_DIVERT_SERVICE, access) } {
        Ok(service) => {
            let result = start_service_and_wait(service);
            let _ = unsafe { CloseServiceHandle(service) };
            // The driver may have been installed by a different WinDivert-based
            // tool (Proxiflyre/Proxifier users routinely have one). The service is
            // then already running, but the user-mode DLL we need is not next to
            // our binary, so copy it before the caller tries to load it.
            if result.is_ok() {
                install_user_dll(app_dir);
            }
            result
        }
        Err(err)
            if err.code()
                == windows::Win32::Foundation::ERROR_SERVICE_DOES_NOT_EXIST.to_hresult() =>
        {
            install_driver(scm, app_dir)
        }
        Err(err) => Err(format!("OpenServiceW(WinDivert) failed: {err}")),
    }
}

/// Copy the bundled `WinDivert.dll` next to our executable.
///
/// Only the driver lives in `System32\drivers`; the user-mode DLL is what our
/// process loads, and the loader does not look inside `<app_dir>/windivert`. This
/// is best effort: when the copy fails the loader still has `PATH` and the
/// `windivert/` directory to fall back on (see `windows::load_module`).
///
/// An existing copy is replaced when it differs from the bundled one. Without
/// that, an in-place upgrade keeps loading the previous package's DLL: the pair
/// must match, because a newer `WinDivert.dll` refuses to talk to an older
/// `WinDivert64.sys` and vice versa ("incompatible version loaded"). Replacing a
/// DLL that is already loaded fails with a sharing violation, which is reported
/// as "restart required" rather than silently ignored.
#[cfg(target_os = "windows")]
fn install_user_dll(app_dir: &Path) {
    let dest = app_dir.join(DLL_FILE_NAME);
    let Some(src) = bundled_dirs(app_dir)
        .into_iter()
        .map(|dir| dir.join(DLL_FILE_NAME))
        .find(|path| path.is_file())
    else {
        return;
    };
    if is_reparse_point_in_chain(app_dir, &src) {
        log::warn!(
            "refusing to copy {} from reparse-point path {}",
            DLL_FILE_NAME,
            src.display()
        );
        return;
    }
    // Read and verify once, then install exactly those bytes: this file is about
    // to be loaded by an elevated process, and the directory it lives in is
    // writable by the user. Re-reading the path to copy it would reopen the race
    // the hash just closed.
    let bundled = match read_verified(&src, DLL_SHA256) {
        Ok(bytes) => bytes,
        Err(err) => {
            log::error!("refusing to install {DLL_FILE_NAME}: {err}");
            return;
        }
    };
    if is_reparse_point_in_chain(app_dir, &dest) {
        log::warn!(
            "refusing to overwrite {} at reparse-point path {}",
            DLL_FILE_NAME,
            dest.display()
        );
        return;
    }
    if let Ok(mut existing_file) = open_regular_nofollow_read(&dest) {
        if let Ok(existing) = read_bounded(&mut existing_file, &dest) {
            // Byte comparison rather than a size or timestamp check: two WinDivert
            // releases can share a size, and a false "same file" verdict is exactly the
            // case that leaves a mismatched DLL/driver pair behind.
            if existing == bundled {
                return;
            }
            log::info!(
                "replacing {} with the bundled copy ({} -> {} bytes)",
                DLL_FILE_NAME,
                existing.len(),
                bundled.len()
            );
        }
    }
    use std::io::Write;
    use std::os::windows::fs::OpenOptionsExt;
    let Ok(canon_app_dir) = std::fs::canonicalize(app_dir) else {
        log::warn!("failed to canonicalize app_dir before writing {DLL_FILE_NAME}");
        return;
    };
    let mut dest_file = match std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(&dest)
    {
        Ok(f) => f,
        Err(e) => {
            log::warn!(
                "failed to open {} for writing: {e} (if it is currently loaded, restart the app to                  pick up the new version)",
                DLL_FILE_NAME
            );
            return;
        }
    };
    let is_regular = dest_file
        .metadata()
        .map(|m| m.file_type().is_file())
        .unwrap_or(false);
    let inside_app_dir = final_path_string(&dest_file)
        .map(|final_p| {
            let final_path = std::path::PathBuf::from(final_p);
            final_path.parent().is_some_and(|p| {
                p.to_string_lossy()
                    .eq_ignore_ascii_case(&canon_app_dir.to_string_lossy())
            })
        })
        .unwrap_or(false);
    if !is_regular || !inside_app_dir {
        log::warn!(
            "refusing to overwrite {}: opened handle resolved outside {}",
            dest.display(),
            canon_app_dir.display()
        );
        return;
    }
    if let Err(e) = dest_file
        .set_len(0)
        .and_then(|()| dest_file.write_all(&bundled))
    {
        log::warn!(
            "failed to copy {} next to exe: {e} (if it is currently loaded, restart the app to              pick up the new version)",
            DLL_FILE_NAME
        );
    }
}

#[cfg(target_os = "windows")]
fn install_driver(scm: SC_HANDLE, app_dir: &Path) -> Result<(), String> {
    let bundled_dir = bundled_dirs(app_dir)
        .into_iter()
        .find(|dir| dir.join(DRIVER_FILE_NAME).is_file());

    // 1) Copy the signed kernel driver into System32\drivers.
    let sys_src = match bundled_dir.as_ref() {
        Some(dir) => dir.join(DRIVER_FILE_NAME),
        None => {
            return Err(format!(
                "WinDivert driver is not installed and no bundled copy was found at {}",
                app_dir.join("windivert").join(DRIVER_FILE_NAME).display()
            ))
        }
    };
    // The driver goes where the kernel expects it, which is `drivers\` under the
    // *system* directory — not necessarily `C:\Windows`: Windows can be installed on
    // another drive, and a hardcoded path would copy the file to a directory the
    // service manager never looks at, then fail to start the service with a bare
    // "file not found".
    if is_reparse_point_in_chain(app_dir, &sys_src) {
        return Err(format!(
            "refusing to install symlinked or reparse-point driver file {}",
            sys_src.display()
        ));
    }
    // The kernel loads this file with full privileges: verify it, then install the
    // very bytes that were hashed so the source cannot be swapped in between.
    let driver_bytes = read_verified(&sys_src, DRIVER_SHA256)?;
    let drivers = system_directory()?.join("drivers");
    let sys_dest = drivers.join(DRIVER_FILE_NAME);
    std::fs::write(&sys_dest, &driver_bytes).map_err(|e| {
        format!(
            "failed to install the driver file into {}: {e}",
            sys_dest.display()
        )
    })?;

    // 2) Copy WinDivert.dll next to our exe so the loader finds it there. Shared
    //    with the already-installed branch above, so an upgrade over an old package
    //    replaces a stale DLL in both cases instead of leaving a mismatched pair.
    install_user_dll(app_dir);

    // 3) Register the kernel service. binPath uses \SystemRoot so the path
    //    survives Windows on a non-C: drive.
    let bin_path = format!(r"\SystemRoot\System32\drivers\{DRIVER_FILE_NAME}");
    let bin_path_w: Vec<u16> = bin_path.encode_utf16().chain(Some(0)).collect();
    let service = unsafe {
        CreateServiceW(
            scm,
            WIN_DIVERT_SERVICE,
            WIN_DIVERT_SERVICE,
            SERVICE_ALL_ACCESS,
            SERVICE_KERNEL_DRIVER,
            SERVICE_DEMAND_START,
            SERVICE_ERROR_NORMAL,
            PCWSTR(bin_path_w.as_ptr()),
            PCWSTR::null(),
            None,
            PCWSTR::null(),
            PCWSTR::null(),
            PCWSTR::null(),
        )
    }
    .map_err(|e| format!("failed to register WinDivert service: {e}"))?;

    let result = start_service_and_wait(service);
    if result.is_err() {
        let _ = unsafe { DeleteService(service) };
    }
    let _ = unsafe { CloseServiceHandle(service) };
    result?;
    log::info!("WinDivert kernel driver installed and started");
    Ok(())
}

#[cfg(target_os = "windows")]
fn start_service_and_wait(service: SC_HANDLE) -> Result<(), String> {
    let mut status = SERVICE_STATUS::default();
    unsafe { QueryServiceStatus(service, &mut status) }
        .map_err(|e| format!("QueryServiceStatus failed: {e}"))?;
    if status.dwCurrentState == SERVICE_RUNNING {
        return Ok(());
    }
    // If the service is still winding down from a previous stop, wait briefly
    // for it to reach STOPPED before invoking StartServiceW.
    if status.dwCurrentState == SERVICE_STOP_PENDING {
        for _ in 0..30 {
            std::thread::sleep(Duration::from_millis(100));
            unsafe { QueryServiceStatus(service, &mut status) }
                .map_err(|e| format!("QueryServiceStatus failed: {e}"))?;
            if status.dwCurrentState != SERVICE_STOP_PENDING {
                break;
            }
        }
        if status.dwCurrentState == SERVICE_STOP_PENDING {
            return Err(
                "WinDivert service remained in STOP_PENDING for 3s; cannot start".to_string(),
            );
        }
    }
    if status.dwCurrentState == SERVICE_RUNNING {
        return Ok(());
    }
    if status.dwCurrentState != SERVICE_START_PENDING {
        match unsafe { StartServiceW(service, None) } {
            Ok(()) => {}
            Err(e) if e.code() == ERROR_SERVICE_ALREADY_RUNNING.to_hresult() => {
                return Ok(());
            }
            Err(e) => return Err(format!("failed to start WinDivert service: {e}")),
        }
    }
    // Wait for the driver to reach RUNNING (kernel driver start is fast).
    for _ in 0..50 {
        std::thread::sleep(Duration::from_millis(100));
        unsafe { QueryServiceStatus(service, &mut status) }
            .map_err(|e| format!("QueryServiceStatus failed: {e}"))?;
        if status.dwCurrentState == SERVICE_RUNNING {
            return Ok(());
        }
        if status.dwCurrentState == SERVICE_STOPPED {
            return Err("WinDivert service stopped immediately after start".to_string());
        }
    }
    Err("WinDivert service did not reach RUNNING within 5s".to_string())
}

/// Ensure a Windows Firewall inbound allow rule exists for the relay port.
///
/// Redirected connections arrive at the relay as *inbound* traffic on whichever
/// interface the application used. Windows only prompts to allow a program on the
/// Private profile by default, so on an adapter classified Public — VPN tunnels
/// nearly always are — the firewall drops the reflected SYN. The symptom is
/// precisely the confusing one this backend exists to avoid: the proxy reports
/// itself started, the application just times out, and nothing in the log says
/// why. Scope the rule to our own executable and this one TCP port so it does not
/// open anything else up.
///
/// Best effort: a stricter firewall policy must not abort the whole start-up, so
/// the caller only logs a warning on failure.
#[cfg(target_os = "windows")]
pub fn ensure_relay_firewall_rule(relay_port: u16) -> Result<(), String> {
    let exe =
        std::env::current_exe().map_err(|e| format!("cannot resolve the executable path: {e}"))?;
    let exe_str = exe.to_string_lossy();
    let exe_clean = if let Some(unc) = exe_str.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{unc}")
    } else {
        exe_str
            .strip_prefix(r"\\?\")
            .unwrap_or(&exe_str)
            .to_string()
    };
    // A fixed name, not one derived from the port: the relay port is picked by the
    // kernel on every session, so a per-port name would leave one permanent
    // inbound rule behind for every VPN connection the user ever made.
    let rule = RELAY_FIREWALL_RULE;
    let _ = remove_relay_firewall_rule();
    run_netsh(
        "add",
        &[
            "advfirewall",
            "firewall",
            "add",
            "rule",
            &format!("name={rule}"),
            "dir=in",
            "action=allow",
            "protocol=TCP",
            &format!("localport={relay_port}"),
            &format!("program={exe_clean}"),
            "profile=any",
            "enable=yes",
        ],
    )
}

/// Remove the relay's inbound rule. Called when the interceptor stops so a user
/// who turns the per-process proxy off does not keep a firewall hole punched for
/// the lifetime of the installation.
#[cfg(target_os = "windows")]
pub fn remove_relay_firewall_rule() -> Result<(), String> {
    run_netsh(
        "delete",
        &[
            "advfirewall",
            "firewall",
            "delete",
            "rule",
            &format!("name={RELAY_FIREWALL_RULE}"),
        ],
    )
}

/// The Windows system directory, e.g. `C:\Windows\System32`.
///
/// Resolved at run time rather than hardcoded: Windows may be installed on another
/// drive, and `System32` is not always an x86 directory under WOW64 either.
///
/// It is also the *safe* way to reach the console tools this module runs. Never let
/// `CreateProcess` resolve `netsh.exe` by name: it searches the *current directory*
/// first, and this program runs elevated. The tool is normally unpacked into a
/// user-writable folder (Desktop, Downloads), so a dropped `netsh.exe` next to our
/// own executable would be launched with administrator rights the moment the user
/// connects.
#[cfg(target_os = "windows")]
pub(crate) fn system_directory() -> Result<std::path::PathBuf, String> {
    use windows::Win32::System::SystemInformation::GetSystemDirectoryW;
    let mut buffer = [0u16; 260];
    // SAFETY: the buffer is a valid mutable slice and the call only writes into it.
    let len = unsafe { GetSystemDirectoryW(Some(&mut buffer)) } as usize;
    if len == 0 || len >= buffer.len() {
        return Err("cannot locate the Windows system directory".to_string());
    }
    Ok(std::path::PathBuf::from(String::from_utf16_lossy(
        &buffer[..len],
    )))
}

/// Absolute path to `netsh.exe` inside the Windows system directory.
///
/// Never `Command::new("netsh.exe")`: `CreateProcess` searches the current directory
/// before `System32`, and this program runs elevated from wherever the user unpacked
/// it — a user-writable folder. A `netsh.exe` dropped next to our own executable
/// would be launched with administrator rights the moment the user connects.
#[cfg(target_os = "windows")]
fn netsh_path() -> Result<std::path::PathBuf, String> {
    Ok(system_directory()?.join("netsh.exe"))
}

/// Run `netsh` and turn a failure into a message that names what was attempted.
///
/// `action` is `"add"` or `"delete"`: the same helper serves both, and a message
/// that always said "add" made a failed cleanup look like a failed setup.
#[cfg(target_os = "windows")]
fn run_netsh(action: &str, args: &[&str]) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    // CREATE_NO_WINDOW is right here and only here: `netsh` is a throwaway
    // console program whose only role is to write firewall state, and we never
    // signal it. (Children we send CTRL_BREAK to must keep their console handle;
    // see AGENTS.md.)
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let netsh = netsh_path()?;
    let output = std::process::Command::new(netsh)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("cannot run netsh: {e}"))?;
    if output.status.success() {
        return Ok(());
    }
    let stderr = console_text(&output.stderr);
    let stdout = console_text(&output.stdout);
    let detail = if stderr.trim().is_empty() {
        stdout.trim().to_string()
    } else {
        stderr.trim().to_string()
    };
    Err(format!(
        "netsh could not {action} the relay firewall rule: {detail}"
    ))
}

/// Decode a console program's output.
///
/// `netsh` is a Windows console program: when its output is redirected it is written
/// in the ANSI code page (GBK on a Chinese installation), not UTF-8, so
/// `from_utf8_lossy` turned the one line that explains the failure into question
/// marks. `MultiByteToWideChar` with `CP_ACP` is what the console itself uses.
#[cfg(target_os = "windows")]
fn console_text(bytes: &[u8]) -> String {
    use windows::Win32::Globalization::{
        MultiByteToWideChar, CP_ACP, MULTI_BYTE_TO_WIDE_CHAR_FLAGS,
    };

    if bytes.is_empty() {
        return String::new();
    }
    let length =
        unsafe { MultiByteToWideChar(CP_ACP, MULTI_BYTE_TO_WIDE_CHAR_FLAGS(0), bytes, None) };
    if length <= 0 {
        return String::from_utf8_lossy(bytes).into_owned();
    }
    let mut wide = vec![0u16; length as usize];
    let written = unsafe {
        MultiByteToWideChar(
            CP_ACP,
            MULTI_BYTE_TO_WIDE_CHAR_FLAGS(0),
            bytes,
            Some(&mut wide),
        )
    };
    if written <= 0 {
        return String::from_utf8_lossy(bytes).into_owned();
    }
    String::from_utf16_lossy(&wide[..written as usize])
}

/// No-op on non-Windows platforms (Linux intercepts at the socket layer with
/// cgroup/eBPF and needs no kernel module or firewall rule; macOS has no
/// per-process proxy at all, so this never gets called there).
#[cfg(not(target_os = "windows"))]
pub fn ensure_windivert_driver(_app_dir: &Path) -> Result<(), String> {
    Ok(())
}

/// No-op off Windows; see [`ensure_relay_firewall_rule`](self).
#[cfg(not(target_os = "windows"))]
pub fn ensure_relay_firewall_rule(_relay_port: u16) -> Result<(), String> {
    Ok(())
}

/// No-op off Windows; see [`remove_relay_firewall_rule`](self).
#[cfg(not(target_os = "windows"))]
pub fn remove_relay_firewall_rule() -> Result<(), String> {
    Ok(())
}
