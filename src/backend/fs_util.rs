use std::fs;
use std::io::{self, Read, Write};
use std::path::Path;

/// Atomically write `data` to `path` via a randomly named sibling temp file,
/// restricting access to the current process user only.
///
/// On Unix, the temp file is created with mode `0o600` and `O_NOFOLLOW`, synced,
/// renamed over `path` (replacing any symlink at `path` without following it),
/// and the parent directory is best-effort synced. On Windows, an empty temp
/// file gets its user-only protected DACL *before* `data` is written (closing
/// the inherited-ACL window), and the rename retries briefly on
/// `PermissionDenied` to tolerate transient antivirus or indexer locks.
pub fn write_private(path: &Path, data: &[u8]) -> io::Result<()> {
    write_private_inner(path, data, false)
}

/// Like [`write_private`], but when running elevated (`sudo`/`pkexec`/`doas` on
/// Unix, or Over-the-Shoulder UAC on Windows), preserves read/write access for
/// the invoking desktop user so a subsequent non-elevated launch is not locked
/// out of its own settings or state files.
pub fn write_private_for_user(path: &Path, data: &[u8]) -> io::Result<()> {
    write_private_inner(path, data, true)
}

/// Safely read a private per-user state/settings file without following
/// symlinks/reparse points, enforcing a regular single-link file and
/// (when running as root on Unix) verifying the file belongs to the invoking
/// user or root.
pub fn read_private_for_user(path: &Path, max_bytes: u64) -> io::Result<Vec<u8>> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = opts.open(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "refusing to read non-regular private file",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.nlink() > 1 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "refusing to read hard-linked private file",
            ));
        }
        if unsafe { libc::geteuid() == 0 } {
            if let Some((uid, _)) = invoking_uid_gid() {
                if meta.uid() != uid && meta.uid() != 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "refusing to read private file owned by another user",
                    ));
                }
            }
        }
    }
    let mut data = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut data)?;
    if data.len() as u64 > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("private file exceeds {max_bytes} byte limit"),
        ));
    }
    Ok(data)
}

fn write_private_inner(path: &Path, data: &[u8], preserve_invoking_user: bool) -> io::Result<()> {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    fs::create_dir_all(parent)?;

    let stem = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("private");
    let tmp_name = format!(
        ".{stem}.{}.{:016x}.tmp",
        std::process::id(),
        rand::random::<u64>()
    );
    let tmp_path = parent.join(tmp_name);

    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }

    #[cfg(windows)]
    let write_res = (|| -> io::Result<()> {
        use std::os::windows::fs::OpenOptionsExt;
        // Exclusive sharing (0) prevents another local user from opening a read
        // handle or deleting/renaming the temp file before the protected DACL is
        // applied directly to this handle via `SetSecurityInfo`.
        const FILE_GENERIC_WRITE: u32 = 0x0012_0116;
        const WRITE_DAC: u32 = 0x0004_0000;
        opts.share_mode(0)
            .access_mode(FILE_GENERIC_WRITE | WRITE_DAC);
        let mut file = opts.open(&tmp_path)?;
        restrict_permissions(&file, &tmp_path, preserve_invoking_user)?;
        file.write_all(data)?;
        file.sync_all()?;
        Ok(())
    })();

    #[cfg(not(windows))]
    let write_res = (|| -> io::Result<()> {
        let mut file = opts.open(&tmp_path)?;
        // Tighten permissions and ownership on the open descriptor (`fchmod` /
        // `fchown`) before closing, so a local user in a writable parent
        // directory cannot swap `tmp_path` for a symlink.
        restrict_permissions(&file, &tmp_path, preserve_invoking_user)?;
        file.write_all(data)?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Err(err) = rename_replacing(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    #[cfg(unix)]
    {
        let _ = fs::File::open(parent).and_then(|d| d.sync_all());
    }
    Ok(())
}

#[cfg(windows)]
fn rename_replacing(from: &Path, to: &Path) -> io::Result<()> {
    const MAX_ATTEMPTS: usize = 5;
    const RETRY_DELAY: std::time::Duration = std::time::Duration::from_millis(20);
    let mut last_err = None;
    for attempt in 0..MAX_ATTEMPTS {
        match fs::rename(from, to) {
            Ok(()) => return Ok(()),
            Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                last_err = Some(err);
                if attempt + 1 < MAX_ATTEMPTS {
                    std::thread::sleep(RETRY_DELAY);
                }
            }
            Err(err) => return Err(err),
        }
    }
    Err(last_err.expect("loop executed at least once"))
}

#[cfg(not(windows))]
fn rename_replacing(from: &Path, to: &Path) -> io::Result<()> {
    fs::rename(from, to)
}

/// Force owner-only permissions on `path`, optionally transferring ownership
/// back to the invoking desktop user when running as root.
#[cfg(unix)]
fn restrict_permissions(
    file: &fs::File,
    path: &Path,
    preserve_invoking_user: bool,
) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::io::AsRawFd;
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    if preserve_invoking_user && unsafe { libc::geteuid() == 0 } {
        if let Some((uid, gid)) = invoking_uid_gid() {
            let rc = unsafe { libc::fchown(file.as_raw_fd(), uid, gid) };
            if rc != 0 {
                log::warn!(
                    "could not restore ownership of {} to uid {uid}: {}",
                    path.display(),
                    io::Error::last_os_error()
                );
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
pub(crate) struct UnixAccount {
    pub uid: u32,
    pub gid: u32,
    pub home: Option<String>,
}

#[cfg(unix)]
pub(crate) fn unix_account_for_uid(uid: u32) -> Option<UnixAccount> {
    let mut size = 1024usize;
    loop {
        let mut buf = vec![0u8; size];
        let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        let rc = unsafe {
            libc::getpwuid_r(
                uid as libc::uid_t,
                &mut pwd,
                buf.as_mut_ptr() as *mut libc::c_char,
                buf.len(),
                &mut result,
            )
        };
        if rc == libc::ERANGE {
            if size >= 1024 * 1024 {
                return None;
            }
            size *= 4;
            continue;
        }
        if rc != 0 || result.is_null() {
            return None;
        }
        let home = if pwd.pw_dir.is_null() {
            None
        } else {
            let s = unsafe { std::ffi::CStr::from_ptr(pwd.pw_dir) }
                .to_string_lossy()
                .trim()
                .to_string();
            (!s.is_empty()).then_some(s)
        };
        return Some(UnixAccount {
            uid: pwd.pw_uid,
            gid: pwd.pw_gid,
            home,
        });
    }
}

#[cfg(unix)]
pub(crate) fn invoking_uid_gid() -> Option<(libc::uid_t, libc::gid_t)> {
    for (var, allow_sudo_gid) in [("PKEXEC_UID", false), ("SUDO_UID", true)] {
        if let Some(uid) = std::env::var(var)
            .ok()
            .and_then(|v| v.trim().parse::<u32>().ok())
        {
            if uid == 0 {
                return None;
            }
            let gid = gid_for_uid(uid, allow_sudo_gid).unwrap_or(u32::MAX);
            return Some((uid as libc::uid_t, gid as libc::gid_t));
        }
    }
    let user = std::env::var("DOAS_USER").ok()?;
    let user = user.trim();
    if user.is_empty() || user == "root" {
        return None;
    }
    uid_gid_for_user(user).map(|(uid, gid)| (uid as libc::uid_t, gid as libc::gid_t))
}

/// Look a user up through NSS (`getpwuid_r`/`getpwnam_r`) rather than by
/// parsing `/etc/passwd` directly.
///
/// `/etc/passwd` only knows local accounts: a machine whose user comes from
/// LDAP/SSSD/winbind (a domain laptop, a managed workstation) has no entry
/// there, so a hand-rolled parser silently finds nothing and the settings file
/// stays owned by root. `libc::getpwuid_r` asks every configured NSS module, and
/// it is what `sudo`/`pkexec` themselves resolve against.
#[cfg(unix)]
fn passwd_for_uid(uid: u32) -> Option<(u32, u32)> {
    // `_SC_GETPW_R_SIZE_MAX` can report -1 or an absurd value; a 1 KiB start with
    // growth is the portable pattern from `getpwnam(3)`.
    let mut size = 1024usize;
    loop {
        let mut buf = vec![0u8; size];
        let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        let rc = unsafe {
            libc::getpwuid_r(
                uid as libc::uid_t,
                &mut pwd,
                buf.as_mut_ptr() as *mut libc::c_char,
                buf.len(),
                &mut result,
            )
        };
        if rc == libc::ERANGE {
            if size >= 1024 * 1024 {
                return None;
            }
            size *= 4;
            continue;
        }
        if rc != 0 || result.is_null() {
            return None;
        }
        return Some((pwd.pw_uid, pwd.pw_gid));
    }
}

/// Same, looked up by name. Used for `DOAS_USER`, which doas passes as a name.
#[cfg(unix)]
fn passwd_for_name(name: &str) -> Option<(u32, u32)> {
    let c_name = std::ffi::CString::new(name).ok()?;
    let mut size = 1024usize;
    loop {
        let mut buf = vec![0u8; size];
        let mut pwd: libc::passwd = unsafe { std::mem::zeroed() };
        let mut result: *mut libc::passwd = std::ptr::null_mut();
        let rc = unsafe {
            libc::getpwnam_r(
                c_name.as_ptr(),
                &mut pwd,
                buf.as_mut_ptr() as *mut libc::c_char,
                buf.len(),
                &mut result,
            )
        };
        if rc == libc::ERANGE {
            if size >= 1024 * 1024 {
                return None;
            }
            size *= 4;
            continue;
        }
        if rc != 0 || result.is_null() {
            return None;
        }
        if pwd.pw_uid == 0 {
            return None;
        }
        return Some((pwd.pw_uid, pwd.pw_gid));
    }
}

#[cfg(unix)]
fn gid_for_uid(uid: u32, allow_sudo_gid: bool) -> Option<u32> {
    // `SUDO_GID` is only meaningful for `SUDO_UID`: `sudo` sets the pair together.
    // Trusting it for `PKEXEC_UID` mixed a pkexec caller's uid with a stale
    // inherited `SUDO_GID` from an outer `sudo`, producing a file owned by the
    // wrong group.
    if allow_sudo_gid {
        if let Some(gid) = std::env::var("SUDO_GID")
            .ok()
            .and_then(|v| v.trim().parse::<u32>().ok())
        {
            if gid != 0 {
                return Some(gid);
            }
        }
    }
    passwd_for_uid(uid).map(|(_, gid)| gid)
}

#[cfg(unix)]
fn uid_gid_for_user(name: &str) -> Option<(u32, u32)> {
    passwd_for_name(name)
}

/// Put a mandatory (no-inheritance) DACL on the file that grants full access to
/// the current user (and, when requested, the desktop shell user) only.
///
/// Without this, `fs::write`/`File::create` inherit the directory's ACL. A
/// portable install on the Desktop, in `Downloads`, or on a USB stick inherits an
/// ACL that lets every local user read `gui_settings.json` — which carries the
/// VPN password in plaintext. Marking the DACL *protected*
/// (`PROTECTED_DACL_SECURITY_INFORMATION`) drops the inherited ACEs, so the file
/// is private regardless of where the app lives.
///
/// Best effort by design: if the DACL cannot be applied the write still succeeds,
/// because refusing to save settings would brick the app for a user whose profile
/// is on an exotic filesystem. The inherited ACL from `%APPDATA%` is already
/// user-private; this closes the portable-install case where it is not.
#[cfg(windows)]
fn restrict_permissions(
    file: &fs::File,
    path: &Path,
    preserve_invoking_user: bool,
) -> io::Result<()> {
    match restrict_dacl_to_current_user(file, preserve_invoking_user) {
        Ok(()) => Ok(()),
        Err(err) => {
            log::warn!(
                "could not tighten the ACL on {}: {err}; the file keeps the directory's \
                 inherited permissions",
                path.display()
            );
            Ok(())
        }
    }
}

#[cfg(windows)]
pub(crate) fn read_token_user_sid(
    token: windows::Win32::Foundation::HANDLE,
) -> windows::core::Result<Vec<u8>> {
    use windows::Win32::Security::{GetTokenInformation, TokenUser};

    let mut needed = 0u32;
    // The first call only sizes the buffer; ERROR_INSUFFICIENT_BUFFER is the
    // expected answer and surfaces as an error from the wrapper.
    let _ = unsafe { GetTokenInformation(token, TokenUser, None, 0, &mut needed) };
    if needed == 0 {
        return Err(windows::core::Error::from(
            windows::Win32::Foundation::E_UNEXPECTED,
        ));
    }
    let mut buffer = vec![0u8; needed as usize];
    unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            Some(buffer.as_mut_ptr().cast()),
            needed,
            &mut needed,
        )
    }?;
    Ok(buffer)
}

#[cfg(windows)]
pub(crate) fn shell_user_sid_buffer() -> Option<Vec<u8>> {
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Security::TOKEN_QUERY;
    use windows::Win32::System::Threading::{
        GetCurrentProcessId, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    use windows::Win32::UI::WindowsAndMessaging::{GetShellWindow, GetWindowThreadProcessId};

    let shell = unsafe { GetShellWindow() };
    if shell.0.is_null() {
        return None;
    }
    let mut shell_pid = 0u32;
    unsafe { GetWindowThreadProcessId(shell, Some(&mut shell_pid)) };
    if shell_pid == 0 || shell_pid == unsafe { GetCurrentProcessId() } {
        return None;
    }
    let process =
        unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, shell_pid) }.ok()?;
    let mut token = HANDLE::default();
    let opened = unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) };
    let _ = unsafe { CloseHandle(process) };
    if opened.is_err() {
        return None;
    }
    let buf = read_token_user_sid(token).ok();
    let _ = unsafe { CloseHandle(token) };
    buf
}

#[cfg(windows)]
fn explicit_user_access(
    sid: windows::Win32::Security::PSID,
) -> windows::Win32::Security::Authorization::EXPLICIT_ACCESS_W {
    use windows::core::PWSTR;
    use windows::Win32::Foundation::GENERIC_ALL;
    use windows::Win32::Security::Authorization::{
        EXPLICIT_ACCESS_W, NO_MULTIPLE_TRUSTEE, SET_ACCESS, TRUSTEE_IS_SID, TRUSTEE_IS_USER,
        TRUSTEE_W,
    };
    use windows::Win32::Security::NO_INHERITANCE;

    EXPLICIT_ACCESS_W {
        grfAccessPermissions: GENERIC_ALL.0,
        grfAccessMode: SET_ACCESS,
        grfInheritance: NO_INHERITANCE,
        Trustee: TRUSTEE_W {
            pMultipleTrustee: std::ptr::null_mut(),
            MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_USER,
            ptstrName: PWSTR(sid.0 as *mut u16),
        },
    }
}

#[cfg(windows)]
fn restrict_dacl_to_current_user(
    file: &fs::File,
    preserve_invoking_user: bool,
) -> windows::core::Result<()> {
    use std::os::windows::io::AsRawHandle;

    use windows::Win32::Foundation::{CloseHandle, LocalFree, HANDLE, HLOCAL};
    use windows::Win32::Security::Authorization::{
        SetEntriesInAclW, SetSecurityInfo, SE_FILE_OBJECT,
    };
    use windows::Win32::Security::{
        EqualSid, ACL, DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, TOKEN_QUERY,
        TOKEN_USER,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    // 1. The current user's SID, taken from the process token.
    let mut token = HANDLE::default();
    unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }?;
    let sid_buffer = read_token_user_sid(token);
    // Closing the token cannot fail in a way that matters here; the ACL write is
    // what carries the error.
    let _ = unsafe { CloseHandle(token) };
    let sid_buffer = sid_buffer?;
    // `TOKEN_USER` starts with `SID_AND_ATTRIBUTES { Sid, Attributes }`; the buffer
    // is a byte vector, so read it out instead of casting a possibly under-aligned
    // pointer to a reference.
    let token_user: TOKEN_USER = unsafe { std::ptr::read_unaligned(sid_buffer.as_ptr().cast()) };

    // 2. Grant full access to the current user (and, when persisting user
    //    settings while elevated under Over-the-Shoulder UAC, the desktop shell
    //    user as well), with no inheritance.
    let mut entries = vec![explicit_user_access(token_user.User.Sid)];
    let shell_buffer = if preserve_invoking_user {
        shell_user_sid_buffer()
    } else {
        None
    };
    if let Some(ref buf) = shell_buffer {
        let shell_user: TOKEN_USER = unsafe { std::ptr::read_unaligned(buf.as_ptr().cast()) };
        let same_sid = unsafe { EqualSid(token_user.User.Sid, shell_user.User.Sid) }.is_ok();
        if !same_sid {
            entries.push(explicit_user_access(shell_user.User.Sid));
        }
    }

    let mut new_acl: *mut ACL = std::ptr::null_mut();
    let status = unsafe { SetEntriesInAclW(Some(&entries), None, &mut new_acl) };
    if status != windows::Win32::Foundation::ERROR_SUCCESS {
        return Err(windows::core::Error::from(status));
    }

    // 3. Apply it directly to the open handle as a *protected* DACL so
    //    inherited ACEs are dropped without any path-based symlink race.
    let status = unsafe {
        SetSecurityInfo(
            HANDLE(file.as_raw_handle()),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            None,
            None,
            Some(new_acl),
            None,
        )
    };
    let freed = unsafe { LocalFree(HLOCAL(new_acl.cast())) };
    debug_assert!(freed.0.is_null(), "LocalFree failed");
    if status != windows::Win32::Foundation::ERROR_SUCCESS {
        return Err(windows::core::Error::from(status));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn write_private_atomic_overwrite_and_cleans_up_temp_files() {
        let tmp = tempdir().unwrap();
        let target = tmp.path().join("secret.json");

        write_private(&target, b"first").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"first");

        write_private(&target, b"second").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"second");

        let entries: Vec<_> = fs::read_dir(tmp.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0], "secret.json");
    }

    #[test]
    fn write_private_creates_missing_parent_directory() {
        let tmp = tempdir().unwrap();
        let target = tmp.path().join("nested").join("dir").join("secret.json");

        write_private(&target, b"payload").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"payload");
    }

    #[cfg(unix)]
    #[test]
    fn write_private_sets_0600_and_replaces_symlink_without_following() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        let tmp = tempdir().unwrap();
        let victim = tmp.path().join("victim.txt");
        fs::write(&victim, b"untouched").unwrap();

        let target = tmp.path().join("settings.json");
        symlink(&victim, &target).unwrap();

        write_private(&target, b"private-data").unwrap();

        assert_eq!(fs::read(&victim).unwrap(), b"untouched");
        assert_eq!(fs::read(&target).unwrap(), b"private-data");

        let meta = fs::symlink_metadata(&target).unwrap();
        assert!(!meta.file_type().is_symlink());
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    }

    #[test]
    fn write_private_for_user_overwrites_cleanly() {
        let tmp = tempdir().unwrap();
        let target = tmp.path().join("gui_settings.json");

        write_private_for_user(&target, b"{\"a\":1}").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"{\"a\":1}");

        write_private_for_user(&target, b"{\"a\":2}").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"{\"a\":2}");
    }
}
