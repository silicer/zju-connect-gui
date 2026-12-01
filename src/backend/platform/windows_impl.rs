use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use tokio::process::Child;
use windows::core::{HSTRING, PCWSTR};
use windows::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, ERROR_CANCELLED,
    ERROR_INVALID_PARAMETER, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows::Win32::Security::{
    GetTokenInformation, TokenElevation, TOKEN_ADJUST_DEFAULT, TOKEN_ADJUST_SESSIONID,
    TOKEN_ASSIGN_PRIMARY, TOKEN_ELEVATION, TOKEN_QUERY,
};
use windows::Win32::System::Console::{
    AllocConsole, GenerateConsoleCtrlEvent, GetConsoleWindow, CTRL_BREAK_EVENT,
};
use windows::Win32::System::Threading::{
    CreateMutexW, GetCurrentProcess, OpenProcess, OpenProcessToken, WaitForSingleObject,
    PROCESS_QUERY_INFORMATION, PROCESS_SYNCHRONIZE,
};
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::{ShowWindow, SW_HIDE, SW_SHOW};

use super::{ElevationError, SingleInstanceError, WaitError};

/// Allocate (and hide) a console at startup so we can later use
/// `GenerateConsoleCtrlEvent` to deliver CTRL_BREAK to the spawned zju-connect
/// child. GUI processes launched from Explorer have no console by default; without
/// one, the child cannot be reached via console signals and we'd be limited to
/// `TerminateProcess`, which leaves TUN/DNS state dangling.
///
/// Safe to call at startup; if a console is already attached (e.g. launched from
/// `cmd.exe`), `AllocConsole` returns Err and we leave that console alone —
/// hiding it would hide the user's terminal window. Only a console we created
/// ourselves is hidden.
pub fn init_console_for_signaling() {
    unsafe {
        // Only hide a console we created ourselves. If we're attached to an
        // existing console (e.g. launched from cmd.exe), AllocConsole fails and
        // hiding GetConsoleWindow() would hide the user's terminal window.
        if AllocConsole().is_ok() {
            let hwnd = GetConsoleWindow();
            if hwnd.0 as usize != 0 {
                let _ = ShowWindow(hwnd, SW_HIDE);
            }
        }
    }
}

pub fn is_process_elevated() -> bool {
    unsafe {
        let mut token: HANDLE = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION::default();
        let mut ret_len = 0u32;
        let res = GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elevation as *mut _ as *mut std::ffi::c_void),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        );
        let _ = CloseHandle(token);
        res.is_ok() && elevation.TokenIsElevated != 0
    }
}

pub fn relaunch_self_elevated(args: &[String]) -> Result<(), ElevationError> {
    let exe = std::env::current_exe().map_err(|err| ElevationError::Io(err.to_string()))?;
    let cwd: PathBuf = exe
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_default());

    let parameters = args
        .iter()
        .map(|a| escape_arg(a))
        .collect::<Vec<_>>()
        .join(" ");

    let exe_w = to_wide_os(exe.as_os_str());
    let cwd_w = to_wide_os(cwd.as_os_str());
    let params_w = to_wide_str(&parameters);
    let verb_w = to_wide_str("runas");

    unsafe {
        let ret = ShellExecuteW(
            None,                      // hwnd
            PCWSTR(verb_w.as_ptr()),   // lpOperation = "runas"
            PCWSTR(exe_w.as_ptr()),    // lpFile
            PCWSTR(params_w.as_ptr()), // lpParameters
            PCWSTR(cwd_w.as_ptr()),    // lpDirectory
            SW_SHOW,                   // nShowCmd
        );
        if ret.0 as isize > 32 {
            return Ok(());
        }

        let code = ret.0 as isize;
        // `ShellExecuteW` reports a cancelled UAC prompt as SE_ERR_ACCESSDENIED
        // (5), the same code as a genuine permission failure. `GetLastError` is
        // the only way to tell them apart: when the user clicks "No" on the
        // consent dialog the last error is `ERROR_CANCELLED` (1223). Without this
        // the UI showed "elevation failed" for a user who simply declined, and
        // the caller could not treat a decline as a normal outcome.
        let last = GetLastError();
        if last == ERROR_CANCELLED {
            log::info!("the user declined the UAC elevation prompt");
            return Err(ElevationError::UserCancelled);
        }
        let err = match code {
            0 => "out of memory / resources".to_string(),
            2 => "file not found".to_string(),
            3 => "path not found".to_string(),
            5 => "access denied".to_string(),
            8 => "out of memory".to_string(),
            32 => "sharing violation".to_string(),
            _ => format!("error code {code}"),
        };
        log::error!("ShellExecuteW failed: {err} (last error {last:?})");
        Err(ElevationError::Failed(format!(
            "ShellExecuteW failed: {err}"
        )))
    }
}

pub fn wait_for_process_exit(pid: u32, timeout: Duration) -> Result<(), WaitError> {
    let handle = match unsafe { OpenProcess(PROCESS_SYNCHRONIZE, false, pid) } {
        Ok(h) => h,
        // Target PID no longer exists — treat as already exited.
        Err(err) if err.code() == ERROR_INVALID_PARAMETER.to_hresult() => return Ok(()),
        Err(err) => {
            return Err(WaitError::Io(std::io::Error::other(format!(
                "OpenProcess: {err}"
            ))));
        }
    };
    let timeout_ms = timeout.as_millis().min((u32::MAX - 1) as u128) as u32;
    let result = unsafe { WaitForSingleObject(handle, timeout_ms) };
    let _ = unsafe { CloseHandle(handle) };
    match result {
        WAIT_OBJECT_0 => Ok(()),
        WAIT_TIMEOUT => Err(WaitError::Timeout),
        _ => Err(WaitError::Io(std::io::Error::other(
            "WaitForSingleObject failed",
        ))),
    }
}

pub fn signal_child_to_quit(child: &Child) -> std::io::Result<()> {
    let Some(pid) = child.id() else {
        return Ok(());
    };
    let result = unsafe { GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, pid) };
    result.map_err(|err| std::io::Error::other(format!("GenerateConsoleCtrlEvent: {err}")))
}

/// Reproduces Go's `syscall.EscapeArg` argv-quoting algorithm. Empty strings become
/// `""`; strings without space/tab/quote/backslash pass through; otherwise the value
/// is wrapped in quotes with internal `"` escaped as `\"` and runs of backslashes
/// preceding a quote (or the closing quote) doubled.
pub fn escape_arg(s: &str) -> String {
    if s.is_empty() {
        return "\"\"".to_string();
    }
    let needs_quotes = s.chars().any(|c| matches!(c, ' ' | '\t' | '"' | '\\'));
    if !needs_quotes {
        return s.to_string();
    }
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    let mut backslashes: u32 = 0;
    for c in s.chars() {
        match c {
            '\\' => {
                backslashes += 1;
            }
            '"' => {
                for _ in 0..(backslashes * 2 + 1) {
                    out.push('\\');
                }
                out.push('"');
                backslashes = 0;
            }
            other => {
                for _ in 0..backslashes {
                    out.push('\\');
                }
                backslashes = 0;
                out.push(other);
            }
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push('\\');
    }
    out.push('"');
    out
}

/// RAII guard for the single-instance named-mutex lock. Drop calls `CloseHandle`,
/// which releases the kernel object so a future launch can acquire it.
pub struct SingleInstanceGuard {
    handle: HANDLE,
}

// HANDLE is a raw pointer; the OS-level mutex it points to is safe to ship across
// threads as long as we only call CloseHandle once (in Drop).
unsafe impl Send for SingleInstanceGuard {}
unsafe impl Sync for SingleInstanceGuard {}

impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.handle);
        }
    }
}

/// Launch `program` with `argv` using the desktop shell's (normal user) token.
///
/// The GUI elevates itself for TUN mode and the per-process proxy, and anything it
/// starts would inherit the High-integrity token. That is wrong for the browser it
/// is asked to open: an elevated browser cannot talk to the user's already-running
/// instance (drag-and-drop and IPC break), runs with Administrator rights, and the
/// EIP portal has no need for them.
///
/// `CreateProcessWithTokenW` with a token duplicated from `explorer.exe` restores
/// the un-elevated integrity level. Failure is reported so the caller can decide to
/// fall back; it is not an error the user needs to see on its own.
pub fn spawn_unelevated(program: &str, argv: &[String]) -> Result<(), String> {
    spawn_unelevated_inner(program, argv, false, false).map(|_| ())
}

/// Launch `program` under the desktop shell's non-elevated token with
/// `CREATE_NO_WINDOW`, wait for it to exit, and return its exit code.
///
/// Used by `browser_detect::windows_picker` so the WinForms file dialog never
/// runs with an Administrator token while the GUI is elevated.
pub fn spawn_unelevated_and_wait(program: &str, argv: &[String]) -> Result<u32, String> {
    spawn_unelevated_inner(program, argv, true, true).map(|code| code.unwrap_or(1))
}

fn spawn_unelevated_inner(
    program: &str,
    argv: &[String],
    hide_window: bool,
    wait: bool,
) -> Result<Option<u32>, String> {
    use windows::Win32::Security::{
        DuplicateTokenEx, SecurityImpersonation, TokenPrimary, TOKEN_DUPLICATE,
    };
    use windows::Win32::System::Threading::{
        CreateProcessWithTokenW, GetCurrentProcessId, GetExitCodeProcess, CREATE_NO_WINDOW,
        CREATE_UNICODE_ENVIRONMENT, INFINITE, LOGON_WITH_PROFILE, PROCESS_CREATION_FLAGS,
        PROCESS_INFORMATION, STARTUPINFOW,
    };
    use windows::Win32::UI::WindowsAndMessaging::{GetShellWindow, GetWindowThreadProcessId};

    if program.contains('\0') || argv.iter().any(|a| a.contains('\0')) {
        return Err("program or argument contains an interior NUL byte".to_string());
    }
    unsafe {
        // The desktop shell runs at the user's normal integrity level; its token is
        // the one the browser should have.
        let shell = GetShellWindow();
        if shell.0.is_null() {
            return Err("the desktop shell window was not found".to_string());
        }
        let mut shell_pid = 0u32;
        GetWindowThreadProcessId(shell, Some(&mut shell_pid));
        if shell_pid == 0 {
            return Err("the desktop shell process id could not be determined".to_string());
        }
        if shell_pid == GetCurrentProcessId() {
            // Nothing was elevated (or the shell is us): spawning normally is enough.
            return Err("the desktop shell is this process".to_string());
        }

        let process = OpenProcess(PROCESS_QUERY_INFORMATION, false, shell_pid)
            .map_err(|err| format!("cannot open the desktop shell process: {err}"))?;
        let mut shell_token = HANDLE::default();
        let opened = OpenProcessToken(process, TOKEN_DUPLICATE | TOKEN_QUERY, &mut shell_token);
        let _ = CloseHandle(process);
        opened.map_err(|err| format!("cannot open the desktop shell token: {err}"))?;

        let mut primary = HANDLE::default();
        // `TOKEN_ADJUST_DEFAULT | TOKEN_ADJUST_SESSIONID` are not optional here even
        // though the MSDN signature does not mention them: the Secondary Logon service
        // sets the new process's default DACL and session id on the *duplicated*
        // token, so a token without those rights makes `CreateProcessWithTokenW` fail
        // with `ERROR_ACCESS_DENIED (5)` every single time.
        let duplicated = DuplicateTokenEx(
            shell_token,
            TOKEN_QUERY
                | TOKEN_DUPLICATE
                | TOKEN_ASSIGN_PRIMARY
                | TOKEN_ADJUST_DEFAULT
                | TOKEN_ADJUST_SESSIONID,
            None,
            SecurityImpersonation,
            TokenPrimary,
            &mut primary,
        );
        let _ = CloseHandle(shell_token);
        duplicated.map_err(|err| format!("cannot duplicate the desktop shell token: {err}"))?;

        let mut command_line: String = escape_arg(program);
        for arg in argv {
            command_line.push(' ');
            command_line.push_str(&escape_arg(arg));
        }
        let mut command_line_w = to_wide_str(&command_line);
        // `CreateProcessWithTokenW` may modify the buffer, so it needs a writable
        // one — `to_wide_str` already gives us a `Vec<u16>` of our own.
        let program_w = to_wide_str(program);
        let startup = STARTUPINFOW {
            cb: std::mem::size_of::<STARTUPINFOW>() as u32,
            ..Default::default()
        };
        let mut info = PROCESS_INFORMATION::default();
        // Build the environment from the *target* token instead of inheriting ours.
        // With over-the-shoulder UAC (a standard user typing an administrator's
        // password) the duplicated token is the standard user's, but our own
        // environment still carries the administrator's `USERPROFILE`, `LOCALAPPDATA`
        // and `TEMP` — the browser would then write its profile into a directory it
        // cannot reach. `CreateEnvironmentBlock` derives it from the token instead;
        // when it fails we fall back to inheritance, which is what the old code did.
        let mut environment: *mut core::ffi::c_void = std::ptr::null_mut();
        let environment_created = windows::Win32::System::Environment::CreateEnvironmentBlock(
            &mut environment,
            primary,
            false,
        )
        .is_ok()
            && !environment.is_null();
        let environment_ptr = if environment_created {
            Some(environment as *const core::ffi::c_void)
        } else {
            None
        };
        let mut creation_flags = if environment_created {
            CREATE_UNICODE_ENVIRONMENT
        } else {
            PROCESS_CREATION_FLAGS(0)
        };
        if hide_window {
            creation_flags |= CREATE_NO_WINDOW;
        }
        let created = CreateProcessWithTokenW(
            primary,
            LOGON_WITH_PROFILE,
            PCWSTR(program_w.as_ptr()),
            windows::core::PWSTR(command_line_w.as_mut_ptr()),
            creation_flags,
            environment_ptr,
            PCWSTR::null(),
            &startup,
            &mut info,
        );
        if environment_created {
            // Only destroy the block we created; `None` above means we never did.
            let _ = windows::Win32::System::Environment::DestroyEnvironmentBlock(
                environment as *const core::ffi::c_void,
            );
        }
        let _ = CloseHandle(primary);
        created
            .map_err(|err| format!("cannot start {program} with the desktop shell token: {err}"))?;

        let exit_code = if wait {
            let _ = WaitForSingleObject(info.hProcess, INFINITE);
            let mut code = 0u32;
            if GetExitCodeProcess(info.hProcess, &mut code).is_ok() {
                Some(code)
            } else {
                Some(1)
            }
        } else {
            None
        };

        let _ = CloseHandle(info.hProcess);
        let _ = CloseHandle(info.hThread);
        Ok(exit_code)
    }
}

/// Acquire a per-user named mutex. Returns `AlreadyRunning` when the OS reports
/// `ERROR_ALREADY_EXISTS`, meaning another process in the same session already
/// owns it. The `lock_path` argument is unused on Windows (named mutexes don't
/// need a filesystem entry) but kept for cross-platform API parity with Unix.
pub fn acquire_single_instance(
    _lock_path: &Path,
) -> Result<SingleInstanceGuard, SingleInstanceError> {
    // The "Local\" prefix scopes the mutex to the current logon session, which is
    // what we want — different users on the same machine get independent locks.
    let name = HSTRING::from("Local\\zju-connect-gui-singleton-mutex");
    unsafe {
        let handle = CreateMutexW(None, false, &name).map_err(|err| {
            // An elevated instance creates the mutex with an Administrators-only
            // default DACL; an unelevated launch gets ERROR_ACCESS_DENIED when
            // trying to open it, which still means another instance is running.
            if err.code() == ERROR_ACCESS_DENIED.to_hresult() {
                SingleInstanceError::AlreadyRunning
            } else {
                SingleInstanceError::Io(std::io::Error::other(format!("CreateMutexW: {err}")))
            }
        })?;
        if GetLastError() == ERROR_ALREADY_EXISTS {
            let _ = CloseHandle(handle);
            return Err(SingleInstanceError::AlreadyRunning);
        }
        Ok(SingleInstanceGuard { handle })
    }
}

fn to_wide_os(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

fn to_wide_str(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escape_arg_empty_is_empty_quoted() {
        assert_eq!(escape_arg(""), "\"\"");
    }

    #[test]
    fn escape_arg_simple_passes_through() {
        assert_eq!(escape_arg("hello"), "hello");
        assert_eq!(escape_arg("a/b/c"), "a/b/c");
    }

    #[test]
    fn escape_arg_with_space_quoted() {
        assert_eq!(escape_arg("hello world"), "\"hello world\"");
    }

    #[test]
    fn escape_arg_internal_quote_escaped() {
        assert_eq!(escape_arg("he said \"hi\""), "\"he said \\\"hi\\\"\"");
    }

    #[test]
    fn escape_arg_trailing_backslash_doubled() {
        assert_eq!(escape_arg("path\\"), "\"path\\\\\"");
    }

    #[test]
    fn escape_arg_backslash_before_quote_doubled() {
        assert_eq!(escape_arg("a\\\"b"), "\"a\\\\\\\"b\"");
    }
}
