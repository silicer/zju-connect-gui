use std::ffi::OsStr;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use tokio::process::Child;
use windows::core::{HSTRING, PCWSTR};
use windows::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS,
    ERROR_CANCELLED, ERROR_FILE_NOT_FOUND, ERROR_INSUFFICIENT_BUFFER, ERROR_INVALID_PARAMETER,
    HANDLE, HLOCAL, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows::Win32::Security::Authorization::{
    SetEntriesInAclW, EXPLICIT_ACCESS_W, NO_MULTIPLE_TRUSTEE, SET_ACCESS, TRUSTEE_IS_SID,
    TRUSTEE_IS_USER, TRUSTEE_W,
};
use windows::Win32::Security::{
    EqualSid, GetTokenInformation, InitializeSecurityDescriptor, SetSecurityDescriptorDacl,
    TokenElevation, ACL, NO_INHERITANCE, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES,
    SECURITY_DESCRIPTOR, TOKEN_ADJUST_DEFAULT, TOKEN_ADJUST_SESSIONID, TOKEN_ASSIGN_PRIMARY,
    TOKEN_ELEVATION, TOKEN_QUERY, TOKEN_USER,
};
use windows::Win32::System::Console::{
    AllocConsole, GenerateConsoleCtrlEvent, GetConsoleWindow, CTRL_BREAK_EVENT,
};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
    SetInformationJobObject, TerminateJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
};
use windows::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows::Win32::System::Threading::{
    CreateEventW, CreateMutexW, GetCurrentProcess, OpenEventW, OpenProcess, OpenProcessToken,
    QueryFullProcessImageNameW, SetEvent, TerminateProcess, WaitForMultipleObjects,
    WaitForSingleObject, EVENT_ALL_ACCESS, EVENT_MODIFY_STATE, INFINITE, PROCESS_NAME_FORMAT,
    PROCESS_QUERY_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
    PROCESS_TERMINATE,
};
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::{ShowWindow, SW_HIDE, SW_SHOW};

use super::{
    is_stale_core_exe_windows, ElevationError, SingleInstanceError, StaleCoreCleanupReport,
    WaitError,
};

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
    if pid == 0 {
        return Ok(());
    }
    let result = unsafe { GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, pid) };
    result.map_err(|err| std::io::Error::other(format!("GenerateConsoleCtrlEvent: {err}")))
}

/// RAII guard for a Windows Job Object configured with
/// `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`. Closing the handle (including on crash
/// or Task Manager termination) kills the assigned `zju-connect.exe` process tree.
pub struct ChildProcessGuard {
    handle: HANDLE,
}

impl ChildProcessGuard {
    pub fn close(self) {}
}

unsafe impl Send for ChildProcessGuard {}
unsafe impl Sync for ChildProcessGuard {}

impl Drop for ChildProcessGuard {
    fn drop(&mut self) {
        if !self.handle.0.is_null() {
            unsafe {
                let _ = CloseHandle(self.handle);
            }
            self.handle = HANDLE::default();
        }
    }
}

pub fn attach_child_to_job(child: &Child) -> Option<ChildProcessGuard> {
    let raw = child.raw_handle()?;
    unsafe {
        let job = match CreateJobObjectW(None, PCWSTR::null()) {
            Ok(h) => h,
            Err(err) => {
                log::warn!("CreateJobObjectW failed: {err}");
                return None;
            }
        };
        let guard = ChildProcessGuard { handle: job };
        let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if let Err(err) = SetInformationJobObject(
            guard.handle,
            JobObjectExtendedLimitInformation,
            (&raw const info).cast(),
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        ) {
            log::warn!("SetInformationJobObject failed: {err}");
            return None;
        }
        if let Err(err) = AssignProcessToJobObject(guard.handle, HANDLE(raw)) {
            log::warn!("AssignProcessToJobObject failed: {err}");
            return None;
        }
        Some(guard)
    }
}

pub fn terminate_child_job(guard: &ChildProcessGuard) {
    if !guard.handle.0.is_null() {
        unsafe {
            let _ = TerminateJobObject(guard.handle, 1);
        }
    }
}

pub fn force_kill_child_tree(pid: u32) {
    force_kill_pid(pid);
}

pub fn force_kill_pid(pid: u32) {
    if pid == 0 || pid == std::process::id() {
        return;
    }
    unsafe {
        let Ok(handle) = OpenProcess(PROCESS_TERMINATE | PROCESS_SYNCHRONIZE, false, pid) else {
            return;
        };
        let _ = TerminateProcess(handle, 1);
        let _ = WaitForSingleObject(handle, 2000);
        let _ = CloseHandle(handle);
    }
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
        CREATE_UNICODE_ENVIRONMENT, LOGON_WITH_PROFILE, PROCESS_CREATION_FLAGS,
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

const ACTIVATE_EVENT_NAME: &str = "Local\\zju-connect-gui-activate-event";

/// Listens for activation notifications from a second instance of
/// `zju-connect-gui` so double-clicking while already running brings the main window forward.
pub struct InstanceActivationListener {
    activate_event: HANDLE,
    stop_event: HANDLE,
    thread: Option<std::thread::JoinHandle<()>>,
}

unsafe impl Send for InstanceActivationListener {}
unsafe impl Sync for InstanceActivationListener {}

impl InstanceActivationListener {
    pub fn start(_data_dir: &Path) -> io::Result<(Self, tokio::sync::mpsc::Receiver<()>)> {
        let name = HSTRING::from(ACTIVATE_EVENT_NAME);
        let (activate_event, stop_event) = unsafe {
            let activate = create_activation_event(&name)?;
            let stop = match CreateEventW(None, true, false, PCWSTR::null()) {
                Ok(h) => h,
                Err(err) => {
                    let _ = CloseHandle(activate);
                    return Err(io::Error::other(format!("CreateEventW(stop): {err}")));
                }
            };
            (activate, stop)
        };

        let (tx, rx) = tokio::sync::mpsc::channel(4);
        let stop_raw = stop_event.0 as usize;
        let activate_raw = activate_event.0 as usize;
        let thread = std::thread::Builder::new()
            .name("zju-connect-activate".into())
            .spawn(move || {
                let handles = [
                    HANDLE(stop_raw as *mut core::ffi::c_void),
                    HANDLE(activate_raw as *mut core::ffi::c_void),
                ];
                let wait_activate = WAIT_OBJECT_0.0 + 1;
                loop {
                    let wait = unsafe { WaitForMultipleObjects(&handles, false, INFINITE) };
                    if wait.0 == WAIT_OBJECT_0.0 {
                        break;
                    }
                    if wait.0 == wait_activate {
                        let _ = tx.try_send(());
                    } else {
                        log::warn!("activation WaitForMultipleObjects returned {:?}", wait);
                        break;
                    }
                }
            })
            .inspect_err(|_| unsafe {
                let _ = CloseHandle(activate_event);
                let _ = CloseHandle(stop_event);
            })?;

        Ok((
            Self {
                activate_event,
                stop_event,
                thread: Some(thread),
            },
            rx,
        ))
    }

    pub fn shutdown(mut self) {
        self.stop_and_join();
    }

    fn stop_and_join(&mut self) {
        if let Some(thread) = self.thread.take() {
            if !self.stop_event.0.is_null() {
                unsafe {
                    let _ = SetEvent(self.stop_event);
                }
            }
            let _ = thread.join();
        }
    }
}

impl Drop for InstanceActivationListener {
    fn drop(&mut self) {
        self.stop_and_join();
        unsafe {
            if !self.activate_event.0.is_null() {
                let _ = CloseHandle(self.activate_event);
                self.activate_event = HANDLE::default();
            }
            if !self.stop_event.0.is_null() {
                let _ = CloseHandle(self.stop_event);
                self.stop_event = HANDLE::default();
            }
        }
    }
}

unsafe fn create_activation_event(name: &HSTRING) -> io::Result<HANDLE> {
    match build_activation_event_acl() {
        Ok(mut acl_guard) => {
            let mut sd = SECURITY_DESCRIPTOR::default();
            let psd = PSECURITY_DESCRIPTOR((&raw mut sd).cast());
            if let Err(err) = InitializeSecurityDescriptor(psd, 1) {
                log::warn!("InitializeSecurityDescriptor failed: {err}; using default event ACL");
                return CreateEventW(None, false, false, name)
                    .map_err(|e| io::Error::other(format!("CreateEventW: {e}")));
            }
            if let Err(err) = SetSecurityDescriptorDacl(psd, true, Some(acl_guard.acl), false) {
                log::warn!("SetSecurityDescriptorDacl failed: {err}; using default event ACL");
                return CreateEventW(None, false, false, name)
                    .map_err(|e| io::Error::other(format!("CreateEventW: {e}")));
            }
            let sa = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: psd.0,
                bInheritHandle: false.into(),
            };
            let res = CreateEventW(Some(&raw const sa), false, false, name)
                .map_err(|e| io::Error::other(format!("CreateEventW: {e}")));
            // Keep `acl_guard` alive until after `CreateEventW` completes.
            acl_guard.free();
            res
        }
        Err(err) => {
            log::warn!("could not build activation event DACL ({err}); using default event ACL");
            CreateEventW(None, false, false, name)
                .map_err(|e| io::Error::other(format!("CreateEventW: {e}")))
        }
    }
}

struct AclGuard {
    acl: *mut ACL,
}

impl AclGuard {
    fn free(&mut self) {
        if !self.acl.is_null() {
            let freed = unsafe { LocalFree(HLOCAL(self.acl.cast())) };
            debug_assert!(freed.0.is_null(), "LocalFree failed");
            self.acl = std::ptr::null_mut();
        }
    }
}

impl Drop for AclGuard {
    fn drop(&mut self) {
        self.free();
    }
}

fn explicit_event_access(sid: PSID, permissions: u32) -> EXPLICIT_ACCESS_W {
    use windows::core::PWSTR;
    EXPLICIT_ACCESS_W {
        grfAccessPermissions: permissions,
        grfAccessMode: SET_ACCESS,
        grfInheritance: NO_INHERITANCE,
        Trustee: TRUSTEE_W {
            pMultipleTrustee: std::ptr::null_mut(),
            MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
            TrusteeForm: TRUSTEE_IS_SID,
            TrusteeType: TRUSTEE_IS_USER,
            ptstrName: PWSTR(sid.0.cast()),
        },
    }
}

unsafe fn build_activation_event_acl() -> windows::core::Result<AclGuard> {
    let mut token = HANDLE::default();
    OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token)?;
    let sid_buffer = crate::backend::fs_util::read_token_user_sid(token);
    let _ = CloseHandle(token);
    let sid_buffer = sid_buffer?;
    let token_user: TOKEN_USER = std::ptr::read_unaligned(sid_buffer.as_ptr().cast());

    let mut entries = vec![explicit_event_access(
        token_user.User.Sid,
        EVENT_ALL_ACCESS.0,
    )];
    let shell_buffer = crate::backend::fs_util::shell_user_sid_buffer();
    if let Some(ref buf) = shell_buffer {
        let shell_user: TOKEN_USER = std::ptr::read_unaligned(buf.as_ptr().cast());
        let same_sid = EqualSid(token_user.User.Sid, shell_user.User.Sid).is_ok();
        if !same_sid {
            entries.push(explicit_event_access(
                shell_user.User.Sid,
                EVENT_MODIFY_STATE.0,
            ));
        }
    }
    // Keep `sid_buffer` and `shell_buffer` alive until after `SetEntriesInAclW` reads them.
    let mut new_acl: *mut ACL = std::ptr::null_mut();
    let status = SetEntriesInAclW(Some(&entries), None, &mut new_acl);
    if status != windows::Win32::Foundation::ERROR_SUCCESS {
        return Err(windows::core::Error::from(status));
    }
    Ok(AclGuard { acl: new_acl })
}

pub fn notify_running_instance(_data_dir: &Path) -> io::Result<()> {
    let name = HSTRING::from(ACTIVATE_EVENT_NAME);
    let deadline = std::time::Instant::now() + Duration::from_millis(1500);
    loop {
        match unsafe { OpenEventW(EVENT_MODIFY_STATE, false, &name) } {
            Ok(handle) => {
                let res = unsafe { SetEvent(handle) };
                let _ = unsafe { CloseHandle(handle) };
                return res.map_err(|err| io::Error::other(format!("SetEvent: {err}")));
            }
            Err(err) if err.code() == ERROR_FILE_NOT_FOUND.to_hresult() => {
                if std::time::Instant::now() >= deadline {
                    return Err(io::Error::new(
                        io::ErrorKind::NotFound,
                        format!("OpenEventW timed out: {err}"),
                    ));
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(err) => {
                return Err(io::Error::other(format!("OpenEventW: {err}")));
            }
        }
    }
}

struct HandleGuard(HANDLE);

impl Drop for HandleGuard {
    fn drop(&mut self) {
        if !self.0 .0.is_null() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
            self.0 = HANDLE::default();
        }
    }
}

fn query_process_image_path(handle: HANDLE) -> Option<String> {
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
            return (!raw.is_empty()).then_some(raw);
        }
        let err = unsafe { GetLastError() };
        if err == ERROR_INSUFFICIENT_BUFFER && buffer.len() < MAX_LEN {
            buffer.resize((buffer.len() * 2).min(MAX_LEN), 0);
            continue;
        }
        return None;
    }
}

/// Find and terminate any lingering `zju-connect.exe` processes in the current
/// logon session left behind by an abrupt crash or forced termination.
pub fn cleanup_stale_core_processes() -> StaleCoreCleanupReport {
    let mut report = StaleCoreCleanupReport::default();
    let own_pid = std::process::id();
    let mut own_session = 0u32;
    let have_own_session = unsafe { ProcessIdToSessionId(own_pid, &mut own_session) }.is_ok();

    let snapshot = match unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) } {
        Ok(h) => HandleGuard(h),
        Err(err) => {
            log::warn!("CreateToolhelp32Snapshot failed during stale core cleanup: {err}");
            return report;
        }
    };

    let mut entry = PROCESSENTRY32W {
        dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    if unsafe { Process32FirstW(snapshot.0, &mut entry) }.is_err() {
        return report;
    }

    loop {
        let pid = entry.th32ProcessID;
        let nul_pos = entry
            .szExeFile
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(entry.szExeFile.len());
        let exe_name = String::from_utf16_lossy(&entry.szExeFile[..nul_pos]);

        if pid != 0 && pid != own_pid && is_stale_core_exe_windows(&exe_name) {
            let mut same_session = true;
            if have_own_session {
                let mut proc_session = 0u32;
                if unsafe { ProcessIdToSessionId(pid, &mut proc_session) }.is_ok()
                    && proc_session != own_session
                {
                    same_session = false;
                }
            }
            if same_session {
                match unsafe {
                    OpenProcess(
                        PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE | PROCESS_SYNCHRONIZE,
                        false,
                        pid,
                    )
                } {
                    Ok(raw_handle) => {
                        let proc_guard = HandleGuard(raw_handle);
                        let verified = query_process_image_path(proc_guard.0)
                            .is_some_and(|path| is_stale_core_exe_windows(&path));
                        if verified {
                            if let Err(err) = unsafe { TerminateProcess(proc_guard.0, 1) } {
                                report
                                    .failed
                                    .push((pid, format!("TerminateProcess 失败: {err}")));
                            } else {
                                let wait = unsafe { WaitForSingleObject(proc_guard.0, 3000) };
                                if wait == WAIT_OBJECT_0 {
                                    report.killed.push(pid);
                                } else {
                                    report
                                        .failed
                                        .push((pid, "等待残留进程退出超时".to_string()));
                                }
                            }
                        }
                    }
                    Err(err) if err.code() == ERROR_ACCESS_DENIED.to_hresult() => {
                        report
                            .failed
                            .push((pid, "权限不足（可能为管理员权限残留进程）".to_string()));
                    }
                    Err(err) if err.code() == ERROR_INVALID_PARAMETER.to_hresult() => {
                        // Already exited.
                    }
                    Err(err) => {
                        report
                            .failed
                            .push((pid, format!("OpenProcess 失败: {err}")));
                    }
                }
            }
        }

        if unsafe { Process32NextW(snapshot.0, &mut entry) }.is_err() {
            break;
        }
    }

    report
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
