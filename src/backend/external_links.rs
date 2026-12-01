//! Launching the EIP portal
//! (<http://eipapp.scmcc.com.cn:82/mclient/portal/#/home/work>) in a browser.
//!
//! Opening the portal is deliberately **mode independent** — the launcher never
//! touches the browser's own proxy settings, neither for Chrome-family nor for
//! Firefox-family browsers. In TUN mode the tunnel already routes traffic
//! system-wide; in proxy-only mode steering the browser is left to the user.
//!
//! So there are exactly two paths:
//!
//! - a browser configured in the settings
//!   ([`LaunchOptions::eip_browser_program`]) is launched with the URL, adding a
//!   platform-appropriate *new window* flag unless the user already supplied
//!   one;
//! - with no browser configured the URL goes to the OS default handler
//!   (`rundll32` / `open` / `xdg-open`).
//!
//! Browser-family classification (see [`crate::backend::browser_detect`]) is
//! used only to choose that flag: `--new-window` for Chrome-family,
//! `-new-window` for Firefox-family.

use std::process::Command;

use crate::backend::browser_detect::{classify_browser, BrowserKind};
use crate::backend::launch_options::LaunchOptions;

pub const EIP_URL: &str = "http://eipapp.scmcc.com.cn:82/mclient/portal/#/home/work";

/// Flags that already mean "open a new window/tab". If the user configured
/// one of these we must not append a duplicate.
const NEW_WINDOW_FLAGS: &[&str] = &["--new-window", "-new-window", "--new-tab", "-new-tab"];

#[derive(Debug, thiserror::Error)]
pub enum OpenEipError {
    #[error("failed to spawn browser process: {0}")]
    Spawn(std::io::Error),
    /// A configured browser path that does not exist. Reported instead of a spawn
    /// error so the user can tell a typo from a missing browser.
    #[error("the configured browser does not exist: {0}")]
    MissingProgram(String),
    /// The browser could not be started at the user's own integrity level.
    #[error("refusing to start {0} with administrator rights: {1}")]
    UnelevatedFailed(String, String),
}

/// Open the EIP portal in the configured browser, or pass it to the OS default
/// handler when no browser is configured.
pub fn open_eip(options: &LaunchOptions) -> Result<(), OpenEipError> {
    let program = options.eip_browser_program.trim();
    if program.is_empty() {
        let (default_program, argv) = default_open_argv()?;
        // The OS default URL handler is controlled by per-user configuration
        // (HKCU UserChoice / mimeapps.list / LaunchServices), so never fall
        // back to running it elevated.
        return spawn_program(&default_program, &argv, true);
    }
    // Reject a path that is not a regular file (or a macOS `.app` bundle)
    // before anything is executed.
    let program_path = std::path::Path::new(program);
    #[cfg(target_os = "macos")]
    {
        let is_app_bundle = program_path.is_dir()
            && program_path
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("app"));
        if is_app_bundle {
            let mut argv = vec!["-a".to_string(), program.to_string()];
            if options.eip_browser_args.is_empty() {
                argv.push(EIP_URL.to_string());
            } else {
                argv.push("--args".to_string());
                argv.extend(options.eip_browser_args.iter().cloned());
                argv.push(EIP_URL.to_string());
            }
            return spawn_program("/usr/bin/open", &argv, true);
        }
    }
    if !program_path.is_file() {
        return Err(OpenEipError::MissingProgram(program.to_string()));
    }
    // Unknown binaries fall back to Chrome-family flags.
    let kind = classify_browser(program).unwrap_or(BrowserKind::Chrome);
    let mut args = options.eip_browser_args.clone();
    ensure_new_window_flag(&mut args, kind);
    spawn_browser(program, &args)
}

/// Append the platform-appropriate new-window flag unless the user already
/// supplied one (requirement: EIP opens in a new window by default).
fn ensure_new_window_flag(args: &mut Vec<String>, kind: BrowserKind) {
    let has_flag = args
        .iter()
        .any(|a| NEW_WINDOW_FLAGS.contains(&a.to_lowercase().as_str()));
    if !has_flag {
        args.push(kind.new_window_flag().to_string());
    }
}

fn spawn_browser(program: &str, args: &[String]) -> Result<(), OpenEipError> {
    let mut argv: Vec<String> = args.to_vec();
    argv.push(EIP_URL.to_string());
    spawn_program(program, &argv, true)
}

/// Launch `program` with `argv`, dropping privileges when the GUI is elevated.
///
/// TUN mode and the per-process proxy both need root (or Administrator), and the
/// browser has no business inheriting that:
///
/// * on Unix, Chrome/Chromium/Edge **refuse to start** as root
///   (`Running as root without --no-sandbox is not supported`), and a browser that
///   does start writes its profile as root — a mess the user inherits afterwards;
/// * on Windows the browser would get a High-integrity token, widening the attack
///   surface and breaking drag-and-drop / IPC against the user's normal instance.
///
/// `strict` decides what happens when dropping privileges is impossible. A
/// **user-configured** program must then be refused rather than executed: running an
/// arbitrary path with Administrator rights is exactly the privilege-escalation
/// shape a review flagged. The built-in default handler (`rundll32` / `open` /
/// `xdg-open`) is not user-controlled, so it may fall back to an elevated launch
/// instead of leaving the button dead.
fn spawn_program(program: &str, argv: &[String], strict: bool) -> Result<(), OpenEipError> {
    #[cfg(target_os = "windows")]
    {
        if crate::backend::platform::is_process_elevated() {
            match crate::backend::platform::spawn_unelevated(program, argv) {
                Ok(()) => return Ok(()),
                Err(err) if strict => {
                    return Err(OpenEipError::UnelevatedFailed(program.to_string(), err));
                }
                Err(err) => log::warn!(
                    "could not drop privileges for the browser ({err}); opening it elevated"
                ),
            }
        }
        let mut command = Command::new(program);
        command.args(argv);
        spawn_and_reap(command)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let mut command = Command::new(program);
        command.args(argv);
        if let Err(err) = deescalate(&mut command) {
            // Only a user-configured program is refused: the built-in default handler
            // is not user-controlled, so a dead button would be worse than an elevated
            // `xdg-open`.
            if strict {
                return Err(OpenEipError::UnelevatedFailed(program.to_string(), err));
            }
            log::warn!("could not drop privileges for the browser ({err}); opening it elevated");
            // `deescalate` may have set some of uid/gid before failing; start over from
            // a clean command so a partial transition is never attempted.
            let mut elevated = Command::new(program);
            elevated.args(argv);
            return spawn_and_reap(elevated);
        }
        spawn_and_reap(command)
    }
}

/// Spawn `command` and reap the child in the background.
///
/// Discarding the `Child` leaves a zombie on Unix: `xdg-open`, `open` and any
/// launcher that hands the URL to an already-running browser all exit within
/// milliseconds, and each EIP open would leave a `<defunct>` entry behind for the
/// lifetime of the GUI. A one-shot thread per launch is the cheapest correct
/// answer — this happens a handful of times per session, not per packet.
fn spawn_and_reap(mut command: Command) -> Result<(), OpenEipError> {
    use std::process::Stdio;
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let child = command.spawn().map_err(OpenEipError::Spawn)?;
    std::thread::Builder::new()
        .name("eip-launcher-reaper".to_string())
        // If the thread cannot be spawned the child is dropped without a wait,
        // which is exactly the old behaviour — not worth failing the open over.
        .spawn(move || {
            let mut child = child;
            let _ = child.wait();
        })
        .ok();
    Ok(())
}

/// Drop a child's privileges back to the user who invoked this (usually elevated)
/// application, and give it the session environment it needs.
///
/// Unix half of the explanation lives on [`spawn_program`]; Windows cannot drop
/// privileges through `Command`, so it gets its own path there.
///
/// Returns `Err` when this process *is* root but no ordinary account can be
/// identified — the caller decides whether that refuses the launch (a
/// user-configured browser) or falls back to an elevated one (the OS handler).
///
/// Shared with [`crate::backend::browser_detect`]'s file picker: the same
/// reasoning applies there — a `zenity`/`kdialog`/`yad` dialog started as root
/// cannot reach the compositor or the session bus on Wayland, and often exits
/// non-zero without ever showing a window.
#[cfg(all(unix, not(target_os = "macos")))]
pub(crate) fn deescalate(command: &mut Command) -> Result<(), String> {
    use std::os::unix::process::CommandExt;

    // Not root: nothing to drop. Checking first matters because a non-root process
    // with a stale `SUDO_UID` in its environment would otherwise schedule a `setuid`
    // it has no permission for, and the spawn would fail with `EPERM`.
    if !crate::backend::platform::is_process_elevated() {
        return Ok(());
    }

    // Root's own environment has no user session to hand to the browser: no
    // `XDG_RUNTIME_DIR`, and `DISPLAY`/`WAYLAND_DISPLAY` belong to the invoked user.
    let Some(account) = super::proxy::perproc::linux::acting_account() else {
        return Err(
            "the invoking user could not be identified (no PKEXEC_UID/SUDO_UID/DOAS_USER)"
                .to_string(),
        );
    };
    if account.uid == 0 {
        return Err("refusing to launch child process as root (uid 0)".to_string());
    }

    command.uid(account.uid);
    command.gid(account.gid);
    // Supplementary groups are handled by `std`: when `uid()` is set and no explicit
    // group list was given, the child calls `setgroups(0, NULL)` before `setuid`, which
    // drops root's inherited groups. Doing it by hand would need the unstable
    // `CommandExt::groups` (`setgroups` feature), and getting it wrong there is worse
    // than relying on std's well-tested path.

    if let Some(home) = account.home {
        command.env("HOME", &home);
    }
    for var in [
        "XDG_CONFIG_HOME",
        "XDG_CACHE_HOME",
        "XDG_DATA_HOME",
        "XDG_STATE_HOME",
    ] {
        if std::env::var_os(var)
            .and_then(|v| v.into_string().ok())
            .is_some_and(|v| v.starts_with("/root/") || v == "/root")
        {
            command.env_remove(var);
        }
    }
    let runtime_dir = format!("/run/user/{}", account.uid);
    if std::path::Path::new(&runtime_dir).is_dir() {
        command.env("XDG_RUNTIME_DIR", &runtime_dir);
        // Under `sudo`/`pkexec` the session bus is usually unset, and `xdg-open` plus
        // every desktop browser need it to reach the running instance.
        //
        // The check has to look at the *inherited* environment: `Command::get_envs`
        // only reports the overrides set on this `Command` (here `HOME` and
        // `XDG_RUNTIME_DIR`), so asking it made the condition always true and would
        // silently replace a bus address the user passed in — an abstract socket or a
        // non-default path is perfectly valid.
        if std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_none_or(|value| value.is_empty()) {
            let bus = format!("{runtime_dir}/bus");
            if std::path::Path::new(&bus).exists() {
                command.env("DBUS_SESSION_BUS_ADDRESS", format!("unix:path={bus}"));
            }
        }
    }
    log::debug!("dropping child privileges to uid {}", account.uid);
    Ok(())
}

#[cfg(target_os = "macos")]
pub(crate) fn deescalate(command: &mut Command) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::process::CommandExt;

    if !crate::backend::platform::is_process_elevated() {
        return Ok(());
    }
    let uid = crate::backend::fs_util::invoking_uid_gid()
        .map(|(u, _)| u)
        .or_else(|| {
            // Standard macOS fallback when elevated without SUDO_UID: the
            // logged-in GUI console user owns `/dev/console`.
            std::fs::metadata("/dev/console")
                .ok()
                .map(|m| m.uid())
                .filter(|&u| u != 0)
        })
        .ok_or_else(|| {
            "cannot determine the desktop user to de-escalate to on macOS".to_string()
        })?;
    let account = crate::backend::fs_util::unix_account_for_uid(uid)
        .ok_or_else(|| format!("cannot resolve macOS account for uid {uid}"))?;
    command.uid(account.uid);
    command.gid(account.gid);
    if let Some(home) = account.home {
        command.env("HOME", home);
    }
    log::debug!("dropping macOS child privileges to uid {}", account.uid);
    Ok(())
}

/// The OS default URL handler, as (program, argv).
///
/// Returned as a pair rather than a `Command` because the Windows de-elevation path
/// re-launches through `CreateProcessWithTokenW`, which takes a program and an
/// explicit command line instead of a `Command`.
///
/// The Windows program is an **absolute** path for two reasons that both bite in
/// practice: `CreateProcessWithTokenW` gets it as `lpApplicationName`, and a non-empty
/// `lpApplicationName` is neither searched on `PATH` nor given a `.exe` suffix — a bare
/// `"rundll32"` fails with `ERROR_FILE_NOT_FOUND` and (since the default handler is
/// deliberately non-strict) silently relaunches it elevated through `Command`. The
/// absolute path also removes the current-directory hijack: `Command::new` resolves a
/// bare name against the CWD first, and this process runs elevated from a user-writable
/// folder.
#[cfg(target_os = "windows")]
fn default_open_argv() -> Result<(String, Vec<String>), OpenEipError> {
    default_open_argv_for(EIP_URL)
}

#[cfg(target_os = "windows")]
fn default_open_argv_for(url: &str) -> Result<(String, Vec<String>), OpenEipError> {
    let dir = crate::backend::proxy::windivert::system_directory().map_err(|err| {
        OpenEipError::Spawn(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("cannot locate Windows system directory: {err}"),
        ))
    })?;
    let program = dir.join("rundll32.exe").to_string_lossy().into_owned();
    Ok((
        program,
        vec!["url.dll,FileProtocolHandler".to_string(), url.to_string()],
    ))
}

#[cfg(target_os = "macos")]
fn default_open_argv() -> Result<(String, Vec<String>), OpenEipError> {
    default_open_argv_for(EIP_URL)
}

#[cfg(target_os = "macos")]
fn default_open_argv_for(url: &str) -> Result<(String, Vec<String>), OpenEipError> {
    Ok(("/usr/bin/open".to_string(), vec![url.to_string()]))
}

#[cfg(all(unix, not(target_os = "macos")))]
fn default_open_argv() -> Result<(String, Vec<String>), OpenEipError> {
    default_open_argv_for(EIP_URL)
}

#[cfg(all(unix, not(target_os = "macos")))]
fn default_open_argv_for(url: &str) -> Result<(String, Vec<String>), OpenEipError> {
    // Prefer trusted system paths over bare PATH lookup so an elevated fallback
    // cannot be hijacked via a user-writable directory in PATH.
    let program = ["/usr/bin/xdg-open", "/bin/xdg-open"]
        .into_iter()
        .find(|p| std::path::Path::new(p).is_file())
        .unwrap_or_else(|| {
            if crate::backend::platform::is_process_elevated() {
                "/usr/bin/xdg-open"
            } else {
                "xdg-open"
            }
        });
    Ok((program.to_string(), vec![url.to_string()]))
}

/// Hand `url` to the OS default browser.
///
/// The single entry point for every URL this application opens on its own behalf
/// (the EIP portal and the local Web UI). Going through [`spawn_program`] matters
/// as much for the UI link as for the portal: this process usually runs elevated
/// (TUN mode and the per-process proxy both require it), and a browser started as
/// root refuses to run on Unix and gets a High-integrity token on Windows.
/// [`spawn_and_reap`] keeps the short-lived launcher from becoming a zombie.
pub fn open_url_in_default_browser(url: &str) -> Result<(), OpenEipError> {
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        return Err(OpenEipError::Spawn(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "refusing to open a non-HTTP(S) URL",
        )));
    }
    if url.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(OpenEipError::Spawn(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "refusing to open a URL containing whitespace or control characters",
        )));
    }
    let (program, argv) = default_open_argv_for(url)?;
    // Never fall back to launching the user-configurable default browser elevated.
    spawn_program(&program, &argv, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Serializes the fake-browser tests below: each one writes an executable
    /// stub and immediately spawns it. Exec of a file that another thread has
    /// open for writing — even briefly, inside its own write+spawn pair — makes
    /// the kernel reject the exec with `ETXTBSY` ("Text file busy"), so the
    /// write+spawn pairs must not overlap.
    #[cfg(unix)]
    static FAKE_BROWSER_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// Pinned on purpose: the portal moved from `http://eip.scmcc.com.cn/` to
    /// this address, and a stale URL is silent until a user clicks the button.
    #[test]
    fn eip_url_points_at_the_mclient_portal() {
        assert_eq!(
            EIP_URL,
            "http://eipapp.scmcc.com.cn:82/mclient/portal/#/home/work"
        );
    }

    #[test]
    fn new_window_flag_appended_when_missing() {
        let mut args = vec!["--kiosk".to_string()];
        ensure_new_window_flag(&mut args, BrowserKind::Chrome);
        assert_eq!(args, vec!["--kiosk", "--new-window"]);

        let mut args = Vec::new();
        ensure_new_window_flag(&mut args, BrowserKind::Firefox);
        assert_eq!(args, vec!["-new-window"]);
    }

    #[test]
    fn new_window_flag_not_duplicated() {
        for existing in ["--new-window", "-new-window", "--NEW-WINDOW"] {
            let mut args = vec![existing.to_string()];
            ensure_new_window_flag(&mut args, BrowserKind::Chrome);
            assert_eq!(args.len(), 1, "{existing}");
        }
    }

    // ── End-to-end launcher tests against a fake browser script ─────

    /// Writes an executable stub that appends its argv to `capture`. The
    /// binary name decides the family classification ("…firefox…" → Firefox,
    /// anything unrecognized → Chrome fallback).
    #[cfg(unix)]
    fn write_fake_browser(dir: &std::path::Path, capture: &std::path::Path, name: &str) -> String {
        use std::os::unix::fs::PermissionsExt;
        let bin = dir.join(name);
        let script = format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" >> {}\n",
            capture.display()
        );
        std::fs::write(&bin, script).unwrap();
        let mut perms = std::fs::metadata(&bin).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&bin, perms).unwrap();
        bin.display().to_string()
    }

    #[cfg(unix)]
    fn read_captured(capture: &std::path::Path, min_lines: usize) -> Vec<String> {
        // spawn() returns before the child has necessarily finished writing;
        // poll for the expected number of lines instead of racing it.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            if let Ok(text) = std::fs::read_to_string(capture) {
                let lines: Vec<String> = text.lines().map(str::to_string).collect();
                if lines.len() >= min_lines {
                    return lines;
                }
            }
            if std::time::Instant::now() >= deadline {
                panic!(
                    "capture file never reached {min_lines} lines: {}",
                    capture.display()
                );
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
    }

    /// Both modes must produce the exact same command line: a new-window flag
    /// and the URL, with no proxy switch and no temporary profile.
    #[cfg(unix)]
    #[test]
    fn open_eip_is_mode_independent_and_proxy_free() {
        let _guard = FAKE_BROWSER_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for tun_mode in [true, false] {
            let tmp = tempfile::tempdir().unwrap();
            let capture = tmp.path().join("args.txt");
            let browser = write_fake_browser(tmp.path(), &capture, "fake-chrome");

            let options = LaunchOptions {
                tun_mode,
                eip_browser_program: browser,
                // A SOCKS bind in the options must not leak into argv.
                socks_bind: "127.0.0.1:9999".into(),
                ..LaunchOptions::default()
            };
            open_eip(&options).unwrap();

            assert_eq!(
                read_captured(&capture, 2),
                vec!["--new-window", EIP_URL],
                "tun_mode={tun_mode}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn open_eip_firefox_family_gets_dash_new_window() {
        let _guard = FAKE_BROWSER_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let tmp = tempfile::tempdir().unwrap();
        let capture = tmp.path().join("args.txt");
        let browser = write_fake_browser(tmp.path(), &capture, "fake-firefox");

        let options = LaunchOptions {
            tun_mode: false,
            eip_browser_program: browser,
            socks_bind: "0.0.0.0:8888".into(),
            ..LaunchOptions::default()
        };
        open_eip(&options).unwrap();

        assert_eq!(read_captured(&capture, 2), vec!["-new-window", EIP_URL]);
    }

    #[cfg(unix)]
    #[test]
    fn open_eip_user_args_take_precedence_over_new_window_default() {
        let _guard = FAKE_BROWSER_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let tmp = tempfile::tempdir().unwrap();
        let capture = tmp.path().join("args.txt");
        let browser = write_fake_browser(tmp.path(), &capture, "fake-chrome");

        let options = LaunchOptions {
            tun_mode: true,
            eip_browser_program: browser.clone(),
            eip_browser_args: vec!["--kiosk".into()],
            ..LaunchOptions::default()
        };
        open_eip(&options).unwrap();

        assert_eq!(
            read_captured(&capture, 3),
            vec!["--kiosk", "--new-window", EIP_URL]
        );

        // ...but an explicit new-window flag from the user is not duplicated.
        std::fs::remove_file(&capture).ok();
        let options = LaunchOptions {
            tun_mode: true,
            eip_browser_program: browser.clone(),
            eip_browser_args: vec!["-new-window".into()],
            ..LaunchOptions::default()
        };
        open_eip(&options).unwrap();
        assert_eq!(read_captured(&capture, 2), vec!["-new-window", EIP_URL]);
    }

    #[test]
    fn open_url_in_default_browser_rejects_whitespace_and_control_chars() {
        for bad in [
            "http://localhost:8080/foo bar",
            "https://example.com/\nnewline",
            "https://example.com/\r\nheader",
            "http://example.com/\tpath",
            "http://example.com/\x00null",
        ] {
            assert!(
                open_url_in_default_browser(bad).is_err(),
                "expected rejection for {bad:?}"
            );
        }
    }
}
