//! Detection of locally installed browsers + native executable picker.
//!
//! Two capabilities live here:
//!
//! 1. [`detect_installed_browsers`] scans well-known install locations (and
//!    the Windows registry's `StartMenuInternet` clients) so the UI can offer
//!    a dropdown of installed browsers instead of asking the user to paste a
//!    full path.
//! 2. [`pick_browser_file_dialog`] opens a **native** file-picker dialog from
//!    the backend process. This cannot be delegated to the web UI: browsers
//!    deliberately hide real filesystem paths (`C:\fakepath\...`), while the
//!    backend needs the absolute executable path to persist and later spawn.
//!    Each platform uses its stock tooling (PowerShell + WinForms on Windows,
//!    zenity/kdialog/yad on Linux, osascript on macOS) so no extra crate
//!    dependency is required.

use std::collections::HashSet;
use std::path::PathBuf;

use serde::Serialize;

/// Browser engine families we know how to steer from the command line.
///
/// The distinction matters in proxy-only mode: Chrome-family browsers accept
/// a `--proxy-server` switch, Firefox-family browsers need a temporary
/// profile with proxy prefs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum BrowserKind {
    Chrome,
    Firefox,
}

impl BrowserKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            BrowserKind::Chrome => "chrome",
            BrowserKind::Firefox => "firefox",
        }
    }

    /// Command-line switch that opens a fresh browser window.
    pub fn new_window_flag(&self) -> &'static str {
        match self {
            BrowserKind::Chrome => "--new-window",
            BrowserKind::Firefox => "-new-window",
        }
    }
}

/// One detected browser installation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DetectedBrowser {
    /// Human-readable name, e.g. "Google Chrome".
    pub name: String,
    /// Absolute executable path.
    pub path: String,
    /// Engine family derived from the executable name.
    pub kind: BrowserKind,
}

// ── Classification ────────────────────────────────────────────────────

/// Substring tokens identifying Firefox-family binaries. Checked before the
/// Chrome tokens.
const FIREFOX_TOKENS: &[&str] = &["firefox", "librewolf", "waterfox", "tor-browser", "floorp"];
/// Short Firefox-family names that must match exactly ("zen" is too generic
/// to substring-match safely).
const FIREFOX_EXACT_NAMES: &[&str] = &["zen", "zen-alpha", "zen-browser", "zen browser"];
/// Substring tokens identifying Chrome/Chromium-family binaries.
const CHROME_TOKENS: &[&str] = &[
    "chrome",
    "chromium",
    "msedge",
    "microsoft-edge",
    "microsoft edge",
    "brave",
    "vivaldi",
    "opera",
];

/// Classify an executable path (or bare binary name) into a browser family.
///
/// Returns `None` for anything we do not recognize; callers decide on a
/// sensible fallback (the launcher assumes Chrome-family flags).
pub fn classify_browser(path: &str) -> Option<BrowserKind> {
    let name = file_stem_of(path);
    let lower = name.to_lowercase();
    if FIREFOX_EXACT_NAMES.contains(&lower.as_str()) {
        return Some(BrowserKind::Firefox);
    }
    if FIREFOX_TOKENS.iter().any(|t| lower.contains(t)) {
        return Some(BrowserKind::Firefox);
    }
    if CHROME_TOKENS.iter().any(|t| lower.contains(t)) {
        return Some(BrowserKind::Chrome);
    }
    None
}

/// File stem of a path, tolerating both separators, trailing slashes, and
/// stripping `.exe` or `.app` case-insensitively.
fn file_stem_of(path: &str) -> &str {
    let trimmed = path.trim_end_matches(['/', '\\']);
    let name = trimmed.rsplit(['/', '\\']).next().unwrap_or(trimmed);
    for ext in [".exe", ".app"] {
        if let Some(stem_len) = name.len().checked_sub(ext.len()) {
            if name.as_bytes()[stem_len..].eq_ignore_ascii_case(ext.as_bytes()) {
                return &name[..stem_len];
            }
        }
    }
    name
}

/// Pretty display name for a known binary name / install path.
fn display_name(path: &str) -> String {
    let lower = path.to_lowercase();
    let table: &[(&str, &str)] = &[
        ("google-chrome", "Google Chrome"),
        ("chrome", "Chrome"),
        ("chromium", "Chromium"),
        ("microsoft-edge", "Microsoft Edge"),
        ("microsoft edge", "Microsoft Edge"),
        ("msedge", "Microsoft Edge"),
        ("brave", "Brave"),
        ("vivaldi", "Vivaldi"),
        ("opera", "Opera"),
        ("firefox", "Firefox"),
        ("librewolf", "LibreWolf"),
        ("waterfox", "Waterfox"),
        ("zen", "Zen Browser"),
        ("tor-browser", "Tor Browser"),
        ("floorp", "Floorp"),
    ];
    for (token, label) in table {
        if lower.contains(token) {
            return (*label).to_string();
        }
    }
    file_stem_of(path).to_string()
}

// ── Detection entry point ─────────────────────────────────────────────

/// Detect installed browsers on this machine.
///
/// Results are deduplicated by path and ordered Chrome-family first (its
/// proxy handling is the most predictable), then alphabetically, so the
/// auto-pick in proxy-only mode is deterministic.
pub fn detect_installed_browsers() -> Vec<DetectedBrowser> {
    let mut out: Vec<DetectedBrowser> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    #[cfg(target_os = "windows")]
    {
        windows_registry_browsers(&mut out, &mut seen);
        windows_known_path_browsers(&mut out, &mut seen);
    }
    #[cfg(target_os = "macos")]
    {
        macos_known_path_browsers(&mut out, &mut seen);
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        unix_path_browsers(&mut out, &mut seen);
    }

    out.sort_by(|a, b| {
        let rank = |k: BrowserKind| match k {
            BrowserKind::Chrome => 0,
            BrowserKind::Firefox => 1,
        };
        rank(a.kind)
            .cmp(&rank(b.kind))
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.path.cmp(&b.path))
    });
    out
}

fn push_browser(
    out: &mut Vec<DetectedBrowser>,
    seen: &mut HashSet<String>,
    path: impl Into<PathBuf>,
) {
    let path = path.into();
    if !path.is_file() {
        return;
    }
    let text = path.to_string_lossy().into_owned();
    let key = text.to_lowercase();
    if !seen.insert(key) {
        return;
    }
    let Some(kind) = classify_browser(&text) else {
        return;
    };
    out.push(DetectedBrowser {
        name: display_name(&text),
        path: text,
        kind,
    });
}

// ── Windows: registry + known install dirs ────────────────────────────

#[cfg(target_os = "windows")]
mod win {
    use super::*;

    use windows::core::{PCWSTR, PWSTR};
    use windows::Win32::Foundation::{ERROR_SUCCESS, FILETIME};
    use windows::Win32::System::Registry::{
        RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryInfoKeyW, RegQueryValueExW, HKEY,
        HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, REG_SZ, REG_VALUE_TYPE,
    };

    const START_MENU_INTERNET: PCWSTR = windows::core::w!("SOFTWARE\\Clients\\StartMenuInternet");

    pub(super) fn registry_browsers(out: &mut Vec<DetectedBrowser>, seen: &mut HashSet<String>) {
        for hive in [HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER] {
            collect_hive(hive, out, seen);
        }
    }

    fn collect_hive(hive: HKEY, out: &mut Vec<DetectedBrowser>, seen: &mut HashSet<String>) {
        unsafe {
            let mut root = HKEY::default();
            if RegOpenKeyExW(hive, START_MENU_INTERNET, 0, KEY_READ, &mut root) != ERROR_SUCCESS {
                return;
            }
            let mut subkeys = 0u32;
            let mut max_subkey_len = 0u32;
            let ok = RegQueryInfoKeyW(
                root,
                PWSTR::null(),
                None,
                None,
                Some(&mut subkeys),
                Some(&mut max_subkey_len),
                None,
                None,
                None,
                None,
                None,
                None,
            ) == ERROR_SUCCESS;
            if ok {
                for index in 0..subkeys {
                    collect_client(root, index, max_subkey_len, out, seen);
                }
            }
            let _ = RegCloseKey(root);
        }
    }

    /// Read one `StartMenuInternet\<client>` subkey: its default value is the
    /// display name and `shell\open\command` holds the launch command whose
    /// first token is the executable.
    fn collect_client(
        root: HKEY,
        index: u32,
        max_subkey_len: u32,
        out: &mut Vec<DetectedBrowser>,
        seen: &mut HashSet<String>,
    ) {
        unsafe {
            let mut name_buf = vec![0u16; max_subkey_len as usize + 1];
            let mut name_len = name_buf.len() as u32;
            if RegEnumKeyExW(
                root,
                index,
                PWSTR(name_buf.as_mut_ptr()),
                &mut name_len,
                None,
                PWSTR::null(),
                None,
                Some(std::ptr::null_mut::<FILETIME>()),
            ) != ERROR_SUCCESS
            {
                return;
            }
            let sub_name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
            let wide: Vec<u16> = sub_name.encode_utf16().chain(Some(0)).collect();

            let mut client = HKEY::default();
            if RegOpenKeyExW(root, PCWSTR(wide.as_ptr()), 0, KEY_READ, &mut client) != ERROR_SUCCESS
            {
                return;
            }
            let command = open_subkey(client, "shell\\open\\command").and_then(|k| {
                let value = read_sz(k, PCWSTR::null());
                // The subkey is a real handle; leaking one per browser entry on
                // every refresh is a slow leak in a long-running GUI.
                let _ = RegCloseKey(k);
                value
            });
            let _ = RegCloseKey(client);

            let Some(command) = command else { return };
            let Some(exe) = first_exe_from_command(&command) else {
                return;
            };
            push_browser(out, seen, PathBuf::from(exe));
        }
    }

    fn open_subkey(parent: HKEY, sub: &str) -> Option<HKEY> {
        unsafe {
            let wide: Vec<u16> = sub.encode_utf16().chain(Some(0)).collect();
            let mut key = HKEY::default();
            if RegOpenKeyExW(parent, PCWSTR(wide.as_ptr()), 0, KEY_READ, &mut key) != ERROR_SUCCESS
            {
                return None;
            }
            Some(key)
        }
    }

    /// Read a REG_SZ value (`value_name = null` reads the default value).
    fn read_sz(key: HKEY, value_name: PCWSTR) -> Option<String> {
        unsafe {
            let mut ty = REG_VALUE_TYPE::default();
            let mut size = 0u32;
            if RegQueryValueExW(key, value_name, None, Some(&mut ty), None, Some(&mut size))
                != ERROR_SUCCESS
            {
                return None;
            }
            if ty != REG_SZ || size == 0 || size > 8192 {
                return None;
            }
            // A `Vec<u16>` rather than a byte buffer: `RegQueryValueExW` writes
            // UTF-16 code units, and a `Vec<u8>` is only 1-byte aligned, so casting
            // its pointer to `*const u16` would be undefined behaviour even though it
            // happens to work on x86. `size` is a byte count, so round *up*: a
            // malformed odd-length value would otherwise tell the API there is one byte
            // more room than the buffer has.
            let mut buf = vec![0u16; (size as usize).div_ceil(2)];
            let mut got = (buf.len() * 2) as u32;
            if RegQueryValueExW(
                key,
                value_name,
                None,
                None,
                Some(buf.as_mut_ptr().cast::<u8>()),
                Some(&mut got),
            ) != ERROR_SUCCESS
            {
                return None;
            }
            let units = &buf[..(got.min(size) as usize / 2).min(buf.len())];
            Some(
                String::from_utf16_lossy(units)
                    .trim_end_matches('\0')
                    .to_string(),
            )
        }
    }

    /// `"C:\...\firefox.exe" -osint -default-browser` → the quoted exe; bare
    /// commands fall back to the first whitespace-separated token.
    fn first_exe_from_command(command: &str) -> Option<String> {
        let trimmed = command.trim();
        if let Some(rest) = trimmed.strip_prefix('"') {
            if let Some(end) = rest.find('"') {
                return Some(rest[..end].to_string());
            }
        }
        trimmed.split_whitespace().next().map(str::to_string)
    }

    /// Fallback scan covering portable installs the registry may not list.
    pub(super) fn known_path_browsers(out: &mut Vec<DetectedBrowser>, seen: &mut HashSet<String>) {
        let pf = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".into());
        let pf86 =
            std::env::var("ProgramFiles(x86)").unwrap_or_else(|_| r"C:\Program Files (x86)".into());
        let local = std::env::var("LocalAppData").unwrap_or_default();
        // An empty base would make every `join` below a *relative* path, which
        // `is_file()` then resolves against the working directory — so skip those
        // combinations instead of probing nonsense.
        let local_base = if local.is_empty() { None } else { Some(local) };
        let combos: Vec<(Option<String>, String)> = vec![
            (
                Some(pf.clone()),
                r"Google\Chrome\Application\chrome.exe".into(),
            ),
            (
                Some(pf86.clone()),
                r"Google\Chrome\Application\chrome.exe".into(),
            ),
            (
                local_base.clone(),
                r"Google\Chrome\Application\chrome.exe".into(),
            ),
            (
                Some(pf86.clone()),
                r"Microsoft\Edge\Application\msedge.exe".into(),
            ),
            (
                Some(pf.clone()),
                r"Microsoft\Edge\Application\msedge.exe".into(),
            ),
            (Some(pf.clone()), r"Mozilla Firefox\firefox.exe".into()),
            (Some(pf86.clone()), r"Mozilla Firefox\firefox.exe".into()),
            (local_base.clone(), r"Mozilla Firefox\firefox.exe".into()),
            (
                Some(pf.clone()),
                r"BraveSoftware\Brave-Browser\Application\brave.exe".into(),
            ),
            (
                local_base.clone(),
                r"BraveSoftware\Brave-Browser\Application\brave.exe".into(),
            ),
            (Some(pf.clone()), r"Vivaldi\Application\vivaldi.exe".into()),
            (
                local_base.clone(),
                r"Vivaldi\Application\vivaldi.exe".into(),
            ),
            (Some(pf86.clone()), r"Opera\opera.exe".into()),
            (local_base, r"Programs\Opera\opera.exe".into()),
            (Some(pf.clone()), r"Chromium\Application\chrome.exe".into()),
        ];
        for (base, rel) in combos.into_iter() {
            let Some(base) = base else { continue };
            push_browser(out, seen, PathBuf::from(base).join(rel));
        }
    }
}

#[cfg(target_os = "windows")]
use win::{
    known_path_browsers as windows_known_path_browsers,
    registry_browsers as windows_registry_browsers,
};

// ── macOS: /Applications scan ─────────────────────────────────────────

#[cfg(target_os = "macos")]
fn macos_known_path_browsers(out: &mut Vec<DetectedBrowser>, seen: &mut HashSet<String>) {
    let applications = ["/Applications", "~/Applications"];
    let apps: &[(&str, &str)] = &[
        ("Google Chrome.app", "Google Chrome"),
        ("Microsoft Edge.app", "Microsoft Edge"),
        ("Chromium.app", "Chromium"),
        ("Brave Browser.app", "Brave Browser"),
        ("Vivaldi.app", "Vivaldi"),
        ("Opera.app", "Opera"),
        ("Firefox.app", "firefox"),
        ("Firefox Developer Edition.app", "firefox"),
        ("LibreWolf.app", "librewolf"),
        ("Waterfox.app", "waterfox"),
        ("Zen Browser.app", "zen"),
    ];
    for base in applications {
        let base = shellexpand_home(base);
        for (dir, exe) in apps {
            push_browser(
                out,
                seen,
                PathBuf::from(&base)
                    .join(dir)
                    .join("Contents/MacOS")
                    .join(exe),
            );
        }
    }
}

#[cfg(unix)]
fn shellexpand_home(path: &str) -> PathBuf {
    if let Some(rest) = path.strip_prefix("~/") {
        if let Some(home) = std::env::var_os("HOME") {
            return PathBuf::from(home).join(rest);
        }
    }
    PathBuf::from(path)
}

// ── Linux/BSD: PATH + well-known directories ──────────────────────────

#[cfg(all(unix, not(target_os = "macos")))]
const UNIX_CHROME_CANDIDATES: &[&str] = &[
    "google-chrome",
    "google-chrome-stable",
    "google-chrome-beta",
    "google-chrome-unstable",
    "chromium",
    "chromium-browser",
    "microsoft-edge",
    "microsoft-edge-stable",
    "microsoft-edge-beta",
    "brave-browser",
    "brave-browser-stable",
    "brave",
    "vivaldi",
    "vivaldi-stable",
    "opera",
];

#[cfg(all(unix, not(target_os = "macos")))]
const UNIX_FIREFOX_CANDIDATES: &[&str] = &[
    "firefox",
    "firefox-esr",
    "firefox-nightly",
    "firefox-developer-edition",
    "librewolf",
    "waterfox",
    "zen-browser",
    "zen",
    "tor-browser",
];

#[cfg(all(unix, not(target_os = "macos")))]
fn unix_path_browsers(out: &mut Vec<DetectedBrowser>, seen: &mut HashSet<String>) {
    let mut dirs: Vec<PathBuf> = Vec::new();
    if let Some(paths) = std::env::var_os("PATH") {
        dirs.extend(
            std::env::split_paths(&paths).filter(|p| !p.as_os_str().is_empty() && p.is_absolute()),
        );
    }
    dirs.extend([
        PathBuf::from("/usr/local/bin"),
        PathBuf::from("/snap/bin"),
        PathBuf::from("/opt/google/chrome"),
        PathBuf::from("/opt/microsoft/msedge"),
        PathBuf::from("/opt/vivaldi"),
        PathBuf::from("/opt/BraveSoftware"),
        shellexpand_home("~/bin"),
    ]);

    for name in UNIX_CHROME_CANDIDATES.iter().chain(UNIX_FIREFOX_CANDIDATES) {
        for dir in &dirs {
            let candidate = dir.join(name);
            if is_executable_file(&candidate) {
                push_browser(out, seen, candidate);
                break;
            }
        }
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
fn is_executable_file(path: &std::path::Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    match std::fs::metadata(path) {
        Ok(meta) => meta.is_file() && meta.permissions().mode() & 0o111 != 0,
        Err(_) => false,
    }
}

// ── Native file-picker dialog ─────────────────────────────────────────

/// Outcome of one native picker attempt.
#[cfg(not(target_os = "windows"))]
enum PickerOutcome {
    /// The helper program does not exist on this machine.
    Missing,
    /// The helper ran but the user cancelled (or dismissed) the dialog.
    Cancelled,
    /// The user picked a file.
    Selected(String),
    /// The helper is installed and ran, but failed for a reason other than a
    /// cancellation — a missing display, an unreachable session bus, a broken
    /// installation. Reported instead of being mistaken for a cancel, which looked
    /// like "the button does nothing".
    Failed(String),
}

#[cfg(not(target_os = "windows"))]
impl PickerOutcome {
    fn from_output(result: std::io::Result<std::process::Output>) -> Self {
        match result {
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => PickerOutcome::Missing,
            Err(err) => PickerOutcome::Failed(err.to_string()),
            Ok(output) => Self::classify(output.status.success(), &output.stdout, &output.stderr),
        }
    }

    /// Turn one helper's exit status and output into an outcome.
    ///
    /// Split out from [`Self::from_output`] so the classification can be tested
    /// without spawning a dialog.
    fn classify(success: bool, stdout: &[u8], stderr: &[u8]) -> Self {
        let text = String::from_utf8_lossy(stdout).trim().to_string();
        if success {
            // Exit 0 without a selection: the dialog was dismissed.
            return if text.is_empty() {
                PickerOutcome::Cancelled
            } else {
                PickerOutcome::Selected(text)
            };
        }
        // `zenity` exits 1 on "cancel" but also on an error, and `kdialog`/`yad`
        // do the same. Ignore benign GTK/Qt/Mesa warning lines that Linux
        // desktops routinely print even when the dialog displayed normally.
        let raw_stderr = String::from_utf8_lossy(stderr);
        let meaningful: Vec<&str> = raw_stderr
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !is_benign_toolkit_warning(line))
            .collect();
        if meaningful.is_empty() {
            PickerOutcome::Cancelled
        } else {
            PickerOutcome::Failed(meaningful.join(" | "))
        }
    }
}

// Must match `PickerOutcome::classify`'s gate exactly: that function is
// `cfg(not(windows))`, so it compiles on macOS too and calls this helper. A
// narrower gate here (`unix, not macOS`) leaves macOS with an unresolved name.
#[cfg(not(target_os = "windows"))]
fn is_benign_toolkit_warning(line: &str) -> bool {
    line.contains("Gtk-Message:")
        || line.contains("Gtk-WARNING")
        || line.contains("Gdk-WARNING")
        || line.contains("GLib-GIO-WARNING")
        || line.starts_with("MESA-")
        || line.starts_with("libEGL warning:")
        || (line.starts_with("qt.qpa.")
            && !line.contains("could not connect")
            && !line.contains("Could not load")
            && !line.contains("Failed to connect"))
        || line.contains("dbind-WARNING")
        || line.contains("Theme parsing error")
}

/// Open a native file-picker and let the user choose a browser executable.
///
/// Returns `Ok(None)` when the user cancelled the dialog, and an `Err` only
/// when no picker mechanism is available at all. Must be invoked off the main
/// async runtime (it blocks until the dialog closes).
pub fn pick_browser_file_dialog() -> Result<Option<String>, String> {
    #[cfg(target_os = "windows")]
    {
        windows_picker()
    }
    #[cfg(target_os = "macos")]
    {
        macos_picker()
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        linux_picker()
    }
}

#[cfg(target_os = "windows")]
fn windows_picker() -> Result<Option<String>, String> {
    use std::os::windows::process::CommandExt;
    // WinForms OpenFileDialog via PowerShell: present on every supported
    // Windows install, no extra dependencies. UTF-8 console output keeps
    // non-ASCII install paths intact.
    let script = concat!(
        "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8;",
        "Add-Type -AssemblyName System.Windows.Forms | Out-Null;",
        "$d = New-Object System.Windows.Forms.OpenFileDialog;",
        "$d.Title = '选择浏览器可执行文件';",
        "$d.Filter = '可执行程序 (*.exe)|*.exe|所有文件 (*.*)|*.*';",
        "if ($d.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK)",
        "{ [Console]::Out.Write($d.FileName) }"
    );
    // Absolute path for the same reason `windivert.rs` resolves `netsh.exe` that way:
    // `CreateProcess` searches the current directory first and this GUI runs
    // elevated from a user-writable folder. `CREATE_NO_WINDOW` because this child is
    // throwaway — the AGENTS.md rule about keeping the console handle applies to
    // children this app has to signal, not to a dialog helper.
    let powershell = crate::backend::proxy::windivert::system_directory()?
        .join("WindowsPowerShell")
        .join("v1.0")
        .join("powershell.exe");
    // When elevated (TUN / per-process mode), never host WinForms' Explorer
    // common dialog under an Administrator token. `CreateProcessWithTokenW`
    // has no `bInheritHandles` flag for stdout pipes, so exchange the selected
    // path through a short-lived private temp file accessible to both tokens.
    if crate::backend::platform::is_process_elevated() {
        use base64::Engine;
        let fallback_dir =
            crate::backend::paths::resolve_app_dir().unwrap_or_else(|_| std::env::temp_dir());
        let base_dir = crate::backend::paths::resolve_data_dir(&fallback_dir);
        let out_path = base_dir.join(format!(
            ".zju_picker_{}_{:016x}.tmp",
            std::process::id(),
            rand::random::<u64>()
        ));
        crate::backend::fs_util::write_private_for_user(&out_path, b"")
            .map_err(|e| format!("无法创建文件选择器临时文件: {e}"))?;
        struct TempCleanup(PathBuf);
        impl Drop for TempCleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
            }
        }
        let _cleanup = TempCleanup(out_path.clone());
        // Pass the output path as Base64 (strictly [A-Za-z0-9+/=]) so neither
        // ASCII nor Unicode quotes (e.g. U+2018/U+2019, which Windows PowerShell
        // treats as string delimiters) can break out of the script literal.
        let out_b64 =
            base64::engine::general_purpose::STANDARD.encode(out_path.to_string_lossy().as_bytes());
        let file_script = format!(
            "$ErrorActionPreference = 'Stop'; try {{ \
             $outPath = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('{out_b64}')); \
             Add-Type -AssemblyName System.Windows.Forms | Out-Null; \
             $d = New-Object System.Windows.Forms.OpenFileDialog; \
             $d.Title = '选择浏览器可执行文件'; \
             $d.Filter = '可执行程序 (*.exe)|*.exe|所有文件 (*.*)|*.*'; \
             if ($d.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {{ \
             [System.IO.File]::WriteAllText($outPath, $d.FileName, [System.Text.UTF8Encoding]::new($false)) \
             }} }} catch {{ exit 1 }}"
        );
        let argv = vec![
            "-NoProfile".to_string(),
            "-STA".to_string(),
            "-NonInteractive".to_string(),
            "-Command".to_string(),
            file_script,
        ];
        let ps_str = powershell.to_string_lossy().into_owned();
        let exit_code = crate::backend::platform::spawn_unelevated_and_wait(&ps_str, &argv)
            .map_err(|e| format!("无法以普通用户权限启动文件对话框: {e}"))?;
        let text = std::fs::read_to_string(&out_path)
            .unwrap_or_default()
            .trim()
            .to_string();
        return if exit_code == 0 {
            if text.is_empty() {
                Ok(None)
            } else {
                Ok(Some(text))
            }
        } else {
            Err(format!("文件选择对话框执行失败 (exit code {exit_code})"))
        };
    }

    // Same value as `windivert::run_netsh`: a throwaway console helper we never
    // signal, so hiding its window is right.
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let mut command = std::process::Command::new(&powershell);
    command
        .args(["-NoProfile", "-STA", "-NonInteractive", "-Command", script])
        // SAFETY: `creation_flags` only sets a `CreateProcess` flag word; no pointer
        // or lifetime is involved.
        .creation_flags(CREATE_NO_WINDOW);
    let output = command
        .output()
        .map_err(|e| format!("无法启动 PowerShell 文件对话框: {e}"))?;
    let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if output.status.success() {
        if text.is_empty() {
            Ok(None)
        } else {
            Ok(Some(text))
        }
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        if stderr.is_empty() {
            Ok(None)
        } else {
            Err(format!("文件选择对话框执行失败: {stderr}"))
        }
    }
}

#[cfg(target_os = "macos")]
fn macos_picker() -> Result<Option<String>, String> {
    let mut command = std::process::Command::new("/usr/bin/osascript");
    command.args([
        "-e",
        r#"POSIX path of (choose file with prompt "选择浏览器可执行文件")"#,
    ]);
    crate::backend::external_links::deescalate(&mut command)
        .map_err(|e| format!("无法以普通用户权限启动 macOS 文件对话框: {e}"))?;
    let output = command
        .output()
        .map_err(|e| format!("无法启动 macOS 文件对话框: {e}"))?;
    match PickerOutcome::from_output(Ok(output)) {
        PickerOutcome::Selected(path) => {
            let trimmed = path.trim_end_matches('/');
            if trimmed.is_empty() {
                Ok(None)
            } else {
                Ok(Some(trimmed.to_string()))
            }
        }
        // `osascript` reports a dismissed dialog as exit code 1 with
        // `execution error: User canceled. (-128)` on stderr, which the generic
        // classifier ranks as a failure because the Linux helpers use stderr the
        // other way round.
        PickerOutcome::Failed(reason) if reason.contains("(-128)") => Ok(None),
        PickerOutcome::Failed(reason) => Err(format!("无法打开 macOS 文件对话框: {reason}")),
        _ => Ok(None),
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
fn linux_picker() -> Result<Option<String>, String> {
    const TITLE: &str = "选择浏览器可执行文件";

    // Each helper is tried in turn, but only when the previous one is *missing*.
    // A cancelled dialog must end the search: a desktop with zenity and kdialog
    // installed would otherwise pop a second (and third) dialog after the user
    // already dismissed the first.
    let helpers: [(&str, &[&str]); 3] = [
        ("zenity", &["--file-selection", "--title", TITLE]),
        ("kdialog", &["--getopenfilename", "", "--title", TITLE]),
        ("yad", &["--file", "--title", TITLE]),
    ];
    let mut failure: Option<String> = None;
    let elevated = crate::backend::platform::is_process_elevated();
    for (tool, args) in helpers {
        // Resolve from trusted system directories first so an elevated fallback
        // cannot be hijacked through a user-writable entry in PATH.
        let resolved = [format!("/usr/bin/{tool}"), format!("/bin/{tool}")]
            .into_iter()
            .find(|p| std::path::Path::new(p).is_file());
        let program = match resolved {
            Some(path) => path,
            None if elevated => continue,
            None => tool.to_string(),
        };
        let mut command = std::process::Command::new(&program);
        command.args(args);
        // Same de-elevation as `external_links::spawn_program`: this GUI usually
        // runs as root (TUN mode and the per-process proxy require it), and a
        // `zenity`/`kdialog`/`yad` started as root cannot reach the compositor or
        // the session bus under Wayland — it exits non-zero without ever showing a
        // window. A failure to de-escalate is not fatal here: a dialog that still
        // manages to connect to the display is better than no browse button.
        if let Err(err) = crate::backend::external_links::deescalate(&mut command) {
            return Err(format!(
                "无法以普通用户权限启动文件选择工具（{err}），请改用下方检测列表或手动填写路径"
            ));
        }
        match PickerOutcome::from_output(command.output()) {
            PickerOutcome::Selected(path) => return Ok(Some(path)),
            PickerOutcome::Cancelled => return Ok(None),
            PickerOutcome::Missing => continue,
            PickerOutcome::Failed(reason) => {
                // Remember the first real failure and keep looking: the next helper
                // may well work (kdialog and yad need no GTK, for instance).
                failure.get_or_insert(reason);
            }
        }
    }
    if let Some(reason) = failure {
        return Err(format!(
            "文件选择工具无法启动（{reason}），请改用下方检测列表或手动填写路径"
        ));
    }
    Err("未找到可用的文件选择工具（zenity/kdialog/yad），请改用下方检测列表或手动填写路径".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_recognizes_chrome_family() {
        assert_eq!(classify_browser("chrome.exe"), Some(BrowserKind::Chrome));
        assert_eq!(
            classify_browser(r"C:\Program Files\Google\Chrome\Application\chrome.exe"),
            Some(BrowserKind::Chrome)
        );
        assert_eq!(classify_browser("chromium"), Some(BrowserKind::Chrome));
        assert_eq!(
            classify_browser(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"),
            Some(BrowserKind::Chrome)
        );
        assert_eq!(
            classify_browser("/usr/bin/microsoft-edge-stable"),
            Some(BrowserKind::Chrome)
        );
        assert_eq!(classify_browser("brave-browser"), Some(BrowserKind::Chrome));
        assert_eq!(
            classify_browser("/usr/bin/vivaldi-stable"),
            Some(BrowserKind::Chrome)
        );
        assert_eq!(classify_browser("opera"), Some(BrowserKind::Chrome));
    }

    #[test]
    fn classify_recognizes_firefox_family() {
        assert_eq!(classify_browser("firefox"), Some(BrowserKind::Firefox));
        assert_eq!(
            classify_browser(r"C:\Program Files\Mozilla Firefox\firefox.exe"),
            Some(BrowserKind::Firefox)
        );
        assert_eq!(classify_browser("firefox-esr"), Some(BrowserKind::Firefox));
        assert_eq!(
            classify_browser("/usr/bin/librewolf"),
            Some(BrowserKind::Firefox)
        );
        assert_eq!(classify_browser("waterfox"), Some(BrowserKind::Firefox));
        assert_eq!(
            classify_browser("/usr/bin/tor-browser"),
            Some(BrowserKind::Firefox)
        );
        // Short name must match exactly, not by substring.
        assert_eq!(classify_browser("/usr/bin/zen"), Some(BrowserKind::Firefox));
        assert_eq!(
            classify_browser("/usr/bin/zen-browser"),
            Some(BrowserKind::Firefox)
        );
    }

    #[test]
    fn classify_rejects_unknown_binaries() {
        assert_eq!(classify_browser(""), None);
        assert_eq!(classify_browser("/usr/bin/notepad"), None);
        assert_eq!(classify_browser(r"C:\Windows\System32\cmd.exe"), None);
        assert_eq!(classify_browser("/usr/bin/python3"), None);
    }

    #[test]
    fn display_name_maps_known_binaries() {
        assert_eq!(
            display_name("/usr/bin/google-chrome-stable"),
            "Google Chrome"
        );
        assert_eq!(
            display_name(r"C:\Program Files\Mozilla Firefox\firefox.exe"),
            "Firefox"
        );
        assert_eq!(display_name("/opt/somethingweird/bin/custom"), "custom");
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn detect_returns_sorted_results_without_panicking() {
        use std::path::Path;
        let browsers = detect_installed_browsers();
        for pair in browsers.windows(2) {
            let rank = |k: BrowserKind| match k {
                BrowserKind::Chrome => 0,
                BrowserKind::Firefox => 1,
            };
            assert!(
                (rank(pair[0].kind), pair[0].name.as_str())
                    <= (rank(pair[1].kind), pair[1].name.as_str())
            );
        }
        // Every reported path must exist and be classifiable.
        for b in &browsers {
            assert!(Path::new(&b.path).is_file(), "{}", b.path);
        }
    }

    #[cfg(not(target_os = "windows"))]
    #[test]
    fn picker_outcomes_distinguish_cancel_from_a_broken_dialog() {
        // Cancelled dialogs are silent; a helper that cannot reach the display or
        // the session bus explains itself on stderr. Reporting both as a cancel is
        // what made the browse button look dead.
        assert!(matches!(
            PickerOutcome::classify(false, b"", b""),
            PickerOutcome::Cancelled
        ));
        assert!(matches!(
            PickerOutcome::classify(true, b"", b""),
            PickerOutcome::Cancelled
        ));
        assert!(matches!(
            PickerOutcome::classify(true, b"/usr/bin/firefox\n", b""),
            PickerOutcome::Selected(path) if path == "/usr/bin/firefox"
        ));
        match PickerOutcome::classify(
            false,
            b"",
            b"Unable to init server: Could not connect: Connection refused\n",
        ) {
            PickerOutcome::Failed(reason) => assert!(reason.contains("Connection refused")),
            _ => panic!("a helper that explains itself is not a cancel"),
        }
    }

    #[test]
    fn file_stem_strips_trailing_slashes_and_extensions_case_insensitively() {
        assert_eq!(file_stem_of("/Applications/Firefox.app/"), "Firefox");
        assert_eq!(
            file_stem_of("/Applications/Microsoft Edge.app"),
            "Microsoft Edge"
        );
        assert_eq!(
            file_stem_of("/Applications/Zen Browser.APP/"),
            "Zen Browser"
        );
        assert_eq!(
            file_stem_of(r"C:\Program Files\Mozilla Firefox\FIREFOX.EXE"),
            "FIREFOX"
        );
        assert_eq!(file_stem_of("/usr/bin/chrome"), "chrome");
    }

    #[test]
    fn classify_recognizes_macos_app_bundles() {
        assert_eq!(
            classify_browser("/Applications/Microsoft Edge.app"),
            Some(BrowserKind::Chrome)
        );
        assert_eq!(
            display_name("/Applications/Microsoft Edge.app"),
            "Microsoft Edge"
        );
        assert_eq!(
            classify_browser("/Applications/Zen Browser.app"),
            Some(BrowserKind::Firefox)
        );
        assert_eq!(
            classify_browser("/Applications/Firefox.app/"),
            Some(BrowserKind::Firefox)
        );
    }

    #[cfg(not(target_os = "windows"))]
    #[test]
    fn benign_toolkit_warnings_filter_gtk_prefix_but_keep_fatal_qt_errors() {
        let benign = "(zenity:123): Gtk-WARNING **: 10:00:00.000: Theme directory";
        assert!(is_benign_toolkit_warning(benign));
        assert!(matches!(
            PickerOutcome::classify(false, b"", benign.as_bytes()),
            PickerOutcome::Cancelled
        ));

        let fatal_qt = "qt.qpa.xcb: could not connect to display";
        assert!(!is_benign_toolkit_warning(fatal_qt));
        match PickerOutcome::classify(false, b"", fatal_qt.as_bytes()) {
            PickerOutcome::Failed(reason) => assert!(reason.contains("could not connect")),
            _ => panic!("fatal Qt display error must not be treated as a cancel"),
        }
    }
}
