use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::{Component, Path};
use thiserror::Error;

pub const DEFAULT_PROTOCOL: &str = "atrust";
pub const DEFAULT_SERVER: &str = "sslvpn.scmcc.com.cn";
pub const DEFAULT_PORT: u16 = 443;
pub const DEFAULT_SOCKS_BIND: &str = "127.0.0.1:1080";
pub const DEFAULT_HTTP_BIND: &str = "127.0.0.1:8888";
pub const DEFAULT_SECONDARY_DNS_SERVER: &str = "223.5.5.5";
pub const DEFAULT_AUTH_TYPE: &str = "auth/psw";
pub const DEFAULT_LOGIN_DOMAIN: &str = "AD";
pub const DEFAULT_CLIENT_DATA_FILE: &str = "client_data.json";
pub const DEFAULT_EIP_AUTO_OPEN: bool = true;
pub const DEFAULT_CLOSE_TO_TRAY: bool = true;

fn default_close_to_tray() -> bool {
    DEFAULT_CLOSE_TO_TRAY
}

/// aTrust client identity to present to the gateway (`-login-mode`).
///
/// The SCMCC gateway distinguishes a browser portal login from the native
/// device client. `browser` is what the GUI has always effectively done, so it
/// stays the default; `device` is opt-in because it makes the gateway treat the
/// session as a managed endpoint and can require device registration.
pub const DEFAULT_LOGIN_MODE_DEVICE: bool = false;
pub const LOGIN_MODE_BROWSER: &str = "browser";
pub const LOGIN_MODE_DEVICE: &str = "device";

pub const SUPPORTED_PROTOCOLS: &[&str] = &["atrust", "easyconnect"];

/// Initial per-process proxy list: one RDP client per desktop OS.
/// Windows uses the built-in Remote Desktop client; Linux uses the FreeRDP
/// client (`xfreerdp`). Other platforms have no bundled default.
pub fn default_process_proxy_processes() -> Vec<String> {
    #[cfg(target_os = "windows")]
    {
        vec!["mstsc.exe".into()]
    }
    #[cfg(target_os = "linux")]
    {
        vec!["xfreerdp".into()]
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux")))]
    {
        Vec::new()
    }
}

#[derive(Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct LaunchOptions {
    pub protocol: String,
    pub server: String,
    pub port: u16,
    pub username: String,
    pub password: String,
    pub socks_bind: String,
    pub http_bind: String,
    pub secondary_dns_server: String,
    pub auth_type: String,
    pub login_domain: String,
    /// Present the native device client identity instead of the browser portal
    /// one (`-login-mode device` vs `-login-mode browser`). See
    /// [`DEFAULT_LOGIN_MODE_DEVICE`].
    pub login_mode_device: bool,
    pub client_data_file: String,
    /// Open the EIP portal automatically after the **first** successful
    /// connection of this GUI run. The latch lives in `ProxyManager` state for
    /// the whole process, so a later disconnect/reconnect (manual restart or
    /// automatic retry) never reopens the portal; that is what the
    /// "打开 EIP" button is for.
    pub eip_auto_open: bool,
    /// Minimize/hide the main window to the system tray when closing it with
    /// the window close button (×) instead of exiting the application.
    #[serde(default = "default_close_to_tray")]
    pub close_to_tray: bool,
    pub eip_browser_program: String,
    pub eip_browser_args: Vec<String>,
    pub tun_mode: bool,
    pub debug_dump: bool,
    // The JSON keys keep their original spelling (`proxybridgeEnabled` and
    // friends) so an existing `gui_settings.json` is still readable. Only the
    // Rust names changed: the implementation is no longer ProxyBridge.
    #[serde(default, rename = "proxybridgeEnabled")]
    pub process_proxy_enabled: bool,
    #[serde(default, rename = "proxybridgeProcesses")]
    pub process_proxy_processes: Vec<String>,
    /// Path to a ProxyBridge library, from older settings files. Ignored: kept so
    /// an old settings file still deserializes instead of being rejected.
    #[serde(default, rename = "proxybridgePath", skip_serializing)]
    pub process_proxy_legacy_path: Option<String>,
}

impl fmt::Debug for LaunchOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let password_display = if self.password.is_empty() {
            ""
        } else {
            "[REDACTED]"
        };
        f.debug_struct("LaunchOptions")
            .field("protocol", &self.protocol)
            .field("server", &self.server)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("password", &password_display)
            .field("socks_bind", &self.socks_bind)
            .field("http_bind", &self.http_bind)
            .field("secondary_dns_server", &self.secondary_dns_server)
            .field("auth_type", &self.auth_type)
            .field("login_domain", &self.login_domain)
            .field("login_mode_device", &self.login_mode_device)
            .field("client_data_file", &self.client_data_file)
            .field("eip_auto_open", &self.eip_auto_open)
            .field("close_to_tray", &self.close_to_tray)
            .field("eip_browser_program", &self.eip_browser_program)
            .field("eip_browser_args", &self.eip_browser_args)
            .field("tun_mode", &self.tun_mode)
            .field("debug_dump", &self.debug_dump)
            .field("process_proxy_enabled", &self.process_proxy_enabled)
            .field("process_proxy_processes", &self.process_proxy_processes)
            .field("process_proxy_legacy_path", &self.process_proxy_legacy_path)
            .finish()
    }
}

#[derive(Debug, Error, PartialEq, Eq, Clone)]
pub enum ValidationError {
    #[error("unsupported protocol: {0}")]
    UnsupportedProtocol(String),
    #[error("server cannot be empty")]
    EmptyServer,
    #[error("port must be between 1 and 65535")]
    InvalidPort,
    #[error("username cannot be empty")]
    EmptyUsername,
    #[error("password cannot be empty")]
    EmptyPassword,
    #[error("socks-bind cannot be empty")]
    EmptySocksBind,
    #[error("http-bind cannot be empty")]
    EmptyHttpBind,
    #[error("secondary-dns-server cannot be empty")]
    EmptySecondaryDnsServer,
    #[error("auth-type cannot be empty")]
    EmptyAuthType,
    #[error("login-domain cannot be empty")]
    EmptyLoginDomain,
    #[error("client-data-file cannot be empty")]
    EmptyClientDataFile,
    #[error("{0} contains invalid control characters")]
    InvalidControlChars(&'static str),
    #[error("invalid socks-bind address: {0}")]
    InvalidSocksBind(String),
    #[error("invalid http-bind address: {0}")]
    InvalidHttpBind(String),
    #[error("client-data-file must not contain parent directory traversal")]
    InvalidClientDataFile,
}

pub fn normalize_launch_options(mut options: LaunchOptions) -> LaunchOptions {
    options.protocol = options.protocol.trim().to_lowercase();
    options.server = options.server.trim().to_string();
    options.username = options.username.trim().to_string();
    options.socks_bind = options.socks_bind.trim().to_string();
    options.http_bind = options.http_bind.trim().to_string();
    options.secondary_dns_server = options.secondary_dns_server.trim().to_string();
    options.auth_type = options.auth_type.trim().to_string();
    options.login_domain = options.login_domain.trim().to_string();
    options.client_data_file = options.client_data_file.trim().to_string();
    options.eip_browser_program = options.eip_browser_program.trim().to_string();
    options.eip_browser_args = normalize_string_list(options.eip_browser_args);
    options.process_proxy_processes = normalize_string_list(options.process_proxy_processes);
    // The legacy path is not used any more; normalizing it to `None` keeps a
    // stale value from an old settings file from being written back out.
    options.process_proxy_legacy_path = None;

    if options.protocol.is_empty() {
        options.protocol = DEFAULT_PROTOCOL.to_string();
    }
    if options.server.is_empty() {
        options.server = DEFAULT_SERVER.to_string();
    }
    if options.port == 0 {
        options.port = DEFAULT_PORT;
    }
    if options.socks_bind.is_empty() {
        options.socks_bind = DEFAULT_SOCKS_BIND.to_string();
    }
    if options.http_bind.is_empty() {
        options.http_bind = DEFAULT_HTTP_BIND.to_string();
    }
    if options.secondary_dns_server.is_empty() {
        options.secondary_dns_server = DEFAULT_SECONDARY_DNS_SERVER.to_string();
    }
    if options.auth_type.is_empty() {
        options.auth_type = DEFAULT_AUTH_TYPE.to_string();
    }
    if options.login_domain.is_empty() {
        options.login_domain = DEFAULT_LOGIN_DOMAIN.to_string();
    }
    if options.client_data_file.is_empty() {
        options.client_data_file = DEFAULT_CLIENT_DATA_FILE.to_string();
    }
    options
}

fn normalize_string_list(values: Vec<String>) -> Vec<String> {
    let mut out = Vec::with_capacity(values.len());
    for v in values {
        let trimmed = v.trim();
        if !trimmed.is_empty() {
            out.push(trimmed.to_string());
        }
    }
    out
}

fn has_control_chars(value: &str) -> bool {
    value.chars().any(|c| c.is_ascii_control())
}

fn is_valid_port_str(port_str: &str) -> bool {
    !port_str.is_empty()
        && port_str.bytes().all(|b| b.is_ascii_digit())
        && matches!(port_str.parse::<u16>(), Ok(p) if p > 0)
}

fn is_valid_host_port(bind: &str) -> bool {
    if let Some(rest) = bind.strip_prefix('[') {
        let Some(end) = rest.find(']') else {
            return false;
        };
        let host = &rest[..end];
        let Some(port_str) = rest[end + 1..].strip_prefix(':') else {
            return false;
        };
        if host.parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        return is_valid_port_str(port_str);
    }
    let Some((host, port_str)) = bind.rsplit_once(':') else {
        return false;
    };
    if host.is_empty() || host.contains(':') || host.chars().any(char::is_whitespace) {
        return false;
    }
    is_valid_port_str(port_str)
}

fn has_parent_dir_traversal(path: &str) -> bool {
    path.starts_with('/')
        || path.starts_with('\\')
        || Path::new(path).components().any(|c| {
            matches!(
                c,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
        || path.split(['/', '\\']).any(|seg| seg == "..")
}

impl LaunchOptions {
    pub fn validate(&self) -> Result<(), ValidationError> {
        if !SUPPORTED_PROTOCOLS.contains(&self.protocol.as_str()) {
            return Err(ValidationError::UnsupportedProtocol(self.protocol.clone()));
        }
        if self.server.is_empty() {
            return Err(ValidationError::EmptyServer);
        }
        if self.port == 0 {
            return Err(ValidationError::InvalidPort);
        }
        if self.username.is_empty() {
            return Err(ValidationError::EmptyUsername);
        }
        if self.password.is_empty() {
            return Err(ValidationError::EmptyPassword);
        }
        if self.socks_bind.is_empty() {
            return Err(ValidationError::EmptySocksBind);
        }
        if self.http_bind.is_empty() {
            return Err(ValidationError::EmptyHttpBind);
        }
        if self.secondary_dns_server.is_empty() {
            return Err(ValidationError::EmptySecondaryDnsServer);
        }
        if self.auth_type.is_empty() {
            return Err(ValidationError::EmptyAuthType);
        }
        if self.login_domain.is_empty() {
            return Err(ValidationError::EmptyLoginDomain);
        }
        if self.client_data_file.is_empty() {
            return Err(ValidationError::EmptyClientDataFile);
        }
        for (field, value) in [
            ("username", self.username.as_str()),
            ("socks-bind", self.socks_bind.as_str()),
            ("http-bind", self.http_bind.as_str()),
            ("server", self.server.as_str()),
            ("secondary-dns-server", self.secondary_dns_server.as_str()),
            ("auth-type", self.auth_type.as_str()),
            ("login-domain", self.login_domain.as_str()),
            ("client-data-file", self.client_data_file.as_str()),
            ("eip-browser-program", self.eip_browser_program.as_str()),
        ] {
            if has_control_chars(value) {
                return Err(ValidationError::InvalidControlChars(field));
            }
        }
        if self
            .eip_browser_args
            .iter()
            .any(|arg| has_control_chars(arg))
        {
            return Err(ValidationError::InvalidControlChars("eip-browser-args"));
        }
        if self
            .process_proxy_processes
            .iter()
            .any(|proc_name| has_control_chars(proc_name))
        {
            return Err(ValidationError::InvalidControlChars(
                "process-proxy-processes",
            ));
        }
        if !is_valid_host_port(&self.socks_bind) {
            return Err(ValidationError::InvalidSocksBind(self.socks_bind.clone()));
        }
        if !is_valid_host_port(&self.http_bind) {
            return Err(ValidationError::InvalidHttpBind(self.http_bind.clone()));
        }
        if has_parent_dir_traversal(&self.client_data_file) {
            return Err(ValidationError::InvalidClientDataFile);
        }
        Ok(())
    }

    /// Arguments for the `zju-connect` child.
    ///
    /// The password is deliberately **not** here. It travels in a private config
    /// file instead (see [`Self::write_private_config`]), for one reason: the
    /// argv of any process on the machine is world-readable — `/proc/<pid>/cmdline`,
    /// `ps`, WMI `Win32_Process.CommandLine` — so a `-password <secret>` argument
    /// leaks the VPN credential to every local user for as long as the tunnel is
    /// up, and into shell history and process-monitoring agents on top of that.
    pub fn build_args(&self, captcha_path: &str) -> Vec<String> {
        let mut args = vec![
            "-protocol".into(),
            self.protocol.clone(),
            "-server".into(),
            self.server.clone(),
            "-port".into(),
            self.port.to_string(),
            "-username".into(),
            self.username.clone(),
            "-disable-zju-config".into(),
            "-socks-bind".into(),
            self.socks_bind.clone(),
            "-http-bind".into(),
            self.http_bind.clone(),
            "-secondary-dns-server".into(),
            self.secondary_dns_server.clone(),
            "-auth-type".into(),
            self.auth_type.clone(),
            "-login-domain".into(),
            self.login_domain.clone(),
            "-client-data-file".into(),
            self.client_data_file.clone(),
        ];
        // The SCMCC core needs an explicit identity: the gateway treats the
        // browser portal and the native device client differently, and `auto`
        // (the core's default) picks based on what it can see locally, which is
        // not what the user asked for. Say it outright on every launch.
        args.push("-login-mode".into());
        args.push(
            if self.login_mode_device {
                LOGIN_MODE_DEVICE
            } else {
                LOGIN_MODE_BROWSER
            }
            .into(),
        );
        if !captcha_path.is_empty() {
            args.push("-graph-code-file".into());
            args.push(captcha_path.to_string());
        }
        if self.tun_mode {
            args.extend([
                "-tun-mode".into(),
                "-add-route".into(),
                "-dns-hijack".into(),
                "-fake-ip".into(),
            ]);
        }
        if self.debug_dump {
            args.push("-debug-dump".into());
        }
        args
    }

    /// Write the private config file that carries the password, and return the
    /// path to pass as `--config`.
    ///
    /// `zju-connect` reads TOML from `--config` (or the `ZJU_CONNECT_CONFIG`
    /// environment variable) and accepts `password` as a key there; every other
    /// option stays on the command line, where it is not secret. The file is
    /// written through [`crate::backend::fs_util::write_private`], so it is
    /// `0o600` on Unix and carries a user-only DACL on Windows even for a
    /// portable install, and the caller deletes it as soon as the child exits.
    ///
    /// The TOML is built by hand rather than pulled in via a `toml` dependency:
    /// one key with a properly escaped string does not justify the crate, and the
    /// escaping rules are small enough to state and test explicitly. Upstream
    /// rejects unknown keys (`rejectUnknownKeys` in its `init.go`), so this file
    /// must contain `password` and nothing else.
    pub fn write_private_config(&self, path: &std::path::Path) -> std::io::Result<()> {
        let payload = self.private_config_toml();
        crate::backend::fs_util::write_private(path, payload.as_bytes())
    }

    /// The TOML body of [`Self::write_private_config`], exposed for tests.
    pub fn private_config_toml(&self) -> String {
        format!(
            "password = \"{}\"\n",
            escape_toml_basic_string(&self.password)
        )
    }
}

/// Escape a value for a TOML *basic string* (`"..."`).
///
/// Everything TOML requires to be escaped is escaped. A raw newline, carriage
/// return or other C0 control character cannot appear inside a basic string
/// without an escape, so those are passed through as the documented escapes
/// rather than rejected — a password containing one still round-trips.
fn escape_toml_basic_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            ch if (ch as u32) < 0x20 || ch == '\u{7f}' => {
                out.push_str(&format!("\\u{:04X}", ch as u32));
            }
            ch => out.push(ch),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn populated_options() -> LaunchOptions {
        LaunchOptions {
            username: "alice".into(),
            password: "secret".into(),
            ..normalize_launch_options(LaunchOptions::default())
        }
    }

    #[test]
    fn debug_redacts_non_empty_password() {
        let opts = populated_options();
        let rendered = format!("{opts:?}");
        assert!(rendered.contains("[REDACTED]"));
        assert!(!rendered.contains("secret"));

        let mut empty_pw = populated_options();
        empty_pw.password.clear();
        let rendered_empty = format!("{empty_pw:?}");
        assert!(!rendered_empty.contains("[REDACTED]"));
        assert!(rendered_empty.contains("password: \"\""));
    }

    #[test]
    fn normalize_launch_options_defaults() {
        let normalized = normalize_launch_options(LaunchOptions::default());
        assert_eq!(normalized.protocol, DEFAULT_PROTOCOL);
        assert_eq!(normalized.server, DEFAULT_SERVER);
        assert_eq!(normalized.port, DEFAULT_PORT);
        assert_eq!(normalized.socks_bind, DEFAULT_SOCKS_BIND);
        assert_eq!(normalized.http_bind, DEFAULT_HTTP_BIND);
        assert_eq!(
            normalized.secondary_dns_server,
            DEFAULT_SECONDARY_DNS_SERVER
        );
        assert_eq!(normalized.auth_type, DEFAULT_AUTH_TYPE);
        assert_eq!(normalized.login_domain, DEFAULT_LOGIN_DOMAIN);
        assert_eq!(normalized.client_data_file, DEFAULT_CLIENT_DATA_FILE);
        assert!(!normalized.tun_mode);
        assert!(!normalized.debug_dump);
        assert!(!normalized.eip_auto_open);
        assert_eq!(normalized.eip_browser_program, "");
        assert!(normalized.eip_browser_args.is_empty());
    }

    #[test]
    fn normalize_launch_options_eip_browser_fields() {
        let raw = LaunchOptions {
            eip_browser_program: "  /usr/bin/firefox  ".into(),
            eip_browser_args: vec![
                "--new-window".into(),
                "  ".into(),
                " --kiosk ".into(),
                String::new(),
            ],
            ..LaunchOptions::default()
        };
        let normalized = normalize_launch_options(raw);
        assert_eq!(normalized.eip_browser_program, "/usr/bin/firefox");
        assert_eq!(normalized.eip_browser_args, vec!["--new-window", "--kiosk"]);
    }

    #[test]
    fn launch_options_validate() {
        let mut opts = populated_options();
        assert!(opts.validate().is_ok());

        opts.protocol = "ipsec".into();
        assert_eq!(
            opts.validate(),
            Err(ValidationError::UnsupportedProtocol("ipsec".into()))
        );

        let mut opts = populated_options();
        opts.username.clear();
        assert_eq!(opts.validate(), Err(ValidationError::EmptyUsername));

        let mut opts = populated_options();
        opts.password.clear();
        assert_eq!(opts.validate(), Err(ValidationError::EmptyPassword));

        let mut opts = populated_options();
        opts.port = 0;
        assert_eq!(opts.validate(), Err(ValidationError::InvalidPort));

        let mut opts = populated_options();
        opts.socks_bind.clear();
        assert_eq!(opts.validate(), Err(ValidationError::EmptySocksBind));

        let mut opts = populated_options();
        opts.http_bind.clear();
        assert_eq!(opts.validate(), Err(ValidationError::EmptyHttpBind));
    }

    #[test]
    fn launch_options_validate_rejects_control_chars() {
        let mut opts = populated_options();
        opts.username = "alice\nbob".into();
        assert_eq!(
            opts.validate(),
            Err(ValidationError::InvalidControlChars("username"))
        );

        let mut opts = populated_options();
        opts.server = "vpn\0.example.com".into();
        assert_eq!(
            opts.validate(),
            Err(ValidationError::InvalidControlChars("server"))
        );

        let mut opts = populated_options();
        opts.eip_browser_args = vec!["--flag\r".into()];
        assert_eq!(
            opts.validate(),
            Err(ValidationError::InvalidControlChars("eip-browser-args"))
        );

        let mut opts = populated_options();
        opts.process_proxy_processes = vec!["app\x00.exe".into()];
        assert_eq!(
            opts.validate(),
            Err(ValidationError::InvalidControlChars(
                "process-proxy-processes"
            ))
        );
    }

    #[test]
    fn launch_options_validate_checks_bind_addresses_and_traversal() {
        let mut opts = populated_options();
        opts.socks_bind = "[::1]:1080".into();
        opts.http_bind = "0.0.0.0:8888".into();
        assert!(opts.validate().is_ok());

        for bad in [
            "127.0.0.1",
            "127.0.0.1:0",
            "127.0.0.1:70000",
            ":1080",
            "[::1]",
        ] {
            let mut opts = populated_options();
            opts.socks_bind = bad.into();
            assert_eq!(
                opts.validate(),
                Err(ValidationError::InvalidSocksBind(bad.into()))
            );
        }

        let mut opts = populated_options();
        opts.http_bind = "not_a_bind".into();
        assert_eq!(
            opts.validate(),
            Err(ValidationError::InvalidHttpBind("not_a_bind".into()))
        );

        for bad_path in ["../escape.json", "sub/../../escape.json", r"..\escape.json"] {
            let mut opts = populated_options();
            opts.client_data_file = bad_path.into();
            assert_eq!(opts.validate(), Err(ValidationError::InvalidClientDataFile));
        }

        // Absolute paths are rejected outright: `proxy::manager` resolves the
        // stored relative name against the app dir, so an absolute value can
        // only have come from a tampered settings file or request body.
        for bad_path in ["/etc/passwd", r"\\server\share\x.json"] {
            let mut opts = populated_options();
            opts.client_data_file = bad_path.into();
            assert_eq!(opts.validate(), Err(ValidationError::InvalidClientDataFile));
        }

        // The *relative* form the UI and settings store actually use must pass,
        // including a nested one: `proxy::manager` validates before it joins the
        // app dir, so rejecting a legitimate relative name here would break
        // every start.
        for good_path in ["client_data.json", "nested/client_data.json"] {
            let mut opts = populated_options();
            opts.client_data_file = good_path.into();
            assert!(opts.validate().is_ok(), "{good_path} must be accepted");
        }
    }

    #[test]
    fn build_args() {
        let opts = LaunchOptions {
            username: "alice".into(),
            password: "p@ss".into(),
            tun_mode: true,
            debug_dump: true,
            ..normalize_launch_options(LaunchOptions::default())
        };
        let args = opts.build_args("/tmp/captcha.png");

        let head = vec![
            "-protocol",
            "atrust",
            "-server",
            "sslvpn.scmcc.com.cn",
            "-port",
            "443",
            "-username",
            "alice",
            "-disable-zju-config",
            "-socks-bind",
            "127.0.0.1:1080",
            "-http-bind",
            "127.0.0.1:8888",
            "-secondary-dns-server",
            "223.5.5.5",
            "-auth-type",
            "auth/psw",
            "-login-domain",
            "AD",
            "-client-data-file",
            "client_data.json",
            "-login-mode",
            "browser",
            "-graph-code-file",
            "/tmp/captcha.png",
            "-tun-mode",
            "-add-route",
            "-dns-hijack",
            "-fake-ip",
            "-debug-dump",
        ];
        assert_eq!(args, head);
    }

    #[test]
    fn build_args_without_tun_debug() {
        let opts = LaunchOptions {
            username: "alice".into(),
            password: "p@ss".into(),
            ..normalize_launch_options(LaunchOptions::default())
        };
        let args = opts.build_args("");
        assert!(!args.iter().any(|a| a == "-tun-mode"));
        assert!(!args.iter().any(|a| a == "-debug-dump"));
        assert!(!args.iter().any(|a| a == "-graph-code-file"));
        assert_eq!(args.first().map(String::as_str), Some("-protocol"));
    }

    /// The login mode is always stated explicitly, never left to the core's
    /// `auto` heuristic: the gateway treats the browser portal and the native
    /// device client as different identities.
    #[test]
    fn build_args_states_the_login_mode_explicitly() {
        let browser = normalize_launch_options(LaunchOptions::default());
        let args = browser.build_args("");
        let mode_at = args
            .iter()
            .position(|a| a == "-login-mode")
            .expect("-login-mode must always be present");
        assert_eq!(args.get(mode_at + 1).map(String::as_str), Some("browser"));

        let device = LaunchOptions {
            login_mode_device: true,
            ..normalize_launch_options(LaunchOptions::default())
        };
        let args = device.build_args("");
        let mode_at = args
            .iter()
            .position(|a| a == "-login-mode")
            .expect("-login-mode must always be present");
        assert_eq!(args.get(mode_at + 1).map(String::as_str), Some("device"));
        // Exactly one occurrence, so a stale value cannot sneak in behind it.
        assert_eq!(args.iter().filter(|a| *a == "-login-mode").count(), 1);
    }

    #[test]
    fn login_mode_device_is_off_by_default() {
        assert!(!LaunchOptions::default().login_mode_device);
        let normalized = normalize_launch_options(LaunchOptions::default());
        assert!(!normalized.login_mode_device);
    }

    /// The UI's checkbox binds to `settings.loginModeDevice`, and `POST
    /// /api/settings` deserializes the same object. If the serde rename ever
    /// drifts, the checkbox would silently stop persisting, so pin the wire
    /// names here rather than trusting the derive.
    #[test]
    fn login_mode_device_round_trips_under_the_ui_key() {
        let device = LaunchOptions {
            login_mode_device: true,
            ..populated_options()
        };
        let json = serde_json::to_value(&device).expect("serialize");
        assert_eq!(
            json.get("loginModeDevice").and_then(|v| v.as_bool()),
            Some(true),
            "serialized settings must expose loginModeDevice: {json}"
        );
        let back: LaunchOptions = serde_json::from_value(json).expect("deserialize");
        assert!(back.login_mode_device);

        // An older settings file has no such key at all; it must load as the
        // browser default instead of failing or defaulting to device.
        let legacy: LaunchOptions = serde_json::from_str("{\"username\":\"alice\"}")
            .expect("a settings file without loginModeDevice must still load");
        assert!(!legacy.login_mode_device);
    }

    #[test]
    fn build_args_never_carries_the_password() {
        // The whole point of the private config file: `ps` and
        // `/proc/<pid>/cmdline` must not reveal the credential.
        let opts = populated_options();
        let args = opts.build_args("gui_captcha.png");
        assert!(
            !args.iter().any(|arg| arg == "secret"),
            "the password leaked into argv: {args:?}"
        );
        assert!(
            !args.iter().any(|arg| arg == "-password"),
            "the -password flag must never be emitted: {args:?}"
        );
        // Everything that is not secret still goes on the command line.
        assert!(args.iter().any(|arg| arg == "-username"));
        assert!(args.iter().any(|arg| arg == "alice"));
    }

    #[test]
    fn private_config_toml_is_just_the_password() {
        let opts = populated_options();
        assert_eq!(opts.private_config_toml(), "password = \"secret\"\n");
    }

    #[test]
    fn private_config_toml_escapes_special_characters() {
        let mut opts = populated_options();
        opts.password = "a\"b\\c\nd\te".into();
        assert_eq!(
            opts.private_config_toml(),
            "password = \"a\\\"b\\\\c\\nd\\te\"\n"
        );
    }

    #[test]
    fn private_config_toml_escapes_control_characters() {
        let mut opts = populated_options();
        opts.password = "\u{7}\u{7f}".into();
        assert_eq!(
            opts.private_config_toml(),
            "password = \"\\u0007\\u007F\"\n"
        );
    }

    #[test]
    fn write_private_config_produces_a_private_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("gui_child.toml");
        populated_options().write_private_config(&path).unwrap();
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "password = \"secret\"\n"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "the child config must not be world-readable");
        }
    }
}
