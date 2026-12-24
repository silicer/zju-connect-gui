use crate::backend::fs_util::{read_private_for_user, write_private_for_user};
use crate::backend::launch_options::{
    default_process_proxy_processes, normalize_launch_options, LaunchOptions, DEFAULT_AUTH_TYPE,
    DEFAULT_CLIENT_DATA_FILE, DEFAULT_CLOSE_TO_TRAY, DEFAULT_EIP_AUTO_OPEN, DEFAULT_LOGIN_DOMAIN,
    DEFAULT_LOGIN_MODE_DEVICE, DEFAULT_PORT, DEFAULT_PROTOCOL, DEFAULT_SECONDARY_DNS_SERVER,
    DEFAULT_SERVER,
};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use thiserror::Error;

const SETTINGS_FILE_NAME: &str = "gui_settings.json";
const MAX_SETTINGS_FILE_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Error)]
pub enum SettingsError {
    #[error("failed to read settings: {0}")]
    Read(io::Error),
    #[error("failed to parse settings: {0}")]
    Parse(serde_json::Error),
    #[error("failed to write settings: {0}")]
    Write(io::Error),
    #[error("failed to marshal settings: {0}")]
    Marshal(serde_json::Error),
}

#[derive(Debug)]
pub struct UserSettingsStore {
    path: PathBuf,
    legacy_path: Option<PathBuf>,
    lock: Mutex<()>,
}

pub fn default_launch_options() -> LaunchOptions {
    let mut defaults = normalize_launch_options(LaunchOptions::default());
    defaults.protocol = DEFAULT_PROTOCOL.into();
    defaults.server = DEFAULT_SERVER.into();
    defaults.port = DEFAULT_PORT;
    defaults.secondary_dns_server = DEFAULT_SECONDARY_DNS_SERVER.into();
    defaults.auth_type = DEFAULT_AUTH_TYPE.into();
    defaults.login_domain = DEFAULT_LOGIN_DOMAIN.into();
    defaults.client_data_file = DEFAULT_CLIENT_DATA_FILE.into();
    defaults.eip_auto_open = DEFAULT_EIP_AUTO_OPEN;
    defaults.close_to_tray = DEFAULT_CLOSE_TO_TRAY;
    defaults.login_mode_device = DEFAULT_LOGIN_MODE_DEVICE;
    defaults.tun_mode = true;
    defaults.process_proxy_processes = default_process_proxy_processes();
    defaults
}

impl UserSettingsStore {
    pub fn new(app_dir: impl AsRef<Path>) -> Self {
        Self {
            path: app_dir.as_ref().join(SETTINGS_FILE_NAME),
            legacy_path: None,
            lock: Mutex::new(()),
        }
    }

    /// Store settings in `data_dir` while transparently falling back to
    /// `legacy_dir/gui_settings.json` on first load for in-place upgrades.
    pub fn with_legacy_dir(data_dir: impl AsRef<Path>, legacy_dir: impl AsRef<Path>) -> Self {
        let path = data_dir.as_ref().join(SETTINGS_FILE_NAME);
        let legacy = legacy_dir.as_ref().join(SETTINGS_FILE_NAME);
        let legacy_path = (legacy != path).then_some(legacy);
        Self {
            path,
            legacy_path,
            lock: Mutex::new(()),
        }
    }

    pub fn load(&self) -> Result<LaunchOptions, SettingsError> {
        let _guard = self.lock.lock().expect("settings mutex poisoned");
        let mut loaded_from_legacy = false;
        let data = match read_private_for_user(&self.path, MAX_SETTINGS_FILE_BYTES) {
            Ok(d) => d,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                if let Some(ref legacy) = self.legacy_path {
                    match read_private_for_user(legacy, MAX_SETTINGS_FILE_BYTES) {
                        Ok(d) => {
                            loaded_from_legacy = true;
                            d
                        }
                        Err(e) if e.kind() == io::ErrorKind::NotFound => {
                            return Ok(default_launch_options())
                        }
                        Err(e) => return Err(SettingsError::Read(e)),
                    }
                } else {
                    return Ok(default_launch_options());
                }
            }
            Err(err) => return Err(SettingsError::Read(err)),
        };

        let raw: serde_json::Value = serde_json::from_slice(&data).map_err(SettingsError::Parse)?;
        let has_eip_auto_open = raw
            .as_object()
            .map(|map| map.contains_key("eipAutoOpen"))
            .unwrap_or(false);
        let has_close_to_tray = raw
            .as_object()
            .map(|map| map.contains_key("closeToTray"))
            .unwrap_or(false);
        let has_process_proxy_processes = raw
            .as_object()
            .map(|map| map.contains_key("proxybridgeProcesses"))
            .unwrap_or(false);

        let mut options: LaunchOptions =
            serde_json::from_value(raw).map_err(SettingsError::Parse)?;

        options = apply_fixed_defaults(normalize_launch_options(options));
        if !has_eip_auto_open {
            options.eip_auto_open = DEFAULT_EIP_AUTO_OPEN;
        }
        if !has_close_to_tray {
            options.close_to_tray = DEFAULT_CLOSE_TO_TRAY;
        }
        if !has_process_proxy_processes {
            options.process_proxy_processes = default_process_proxy_processes();
        }
        if loaded_from_legacy {
            if let Ok(payload) = serde_json::to_vec_pretty(&options) {
                match write_private_for_user(&self.path, &payload) {
                    Ok(()) => self.remove_legacy_file(),
                    Err(err) => log::warn!(
                        "failed to migrate settings to {}: {err}",
                        self.path.display()
                    ),
                }
            }
        }
        Ok(options)
    }

    pub fn save(&self, options: LaunchOptions) -> Result<(), SettingsError> {
        let _guard = self.lock.lock().expect("settings mutex poisoned");
        let prepared = prepare_options(options);
        let payload = serde_json::to_vec_pretty(&prepared).map_err(SettingsError::Marshal)?;
        write_private_for_user(&self.path, &payload).map_err(SettingsError::Write)?;
        self.remove_legacy_file();
        Ok(())
    }

    fn remove_legacy_file(&self) {
        let Some(ref legacy) = self.legacy_path else {
            return;
        };
        if let Err(err) = fs::remove_file(legacy) {
            if err.kind() != io::ErrorKind::NotFound {
                log::warn!(
                    "failed to remove legacy settings file {}: {err}",
                    legacy.display()
                );
            }
        }
    }
}

/// Normalize user-provided options and reapply fixed VPN defaults so callers
/// (settings API, proxy start, persistence) agree on the effective values.
pub fn prepare_options(options: LaunchOptions) -> LaunchOptions {
    apply_fixed_defaults(normalize_launch_options(options))
}

fn apply_fixed_defaults(mut options: LaunchOptions) -> LaunchOptions {
    options.protocol = DEFAULT_PROTOCOL.into();
    options.server = DEFAULT_SERVER.into();
    options.port = DEFAULT_PORT;
    options.secondary_dns_server = DEFAULT_SECONDARY_DNS_SERVER.into();
    options.auth_type = DEFAULT_AUTH_TYPE.into();
    options.login_domain = DEFAULT_LOGIN_DOMAIN.into();
    options.client_data_file = DEFAULT_CLIENT_DATA_FILE.into();
    options
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn default_launch_options_fixed_defaults() {
        let defaults = default_launch_options();
        assert_eq!(defaults.protocol, DEFAULT_PROTOCOL);
        assert_eq!(defaults.server, DEFAULT_SERVER);
        assert_eq!(defaults.port, DEFAULT_PORT);
        assert_eq!(defaults.secondary_dns_server, DEFAULT_SECONDARY_DNS_SERVER);
        assert_eq!(defaults.auth_type, DEFAULT_AUTH_TYPE);
        assert_eq!(defaults.login_domain, DEFAULT_LOGIN_DOMAIN);
        assert_eq!(defaults.client_data_file, DEFAULT_CLIENT_DATA_FILE);
        assert!(defaults.eip_auto_open);
        assert!(defaults.close_to_tray);
        assert!(defaults.tun_mode);
        assert_eq!(
            defaults.process_proxy_processes,
            default_process_proxy_processes()
        );
    }

    #[test]
    fn user_settings_store_load_missing_process_proxy_list_seeds_default() {
        let tmp = tempdir().unwrap();
        let store = UserSettingsStore::new(tmp.path());
        let payload = json!({
            "username": "alice",
            "password": "p",
        });
        fs::write(tmp.path().join(SETTINGS_FILE_NAME), payload.to_string()).unwrap();

        let loaded = store.load().unwrap();
        assert_eq!(
            loaded.process_proxy_processes,
            default_process_proxy_processes()
        );
    }

    #[test]
    fn user_settings_store_load_preserves_explicitly_empty_process_proxy_list() {
        let tmp = tempdir().unwrap();
        let store = UserSettingsStore::new(tmp.path());
        let payload = json!({
            "username": "alice",
            "password": "p",
            "proxybridgeProcesses": [],
        });
        fs::write(tmp.path().join(SETTINGS_FILE_NAME), payload.to_string()).unwrap();

        let loaded = store.load().unwrap();
        assert!(loaded.process_proxy_processes.is_empty());
        assert!(loaded.close_to_tray);
    }

    #[test]
    fn user_settings_store_load_preserves_explicit_close_to_tray_false() {
        let tmp = tempdir().unwrap();
        let store = UserSettingsStore::new(tmp.path());
        let payload = json!({
            "username": "alice",
            "password": "p",
            "closeToTray": false,
        });
        fs::write(tmp.path().join(SETTINGS_FILE_NAME), payload.to_string()).unwrap();

        let loaded = store.load().unwrap();
        assert!(!loaded.close_to_tray);
    }

    #[test]
    fn user_settings_store_keeps_the_legacy_json_keys() {
        // The settings file format did not change when ProxyBridge was replaced:
        // an existing `gui_settings.json` keeps working, and `save` still writes
        // the same keys so an older build can read the file back.
        let tmp = tempdir().unwrap();
        let store = UserSettingsStore::new(tmp.path());
        let payload = json!({
            "username": "alice",
            "password": "p",
            "proxybridgeEnabled": true,
            "proxybridgeProcesses": ["mstsc.exe"],
            "proxybridgePath": "C:/old/ProxyBridgeCore.dll",
        });
        fs::write(tmp.path().join(SETTINGS_FILE_NAME), payload.to_string()).unwrap();

        let loaded = store.load().unwrap();
        assert!(loaded.process_proxy_enabled);
        assert_eq!(
            loaded.process_proxy_processes,
            vec!["mstsc.exe".to_string()]
        );
        // The legacy DLL path is accepted but dropped: it no longer means anything.
        assert!(loaded.process_proxy_legacy_path.is_none());

        store.save(loaded).unwrap();
        let written: serde_json::Value =
            serde_json::from_slice(&fs::read(tmp.path().join(SETTINGS_FILE_NAME)).unwrap())
                .unwrap();
        assert_eq!(written["proxybridgeEnabled"], json!(true));
        assert_eq!(written["proxybridgeProcesses"], json!(["mstsc.exe"]));
        assert!(written.get("proxybridgePath").is_none());
    }

    #[test]
    fn user_settings_store_load_forces_fixed_port() {
        let tmp = tempdir().unwrap();
        let store = UserSettingsStore::new(tmp.path());
        let payload = json!({
            "protocol": "easyconnect",
            "server": "example.com",
            "port": 12345,
            "username": "alice",
            "password": "p",
            "socksBind": "127.0.0.1:1081",
            "httpBind": "127.0.0.1:8889",
            "secondaryDnsServer": "8.8.8.8",
            "authType": "auth/foo",
            "loginDomain": "AD2",
            "clientDataFile": "other.json",
            "tunMode": false,
        });
        fs::write(tmp.path().join(SETTINGS_FILE_NAME), payload.to_string()).unwrap();

        let loaded = store.load().unwrap();
        assert_eq!(loaded.protocol, DEFAULT_PROTOCOL);
        assert_eq!(loaded.server, DEFAULT_SERVER);
        assert_eq!(loaded.port, DEFAULT_PORT);
        assert_eq!(loaded.secondary_dns_server, DEFAULT_SECONDARY_DNS_SERVER);
        assert_eq!(loaded.auth_type, DEFAULT_AUTH_TYPE);
        assert_eq!(loaded.login_domain, DEFAULT_LOGIN_DOMAIN);
        assert_eq!(loaded.client_data_file, DEFAULT_CLIENT_DATA_FILE);
        assert_eq!(loaded.username, "alice");
        assert_eq!(loaded.socks_bind, "127.0.0.1:1081");
        assert_eq!(loaded.http_bind, "127.0.0.1:8889");
        assert!(!loaded.tun_mode);
    }

    #[test]
    fn user_settings_store_load_preserves_eip_browser_settings() {
        let tmp = tempdir().unwrap();
        let store = UserSettingsStore::new(tmp.path());
        let payload = json!({
            "username": "alice",
            "password": "p",
            "eipBrowserProgram": "/usr/bin/chromium",
            "eipBrowserArgs": ["--new-window", "--kiosk"],
            "eipAutoOpen": false,
        });
        fs::write(tmp.path().join(SETTINGS_FILE_NAME), payload.to_string()).unwrap();

        let loaded = store.load().unwrap();
        assert_eq!(loaded.eip_browser_program, "/usr/bin/chromium");
        assert_eq!(loaded.eip_browser_args, vec!["--new-window", "--kiosk"]);
        assert!(!loaded.eip_auto_open);
    }

    #[test]
    fn user_settings_store_load_missing_eip_auto_open_defaults_enabled() {
        let tmp = tempdir().unwrap();
        let store = UserSettingsStore::new(tmp.path());
        let payload = json!({
            "username": "alice",
            "password": "p",
        });
        fs::write(tmp.path().join(SETTINGS_FILE_NAME), payload.to_string()).unwrap();

        let loaded = store.load().unwrap();
        assert!(loaded.eip_auto_open);
    }

    #[test]
    fn user_settings_store_save_roundtrip_reapplies_fixed_defaults() {
        let tmp = tempdir().unwrap();
        let store = UserSettingsStore::new(tmp.path());

        let mut wild = LaunchOptions {
            username: "alice".into(),
            password: "p".into(),
            ..LaunchOptions::default()
        };
        wild.protocol = "ipsec".into();
        wild.server = "evil.example.com".into();
        wild.port = 31337;

        store.save(wild).unwrap();
        let loaded = store.load().unwrap();
        assert_eq!(loaded.protocol, DEFAULT_PROTOCOL);
        assert_eq!(loaded.server, DEFAULT_SERVER);
        assert_eq!(loaded.port, DEFAULT_PORT);
        assert_eq!(loaded.username, "alice");
    }
}
