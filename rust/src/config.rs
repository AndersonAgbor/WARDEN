//! Configuration: TOML file with serde defaults.
//!
//! Mirrors `warden/config.py` so the two implementations read the same file.
//! SRS refs: FR-CF-01..FR-CF-11, Appendix C.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AgentCfg {
    pub launch_at_login: bool,
    pub log_level: String,
    pub dry_run: bool,
}

impl Default for AgentCfg {
    fn default() -> Self {
        Self {
            launch_at_login: false,
            log_level: "info".into(),
            dry_run: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct EndpointCfg {
    pub base_url: String,
    pub token: String,
    pub signing_secret: String,
    pub verify_signature: bool,
    pub request_timeout_ms: u64,
    pub max_attempts: u32,
    pub rate_limit_per_minute: u32,
}

impl Default for EndpointCfg {
    fn default() -> Self {
        Self {
            base_url: "http://127.0.0.1:8787/v1".into(),
            token: String::new(),
            signing_secret: String::new(),
            verify_signature: true,
            request_timeout_ms: 8000,
            max_attempts: 4,
            rate_limit_per_minute: 60,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ClipboardCfg {
    pub enabled: bool,
    pub poll_interval_ms: u64,
    pub attribution_window_ms: u64,
    pub max_content_bytes: usize,
    pub excluded_apps: Vec<String>,
}

impl Default for ClipboardCfg {
    fn default() -> Self {
        Self {
            enabled: true,
            poll_interval_ms: 400,
            attribution_window_ms: 1500,
            max_content_bytes: 1_048_576,
            excluded_apps: vec![
                "1Password".into(),
                "Bitwarden".into(),
                "KeePassXC".into(),
                "Terminal".into(),
                "iTerm2".into(),
            ],
        }
    }
}

/// Network metadata channel (SRS §4.3).
///
/// Off by default, and **metadata-only**: TLS hides the path and query, so this
/// channel can only ever report a host (§PC-07). Noisy by nature.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct NetworkCfg {
    pub enabled: bool,
    pub poll_interval_ms: u64,
    pub exclude_processes: Vec<String>,
    pub exclude_hosts: Vec<String>,
    /// Documented but NOT implemented — see SRS FR-NW-02 and the README.
    pub tls_interception: bool,
}

impl Default for NetworkCfg {
    fn default() -> Self {
        Self {
            enabled: false,
            poll_interval_ms: 5000,
            exclude_processes: vec![
                "warden".into(),
                "python3".into(),
                "lsof".into(),
                "mDNSResponder".into(),
            ],
            exclude_hosts: vec!["localhost".into(), "127.0.0.1".into(), "::1".into()],
            tls_interception: false,
        }
    }
}

/// Native desktop application channel (SRS §4.4).
///
/// Off by default and **allowlist-only** (FR-NA-03/06). Never captures
/// keystrokes (FR-NA-05) — it reads the current value of one focused element.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct NativeCfg {
    pub enabled: bool,
    pub poll_interval_ms: u64,
    pub allowlist: Vec<String>,
}

impl Default for NativeCfg {
    fn default() -> Self {
        Self {
            enabled: false,
            poll_interval_ms: 1000,
            allowlist: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ChannelsCfg {
    pub clipboard: ClipboardCfg,
    pub browser: ToggleCfg,
    pub network: NetworkCfg,
    pub native: NativeCfg,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ToggleCfg {
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PresentationCfg {
    /// auto | dialog | notification | console | none
    pub popup_style: String,
    pub quiet_mode: bool,
    /// all | suspicious | malicious | none
    pub threshold: String,
    pub sound: bool,
}

impl Default for PresentationCfg {
    fn default() -> Self {
        Self {
            popup_style: "auto".into(),
            quiet_mode: true,
            threshold: "suspicious".into(),
            sound: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct PrivacyCfg {
    pub redact_sensitive_params: bool,
    pub strip_tracking_params: bool,
    pub store_full_urls_locally: bool,
    pub extra_sensitive_params: Vec<String>,
    pub extra_tracking_params: Vec<String>,
}

impl Default for PrivacyCfg {
    fn default() -> Self {
        Self {
            redact_sensitive_params: true,
            strip_tracking_params: true,
            store_full_urls_locally: false,
            extra_sensitive_params: Vec::new(),
            extra_tracking_params: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct StorageCfg {
    pub retention_days: i64,
    pub max_entries: i64,
    pub audit_hash_chain: bool,
}

impl Default for StorageCfg {
    fn default() -> Self {
        Self {
            retention_days: 30,
            max_entries: 50_000,
            audit_hash_chain: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DedupCfg {
    pub window_seconds: f64,
}

impl Default for DedupCfg {
    fn default() -> Self {
        Self {
            window_seconds: 30.0,
        }
    }
}

/// Enforcement: what the agent asks the browser to BLOCK (SRS C-06 opt-in).
///
/// Scope limit, stated plainly: this can only block **in the browser**, via
/// `declarativeNetRequest` in the extension. MV3 removed `webRequestBlocking`.
/// Nothing here can block a native app or another browser — that needs DNS
/// filtering or a local proxy, which requires elevated privileges.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct EnforcementCfg {
    /// Master switch. OFF by default: the agent must not modify the user's
    /// data path unless they explicitly opt in.
    pub enabled: bool,
    /// "block" removes the page; "warn" only alerts.
    pub action: String,
    /// Verdict names or analyzer categories to block.
    pub block_categories: Vec<String>,
    /// Also raise a popup when a site is blocked.
    pub popup_on_block: bool,
    /// Domains the user always wants blocked, regardless of any verdict.
    pub custom_blocklist: Vec<String>,
    /// Keep DNS-over-HTTPS provider hostnames in the block list.
    ///
    /// A DoH client must resolve its own provider before it can use it, so
    /// sinking those hostnames closes the DoH bypass with no root and no packet
    /// interception. See `crate::doh` for the mechanism and the tradeoff.
    pub sink_doh_providers: bool,
}

impl Default for EnforcementCfg {
    fn default() -> Self {
        Self {
            enabled: false,
            action: "block".into(),
            block_categories: vec!["adult".into()],
            popup_on_block: true,
            custom_blocklist: Vec::new(),
            sink_doh_providers: false,
        }
    }
}

/// Intercepting forward proxy (see `crate::proxy`).
///
/// Blocks by **destination name** before any traffic flows. No TLS interception:
/// HTTPS is refused at the `CONNECT` line, so nothing is decrypted and pinned
/// apps keep working. Off by default — a proxy is opt-in per client.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ProxyCfg {
    pub enabled: bool,
    /// Loopback port. The listener never binds a public interface.
    pub port: u16,
    /// Ask the endpoint about an unseen host. Off => allow everything not
    /// already in the block list.
    pub analyze_on_first_sight: bool,
    pub analysis_timeout_ms: u64,
    pub max_connections: usize,
}

impl Default for ProxyCfg {
    fn default() -> Self {
        Self {
            enabled: false,
            port: 8899,
            analyze_on_first_sight: true,
            analysis_timeout_ms: 500,
            max_connections: 200,
        }
    }
}

/// Local DNS resolver (`crate::dns`).
///
/// Adds what the hosts file cannot express — **wildcard subdomain blocking** —
/// and logs every query so you can see what is leaving the machine. Bypassed by
/// DNS-over-HTTPS, exactly like the hosts file.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DnsCfg {
    pub enabled: bool,
    /// 53 needs root; use a high port to try it without sudo.
    pub port: u16,
    pub upstream: String,
    /// One blocklist entry covers every subdomain of it.
    pub wildcard_subdomains: bool,
    pub log_queries: bool,
}

impl Default for DnsCfg {
    fn default() -> Self {
        Self {
            enabled: false,
            port: 53,
            upstream: "1.1.1.1:53".into(),
            wildcard_subdomains: true,
            log_queries: true,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub agent: AgentCfg,
    pub endpoint: EndpointCfg,
    pub channels: ChannelsCfg,
    pub presentation: PresentationCfg,
    pub privacy: PrivacyCfg,
    pub storage: StorageCfg,
    pub dedup: DedupCfg,
    pub enforcement: EnforcementCfg,
    pub proxy: ProxyCfg,
    pub dns: DnsCfg,
}

/// Per-user config directory (FR-LC-01: no elevation required).
pub fn config_dir() -> PathBuf {
    // Test/CI override. Without this, tests write into the real user profile.
    if let Some(dir) = std::env::var_os("WARDEN_CONFIG_DIR") {
        return PathBuf::from(dir);
    }
    if cfg!(target_os = "windows") {
        let base = std::env::var("APPDATA").unwrap_or_else(|_| {
            let home = std::env::var("USERPROFILE").unwrap_or_default();
            format!("{home}\\AppData\\Roaming")
        });
        PathBuf::from(base).join("Warden")
    } else if cfg!(target_os = "macos") {
        home().join("Library/Application Support/Warden")
    } else {
        std::env::var("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|_| home().join(".config"))
            .join("warden")
    }
}

/// Per-user data directory (store, spool).
pub fn data_dir() -> PathBuf {
    // Test/CI override. Without this, tests write into the real user profile —
    // which is exactly what happened during development and polluted the live
    // spool. Anything that persists state must honour this.
    if let Some(dir) = std::env::var_os("WARDEN_DATA_DIR") {
        return PathBuf::from(dir);
    }
    if cfg!(target_os = "windows") {
        let base = std::env::var("LOCALAPPDATA").unwrap_or_else(|_| {
            let home = std::env::var("USERPROFILE").unwrap_or_default();
            format!("{home}\\AppData\\Local")
        });
        PathBuf::from(base).join("Warden")
    } else if cfg!(target_os = "macos") {
        home().join("Library/Application Support/Warden")
    } else {
        std::env::var("XDG_DATA_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|_| home().join(".local/share"))
            .join("warden")
    }
}

fn home() -> PathBuf {
    std::env::var("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("."))
}

pub fn default_config_path() -> PathBuf {
    config_dir().join("config.toml")
}

pub const DEFAULT_TOML: &str = r#"# WARDEN agent configuration (Rust core)
# Reference: SRS-WARDEN-001 Appendix C

[agent]
launch_at_login = false
log_level = "info"           # trace | debug | info | warn | error
dry_run = false              # capture and log, never transmit

[endpoint]
base_url = "http://127.0.0.1:8787/v1"
token = ""                   # bearer token; empty for local dev
signing_secret = ""          # must match the endpoint's signing secret
verify_signature = true
request_timeout_ms = 8000
max_attempts = 4
rate_limit_per_minute = 60

[channels.clipboard]
enabled = true
poll_interval_ms = 400
attribution_window_ms = 1500
max_content_bytes = 1048576
# Never observe URLs copied from these applications.
excluded_apps = ["1Password", "Bitwarden", "KeePassXC", "Terminal", "iTerm2"]

[channels.browser]
enabled = true

# Network metadata channel (SRS 4.3). Off by default: it is noisy, and TLS
# means it can only ever report a HOST, never a full URL.
[channels.network]
enabled = false
poll_interval_ms = 5000
exclude_processes = ["warden", "python3", "lsof", "mDNSResponder"]
exclude_hosts = ["localhost", "127.0.0.1", "::1"]
# Documented, NOT implemented: requires installing a local root CA and MITMs
# this machine's TLS. See SRS FR-NW-02..FR-NW-05.
tls_interception = false

# Native desktop applications (SRS 4.4). Off by default, allowlist-only, and
# it never captures keystrokes. macOS requires Accessibility permission.
[channels.native]
enabled = false
poll_interval_ms = 1000
allowlist = []               # e.g. ["Microsoft Outlook", "Mail"]

[presentation]
popup_style = "auto"         # auto | dialog | notification | console | none
quiet_mode = true            # benign verdicts do not pop up
threshold = "suspicious"     # all | suspicious | malicious | none
sound = true

[privacy]
redact_sensitive_params = true
strip_tracking_params = true
store_full_urls_locally = false
extra_sensitive_params = []
extra_tracking_params = []

[storage]
retention_days = 30
max_entries = 50000
audit_hash_chain = true

[dedup]
window_seconds = 30

# Enforcement — what the browser is asked to BLOCK.
#
# SCOPE: this only blocks inside Chrome/Edge/Brave, via declarativeNetRequest in
# the extension. MV3 removed webRequestBlocking, so that is the only blocking
# mechanism a normal extension has. Nothing here can block a native app or a
# different browser. Off by default.
# Intercepting forward proxy. Blocks by destination name before any traffic
# flows. HTTPS is refused at CONNECT -- nothing is decrypted, no root CA is
# installed, and certificate-pinned apps keep working. Point your system proxy
# (or a browser) at 127.0.0.1:<port> to use it.
[proxy]
enabled = false
port = 8899
analyze_on_first_sight = true   # ask the endpoint about unseen hosts
analysis_timeout_ms = 500
max_connections = 200

# Local DNS resolver. Gives WILDCARD blocking (one entry covers every subdomain)
# and logs every query, which is the only way to see what you are NOT blocking.
# Bypassed by DNS-over-HTTPS, same as the hosts file.
[dns]
enabled = false
port = 53                       # 53 needs root; 5353 works unprivileged for testing
upstream = "1.1.1.1:53"         # used for everything not blocked
wildcard_subdomains = true
log_queries = true

[enforcement]
enabled = false
action = "block"                 # block | warn
block_categories = ["adult"]
# Keep the well-known DNS-over-HTTPS provider hostnames in the block list. A DoH
# client must resolve its own provider through the system resolver first, so
# sinking them closes the DoH bypass with no root and no packet interception.
# Note: this deliberately trades DNS privacy for local filtering.
sink_doh_providers = false     # any verdict name or analyzer category
popup_on_block = true
custom_blocklist = []            # domains you always want blocked
"#;

impl Config {
    /// Load config, writing a default file if none exists (FR-CF-01).
    pub fn load(path: Option<&Path>) -> Result<Config, String> {
        let p = path.map(PathBuf::from).unwrap_or_else(default_config_path);
        if !p.exists() {
            if let Some(parent) = p.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            // A read-only config dir is not fatal: fall back to defaults.
            if std::fs::write(&p, DEFAULT_TOML).is_err() {
                return Ok(Config::default());
            }
        }
        let text = std::fs::read_to_string(&p)
            .map_err(|e| format!("cannot read config {}: {e}", p.display()))?;
        toml::from_str(&text).map_err(|e| format!("cannot parse config {}: {e}", p.display()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_sane() {
        let c = Config::default();
        assert!(c.channels.clipboard.enabled);
        assert!(c.presentation.quiet_mode);
        assert_eq!(c.presentation.threshold, "suspicious");
        assert!(c.endpoint.verify_signature);
        assert!(!c.privacy.store_full_urls_locally);
    }

    #[test]
    fn parses_partial_toml_with_defaults() {
        let c: Config = toml::from_str("[endpoint]\nbase_url = \"http://x/v1\"\n").unwrap();
        assert_eq!(c.endpoint.base_url, "http://x/v1");
        // untouched sections keep defaults
        assert_eq!(c.storage.retention_days, 30);
        assert!(c.channels.clipboard.enabled);
    }

    #[test]
    fn default_toml_is_valid() {
        let c: Config = toml::from_str(DEFAULT_TOML).expect("shipped default must parse");
        assert_eq!(c.presentation.popup_style, "auto");
    }
}
