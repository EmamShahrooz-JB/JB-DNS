//! Typed application configuration for JB-DNS.
//!
//! * Secrets (API keys, tokens) are **never** stored here — they come from
//!   the environment / `.env` (see `jb-config::secret`).
//! * The config file is user-editable JSON or YAML; every value is validated
//!   on load with precise error messages.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use thiserror::Error;

pub const CONFIG_VERSION: u32 = 1;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("config file not found: {0}")]
    NotFound(PathBuf),
    #[error("cannot read config {path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("cannot parse config {path}: {source}")]
    Parse {
        path: PathBuf,
        source: Box<dyn std::error::Error + Send + Sync>,
    },
    #[error("invalid config: {0}")]
    Invalid(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum SelectionMode {
    /// Always use the manually pinned resolver (if any), else the highest priority.
    Manual,
    /// Continuously pick the healthiest/lowest-latency resolver.
    Adaptive,
    /// Query the top-N candidates concurrently; first valid answer wins.
    Racing,
}

impl Default for SelectionMode {
    fn default() -> Self {
        Self::Adaptive
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum QueryLogMode {
    /// No query logging.
    Off,
    /// Store full domain names locally.
    Plain,
    /// Store HMAC-SHA256 (local secret) truncated digests — no raw domains.
    Hashed,
}

impl Default for QueryLogMode {
    fn default() -> Self {
        Self::Off
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct CacheConfig {
    /// Default TTL cap (seconds) applied when a record's TTL is larger.
    pub max_ttl_secs: u32,
    /// TTL floor (seconds) for positive records.
    pub min_ttl_secs: u32,
    /// RFC 2308 negative-cache TTL when SOA minimum is absent.
    pub negative_ttl_secs: u32,
    /// Hard capacity; oldest entries evicted first.
    pub max_entries: usize,
    /// Prefetch entries before expiry when hit repeatedly.
    pub prefetch: bool,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            max_ttl_secs: 3600,
            min_ttl_secs: 0,
            negative_ttl_secs: 300,
            max_entries: 8192,
            prefetch: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(default)]
pub struct ShieldConfig {
    pub enabled: bool,
    /// Blocklist source URLs or local paths (validated on update).
    pub blocklist_urls: Vec<String>,
    pub block_malware: bool,
    pub block_phishing: bool,
    pub block_trackers: bool,
    pub block_ads: bool,
    /// Family filter profile name ("" = off).
    pub family_profile: String,
    /// Drop answers whose A/AAAA targets are private/loopback (anti DNS-rebinding).
    pub rebinding_protection: bool,
    /// Ask upstreams with the DNSSEC OK bit and validate when possible.
    pub dnssec_validation: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct ResolverConfig {
    pub selection: SelectionMode,
    /// Number of concurrent candidates in Racing mode (2..=5).
    pub racing_candidates: usize,
    /// Per-query timeout in milliseconds.
    pub timeout_ms: u64,
    /// Retries after the first attempt (0..=3).
    pub retries: u8,
    /// Enforce DNSSEC OK bit on all queries.
    pub edns_dnssec_ok: bool,
    /// EDNS payload size advertised to upstreams.
    pub edns_payload_size: u16,
    /// Bootstrap resolver used to resolve DoT/DoH hostnames (ip:port).
    pub bootstrap_resolvers: Vec<String>,
    /// User-defined resolvers keyed by id (directory entries live in data/resolvers).
    pub custom: BTreeMap<String, CustomResolver>,
}

impl Default for ResolverConfig {
    fn default() -> Self {
        Self {
            selection: SelectionMode::Adaptive,
            racing_candidates: 2,
            timeout_ms: 3000,
            retries: 1,
            edns_dnssec_ok: false,
            edns_payload_size: 1232,
            bootstrap_resolvers: vec!["1.1.1.1:53".into(), "8.8.8.8:53".into()],
            custom: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct CustomResolver {
    pub name: String,
    pub ipv4: Vec<String>,
    pub ipv6: Vec<String>,
    pub dot_hostname: Option<String>,
    pub doh_url: Option<String>,
    /// When true the resolver participates in health checks / racing.
    pub enabled: bool,
}

impl Default for CustomResolver {
    fn default() -> Self {
        Self {
            name: String::new(),
            ipv4: Vec::new(),
            ipv6: Vec::new(),
            dot_hostname: None,
            doh_url: None,
            enabled: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct QueryLogConfig {
    pub mode: QueryLogMode,
    /// Retain at most N lines on disk (0 = unlimited, rotation kicks in).
    pub max_entries: u64,
    /// Keep per-record TTL/latency alongside the name.
    pub record_latency: bool,
}

impl Default for QueryLogConfig {
    fn default() -> Self {
        Self {
            mode: QueryLogMode::Off,
            max_entries: 100_000,
            record_latency: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct ApiConfig {
    pub host: String,
    pub port: u16,
    /// Bearer token; empty => generated on first run and persisted 0600.
    pub token: String,
    /// Requests/minute per IP.
    pub rate_limit_per_min: u32,
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            host: "127.0.0.1".into(),
            port: 17890,
            token: String::new(),
            rate_limit_per_min: 600,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct AiConfig {
    /// "openrouter" | "openai_compatible" | "none"
    pub provider: String,
    pub base_url: String,
    pub model: String,
    /// Max characters of log context attached to an AI request.
    pub max_context_chars: usize,
    /// Explicit consent: user data may be sent to the provider.
    pub data_sharing_consent: bool,
}

impl Default for AiConfig {
    fn default() -> Self {
        Self {
            provider: "none".into(),
            base_url: String::new(),
            model: String::new(),
            max_context_chars: 8000,
            data_sharing_consent: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct LicenseConfig {
    /// "development" | "production"
    pub mode: String,
    pub server_url: String,
    /// Offline grace period in days after last successful validation.
    pub grace_days: u32,
}

impl Default for LicenseConfig {
    fn default() -> Self {
        Self {
            mode: "development".into(),
            server_url: "http://127.0.0.1:17891".into(),
            grace_days: 14,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct NetworkConfig {
    /// Restore previous DNS settings on app exit.
    pub restore_on_exit: bool,
    /// Take a snapshot before every apply.
    pub snapshot_before_apply: bool,
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            restore_on_exit: false,
            snapshot_before_apply: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct AppConfig {
    pub version: u32,
    pub cache: CacheConfig,
    pub shield: ShieldConfig,
    pub resolver: ResolverConfig,
    pub query_log: QueryLogConfig,
    pub api: ApiConfig,
    pub ai: AiConfig,
    pub license: LicenseConfig,
    pub network: NetworkConfig,
    /// i18n: "en" | "fa"
    pub language: String,
    /// "dark" | "light" | "system"
    pub theme: String,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            version: CONFIG_VERSION,
            cache: CacheConfig::default(),
            shield: ShieldConfig::default(),
            resolver: ResolverConfig::default(),
            query_log: QueryLogConfig::default(),
            api: ApiConfig::default(),
            ai: AiConfig::default(),
            license: LicenseConfig::default(),
            network: NetworkConfig::default(),
            language: "en".into(),
            theme: "dark".into(),
        }
    }
}

impl AppConfig {
    /// Load from JSON or YAML (chosen by extension). Missing file ⇒ defaults.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let raw = std::fs::read_to_string(path).map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                ConfigError::NotFound(path.to_path_buf())
            } else {
                ConfigError::Io {
                    path: path.to_path_buf(),
                    source: e,
                }
            }
        })?;
        let cfg: AppConfig = if path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| matches!(e, "yml" | "yaml"))
        {
            serde_yaml::from_str(&raw).map_err(|e| ConfigError::Parse {
                path: path.to_path_buf(),
                source: Box::new(e),
            })?
        } else {
            serde_json::from_str(&raw).map_err(|e| ConfigError::Parse {
                path: path.to_path_buf(),
                source: Box::new(e),
            })?
        };
        cfg.validate()?;
        Ok(cfg)
    }

    /// Load or create defaults at `path`.
    pub fn load_or_default(path: &Path) -> Result<Self, ConfigError> {
        match Self::load(path) {
            Ok(c) => Ok(c),
            Err(ConfigError::NotFound(_)) => {
                let cfg = Self::default();
                if let Some(parent) = path.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                cfg.save(path)?;
                Ok(cfg)
            }
            Err(e) => Err(e),
        }
    }

    pub fn save(&self, path: &Path) -> Result<(), ConfigError> {
        self.validate()?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| ConfigError::Io {
                path: parent.to_path_buf(),
                source: e,
            })?;
        }
        let body = if path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| matches!(e, "yml" | "yaml"))
        {
            serde_yaml::to_string(self).expect("config serializes")
        } else {
            serde_json::to_string_pretty(self).expect("config serializes")
        };
        std::fs::write(path, body).map_err(|e| ConfigError::Io {
            path: path.to_path_buf(),
            source: e,
        })
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        let bad = |m: &str| Err(ConfigError::Invalid(m.to_string()));
        if self.version == 0 || self.version > CONFIG_VERSION {
            return bad(&format!("unsupported config version {}", self.version));
        }
        if self.resolver.timeout_ms < 100 || self.resolver.timeout_ms > 60_000 {
            return bad("resolver.timeout_ms must be within 100..=60000");
        }
        if self.resolver.retries > 3 {
            return bad("resolver.retries must be <= 3");
        }
        if !(2..=5).contains(&self.resolver.racing_candidates) {
            return bad("resolver.racing_candidates must be within 2..=5");
        }
        if !(512..=4096).contains(&self.resolver.edns_payload_size) {
            return bad("resolver.edns_payload_size must be within 512..=4096");
        }
        for b in &self.resolver.bootstrap_resolvers {
            if !is_host_port(b) {
                return bad(&format!("invalid bootstrap resolver '{b}', expected ip:port"));
            }
        }
        if !(1..=65535).contains(&self.api.port) {
            return bad("api.port out of range");
        }
        if self.api.rate_limit_per_min == 0 {
            return bad("api.rate_limit_per_min must be > 0");
        }
        if !matches!(self.query_log.mode, QueryLogMode::Off | QueryLogMode::Plain | QueryLogMode::Hashed)
        {
            return bad("query_log.mode invalid");
        }
        if !matches!(self.language.as_str(), "en" | "fa") {
            return bad("language must be 'en' or 'fa'");
        }
        if !matches!(self.theme.as_str(), "dark" | "light" | "system") {
            return bad("theme must be dark|light|system");
        }
        if !matches!(
            self.license.mode.as_str(),
            "development" | "production"
        ) {
            return bad("license.mode must be development|production");
        }
        if self.license.mode == "production" && self.license.server_url.starts_with("http://") {
            // loopback http in dev is fine; production must be https
            if !self.license.server_url.starts_with("http://127.0.0.1")
                && !self.license.server_url.starts_with("http://localhost")
            {
                return bad("license.server_url must use https in production mode");
            }
        }
        if !matches!(
            self.ai.provider.as_str(),
            "none" | "openrouter" | "openai_compatible"
        ) {
            return bad("ai.provider must be none|openrouter|openai_compatible");
        }
        Ok(())
    }

    /// Default location of the config file inside the data directory.
    pub fn default_path(data_dir: &Path) -> PathBuf {
        data_dir.join("config.json")
    }
}

fn is_host_port(s: &str) -> bool {
    match s.rsplit_once(':') {
        Some((h, p)) => !h.is_empty() && p.parse::<u16>().is_ok(),
        None => false,
    }
}

/// Resolve the JB-DNS data directory: $JB_DATA_DIR or platform data dir.
pub fn data_dir() -> PathBuf {
    if let Ok(d) = std::env::var("JB_DATA_DIR") {
        if !d.is_empty() {
            return PathBuf::from(d);
        }
    }
    dirs::data_dir()
        .map(|d| d.join("jb-dns"))
        .unwrap_or_else(|| PathBuf::from("./runtime"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_is_valid() {
        AppConfig::default().validate().unwrap();
    }

    #[test]
    fn roundtrip_json() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("config.json");
        let mut c = AppConfig::default();
        c.language = "fa".into();
        c.cache.max_entries = 100;
        c.save(&p).unwrap();
        let loaded = AppConfig::load(&p).unwrap();
        assert_eq!(loaded, c);
    }

    #[test]
    fn roundtrip_yaml() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("config.yaml");
        let mut c = AppConfig::default();
        c.theme = "light".into();
        c.save(&p).unwrap();
        let loaded = AppConfig::load(&p).unwrap();
        assert_eq!(loaded, c);
    }

    #[test]
    fn rejects_bad_values() {
        let mut c = AppConfig::default();
        c.resolver.timeout_ms = 5;
        assert!(c.validate().is_err());
        let mut c = AppConfig::default();
        c.resolver.bootstrap_resolvers = vec!["not-a-host".into()];
        assert!(c.validate().is_err());
        let mut c = AppConfig::default();
        c.license.mode = "enterprise".into();
        assert!(c.validate().is_err());
        let mut c = AppConfig::default();
        c.license.mode = "production".into();
        c.license.server_url = "http://evil.example.com".into();
        assert!(c.validate().is_err());
    }

    #[test]
    fn parse_error_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("config.json");
        std::fs::write(&p, "{ not json").unwrap();
        assert!(matches!(
            AppConfig::load(&p),
            Err(ConfigError::Parse { .. })
        ));
    }
}

/// Environment / `.env` secret access. Values are never logged or serialized.
pub mod secret {
    use std::path::Path;

    /// Load `KEY=VALUE` pairs from a .env file into the process environment
    /// without overwriting variables that are already set. Values are used
    /// as-is (they must never appear in logs or reports).
    pub fn load_dotenv(path: &Path) -> usize {
        let Ok(text) = std::fs::read_to_string(path) else {
            return 0;
        };
        let mut loaded = 0;
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            let k = k.trim();
            let v = v.trim().trim_matches(|c| c == '"' || c == '\'');
            if k.is_empty() || std::env::var_os(k).is_some() {
                continue;
            }
            // SAFETY: single-threaded at startup before other threads touch env
            std::env::set_var(k, v);
            loaded += 1;
        }
        loaded
    }

    /// Read a secret from the environment (never logs the value).
    pub fn get(key: &str) -> Option<String> {
        std::env::var(key).ok().filter(|v| !v.trim().is_empty())
    }
}
