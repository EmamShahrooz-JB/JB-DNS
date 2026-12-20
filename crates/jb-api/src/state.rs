//! API state: real instances of every subsystem the REST layer exposes.

use crate::error::ApiError;
use axum::http::HeaderValue;
use jb_ai::{AiClient, AiState};
use jb_automation::{AutomationEngine, AutomationState};
use jb_config::{AppConfig, QueryLogMode};
use jb_dns_cache::{shared_cache, CacheStats, SharedCache};
use jb_licensing::{device_id, verify_license, VerifiedLicense};
use jb_logging::{QueryLog, QueryLogEntry};
use jb_network::SystemDnsState;
use jb_resolver::{ResolverEngine, ResolverInfo};
use jb_shield::{Shield, ShieldSettings, ShieldStats};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Instant;

/// Application-level event (automation fires, network ops, license changes).
#[derive(Debug, Clone, Serialize)]
pub struct AppEvent {
    pub ts: String,
    pub kind: String,
    pub message: String,
}

/// A user/built-in profile: shield settings + optional resolver mode.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Profile {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub resolver_mode: Option<jb_config::SelectionMode>,
    pub settings: jb_shield::ShieldSettings,
    #[serde(default)]
    pub builtin: bool,
}

pub struct ApiState {
    pub started: Instant,
    pub version: &'static str,
    pub cfg: AppConfig,
    pub data_dir: PathBuf,
    /// Bearer token (generated or configured).
    pub token: String,
    pub cache: SharedCache,
    pub shield: Arc<Mutex<Shield>>,
    pub resolver: Arc<ResolverEngine>,
    pub query_log: Arc<QueryLog>,
    pub ai: Arc<AiClient>,
    pub automation: Arc<RwLock<AutomationEngine>>,
    pub license_pubkey: Option<[u8; 32]>,
    pub license: Arc<RwLock<Option<VerifiedLicense>>>,
    /// Last system-DNS snapshot taken before an apply (for rollback).
    pub network_snapshot: Arc<RwLock<Option<SystemDnsState>>>,
    pub events: Arc<Mutex<VecDeque<AppEvent>>>,
    /// simple fixed-window rate limiter: ip -> (count, window_start_secs)
    pub rate: Mutex<std::collections::HashMap<String, (u32, u64)>>,
    pub query_count: AtomicU64,
    /// Profiles (built-in + user), persisted to data/profiles.json.
    pub profiles: RwLock<Vec<Profile>>,
}

fn now_ts() -> String {
    chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

impl ApiState {
    pub fn new(cfg: AppConfig, data_dir: PathBuf) -> Result<Arc<Self>, ApiError> {
        // ---- bearer token ----
        let token = if cfg.api.token.trim().is_empty() {
            let path = data_dir.join("api_token");
            if let Ok(existing) = std::fs::read_to_string(&path) {
                let t = existing.trim().to_string();
                if !t.is_empty() {
                    t
                } else {
                    generate_and_store_token(&path)?
                }
            } else {
                generate_and_store_token(&path)?
            }
        } else {
            cfg.api.token.clone()
        };

        // ---- resolver engine from directory + custom entries ----
        let resolvers_dir = data_dir.join("resolvers");
        let mut infos: Vec<ResolverInfo> = match jb_resolver::load_directory(&resolvers_dir) {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!("resolver directory load failed: {e}");
                Vec::new()
            }
        };
        // custom user resolvers from config
        for (id, c) in &cfg.resolver.custom {
            if !c.enabled {
                continue;
            }
            if let Ok(info) = custom_to_info(id, c) {
                infos.push(info);
            }
        }
        let cache_cfg = jb_dns_cache::CacheConfig {
            max_ttl_secs: cfg.cache.max_ttl_secs,
            min_ttl_secs: cfg.cache.min_ttl_secs,
            negative_ttl_secs: cfg.cache.negative_ttl_secs,
            max_entries: cfg.cache.max_entries,
            prefetch: cfg.cache.prefetch,
        };
        if infos.is_empty() {
            // Never start without a resolver: fall back to the same verified
            // Cloudflare endpoints used by the shipped directory.
            let fb = serde_json::json!({
                "id": "cloudflare",
                "provider": "cloudflare",
                "name": "Cloudflare (default)",
                "description": "Built-in default used when the resolver directory is unavailable",
                "ipv4": ["1.1.1.1", "1.0.0.1"],
                "doh": ["https://cloudflare-dns.com/dns-query"],
                "dot": [{ "address": "1.1.1.1:853", "server_name": "cloudflare-dns.com" }],
                "protocols": ["udp", "tcp", "doh", "dot"],
                "dnssec": true,
                "last_verified": "2026-12-20T17:30:00Z",
                "validation_status": "verified",
            });
            match serde_json::from_value::<ResolverInfo>(fb) {
                Ok(i) => infos.push(i),
                Err(e) => {
                    return Err(ApiError::Internal(format!("fallback resolver: {e}")))
                }
            }
        }
        let engine_cfg = jb_resolver::engine::EngineConfig {
            mode: cfg.resolver.selection.clone(),
            racing_candidates: cfg.resolver.racing_candidates.clamp(2, 5),
            protocol_preference: vec!["doh".into(), "dot".into(), "udp".into(), "tcp".into()],
            client: jb_dns_client::ClientConfig {
                timeout: std::time::Duration::from_millis(cfg.resolver.timeout_ms.max(500)),
                retries: cfg.resolver.retries.min(3),
                ..Default::default()
            },
        };
        let resolver = ResolverEngine::new(infos, engine_cfg)
            .map_err(|e| ApiError::Internal(format!("resolver engine: {e}")))?;

        // ---- shield ----
        let settings = ShieldSettings {
            enabled: cfg.shield.enabled,
            block_malware: cfg.shield.block_malware,
            block_phishing: cfg.shield.block_phishing,
            block_trackers: cfg.shield.block_trackers,
            block_ads: cfg.shield.block_ads,
            family_profile: if cfg.shield.family_profile.is_empty() {
                "off".into()
            } else {
                cfg.shield.family_profile.clone()
            },
            rebinding_protection: cfg.shield.rebinding_protection,
            dnssec_validation: cfg.shield.dnssec_validation,
            sinkhole_mode: "nxdomain".into(),
            sinkhole_ip: "0.0.0.0".into(),
        };
        let shield = Shield::new(settings);

        // ---- query log ----
        let qlog_path = match cfg.query_log.mode {
            QueryLogMode::Off => None,
            _ => Some(data_dir.join("query.log")),
        };
        let qmode = match cfg.query_log.mode {
            jb_config::QueryLogMode::Off => jb_logging::QueryLogMode::Off,
            jb_config::QueryLogMode::Plain => jb_logging::QueryLogMode::Plain,
            jb_config::QueryLogMode::Hashed => jb_logging::QueryLogMode::Hashed,
        };
        let query_log = QueryLog::new(
            qmode,
            qlog_path.as_deref(),
            1000,
            cfg.query_log.max_entries,
        )
        .map_err(|e| ApiError::Internal(format!("query log: {e}")))?;

        // ---- AI ----
        let ai = AiClient::new(cfg.ai.clone());

        // ---- automation (persisted) ----
        let auto_path = data_dir.join("automation.json");
        let auto_state: AutomationState = std::fs::read_to_string(&auto_path)
            .ok()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_default();
        let automation = AutomationEngine::new(auto_state);

        // ---- license public key (never a private key) ----
        let license_pubkey = jb_config::secret::get("JB_LICENSE_PUBLIC_KEY").and_then(|b64| {
            use base64::Engine as _;
            let bytes = base64::engine::general_purpose::STANDARD.decode(b64.trim()).ok()?;
            let arr: [u8; 32] = bytes.as_slice().try_into().ok()?;
            Some(arr)
        });

        // ---- restore last network snapshot if present ----
        let net_snap_path = data_dir.join("system_dns_snapshot.json");
        let network_snapshot = std::fs::read_to_string(&net_snap_path)
            .ok()
            .and_then(|t| serde_json::from_str::<SystemDnsState>(&t).ok());

        // ---- profiles (built-in seeds + persisted user set) ----
        let profiles_path = data_dir.join("profiles.json");
        let profiles = load_or_seed_profiles(&profiles_path);

        Ok(Arc::new(Self {
            started: Instant::now(),
            version: env!("CARGO_PKG_VERSION"),
            cfg,
            data_dir,
            token,
            cache: shared_cache(cache_cfg),
            shield: Arc::new(Mutex::new(shield)),
            resolver: Arc::new(resolver),
            query_log: Arc::new(query_log),
            ai: Arc::new(ai),
            automation: Arc::new(RwLock::new(automation)),
            license_pubkey,
            license: Arc::new(RwLock::new(None)),
            network_snapshot: Arc::new(RwLock::new(network_snapshot)),
            events: Arc::new(Mutex::new(VecDeque::with_capacity(512))),
            rate: Mutex::new(Default::default()),
            query_count: AtomicU64::new(0),
            profiles: RwLock::new(profiles),
        }))
    }

    /// Fetch/parse configured blocklists asynchronously (call once at startup).
    pub async fn init_blocklists(&self) {
        let sources = self.cfg.shield.blocklist_urls.clone();
        for src in sources {
            let cat = jb_shield::BlockCategory::Custom;
            if src.starts_with("http://") || src.starts_with("https://") {
                let http = match reqwest::Client::builder()
                    .timeout(std::time::Duration::from_secs(15))
                    .build()
                {
                    Ok(h) => h,
                    Err(e) => {
                        tracing::warn!("blocklist client error {src}: {e}");
                        continue;
                    }
                };
                match http.get(&src).send().await {
                    Ok(resp) if resp.status().is_success() => match resp.text().await {
                        Ok(text) => {
                            let mut sh = self.shield.lock().unwrap();
                            let r = sh.load_text(&text, cat, &src, &src);
                            tracing::info!("loaded blocklist {src}: {} domains", r.added);
                            drop(sh);
                            self.push_event("blocklist", format!("loaded {src}"));
                        }
                        Err(e) => tracing::warn!("blocklist read {src}: {e}"),
                    },
                    Ok(resp) => tracing::warn!("blocklist HTTP {} for {src}", resp.status()),
                    Err(e) => tracing::warn!("blocklist fetch {src}: {e}"),
                }
            } else if let Ok(text) = std::fs::read_to_string(&src) {
                let mut sh = self.shield.lock().unwrap();
                let r = sh.load_text(&text, cat, &src, &src);
                tracing::info!("loaded blocklist {src}: {} domains", r.added);
                drop(sh);
                self.push_event("blocklist", format!("loaded {src}"));
            }
        }
    }

    pub fn push_event(&self, kind: &str, message: impl Into<String>) {
        let mut q = self.events.lock().unwrap();
        if q.len() >= 500 {
            q.pop_front();
        }
        q.push_back(AppEvent {
            ts: now_ts(),
            kind: kind.into(),
            message: message.into(),
        });
    }

    pub fn recent_events(&self, limit: usize) -> Vec<AppEvent> {
        self.events
            .lock()
            .unwrap()
            .iter()
            .rev()
            .take(limit)
            .cloned()
            .collect()
    }

    pub fn record_query(&self, entry: QueryLogEntry) {
        self.query_count.fetch_add(1, Ordering::Relaxed);
        self.query_log.record(&entry);
    }

    pub fn cache_stats(&self) -> CacheStats {
        self.cache.read().unwrap().stats()
    }

    pub fn shield_stats(&self) -> ShieldStats {
        self.shield.lock().unwrap().stats()
    }

    pub fn license_state_json(&self) -> serde_json::Value {
        let configured = self.license_pubkey.is_some();
        let held = self.license.read().unwrap().clone();
        match (configured, held) {
            (false, _) => serde_json::json!({
                "configured": false,
                "state": "not_configured",
                "note": "JB_LICENSE_PUBLIC_KEY not set — license checks disabled (development mode)",
            }),
            (true, None) => serde_json::json!({
                "configured": true,
                "state": "unlicensed",
                "tier": "free",
                "entitlements": jb_licensing::tier_entitlements(jb_licensing::Tier::Free),
            }),
            (true, Some(v)) => {
                let mut ents: Vec<String> = jb_licensing::tier_entitlements(v.claims.tier)
                    .into_iter()
                    .map(String::from)
                    .collect();
                for f in &v.claims.features {
                    if !ents.contains(f) {
                        ents.push(f.clone());
                    }
                }
                serde_json::json!({
                    "configured": true,
                    "state": match &v.status {
                        jb_licensing::LicenseStatus::Valid => "valid",
                        jb_licensing::LicenseStatus::Grace { .. } => "grace",
                        jb_licensing::LicenseStatus::Absent => "absent",
                    },
                    "tier": v.claims.tier.as_str(),
                    "license_id": v.claims.license_id,
                    "holder": v.claims.holder,
                    "expires_at": v.claims.expires_at,
                    "device_bound": v.claims.device_binding.is_some(),
                    "entitlements": ents,
                })
            }
        }
    }

    pub fn ai_state(&self) -> AiState {
        self.ai.state()
    }

    /// Verify and store a license token.
    pub fn activate_license(&self, token: &str) -> Result<VerifiedLicense, ApiError> {
        let pk = self.license_pubkey.ok_or_else(|| {
            ApiError::BadRequest(
                "license public key not configured (JB_LICENSE_PUBLIC_KEY)".into(),
            )
        })?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let device = device_id();
        let v = verify_license(token, &pk, now, Some(&device)).map_err(|e| match e {
            jb_licensing::LicenseError::Expired => ApiError::BadRequest("license expired".into()),
            other => ApiError::BadRequest(other.to_string()),
        })?;
        // persist token for restarts
        let path = self.data_dir.join("license.token");
        let _ = (|| -> Result<(), ApiError> {
            use std::io::Write;
            let mut f = jb_logging::secure_file(&path)
                .map_err(|e| ApiError::Internal(format!("license file: {e}")))?;
            writeln!(f, "{token}")
                .map_err(|e| ApiError::Internal(format!("license write: {e}")))?;
            Ok(())
        })();
        *self.license.write().unwrap() = Some(v.clone());
        self.push_event("license", format!("license activated: {}", v.claims.license_id));
        Ok(v)
    }

    /// Reload the persisted license (called at startup).
    pub fn load_persisted_license(&self) {
        if self.license_pubkey.is_none() {
            return;
        }
        let path = self.data_dir.join("license.token");
        let Ok(text) = std::fs::read_to_string(&path) else {
            return;
        };
        let token = text.trim();
        if token.is_empty() {
            return;
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if let Ok(v) = verify_license(token, &self.license_pubkey.unwrap(), now, Some(&device_id()))
        {
            *self.license.write().unwrap() = Some(v);
        }
    }

    pub fn save_automation(&self) -> Result<(), ApiError> {
        let state = self.automation.read().unwrap().export();
        let path = self.data_dir.join("automation.json");
        std::fs::write(&path, serde_json::to_string_pretty(&state).unwrap_or_default())
            .map_err(|e| ApiError::Internal(format!("save automation: {e}")))
    }
}

fn generate_and_store_token(path: &PathBuf) -> Result<String, ApiError> {
    use std::io::Write;
    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed)
        .map_err(|e| ApiError::Internal(format!("rng: {e}")))?;
    let token = {
        use base64::Engine as _;
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(seed)
    };
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let mut f = jb_logging::secure_file(path)
        .map_err(|e| ApiError::Internal(format!("token file: {e}")))?;
    writeln!(f, "{token}").map_err(|e| ApiError::Internal(format!("token write: {e}")))?;
    Ok(token)
}

fn custom_to_info(
    id: &str,
    c: &jb_config::CustomResolver,
) -> Result<ResolverInfo, serde_json::Error> {
    let mut protocols = Vec::new();
    if !c.ipv4.is_empty() || !c.ipv6.is_empty() {
        protocols.push("udp".to_string());
        protocols.push("tcp".to_string());
    }
    if c.doh_url.is_some() {
        protocols.push("doh".to_string());
    }
    if c.dot_hostname.is_some() {
        protocols.push("dot".to_string());
    }
    if protocols.is_empty() {
        protocols.push("udp".to_string());
    }
    let base = serde_json::json!({
        "id": id,
        "provider": "custom",
        "name": if c.name.is_empty() { id } else { &c.name },
        "description": "user-defined resolver",
        "ipv4": c.ipv4,
        "ipv6": c.ipv6,
        "doh": c.doh_url.iter().cloned().collect::<Vec<_>>(),
        "dot": [],
        "protocols": protocols,
        "dnssec": false,
        "last_verified": "",
        "validation_status": "unverified",
    });
    serde_json::from_value(base)
}

/// Constant-time-ish bearer comparison.
pub fn bearer_ok(header: &HeaderValue, token: &str) -> bool {
    let Ok(v) = header.to_str() else {
        return false;
    };
    let Some(got) = v.strip_prefix("Bearer ") else {
        return false;
    };
    if got.len() != token.len() {
        return false;
    };
    got.bytes()
        .zip(token.bytes())
        .fold(0u8, |acc, (a, b)| acc | (a ^ b))
        == 0
}


/// Built-in profile set (re-seeded when profiles.json is missing/empty).
fn builtin_profiles() -> Vec<Profile> {
    use jb_config::SelectionMode;
    use jb_shield::profiles::ShieldProfile as P;
    vec![
        Profile {
            id: "gaming".into(),
            name: "Gaming".into(),
            description: "Minimal blocking, racing selection for lowest latency".into(),
            resolver_mode: Some(SelectionMode::Racing),
            settings: P::gaming(),
            builtin: true,
        },
        Profile {
            id: "privacy".into(),
            name: "Privacy".into(),
            description: "Block ads/trackers/malware, rebinding + DNSSEC on".into(),
            resolver_mode: Some(SelectionMode::Adaptive),
            settings: P::privacy(),
            builtin: true,
        },
        Profile {
            id: "security".into(),
            name: "Security".into(),
            description: "Threat blocking + rebinding protection + DNSSEC".into(),
            resolver_mode: Some(SelectionMode::Adaptive),
            settings: P::security(),
            builtin: true,
        },
        Profile {
            id: "low-latency".into(),
            name: "Low Latency".into(),
            description: "Manual pinned resolver, light filtering".into(),
            resolver_mode: Some(SelectionMode::Manual),
            settings: P::gaming(),
            builtin: true,
        },
        Profile {
            id: "work".into(),
            name: "Work".into(),
            description: "Balanced filtering with DNSSEC validation".into(),
            resolver_mode: Some(SelectionMode::Adaptive),
            settings: P::security(),
            builtin: true,
        },
        Profile {
            id: "family".into(),
            name: "Family".into(),
            description: "Family filtering profile with broad blocking".into(),
            resolver_mode: Some(SelectionMode::Adaptive),
            settings: P::family("strict"),
            builtin: true,
        },
    ]
}

fn load_or_seed_profiles(path: &std::path::Path) -> Vec<Profile> {
    if let Ok(text) = std::fs::read_to_string(path) {
        if let Ok(v) = serde_json::from_str::<Vec<Profile>>(&text) {
            if !v.is_empty() {
                return v;
            }
        }
    }
    let seeded = builtin_profiles();
    if let Ok(text) = serde_json::to_string_pretty(&seeded) {
        let _ = std::fs::write(path, text);
    }
    seeded
}
