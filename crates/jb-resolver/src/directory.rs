//! Resolver directory: schema + loader for verified provider data.
//!
//! Data files live in `data/resolvers/*.json`. Every entry carries a
//! `validation_status`; the engine does not guess protocol support —
//! unsupported protocols are simply absent from `protocols`.

use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DotEndpoint {
    /// ip:port (usually <ip>:853)
    pub address: String,
    /// TLS server name for certificate verification
    pub server_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct FilteringInfo {
    pub malware: bool,
    pub phishing: bool,
    pub ads: bool,
    pub trackers: bool,
    pub family: bool,
    /// true when the provider offers an unfiltered resolver
    pub unfiltered: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ValidationStatus {
    /// Endpoints verified against official provider documentation AND
    /// live-tested by the project.
    Verified,
    /// Documented by the provider but not yet live-tested.
    Unverified,
    /// Provider announced retirement — kept for reference, not selectable.
    Deprecated,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ResolverInfo {
    pub id: String,
    pub provider: String,
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub ipv4: Vec<String>,
    #[serde(default)]
    pub ipv6: Vec<String>,
    /// Non-standard plain-DNS port (default 53). Useful for custom resolvers.
    #[serde(default)]
    pub udp_port: Option<u16>,
    #[serde(default)]
    pub doh: Vec<String>,
    /// DoT hostnames (port 853 implied)
    #[serde(default)]
    pub dot: Vec<DotEndpoint>,
    /// DoQ endpoint (host:port) when the provider documents one
    #[serde(default)]
    pub doq: Option<String>,
    /// Explicit list of protocols this resolver actually supports.
    pub protocols: Vec<String>,
    pub dnssec: bool,
    #[serde(default)]
    pub filtering: FilteringInfo,
    #[serde(default)]
    pub category: String,
    #[serde(default)]
    pub geographic: Vec<String>,
    #[serde(default)]
    pub privacy_policy: String,
    #[serde(default)]
    pub documentation: String,
    /// RFC3339 timestamp of last verification
    pub last_verified: String,
    pub validation_status: ValidationStatus,
}

impl ResolverInfo {
    pub fn supports(&self, protocol: &str) -> bool {
        self.protocols.iter().any(|p| p == protocol)
    }
}

impl ValidationStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            ValidationStatus::Verified => "verified",
            ValidationStatus::Unverified => "unverified",
            ValidationStatus::Deprecated => "deprecated",
        }
    }
}

impl ResolverInfo {
    pub fn validation_status_string(&self) -> &'static str {
        self.validation_status.as_str()
    }
}

#[derive(Debug, thiserror::Error)]
pub enum DirectoryError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("parse {path}: {source}")]
    Parse {
        path: String,
        source: serde_json::Error,
    },
    #[error("invalid resolver entry '{id}': {reason}")]
    Invalid { id: String, reason: String },
}

/// Load and validate every `*.json` in `dir`.
pub fn load_directory(dir: &Path) -> Result<Vec<ResolverInfo>, DirectoryError> {
    let mut out = Vec::new();
    if !dir.exists() {
        return Ok(out);
    }
    let mut paths: Vec<_> = std::fs::read_dir(dir)?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("json"))
        .collect();
    paths.sort();
    for p in paths {
        let raw = std::fs::read_to_string(&p)?;
        let info: ResolverInfo = serde_json::from_str(&raw).map_err(|e| DirectoryError::Parse {
            path: p.display().to_string(),
            source: e,
        })?;
        validate(&info)?;
        out.push(info);
    }
    Ok(out)
}

fn validate(info: &ResolverInfo) -> Result<(), DirectoryError> {
    let bad = |reason: &str| Err(DirectoryError::Invalid {
        id: info.id.clone(),
        reason: reason.to_string(),
    });
    if info.id.trim().is_empty() {
        return bad("empty id");
    }
    if info.ipv4.is_empty() && info.doh.is_empty() && info.dot.is_empty() {
        return bad("no usable endpoint (ipv4/doh/dot)");
    }
    for a in &info.ipv4 {
        if a.parse::<std::net::Ipv4Addr>().is_err() {
            return bad(&format!("invalid ipv4 '{a}'"));
        }
    }
    for u in &info.doh {
        let parsed = url::Url::parse(u).map_err(|_| DirectoryError::Invalid {
            id: info.id.clone(),
            reason: format!("invalid doh url '{u}'"),
        })?;
        if parsed.scheme() != "https" {
            return bad(&format!("doh url must be https: '{u}'"));
        }
    }
    for d in &info.dot {
        if d.server_name.trim().is_empty() {
            return bad("dot endpoint missing server_name");
        }
        if d.address.parse::<std::net::SocketAddr>().is_err() {
            return bad(&format!("dot address must be ip:port '{}'", d.address));
        }
    }
    // protocol consistency: declared protocols must have data behind them
    for p in &info.protocols {
        match p.as_str() {
            "udp" | "tcp" => {
                if info.ipv4.is_empty() && info.ipv6.is_empty() {
                    return bad(&format!("protocol '{p}' declared without ip addresses"));
                }
            }
            "doh" => {
                if info.doh.is_empty() {
                    return bad("protocol 'doh' declared without urls");
                }
            }
            "dot" => {
                if info.dot.is_empty() {
                    return bad("protocol 'dot' declared without endpoints");
                }
            }
            "doq" => {
                // The `doq` field may carry endpoint metadata for the future,
                // but the engine does not speak DoQ yet — claiming it as a
                // *supported* protocol would be a lie.
                return bad("protocol 'doq' is not implemented by JB-DNS");
            }
            "dnscrypt" => {
                // informational only: JB-DNS does not speak DNSCrypt yet,
                // so declaring it as a *supported* protocol would be a lie.
                return bad("protocol 'dnscrypt' is not implemented by JB-DNS");
            }
            other => return bad(&format!("unknown protocol '{other}'")),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn minimal_json() -> String {
        r#"{
            "id": "test-resolver",
            "provider": "Test",
            "name": "Test DNS",
            "ipv4": ["1.2.3.4"],
            "protocols": ["udp", "tcp"],
            "dnssec": true,
            "last_verified": "2026-12-20T00:00:00Z",
            "validation_status": "verified"
        }"#
        .into()
    }

    #[test]
    fn loads_valid_entry() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("t.json"), minimal_json()).unwrap();
        let list = load_directory(dir.path()).unwrap();
        assert_eq!(list.len(), 1);
        assert!(list[0].supports("udp"));
        assert!(!list[0].supports("doh"));
    }

    #[test]
    fn rejects_invalid_entries() {
        let dir = tempfile::tempdir().unwrap();
        // bad ipv4
        let mut bad: serde_json::Value = serde_json::from_str(&minimal_json()).unwrap();
        bad["ipv4"] = serde_json::json!(["999.1.1.1"]);
        std::fs::write(dir.path().join("a.json"), bad.to_string()).unwrap();
        assert!(load_directory(dir.path()).is_err());

        // http doh
        let mut bad2: serde_json::Value = serde_json::from_str(&minimal_json()).unwrap();
        bad2["doh"] = serde_json::json!(["http://evil.example/dns"]);
        bad2["protocols"] = serde_json::json!(["doh"]);
        std::fs::write(dir.path().join("b.json"), bad2.to_string()).unwrap();
        assert!(load_directory(dir.path()).is_err());

        // claiming DNSCrypt support we don't have
        let mut bad3: serde_json::Value = serde_json::from_str(&minimal_json()).unwrap();
        bad3["protocols"] = serde_json::json!(["udp", "dnscrypt"]);
        std::fs::write(dir.path().join("c.json"), bad3.to_string()).unwrap();
        assert!(load_directory(dir.path()).is_err());
    }

    #[test]
    fn missing_dir_is_empty_ok() {
        let list = load_directory(Path::new("/nonexistent/jb-resolvers")).unwrap();
        assert!(list.is_empty());
    }
}
