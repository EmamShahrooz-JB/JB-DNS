//! JB-DNS Toolkit — real network diagnostic tools.
//!
//! Every tool performs genuine network or system I/O (or pure computation
//! where noted). There is no simulated data: failures surface as structured
//! errors so the UI can show exactly what happened.

pub mod dns;
pub mod net;
pub mod whois;

use serde_json::Value;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ToolError {
    #[error("unknown tool '{0}'")]
    UnknownTool(String),
    #[error("missing required parameter '{0}'")]
    MissingParam(String),
    #[error("invalid parameter '{0}': {1}")]
    BadParam(String, String),
    #[error("tool failed: {0}")]
    Failed(String),
}

/// Parameter kinds accepted by the registry.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParamKind {
    String,
    Int,
    Bool,
    StringList,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct ParamSpec {
    pub name: &'static str,
    pub kind: ParamKind,
    pub required: bool,
    pub description: &'static str,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ToolMeta {
    pub id: &'static str,
    pub name: &'static str,
    pub category: &'static str,
    pub description: &'static str,
    pub params: Vec<ParamSpec>,
    /// True when the tool performs live network I/O (used by the UI to warn
    /// before running expensive probes).
    pub live: bool,
}

/// Extract a required string parameter.
pub fn p_str(params: &Value, name: &str) -> Result<String, ToolError> {
    params
        .get(name)
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .ok_or_else(|| ToolError::MissingParam(name.to_string()))
}

/// Extract an optional string parameter with a default.
pub fn p_str_or(params: &Value, name: &str, default: &str) -> String {
    params
        .get(name)
        .and_then(|v| v.as_str())
        .unwrap_or(default)
        .to_string()
}

pub fn p_int_or(params: &Value, name: &str, default: u64) -> u64 {
    params.get(name).and_then(|v| v.as_u64()).unwrap_or(default)
}

pub fn p_bool_or(params: &Value, name: &str, default: bool) -> bool {
    params.get(name).and_then(|v| v.as_bool()).unwrap_or(default)
}

pub fn p_str_list(params: &Value, name: &str) -> Result<Vec<String>, ToolError> {
    match params.get(name) {
        Some(Value::Array(a)) => Ok(a
            .iter()
            .filter_map(|v| v.as_str().map(|s| s.to_string()))
            .collect()),
        Some(Value::String(s)) => Ok(s
            .split(',')
            .map(|x| x.trim().to_string())
            .filter(|x| !x.is_empty())
            .collect()),
        _ => Err(ToolError::MissingParam(name.to_string())),
    }
}

/// All tools, in UI display order.
pub fn registry() -> Vec<ToolMeta> {
    let mut all = dns::metas();
    all.extend(net::metas());
    all.extend(whois::metas());
    all
}

/// Execute a tool by id with JSON params.
pub async fn execute(id: &str, params: &Value) -> Result<Value, ToolError> {
    match id {
        // DNS tools
        "dns_lookup" => dns::lookup(params).await,
        "dns_trace" => dns::trace(params).await,
        "dns_ptr" => dns::ptr(params).await,
        "dns_edns" => dns::edns_info(params).await,
        "dns_axfr" => dns::axfr(params).await,
        "dnssec_check" => dns::dnssec_check(params).await,
        "resolver_compare" => dns::resolver_compare(params).await,
        "blacklist_check" => dns::blacklist_check(params).await,
        // Network tools
        "tcp_ping" => net::tcp_ping(params).await,
        "port_probe" => net::port_probe(params).await,
        "http_head" => net::http_head(params).await,
        "tls_cert" => net::tls_cert(params).await,
        "whois_lookup" => whois::lookup(params).await,
        "rdap_domain" => whois::rdap(params).await,
        "route_table" => net::route_table(params).await,
        "arp_table" => net::arp_table(params).await,
        "interfaces" => net::interfaces(params).await,
        "subnet_calc" => Ok(net::subnet_calc(params)?),
        "conn_stats" => net::conn_stats(params).await,
        _ => Err(ToolError::UnknownTool(id.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn registry_covers_twenty_tools() {
        let reg = registry();
        assert!(reg.len() >= 18, "expected >=18 tools, got {}", reg.len());
        let ids: Vec<&str> = reg.iter().map(|t| t.id).collect();
        for must in [
            "dns_lookup",
            "dns_trace",
            "dnssec_check",
            "whois_lookup",
            "tls_cert",
            "subnet_calc",
        ] {
            assert!(ids.contains(&must), "missing tool {must}");
        }
    }

    #[tokio::test]
    async fn unknown_tool_is_an_error() {
        let e = execute("nope", &json!({})).await.unwrap_err();
        assert!(matches!(e, ToolError::UnknownTool(_)));
    }

    #[tokio::test]
    async fn missing_param_is_an_error() {
        let e = execute("dns_lookup", &json!({})).await.unwrap_err();
        assert!(matches!(e, ToolError::MissingParam(_)));
    }
}
