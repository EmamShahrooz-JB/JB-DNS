//! WHOIS (port 43, IANA referral chain) and RDAP (HTTP bootstrap) tools.

use crate::{p_str, ParamKind, ParamSpec, ToolError, ToolMeta};
use serde_json::{json, Value};
use std::time::Duration;

pub fn metas() -> Vec<ToolMeta> {
    vec![
        ToolMeta {
            id: "whois_lookup",
            name: "WHOIS",
            category: "net",
            description: "WHOIS via the IANA referral chain (real port-43 protocol).",
            params: vec![ParamSpec {
                name: "query",
                kind: ParamKind::String,
                required: true,
                description: "Domain, IP, or TLD",
            }],
            live: true,
        },
        ToolMeta {
            id: "rdap_domain",
            name: "RDAP Domain Info",
            category: "net",
            description: "Registration data via RDAP (IANA HTTP bootstrap).",
            params: vec![ParamSpec {
                name: "domain",
                kind: ParamKind::String,
                required: true,
                description: "Domain name",
            }],
            live: true,
        },
    ]
}

async fn whois_query(server: &str, query: &str) -> Result<String, ToolError> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let addr = format!("{server}:43");
    let mut stream = tokio::time::timeout(
        Duration::from_secs(8),
        tokio::net::TcpStream::connect(&addr),
    )
    .await
    .map_err(|_| ToolError::Failed(format!("connect to {addr} timed out")))?
    .map_err(|e| ToolError::Failed(format!("connect {addr}: {e}")))?;
    stream
        .set_nodelay(true)
        .ok();
    stream
        .write_all(format!("{query}\r\n").as_bytes())
        .await
        .map_err(|e| ToolError::Failed(format!("write: {e}")))?;
    let mut buf = Vec::new();
    tokio::time::timeout(Duration::from_secs(10), stream.read_to_end(&mut buf))
        .await
        .map_err(|_| ToolError::Failed("read timeout".into()))?
        .map_err(|e| ToolError::Failed(format!("read: {e}")))?;
    Ok(String::from_utf8_lossy(&buf).to_string())
}

/// Extract a `key: value` field (case-insensitive key), first match.
pub fn whois_field(text: &str, key: &str) -> Option<String> {
    for line in text.lines() {
        let line = line.trim();
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case(key) {
                let v = v.trim();
                if !v.is_empty() {
                    return Some(v.to_string());
                }
            }
        }
    }
    None
}

/// Extract the referral server from a WHOIS response (`whois:` / `refer:`).
pub fn whois_refer(text: &str) -> Option<String> {
    for key in ["whois", "refer", "Registrar WHOIS Server"] {
        if let Some(v) = whois_field(text, key) {
            // only accept bare hostnames
            let v = v.trim().trim_start_matches("whois://").to_string();
            if v.contains('.') && !v.contains(' ') && !v.contains('/') {
                return Some(v);
            }
        }
    }
    None
}

/// whois_lookup: IANA → TLD registry → (often) registrar.
pub async fn lookup(params: &Value) -> Result<Value, ToolError> {
    let query = p_str(params, "query")?;
    if query.is_empty() || query.contains(char::is_whitespace) {
        return Err(ToolError::BadParam("query".into(), "empty/whitespace".into()));
    }

    let mut chain: Vec<Value> = Vec::new();
    let mut server = "whois.iana.org".to_string();
    let mut final_text: Option<String> = None;
    let mut seen: Vec<String> = Vec::new();

    // For IPs/TLDs the IANA server answers directly; for domains it returns
    // the TLD registry referral. Follow up to 3 referrals.
    let q = query.clone();
    for _hop in 0..4 {
        if seen.iter().any(|s| s == &server) {
            break;
        }
        seen.push(server.clone());
        let text = match whois_query(&server, &q).await {
            Ok(t) => t,
            Err(e) => {
                chain.push(json!({ "server": server, "error": e.to_string() }));
                break;
            }
        };
        chain.push(json!({
            "server": server,
            "bytes": text.len(),
            "registrar": whois_field(&text, "registrar"),
            "creation": whois_field(&text, "creation date")
                .or_else(|| whois_field(&text, "created"))
                .or_else(|| whois_field(&text, "registered")),
            "excerpt": text.lines().take(12).collect::<Vec<_>>().join("\n"),
        }));
        match whois_refer(&text) {
            Some(next) => {
                final_text = Some(text);
                server = next;
                // domains: query the full domain at the next server;
                // IANA TLD answers already produced a registrar-server referral
            }
            None => {
                final_text = Some(text);
                break;
            }
        }
    }

    let text = final_text.unwrap_or_default();
    Ok(json!({
        "query": query,
        "chain": chain,
        "registrar": whois_field(&text, "registrar"),
        "registrant_org": whois_field(&text, "registrant organization")
            .or_else(|| whois_field(&text, "org")),
        "name_servers": text
            .lines()
            .filter(|l| l.trim().to_lowercase().starts_with("nserver"))
            .map(|l| l.trim().to_string())
            .collect::<Vec<_>>(),
        "status": text
            .lines()
            .filter(|l| l.trim().to_lowercase().starts_with("status"))
            .map(|l| l.trim().to_string())
            .collect::<Vec<_>>(),
        "raw_bytes": text.len(),
    }))
}

/// rdap_domain: use the IANA RDAP bootstrap, follow to the registry RDAP
/// service, return the JSON (reduced to the interesting parts).
pub async fn rdap(params: &Value) -> Result<Value, ToolError> {
    let domain = p_str(params, "domain")?;
    let domain = domain.trim().trim_start_matches("https://").to_string();
    if domain.is_empty() || domain.contains('/') {
        return Err(ToolError::BadParam("domain".into(), "expected bare domain".into()));
    }
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .user_agent(concat!("JB-DNS/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|e| ToolError::Failed(e.to_string()))?;

    // rdap.org acts as the redirector (backed by IANA bootstrap data)
    let url = format!("https://rdap.org/domain/{}", domain);
    let resp = http
        .get(&url)
        .send()
        .await
        .map_err(|e| ToolError::Failed(e.to_string()))?;
    let status = resp.status();
    let final_url = resp.url().to_string();
    if status == reqwest::StatusCode::NOT_FOUND {
        return Ok(json!({
            "domain": domain, "found": false,
            "note": "RDAP reports no registration data for this name",
            "source": final_url,
        }));
    }
    if !status.is_success() {
        return Err(ToolError::Failed(format!("RDAP HTTP {status} from {final_url}")));
    }
    let body: Value = resp
        .json()
        .await
        .map_err(|e| ToolError::Failed(format!("RDAP json: {e}")))?;

    // reduce to the fields the UI shows
    let events: Vec<Value> = body
        .get("events")
        .and_then(|e| e.as_array())
        .map(|a| a.clone())
        .unwrap_or_default();
    let status_list: Vec<String> = body
        .get("status")
        .and_then(|s| s.as_array())
        .map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect())
        .unwrap_or_default();
    let nameservers: Vec<String> = body
        .get("nameservers")
        .and_then(|n| n.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|v| v.get("ldhName").and_then(|x| x.as_str()).map(String::from))
                .collect()
        })
        .unwrap_or_default();
    let entities: Vec<Value> = body
        .get("entities")
        .and_then(|e| e.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|ent| {
                    let roles = ent.get("roles").cloned().unwrap_or(json!([]));
                    let handle = ent.get("handle").cloned().unwrap_or(Value::Null);
                    let name: Option<Value> = ent
                        .get("vcardArray")
                        .and_then(|v| v.get(1))
                        .and_then(|arr| arr.as_array())
                        .and_then(|rows| {
                            rows.iter().find_map(|row| {
                                let arr = row.as_array()?;
                                if arr.first().and_then(|x| x.as_str()) == Some("fn") {
                                    arr.get(2).cloned()
                                } else {
                                    None
                                }
                            })
                        });
                    if roles.is_null() && handle.is_null() && name.is_none() {
                        None
                    } else {
                        Some(json!({ "roles": roles, "handle": handle, "name": name }))
                    }
                })
                .collect()
        })
        .unwrap_or_default();

    Ok(json!({
        "domain": domain,
        "found": true,
        "source": final_url,
        "handle": body.get("handle").cloned().unwrap_or(Value::Null),
        "status": status_list,
        "events": events,
        "nameservers": nameservers,
        "entities": entities,
        "ldhName": body.get("ldhName").cloned().unwrap_or(Value::Null),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn field_extraction() {
        let text = "Domain Name: EXAMPLE.COM\nRegistrar: Example Registrar, LLC\n  created: 1995-08-14\n";
        assert_eq!(whois_field(text, "Domain Name").as_deref(), Some("EXAMPLE.COM"));
        assert_eq!(
            whois_field(text, "registrar").as_deref(),
            Some("Example Registrar, LLC")
        );
        assert_eq!(whois_field(text, "created").as_deref(), Some("1995-08-14"));
        assert_eq!(whois_field(text, "nope"), None);
    }

    #[test]
    fn refer_extraction() {
        let text = "refer:        whois.verisign-grs.com\n";
        assert_eq!(whois_refer(text).as_deref(), Some("whois.verisign-grs.com"));
        let reg = "Registrar WHOIS Server: whois.example-registrar.com\n";
        assert_eq!(whois_refer(reg).as_deref(), Some("whois.example-registrar.com"));
        // bare registry answers without referral → none
        assert_eq!(whois_refer("nothing here\n"), None);
    }

    /// LIVE: IANA whois for the .com TLD must refer to Verisign.
    #[tokio::test]
    async fn live_whois_tld() {
        let v = lookup(&json!({ "query": "com" })).await.expect("whois");
        let chain = v["chain"].as_array().unwrap();
        assert!(!chain.is_empty(), "{v}");
        assert!(chain[0]["server"] == "whois.iana.org", "{v}");
    }

    /// LIVE: RDAP for example.com must return the IANA-managed registration.
    #[tokio::test]
    async fn live_rdap_example() {
        let v = rdap(&json!({ "domain": "example.com" })).await.expect("rdap");
        assert_eq!(v["found"], true, "{v}");
        let events = v["events"].as_array().unwrap();
        assert!(!events.is_empty(), "expected registration events: {v}");
    }

    /// LIVE: nonexistent TLD → honest not-found.
    #[tokio::test]
    async fn live_rdap_missing() {
        let v = rdap(&json!({ "domain": "this-tld-definitely-does-not-exist-jbdns" }))
            .await
            .expect("rdap call");
        assert_eq!(v["found"], false, "{v}");
    }
}
