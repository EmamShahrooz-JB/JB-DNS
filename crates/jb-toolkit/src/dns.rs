//! DNS diagnostic tools built on JB-DNS transports.

use crate::{p_str, p_str_list, p_str_or, ParamKind, ParamSpec, ToolError, ToolMeta};
use hickory_proto::op::{Message, MessageType, OpCode};
use hickory_proto::rr::{Name, RecordType as HRecordType};
use jb_dns_client::{ClientConfig, DnsClient, Endpoint};
use jb_dns_protocol::{
    build_query, new_query_id, parse_response, QueryOptions, RecordData, RecordType, ResolvedRecord,
    Rcode,
};
use serde_json::{json, Value};
use std::time::{Duration, Instant};

pub fn metas() -> Vec<ToolMeta> {
    vec![
        ToolMeta {
            id: "dns_lookup",
            name: "DNS Lookup",
            category: "dns",
            description: "Resolve a name for a record type over UDP/TCP (with TC escalation).",
            params: vec![
                ParamSpec { name: "name", kind: ParamKind::String, required: true, description: "Domain name to query" },
                ParamSpec { name: "type", kind: ParamKind::String, required: false, description: "A, AAAA, MX, NS, TXT, CNAME, SOA, CAA, DNSKEY (default A)" },
                ParamSpec { name: "server", kind: ParamKind::String, required: false, description: "ip:port or https:// DoH URL (default 1.1.1.1:53)" },
            ],
            live: true,
        },
        ToolMeta {
            id: "dns_trace",
            name: "DNS Trace",
            category: "dns",
            description: "Iterative resolution from the root servers down, hop by hop.",
            params: vec![
                ParamSpec { name: "name", kind: ParamKind::String, required: true, description: "Domain name to trace" },
                ParamSpec { name: "type", kind: ParamKind::String, required: false, description: "Record type (default A)" },
            ],
            live: true,
        },
        ToolMeta {
            id: "dns_ptr",
            name: "Reverse DNS",
            category: "dns",
            description: "PTR lookup for an IPv4/IPv6 address.",
            params: vec![ParamSpec { name: "ip", kind: ParamKind::String, required: true, description: "IP address" }],
            live: true,
        },
        ToolMeta {
            id: "dns_edns",
            name: "EDNS Inspector",
            category: "dns",
            description: "Compare a plain query with an EDNS(0)+DO query: buffer size, AD flag, OPT presence.",
            params: vec![
                ParamSpec { name: "name", kind: ParamKind::String, required: true, description: "Domain name" },
                ParamSpec { name: "server", kind: ParamKind::String, required: false, description: "ip:port (default 1.1.1.1:53)" },
            ],
            live: true,
        },
        ToolMeta {
            id: "dns_axfr",
            name: "Zone Transfer",
            category: "dns",
            description: "Attempt an AXFR zone transfer against an authoritative server (usually refused — the attempt is real).",
            params: vec![
                ParamSpec { name: "zone", kind: ParamKind::String, required: true, description: "Zone name, e.g. example.com" },
                ParamSpec { name: "server", kind: ParamKind::String, required: true, description: "Authoritative server ip:port" },
            ],
            live: true,
        },
        ToolMeta {
            id: "dnssec_check",
            name: "DNSSEC Check",
            category: "dns",
            description: "Validate the chain of trust for a name (secure/insecure/bogus).",
            params: vec![
                ParamSpec { name: "name", kind: ParamKind::String, required: true, description: "Domain name" },
                ParamSpec { name: "nameserver", kind: ParamKind::String, required: false, description: "ip:port (default 1.1.1.1:53)" },
            ],
            live: true,
        },
        ToolMeta {
            id: "resolver_compare",
            name: "Resolver Comparison",
            category: "dns",
            description: "Query several resolvers for the same name and compare answers and latency.",
            params: vec![
                ParamSpec { name: "name", kind: ParamKind::String, required: true, description: "Domain name" },
                ParamSpec { name: "type", kind: ParamKind::String, required: false, description: "Record type (default A)" },
                ParamSpec { name: "servers", kind: ParamKind::StringList, required: false, description: "List of ip:port (default: four verified providers)" },
            ],
            live: true,
        },
        ToolMeta {
            id: "blacklist_check",
            name: "Blacklist Check",
            category: "dns",
            description: "Check a domain against blocklists (entries provided as text or fetched from URLs).",
            params: vec![
                ParamSpec { name: "domain", kind: ParamKind::String, required: true, description: "Domain to check" },
                ParamSpec { name: "lists", kind: ParamKind::StringList, required: false, description: "Raw list contents (one block of text per list)" },
                ParamSpec { name: "urls", kind: ParamKind::StringList, required: false, description: "URLs of blocklists to fetch" },
            ],
            live: true,
        },
    ]
}

fn default_client() -> Result<DnsClient, ToolError> {
    DnsClient::new(ClientConfig {
        timeout: Duration::from_millis(6000),
        retries: 1,
        ..Default::default()
    })
    .map_err(|e| ToolError::Failed(e.to_string()))
}

fn endpoint_from(params: &Value, default: &str) -> Result<Endpoint, ToolError> {
    let spec = p_str_or(params, "server", default);
    let ep = if spec.contains("://") {
        Endpoint::doh(spec)
    } else {
        Endpoint::udp(spec)
    };
    ep.validate()
        .map_err(|e| ToolError::BadParam("server".into(), e.to_string()))?;
    Ok(ep)
}

fn parse_type(s: &str) -> Result<RecordType, ToolError> {
    RecordType::parse(s).ok_or_else(|| ToolError::BadParam("type".into(), s.to_string()))
}

fn record_to_json(r: &ResolvedRecord) -> Value {
    json!({
        "name": r.name,
        "type": r.rtype.to_string(),
        "ttl": r.ttl,
        "data": r.data,
        "data_text": r.data.presentation(),
    })
}

fn data_text(d: &RecordData) -> String {
    d.presentation()
}

/// dns_lookup
pub async fn lookup(params: &Value) -> Result<Value, ToolError> {
    let name = p_str(params, "name")?;
    let rtype = parse_type(&p_str_or(params, "type", "A"))?;
    let ep = endpoint_from(params, "1.1.1.1:53")?;
    let client = default_client()?;
    let res = client
        .query(&ep, &name, rtype)
        .await
        .map_err(|e| ToolError::Failed(e.to_string()))?;
    let p = &res.response;
    Ok(json!({
        "server": ep.address,
        "protocol": res.protocol.to_string(),
        "latency_ms": res.latency.as_millis() as u64,
        "rcode": p.rcode.to_string(),
        "records": p.answers.iter().map(record_to_json).collect::<Vec<_>>(),
        "authority": p.authorities.iter().map(record_to_json).collect::<Vec<_>>(),
        "ad_flag": p.authenticated_data,
    }))
}

#[derive(serde::Serialize)]
struct TraceHop {
    server: String,
    rcode: String,
    elapsed_ms: u128,
    answer_count: usize,
    referral: Vec<String>,
    note: String,
}

/// dns_trace — genuine iterative resolution: same question, each hop talking
/// directly to the server the previous hop referred us to.
pub async fn trace(params: &Value) -> Result<Value, ToolError> {
    let name = p_str(params, "name")?;
    let rtype = parse_type(&p_str_or(params, "type", "A"))?;
    let client = default_client()?;

    // Bootstrap the root server set from a recursive resolver, then go
    // iterative from there (no reliance on a stub resolver below).
    let bootstrap = Endpoint::udp("1.1.1.1:53");
    let mut servers: Vec<String> = Vec::new();
    let root_q = client
        .query(&bootstrap, ".", RecordType::Ns)
        .await
        .map_err(|e| ToolError::Failed(format!("root NS bootstrap: {e}")))?;
    let root_resp = &root_q.response;
    for rec in root_resp.answers.iter().filter(|r| r.rtype == RecordType::Ns) {
        let ns = data_text(&rec.data);
        if let Ok(glue) = client.query(&bootstrap, &ns, RecordType::A).await {
            { let gp = &glue.response;
                for a in gp.answers.iter().filter(|r| r.rtype == RecordType::A) {
                    servers.push(format!("{}:53", data_text(&a.data)));
                }
            }
        }
    }
    if servers.is_empty() {
        servers.push("198.41.0.4:53".into()); // a.root-servers.net fallback
    }

    let mut hops: Vec<TraceHop> = Vec::new();
    let mut done = false;
    let mut final_records: Vec<Value> = Vec::new();

    for _depth in 0..24 {
        if servers.is_empty() {
            break;
        }
        let server = servers[0].clone();
        let ep = Endpoint::udp(server.clone());
        let t0 = Instant::now();
        match client.query(&ep, &name, rtype).await {
            Ok(res) => {
                let p = &res.response;
                let referral: Vec<String> = p
                    .authorities
                    .iter()
                    .filter(|r| r.rtype == RecordType::Ns)
                    .map(|r| data_text(&r.data))
                    .collect();
                let mut hop = TraceHop {
                    server: server.clone(),
                    rcode: p.rcode.to_string(),
                    elapsed_ms: t0.elapsed().as_millis(),
                    answer_count: p.answers.len(),
                    referral: referral.clone(),
                    note: String::new(),
                };
                if !p.answers.is_empty() {
                    final_records = p.answers.iter().map(record_to_json).collect();
                    hop.note = "answer".into();
                    hops.push(hop);
                    done = true;
                    break;
                } else if p.rcode == Rcode::NxDomain {
                    hop.note = "NXDOMAIN".into();
                    hops.push(hop);
                    done = true;
                    break;
                } else if !referral.is_empty() {
                    hop.note = "referral".into();
                    // glue: A records in the additional section naming a referred NS
                    let mut next: Vec<String> = p
                        .additionals
                        .iter()
                        .filter(|r| r.rtype == RecordType::A)
                        .filter(|r| referral.iter().any(|ns| eq_name(&r.name, ns)))
                        .map(|r| format!("{}:53", data_text(&r.data)))
                        .collect();
                    if next.is_empty() {
                        // no glue (out-of-bailiwick NS) → resolve via bootstrap
                        if let Ok(r2) = client.query(&bootstrap, &referral[0], RecordType::A).await {
                            { let gp = &r2.response;
                                for a in gp.answers.iter().filter(|r| r.rtype == RecordType::A) {
                                    next.push(format!("{}:53", data_text(&a.data)));
                                }
                            }
                        }
                    }
                    hops.push(hop);
                    servers = next;
                } else {
                    hop.note = "no answer, no referral".into();
                    hops.push(hop);
                    break;
                }
            }
            Err(e) => {
                hops.push(TraceHop {
                    server: server.clone(),
                    rcode: "ERROR".into(),
                    elapsed_ms: t0.elapsed().as_millis(),
                    answer_count: 0,
                    referral: vec![],
                    note: e.to_string(),
                });
                break;
            }
        }
    }

    Ok(json!({
        "name": name,
        "type": rtype.to_string(),
        "complete": done,
        "hops": hops,
        "answer": final_records,
    }))
}

fn eq_name(a: &str, b: &str) -> bool {
    a.trim_end_matches('.').eq_ignore_ascii_case(b.trim_end_matches('.'))
}

/// dns_ptr
pub async fn ptr(params: &Value) -> Result<Value, ToolError> {
    let ip = p_str(params, "ip")?;
    let arpa = ip_to_arpa(&ip).ok_or_else(|| ToolError::BadParam("ip".into(), ip.clone()))?;
    let mut p2 = params.clone();
    if let Some(obj) = p2.as_object_mut() {
        obj.insert("name".into(), json!(arpa));
        obj.insert("type".into(), json!("PTR"));
    }
    lookup(&p2).await
}

/// IPv4/IPv6 → in-addr.arpa / ip6.arpa (pure).
pub fn ip_to_arpa(ip: &str) -> Option<String> {
    if let Ok(v4) = ip.parse::<std::net::Ipv4Addr>() {
        let o = v4.octets();
        return Some(format!("{}.{}.{}.{}.in-addr.arpa", o[3], o[2], o[1], o[0]));
    }
    if let Ok(v6) = ip.parse::<std::net::Ipv6Addr>() {
        let segs = v6.segments();
        let mut nibbles = String::new();
        for s in segs.iter().rev() {
            nibbles.push_str(&format!("{:04x}", s));
        }
        let chars: Vec<String> = nibbles.chars().map(|c| c.to_string()).collect();
        return Some(format!("{}.ip6.arpa", chars.join(".")));
    }
    None
}

/// dns_edns — plain vs EDNS(0)+DO comparison.
pub async fn edns_info(params: &Value) -> Result<Value, ToolError> {
    let name = p_str(params, "name")?;
    let ep = endpoint_from(params, "1.1.1.1:53")?;
    let client = default_client()?;

    let id1 = new_query_id();
    let plain = build_query(
        &name,
        RecordType::A,
        id1,
        &QueryOptions {
            edns: false,
            ..Default::default()
        },
    )
    .map_err(|e| ToolError::Failed(e.to_string()))?;
    let raw1 = client
        .exchange_raw(&ep, &plain)
        .await
        .map_err(|e| ToolError::Failed(e.to_string()))?;
    let p1 = parse_response(&raw1).map_err(|e| ToolError::Failed(e.to_string()))?;

    let id2 = new_query_id();
    let edns_opts = QueryOptions {
        edns: true,
        dnssec_ok: true,
        payload_size: 4096,
        ..Default::default()
    };
    let with_edns = build_query(&name, RecordType::A, id2, &edns_opts)
        .map_err(|e| ToolError::Failed(e.to_string()))?;
    let raw2 = client
        .exchange_raw(&ep, &with_edns)
        .await
        .map_err(|e| ToolError::Failed(e.to_string()))?;
    let p2 = parse_response(&raw2).map_err(|e| ToolError::Failed(e.to_string()))?;

    Ok(json!({
        "server": ep.address,
        "plain": {
            "rcode": p1.rcode.to_string(),
            "answers": p1.answers.len(),
            "edns_present": p1.edns_payload.is_some(),
        },
        "with_edns": {
            "rcode": p2.rcode.to_string(),
            "answers": p2.answers.len(),
            "edns_present": p2.edns_payload.is_some(),
            "advertised_udp_payload": p2.edns_payload,
            "ad_flag": p2.authenticated_data,
            "cd_flag": p2.checking_disabled,
            "tc_flag": p2.truncated,
        },
    }))
}

/// dns_axfr — real AXFR over a dedicated TCP connection (multi-message).
pub async fn axfr(params: &Value) -> Result<Value, ToolError> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let zone = p_str(params, "zone")?;
    let server = p_str(params, "server")?;
    let addr = server
        .parse::<std::net::SocketAddr>()
        .map_err(|_| ToolError::BadParam("server".into(), "expected ip:port".into()))?;
    let zone_name = Name::from_utf8(zone.trim_end_matches('.'))
        .map_err(|e| ToolError::BadParam("zone".into(), e.to_string()))?;

    let mut msg = Message::new();
    msg.set_id(new_query_id())
        .set_message_type(MessageType::Query)
        .set_op_code(OpCode::Query)
        .set_recursion_desired(false);
    msg.add_query(hickory_proto::op::Query::query(zone_name, HRecordType::AXFR));
    let wire = msg.to_vec().map_err(|e| ToolError::Failed(e.to_string()))?;

    let mut stream = tokio::time::timeout(Duration::from_secs(8), tokio::net::TcpStream::connect(addr))
        .await
        .map_err(|_| ToolError::Failed("connect timeout".into()))?
        .map_err(|e| ToolError::Failed(format!("connect: {e}")))?;

    stream
        .write_all(&wire)
        .await
        .map_err(|e| ToolError::Failed(format!("write: {e}")))?;

    let mut records: Vec<Value> = Vec::new();
    let mut messages = 0usize;
    let mut soa_seen = 0usize;
    let mut refused = None;

    loop {
        let len = match tokio::time::timeout(Duration::from_secs(6), stream.read_u16()).await {
            Ok(Ok(l)) => l as usize,
            Ok(Err(_)) => break, // connection closed — end of transfer
            Err(_) => return Err(ToolError::Failed("timeout reading transfer".into())),
        };
        if len == 0 || len > 65535 {
            return Err(ToolError::Failed(format!("bad message length {len}")));
        }
        let mut buf = vec![0u8; len];
        tokio::time::timeout(Duration::from_secs(6), stream.read_exact(&mut buf))
            .await
            .map_err(|_| ToolError::Failed("timeout reading message".into()))?
            .map_err(|e| ToolError::Failed(format!("read: {e}")))?;
        let resp = parse_response(&buf).map_err(|e| ToolError::Failed(e.to_string()))?;
        messages += 1;
        if matches!(
            resp.rcode,
            Rcode::Refused | Rcode::NotAuth | Rcode::ServFail | Rcode::NotZone
        ) {
            refused = Some(resp.rcode.to_string());
            break;
        }
        for a in &resp.answers {
            if a.rtype == RecordType::Soa {
                soa_seen += 1;
            }
            records.push(record_to_json(a));
        }
        if soa_seen >= 2 {
            break;
        }
        if messages > 5000 {
            return Err(ToolError::Failed("transfer exceeded message limit".into()));
        }
    }

    if let Some(rc) = refused {
        return Ok(json!({
            "zone": zone, "server": server, "success": false,
            "rcode": rc, "records": [], "messages": messages,
            "note": "server refused the transfer (common and correct behavior)",
        }));
    }
    Ok(json!({
        "zone": zone, "server": server,
        "success": soa_seen >= 2,
        "records_count": records.len(),
        "messages": messages,
        "records": records,
    }))
}

/// dnssec_check via JB Shield's validator.
pub async fn dnssec_check(params: &Value) -> Result<Value, ToolError> {
    let name = p_str(params, "name")?;
    let ns = p_str_or(params, "nameserver", "1.1.1.1:53");
    let v = jb_shield::dnssec::DnssecValidator::new(&ns)
        .map_err(|e| ToolError::BadParam("nameserver".into(), e.to_string()))?;
    let r = v.validate_a(&name).await;
    let (state, detail) = match &r {
        jb_shield::dnssec::DnssecResult::Secure => ("secure", Value::Null),
        jb_shield::dnssec::DnssecResult::Insecure => ("insecure", Value::Null),
        jb_shield::dnssec::DnssecResult::Bogus(m) => ("bogus", json!(m)),
        jb_shield::dnssec::DnssecResult::Indeterminate(m) => ("indeterminate", json!(m)),
    };
    Ok(json!({ "name": name, "nameserver": ns, "state": state, "detail": detail }))
}

/// resolver_compare
pub async fn resolver_compare(params: &Value) -> Result<Value, ToolError> {
    let name = p_str(params, "name")?;
    let rtype = parse_type(&p_str_or(params, "type", "A"))?;
    let servers = if params.get("servers").is_some() {
        p_str_list(params, "servers")?
    } else {
        vec![
            "1.1.1.1:53".to_string(),
            "8.8.8.8:53".to_string(),
            "9.9.9.9:53".to_string(),
            "94.140.14.14:53".to_string(),
        ]
    };
    let client = default_client()?;
    let mut results = Vec::new();
    for s in servers {
        let ep = Endpoint::udp(s.clone());
        let row = if ep.validate().is_ok() {
            let t0 = Instant::now();
            match client.query(&ep, &name, rtype).await {
                Ok(res) => {
                    let p = &res.response;
                    json!({
                        "server": s, "ok": true,
                        "latency_ms": t0.elapsed().as_millis() as u64,
                        "rcode": p.rcode.to_string(),
                        "answers": p.answers.iter().map(record_to_json).collect::<Vec<_>>(),
                    })
                }
                Err(e) => json!({ "server": s, "ok": false, "error": e.to_string() }),
            }
        } else {
            json!({ "server": s, "ok": false, "error": "invalid endpoint" })
        };
        results.push(row);
    }
    Ok(json!({ "name": name, "type": rtype.to_string(), "results": results }))
}

/// blacklist_check — loads provided list contents (and/or fetches URLs) into
/// the real matcher and reports the decision.
pub async fn blacklist_check(params: &Value) -> Result<Value, ToolError> {
    use jb_shield::lists::BlockCategory;
    use jb_shield::matcher::Matcher;

    let domain = p_str(params, "domain")?;
    let mut matcher = Matcher::new();
    let mut loaded = Vec::new();

    if let Ok(lists) = p_str_list(params, "lists") {
        for (i, text) in lists.iter().enumerate() {
            let id = format!("inline-{i}");
            let report = matcher.ingest(text, BlockCategory::Custom, "inline", &id);
            loaded.push(json!({ "id": id, "added": report.added, "invalid": report.invalid_lines }));
        }
    }
    if let Ok(urls) = p_str_list(params, "urls") {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()
            .map_err(|e| ToolError::Failed(e.to_string()))?;
        for url in urls {
            match http.get(&url).send().await {
                Ok(resp) if resp.status().is_success() => match resp.text().await {
                    Ok(text) => {
                        let report = matcher.ingest(&text, BlockCategory::Custom, &url, &url);
                        loaded.push(json!({ "id": url, "added": report.added, "invalid": report.invalid_lines }));
                    }
                    Err(e) => loaded.push(json!({ "id": url, "error": e.to_string() })),
                },
                Ok(resp) => loaded.push(json!({ "id": url, "error": format!("HTTP {}", resp.status()) })),
                Err(e) => loaded.push(json!({ "id": url, "error": e.to_string() })),
            }
        }
    }
    if loaded.is_empty() {
        return Err(ToolError::MissingParam("lists or urls".into()));
    }

    let all = [
        BlockCategory::Malware,
        BlockCategory::Phishing,
        BlockCategory::Trackers,
        BlockCategory::Ads,
        BlockCategory::Family,
        BlockCategory::Custom,
        BlockCategory::Rebinding,
    ];
    let hit = matcher.first_match(&domain, &all);
    Ok(json!({
        "domain": domain,
        "lists": loaded,
        "blocked": hit.is_some(),
        "matched": hit.as_ref().map(|h| h.matched.clone()),
        "category": hit.as_ref().map(|h| format!("{:?}", h.category)),
        "list_id": hit.as_ref().map(|h| h.list_id.clone()),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arpa_v4() {
        assert_eq!(ip_to_arpa("8.8.8.8").as_deref(), Some("8.8.8.8.in-addr.arpa"));
    }

    #[test]
    fn arpa_v6() {
        let a = ip_to_arpa("2001:4860:4860::8888").unwrap();
        assert!(a.ends_with(".ip6.arpa"));
        assert!(a.starts_with("8.8.8.8."));
    }

    #[test]
    fn arpa_garbage() {
        assert!(ip_to_arpa("not-an-ip").is_none());
    }

    #[tokio::test]
    async fn lookup_requires_name() {
        let e = lookup(&json!({})).await.unwrap_err();
        assert!(matches!(e, ToolError::MissingParam(_)));
    }

    /// LIVE: real query through real transport.
    #[tokio::test]
    async fn live_lookup_cloudflare_com() {
        let v = lookup(&json!({ "name": "cloudflare.com", "type": "A" }))
            .await
            .expect("lookup");
        assert_eq!(v["rcode"], "NOERROR", "{v}");
        assert!(!v["records"].as_array().unwrap().is_empty(), "{v}");
    }

    /// LIVE: iterative trace must reach an answer.
    #[tokio::test]
    async fn live_trace_example() {
        let v = trace(&json!({ "name": "example.com" })).await.expect("trace");
        assert_eq!(v["complete"], true, "{v}");
        assert!(v["answer"].as_array().map(|a| !a.is_empty()).unwrap_or(false), "{v}");
        assert!(v["hops"].as_array().unwrap().len() >= 2, "expected multiple hops: {v}");
    }

    /// LIVE: PTR for 8.8.8.8.
    #[tokio::test]
    async fn live_ptr_8888() {
        let v = ptr(&json!({ "ip": "8.8.8.8" })).await.expect("ptr");
        let recs = v["records"].as_array().unwrap();
        assert!(!recs.is_empty(), "expected PTR for 8.8.8.8: {v}");
        assert!(recs[0]["data_text"].as_str().unwrap().contains("dns.google"), "{v}");
    }
}
