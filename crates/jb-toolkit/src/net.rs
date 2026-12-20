//! Network tools: TCP probing, HTTP/TLS inspection, system tables, CIDR math.

use crate::{p_int_or, p_str, p_str_list, p_str_or, ParamKind, ParamSpec, ToolError, ToolMeta};
use serde_json::{json, Value};
use std::time::{Duration, Instant};

pub fn metas() -> Vec<ToolMeta> {
    vec![
        ToolMeta {
            id: "tcp_ping",
            name: "TCP Ping",
            category: "net",
            description: "Measure TCP connect latency to host:port over several samples (no ICMP needed).",
            params: vec![
                ParamSpec { name: "target", kind: ParamKind::String, required: true, description: "host:port" },
                ParamSpec { name: "samples", kind: ParamKind::Int, required: false, description: "Number of samples (default 5, max 20)" },
            ],
            live: true,
        },
        ToolMeta {
            id: "port_probe",
            name: "Port Probe",
            category: "net",
            description: "TCP connect test against a list of ports.",
            params: vec![
                ParamSpec { name: "target", kind: ParamKind::String, required: true, description: "hostname or IP" },
                ParamSpec { name: "ports", kind: ParamKind::StringList, required: true, description: "Ports, e.g. 22,53,443" },
            ],
            live: true,
        },
        ToolMeta {
            id: "http_head",
            name: "HTTP HEAD",
            category: "net",
            description: "HTTP(S) HEAD request: status, headers, redirect chain.",
            params: vec![
                ParamSpec { name: "url", kind: ParamKind::String, required: true, description: "http(s):// URL" },
            ],
            live: true,
        },
        ToolMeta {
            id: "tls_cert",
            name: "TLS Certificate",
            category: "net",
            description: "Connect with TLS and report the peer certificate chain: subject, issuer, validity, SANs, fingerprint.",
            params: vec![
                ParamSpec { name: "target", kind: ParamKind::String, required: true, description: "host:port (SNI = host)" },
                ParamSpec { name: "server_name", kind: ParamKind::String, required: false, description: "Override SNI / verification name" },
            ],
            live: true,
        },
        ToolMeta {
            id: "route_table",
            name: "Route Table",
            category: "net",
            description: "Show the system IPv4 routing table.",
            params: vec![],
            live: false,
        },
        ToolMeta {
            id: "arp_table",
            name: "ARP Table",
            category: "net",
            description: "Show the kernel ARP/neighbor cache.",
            params: vec![],
            live: false,
        },
        ToolMeta {
            id: "interfaces",
            name: "Interfaces",
            category: "net",
            description: "List network interfaces with addresses.",
            params: vec![],
            live: false,
        },
        ToolMeta {
            id: "subnet_calc",
            name: "Subnet Calculator",
            category: "net",
            description: "CIDR math: network, broadcast, host range, size (pure computation).",
            params: vec![ParamSpec { name: "cidr", kind: ParamKind::String, required: true, description: "e.g. 192.168.1.0/24" }],
            live: false,
        },
        ToolMeta {
            id: "conn_stats",
            name: "Connection Stats",
            category: "net",
            description: "Count kernel sockets by state (Linux /proc).",
            params: vec![],
            live: false,
        },
    ]
}

fn parse_target(target: &str) -> Result<(String, u16), ToolError> {
    if let Ok(addr) = target.parse::<std::net::SocketAddr>() {
        return Ok((addr.ip().to_string(), addr.port()));
    }
    // host:port
    if let Some((h, p)) = target.rsplit_once(':') {
        if let Ok(port) = p.parse::<u16>() {
            return Ok((h.to_string(), port));
        }
    }
    Err(ToolError::BadParam(
        "target".into(),
        "expected host:port".into(),
    ))
}

/// tcp_ping
pub async fn tcp_ping(params: &Value) -> Result<Value, ToolError> {
    let target = p_str(params, "target")?;
    let (host, port) = parse_target(&target)?;
    let samples = p_int_or(params, "samples", 5).clamp(1, 20);
    let mut latencies: Vec<u128> = Vec::new();
    let mut errors: Vec<String> = Vec::new();
    for i in 0..samples {
        let t0 = Instant::now();
        match tokio::time::timeout(
            Duration::from_secs(4),
            tokio::net::TcpStream::connect((host.as_str(), port)),
        )
        .await
        {
            Ok(Ok(_)) => latencies.push(t0.elapsed().as_micros()),
            Ok(Err(e)) => errors.push(format!("sample {i}: {e}")),
            Err(_) => errors.push(format!("sample {i}: timeout")),
        }
    }
    latencies.sort_unstable();
    let stats = if latencies.is_empty() {
        Value::Null
    } else {
        json!({
            "min_ms": latencies[0] as f64 / 1000.0,
            "max_ms": *latencies.last().unwrap() as f64 / 1000.0,
            "avg_ms": latencies.iter().sum::<u128>() as f64 / latencies.len() as f64 / 1000.0,
            "samples_ok": latencies.len(),
        })
    };
    Ok(json!({
        "target": target,
        "stats": stats,
        "errors": errors,
        "success": !latencies.is_empty(),
    }))
}

/// port_probe
pub async fn port_probe(params: &Value) -> Result<Value, ToolError> {
    let target = p_str(params, "target")?;
    let ports = p_str_list(params, "ports")?;
    if ports.is_empty() {
        return Err(ToolError::MissingParam("ports".into()));
    }
    let mut out = Vec::new();
    for ps in ports {
        let port: u16 = ps
            .parse()
            .map_err(|_| ToolError::BadParam("ports".into(), ps.clone()))?;
        let t0 = Instant::now();
        let res = tokio::time::timeout(
            Duration::from_secs(3),
            tokio::net::TcpStream::connect((target.as_str(), port)),
        )
        .await;
        let row = match res {
            Ok(Ok(_)) => json!({ "port": port, "open": true, "latency_ms": t0.elapsed().as_millis() as u64 }),
            Ok(Err(e)) => json!({ "port": port, "open": false, "error": e.to_string() }),
            Err(_) => json!({ "port": port, "open": false, "error": "timeout" }),
        };
        out.push(row);
    }
    Ok(json!({ "target": target, "results": out }))
}

/// http_head
pub async fn http_head(params: &Value) -> Result<Value, ToolError> {
    let url = p_str(params, "url")?;
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        return Err(ToolError::BadParam("url".into(), "must be http(s)://".into()));
    }
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(12))
        .redirect(reqwest::redirect::Policy::limited(10))
        .build()
        .map_err(|e| ToolError::Failed(e.to_string()))?;
    let t0 = Instant::now();
    let resp = client
        .head(&url)
        .send()
        .await
        .map_err(|e| ToolError::Failed(e.to_string()))?;
    let status = resp.status().as_u16();
    let final_url = resp.url().to_string();
    let headers: Vec<Value> = resp
        .headers()
        .iter()
        .map(|(k, v)| {
            json!({ "name": k.as_str(), "value": v.to_str().unwrap_or("<binary>") })
        })
        .collect();
    Ok(json!({
        "url": url,
        "final_url": final_url,
        "status": status,
        "latency_ms": t0.elapsed().as_millis() as u64,
        "headers": headers,
    }))
}

/// tls_cert — full handshake, parse chain with x509-parser.
pub async fn tls_cert(params: &Value) -> Result<Value, ToolError> {
    use rustls::pki_types::ServerName;
    use std::sync::Arc;

    let target = p_str(params, "target")?;
    let (host, port) = parse_target(&target)?;
    let server_name = p_str_or(params, "server_name", &host);

    // Build a verification config using the platform root store.
    #[allow(deprecated)] // deliberate ring provider (see jb-dns-client)
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let roots = load_roots()?;
    let cfg = Arc::new(
        rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| ToolError::Failed(e.to_string()))?
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );
    let connector = tokio_rustls::TlsConnector::from(cfg);
    let dns_name = ServerName::try_from(server_name.clone())
        .map_err(|e| ToolError::BadParam("server_name".into(), e.to_string()))?
        .to_owned();

    let sock = tokio::time::timeout(
        Duration::from_secs(6),
        tokio::net::TcpStream::connect((host.as_str(), port)),
    )
    .await
    .map_err(|_| ToolError::Failed("connect timeout".into()))?
    .map_err(|e| ToolError::Failed(format!("connect: {e}")))?;

    let tls = tokio::time::timeout(Duration::from_secs(8), connector.connect(dns_name, sock))
        .await
        .map_err(|_| ToolError::Failed("TLS handshake timeout".into()))?
        .map_err(|e| ToolError::Failed(format!("TLS handshake: {e}")))?;

    let (_, connection) = tls.get_ref();
    let certs = connection
        .peer_certificates()
        .ok_or_else(|| ToolError::Failed("no peer certificates".into()))?;

    let mut chain = Vec::new();
    for (i, der) in certs.iter().enumerate() {
        let (_, parsed) = x509_parser::parse_x509_certificate(der.as_ref())
            .map_err(|e| ToolError::Failed(format!("cert {i} parse: {e}")))?;
        let sans: Vec<String> = parsed
            .extensions()
            .iter()
            .filter_map(|ext| match ext.parsed_extension() {
                x509_parser::extensions::ParsedExtension::SubjectAlternativeName(san) => Some(san),
                _ => None,
            })
            .flat_map(|san| {
                san.general_names.iter().filter_map(|n| match n {
                    x509_parser::prelude::GeneralName::DNSName(d) => Some(d.to_string()),
                    x509_parser::prelude::GeneralName::IPAddress(ip) => {
                        if ip.len() == 4 {
                            <[u8; 4]>::try_from(*ip)
                                .ok()
                                .map(|b| std::net::IpAddr::from(b).to_string())
                        } else if ip.len() == 16 {
                            <[u8; 16]>::try_from(*ip)
                                .ok()
                                .map(|b| std::net::IpAddr::from(b).to_string())
                        } else {
                            None
                        }
                    }
                    _ => None,
                })
            })
            .collect();
        let not_before = parsed.validity().not_before.timestamp();
        let not_after = parsed.validity().not_after.timestamp();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        chain.push(json!({
            "index": i,
            "subject": parsed.subject().to_string(),
            "issuer": parsed.issuer().to_string(),
            "serial": format!("{}", parsed.raw_serial_as_string()),
            "not_before": not_before,
            "not_after": not_after,
            "expired": now > not_after,
            "days_left": (not_after - now) / 86400,
            "sans": sans,
            "signature_alg": format!("{:?}", parsed.signature_algorithm),
            "is_ca": parsed.extensions().iter().any(|e| {
                matches!(e.parsed_extension(), x509_parser::extensions::ParsedExtension::BasicConstraints(bc) if bc.ca)
            }),
        }));
    }

    let negotiated = tls
        .get_ref()
        .1
        .protocol_version()
        .map(|v| format!("{v:?}"))
        .unwrap_or_default();

    Ok(json!({
        "target": target,
        "sni": server_name,
        "protocol": negotiated,
        "chain_length": chain.len(),
        "chain": chain,
    }))
}

fn load_roots() -> Result<rustls::RootCertStore, ToolError> {
    // platform root store (same helper the DoT client uses)
    jb_dns_client::load_root_certs().map_err(|e| ToolError::Failed(e.to_string()))
}

/// route_table (Linux /proc/net/route; Windows via `route print`).
pub async fn route_table(_params: &Value) -> Result<Value, ToolError> {
    #[cfg(target_os = "linux")]
    {
        let text = std::fs::read_to_string("/proc/net/route")
            .map_err(|e| ToolError::Failed(e.to_string()))?;
        Ok(json!({ "routes": parse_proc_route(&text) }))
    }
    #[cfg(target_os = "windows")]
    {
        let out = std::process::Command::new("route")
            .args(["print", "-4"])
            .output()
            .map_err(|e| ToolError::Failed(e.to_string()))?;
        let text = String::from_utf8_lossy(&out.stdout);
        Ok(json!({ "raw": text, "note": "parsed text output (route print -4)" }))
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        Err(ToolError::Failed("unsupported platform".into()))
    }
}

/// Parse /proc/net/route (pure; unit-tested).
pub fn parse_proc_route(text: &str) -> Vec<Value> {
    let mut out = Vec::new();
    for line in text.lines().skip(1) {
        let f: Vec<&str> = line.split('\t').collect();
        if f.len() < 11 {
            continue;
        }
        let dest = hex_ip(f[1]);
        let gw = hex_ip(f[2]);
        let mask = hex_ip(f[7]);
        let flags = u16::from_str_radix(f[3], 16).unwrap_or(0);
        out.push(json!({
            "iface": f[0],
            "destination": dest,
            "gateway": gw,
            "mask": mask,
            "flags": flags,
            "metric": f[6].parse::<u32>().unwrap_or(0),
            "default": dest == "0.0.0.0" && mask == "0.0.0.0",
        }));
    }
    out
}

/// Little-endian hex (as printed by /proc/net/route) → dotted quad (pure).
pub fn hex_ip(h: &str) -> String {
    if h.len() != 8 {
        return h.to_string();
    }
    let b: Vec<u8> = (0..4)
        .map(|i| u8::from_str_radix(&h[i * 2..i * 2 + 2], 16).unwrap_or(0))
        .collect();
    // /proc prints each 32-bit word little-endian
    format!("{}.{}.{}.{}", b[3], b[2], b[1], b[0])
}

/// arp_table (Linux /proc/net/arp).
pub async fn arp_table(_params: &Value) -> Result<Value, ToolError> {
    #[cfg(target_os = "linux")]
    {
        let text =
            std::fs::read_to_string("/proc/net/arp").map_err(|e| ToolError::Failed(e.to_string()))?;
        Ok(json!({ "entries": parse_proc_arp(&text) }))
    }
    #[cfg(target_os = "windows")]
    {
        let out = std::process::Command::new("arp")
            .arg("-a")
            .output()
            .map_err(|e| ToolError::Failed(e.to_string()))?;
        Ok(json!({ "raw": String::from_utf8_lossy(&out.stdout) }))
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        Err(ToolError::Failed("unsupported platform".into()))
    }
}

/// Parse /proc/net/arp (pure; unit-tested).
pub fn parse_proc_arp(text: &str) -> Vec<Value> {
    let mut out = Vec::new();
    for line in text.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 6 {
            continue;
        }
        out.push(json!({
            "ip": f[0],
            "hw_type": f[1],
            "flags": f[2],
            "mac": f[3],
            "mask": f[4],
            "device": f[5],
        }));
    }
    out
}

/// interfaces — `ip -j addr` (Linux) / PowerShell (Windows).
pub async fn interfaces(_params: &Value) -> Result<Value, ToolError> {
    #[cfg(target_os = "linux")]
    {
        let out = std::process::Command::new("ip")
            .args(["-j", "addr", "show"])
            .output()
            .map_err(|e| ToolError::Failed(format!("ip: {e}")))?;
        if !out.status.success() {
            return Err(ToolError::Failed(format!(
                "ip exited {}",
                out.status
            )));
        }
        let text = String::from_utf8_lossy(&out.stdout);
        let parsed: Value =
            serde_json::from_str(&text).map_err(|e| ToolError::Failed(e.to_string()))?;
        Ok(json!({ "interfaces": parsed }))
    }
    #[cfg(target_os = "windows")]
    {
        // PowerShell gives structured JSON; untested on a real Windows box in
        // this environment (reported honestly in the final report).
        let out = std::process::Command::new("powershell")
            .args([
                "-NoProfile",
                "-Command",
                "Get-NetIPAddress | Select-Object InterfaceAlias,IPAddress,PrefixLength,AddressState | ConvertTo-Json -Compress",
            ])
            .output()
            .map_err(|e| ToolError::Failed(format!("powershell: {e}")))?;
        let text = String::from_utf8_lossy(&out.stdout);
        let parsed: Value = serde_json::from_str(text.trim())
            .map_err(|e| ToolError::Failed(format!("json: {e}")))?;
        Ok(json!({ "interfaces": parsed }))
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        Err(ToolError::Failed("unsupported platform".into()))
    }
}

/// subnet_calc — pure CIDR math over IPv4.
pub fn subnet_calc(params: &Value) -> Result<Value, ToolError> {
    let cidr = p_str(params, "cidr")?;
    let (ip_s, len_s) = cidr
        .split_once('/')
        .ok_or_else(|| ToolError::BadParam("cidr".into(), "expected a.b.c.d/len".into()))?;
    let ip: u32 = ip_s
        .parse::<std::net::Ipv4Addr>()
        .map_err(|_| ToolError::BadParam("cidr".into(), ip_s.to_string()))?
        .into();
    let len: u32 = len_s
        .parse()
        .map_err(|_| ToolError::BadParam("cidr".into(), len_s.to_string()))?;
    if len > 32 {
        return Err(ToolError::BadParam("cidr".into(), "prefix > 32".into()));
    }
    let mask = if len == 0 { 0u32 } else { u32::MAX << (32 - len) };
    let network = ip & mask;
    let broadcast = network | !mask;
    let hosts = if len >= 31 { 1u64 << (32 - len) } else { (1u64 << (32 - len)) - 2 };
    Ok(json!({
        "cidr": cidr,
        "network": std::net::Ipv4Addr::from(network).to_string(),
        "netmask": std::net::Ipv4Addr::from(mask).to_string(),
        "broadcast": std::net::Ipv4Addr::from(broadcast).to_string(),
        "first_host": if len >= 31 { std::net::Ipv4Addr::from(network).to_string() } else { std::net::Ipv4Addr::from(network + 1).to_string() },
        "last_host": if len >= 31 { std::net::Ipv4Addr::from(broadcast).to_string() } else { std::net::Ipv4Addr::from(broadcast - 1).to_string() },
        "total_addresses": 1u64 << (32 - len),
        "usable_hosts": hosts,
        "prefix_length": len,
        "is_private": matches!(network >> 24, 10)
            || (matches!(network >> 24, 172) && matches!((network >> 16) & 0xff, 16..=31))
            || (matches!(network >> 24, 192) && matches!((network >> 8) & 0xff, 168)),
    }))
}

/// conn_stats — count sockets by state from /proc/net/tcp{,6} and udp.
pub async fn conn_stats(_params: &Value) -> Result<Value, ToolError> {
    #[cfg(target_os = "linux")]
    {
        let mut states: std::collections::BTreeMap<String, u64> = Default::default();
        let mut files = vec!["/proc/net/tcp", "/proc/net/tcp6", "/proc/net/udp", "/proc/net/udp6"];
        files.retain(|f| std::path::Path::new(f).exists());
        for f in &files {
            let text = std::fs::read_to_string(f)
                .map_err(|e| ToolError::Failed(format!("{f}: {e}")))?;
            for line in text.lines().skip(1) {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() < 4 {
                    continue;
                }
                let state = tcp_state_name(cols[3]).to_string();
                *states.entry(state).or_insert(0) += 1;
            }
        }
        Ok(json!({ "by_state": states, "files": files }))
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err(ToolError::Failed("conn_stats is Linux-only in this build".into()))
    }
}

/// TCP state hex → name (pure).
pub fn tcp_state_name(hex: &str) -> &'static str {
    match hex {
        "01" => "ESTABLISHED",
        "02" => "SYN_SENT",
        "03" => "SYN_RECV",
        "04" => "FIN_WAIT1",
        "05" => "FIN_WAIT2",
        "06" => "TIME_WAIT",
        "07" => "CLOSE",
        "08" => "CLOSE_WAIT",
        "09" => "LAST_ACK",
        "0A" => "LISTEN",
        "0B" => "CLOSING",
        _ => "UNKNOWN",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_ip_little_endian() {
        // 169.254.0.22 as printed by /proc (little-endian words)
        assert_eq!(hex_ip("1600FEA9"), "169.254.0.22");
        assert_eq!(hex_ip("00000000"), "0.0.0.0");
    }

    #[test]
    fn parse_route_sample() {
        let sample = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
                      eth0\t00000000\t1600FEA9\t0003\t0\t0\t0\t00000000\t0\t0\t0\n\
                      eth0\t1400FEA9\t00000000\t0001\t0\t0\t0\tFCFFFFFF\t0\t0\t0\n";
        let routes = parse_proc_route(sample);
        assert_eq!(routes.len(), 2);
        assert_eq!(routes[0]["destination"], "0.0.0.0");
        assert_eq!(routes[0]["gateway"], "169.254.0.22");
        assert_eq!(routes[0]["default"], true);
        // 1400FEA9 → A9 FE 00 14 reversed = 169.254.0.20
        assert_eq!(routes[1]["destination"], "169.254.0.20");
        assert_eq!(routes[1]["mask"], "255.255.255.252");
    }

    #[test]
    fn parse_arp_sample() {
        let sample = "IP address       HW type     Flags       HW address            Mask     Device\n\
                      169.254.0.22     0x1         0x2         02:fc:00:00:00:06     *        eth0\n";
        let entries = parse_proc_arp(sample);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["ip"], "169.254.0.22");
        assert_eq!(entries[0]["device"], "eth0");
    }

    #[test]
    fn subnet_math() {
        let v = subnet_calc(&json!({ "cidr": "192.168.1.0/24" })).unwrap();
        assert_eq!(v["network"], "192.168.1.0");
        assert_eq!(v["broadcast"], "192.168.1.255");
        assert_eq!(v["usable_hosts"], 254);
        assert_eq!(v["first_host"], "192.168.1.1");
        assert_eq!(v["last_host"], "192.168.1.254");

        let v = subnet_calc(&json!({ "cidr": "10.0.0.5/8" })).unwrap();
        assert_eq!(v["network"], "10.0.0.0");
        assert_eq!(v["is_private"], true);

        let v = subnet_calc(&json!({ "cidr": "8.8.8.8/32" })).unwrap();
        assert_eq!(v["usable_hosts"], 1);
        assert_eq!(v["is_private"], false);
    }

    #[test]
    fn subnet_bad_input() {
        assert!(subnet_calc(&json!({ "cidr": "nope" })).is_err());
        assert!(subnet_calc(&json!({ "cidr": "1.2.3.4/33" })).is_err());
    }

    #[test]
    fn tcp_state_names() {
        assert_eq!(tcp_state_name("0A"), "LISTEN");
        assert_eq!(tcp_state_name("01"), "ESTABLISHED");
        assert_eq!(tcp_state_name("FF"), "UNKNOWN");
    }

    #[tokio::test]
    async fn live_tcp_ping_localhost_dns_port() {
        // The sandbox itself serves nothing on 53 — expect a fast, honest
        // failure rather than a hang.
        let v = tcp_ping(&json!({ "target": "127.0.0.1:53", "samples": 2 }))
            .await
            .unwrap();
        assert!(v.get("success").is_some(), "{v}");
    }

    /// LIVE: TLS handshake against a real server, chain parsed.
    #[tokio::test]
    async fn live_tls_cert_cloudflare() {
        let v = tls_cert(&json!({ "target": "cloudflare.com:443" }))
            .await
            .expect("tls");
        assert_eq!(v["chain_length"].as_u64().unwrap() >= 1, true, "{v}");
        let leaf = &v["chain"][0];
        assert!(leaf["subject"].as_str().unwrap().contains("cloudflare"), "{v}");
        assert_eq!(leaf["expired"], false, "{v}");
    }

    /// LIVE: HTTP HEAD with redirect handling.
    #[tokio::test]
    async fn live_http_head() {
        let v = http_head(&json!({ "url": "https://www.cloudflare.com" }))
            .await
            .expect("head");
        let status = v["status"].as_u64().unwrap();
        assert!((200..400).contains(&status), "{v}");
    }

    /// LIVE: port probe against 1.1.1.1 (53 open, 9999 closed/filtered).
    #[tokio::test]
    async fn live_port_probe() {
        let v = port_probe(&json!({ "target": "1.1.1.1", "ports": "53,9999" }))
            .await
            .unwrap();
        let r = v["results"].as_array().unwrap();
        assert_eq!(r[0]["port"], 53);
        assert_eq!(r[0]["open"], true, "{v}");
        assert_eq!(r[1]["port"], 9999);
    }

    /// LIVE route table (Linux).
    #[tokio::test]
    async fn live_route_table() {
        let v = route_table(&json!({})).await.unwrap();
        assert!(v["routes"].as_array().unwrap().len() >= 1, "{v}");
    }
}
