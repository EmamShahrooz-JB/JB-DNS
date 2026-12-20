//! Bootstrap resolution: resolving DoT/DoH hostnames without depending on
//! the (possibly hijacked) system resolver.
//!
//! The hostname is looked up by querying the configured bootstrap resolvers
//! directly over UDP. Literal IPs skip the lookup entirely.

use super::{ClientError, ClientConfig, Endpoint};
use jb_dns_protocol::{RecordType};
use std::net::SocketAddr;

/// Resolve `host` to an IPv4/IPv6 address using bootstrap resolvers.
pub async fn resolve_host(cfg: &ClientConfig, host: &str) -> Result<String, ClientError> {
    // literal IP?
    if host.parse::<std::net::IpAddr>().is_ok() {
        return Ok(host.to_string());
    }
    let mut last_err = String::from("no bootstrap resolvers configured");
    for bs in &cfg.bootstrap {
        for rtype in [RecordType::A, RecordType::Aaaa] {
            let ep = Endpoint::udp(bs.to_string());
            let client = super::DnsClient::new(ClientConfig {
                timeout: cfg.timeout,
                retries: 0,
                query_options: cfg.query_options.clone(),
                bootstrap: vec![],
            })
            .map_err(|e| ClientError::Bootstrap(host.to_string(), e.to_string()))?;
            match client.query(&ep, host, rtype).await {
                Ok(res) => {
                    for a in &res.response.answers {
                        if let jb_dns_protocol::RecordData::A { address } = &a.data {
                            return Ok(address.clone());
                        }
                        if let jb_dns_protocol::RecordData::Aaaa { address } = &a.data {
                            return Ok(address.clone());
                        }
                    }
                    last_err = format!("no address records via {bs}");
                }
                Err(e) => last_err = e.to_string(),
            }
        }
    }
    Err(ClientError::Bootstrap(host.to_string(), last_err))
}

/// Given an endpoint whose address field may be a hostname, ensure it is a
/// concrete ip:port (resolving via bootstrap if needed).
pub async fn ensure_ip_endpoint(cfg: &ClientConfig, ep: &Endpoint) -> Result<Endpoint, ClientError> {
    match ep.protocol {
        super::Protocol::Doh => Ok(ep.clone()), // DoH resolves via HTTPS stack
        _ => {
            let addr = ep.address.clone();
            let (host, port) = addr
                .rsplit_once(':')
                .ok_or_else(|| ClientError::InvalidEndpoint(addr.clone()))?;
            if host.parse::<SocketAddr>().is_ok() || host.parse::<std::net::IpAddr>().is_ok() {
                return Ok(ep.clone());
            }
            let ip = resolve_host(cfg, host).await?;
            Ok(Endpoint {
                address: format!("{ip}:{port}"),
                ..ep.clone()
            })
        }
    }
}
