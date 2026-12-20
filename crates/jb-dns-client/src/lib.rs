//! DNS transports for JB-DNS.
//!
//! Supported protocols — all real, all validated:
//! * **UDP** (RFC 1035) with EDNS size handling and TC-bit detection,
//! * **TCP** (RFC 1035, 2-byte length framing) — automatic retry when UDP
//!   truncates,
//! * **DoT** (RFC 7858) over rustls with **certificate validation always
//!   on** (no insecure mode exists in this crate),
//! * **DoH** (RFC 8484 POST) over reqwest/rustls with certificate
//!   validation always on.
//!
//! Downgrade protection: an endpoint configured with DoT/DoH will never be
//! silently queried over plain UDP — the protocol is part of the endpoint
//! identity.

pub mod bootstrap;
pub mod dot;
pub mod doh;
pub mod tcp;
pub mod udp;

use jb_dns_protocol::{
    build_query, new_query_id, parse_and_validate, ParsedResponse, ProtoError, QueryOptions,
    RecordType,
};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ClientError {
    #[error("timeout after {0:?}")]
    Timeout(Duration),
    #[error("protocol error: {0}")]
    Proto(#[from] ProtoError),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("tls error: {0}")]
    Tls(String),
    #[error("https error: {0}")]
    Http(String),
    #[error("truncated response (TC=1) — TCP retry required")]
    Truncated,
    #[error("no address resolved for {0}")]
    NoAddress(String),
    #[error("bootstrap resolution failed for {0}: {1}")]
    Bootstrap(String, String),
    #[error("invalid endpoint: {0}")]
    InvalidEndpoint(String),
}

/// Wire protocol of an upstream endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Udp,
    Tcp,
    Dot,
    Doh,
}

impl std::fmt::Display for Protocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Protocol::Udp => write!(f, "udp"),
            Protocol::Tcp => write!(f, "tcp"),
            Protocol::Dot => write!(f, "dot"),
            Protocol::Doh => write!(f, "doh"),
        }
    }
}

/// A concrete upstream server to send queries to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Endpoint {
    pub protocol: Protocol,
    /// ip:port for udp/tcp/dot (e.g. "1.1.1.1:853").
    #[serde(default)]
    pub address: String,
    /// TLS server name (SNI + hostname verification) for dot.
    #[serde(default)]
    pub server_name: Option<String>,
    /// Full https URL for doh (e.g. "https://cloudflare-dns.com/dns-query").
    #[serde(default)]
    pub doh_url: Option<String>,
}

impl Endpoint {
    pub fn udp(addr: impl Into<String>) -> Self {
        Self {
            protocol: Protocol::Udp,
            address: addr.into(),
            server_name: None,
            doh_url: None,
        }
    }

    pub fn tcp(addr: impl Into<String>) -> Self {
        Self {
            protocol: Protocol::Tcp,
            address: addr.into(),
            server_name: None,
            doh_url: None,
        }
    }

    pub fn dot(addr: impl Into<String>, server_name: impl Into<String>) -> Self {
        Self {
            protocol: Protocol::Dot,
            address: addr.into(),
            server_name: Some(server_name.into()),
            doh_url: None,
        }
    }

    pub fn doh(url: impl Into<String>) -> Self {
        let url = url.into();
        Self {
            protocol: Protocol::Doh,
            address: String::new(),
            server_name: None,
            doh_url: Some(url),
        }
    }

    pub fn validate(&self) -> Result<(), ClientError> {
        match self.protocol {
            Protocol::Udp | Protocol::Tcp => {
                parse_socket_addr(&self.address).map(|_| ())?;
            }
            Protocol::Dot => {
                parse_socket_addr(&self.address).map(|_| ())?;
                if self.server_name.as_deref().unwrap_or("").is_empty() {
                    return Err(ClientError::InvalidEndpoint(
                        "DoT endpoint requires server_name".into(),
                    ));
                }
            }
            Protocol::Doh => {
                let u = self.doh_url.as_deref().unwrap_or("");
                let parsed = url::Url::parse(u)
                    .map_err(|e| ClientError::InvalidEndpoint(format!("bad doh url: {e}")))?;
                if parsed.scheme() != "https" {
                    return Err(ClientError::InvalidEndpoint(
                        "DoH URL must use https://".into(),
                    ));
                }
            }
        }
        Ok(())
    }

    /// Short label for metrics/logs.
    pub fn label(&self) -> String {
        match self.protocol {
            Protocol::Doh => self.doh_url.clone().unwrap_or_default(),
            _ => self.address.clone(),
        }
    }
}

pub fn parse_socket_addr(s: &str) -> Result<SocketAddr, ClientError> {
    s.parse::<SocketAddr>()
        .map_err(|_| ClientError::InvalidEndpoint(format!("'{s}' is not ip:port")))
}

#[derive(Debug, Clone)]
pub struct ClientConfig {
    pub timeout: Duration,
    /// Additional attempts after the first failure (same endpoint).
    pub retries: u8,
    pub query_options: QueryOptions,
    /// Resolvers used to bootstrap hostnames of DoT/DoH endpoints.
    pub bootstrap: Vec<SocketAddr>,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            timeout: Duration::from_millis(3000),
            retries: 1,
            query_options: QueryOptions::default(),
            bootstrap: vec![
                "1.1.1.1:53".parse().unwrap(),
                "8.8.8.8:53".parse().unwrap(),
            ],
        }
    }
}

/// Result of one successful exchange.
#[derive(Debug, Clone)]
pub struct QueryResult {
    pub response: ParsedResponse,
    pub latency: Duration,
    pub protocol: Protocol,
    pub bytes: usize,
    pub attempts: u8,
}

/// The DNS client: owns shared TLS/HTTP state and executes exchanges.
/// Cheap to clone (TLS/HTTP pools are shared via Arc/internals).
#[derive(Clone)]
pub struct DnsClient {
    cfg: ClientConfig,
    http: reqwest::Client,
    tls: std::sync::Arc<rustls::ClientConfig>,
}

impl DnsClient {
    pub fn new(cfg: ClientConfig) -> Result<Self, ClientError> {
        // rustls 0.23: pin a single process-level CryptoProvider explicitly.
        // (Both `ring` and `aws-lc-rs` may be enabled transitively through
        // reqwest; installing one provider makes that deterministic.)
        static PROVIDER: std::sync::Once = std::sync::Once::new();
        PROVIDER.call_once(|| {
            // Deliberate provider choice: `ring` (pure Rust, no C toolchain).
            // rustls deprecates it for lacking post-quantum KX — revisit when
            // PQ groups are available for ring.
            #[allow(deprecated)]
            let _ = rustls::crypto::ring::default_provider().install_default();
        });

        // Shared HTTPS client for DoH (connection pooling, rustls, webpki roots).
        // HTTP/2 enabled (some DoH front-ends — observed: dns.quad9.net —
        // are h2-only and answer h1.1 with 505); rustls negotiates ALPN and
        // falls back to h1.1 where the server prefers it.
        let http = reqwest::Client::builder()
            .timeout(cfg.timeout)
            .connect_timeout(cfg.timeout)
            .user_agent(concat!("JB-DNS/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| ClientError::Http(e.to_string()))?;

        // DoT client config: system root store, hostname verification on.
        let roots = load_root_certs()?;
        #[allow(deprecated)] // same deliberate ring-provider choice as above
        let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
        let tls = std::sync::Arc::new(
            rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| ClientError::Tls(format!("protocol versions: {e}")))?
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );

        Ok(Self { cfg, http, tls })
    }

    pub fn config(&self) -> &ClientConfig {
        &self.cfg
    }

    /// Send `name`/`rtype` to `endpoint`, applying timeout + retries.
    pub async fn query(
        &self,
        endpoint: &Endpoint,
        name: &str,
        rtype: RecordType,
    ) -> Result<QueryResult, ClientError> {
        endpoint.validate()?;
        let id = new_query_id();
        let wire = build_query(name, rtype, id, &self.cfg.query_options)?;

        let max_attempts = 1 + self.cfg.retries;
        let started = Instant::now();
        let mut last_err = ClientError::Timeout(self.cfg.timeout);

        for attempt in 1..=max_attempts {
            let attempt_start = Instant::now();
            let res = self.exchange_once(endpoint, &wire, id, name, rtype).await;
            match res {
                Ok(mut response) => {
                    // Truncation: escalate to TCP on the same server.
                    if response.truncated && endpoint.protocol == Protocol::Udp {
                        let tcp_ep = Endpoint::tcp(socket_addr_str(endpoint)?);
                        let tcp_wire = build_query(name, rtype, id, &self.cfg.query_options)?;
                        let r2 = self
                            .exchange_once(&tcp_ep, &tcp_wire, id, name, rtype)
                            .await?;
                        return Ok(QueryResult {
                            response: r2,
                            latency: started.elapsed(),
                            protocol: Protocol::Tcp,
                            bytes: 0,
                            attempts: attempt,
                        });
                    }
                    response.truncated = false; // handled
                    return Ok(QueryResult {
                        response,
                        latency: attempt_start.elapsed(),
                        protocol: endpoint.protocol,
                        bytes: wire.len(),
                        attempts: attempt,
                    });
                }
                Err(ClientError::Truncated) => {
                    let tcp_ep = Endpoint::tcp(socket_addr_str(endpoint)?);
                    let tcp_wire = build_query(name, rtype, id, &self.cfg.query_options)?;
                    let r2 = self
                        .exchange_once(&tcp_ep, &tcp_wire, id, name, rtype)
                        .await?;
                    return Ok(QueryResult {
                        response: r2,
                        latency: started.elapsed(),
                        protocol: Protocol::Tcp,
                        bytes: 0,
                        attempts: attempt,
                    });
                }
                Err(e) => {
                    last_err = e;
                    if attempt < max_attempts {
                        // linear backoff: 100ms, 200ms, ...
                        let backoff = std::time::Duration::from_millis(100 * attempt as u64);
                        tokio::time::sleep(backoff).await;
                    }
                }
            }
        }
        Err(last_err)
    }

    /// Transport-level exchange of a pre-built wire query: performs the
    /// exchange (UDP with automatic TCP escalation on TC=1) and returns the
    /// raw response bytes. Used by the DNSSEC validator which constructs its
    /// own messages (DO/CD flags etc.).
    pub async fn exchange_raw(
        &self,
        endpoint: &Endpoint,
        wire: &[u8],
    ) -> Result<Vec<u8>, ClientError> {
        endpoint.validate()?;
        let raw = match endpoint.protocol {
            Protocol::Udp => {
                let r = udp::exchange(endpoint, wire, self.cfg.timeout).await?;
                if r.len() >= 4 && (r[2] & 0x02) != 0 {
                    // TC=1 → escalate to TCP on the same server
                    let tcp_ep = Endpoint::tcp(socket_addr_str(endpoint)?);
                    return tcp::exchange(&tcp_ep, wire, self.cfg.timeout).await;
                }
                r
            }
            Protocol::Tcp => tcp::exchange(endpoint, wire, self.cfg.timeout).await?,
            Protocol::Dot => {
                let addr = parse_socket_addr(&endpoint.address)?;
                let server_name = endpoint.server_name.clone().unwrap_or_default();
                dot::exchange(addr, &server_name, wire, self.cfg.timeout, &self.tls).await?
            }
            Protocol::Doh => doh::exchange(&self.http, endpoint, wire, self.cfg.timeout).await?,
        };
        Ok(raw)
    }

    async fn exchange_once(
        &self,
        endpoint: &Endpoint,
        wire: &[u8],
        id: u16,
        name: &str,
        rtype: RecordType,
    ) -> Result<ParsedResponse, ClientError> {
        let raw = match endpoint.protocol {
            Protocol::Udp => udp::exchange(endpoint, wire, self.cfg.timeout).await?,
            Protocol::Tcp => tcp::exchange(endpoint, wire, self.cfg.timeout).await?,
            Protocol::Dot => {
                let addr = parse_socket_addr(&endpoint.address)?;
                let server_name = endpoint.server_name.clone().unwrap_or_default();
                dot::exchange(addr, &server_name, wire, self.cfg.timeout, &self.tls).await?
            }
            Protocol::Doh => {
                doh::exchange(&self.http, endpoint, wire, self.cfg.timeout).await?
            }
        };
        if raw.len() < 12 {
            return Err(ClientError::Proto(ProtoError::Parse(
                "response too short".into(),
            )));
        }
        let resp = parse_and_validate(name, rtype, id, &raw)?;
        if resp.truncated {
            return Err(ClientError::Truncated);
        }
        Ok(resp)
    }
}

fn socket_addr_str(ep: &Endpoint) -> Result<String, ClientError> {
    Ok(parse_socket_addr(&ep.address)?.to_string())
}

/// Load the platform root certificate store (shared by DoT and tools).
pub fn load_root_certs() -> Result<rustls::RootCertStore, ClientError> {
    let mut roots = rustls::RootCertStore::empty();
    let native = rustls_native_certs::load_native_certs();
    for cert in native.certs {
        // ignore individual bad certs; fail below if none load
        let _ = roots.add(cert);
    }
    if roots.is_empty() {
        return Err(ClientError::Tls(
            "no system root certificates available for TLS validation".into(),
        ));
    }
    Ok(roots)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_validation() {
        assert!(Endpoint::udp("1.1.1.1:53").validate().is_ok());
        assert!(Endpoint::udp("not-an-addr").validate().is_err());
        assert!(Endpoint::dot("1.1.1.1:853", "cloudflare-dns.com").validate().is_ok());
        assert!(Endpoint::dot("1.1.1.1:853", "").validate().is_err());
        assert!(Endpoint::doh("https://cloudflare-dns.com/dns-query").validate().is_ok());
        assert!(Endpoint::doh("http://insecure.example/dns").validate().is_err());
        assert!(Endpoint::doh(":::bad url").validate().is_err());
    }

    #[test]
    fn protocol_display() {
        assert_eq!(Protocol::Doh.to_string(), "doh");
        assert_eq!(Protocol::Dot.to_string(), "dot");
    }

    /// A malicious/misbehaving UDP server that answers with the WRONG id
    /// must be rejected by the client.
    #[tokio::test]
    async fn wrong_id_response_rejected() {
        use tokio::net::UdpSocket;
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            if let Ok((n, src)) = sock.recv_from(&mut buf).await {
                // craft a syntactically valid RESPONSE with the WRONG id:
                // flip id bytes and set the QR bit.
                buf[0] ^= 0xff;
                buf[1] ^= 0xff;
                buf[2] |= 0x80;
                let _ = sock.send_to(&buf[..n], src).await;
            }
        });
        let client = DnsClient::new(ClientConfig {
            timeout: Duration::from_millis(500),
            retries: 0,
            ..Default::default()
        })
        .unwrap();
        let ep = Endpoint::udp(addr.to_string());
        let err = client
            .query(&ep, "example.com", RecordType::A)
            .await
            .unwrap_err();
        assert!(matches!(err, ClientError::Proto(ProtoError::IdMismatch { .. })), "{err:?}");
    }

    /// Timeout is enforced when the server never answers.
    #[tokio::test]
    async fn timeout_enforced() {
        use tokio::net::UdpSocket;
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        // never respond
        let client = DnsClient::new(ClientConfig {
            timeout: Duration::from_millis(300),
            retries: 0,
            ..Default::default()
        })
        .unwrap();
        let ep = Endpoint::udp(addr.to_string());
        let err = client
            .query(&ep, "example.com", RecordType::A)
            .await
            .unwrap_err();
        assert!(matches!(err, ClientError::Timeout(_)), "{err:?}");
    }
}
