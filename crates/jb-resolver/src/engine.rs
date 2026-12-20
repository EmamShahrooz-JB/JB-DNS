//! The smart resolver engine: selection policies, racing, failover, probes.

use crate::directory::ResolverInfo;
use crate::health::{HealthSnapshot, HealthState};
use futures::stream::{FuturesUnordered, StreamExt};
use jb_dns_client::{ClientConfig, DnsClient, Endpoint, Protocol};
use jb_dns_protocol::{ParsedResponse, RecordType};
use serde::Serialize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::RwLock;
use std::time::Instant;
use thiserror::Error;

pub use jb_config::SelectionMode;

#[derive(Debug, Error)]
pub enum ResolveError {
    #[error("all resolvers failed: {0}")]
    AllFailed(String),
    #[error("no resolvers configured")]
    NoResolvers,
    #[error("pinned resolver '{0}' is unavailable")]
    PinnedUnavailable(String),
    #[error("client: {0}")]
    Client(#[from] jb_dns_client::ClientError),
}

#[derive(Debug, Clone, Serialize)]
pub struct ResolveOutcome {
    pub response: ParsedResponse,
    pub resolver_id: String,
    pub resolver_name: String,
    pub endpoint: String,
    pub protocol: Protocol,
    pub latency_ms: u64,
    pub attempts: u8,
    pub raced: bool,
}

#[derive(Debug, Default, Serialize)]
pub struct EngineStats {
    pub total_queries: u64,
    pub successful_queries: u64,
    pub failed_queries: u64,
    pub total_latency_ms: u64,
    pub racing_wins: u64,
    pub failovers: u64,
}

impl EngineStats {
    pub fn avg_latency_ms(&self) -> f64 {
        if self.successful_queries == 0 {
            0.0
        } else {
            self.total_latency_ms as f64 / self.successful_queries as f64
        }
    }
}

struct Entry {
    info: ResolverInfo,
    health: RwLock<HealthState>,
    /// Ordered candidate endpoints (protocol preference applied).
    endpoints: Vec<Endpoint>,
}

#[derive(Debug, Clone)]
pub struct EngineConfig {
    pub mode: SelectionMode,
    pub racing_candidates: usize,
    /// Protocol preference, e.g. ["doh","dot","udp","tcp"].
    pub protocol_preference: Vec<String>,
    pub client: ClientConfig,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            mode: SelectionMode::Adaptive,
            racing_candidates: 2,
            protocol_preference: vec![
                "doh".into(),
                "dot".into(),
                "udp".into(),
                "tcp".into(),
            ],
            client: ClientConfig::default(),
        }
    }
}

pub struct ResolverEngine {
    entries: Vec<Entry>,
    cfg: EngineConfig,
    /// Current selection mode (interior mutability: hosts switch modes
    /// through a shared handle while queries are in flight).
    mode: RwLock<SelectionMode>,
    pinned: RwLock<Option<String>>,
    client: DnsClient,
    total: AtomicU64,
    successful: AtomicU64,
    failed: AtomicU64,
    latency_sum: AtomicU64,
    racing_wins: AtomicU64,
    failovers: AtomicU64,
}

impl ResolverEngine {
    pub fn new(infos: Vec<ResolverInfo>, cfg: EngineConfig) -> Result<Self, ResolveError> {
        let client = DnsClient::new(cfg.client.clone()).map_err(ResolveError::Client)?;
        let entries = infos
            .into_iter()
            .map(|info| {
                let endpoints = build_endpoints(&info, &cfg.protocol_preference);
                Entry {
                    info,
                    health: RwLock::new(HealthState::default()),
                    endpoints,
                }
            })
            .filter(|e| !e.endpoints.is_empty())
            .collect::<Vec<_>>();
        if entries.is_empty() {
            return Err(ResolveError::NoResolvers);
        }
        Ok(Self {
            entries,
            mode: RwLock::new(cfg.mode.clone()),
            cfg,
            pinned: RwLock::new(None),
            client,
            total: AtomicU64::new(0),
            successful: AtomicU64::new(0),
            failed: AtomicU64::new(0),
            latency_sum: AtomicU64::new(0),
            racing_wins: AtomicU64::new(0),
            failovers: AtomicU64::new(0),
        })
    }

    pub fn mode(&self) -> SelectionMode {
        self.mode.read().unwrap().clone()
    }

    pub fn set_mode(&self, mode: SelectionMode) {
        *self.mode.write().unwrap() = mode;
    }

    pub fn pin(&self, id: Option<String>) {
        *self.pinned.write().unwrap() = id;
    }

    pub fn pinned(&self) -> Option<String> {
        self.pinned.read().unwrap().clone()
    }

    pub fn resolver_ids(&self) -> Vec<String> {
        self.entries.iter().map(|e| e.info.id.clone()).collect()
    }

    pub fn infos(&self) -> Vec<ResolverInfo> {
        self.entries.iter().map(|e| e.info.clone()).collect()
    }

    pub fn health_snapshots(&self) -> Vec<HealthSnapshot> {
        self.entries
            .iter()
            .map(|e| {
                e.health
                    .read()
                    .unwrap()
                    .snapshot(&e.info.id)
            })
            .collect()
    }

    pub fn stats(&self) -> EngineStats {
        EngineStats {
            total_queries: self.total.load(Ordering::Relaxed),
            successful_queries: self.successful.load(Ordering::Relaxed),
            failed_queries: self.failed.load(Ordering::Relaxed),
            total_latency_ms: self.latency_sum.load(Ordering::Relaxed),
            racing_wins: self.racing_wins.load(Ordering::Relaxed),
            failovers: self.failovers.load(Ordering::Relaxed),
        }
    }

    /// Ranked candidate indexes (best score first). Unavailable resolvers are
    /// excluded unless everything is unavailable (then we still try — a last
    /// resort beats no answer).
    fn ranked(&self) -> Vec<usize> {
        let mut idx: Vec<usize> = (0..self.entries.len()).collect();
        idx.sort_by(|&a, &b| {
            let sa = self.entries[a].health.read().unwrap().score();
            let sb = self.entries[b].health.read().unwrap().score();
            sa.partial_cmp(&sb)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.cmp(&b))
        });
        let any_available = idx
            .iter()
            .any(|&i| self.entries[i].health.read().unwrap().available());
        if any_available {
            idx.retain(|&i| self.entries[i].health.read().unwrap().available());
        }
        idx
    }

    /// Resolve `name`/`rtype` according to the configured selection mode.
    pub async fn resolve(&self, name: &str, rtype: RecordType) -> Result<ResolveOutcome, ResolveError> {
        self.total.fetch_add(1, Ordering::Relaxed);
        let ranked = self.ranked();
        if ranked.is_empty() {
            return Err(ResolveError::NoResolvers);
        }

        match self.mode() {
            SelectionMode::Manual => {
                let pinned = self.pinned.read().unwrap().clone();
                let target = match pinned {
                    Some(pid) => ranked
                        .iter()
                        .copied()
                        .find(|&i| self.entries[i].info.id == pid)
                        .ok_or_else(|| ResolveError::PinnedUnavailable(pid))?,
                    None => ranked[0],
                };
                let o = self.attempt(target, name, rtype).await?;
                Ok(self.finish(o, false))
            }
            SelectionMode::Adaptive => {
                let mut last_err = ResolveError::AllFailed("no attempt made".into());
                let mut tried = 0usize;
                for &i in &ranked {
                    tried += 1;
                    match self.attempt(i, name, rtype).await {
                        Ok(o) => {
                            if tried > 1 {
                                self.failovers.fetch_add(1, Ordering::Relaxed);
                            }
                            return Ok(self.finish(o, false));
                        }
                        Err(e) => last_err = e,
                    }
                }
                Err(last_err)
            }
            SelectionMode::Racing => {
                let n = self.cfg.racing_candidates.clamp(2, ranked.len().max(2));
                let n = n.min(ranked.len());
                let mut futs = FuturesUnordered::new();
                for &i in &ranked[..n] {
                    futs.push(self.attempt(i, name, rtype));
                }
                let mut last_err = ResolveError::AllFailed("racing produced no answer".into());
                while let Some(res) = futs.next().await {
                    match res {
                        // success: cancel remaining racers by dropping the stream
                        Ok(o) => return Ok(self.finish(o, true)),
                        Err(e) => last_err = e,
                    }
                }
                Err(last_err)
            }
        }
    }

    fn finish(&self, mut o: ResolveOutcome, raced: bool) -> ResolveOutcome {
        o.raced = raced;
        self.successful.fetch_add(1, Ordering::Relaxed);
        self.latency_sum.fetch_add(o.latency_ms, Ordering::Relaxed);
        if raced {
            self.racing_wins.fetch_add(1, Ordering::Relaxed);
        }
        o
    }

    /// One resolver attempt: iterate its endpoints in order, record health.
    async fn attempt(&self, idx: usize, name: &str, rtype: RecordType) -> Result<ResolveOutcome, ResolveError> {
        let entry = &self.entries[idx];
        let mut last_err: Option<jb_dns_client::ClientError> = None;
        // cap endpoint tries per attempt to keep latency bounded
        for ep in entry.endpoints.iter().take(3) {
            match self.client.query(ep, name, rtype).await {
                Ok(res) => {
                    let ms = res.latency.as_millis() as u64;
                    entry
                        .health
                        .write()
                        .unwrap()
                        .record_success(res.latency.as_secs_f64() * 1000.0);
                    return Ok(ResolveOutcome {
                        response: res.response,
                        resolver_id: entry.info.id.clone(),
                        resolver_name: entry.info.name.clone(),
                        endpoint: ep.label(),
                        protocol: ep.protocol,
                        latency_ms: ms,
                        attempts: res.attempts,
                        raced: false,
                    });
                }
                Err(e) => {
                    // A truncated-then-TCP success is handled inside client;
                    // here we just record the failure for this endpoint.
                    last_err = Some(e);
                }
            }
        }
        let err = last_err
            .map(|e| e.to_string())
            .unwrap_or_else(|| "no endpoints".into());
        entry.health.write().unwrap().record_failure(&err);
        self.failed.fetch_add(1, Ordering::Relaxed);
        Err(ResolveError::AllFailed(format!(
            "{}: {err}",
            entry.info.id
        )))
    }

    /// Probe every resolver concurrently with a real DNS query and refresh
    /// health state from the measurements.
    pub async fn probe_all(&self) -> Vec<HealthSnapshot> {
        let mut futs = FuturesUnordered::new();
        for e in &self.entries {
            futs.push(self.probe_one(e));
        }
        while futs.next().await.is_some() {}
        self.health_snapshots()
    }

    async fn probe_one(&self, e: &Entry) {
        let started = Instant::now();
        let res = match e.endpoints.first() {
            Some(ep) => self.client.query(ep, "example.com", RecordType::A).await,
            None => Err(jb_dns_client::ClientError::InvalidEndpoint(
                "no endpoint".into(),
            )),
        };
        match res {
            Ok(_) => {
                e.health
                    .write()
                    .unwrap()
                    .record_success(started.elapsed().as_secs_f64() * 1000.0);
            }
            Err(err) => {
                e.health.write().unwrap().record_failure(&err.to_string());
            }
        }
    }

    /// Replace the resolver set (e.g. after directory reload) keeping stats.
    pub fn reload(&mut self, infos: Vec<ResolverInfo>) -> Result<(), ResolveError> {
        let client = DnsClient::new(self.cfg.client.clone()).map_err(ResolveError::Client)?;
        let entries = infos
            .into_iter()
            .map(|info| {
                let endpoints = build_endpoints(&info, &self.cfg.protocol_preference);
                Entry {
                    info,
                    health: RwLock::new(HealthState::default()),
                    endpoints,
                }
            })
            .filter(|e| !e.endpoints.is_empty())
            .collect::<Vec<_>>();
        if entries.is_empty() {
            return Err(ResolveError::NoResolvers);
        }
        self.entries = entries;
        self.client = client;
        Ok(())
    }
}

/// Build the ordered endpoint list for a resolver according to the
/// protocol preference.
pub fn build_endpoints(info: &ResolverInfo, preference: &[String]) -> Vec<Endpoint> {
    let mut out = Vec::new();
    for p in preference {
        match p.as_str() {
            "doh" => {
                for u in &info.doh {
                    out.push(Endpoint::doh(u.clone()));
                }
            }
            "dot" => {
                for d in &info.dot {
                    out.push(Endpoint::dot(d.address.clone(), d.server_name.clone()));
                }
            }
            "udp" => {
                let port = info.udp_port.unwrap_or(53);
                for a in &info.ipv4 {
                    out.push(Endpoint::udp(format!("{a}:{port}")));
                }
                for a in &info.ipv6 {
                    out.push(Endpoint::udp(format!("[{a}]:{port}")));
                }
            }
            "tcp" => {
                let port = info.udp_port.unwrap_or(53);
                for a in &info.ipv4 {
                    out.push(Endpoint::tcp(format!("{a}:{port}")));
                }
                for a in &info.ipv6 {
                    out.push(Endpoint::tcp(format!("[{a}]:{port}")));
                }
            }
            _ => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use std::time::Duration;
    use super::*;
    use jb_dns_protocol::{RecordData, ResolvedRecord, Rcode};
    use tokio::net::UdpSocket;

    /// Minimal DNS responder: answers every A query with 5.6.7.8 (or a
    /// configurable IP), echoing the query id/question. Hand-built wire
    /// bytes — no third-party server code.
    async fn spawn_mock_resolver(ip_last: u8, delay_ms: u64, drop_: bool) -> String {
        let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            let mut buf = [0u8; 1500];
            loop {
                let Ok((n, src)) = sock.recv_from(&mut buf).await else {
                    break;
                };
                if drop_ {
                    continue; // simulate dead resolver
                }
                if delay_ms > 0 {
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                }
                let q = &buf[..n];
                if n < 12 {
                    continue;
                }
                // locate the end of the question section (skip any EDNS OPT)
                let mut i = 12usize;
                while i < n && q[i] != 0 {
                    i += 1 + q[i] as usize;
                }
                if i >= n {
                    continue;
                }
                i += 1; // root label
                i += 4; // qtype + qclass
                if i > n {
                    continue;
                }
                let mut resp = Vec::with_capacity(i + 16);
                resp.extend_from_slice(&q[0..2]); // id
                resp.extend_from_slice(&[0x81, 0x80]); // QR|RD|RA, NOERROR
                resp.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 0]); // qd=1 an=1
                resp.extend_from_slice(&q[12..i]); // question only (no OPT)
                                                 // answer: pointer to qname, TYPE A, CLASS IN, TTL 60, 4 bytes
                resp.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, ip_last]);
                let _ = sock.send_to(&resp, src).await;
            }
        });
        addr
    }

    fn udp_info(id: &str, addr: &str) -> ResolverInfo {
        let (ip, port) = addr.rsplit_once(':').unwrap();
        let port: u16 = port.parse().unwrap();
        ResolverInfo {
            id: id.into(),
            provider: "mock".into(),
            name: id.into(),
            description: String::new(),
            ipv4: vec![ip.to_string()],
            ipv6: vec![],
            udp_port: Some(port),
            doh: vec![],
            dot: vec![],
            doq: None,
            protocols: vec!["udp".into(), "tcp".into()],
            dnssec: false,
            filtering: Default::default(),
            category: "public".into(),
            geographic: vec!["global".into()],
            privacy_policy: String::new(),
            documentation: String::new(),
            last_verified: "2026-12-20T00:00:00Z".into(),
            validation_status: crate::directory::ValidationStatus::Verified,
        }
    }

    fn engine_cfg(mode: SelectionMode) -> EngineConfig {
        EngineConfig {
            mode,
            racing_candidates: 2,
            protocol_preference: vec!["udp".into(), "tcp".into()],
            client: ClientConfig {
                timeout: Duration::from_millis(700),
                retries: 0,
                ..Default::default()
            },
        }
    }

    #[tokio::test]
    async fn adaptive_fails_over_to_working_resolver() {
        let dead = spawn_mock_resolver(9, 0, true).await; // drops packets
        let alive = spawn_mock_resolver(8, 0, false).await;
        // dead listed first (same initial score → insertion order wins)
        let infos = vec![udp_info("dead", &dead), udp_info("alive", &alive)];
        let engine = ResolverEngine::new(infos, engine_cfg(SelectionMode::Adaptive)).unwrap();
        let out = engine.resolve("example.com", RecordType::A).await.expect("failover works");
        assert_eq!(out.resolver_id, "alive");
        // second run: dead has failures recorded, alive still first by score
        let out2 = engine.resolve("example.com", RecordType::A).await.unwrap();
        assert_eq!(out2.resolver_id, "alive");
        let snaps = engine.health_snapshots();
        let dead_snap = snaps.iter().find(|s| s.id == "dead").unwrap();
        assert!(dead_snap.consecutive_failures >= 1);
        assert!(!dead_snap.available || dead_snap.success_rate < 1.0);
    }

    #[tokio::test]
    async fn racing_returns_first_valid_answer() {
        let slow = spawn_mock_resolver(1, 400, false).await;
        let fast = spawn_mock_resolver(2, 0, false).await;
        let infos = vec![udp_info("slow", &slow), udp_info("fast", &fast)];
        let engine = ResolverEngine::new(infos, engine_cfg(SelectionMode::Racing)).unwrap();
        let started = Instant::now();
        let out = engine.resolve("example.com", RecordType::A).await.expect("race");
        assert!(out.raced);
        // must not wait for the slow one
        assert!(
            started.elapsed() < Duration::from_millis(350),
            "racing should return before the slow responder: {:?}",
            started.elapsed()
        );
        // find which IP answered
        let ip = out.response.answers.iter().find_map(|a| match &a.data {
            RecordData::A { address } => Some(address.clone()),
            _ => None,
        });
        assert_eq!(ip.as_deref(), Some("1.2.3.2"), "fast resolver should win");
    }

    #[tokio::test]
    async fn manual_mode_uses_pinned_resolver() {
        let a = spawn_mock_resolver(1, 0, false).await;
        let b = spawn_mock_resolver(2, 0, false).await;
        let infos = vec![udp_info("a", &a), udp_info("b", &b)];
        let engine = ResolverEngine::new(infos, engine_cfg(SelectionMode::Manual)).unwrap();
        engine.pin(Some("b".into()));
        let out = engine.resolve("example.com", RecordType::A).await.unwrap();
        assert_eq!(out.resolver_id, "b");
        // pinning a missing resolver fails loudly
        engine.pin(Some("missing".into()));
        assert!(matches!(
            engine.resolve("example.com", RecordType::A).await,
            Err(ResolveError::PinnedUnavailable(_))
        ));
    }

    #[tokio::test]
    async fn stats_track_success_and_failure() {
        let dead = spawn_mock_resolver(9, 0, true).await;
        let infos = vec![udp_info("dead", &dead)];
        let engine = ResolverEngine::new(infos, engine_cfg(SelectionMode::Adaptive)).unwrap();
        assert!(engine.resolve("x.example", RecordType::A).await.is_err());
        let s = engine.stats();
        assert_eq!(s.total_queries, 1);
        assert_eq!(s.failed_queries, 1);
        assert_eq!(s.successful_queries, 0);
    }

    #[tokio::test]
    async fn protocol_preference_orders_endpoints() {
        let mut info = udp_info("x", "127.0.0.1:9999");
        info.doh = vec!["https://dns.example/dns-query".into()];
        let eps = build_endpoints(&info, &["doh".into(), "udp".into()]);
        assert_eq!(eps.len(), 2);
        assert_eq!(eps[0].protocol, Protocol::Doh);
        assert_eq!(eps[1].protocol, Protocol::Udp);
        // doh-only preference excludes udp
        let eps2 = build_endpoints(&info, &["doh".into()]);
        assert_eq!(eps2.len(), 1);
    }

    #[tokio::test]
    async fn response_records_are_real() {
        let alive = spawn_mock_resolver(8, 0, false).await;
        let infos = vec![udp_info("alive", &alive)];
        let engine = ResolverEngine::new(infos, engine_cfg(SelectionMode::Adaptive)).unwrap();
        let out = engine.resolve("example.com", RecordType::A).await.unwrap();
        assert_eq!(out.response.rcode, Rcode::NoError);
        assert_eq!(out.response.answers.len(), 1);
        assert!(matches!(
            out.response.answers[0],
            ResolvedRecord {
                data: RecordData::A { .. },
                ..
            }
        ));
        assert!(out.latency_ms < 700);
    }
}
