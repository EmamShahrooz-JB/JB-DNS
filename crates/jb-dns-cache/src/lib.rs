//! Local DNS cache.
//!
//! * Positive entries: TTL clamped to `[min_ttl, max_ttl]`.
//! * Negative entries (NXDOMAIN / NODATA): RFC 2308 — SOA MINIMUM when
//!   present, otherwise the configured negative TTL.
//! * Statistics: hits, misses, evictions, expirations, hit ratio.
//! * `flush()` (all or by name), capacity-based eviction (expired first,
//!   then oldest), optional **prefetch hints** for hot entries.

use jb_dns_protocol::{authority_soa, ParsedResponse, RecordData, RecordType, Rcode};
use serde::Serialize;
use std::collections::HashMap;
use std::sync::RwLock;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CacheKey {
    pub name: String,
    pub rtype: RecordType,
}

impl CacheKey {
    pub fn new(name: &str, rtype: RecordType) -> Self {
        Self {
            name: name.trim().trim_end_matches('.').to_lowercase(),
            rtype,
        }
    }
}

#[derive(Debug, Clone)]
struct Entry {
    response: ParsedResponse,
    expires_at: Instant,
    stored_at: Instant,
    negative: bool,
    source: String,
    hits: u64,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct CacheStats {
    pub hits: u64,
    pub misses: u64,
    pub evictions: u64,
    pub expirations: u64,
    pub negative_hits: u64,
    pub entries: usize,
    pub prefetch_suggestions: u64,
}

impl CacheStats {
    pub fn hit_ratio(&self) -> f64 {
        let total = self.hits + self.misses;
        if total == 0 {
            0.0
        } else {
            self.hits as f64 / total as f64
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GetOutcome {
    Miss,
    Hit,
    /// Hit whose remaining TTL is low — the engine should refresh it in the
    /// background (prefetch) and serve the stale value meanwhile.
    HitPrefetch,
}

#[derive(Debug, Clone)]
pub struct GetResult {
    pub outcome: GetOutcome,
    pub response: Option<ParsedResponse>,
    pub remaining_ttl: Option<u32>,
    pub source: Option<String>,
}

#[derive(Debug, Clone)]
pub struct CacheConfig {
    pub max_ttl_secs: u32,
    pub min_ttl_secs: u32,
    pub negative_ttl_secs: u32,
    pub max_entries: usize,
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

pub struct DnsCache {
    entries: HashMap<CacheKey, Entry>,
    cfg: CacheConfig,
    stats: CacheStats,
}

impl DnsCache {
    pub fn new(cfg: CacheConfig) -> Self {
        Self {
            entries: HashMap::new(),
            cfg,
            stats: CacheStats::default(),
        }
    }

    /// Look up a fresh entry. Updates statistics.
    pub fn get(&mut self, key: &CacheKey) -> GetResult {
        let now = Instant::now();
        // expire lazily
        let expired = self
            .entries
            .get(key)
            .map(|e| e.expires_at <= now)
            .unwrap_or(false);
        if expired {
            self.entries.remove(key);
            self.stats.expirations += 1;
            self.stats.misses += 1;
            return GetResult {
                outcome: GetOutcome::Miss,
                response: None,
                remaining_ttl: None,
                source: None,
            };
        }
        match self.entries.get_mut(key) {
            None => {
                self.stats.misses += 1;
                GetResult {
                    outcome: GetOutcome::Miss,
                    response: None,
                    remaining_ttl: None,
                    source: None,
                }
            }
            Some(e) => {
                self.stats.hits += 1;
                e.hits += 1;
                if e.negative {
                    self.stats.negative_hits += 1;
                }
                let remaining = e.expires_at.duration_since(now).as_secs() as u32;
                let prefetch_window = (ttl_floor(&e.response) / 10).clamp(1, 5);
                let prefetch = self.cfg.prefetch && remaining <= prefetch_window;
                if prefetch {
                    self.stats.prefetch_suggestions += 1;
                }
                GetResult {
                    outcome: if prefetch {
                        GetOutcome::HitPrefetch
                    } else {
                        GetOutcome::Hit
                    },
                    response: Some(e.response.clone()),
                    remaining_ttl: Some(remaining),
                    source: Some(e.source.clone()),
                }
            }
        }
    }

    /// Store a response. TTLs are clamped; negative responses use RFC 2308.
    pub fn put(&mut self, key: CacheKey, response: ParsedResponse, source: &str) {
        if response.rcode == Rcode::ServFail || response.rcode == Rcode::Refused {
            return; // never cache server failures
        }
        let negative = response.rcode == Rcode::NxDomain
            || (response.rcode == Rcode::NoError && response.answers.is_empty());

        let ttl = if negative {
            let soa_ttl = match authority_soa(&response) {
                Some(RecordData::Soa { minimum, .. }) => minimum,
                _ => self.cfg.negative_ttl_secs,
            };
            soa_ttl.clamp(1, self.cfg.negative_ttl_secs.max(1))
        } else {
            let min_answer = response
                .answers
                .iter()
                .map(|r| r.ttl)
                .min()
                .unwrap_or(self.cfg.negative_ttl_secs);
            min_answer
                .clamp(self.cfg.min_ttl_secs, self.cfg.max_ttl_secs)
                .max(1)
        };

        if self.entries.len() >= self.cfg.max_entries {
            self.evict_for_insert();
        }
        let now = Instant::now();
        self.entries.insert(
            key,
            Entry {
                response,
                expires_at: now + Duration::from_secs(ttl as u64),
                stored_at: now,
                negative,
                source: source.to_string(),
                hits: 0,
            },
        );
        self.stats.entries = self.entries.len();
    }

    fn evict_for_insert(&mut self) {
        let now = Instant::now();
        // 1) drop expired
        let expired: Vec<CacheKey> = self
            .entries
            .iter()
            .filter(|(_, e)| e.expires_at <= now)
            .map(|(k, _)| k.clone())
            .collect();
        for k in expired {
            self.entries.remove(&k);
            self.stats.expirations += 1;
        }
        // 2) drop oldest until under capacity
        while self.entries.len() >= self.cfg.max_entries {
            let oldest = self
                .entries
                .iter()
                .min_by_key(|(_, e)| e.stored_at)
                .map(|(k, _)| k.clone());
            match oldest {
                Some(k) => {
                    self.entries.remove(&k);
                    self.stats.evictions += 1;
                }
                None => break,
            }
        }
        self.stats.entries = self.entries.len();
    }

    /// Flush everything (or all entries for `name` when given).
    pub fn flush(&mut self, name: Option<&str>) -> usize {
        let before = self.entries.len();
        match name {
            None => self.entries.clear(),
            Some(n) => {
                let n = n.trim().trim_end_matches('.').to_lowercase();
                self.entries.retain(|k, _| k.name != n);
            }
        }
        let removed = before - self.entries.len();
        self.stats.entries = self.entries.len();
        removed
    }

    pub fn stats(&self) -> CacheStats {
        let mut s = self.stats.clone();
        s.entries = self.entries.len();
        s
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Names currently cached (for diagnostics UI).
    pub fn keys(&self) -> Vec<CacheKey> {
        self.entries.keys().cloned().collect()
    }
}

/// Small helper for prefetch windowing: the lowest TTL in the answer.
fn ttl_floor(resp: &ParsedResponse) -> u32 {
    resp.answers.iter().map(|r| r.ttl).min().unwrap_or(30)
}

/// Shared handle used across the API layer.
pub type SharedCache = RwLock<DnsCache>;

pub fn shared_cache(cfg: CacheConfig) -> SharedCache {
    RwLock::new(DnsCache::new(cfg))
}

#[cfg(test)]
mod tests {
    use super::*;
    use jb_dns_protocol::{ParsedResponse, RecordData, ResolvedRecord};

    fn a_response(name: &str, ip: &str, ttl: u32) -> ParsedResponse {
        ParsedResponse {
            id: 1,
            rcode: Rcode::NoError,
            authoritative: false,
            truncated: false,
            authenticated_data: false,
            checking_disabled: false,
            recursion_available: true,
            answers: vec![ResolvedRecord {
                name: name.into(),
                rtype: RecordType::A,
                ttl,
                data: RecordData::A {
                    address: ip.into(),
                },
            }],
            authorities: vec![],
            additionals: vec![],
            edns_payload: Some(1232),
        }
    }

    fn nxdomain_with_soa(minimum: u32) -> ParsedResponse {
        ParsedResponse {
            id: 1,
            rcode: Rcode::NxDomain,
            authoritative: false,
            truncated: false,
            authenticated_data: false,
            checking_disabled: false,
            recursion_available: true,
            answers: vec![],
            authorities: vec![ResolvedRecord {
                name: "example.com".into(),
                rtype: RecordType::Soa,
                ttl: 60,
                data: RecordData::Soa {
                    mname: "ns1.example.com".into(),
                    rname: "hostmaster.example.com".into(),
                    serial: 1,
                    refresh: 1,
                    retry: 1,
                    expire: 1,
                    minimum,
                },
            }],
            additionals: vec![],
            edns_payload: None,
        }
    }

    #[test]
    fn hit_miss_and_stats() {
        let mut c = DnsCache::new(CacheConfig::default());
        let k = CacheKey::new("Example.COM", RecordType::A);
        assert_eq!(c.get(&k).outcome, GetOutcome::Miss);
        c.put(k.clone(), a_response("example.com", "1.2.3.4", 300), "test");
        let r = c.get(&k);
        assert_eq!(r.outcome, GetOutcome::Hit);
        assert!(r.remaining_ttl.unwrap() <= 300);
        let s = c.stats();
        assert_eq!(s.hits, 1);
        assert_eq!(s.misses, 1);
        assert!((s.hit_ratio() - 0.5).abs() < 1e-9);
    }

    #[test]
    fn ttl_clamped_to_max() {
        let mut c = DnsCache::new(CacheConfig {
            max_ttl_secs: 60,
            ..Default::default()
        });
        let k = CacheKey::new("big.example", RecordType::A);
        c.put(k.clone(), a_response("big.example", "1.2.3.4", 86400), "t");
        let r = c.get(&k);
        assert!(r.remaining_ttl.unwrap() <= 60, "ttl must clamp");
    }

    #[test]
    fn negative_caching_uses_soa_minimum() {
        let mut c = DnsCache::new(CacheConfig::default());
        let k = CacheKey::new("nx.example", RecordType::A);
        c.put(k.clone(), nxdomain_with_soa(42), "t");
        let r = c.get(&k);
        assert_eq!(r.outcome, GetOutcome::Hit);
        assert!(r.remaining_ttl.unwrap() <= 42);
        assert_eq!(c.stats().negative_hits, 1);
    }

    #[test]
    fn servfail_never_cached() {
        let mut c = DnsCache::new(CacheConfig::default());
        let mut resp = a_response("x.example", "1.1.1.1", 300);
        resp.rcode = Rcode::ServFail;
        let k = CacheKey::new("x.example", RecordType::A);
        c.put(k.clone(), resp, "t");
        assert_eq!(c.get(&k).outcome, GetOutcome::Miss);
    }

    #[test]
    fn eviction_respects_capacity() {
        let mut c = DnsCache::new(CacheConfig {
            max_entries: 3,
            ..Default::default()
        });
        for i in 0..5 {
            let k = CacheKey::new(&format!("h{i}.example"), RecordType::A);
            c.put(k, a_response("h.example", "1.1.1.1", 300), "t");
        }
        assert!(c.len() <= 3);
        assert!(c.stats().evictions >= 2);
    }

    #[test]
    fn flush_by_name_and_all() {
        let mut c = DnsCache::new(CacheConfig::default());
        c.put(
            CacheKey::new("a.example", RecordType::A),
            a_response("a.example", "1.1.1.1", 300),
            "t",
        );
        c.put(
            CacheKey::new("b.example", RecordType::A),
            a_response("b.example", "2.2.2.2", 300),
            "t",
        );
        assert_eq!(c.flush(Some("a.example")), 1);
        assert_eq!(c.len(), 1);
        assert_eq!(c.flush(None), 1);
        assert!(c.is_empty());
    }

    #[test]
    fn prefetch_hint_on_hot_entry() {
        let mut c = DnsCache::new(CacheConfig {
            prefetch: true,
            ..Default::default()
        });
        let k = CacheKey::new("hot.example", RecordType::A);
        // ttl 1s → remaining (≤1s) falls inside the prefetch window immediately
        c.put(k.clone(), a_response("hot.example", "1.1.1.1", 1), "t");
        let r = c.get(&k);
        assert_eq!(r.outcome, GetOutcome::HitPrefetch);
        assert_eq!(c.stats().prefetch_suggestions, 1);
    }

    #[test]
    fn expired_entry_is_a_miss() {
        let mut c = DnsCache::new(CacheConfig::default());
        let k = CacheKey::new("gone.example", RecordType::A);
        c.put(k.clone(), a_response("gone.example", "1.1.1.1", 1), "t");
        std::thread::sleep(Duration::from_millis(1100));
        assert_eq!(c.get(&k).outcome, GetOutcome::Miss);
        assert_eq!(c.stats().expirations, 1);
    }
}
