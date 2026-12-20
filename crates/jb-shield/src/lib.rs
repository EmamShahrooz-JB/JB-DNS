//! JB Shield — the DNS security layer.
//!
//! * **Blocklists** (malware / phishing / tracker / ad) loaded from hosts
//!   files or plain domain lists (local paths or https URLs), with size
//!   caps and strict parsing,
//! * **Allowlist / denylist** with suffix matching (allowlist wins),
//! * **Security profiles** enabling categories of blocking,
//! * **DNS rebinding protection**: answers pointing at private/loopback
//!   space are dropped for non-allowlisted names,
//! * **Security event log** (bounded ring, JSON-serializable),
//! * **DNSSEC validation** via `hickory-resolver` (real cryptographic
//!   chain validation against the root trust anchor).

pub mod dnssec;
pub mod events;
pub mod lists;
pub mod matcher;
pub mod profiles;

pub use dnssec::{validate_name, DnssecResult};
pub use events::{SecurityEvent, SecurityEventKind, EventLog};
pub use lists::{BlockCategory, ListSource, LoadReport};
pub use matcher::{BlockAction, BlockDecision, Hit, Matcher};
pub use profiles::ShieldProfile;

use jb_dns_protocol::{ParsedResponse, RecordData};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::Path;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ShieldError {
    #[error("list load failed: {0}")]
    ListLoad(String),
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("network: {0}")]
    Network(String),
}

/// Configuration snapshot consumed by [`Shield::new`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ShieldSettings {
    pub enabled: bool,
    pub block_malware: bool,
    pub block_phishing: bool,
    pub block_trackers: bool,
    pub block_ads: bool,
    pub family_profile: String,
    pub rebinding_protection: bool,
    pub dnssec_validation: bool,
    /// "nxdomain" | "sinkhole-ip"
    pub sinkhole_mode: String,
    pub sinkhole_ip: String,
}

impl ShieldSettings {
    pub fn enabled_categories(&self) -> Vec<BlockCategory> {
        let mut v = Vec::new();
        if self.block_malware {
            v.push(BlockCategory::Malware);
        }
        if self.block_phishing {
            v.push(BlockCategory::Phishing);
        }
        if self.block_trackers {
            v.push(BlockCategory::Trackers);
        }
        if self.block_ads {
            v.push(BlockCategory::Ads);
        }
        if !self.family_profile.is_empty() && self.family_profile != "off" {
            v.push(BlockCategory::Family);
        }
        v
    }
}

/// The composed shield.
pub struct Shield {
    settings: ShieldSettings,
    matcher: Matcher,
    allow: HashSet<String>,
    deny_custom: HashSet<String>,
    events: EventLog,
    profile: ShieldProfile,
}

impl Shield {
    pub fn new(settings: ShieldSettings) -> Self {
        let profile = ShieldProfile::from_settings(&settings);
        Self {
            settings,
            matcher: Matcher::new(),
            allow: HashSet::new(),
            deny_custom: HashSet::new(),
            events: EventLog::new(1000),
            profile,
        }
    }

    pub fn settings(&self) -> &ShieldSettings {
        &self.settings
    }

    pub fn set_settings(&mut self, settings: ShieldSettings) {
        self.profile = ShieldProfile::from_settings(&settings);
        self.settings = settings;
    }

    pub fn profile(&self) -> &ShieldProfile {
        &self.profile
    }

    pub fn events(&self) -> &EventLog {
        &self.events
    }

    pub fn matcher(&self) -> &Matcher {
        &self.matcher
    }

    /// Load one blocklist source (local file or https URL).
    pub async fn load_source(&mut self, src: &ListSource) -> Result<LoadReport, ShieldError> {
        let (body, origin) = match src {
            ListSource::Local(path) => {
                let p = Path::new(path);
                let body = std::fs::read_to_string(p)?;
                (body, path.clone())
            }
            ListSource::Url(url) => {
                if !url.starts_with("https://") && !url.starts_with("http://127.0.0.1") && !url.starts_with("http://localhost") {
                    return Err(ShieldError::ListLoad(
                        "blocklist URLs must be https (loopback http allowed for dev)".into(),
                    ));
                }
                let resp = reqwest::get(url).await.map_err(|e| ShieldError::Network(e.to_string()))?;
                if !resp.status().is_success() {
                    return Err(ShieldError::Network(format!("HTTP {} for {url}", resp.status())));
                }
                let body = resp
                    .text()
                    .await
                    .map_err(|e| ShieldError::Network(e.to_string()))?;
                (body, url.clone())
            }
        };
        if body.len() > 50 * 1024 * 1024 {
            return Err(ShieldError::ListLoad(format!(
                "list too large ({} bytes, cap 50 MiB)",
                body.len()
            )));
        }
        let list_id = src.id();
        let report = self
            .matcher
            .ingest(&body, src.category(), &origin, &list_id);
        self.events.record(SecurityEventKind::ListUpdated, &origin, Some(&format!(
            "{} domains ({} invalid lines)",
            report.added, report.invalid_lines
        )));
        Ok(report)
    }

    /// Synchronous ingest of already-local text (tests, imports).
    pub fn load_text(&mut self, text: &str, cat: BlockCategory, origin: &str, list_id: &str) -> LoadReport {
        let report = self.matcher.ingest(text, cat, origin, list_id);
        self.events.record(SecurityEventKind::ListUpdated, origin, Some(&format!(
            "{} domains",
            report.added
        )));
        report
    }

    pub fn add_allow(&mut self, domain: &str) {
        self.allow.insert(normalize(domain));
    }

    pub fn remove_allow(&mut self, domain: &str) {
        self.allow.remove(&normalize(domain));
    }

    pub fn add_deny(&mut self, domain: &str) {
        let d = normalize(domain);
        self.deny_custom.insert(d.clone());
        self.events
            .record(SecurityEventKind::DenyAdded, &d, None);
    }

    pub fn remove_deny(&mut self, domain: &str) {
        self.deny_custom.remove(&normalize(domain));
    }

    pub fn allowlist(&self) -> Vec<String> {
        let mut v: Vec<_> = self.allow.iter().cloned().collect();
        v.sort();
        v
    }

    pub fn denylist(&self) -> Vec<String> {
        let mut v: Vec<_> = self.deny_custom.iter().cloned().collect();
        v.sort();
        v
    }

    /// Pre-resolution policy check. `None` = allow the query to proceed.
    pub fn pre_check(&mut self, name: &str) -> Option<BlockDecision> {
        if !self.settings.enabled {
            return None;
        }
        let n = normalize(name);
        if suffix_match(&self.allow, &n) {
            return None; // allowlist always wins
        }
        if suffix_match(&self.deny_custom, &n) {
            self.events.record(SecurityEventKind::Blocked, &n, Some("custom denylist"));
            return Some(BlockDecision {
                action: BlockAction::Block,
                reason: "custom denylist".into(),
                category: Some(BlockCategory::Custom),
                list_id: "custom".into(),
            });
        }
        let cats = self.settings.enabled_categories();
        if let Some(hit) = self.matcher.first_match(&n, &cats) {
            let reason = match hit.category {
                BlockCategory::Malware => "malware domain",
                BlockCategory::Phishing => "phishing domain",
                BlockCategory::Trackers => "tracker domain",
                BlockCategory::Ads => "ad domain",
                BlockCategory::Family => "family policy",
                BlockCategory::Custom => "denylist",
                BlockCategory::Rebinding => "rebinding protection",
            };
            self.events
                .record(SecurityEventKind::Blocked, &n, Some(reason));
            return Some(BlockDecision {
                action: BlockAction::Block,
                reason: reason.into(),
                category: Some(hit.category),
                list_id: hit.list_id,
            });
        }
        None
    }

    /// Post-resolution check: DNS rebinding / private-answer protection.
    /// Returns `Some(decision)` when the answer must be dropped.
    pub fn post_check(&mut self, name: &str, response: &ParsedResponse) -> Option<BlockDecision> {
        if !self.settings.enabled || !self.settings.rebinding_protection {
            return None;
        }
        let n = normalize(name);
        if suffix_match(&self.allow, &n) {
            return None; // user explicitly trusts this name (e.g. LAN devices)
        }
        for rec in &response.answers {
            let private = match &rec.data {
                RecordData::A { address } => is_private_v4(address),
                RecordData::Aaaa { address } => is_private_v6(address),
                _ => false,
            };
            if private {
                self.events.record(
                    SecurityEventKind::RebindingBlocked,
                    &n,
                    Some(&format!("private answer from {}", rec.name)),
                );
                return Some(BlockDecision {
                    action: BlockAction::Block,
                    reason: "private/loopback answer (DNS rebinding protection)".into(),
                    category: Some(BlockCategory::Rebinding),
                    list_id: "rebinding".into(),
                });
            }
        }
        None
    }

    /// Build the synthetic response returned when a name is blocked.
    pub fn blocked_response(&self, name: &str, rtype: jb_dns_protocol::RecordType) -> ParsedResponse {
        use jb_dns_protocol::{ResolvedRecord, Rcode};
        let sinkhole = self.settings.sinkhole_mode == "sinkhole-ip";
        let answers = if sinkhole {
            vec![ResolvedRecord {
                name: name.to_lowercase(),
                rtype,
                ttl: 60,
                data: RecordData::A {
                    address: if self.settings.sinkhole_ip.is_empty() {
                        "0.0.0.0".into()
                    } else {
                        self.settings.sinkhole_ip.clone()
                    },
                },
            }]
        } else {
            vec![]
        };
        let rcode = if sinkhole { Rcode::NoError } else { Rcode::NxDomain };
        ParsedResponse {
            id: 0,
            rcode,
            authoritative: false,
            truncated: false,
            authenticated_data: false,
            checking_disabled: false,
            recursion_available: true,
            answers,
            authorities: vec![],
            additionals: vec![],
            edns_payload: None,
        }
    }

    /// Erase security events (user privacy control).
    pub fn clear_events(&mut self) {
        self.events.clear();
    }

    /// Statistics for the dashboard.
    pub fn stats(&self) -> ShieldStats {
        ShieldStats {
            enabled: self.settings.enabled,
            blocked_total: self.events.count_kind(SecurityEventKind::Blocked),
            rebinding_blocked: self.events.count_kind(SecurityEventKind::RebindingBlocked),
            lists: self.matcher.list_count(),
            domains: self.matcher.domain_count(),
            allow_entries: self.allow.len(),
            deny_entries: self.deny_custom.len(),
            profile: self.profile.name.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ShieldStats {
    pub enabled: bool,
    pub blocked_total: u64,
    pub rebinding_blocked: u64,
    pub lists: usize,
    pub domains: usize,
    pub allow_entries: usize,
    pub deny_entries: usize,
    pub profile: String,
}

pub(crate) fn normalize(domain: &str) -> String {
    domain.trim().trim_end_matches('.').to_lowercase()
}

/// Suffix match: `n` equals an entry or is a subdomain of it.
pub(crate) fn suffix_match(set: &HashSet<String>, n: &str) -> bool {
    if set.is_empty() {
        return false;
    }
    if set.contains(n) {
        return true;
    }
    let mut rest = n;
    while let Some(pos) = rest.find('.') {
        rest = &rest[pos + 1..];
        if set.contains(rest) {
            return true;
        }
    }
    false
}

pub(crate) fn is_private_v4(addr: &str) -> bool {
    let Ok(ip) = addr.parse::<std::net::Ipv4Addr>() else {
        return false;
    };
    let o = ip.octets();
    match o[0] {
        0 | 10 | 127 => true,
        100 => (64..=127).contains(&o[1]), // CGNAT 100.64/10
        169 => o[1] == 254,                // link-local
        172 => (16..=31).contains(&o[1]),  // 172.16/12
        192 => o[1] == 168 || o == [192, 0, 0, 0],
        198 => (18..=19).contains(&o[1]), // benchmarking
        _ => false,
    }
}

pub(crate) fn is_private_v6(addr: &str) -> bool {
    let Ok(ip) = addr.parse::<std::net::Ipv6Addr>() else {
        return false;
    };
    let seg = ip.segments();
    if ip.is_loopback() || ip.is_unspecified() {
        return true;
    }
    // fc00::/7 unique local
    if seg[0] & 0xfe00 == 0xfc00 {
        return true;
    }
    // fe80::/10 link local
    if seg[0] & 0xffc0 == 0xfe80 {
        return true;
    }
    // IPv4-mapped (::ffff:x.x.x.x) — check embedded v4
    if seg[0..5] == [0, 0, 0, 0, 0] && seg[5] == 0xffff {
        let v4 = std::net::Ipv4Addr::new(
            (seg[6] >> 8) as u8,
            (seg[6] & 0xff) as u8,
            (seg[7] >> 8) as u8,
            (seg[7] & 0xff) as u8,
        );
        return is_private_v4(&v4.to_string());
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use jb_dns_protocol::{ResolvedRecord, Rcode};

    fn settings_on() -> ShieldSettings {
        ShieldSettings {
            enabled: true,
            block_malware: true,
            block_phishing: true,
            block_trackers: true,
            block_ads: true,
            family_profile: String::new(),
            rebinding_protection: true,
            dnssec_validation: false,
            sinkhole_mode: "nxdomain".into(),
            sinkhole_ip: String::new(),
        }
    }

    fn a_resp(ip: &str) -> ParsedResponse {
        ParsedResponse {
            id: 1,
            rcode: Rcode::NoError,
            authoritative: false,
            truncated: false,
            authenticated_data: false,
            checking_disabled: false,
            recursion_available: true,
            answers: vec![ResolvedRecord {
                name: "x.example".into(),
                rtype: jb_dns_protocol::RecordType::A,
                ttl: 60,
                data: RecordData::A { address: ip.into() },
            }],
            authorities: vec![],
            additionals: vec![],
            edns_payload: None,
        }
    }

    const LIST: &str = r#"
# comment
0.0.0.0 malware.test
127.0.0.1 ads.tracker.test
phishing.test
"#;

    #[test]
    fn blocks_by_category_and_subdomain() {
        let mut s = Shield::new(settings_on());
        s.load_text(LIST, BlockCategory::Malware, "test", "t1");
        assert!(s.pre_check("malware.test").is_some());
        assert!(s.pre_check("sub.malware.test").is_some());
        assert!(s.pre_check("deep.sub.malware.test").is_some());
        assert!(s.pre_check("clean.example").is_none());
        // category not enabled → not blocked
        let mut s2 = Shield::new(ShieldSettings {
            block_malware: false,
            ..settings_on()
        });
        s2.load_text(LIST, BlockCategory::Malware, "test", "t1");
        assert!(s2.pre_check("malware.test").is_none());
    }

    #[test]
    fn allowlist_overrides_blocklist() {
        let mut s = Shield::new(settings_on());
        s.load_text(LIST, BlockCategory::Malware, "test", "t1");
        assert!(s.pre_check("malware.test").is_some());
        s.add_allow("malware.test");
        assert!(s.pre_check("malware.test").is_none());
        s.remove_allow("malware.test");
        assert!(s.pre_check("malware.test").is_some());
    }

    #[test]
    fn custom_deny_and_allow_management() {
        let mut s = Shield::new(settings_on());
        s.add_deny("bad.example");
        assert!(s.pre_check("x.bad.example").is_some());
        assert_eq!(s.denylist(), vec!["bad.example".to_string()]);
        s.remove_deny("bad.example");
        assert!(s.pre_check("bad.example").is_none());
    }

    #[test]
    fn rebinding_private_answers_blocked() {
        let mut s = Shield::new(settings_on());
        for ip in ["127.0.0.1", "10.1.2.3", "192.168.1.1", "172.16.0.1", "169.254.1.1", "100.64.0.1"] {
            assert!(
                s.post_check("evil.example", &a_resp(ip)).is_some(),
                "{ip} must be blocked"
            );
        }
        // public answer allowed
        assert!(s.post_check("ok.example", &a_resp("93.184.216.34")).is_none());
        // allowlisted name allowed even with private answer (LAN use-case)
        s.add_allow("router.lan");
        assert!(s.post_check("router.lan", &a_resp("192.168.1.1")).is_none());
        // protection disabled → allowed
        let mut off = Shield::new(ShieldSettings {
            rebinding_protection: false,
            ..settings_on()
        });
        assert!(off.post_check("evil.example", &a_resp("127.0.0.1")).is_none());
    }

    #[test]
    fn ipv6_rebinding_blocked() {
        let mut s = Shield::new(settings_on());
        let mk = |ip: &str| ParsedResponse {
            answers: vec![ResolvedRecord {
                name: "x".into(),
                rtype: jb_dns_protocol::RecordType::Aaaa,
                ttl: 60,
                data: RecordData::Aaaa { address: ip.into() },
            }],
            ..a_resp("1.1.1.1")
        };
        assert!(s.post_check("e.example", &mk("::1")).is_some());
        assert!(s.post_check("e.example", &mk("fd00::1")).is_some());
        assert!(s.post_check("e.example", &mk("fe80::1")).is_some());
        assert!(s.post_check("e.example", &mk("2606:4700:4700::1111")).is_none());
        assert!(s.post_check("e.example", &mk("::ffff:192.168.0.1")).is_some());
    }

    #[test]
    fn blocked_response_shapes() {
        let s = Shield::new(settings_on());
        let r = s.blocked_response("evil.test", jb_dns_protocol::RecordType::A);
        assert_eq!(r.rcode, Rcode::NxDomain);
        assert!(r.answers.is_empty());

        let s2 = Shield::new(ShieldSettings {
            sinkhole_mode: "sinkhole-ip".into(),
            sinkhole_ip: "127.0.0.1".into(),
            ..settings_on()
        });
        let r2 = s2.blocked_response("evil.test", jb_dns_protocol::RecordType::A);
        assert_eq!(r2.rcode, Rcode::NoError);
        assert!(matches!(r2.answers[0].data, RecordData::A { ref address } if address == "127.0.0.1"));
    }

    #[test]
    fn events_and_stats() {
        let mut s = Shield::new(settings_on());
        s.load_text(LIST, BlockCategory::Malware, "test", "t1");
        s.pre_check("malware.test");
        s.post_check("x.example", &a_resp("127.0.0.1"));
        let st = s.stats();
        assert_eq!(st.blocked_total, 1);
        assert_eq!(st.rebinding_blocked, 1);
        assert_eq!(st.lists, 1);
        assert_eq!(st.domains, 3);
        let ev = s.events().recent(10);
        assert_eq!(ev.len(), 3); // list update + block + rebinding
        s.clear_events();
        assert!(s.events().recent(10).is_empty());
    }

    #[test]
    fn disabled_shield_passes_everything() {
        let mut s = Shield::new(ShieldSettings {
            enabled: false,
            ..settings_on()
        });
        s.load_text(LIST, BlockCategory::Malware, "test", "t1");
        assert!(s.pre_check("malware.test").is_none());
    }

    #[test]
    fn invalid_list_lines_skipped() {
        let mut s = Shield::new(settings_on());
        let r = s.load_text(
            "!!!invalid\nevil.test\n\n0.0.0.0 0.0.0.0\n",
            BlockCategory::Malware,
            "t",
            "t1",
        );
        assert_eq!(r.added, 1);
        assert!(r.invalid_lines >= 1);
        assert!(s.pre_check("evil.test").is_some());
    }

    #[test]
    fn family_profile_enables_family_category() {
        let mut s = Shield::new(ShieldSettings {
            family_profile: "kids".into(),
            ..settings_on()
        });
        s.load_text("adult.example\n", BlockCategory::Family, "t", "fam");
        assert!(s.pre_check("adult.example").is_some());
        assert_eq!(s.profile().name, "family:kids");
    }
}
