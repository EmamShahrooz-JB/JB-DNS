//! Blocklist matching engine: parsing, storage, suffix search.

use crate::lists::{BlockCategory, LoadReport};
use serde::Serialize;
use std::collections::HashSet;

/// What to do with a query.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum BlockAction {
    Block,
    Allow,
}

/// Decision returned by Shield checks.
#[derive(Debug, Clone, Serialize)]
pub struct BlockDecision {
    pub action: BlockAction,
    pub reason: String,
    pub category: Option<BlockCategory>,
    pub list_id: String,
}

struct BlockList {
    id: String,
    category: BlockCategory,
    domains: HashSet<String>,
}

/// Suffix-matching multi-list store.
#[derive(Default)]
pub struct Matcher {
    lists: Vec<BlockList>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Hit {
    pub category: BlockCategory,
    pub list_id: String,
    pub matched: String,
}

impl Matcher {
    pub fn new() -> Self {
        Self::default()
    }

    /// Parse & ingest list text. Supported formats (mixed allowed):
    /// * hosts: `0.0.0.0 domain` / `127.0.0.1 domain`
    /// * bare domain lines
    /// * dnsmasq: `address=/domain/`
    /// * adblock: `||domain^`
    pub fn ingest(
        &mut self,
        text: &str,
        category: BlockCategory,
        origin: &str,
        list_id: &str,
    ) -> LoadReport {
        let mut report = LoadReport {
            list_id: list_id.to_string(),
            origin: origin.to_string(),
            category,
            added: 0,
            invalid_lines: 0,
            skipped_comments: 0,
            total_lines: 0,
        };
        // replace an existing list with the same id (refresh)
        self.lists.retain(|l| l.id != list_id);
        let mut domains = HashSet::new();

        for raw in text.lines() {
            report.total_lines += 1;
            let line = raw.trim();
            if line.is_empty() {
                report.total_lines -= 1;
                continue;
            }
            if line.starts_with('#') || line.starts_with('!') {
                report.skipped_comments += 1;
                continue;
            }
            let candidates: Vec<String> = match extract_domains(line) {
                Some(v) => v,
                None => {
                    report.invalid_lines += 1;
                    continue;
                }
            };
            let mut any = false;
            for c in candidates {
                if let Some(d) = validate_domain(&c) {
                    domains.insert(d);
                    any = true;
                } else {
                    report.invalid_lines += 1;
                }
            }
            if any {
                report.added += 1;
            }
        }

        report.added = domains.len();
        self.lists.push(BlockList {
            id: list_id.to_string(),
            category,
            domains,
        });
        report
    }

    pub fn first_match(&self, name: &str, categories: &[BlockCategory]) -> Option<Hit> {
        for list in &self.lists {
            if !categories.contains(&list.category) {
                continue;
            }
            if let Some(m) = suffix_search(&list.domains, name) {
                return Some(Hit {
                    category: list.category,
                    list_id: list.id.clone(),
                    matched: m,
                });
            }
        }
        None
    }

    pub fn list_count(&self) -> usize {
        self.lists.len()
    }

    pub fn domain_count(&self) -> usize {
        self.lists.iter().map(|l| l.domains.len()).sum()
    }

    pub fn remove_list(&mut self, list_id: &str) -> bool {
        let before = self.lists.len();
        self.lists.retain(|l| l.id != list_id);
        self.lists.len() != before
    }
}

/// Pull candidate domains out of one line. `None` = invalid line.
fn extract_domains(line: &str) -> Option<Vec<String>> {
    let line = line.trim();
    // dnsmasq address=/domain/ or server=/domain/
    if let Some(rest) = line
        .strip_prefix("address=/")
        .or_else(|| line.strip_prefix("server=/"))
    {
        let dom = rest.strip_suffix('/')?;
        return Some(vec![dom.to_string()]);
    }
    // adblock ||domain^
    if let Some(rest) = line.strip_prefix("||") {
        let dom = rest.trim_end_matches('^').trim_end_matches('$');
        return Some(vec![dom.to_string()]);
    }
    // hosts format: ip domain [aliases...]
    let mut toks = line.split_whitespace();
    let first = toks.next()?;
    if first.parse::<std::net::IpAddr>().is_ok() {
        let mut out = Vec::new();
        for t in toks {
            if t == "localhost" || t.ends_with(".localhost") {
                continue;
            }
            out.push(t.to_string());
        }
        if out.is_empty() {
            return None; // e.g. "0.0.0.0 0.0.0.0" style junk
        }
        return Some(out);
    }
    // bare single-domain line
    if line.split_whitespace().count() == 1 {
        return Some(vec![first.to_string()]);
    }
    None
}

fn validate_domain(candidate: &str) -> Option<String> {
    let d = candidate.trim().trim_end_matches('.').to_lowercase();
    if d.is_empty() || d.len() > 253 {
        return None;
    }
    if d.parse::<std::net::IpAddr>().is_ok() {
        return None; // IP-only lines are not domains
    }
    let mut labels = 0;
    for label in d.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        if !label
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return None;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return None;
        }
        labels += 1;
    }
    if labels < 2 {
        return None; // require at least domain.tld
    }
    Some(d)
}

fn suffix_search(set: &HashSet<String>, name: &str) -> Option<String> {
    if set.is_empty() {
        return None;
    }
    if set.contains(name) {
        return Some(name.to_string());
    }
    let mut rest = name;
    while let Some(pos) = rest.find('.') {
        rest = &rest[pos + 1..];
        if set.contains(rest) {
            return Some(rest.to_string());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_hosts_and_bare_and_dnsmasq_and_adblock() {
        let mut m = Matcher::new();
        let text = r#"
# comment line
0.0.0.0 bad.example
127.0.0.1 sub.bad.example localhost
bare-domain.test
address=/dnsmasq.test/
||adblock.test^
0.0.0.0 0.0.0.0
this is not a domain line
"#;
        let r = m.ingest(text, BlockCategory::Malware, "t", "l1");
        assert_eq!(r.added, 5, "got report: {r:?}");
        assert!(r.invalid_lines >= 2, "junk + ip-only: {r:?}");
        assert!(r.skipped_comments >= 1);
        let hit = m.first_match("x.sub.bad.example", &[BlockCategory::Malware]);
        assert!(hit.is_some());
        assert_eq!(hit.unwrap().matched, "sub.bad.example");
        assert!(m.first_match("safe.example", &[BlockCategory::Malware]).is_none());
        // category filter respected
        assert!(m.first_match("bad.example", &[BlockCategory::Ads]).is_none());
    }

    #[test]
    fn refresh_replaces_same_list_id() {
        let mut m = Matcher::new();
        m.ingest("one.test\n", BlockCategory::Ads, "t", "l");
        m.ingest("two.test\n", BlockCategory::Ads, "t", "l");
        assert_eq!(m.list_count(), 1);
        assert!(m.first_match("one.test", &[BlockCategory::Ads]).is_none());
        assert!(m.first_match("two.test", &[BlockCategory::Ads]).is_some());
    }

    #[test]
    fn domain_validation_rejects_bad_input() {
        assert!(validate_domain("ok.example").is_some());
        assert!(validate_domain("").is_none());
        assert!(validate_domain("nodot").is_none()); // needs tld
        assert!(validate_domain("-bad.example").is_none());
        assert!(validate_domain("1.2.3.4").is_none());
        assert!(validate_domain(&format!("{}.example", "a".repeat(70))).is_none());
    }

    #[test]
    fn remove_list() {
        let mut m = Matcher::new();
        m.ingest("a.test\n", BlockCategory::Ads, "t", "l");
        assert!(m.remove_list("l"));
        assert!(!m.remove_list("l"));
        assert_eq!(m.domain_count(), 0);
    }
}
