//! Security event log — bounded, JSON-serializable, privacy-aware.

use chrono::{SecondsFormat, Utc};
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityEventKind {
    Blocked,
    RebindingBlocked,
    DnssecFailure,
    ListUpdated,
    DenyAdded,
    SettingsChanged,
    LeakSuspicion,
}

#[derive(Debug, Clone, Serialize)]
pub struct SecurityEvent {
    pub ts: String,
    pub kind: SecurityEventKind,
    pub subject: String,
    pub detail: Option<String>,
}

pub struct EventLog {
    events: std::collections::VecDeque<SecurityEvent>,
    cap: usize,
}

impl EventLog {
    pub fn new(cap: usize) -> Self {
        Self {
            events: std::collections::VecDeque::with_capacity(cap.min(1024)),
            cap: cap.max(1),
        }
    }

    pub fn record(&mut self, kind: SecurityEventKind, subject: &str, detail: Option<&str>) {
        // privacy: subject is already domain-normalized by callers; no IPs
        // of the user are stored here beyond what the event is about.
        self.events.push_back(SecurityEvent {
            ts: Utc::now().to_rfc3339_opts(SecondsFormat::Millis, false),
            kind,
            subject: subject.to_string(),
            detail: detail.map(|d| d.to_string()),
        });
        while self.events.len() > self.cap {
            self.events.pop_front();
        }
    }

    /// Most recent first.
    pub fn recent(&self, limit: usize) -> Vec<SecurityEvent> {
        self.events.iter().rev().take(limit).cloned().collect()
    }

    pub fn count_kind(&self, kind: SecurityEventKind) -> u64 {
        self.events.iter().filter(|e| e.kind == kind).count() as u64
    }

    pub fn len(&self) -> usize {
        self.events.len()
    }

    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    pub fn clear(&mut self) {
        self.events.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_ring_and_counts() {
        let mut log = EventLog::new(3);
        for i in 0..5 {
            log.record(SecurityEventKind::Blocked, &format!("d{i}.test"), None);
        }
        assert_eq!(log.len(), 3);
        let recent = log.recent(10);
        assert_eq!(recent[0].subject, "d4.test"); // newest first
        assert_eq!(log.count_kind(SecurityEventKind::Blocked), 3);
        log.record(SecurityEventKind::RebindingBlocked, "x.test", Some("detail"));
        assert_eq!(log.count_kind(SecurityEventKind::RebindingBlocked), 1);
        log.clear();
        assert!(log.is_empty());
        let json = serde_json::to_string(&recent[0]).unwrap();
        assert!(json.contains("\"kind\":\"blocked\""));
    }
}
