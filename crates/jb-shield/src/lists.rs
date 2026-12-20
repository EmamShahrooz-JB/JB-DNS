//! Blocklist source types and load reports.

use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum BlockCategory {
    Malware,
    Phishing,
    Trackers,
    Ads,
    Family,
    Custom,
    Rebinding,
}

#[derive(Debug, Clone)]
pub enum ListSource {
    Local(String),
    Url(String),
}

impl ListSource {
    pub fn category(&self) -> BlockCategory {
        BlockCategory::Custom
    }

    pub fn id(&self) -> String {
        match self {
            ListSource::Local(p) => format!("local:{}", p.rsplit('/').next().unwrap_or(p)),
            ListSource::Url(u) => u.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct LoadReport {
    pub list_id: String,
    pub origin: String,
    pub category: BlockCategory,
    pub added: usize,
    pub invalid_lines: usize,
    pub skipped_comments: usize,
    pub total_lines: usize,
}
