//! Logging infrastructure.
//!
//! * `init()` — tracing subscriber (pretty for dev, JSON for production).
//! * `secure_file()` — create files/dirs with 0600/0700 on unix.
//! * `QueryLog` — optional DNS query log with **plain** or **hashed**
//!   (HMAC-SHA256 with a local-only secret) domain storage. Logging can be
//!   turned off entirely; the secret never leaves the machine.

use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::collections::VecDeque;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum LogError {
    #[error("io error on {path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("query logging is disabled")]
    Disabled,
}

/// Create a directory with 0700 permissions (unix).
pub fn secure_dir(path: &Path) -> Result<(), LogError> {
    std::fs::create_dir_all(path).map_err(|e| LogError::Io {
        path: path.to_path_buf(),
        source: e,
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

/// Create/truncate a file with 0600 permissions (unix).
pub fn secure_file(path: &Path) -> Result<std::fs::File, LogError> {
    if let Some(p) = path.parent() {
        secure_dir(p)?;
    }
    let f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| LogError::Io {
            path: path.to_path_buf(),
            source: e,
        })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(f)
}

/// Initialise global tracing. Safe to call once; subsequent calls are no-ops.
pub fn init(level: &str, json: bool) {
    use tracing_subscriber::EnvFilter;
    static START: std::sync::Once = std::sync::Once::new();
    START.call_once(|| {
        let filter = EnvFilter::try_from_default_env()
            .unwrap_or_else(|_| EnvFilter::new(format!("jb_dns={level},jb_api={level},{level}")));
        if json {
            let _ = tracing_subscriber::fmt()
                .with_env_filter(filter)
                .json()
                .with_current_span(false)
                .try_init();
        } else {
            let _ = tracing_subscriber::fmt()
                .with_env_filter(filter)
                .with_target(false)
                .try_init();
        }
    });
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QueryLogMode {
    Off,
    Plain,
    Hashed,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct QueryLogEntry {
    pub ts: String,
    /// Raw domain (Plain mode) or "hmac:<16 hex chars>" (Hashed mode).
    pub name: String,
    pub rtype: String,
    pub resolver: String,
    pub latency_ms: u64,
    pub success: bool,
    /// Blocked by JB Shield, if any.
    pub blocked: Option<String>,
}

/// Privacy-aware query log.
pub struct QueryLog {
    mode: QueryLogMode,
    file: Mutex<Option<std::fs::File>>,
    /// In-memory ring buffer for the UI (raw names only in Plain mode;
    /// hashed strings in Hashed mode).
    recent: Mutex<VecDeque<QueryLogEntry>>,
    max_recent: usize,
    hmac_key: Option<[u8; 32]>,
    max_entries: u64,
    written: Mutex<u64>,
}

impl QueryLog {
    pub fn new(
        mode: QueryLogMode,
        path: Option<&Path>,
        max_recent: usize,
        max_entries: u64,
    ) -> Result<Self, LogError> {
        let hmac_key = match mode {
            QueryLogMode::Off => None,
            QueryLogMode::Hashed => Some(load_or_create_hmac_key(path)?),
            QueryLogMode::Plain => None,
        };
        let file = match (mode, path) {
            (QueryLogMode::Off, _) => None,
            (m, Some(p)) if m != QueryLogMode::Off => Some(secure_file(p)?),
            _ => None,
        };
        Ok(Self {
            mode,
            file: Mutex::new(file),
            recent: Mutex::new(VecDeque::with_capacity(max_recent.min(1024))),
            max_recent,
            hmac_key,
            max_entries,
            written: Mutex::new(0),
        })
    }

    pub fn mode(&self) -> QueryLogMode {
        self.mode
    }

    pub fn enabled(&self) -> bool {
        self.mode != QueryLogMode::Off
    }

    fn domain_for_storage(&self, name: &str) -> String {
        match self.mode {
            QueryLogMode::Hashed => {
                let key = self.hmac_key.expect("hashed mode has key");
                let mut mac = Hmac::<Sha256>::new_from_slice(&key).expect("hmac key length");
                mac.update(name.to_lowercase().as_bytes());
                let out = format!("{:x}", mac.finalize().into_bytes());
                format!("hmac:{}", &out[..16])
            }
            _ => name.to_lowercase(),
        }
    }

    /// Record one query. Never fails the caller's DNS path — I/O errors are
    /// logged and swallowed (availability over logging).
    pub fn record(&self, e: &QueryLogEntry) {
        if !self.enabled() {
            return;
        }
        let mut e = e.clone();
        e.name = self.domain_for_storage(&e.name);

        if let Ok(mut recent) = self.recent.lock() {
            recent.push_back(e.clone());
            while recent.len() > self.max_recent {
                recent.pop_front();
            }
        }
        if let Ok(mut file) = self.file.lock() {
            if let Some(f) = file.as_mut() {
                let line = serde_json::to_string(&e).unwrap_or_default();
                let _ = writeln!(f, "{line}");
                let _ = f.flush();
                let mut w = self.written.lock().unwrap_or_else(|p| p.into_inner());
                *w += 1;
                if self.max_entries > 0 && *w > self.max_entries {
                    *w = 0;
                    // simple truncation rotation: keep the file, start fresh
                    drop(w);
                    drop(file);
                    if let Ok(mut f2) = self.file.lock() {
                        if let Some(f) = f2.as_mut() {
                            let _ = f.set_len(0);
                        }
                    }
                }
            }
        }
    }

    /// Recent entries for the UI (already privacy-processed).
    pub fn recent(&self, limit: usize) -> Vec<QueryLogEntry> {
        self.recent
            .lock()
            .map(|r| r.iter().rev().take(limit).cloned().collect())
            .unwrap_or_default()
    }

    /// Erase all stored query data (file + memory).
    pub fn clear(&self) -> Result<(), LogError> {
        if let Ok(mut r) = self.recent.lock() {
            r.clear();
        }
        if let Ok(mut f) = self.file.lock() {
            if let Some(file) = f.as_mut() {
                file.set_len(0).map_err(|e| LogError::Io {
                    path: PathBuf::from("query.log"),
                    source: e,
                })?;
            }
        }
        Ok(())
    }
}

fn load_or_create_hmac_key(log_path: Option<&Path>) -> Result<[u8; 32], LogError> {
    let key_path = log_path
        .map(|p| p.with_file_name("query_hmac.key"))
        .unwrap_or_else(|| PathBuf::from("query_hmac.key"));
    if let Ok(existing) = std::fs::read(&key_path) {
        if existing.len() == 32 {
            let mut k = [0u8; 32];
            k.copy_from_slice(&existing);
            return Ok(k);
        }
    }
    let mut k = [0u8; 32];
    rand::Rng::fill(&mut rand::thread_rng(), &mut k[..]);
    if let Some(p) = key_path.parent() {
        secure_dir(p)?;
    }
    std::fs::write(&key_path, k).map_err(|e| LogError::Io {
        path: key_path.clone(),
        source: e,
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(k)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(name: &str) -> QueryLogEntry {
        QueryLogEntry {
            ts: chrono::Utc::now().to_rfc3339(),
            name: name.into(),
            rtype: "A".into(),
            resolver: "test".into(),
            latency_ms: 5,
            success: true,
            blocked: None,
        }
    }

    #[test]
    fn off_mode_stores_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let log = QueryLog::new(QueryLogMode::Off, Some(&dir.path().join("q.log")), 10, 100)
            .unwrap();
        assert!(!log.enabled());
        log.record(&entry("example.com"));
        assert!(log.recent(10).is_empty());
        assert!(!dir.path().join("q.log").exists());
    }

    #[test]
    fn plain_mode_keeps_name_and_persists() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("q.log");
        let log = QueryLog::new(QueryLogMode::Plain, Some(&p), 10, 100).unwrap();
        log.record(&entry("Example.COM"));
        let recent = log.recent(10);
        assert_eq!(recent[0].name, "example.com");
        let content = std::fs::read_to_string(&p).unwrap();
        assert!(content.contains("example.com"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&p).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    #[test]
    fn hashed_mode_never_stores_raw_domain() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("q.log");
        let log = QueryLog::new(QueryLogMode::Hashed, Some(&p), 10, 100).unwrap();
        log.record(&entry("secret-bank.example"));
        let recent = log.recent(10);
        assert!(recent[0].name.starts_with("hmac:"));
        assert!(!recent[0].name.contains("secret-bank"));
        let content = std::fs::read_to_string(&p).unwrap();
        assert!(!content.contains("secret-bank"));
        // deterministic: same name → same digest (stable within one key)
        log.record(&entry("secret-bank.example"));
        let recent = log.recent(10);
        assert_eq!(recent[0].name, recent[1].name);
    }

    #[test]
    fn clear_erases_everything() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("q.log");
        let log = QueryLog::new(QueryLogMode::Plain, Some(&p), 10, 100).unwrap();
        log.record(&entry("a.example"));
        log.clear().unwrap();
        assert!(log.recent(10).is_empty());
        assert_eq!(std::fs::read_to_string(&p).unwrap().trim(), "");
    }
}
