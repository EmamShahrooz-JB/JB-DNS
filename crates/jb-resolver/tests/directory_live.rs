//! Live verification of the resolver directory.
//!
//! Every entry marked `verified` in `data/resolvers/` must actually answer
//! real DNS queries over each protocol it declares. This test performs
//! genuine network I/O — it is the gate that upgrades `unverified` entries.

use jb_dns_client::{ClientConfig, DnsClient, Endpoint};
use jb_dns_protocol::RecordType;
use jb_resolver::directory::ValidationStatus;
use jb_resolver::{load_directory, ResolverInfo};
use std::path::PathBuf;
use std::time::Duration;

fn data_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../data/resolvers")
}

fn client() -> DnsClient {
    DnsClient::new(ClientConfig {
        timeout: Duration::from_millis(6000),
        retries: 1,
        ..Default::default()
    })
    .unwrap()
}

async fn check_udp(c: &DnsClient, info: &ResolverInfo) -> Result<(), String> {
    let mut last = String::new();
    for ip in &info.ipv4 {
        let ep = Endpoint::udp(format!("{ip}:53"));
        match c.query(&ep, "example.com", RecordType::A).await {
            Ok(r) if !r.response.answers.is_empty() => return Ok(()),
            Ok(_) => last = format!("{ip}: empty answer"),
            Err(e) => last = format!("{ip}: {e}"),
        }
    }
    Err(last)
}

async fn check_doh(c: &DnsClient, info: &ResolverInfo) -> Result<(), String> {
    let mut last = String::new();
    for u in &info.doh {
        let ep = Endpoint::doh(u.clone());
        match c.query(&ep, "example.com", RecordType::A).await {
            Ok(r) if !r.response.answers.is_empty() => return Ok(()),
            Ok(_) => last = format!("{u}: empty answer"),
            Err(e) => last = format!("{u}: {e}"),
        }
    }
    Err(last)
}

async fn check_dot(c: &DnsClient, info: &ResolverInfo) -> Result<(), String> {
    let mut last = String::new();
    for d in &info.dot {
        let ep = Endpoint::dot(d.address.clone(), d.server_name.clone());
        match c.query(&ep, "example.com", RecordType::A).await {
            Ok(r) if !r.response.answers.is_empty() => return Ok(()),
            Ok(_) => last = format!("{}: empty answer", d.address),
            Err(e) => last = format!("{}: {e}", d.address),
        }
    }
    Err(last)
}

/// Checks every entry live and prints a per-entry report; asserts only for
/// entries whose `validation_status` is `verified`.
#[tokio::test]
async fn all_verified_entries_actually_work() {
    let entries = load_directory(&data_dir()).expect("directory loads");
    assert!(!entries.is_empty(), "directory must not be empty");

    let c = client();
    let mut failures = Vec::new();
    for info in &entries {
        let mut report: Vec<String> = Vec::new();

        if info.supports("udp") || info.supports("tcp") {
            let r = check_udp(&c, info).await;
            report.push(format!("udp={}", status(&r)));
            if let (Err(e), true) = (&r, info.validation_status == ValidationStatus::Verified) {
                failures.push(format!("{} udp: {e}", info.id));
            }
        }
        if info.supports("doh") {
            let r = check_doh(&c, info).await;
            report.push(format!("doh={}", status(&r)));
            if let (Err(e), true) = (&r, info.validation_status == ValidationStatus::Verified) {
                failures.push(format!("{} doh: {e}", info.id));
            }
        }
        if info.supports("dot") {
            let r = check_dot(&c, info).await;
            report.push(format!("dot={}", status(&r)));
            if let (Err(e), true) = (&r, info.validation_status == ValidationStatus::Verified) {
                failures.push(format!("{} dot: {e}", info.id));
            }
        }
        println!(
            "LIVE {} [{}] {}",
            info.id,
            info.validation_status_string(),
            report.join(" ")
        );
    }
    assert!(
        failures.is_empty(),
        "verified entries failed live checks:\n{}",
        failures.join("\n")
    );
}

fn status(r: &Result<(), String>) -> &'static str {
    match r {
        Ok(()) => "OK",
        Err(_) => "FAIL",
    }
}

/// Every entry must pass schema validation and declare ≥1 protocol.
#[test]
fn directory_schema_is_valid() {
    let entries = load_directory(&data_dir()).expect("directory loads");
    assert!(!entries.is_empty(), "directory must contain entries");
    for info in &entries {
        assert!(!info.protocols.is_empty(), "{} has no protocols", info.id);
        assert!(!info.last_verified.is_empty());
    }
}

/// An engine built from the directory resolves for real over UDP.
#[tokio::test]
async fn engine_from_directory_resolves() {
    let entries = load_directory(&data_dir()).expect("directory loads");
    let infos: Vec<_> = entries.into_iter().take(1).collect();
    let engine = jb_resolver::ResolverEngine::new(
        infos,
        jb_resolver::engine::EngineConfig {
            mode: jb_resolver::SelectionMode::Adaptive,
            racing_candidates: 2,
            protocol_preference: vec!["udp".into(), "tcp".into()],
            client: ClientConfig {
                timeout: Duration::from_millis(6000),
                retries: 1,
                ..Default::default()
            },
        },
    )
    .expect("engine");
    let out = engine
        .resolve("example.com", RecordType::A)
        .await
        .expect("resolve");
    assert!(!out.response.answers.is_empty());
    assert!(out.latency_ms < 6000);
}
