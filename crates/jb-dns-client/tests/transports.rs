//! Real-network transport tests against public resolvers.
//!
//! These tests require outbound internet access (available in CI/dev).
//! They exercise the ACTUAL UDP/TCP/DoT/DoH code paths end to end.

use jb_dns_client::{ClientConfig, DnsClient, Endpoint};
use jb_dns_protocol::RecordType;
use std::time::Duration;

fn client() -> DnsClient {
    DnsClient::new(ClientConfig {
        timeout: Duration::from_millis(5000),
        retries: 1,
        ..Default::default()
    })
    .unwrap()
}

#[tokio::test]
async fn udp_real_query_cloudflare() {
    let c = client();
    let ep = Endpoint::udp("1.1.1.1:53");
    let res = c.query(&ep, "example.com", RecordType::A).await.expect("udp query");
    assert!(
        res.response.answers.iter().any(|a| matches!(
            a.data,
            jb_dns_protocol::RecordData::A { .. }
        )),
        "expected A record: {:?}",
        res.response.answers
    );
    assert!(res.latency < Duration::from_secs(5));
}

#[tokio::test]
async fn tcp_real_query_google() {
    let c = client();
    let ep = Endpoint::tcp("8.8.8.8:53");
    let res = c.query(&ep, "example.com", RecordType::Aaaa).await;
    // AAAA of example.com exists (2606:2800:220:1:248:1893:25c8:1946)
    let res = res.expect("tcp query");
    assert!(
        res.response.answers.iter().any(|a| matches!(
            a.data,
            jb_dns_protocol::RecordData::Aaaa { .. }
        )),
        "expected AAAA: {:?}",
        res.response.answers
    );
    assert_eq!(res.protocol, jb_dns_client::Protocol::Tcp);
}

#[tokio::test]
async fn dot_real_query_cloudflare() {
    let c = client();
    let ep = Endpoint::dot("1.1.1.1:853", "cloudflare-dns.com");
    let res = c.query(&ep, "example.com", RecordType::A).await.expect("DoT query");
    assert!(res.response.answers.iter().any(|a| matches!(
        a.data,
        jb_dns_protocol::RecordData::A { .. }
    )));
}

#[tokio::test]
async fn doh_real_query_cloudflare() {
    let c = client();
    let ep = Endpoint::doh("https://cloudflare-dns.com/dns-query");
    let res = c.query(&ep, "example.com", RecordType::A).await.expect("DoH query");
    assert!(res.response.answers.iter().any(|a| matches!(
        a.data,
        jb_dns_protocol::RecordData::A { .. }
    )));
}

#[tokio::test]
async fn doh_real_query_google() {
    let c = client();
    let ep = Endpoint::doh("https://dns.google/dns-query");
    let res = c.query(&ep, "one.one.one.one", RecordType::Aaaa).await.expect("DoH google");
    assert!(!res.response.answers.is_empty());
}

#[tokio::test]
async fn nxdomain_is_reported_not_error() {
    let c = client();
    let ep = Endpoint::udp("1.1.1.1:53");
    let res = c
        .query(&ep, "this-domain-should-not-exist-jbdns-test.example", RecordType::A)
        .await
        .expect("exchange succeeds");
    assert_eq!(
        res.response.rcode,
        jb_dns_protocol::Rcode::NxDomain
    );
}

/// DoT with a WRONG server name must fail certificate verification —
/// proof that hostname verification is genuinely enforced.
#[tokio::test]
async fn dot_rejects_wrong_server_name() {
    let c = client();
    let ep = Endpoint::dot("1.1.1.1:853", "wrong-name.example");
    let err = c.query(&ep, "example.com", RecordType::A).await.unwrap_err();
    let msg = err.to_string();
    assert!(
        msg.contains("tls") || msg.contains("certificate") || msg.contains("InvalidDnsName"),
        "expected TLS failure, got: {msg}"
    );
}
