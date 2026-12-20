//! Root DNSKEY over TCP/UDP — exercises the large-response path used by
//! DNSSEC chain validation.

use jb_dns_client::{ClientConfig, DnsClient, Endpoint};
use jb_dns_protocol::RecordType;
use std::time::Duration;

#[tokio::test]
async fn root_dnskey_over_tcp() {
    let c = DnsClient::new(ClientConfig {
        timeout: Duration::from_millis(8000),
        retries: 1,
        ..Default::default()
    }).unwrap();
    let ep = Endpoint::tcp("1.1.1.1:53");
    let res = c.query(&ep, ".", RecordType::Dnskey).await.expect("root DNSKEY via TCP");
    let keys = res.response.answers.iter().filter(|a| a.rtype == RecordType::Dnskey).count();
    println!("root DNSKEY answers={keys} latency={:?}", res.latency);
    assert!(keys >= 2, "root KSK+ZSK expected, got {keys}");
}

#[tokio::test]
async fn root_dnskey_udp_tc_bit() {
    let c = DnsClient::new(ClientConfig {
        timeout: Duration::from_millis(8000),
        retries: 1,
        ..Default::default()
    }).unwrap();
    // UDP will likely truncate → client must escalate to TCP automatically
    let ep = Endpoint::udp("1.1.1.1:53");
    let res = c.query(&ep, ".", RecordType::Dnskey).await.expect("root DNSKEY");
    let keys = res.response.answers.iter().filter(|a| a.rtype == RecordType::Dnskey).count();
    println!("root DNSKEY via udp-escalation answers={keys} proto={}", res.protocol);
    assert!(keys >= 2, "got {keys}");
}
