//! DNSSEC validation — real cryptographic chain validation.
//!
//! Architecture: `hickory-proto`'s `DnssecDnsHandle` performs DNSKEY/DS/
//! RRSIG verification against the ICANN root trust anchors, while the
//! **transport underneath is JB-DNS's own** (UDP → TCP escalation, DoT/DoH
//! capable). Two deliberate choices:
//!
//! * **CD (Checking Disabled) is set on the wire** by our transport, so the
//!   validator receives raw data even from upstreams that already validate
//!   — validation outcome depends on *our* crypto, not on the upstream's.
//! * The hickory *resolver* stack is bypassed (its TCP-retry path produced
//!   empty messages for the large root DNSKEY RRset in this environment).

use base64::Engine as _;
use hickory_proto::op::{Message, MessageType, OpCode};
use hickory_proto::rr::dnssec::{PublicKeyBuf, TrustAnchor};
use hickory_proto::rr::{Name, RecordType as HRecordType};
use hickory_proto::xfer::{DnsHandle, DnsRequest, DnsResponse, DnsResponseStream, DnssecDnsHandle};
use jb_dns_client::{ClientConfig, DnsClient, Endpoint};
use futures::StreamExt;
use jb_dns_protocol::{build_query, new_query_id, parse_response, QueryOptions, RecordType, Rcode};
use serde::Serialize;
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum DnssecResult {
    /// Chain of trust verified to a trust anchor.
    Secure,
    /// Zone is not signed — validation cannot apply (not an error).
    Insecure,
    /// Cryptographic validation failed — do not trust the answer.
    Bogus(String),
    /// Could not determine (network error, timeout, resolver issue).
    Indeterminate(String),
}

impl DnssecResult {
    pub fn is_secure(&self) -> bool {
        matches!(self, DnssecResult::Secure)
    }

    pub fn as_str(&self) -> String {
        match self {
            DnssecResult::Secure => "secure".into(),
            DnssecResult::Insecure => "insecure".into(),
            DnssecResult::Bogus(_) => "bogus".into(),
            DnssecResult::Indeterminate(_) => "indeterminate".into(),
        }
    }
}

#[derive(Debug, Error)]
pub enum DnssecError {
    #[error("bad nameserver '{0}'")]
    BadNameserver(String),
    #[error("transport: {0}")]
    Transport(String),
    #[error("wire: {0}")]
    Wire(String),
}

/// Classify a validation error string (unit-testable pure function).
pub fn classify_validation_error(err: &str) -> DnssecResult {
    let e = err.to_lowercase();
    if e.contains("rrsigsnotpresent")
        || e.contains("no rrsig")
        || (e.contains("rrsig") && e.contains("not present"))
    {
        return DnssecResult::Insecure;
    }
    if e.contains("could not validate all dnskeys")
        || e.contains("validation failed")
        || e.contains("revoked")
        || e.contains("zone key")
        || e.contains("mismatched algorithm")
        || e.contains("proof")
        || e.contains("signature")
        || e.contains("verify")
        || e.contains("crypto")
        || e.contains("trust anchor")
        || e.contains("exceeded max validation depth")
    {
        return DnssecResult::Bogus(err.to_string());
    }
    DnssecResult::Indeterminate(err.to_string())
}

// ---------------------------------------------------------------------------
// JB-DNS transport as a hickory DnsHandle
// ---------------------------------------------------------------------------

struct TransportInner {
    client: DnsClient,
    endpoint: Endpoint,
}

impl TransportInner {
    async fn exchange(&self, req: &DnsRequest) -> Result<DnsResponse, hickory_proto::error::ProtoError> {
        use hickory_proto::error::{ProtoError, ProtoErrorKind};
        let msg: &Message = req;
        let mut wire = msg
            .to_vec()
            .map_err(|e| ProtoError::from(ProtoErrorKind::Msg(e.to_string())))?;
        // Force CD=1: upstreams that validate must still hand us the raw
        // (possibly broken) data so OUR validator decides.
        if wire.len() >= 4 {
            wire[3] |= 0x10;
        }
        let id = msg.id();
        let raw = self
            .client
            .exchange_raw(&self.endpoint, &wire)
            .await
            .map_err(|e| ProtoError::from(ProtoErrorKind::Msg(e.to_string())))?;
        if raw.len() < 4 || raw[0..2] != id.to_be_bytes() {
            return Err(ProtoError::from(ProtoErrorKind::Msg(
                "response id mismatch".into(),
            )));
        }
        let m = Message::from_vec(&raw)
            .map_err(|e| ProtoError::from(ProtoErrorKind::Msg(e.to_string())))?;
        DnsResponse::from_message(m)
    }
}

#[derive(Clone)]
pub struct TransportHandle {
    inner: Arc<TransportInner>,
}

impl DnsHandle for TransportHandle {
    type Response = DnsResponseStream;
    type Error = hickory_proto::error::ProtoError;

    fn send<R: Into<DnsRequest> + Unpin + Send + 'static>(&self, request: R) -> Self::Response {
        let req = request.into();
        let inner = self.inner.clone();
        let fut = Box::pin(async move { inner.exchange(&req).await });
        DnsResponseStream::from(fut)
    }
}

// ---------------------------------------------------------------------------
// Trust anchors
// ---------------------------------------------------------------------------

/// Root KSK-2024 (key tag 38696), published 2024-07-18 per IANA's official
/// `root-anchors.xml` (https://data.iana.org/root-anchors/root-anchors.xml,
/// fetched 2026-12-20). hickory 0.24.4 only ships the KSK-2010/KSK-2017
/// anchors; since the root rollover the root DNSKEY RRset is signed by
/// KSK-2024, so without this anchor every validation fails.
const ROOT_KSK_2024_B64: &str = "AwEAAa96jeuknZlaeSrvyAJj6ZHv28hhOKkx3rLGXVaC6rXTsDc449/cidltpkyGwCJNnOAlFNKF2jBosZBU5eeHspaQWOmOElZsjICMQMC3aeHbGiShvZsx4wMYSjH8e7Vrhbu6irwCzVBApESjbUdpWWmEnhathWu1jo+siFUiRAAxm9qyJNg/wOZqqzL/dL/q8PkcRU5oUKEpUge71M3ej2/7CPqpdVwuMoTvoB+ZOT4YeGyxMvHmbrxlFzGOHOijtzN+u1TQNatX2XBuzZNQ1K+s2CXkPIZo7s6JgZyvaBevYtxPvYLw4z9mR7K2vaF18UYH9Z9GNUUeayffKC73PYc=";

/// Trust anchor set: hickory defaults (KSK-2010/2017) + KSK-2024.
fn trust_anchor() -> TrustAnchor {
    let mut ta = TrustAnchor::default();
    let raw = base64::engine::general_purpose::STANDARD
        .decode(ROOT_KSK_2024_B64)
        .expect("static root anchor is valid base64");
    ta.insert_trust_anchor(&PublicKeyBuf::new(raw));
    ta
}

// ---------------------------------------------------------------------------
// Validator
// ---------------------------------------------------------------------------

pub struct DnssecValidator {
    transport: TransportHandle,
    endpoint: Endpoint,
    client: DnsClient,
}

impl DnssecValidator {
    /// Validate through `nameserver` (ip:port — plain DNS; DoT/DoH endpoints
    /// can be constructed with [`DnssecValidator::with_endpoint`]).
    pub fn new(nameserver: &str) -> Result<Self, DnssecError> {
        let endpoint = Endpoint::udp(nameserver.to_string());
        endpoint
            .validate()
            .map_err(|_| DnssecError::BadNameserver(nameserver.to_string()))?;
        Self::with_endpoint(endpoint)
    }

    pub fn with_endpoint(endpoint: Endpoint) -> Result<Self, DnssecError> {
        let client = DnsClient::new(ClientConfig {
            timeout: Duration::from_millis(8000),
            retries: 1,
            ..Default::default()
        })
        .map_err(|e| DnssecError::Transport(e.to_string()))?;
        let transport = TransportHandle {
            inner: Arc::new(TransportInner {
                client: client.clone(),
                endpoint: endpoint.clone(),
            }),
        };
        Ok(Self {
            transport,
            endpoint,
            client,
        })
    }

    /// Validate the RRset for `name`.
    pub async fn validate(&self, name: &str, rtype: RecordType) -> DnssecResult {
        // ---- Pass 1: existence over JB-DNS transport (CD=1) ----
        let plain_opts = QueryOptions {
            dnssec_ok: false,
            ..Default::default()
        };
        let id = new_query_id();
        let mut wire = match build_query(name, rtype, id, &plain_opts) {
            Ok(w) => w,
            Err(e) => return DnssecResult::Indeterminate(e.to_string()),
        };
        // CD=1: get the raw data even from validating upstreams.
        if wire.len() >= 4 {
            wire[3] |= 0x10;
        }
        let raw = match self.client.exchange_raw(&self.endpoint, &wire).await {
            Ok(r) => r,
            Err(e) => return DnssecResult::Indeterminate(e.to_string()),
        };
        let plain = match parse_response(&raw) {
            Ok(p) if p.id == id => p,
            Ok(_) => return DnssecResult::Indeterminate("response id mismatch".into()),
            Err(e) => return DnssecResult::Indeterminate(e.to_string()),
        };
        match plain.rcode {
            Rcode::NxDomain => {
                return DnssecResult::Indeterminate("name does not exist".into())
            }
            Rcode::ServFail => {
                // With CD=1 an upstream SERVFAIL is a real server problem.
                return DnssecResult::Indeterminate("upstream SERVFAIL".into());
            }
            Rcode::NoError if plain.answers.is_empty() => {
                return DnssecResult::Indeterminate(format!(
                    "no {rtype} records to validate"
                ));
            }
            _ => {}
        }

        // ---- Pass 2: validating pass through hickory's crypto ----
        let validator =
            DnssecDnsHandle::with_trust_anchor(self.transport.clone(), trust_anchor());
        let mut msg = Message::new();
        msg.set_id(new_query_id())
            .set_message_type(MessageType::Query)
            .set_op_code(OpCode::Query)
            .set_recursion_desired(true);
        let qname = match Name::from_utf8(name.trim().trim_end_matches('.')) {
            Ok(n) => n,
            Err(e) => return DnssecResult::Indeterminate(format!("bad name: {e}")),
        };
        let htype: HRecordType = rtype.into();
        msg.add_query(hickory_proto::op::Query::query(qname, htype));

        let stream = validator.send(DnsRequest::from(msg));
        futures::pin_mut!(stream);
        let mut last_err: Option<String> = None;
        while let Some(item) = stream.next().await {
            match item {
                Ok(_validated) => return DnssecResult::Secure,
                Err(e) => last_err = Some(e.to_string()),
            }
        }
        match last_err {
            Some(e) => classify_validation_error(&e),
            None => DnssecResult::Indeterminate(
                "validation stream ended without result".into(),
            ),
        }
    }

    /// Test/debug helper: raw exchange through the validator's endpoint.
    pub async fn debug_exchange(&self, wire: &[u8]) -> Result<Vec<u8>, String> {
        self.client
            .exchange_raw(&self.endpoint, wire)
            .await
            .map_err(|e| e.to_string())
    }

    pub async fn validate_a(&self, name: &str) -> DnssecResult {
        self.validate(name, RecordType::A).await
    }
}

/// Convenience: one-shot validation against a nameserver.
pub async fn validate_name(name: &str, nameserver: &str) -> DnssecResult {
    match DnssecValidator::new(nameserver) {
        Ok(v) => v.validate_a(name).await,
        Err(e) => DnssecResult::Indeterminate(e.to_string()),
    }
}

/// Shared handle type used by the API layer.
pub type SharedValidator = Arc<DnssecValidator>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classification_of_error_strings() {
        assert_eq!(
            classify_validation_error("proto error: no RRSIGs present for example.com. A"),
            DnssecResult::Insecure
        );
        assert_eq!(
            classify_validation_error("validation failed"),
            DnssecResult::Bogus("validation failed".into())
        );
        assert!(matches!(
            classify_validation_error("revoked key"),
            DnssecResult::Bogus(_)
        ));
        assert!(matches!(
            classify_validation_error("request timed out"),
            DnssecResult::Indeterminate(_)
        ));
        assert!(matches!(
            classify_validation_error("No connections available"),
            DnssecResult::Indeterminate(_)
        ));
    }

    #[test]
    fn bad_nameserver_is_reported() {
        assert!(matches!(
            DnssecValidator::new("not-an-addr"),
            Err(DnssecError::BadNameserver(_))
        ));
    }

    /// LIVE: cloudflare.com is signed with a valid chain to the root.
    #[tokio::test]
    async fn live_signed_domain_validates_secure() {
        let v = DnssecValidator::new("1.1.1.1:53").unwrap();
        let r = v.validate_a("cloudflare.com").await;
        assert_eq!(r, DnssecResult::Secure, "cloudflare.com chain must verify");
    }

    /// LIVE: dnssec-failed.org exists specifically with broken signatures —
    /// the validator must flag it Bogus, not silently accept it.
    #[tokio::test]
    async fn live_broken_signatures_detected() {
        let v = DnssecValidator::new("1.1.1.1:53").unwrap();
        let r = v.validate_a("dnssec-failed.org").await;
        assert!(
            matches!(r, DnssecResult::Bogus(_)),
            "expected Bogus for dnssec-failed.org, got {r:?}"
        );
    }

    /// LIVE: a name that does not exist cannot be validated.
    #[tokio::test]
    async fn live_nonexistent_name_indeterminate() {
        let v = DnssecValidator::new("1.1.1.1:53").unwrap();
        let r = v.validate_a("this-definitely-does-not-exist-jbdns.example").await;
        assert!(
            matches!(r, DnssecResult::Indeterminate(_)),
            "got {r:?}"
        );
    }
}
