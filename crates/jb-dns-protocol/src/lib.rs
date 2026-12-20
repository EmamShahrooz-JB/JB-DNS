//! DNS wire format support for JB-DNS.
//!
//! This crate provides:
//! * [`build_query`] — RFC 1035 query construction with EDNS0 (RFC 6891)
//!   including the DNSSEC OK bit,
//! * [`parse_response`] — strict response parsing,
//! * [`validate_response`] — ID/rcode cross-checks against the original
//!   query (anti-spoofing basics),
//! * serializable record DTOs shared with the REST API / frontend.
//!
//! The binary codec and DNSSEC crypto primitives are provided by
//! `hickory-proto` (MIT / Apache-2.0) — a battle-tested implementation —
//! while transport, policy and validation flow are JB-DNS's own.

pub mod records;
pub mod types;

pub use records::{authority_soa, RecordData, ResolvedRecord};
pub use types::{RecordType, Rcode};

use hickory_proto::op::{Edns, Message, MessageType, OpCode};
use rand::Rng;
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ProtoError {
    #[error("wire parse error: {0}")]
    Parse(String),
    #[error("query/response id mismatch: query={query} response={response}")]
    IdMismatch { query: u16, response: u16 },
    #[error("response code: {0:?}")]
    Rcode(Rcode),
    #[error("truncated response")]
    Truncated,
}

/// Options controlling query construction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueryOptions {
    pub recursion_desired: bool,
    /// Include an EDNS0 OPT record.
    pub edns: bool,
    /// Advertise EDNS UDP payload size (512..=4096).
    pub payload_size: u16,
    /// Set the DNSSEC OK bit (requests DNSSEC RRs / validation data).
    pub dnssec_ok: bool,
}

impl Default for QueryOptions {
    fn default() -> Self {
        Self {
            recursion_desired: true,
            edns: true,
            payload_size: 1232,
            dnssec_ok: false,
        }
    }
}

/// Build a wire-format DNS query for `name`/`rtype` with transaction `id`.
pub fn build_query(
    name: &str,
    rtype: RecordType,
    id: u16,
    opts: &QueryOptions,
) -> Result<Vec<u8>, ProtoError> {
    let mut msg = Message::new();
    msg.set_id(id)
        .set_message_type(MessageType::Query)
        .set_op_code(OpCode::Query)
        .set_recursion_desired(opts.recursion_desired)
        .set_authoritative(false);
    let rr_name = normalize_name(name)?;
    let hickory_type: hickory_proto::rr::RecordType = rtype.into();
    msg.add_query(hickory_proto::op::Query::query(rr_name, hickory_type));
    if opts.edns {
        let mut edns = Edns::new();
        edns.set_version(0);
        edns.set_max_payload(opts.payload_size);
        edns.set_dnssec_ok(opts.dnssec_ok);
        msg.set_edns(edns);
    }
    msg.to_vec()
        .map_err(|e| ProtoError::Parse(e.to_string()))
}

/// Normalize a domain for querying: trim, lowercase, validate labels,
/// IDN input converted via punycode.
pub fn normalize_name(name: &str) -> Result<hickory_proto::rr::Name, ProtoError> {
    let raw = name.trim();
    // root zone queries: "." (or empty input is still an error)
    if raw == "." {
        return Ok(hickory_proto::rr::Name::root());
    }
    let trimmed = raw.trim_end_matches('.').to_lowercase();
    if trimmed.is_empty() {
        return Err(ProtoError::Parse("empty domain name".into()));
    }
    if trimmed.len() > 253 {
        return Err(ProtoError::Parse("domain too long (>253)".into()));
    }
    hickory_proto::rr::Name::from_utf8(&trimmed)
        .map_err(|e| ProtoError::Parse(format!("invalid domain '{name}': {e}")))
}

/// A parsed DNS response reduced to JB-DNS types.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ParsedResponse {
    pub id: u16,
    pub rcode: Rcode,
    pub authoritative: bool,
    pub truncated: bool,
    /// DNSSEC: Authenticated Data flag set by a validating resolver.
    pub authenticated_data: bool,
    pub checking_disabled: bool,
    pub recursion_available: bool,
    pub answers: Vec<ResolvedRecord>,
    pub authorities: Vec<ResolvedRecord>,
    pub additionals: Vec<ResolvedRecord>,
    /// EDNS payload size advertised by the responder, if any.
    pub edns_payload: Option<u16>,
}

/// Parse a DNS response packet. Parsing is strict: malformed packets are
/// rejected before any further processing.
pub fn parse_response(bytes: &[u8]) -> Result<ParsedResponse, ProtoError> {
    if bytes.len() < 12 {
        return Err(ProtoError::Parse(format!(
            "packet too short: {} bytes",
            bytes.len()
        )));
    }
    let msg = Message::from_vec(bytes).map_err(|e| ProtoError::Parse(e.to_string()))?;
    if !matches!(msg.message_type(), MessageType::Response) {
        return Err(ProtoError::Parse("packet is not a response".into()));
    }
    Ok(ParsedResponse {
        id: msg.id(),
        rcode: Rcode::from_proto(msg.response_code()),
        authoritative: msg.authoritative(),
        truncated: msg.truncated(),
        authenticated_data: msg.authentic_data(),
        checking_disabled: msg.checking_disabled(),
        recursion_available: msg.recursion_available(),
        answers: msg.answers().iter().map(ResolvedRecord::from_record).collect(),
        authorities: msg
            .name_servers()
            .iter()
            .map(ResolvedRecord::from_record)
            .collect(),
        additionals: msg
            .additionals()
            .iter()
            .map(ResolvedRecord::from_record)
            .collect(),
        edns_payload: msg.extensions().as_ref().map(|e| e.max_payload()),
    })
}

/// Cross-check a response against the query we sent (anti-spoofing basics)
/// and surface server errors as [`ProtoError::Rcode`].
pub fn validate_response(
    _name: &str,
    _rtype: RecordType,
    query_id: u16,
    resp: &ParsedResponse,
) -> Result<(), ProtoError> {
    if resp.id != query_id {
        return Err(ProtoError::IdMismatch {
            query: query_id,
            response: resp.id,
        });
    }
    match resp.rcode {
        Rcode::ServFail => Err(ProtoError::Rcode(Rcode::ServFail)),
        Rcode::Refused => Err(ProtoError::Rcode(Rcode::Refused)),
        Rcode::FormErr => Err(ProtoError::Rcode(Rcode::FormErr)),
        _ => Ok(()),
    }
}

/// Full parse + validate helper used by transports.
pub fn parse_and_validate(
    name: &str,
    rtype: RecordType,
    query_id: u16,
    bytes: &[u8],
) -> Result<ParsedResponse, ProtoError> {
    let resp = parse_response(bytes)?;
    validate_response(name, rtype, query_id, &resp)?;
    Ok(resp)
}

/// Random transaction id for a new query.
pub fn new_query_id() -> u16 {
    rand::thread_rng().gen()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_wire_is_valid_and_roundtrips() {
        let opts = QueryOptions::default();
        let pkt = build_query("example.com", RecordType::A, 0x1234, &opts).unwrap();
        assert!(pkt.len() >= 12);
        assert_eq!(&pkt[0..2], &[0x12, 0x34]); // id
        assert_eq!(pkt[2] & 0x80, 0); // QR = query
        assert_ne!(pkt[2] & 0x01, 0); // RD set (flags byte 0, bit 0)
        let msg = Message::from_vec(&pkt).expect("query parses");
        assert_eq!(msg.queries().len(), 1);
        assert_eq!(
            msg.queries()[0].name().to_string().to_lowercase().trim_end_matches('.'),
            "example.com"
        );
        assert!(msg.extensions().is_some(), "EDNS OPT present");
    }

    #[test]
    fn edns_do_bit_roundtrip() {
        let opts = QueryOptions {
            dnssec_ok: true,
            ..Default::default()
        };
        let pkt = build_query("example.com", RecordType::Dnskey, 7, &opts).unwrap();
        let msg = Message::from_vec(&pkt).unwrap();
        let edns = msg.extensions().as_ref().expect("edns present");
        assert!(edns.dnssec_ok(), "DO bit set");
    }

    #[test]
    fn normalize_rejects_bad_names() {
        assert!(normalize_name("").is_err());
        assert!(normalize_name(&"a".repeat(300)).is_err());
        assert!(normalize_name("exa mple.com").is_err());
        assert_eq!(
            normalize_name("EXAMPLE.COM.").unwrap().to_string().trim_end_matches('.'),
            "example.com"
        );
    }

    #[test]
    fn malformed_packets_rejected() {
        assert!(parse_response(&[]).is_err());
        assert!(parse_response(&[0u8; 5]).is_err());
        assert!(parse_response(&[0xff; 40]).is_err());
    }

    #[test]
    fn id_mismatch_detected() {
        let mut msg = Message::new();
        msg.set_id(999)
            .set_message_type(MessageType::Response)
            .set_op_code(OpCode::Query);
        msg.add_query(hickory_proto::op::Query::query(
            normalize_name("example.com").unwrap(),
            hickory_proto::rr::RecordType::A,
        ));
        let bytes = msg.to_vec().unwrap();
        let parsed = parse_response(&bytes).unwrap();
        assert!(matches!(
            validate_response("example.com", RecordType::A, 1, &parsed),
            Err(ProtoError::IdMismatch { .. })
        ));
        assert!(validate_response("example.com", RecordType::A, 999, &parsed).is_ok());
    }

    #[test]
    fn servfail_surfaces_as_error() {
        let mut msg = Message::new();
        msg.set_id(1)
            .set_message_type(MessageType::Response)
            .set_response_code(hickory_proto::op::ResponseCode::ServFail);
        let parsed = parse_response(&msg.to_vec().unwrap()).unwrap();
        assert_eq!(
            validate_response("a.example", RecordType::A, 1, &parsed),
            Err(ProtoError::Rcode(Rcode::ServFail))
        );
    }

    #[test]
    fn query_flags_for_nonrecursive_mode() {
        let opts = QueryOptions {
            recursion_desired: false,
            ..Default::default()
        };
        let pkt = build_query("example.com", RecordType::Ns, 1, &opts).unwrap();
        let msg = Message::from_vec(&pkt).unwrap();
        assert!(!msg.recursion_desired());
    }
}
