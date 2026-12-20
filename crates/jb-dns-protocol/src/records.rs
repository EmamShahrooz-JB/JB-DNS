//! Serializable record DTOs — the single representation used by the DNS
//! engine, the REST API and the frontend.

use crate::types::RecordType;
use hickory_proto::rr::dnssec::rdata::DNSSECRData;
use hickory_proto::rr::RData;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum RecordData {
    A { address: String },
    Aaaa { address: String },
    Cname { target: String },
    Ns { target: String },
    Ptr { target: String },
    Mx { preference: u16, exchange: String },
    Txt { strings: Vec<String> },
    Soa {
        mname: String,
        rname: String,
        serial: u32,
        refresh: u32,
        retry: u32,
        expire: u32,
        minimum: u32,
    },
    Srv {
        priority: u16,
        weight: u16,
        port: u16,
        target: String,
    },
    Caa {
        flag: u8,
        tag: String,
        value: String,
    },
    Dnskey {
        flags: u16,
        protocol: u8,
        algorithm: u8,
        public_key: String,
    },
    Ds {
        key_tag: u16,
        algorithm: u8,
        digest_type: u8,
        digest: String,
    },
    Rrsig {
        type_covered: String,
        algorithm: u8,
        labels: u8,
        original_ttl: u32,
        expiration: u32,
        inception: u32,
        key_tag: u16,
        signer_name: String,
        signature: String,
    },
    /// Any type we do not model individually — preserved verbatim.
    Other { rtype: String, data: String },
}

impl RecordData {
    /// Human-readable presentation format (like dig's ANSWER section data).
    pub fn presentation(&self) -> String {
        match self {
            RecordData::A { address } => address.clone(),
            RecordData::Aaaa { address } => address.clone(),
            RecordData::Cname { target } => target.clone(),
            RecordData::Ns { target } => target.clone(),
            RecordData::Ptr { target } => target.clone(),
            RecordData::Mx { preference, exchange } => format!("{preference} {exchange}"),
            RecordData::Txt { strings } => strings.join(" "),
            RecordData::Soa {
                mname,
                rname,
                serial,
                refresh,
                retry,
                expire,
                minimum,
            } => format!("{mname} {rname} {serial} {refresh} {retry} {expire} {minimum}"),
            RecordData::Srv {
                priority,
                weight,
                port,
                target,
            } => format!("{priority} {weight} {port} {target}"),
            RecordData::Caa { flag, tag, value } => format!("{flag} {tag} \"{value}\""),
            RecordData::Dnskey {
                flags,
                protocol,
                algorithm,
                public_key,
            } => format!("{flags} {protocol} {algorithm} {public_key}"),
            RecordData::Ds {
                key_tag,
                algorithm,
                digest_type,
                digest,
            } => format!("{key_tag} {algorithm} {digest_type} {digest}"),
            RecordData::Rrsig {
                type_covered,
                algorithm,
                labels,
                original_ttl,
                expiration,
                inception,
                key_tag,
                signer_name,
                signature,
            } => format!(
                "{type_covered} {algorithm} {labels} {original_ttl} {expiration} {inception} {key_tag} {signer_name} {signature}"
            ),
            RecordData::Other { data, .. } => data.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedRecord {
    pub name: String,
    pub rtype: RecordType,
    pub ttl: u32,
    #[serde(flatten)]
    pub data: RecordData,
}

impl ResolvedRecord {
    pub fn from_record(r: &hickory_proto::rr::Record) -> Self {
        let rtype = RecordType::try_from(r.record_type()).unwrap_or(RecordType::Any);
        let name = r.name().to_string().to_lowercase();
        let ttl = r.ttl();
        let data = match r.data() {
            Some(rd) => record_data(rd, rtype),
            None => RecordData::Other {
                rtype: rtype.to_string(),
                data: String::new(),
            },
        };
        Self {
            name,
            rtype,
            ttl,
            data,
        }
    }
}

fn name_str(n: &hickory_proto::rr::Name) -> String {
    n.to_string().trim_end_matches('.').to_lowercase()
}

fn record_data(rd: &RData, rtype: RecordType) -> RecordData {
    match rd {
        RData::A(a) => RecordData::A {
            address: a.0.to_string(),
        },
        RData::AAAA(a) => RecordData::Aaaa {
            address: a.0.to_string(),
        },
        RData::CNAME(c) => RecordData::Cname {
            target: name_str(&c.0),
        },
        RData::NS(ns) => RecordData::Ns {
            target: name_str(&ns.0),
        },
        RData::PTR(p) => RecordData::Ptr {
            target: name_str(&p.0),
        },
        RData::MX(mx) => RecordData::Mx {
            preference: mx.preference(),
            exchange: name_str(mx.exchange()),
        },
        RData::TXT(txt) => RecordData::Txt {
            strings: txt
                .txt_data()
                .iter()
                .map(|s| String::from_utf8_lossy(s).into_owned())
                .collect(),
        },
        RData::SOA(soa) => RecordData::Soa {
            mname: name_str(soa.mname()),
            rname: name_str(soa.rname()),
            serial: soa.serial(),
            refresh: soa.refresh() as u32,
            retry: soa.retry() as u32,
            expire: soa.expire() as u32,
            minimum: soa.minimum(),
        },
        RData::SRV(srv) => RecordData::Srv {
            priority: srv.priority(),
            weight: srv.weight(),
            port: srv.port(),
            target: name_str(srv.target()),
        },
        RData::CAA(caa) => RecordData::Caa {
            flag: if caa.issuer_critical { 0x80 } else { 0 },
            tag: caa.tag.to_string(),
            value: caa.value.to_string(),
        },
        RData::DNSSEC(DNSSECRData::DNSKEY(k)) => RecordData::Dnskey {
            flags: k.flags(),
            protocol: 3, // RFC 4034: protocol field is always 3
            algorithm: k.algorithm().into(),
            public_key: base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                k.public_key(),
            ),
        },
        RData::DNSSEC(DNSSECRData::DS(ds)) => RecordData::Ds {
            key_tag: ds.key_tag(),
            algorithm: ds.algorithm().into(),
            digest_type: ds.digest_type().into(),
            digest: hex_string(ds.digest()),
        },
        RData::DNSSEC(DNSSECRData::RRSIG(sig)) => RecordData::Rrsig {
            type_covered: RecordType::try_from(sig.type_covered())
                .map(|t| t.to_string())
                .unwrap_or_else(|_| format!("{:?}", sig.type_covered())),
            algorithm: sig.algorithm().into(),
            labels: sig.num_labels(),
            original_ttl: sig.original_ttl(),
            expiration: sig.sig_expiration(),
            inception: sig.sig_inception(),
            key_tag: sig.key_tag(),
            signer_name: name_str(sig.signer_name()),
            signature: base64::Engine::encode(
                &base64::engine::general_purpose::STANDARD,
                sig.sig(),
            ),
        },
        other => RecordData::Other {
            rtype: rtype.to_string(),
            data: format!("{other:?}"),
        },
    }
}

fn hex_string(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Extract SOA from the authority section (used for negative caching / TTL).
pub fn authority_soa(resp: &crate::ParsedResponse) -> Option<RecordData> {
    resp.authorities
        .iter()
        .find(|r| r.rtype == RecordType::Soa)
        .map(|r| r.data.clone())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{normalize_name, parse_response};
    use hickory_proto::op::{Message, MessageType};
    use hickory_proto::rr::Record;

    #[test]
    fn soa_from_authority() {
        let mut msg = Message::new();
        msg.set_id(5)
            .set_message_type(MessageType::Response)
            .set_response_code(hickory_proto::op::ResponseCode::NXDomain);
        msg.add_name_server(Record::from_rdata(
            normalize_name("example.com").unwrap(),
            60,
            RData::SOA(hickory_proto::rr::rdata::SOA::new(
                normalize_name("ns1.example.com").unwrap(),
                normalize_name("hostmaster.example.com").unwrap(),
                2026122001,
                7200,
                3600,
                1209600,
                300,
            )),
        ));
        let parsed = parse_response(&msg.to_vec().unwrap()).unwrap();
        let soa = authority_soa(&parsed).expect("soa present");
        match soa {
            RecordData::Soa { serial, minimum, .. } => {
                assert_eq!(serial, 2026122001);
                assert_eq!(minimum, 300);
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn dto_extraction_common_types() {
        use hickory_proto::rr::rdata::{A, AAAA, MX, TXT};
        use std::net::{Ipv4Addr, Ipv6Addr};
        let mut msg = Message::new();
        msg.set_id(1).set_message_type(MessageType::Response);
        msg.add_query(hickory_proto::op::Query::query(
            normalize_name("example.com").unwrap(),
            hickory_proto::rr::RecordType::A,
        ));
        msg.add_answer(Record::from_rdata(
            normalize_name("example.com").unwrap(),
            60,
            RData::A(A(Ipv4Addr::new(93, 184, 216, 34))),
        ));
        msg.add_answer(Record::from_rdata(
            normalize_name("www.example.com").unwrap(),
            60,
            RData::CNAME(hickory_proto::rr::rdata::CNAME(
                normalize_name("example.com").unwrap(),
            )),
        ));
        msg.add_answer(Record::from_rdata(
            normalize_name("example.com").unwrap(),
            60,
            RData::AAAA(AAAA(Ipv6Addr::LOCALHOST)),
        ));
        msg.add_answer(Record::from_rdata(
            normalize_name("example.com").unwrap(),
            60,
            RData::MX(MX::new(10, normalize_name("mail.example.com").unwrap())),
        ));
        msg.add_answer(Record::from_rdata(
            normalize_name("example.com").unwrap(),
            60,
            RData::TXT(TXT::new(vec!["v=spf1 -all".to_string()])),
        ));
        let parsed = parse_response(&msg.to_vec().unwrap()).unwrap();
        assert_eq!(parsed.answers.len(), 5);
        assert!(matches!(
            parsed.answers[0].data,
            RecordData::A { ref address } if address == "93.184.216.34"
        ));
        assert!(matches!(parsed.answers[1].data, RecordData::Cname { .. }));
        assert!(matches!(parsed.answers[2].data, RecordData::Aaaa { .. }));
        assert!(matches!(
            parsed.answers[3].data,
            RecordData::Mx { preference: 10, .. }
        ));
        assert!(matches!(
            parsed.answers[4].data,
            RecordData::Txt { .. }
        ));
        assert_eq!(parsed.answers[0].ttl, 60);
        let json = serde_json::to_string(&parsed).unwrap();
        assert!(json.contains("93.184.216.34"));
        assert!(json.contains("\"kind\":\"mx\""));
    }

    #[test]
    fn idn_query_builds() {
        use crate::{build_query, QueryOptions};
        match build_query("example.com", RecordType::A, 1, &QueryOptions::default()) {
            Ok(bytes) => assert!(!bytes.is_empty()),
            Err(e) => panic!("ascii domain must build: {e}"),
        }
        // Invalid label must produce a clean error, never a panic.
        assert!(build_query("exa mple.com", RecordType::A, 1, &QueryOptions::default()).is_err());
    }
}
