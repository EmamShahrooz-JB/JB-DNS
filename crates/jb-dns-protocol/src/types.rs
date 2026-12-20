//! Core DNS types exposed across the JB-DNS API boundary.

use serde::{Deserialize, Serialize};

/// Record types JB-DNS understands. Mirrors `hickory_proto`'s set plus
/// `Unknown(u16)` so exotic types round-trip instead of being dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RecordType {
    A,
    Aaaa,
    Aname,
    Any,
    Axfr,
    Caa,
    Cds,
    Cdnskey,
    Cname,
    Csync,
    Dnskey,
    Ds,
    Hinfo,
    Https,
    Ixfr,
    Key,
    Mx,
    Naptr,
    Ns,
    Nsec,
    Nsec3,
    Nsec3param,
    Null,
    Openpgpkey,
    Opt,
    Ptr,
    Rrsig,
    Sig,
    Soa,
    Srv,
    Sshfp,
    Svcb,
    Tlsa,
    Tsig,
    Txt,
    Zero,
    Unknown(u16),
}

impl RecordType {
    pub fn as_str(&self) -> String {
        match self {
            RecordType::A => "A".into(),
            RecordType::Aaaa => "AAAA".into(),
            RecordType::Aname => "ANAME".into(),
            RecordType::Any => "ANY".into(),
            RecordType::Axfr => "AXFR".into(),
            RecordType::Caa => "CAA".into(),
            RecordType::Cds => "CDS".into(),
            RecordType::Cdnskey => "CDNSKEY".into(),
            RecordType::Cname => "CNAME".into(),
            RecordType::Csync => "CSYNC".into(),
            RecordType::Dnskey => "DNSKEY".into(),
            RecordType::Ds => "DS".into(),
            RecordType::Hinfo => "HINFO".into(),
            RecordType::Https => "HTTPS".into(),
            RecordType::Ixfr => "IXFR".into(),
            RecordType::Key => "KEY".into(),
            RecordType::Mx => "MX".into(),
            RecordType::Naptr => "NAPTR".into(),
            RecordType::Ns => "NS".into(),
            RecordType::Nsec => "NSEC".into(),
            RecordType::Nsec3 => "NSEC3".into(),
            RecordType::Nsec3param => "NSEC3PARAM".into(),
            RecordType::Null => "NULL".into(),
            RecordType::Openpgpkey => "OPENPGPKEY".into(),
            RecordType::Opt => "OPT".into(),
            RecordType::Ptr => "PTR".into(),
            RecordType::Rrsig => "RRSIG".into(),
            RecordType::Sig => "SIG".into(),
            RecordType::Soa => "SOA".into(),
            RecordType::Srv => "SRV".into(),
            RecordType::Sshfp => "SSHFP".into(),
            RecordType::Svcb => "SVCB".into(),
            RecordType::Tlsa => "TLSA".into(),
            RecordType::Tsig => "TSIG".into(),
            RecordType::Txt => "TXT".into(),
            RecordType::Zero => "ZERO".into(),
            RecordType::Unknown(n) => format!("TYPE{n}"),
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        let u = s.trim().to_uppercase();
        let t = match u.as_str() {
            "A" => RecordType::A,
            "AAAA" => RecordType::Aaaa,
            "ANAME" => RecordType::Aname,
            "ANY" => RecordType::Any,
            "AXFR" => RecordType::Axfr,
            "CAA" => RecordType::Caa,
            "CDS" => RecordType::Cds,
            "CDNSKEY" => RecordType::Cdnskey,
            "CNAME" => RecordType::Cname,
            "CSYNC" => RecordType::Csync,
            "DNSKEY" => RecordType::Dnskey,
            "DS" => RecordType::Ds,
            "HINFO" => RecordType::Hinfo,
            "HTTPS" => RecordType::Https,
            "IXFR" => RecordType::Ixfr,
            "KEY" => RecordType::Key,
            "MX" => RecordType::Mx,
            "NAPTR" => RecordType::Naptr,
            "NS" => RecordType::Ns,
            "NSEC" => RecordType::Nsec,
            "NSEC3" => RecordType::Nsec3,
            "NSEC3PARAM" => RecordType::Nsec3param,
            "NULL" => RecordType::Null,
            "OPENPGPKEY" => RecordType::Openpgpkey,
            "OPT" => RecordType::Opt,
            "PTR" => RecordType::Ptr,
            "RRSIG" => RecordType::Rrsig,
            "SIG" => RecordType::Sig,
            "SOA" => RecordType::Soa,
            "SRV" => RecordType::Srv,
            "SSHFP" => RecordType::Sshfp,
            "SVCB" => RecordType::Svcb,
            "TLSA" => RecordType::Tlsa,
            "TSIG" => RecordType::Tsig,
            "TXT" => RecordType::Txt,
            "ZERO" => RecordType::Zero,
            other => {
                let n = other.strip_prefix("TYPE")?.parse::<u16>().ok()?;
                RecordType::Unknown(n)
            }
        };
        Some(t)
    }
}

impl std::fmt::Display for RecordType {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.as_str())
    }
}

impl From<RecordType> for hickory_proto::rr::RecordType {
    fn from(t: RecordType) -> Self {
        use hickory_proto::rr::RecordType as H;
        match t {
            RecordType::A => H::A,
            RecordType::Aaaa => H::AAAA,
            RecordType::Aname => H::ANAME,
            RecordType::Any => H::ANY,
            RecordType::Axfr => H::AXFR,
            RecordType::Caa => H::CAA,
            RecordType::Cds => H::CDS,
            RecordType::Cdnskey => H::CDNSKEY,
            RecordType::Cname => H::CNAME,
            RecordType::Csync => H::CSYNC,
            RecordType::Dnskey => H::DNSKEY,
            RecordType::Ds => H::DS,
            RecordType::Hinfo => H::HINFO,
            RecordType::Https => H::HTTPS,
            RecordType::Ixfr => H::IXFR,
            RecordType::Key => H::KEY,
            RecordType::Mx => H::MX,
            RecordType::Naptr => H::NAPTR,
            RecordType::Ns => H::NS,
            RecordType::Nsec => H::NSEC,
            RecordType::Nsec3 => H::NSEC3,
            RecordType::Nsec3param => H::NSEC3PARAM,
            RecordType::Null => H::NULL,
            RecordType::Openpgpkey => H::OPENPGPKEY,
            RecordType::Opt => H::OPT,
            RecordType::Ptr => H::PTR,
            RecordType::Rrsig => H::RRSIG,
            RecordType::Sig => H::SIG,
            RecordType::Soa => H::SOA,
            RecordType::Srv => H::SRV,
            RecordType::Sshfp => H::SSHFP,
            RecordType::Svcb => H::SVCB,
            RecordType::Tlsa => H::TLSA,
            RecordType::Tsig => H::TSIG,
            RecordType::Txt => H::TXT,
            RecordType::Zero => H::ZERO,
            RecordType::Unknown(n) => H::from(n),
        }
    }
}

impl TryFrom<hickory_proto::rr::RecordType> for RecordType {
    type Error = ();
    fn try_from(t: hickory_proto::rr::RecordType) -> Result<Self, Self::Error> {
        use hickory_proto::rr::RecordType as H;
        let r = match t {
            H::A => RecordType::A,
            H::AAAA => RecordType::Aaaa,
            H::ANAME => RecordType::Aname,
            H::ANY => RecordType::Any,
            H::AXFR => RecordType::Axfr,
            H::CAA => RecordType::Caa,
            H::CDS => RecordType::Cds,
            H::CDNSKEY => RecordType::Cdnskey,
            H::CNAME => RecordType::Cname,
            H::CSYNC => RecordType::Csync,
            H::DNSKEY => RecordType::Dnskey,
            H::DS => RecordType::Ds,
            H::HINFO => RecordType::Hinfo,
            H::HTTPS => RecordType::Https,
            H::IXFR => RecordType::Ixfr,
            H::KEY => RecordType::Key,
            H::MX => RecordType::Mx,
            H::NAPTR => RecordType::Naptr,
            H::NS => RecordType::Ns,
            H::NSEC => RecordType::Nsec,
            H::NSEC3 => RecordType::Nsec3,
            H::NSEC3PARAM => RecordType::Nsec3param,
            H::NULL => RecordType::Null,
            H::OPENPGPKEY => RecordType::Openpgpkey,
            H::OPT => RecordType::Opt,
            H::PTR => RecordType::Ptr,
            H::RRSIG => RecordType::Rrsig,
            H::SIG => RecordType::Sig,
            H::SOA => RecordType::Soa,
            H::SRV => RecordType::Srv,
            H::SSHFP => RecordType::Sshfp,
            H::SVCB => RecordType::Svcb,
            H::TLSA => RecordType::Tlsa,
            H::TSIG => RecordType::Tsig,
            H::TXT => RecordType::Txt,
            H::ZERO => RecordType::Zero,
            H::Unknown(n) => RecordType::Unknown(n),
            _ => return Err(()),
        };
        Ok(r)
    }
}

/// DNS response codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Rcode {
    NoError,
    FormErr,
    ServFail,
    NxDomain,
    NotImp,
    Refused,
    YxDomain,
    YxRrSet,
    NxRrSet,
    NotAuth,
    NotZone,
    Other(u16),
}

impl Rcode {
    pub fn from_proto(rc: hickory_proto::op::ResponseCode) -> Self {
        use hickory_proto::op::ResponseCode as H;
        match rc {
            H::NoError => Rcode::NoError,
            H::FormErr => Rcode::FormErr,
            H::ServFail => Rcode::ServFail,
            H::NXDomain => Rcode::NxDomain,
            H::NotImp => Rcode::NotImp,
            H::Refused => Rcode::Refused,
            H::YXDomain => Rcode::YxDomain,
            H::YXRRSet => Rcode::YxRrSet,
            H::NXRRSet => Rcode::NxRrSet,
            H::NotAuth => Rcode::NotAuth,
            H::NotZone => Rcode::NotZone,
            other => Rcode::Other(u16::from(other)),
        }
    }

    pub fn is_success(&self) -> bool {
        matches!(self, Rcode::NoError)
    }
}

impl std::fmt::Display for Rcode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Rcode::NoError => write!(f, "NOERROR"),
            Rcode::FormErr => write!(f, "FORMERR"),
            Rcode::ServFail => write!(f, "SERVFAIL"),
            Rcode::NxDomain => write!(f, "NXDOMAIN"),
            Rcode::NotImp => write!(f, "NOTIMP"),
            Rcode::Refused => write!(f, "REFUSED"),
            Rcode::YxDomain => write!(f, "YXDOMAIN"),
            Rcode::YxRrSet => write!(f, "YXRRSET"),
            Rcode::NxRrSet => write!(f, "NXRRSET"),
            Rcode::NotAuth => write!(f, "NOTAUTH"),
            Rcode::NotZone => write!(f, "NOTZONE"),
            Rcode::Other(v) => write!(f, "RCODE({v})"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_type_roundtrip() {
        for t in [
            RecordType::A,
            RecordType::Aaaa,
            RecordType::Mx,
            RecordType::Rrsig,
            RecordType::Unknown(1234),
        ] {
            let s = t.as_str();
            assert_eq!(RecordType::parse(&s), Some(t), "roundtrip {s}");
        }
        assert_eq!(RecordType::parse("bogus"), None);
        assert_eq!(RecordType::parse("TYPE65535"), Some(RecordType::Unknown(65535)));
        let h: hickory_proto::rr::RecordType = RecordType::Https.into();
        assert_eq!(RecordType::try_from(h), Ok(RecordType::Https));
        let h2: hickory_proto::rr::RecordType = RecordType::Unknown(9999).into();
        assert_eq!(RecordType::try_from(h2), Ok(RecordType::Unknown(9999)));
    }

    #[test]
    fn rcode_display() {
        assert_eq!(Rcode::NxDomain.to_string(), "NXDOMAIN");
        assert!(Rcode::NoError.is_success());
        assert!(!Rcode::ServFail.is_success());
    }
}
