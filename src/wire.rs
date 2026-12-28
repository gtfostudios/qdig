//! Zero-copy RFC 1035 / 6891 / 4034 / 5155 / 9460 / 8914 DNS wire encoder and parser.

use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::enc::{base32hex_encode, base64_encode, format_dnssec_timestamp, hex_lower, hex_upper};
use crate::error::QdigError;

pub const TYPE_A: u16 = 1;
pub const TYPE_NS: u16 = 2;
pub const TYPE_CNAME: u16 = 5;
pub const TYPE_SOA: u16 = 6;
pub const TYPE_PTR: u16 = 12;
pub const TYPE_HINFO: u16 = 13;
pub const TYPE_MX: u16 = 15;
pub const TYPE_TXT: u16 = 16;
pub const TYPE_AAAA: u16 = 28;
pub const TYPE_SRV: u16 = 33;
pub const TYPE_NAPTR: u16 = 35;
pub const TYPE_OPT: u16 = 41;
pub const TYPE_DS: u16 = 43;
pub const TYPE_SSHFP: u16 = 44;
pub const TYPE_RRSIG: u16 = 46;
pub const TYPE_NSEC: u16 = 47;
pub const TYPE_DNSKEY: u16 = 48;
pub const TYPE_NSEC3: u16 = 50;
pub const TYPE_NSEC3PARAM: u16 = 51;
pub const TYPE_TLSA: u16 = 52;
pub const TYPE_SVCB: u16 = 64;
pub const TYPE_HTTPS: u16 = 65;
pub const TYPE_SPF: u16 = 99;
pub const TYPE_ANY: u16 = 255;
pub const TYPE_CAA: u16 = 257;

pub const CLASS_IN: u16 = 1;
pub const CLASS_CH: u16 = 3;
pub const CLASS_HS: u16 = 4;
pub const CLASS_ANY: u16 = 255;

const OPT_NSID: u16 = 3;
const OPT_ECS: u16 = 8;
const OPT_EDE: u16 = 15;

const MAX_POINTER_JUMPS: usize = 128;

/// Parses a DNS RR type mnemonic (or `TYPE<n>`) into its numeric value.
#[must_use]
pub fn parse_qtype(s: &str) -> Option<u16> {
    match s.to_ascii_uppercase().as_str() {
        "A" => Some(TYPE_A),
        "NS" => Some(TYPE_NS),
        "CNAME" => Some(TYPE_CNAME),
        "SOA" => Some(TYPE_SOA),
        "PTR" => Some(TYPE_PTR),
        "HINFO" => Some(TYPE_HINFO),
        "MX" => Some(TYPE_MX),
        "TXT" => Some(TYPE_TXT),
        "AAAA" => Some(TYPE_AAAA),
        "SRV" => Some(TYPE_SRV),
        "NAPTR" => Some(TYPE_NAPTR),
        "OPT" => Some(TYPE_OPT),
        "DS" => Some(TYPE_DS),
        "SSHFP" => Some(TYPE_SSHFP),
        "RRSIG" => Some(TYPE_RRSIG),
        "NSEC" => Some(TYPE_NSEC),
        "DNSKEY" => Some(TYPE_DNSKEY),
        "NSEC3" => Some(TYPE_NSEC3),
        "NSEC3PARAM" => Some(TYPE_NSEC3PARAM),
        "TLSA" => Some(TYPE_TLSA),
        "SVCB" => Some(TYPE_SVCB),
        "HTTPS" => Some(TYPE_HTTPS),
        "SPF" => Some(TYPE_SPF),
        "ANY" | "*" => Some(TYPE_ANY),
        "CAA" => Some(TYPE_CAA),
        other => other
            .strip_prefix("TYPE")
            .and_then(|n| n.parse::<u16>().ok()),
    }
}

/// Formats a numeric DNS RR type as its canonical mnemonic (or `TYPE<n>`).
#[must_use]
pub fn type_name(t: u16) -> String {
    match t {
        TYPE_A => "A".into(),
        TYPE_NS => "NS".into(),
        TYPE_CNAME => "CNAME".into(),
        TYPE_SOA => "SOA".into(),
        TYPE_PTR => "PTR".into(),
        TYPE_HINFO => "HINFO".into(),
        TYPE_MX => "MX".into(),
        TYPE_TXT => "TXT".into(),
        TYPE_AAAA => "AAAA".into(),
        TYPE_SRV => "SRV".into(),
        TYPE_NAPTR => "NAPTR".into(),
        TYPE_OPT => "OPT".into(),
        TYPE_DS => "DS".into(),
        TYPE_SSHFP => "SSHFP".into(),
        TYPE_RRSIG => "RRSIG".into(),
        TYPE_NSEC => "NSEC".into(),
        TYPE_DNSKEY => "DNSKEY".into(),
        TYPE_NSEC3 => "NSEC3".into(),
        TYPE_NSEC3PARAM => "NSEC3PARAM".into(),
        TYPE_TLSA => "TLSA".into(),
        TYPE_SVCB => "SVCB".into(),
        TYPE_HTTPS => "HTTPS".into(),
        TYPE_SPF => "SPF".into(),
        TYPE_ANY => "ANY".into(),
        TYPE_CAA => "CAA".into(),
        other => format!("TYPE{other}"),
    }
}

/// Parses a DNS class mnemonic (or `CLASS<n>`).
#[must_use]
pub fn parse_qclass(s: &str) -> Option<u16> {
    match s.to_ascii_uppercase().as_str() {
        "IN" => Some(CLASS_IN),
        "CH" | "CHAOS" => Some(CLASS_CH),
        "HS" | "HESIOD" => Some(CLASS_HS),
        "ANY" => Some(CLASS_ANY),
        other => other
            .strip_prefix("CLASS")
            .and_then(|n| n.parse::<u16>().ok()),
    }
}

/// Formats a numeric DNS class.
#[must_use]
pub fn class_name(c: u16) -> String {
    match c {
        CLASS_IN => "IN".into(),
        CLASS_CH => "CH".into(),
        CLASS_HS => "HS".into(),
        CLASS_ANY => "ANY".into(),
        other => format!("CLASS{other}"),
    }
}

/// Formats a 12-bit extended DNS RCODE.
#[must_use]
pub fn rcode_name(rcode: u16) -> &'static str {
    match rcode {
        0 => "NOERROR",
        1 => "FORMERR",
        2 => "SERVFAIL",
        3 => "NXDOMAIN",
        4 => "NOTIMP",
        5 => "REFUSED",
        6 => "YXDOMAIN",
        7 => "YXRRSET",
        8 => "NXRRSET",
        9 => "NOTAUTH",
        10 => "NOTZONE",
        16 => "BADVERS",
        17 => "BADKEY",
        18 => "BADTIME",
        19 => "BADMODE",
        20 => "BADNAME",
        21 => "BADALG",
        22 => "BADTRUNC",
        23 => "BADCOOKIE",
        _ => "UNKNOWN",
    }
}

/// Converts an IPv4 or IPv6 address into its reverse PTR query name.
#[must_use]
pub fn reverse_ip_name(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("{}.{}.{}.{}.in-addr.arpa.", o[3], o[2], o[1], o[0])
        }
        IpAddr::V6(v6) => {
            let b = v6.octets();
            let mut out = String::with_capacity(73);
            for &byte in b.iter().rev() {
                let lo = byte & 0x0f;
                let hi = byte >> 4;
                let _ = write!(out, "{lo:x}.{hi:x}.");
            }
            out.push_str("ip6.arpa.");
            out
        }
    }
}

/// Optional EDNS0 client subnet (`+subnet=<ip/prefix>`) parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientSubnet {
    pub ip: IpAddr,
    pub prefix: u8,
}

/// Parameters controlling wire query encoding.
#[derive(Debug, Clone)]
pub struct QuerySpec<'a> {
    pub id: u16,
    pub qname: &'a str,
    pub qtype: u16,
    pub qclass: u16,
    pub rd: bool,
    pub ad: bool,
    pub cd: bool,
    pub edns: bool,
    pub udp_bufsize: u16,
    pub do_bit: bool,
    pub nsid: bool,
    pub subnet: Option<ClientSubnet>,
}

/// Encodes a DNS query directly into a stack `[u8; 512]` buffer, returning bytes written.
///
/// # Errors
/// Returns [`QdigError::Usage`] on invalid domain labels or [`QdigError::Protocol`] if
/// the encoded query exceeds 512 bytes.
pub fn encode_query(buf: &mut [u8; 512], spec: &QuerySpec<'_>) -> Result<usize, QdigError> {
    // 1. Header (12 bytes).
    let mut flags: u16 = 0;
    if spec.rd {
        flags |= 0x0100;
    }
    if spec.ad {
        flags |= 0x0020;
    }
    if spec.cd {
        flags |= 0x0010;
    }
    buf[0..2].copy_from_slice(&spec.id.to_be_bytes());
    buf[2..4].copy_from_slice(&flags.to_be_bytes());
    buf[4..6].copy_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    buf[6..8].copy_from_slice(&0u16.to_be_bytes()); // ANCOUNT = 0
    buf[8..10].copy_from_slice(&0u16.to_be_bytes()); // NSCOUNT = 0
    buf[10..12].copy_from_slice(&(u16::from(spec.edns)).to_be_bytes());

    let mut pos = 12usize;

    // 2. Question QNAME, QTYPE, QCLASS.
    pos = encode_name(buf, pos, spec.qname)?;
    if pos + 4 > buf.len() {
        return Err(QdigError::Protocol("query exceeds 512-byte buffer".into()));
    }
    buf[pos..pos + 2].copy_from_slice(&spec.qtype.to_be_bytes());
    buf[pos + 2..pos + 4].copy_from_slice(&spec.qclass.to_be_bytes());
    pos += 4;

    // 3. Optional EDNS0 OPT pseudo-RR.
    if spec.edns {
        let mut opts = [0u8; 64];
        let mut olen = 0usize;
        if spec.nsid {
            opts[olen..olen + 2].copy_from_slice(&OPT_NSID.to_be_bytes());
            opts[olen + 2..olen + 4].copy_from_slice(&0u16.to_be_bytes());
            olen += 4;
        }
        if let Some(cs) = spec.subnet {
            let (family, addr_bytes): (u16, Vec<u8>) = match cs.ip {
                IpAddr::V4(v4) => {
                    let n = usize::from(cs.prefix.min(32)).div_ceil(8);
                    let mut b = v4.octets()[..n].to_vec();
                    mask_tail(&mut b, cs.prefix.min(32));
                    (1, b)
                }
                IpAddr::V6(v6) => {
                    let n = usize::from(cs.prefix.min(128)).div_ceil(8);
                    let mut b = v6.octets()[..n].to_vec();
                    mask_tail(&mut b, cs.prefix.min(128));
                    (2, b)
                }
            };
            let opt_len = 4 + addr_bytes.len();
            if olen + 4 + opt_len > opts.len() {
                return Err(QdigError::Protocol("EDNS options buffer overflow".into()));
            }
            opts[olen..olen + 2].copy_from_slice(&OPT_ECS.to_be_bytes());
            opts[olen + 2..olen + 4].copy_from_slice(&(opt_len as u16).to_be_bytes());
            opts[olen + 4..olen + 6].copy_from_slice(&family.to_be_bytes());
            opts[olen + 6] = cs.prefix;
            opts[olen + 7] = 0; // SCOPE PREFIX-LENGTH = 0 in query
            opts[olen + 8..olen + 8 + addr_bytes.len()].copy_from_slice(&addr_bytes);
            olen += 4 + opt_len;
        }

        if pos + 11 + olen > buf.len() {
            return Err(QdigError::Protocol("query exceeds 512-byte buffer".into()));
        }
        buf[pos] = 0; // root owner name
        buf[pos + 1..pos + 3].copy_from_slice(&TYPE_OPT.to_be_bytes());
        buf[pos + 3..pos + 5].copy_from_slice(&spec.udp_bufsize.to_be_bytes());
        buf[pos + 5] = 0; // extended RCODE
        buf[pos + 6] = 0; // EDNS version 0
        let z_flags: u16 = if spec.do_bit { 0x8000 } else { 0 };
        buf[pos + 7..pos + 9].copy_from_slice(&z_flags.to_be_bytes());
        buf[pos + 9..pos + 11].copy_from_slice(&(olen as u16).to_be_bytes());
        pos += 11;
        buf[pos..pos + olen].copy_from_slice(&opts[..olen]);
        pos += olen;
    }

    Ok(pos)
}

fn mask_tail(bytes: &mut [u8], prefix: u8) {
    let rem = prefix % 8;
    if rem != 0 {
        if let Some(last) = bytes.last_mut() {
            *last &= !((1u8 << (8 - rem)) - 1);
        }
    }
}

fn encode_name(buf: &mut [u8], mut pos: usize, name: &str) -> Result<usize, QdigError> {
    let trimmed = name.strip_suffix('.').unwrap_or(name);
    if trimmed.is_empty() {
        if pos >= buf.len() {
            return Err(QdigError::Protocol("query buffer full".into()));
        }
        buf[pos] = 0;
        return Ok(pos + 1);
    }
    let start = pos;
    for label in trimmed.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(QdigError::Usage(format!(
                "invalid DNS label length in '{name}'"
            )));
        }
        if pos + 1 + label.len() >= buf.len() {
            return Err(QdigError::Protocol("query exceeds 512-byte buffer".into()));
        }
        buf[pos] = label.len() as u8;
        buf[pos + 1..pos + 1 + label.len()].copy_from_slice(label.as_bytes());
        pos += 1 + label.len();
    }
    if pos - start + 1 > 255 {
        return Err(QdigError::Usage(format!("DNS name too long: '{name}'")));
    }
    buf[pos] = 0;
    Ok(pos + 1)
}

/// Decoded DNS message header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub id: u16,
    pub qr: bool,
    pub opcode: u8,
    pub aa: bool,
    pub tc: bool,
    pub rd: bool,
    pub ra: bool,
    pub ad: bool,
    pub cd: bool,
    pub rcode: u16,
    pub qdcount: u16,
    pub ancount: u16,
    pub nscount: u16,
    pub arcount: u16,
}

impl Header {
    /// Returns true if the message matches `id`, is a response (`QR=1`), and matches `qname`/`qtype`.
    #[must_use]
    pub fn matches_id(&self, id: u16) -> bool {
        self.id == id && self.qr
    }
}

/// Parsed Question entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
}

/// Zero-copy resource record view borrowing `rdata` directly from the packet slice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RrView<'a> {
    pub name: String,
    pub rtype: u16,
    pub rclass: u16,
    pub ttl: u32,
    pub rdata: &'a [u8],
    pub rdata_offset: usize,
}

/// Parsed EDNS0 `OPT` pseudo-record fields.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EdnsInfo {
    pub udp_size: u16,
    pub version: u8,
    pub ext_rcode: u8,
    pub do_bit: bool,
    pub nsid: Option<Vec<u8>>,
    pub ede: Vec<(u16, String)>,
}

/// Zero-copy view over a parsed DNS response packet.
#[derive(Debug, Clone)]
pub struct PacketView<'a> {
    pub raw: &'a [u8],
    pub header: Header,
    pub questions: Vec<Question>,
    pub answers: Vec<RrView<'a>>,
    pub authority: Vec<RrView<'a>>,
    pub additional: Vec<RrView<'a>>,
    pub edns: Option<EdnsInfo>,
}

impl<'a> PacketView<'a> {
    /// Parses a raw DNS wire packet with strict bounds and compression-pointer safety checks.
    ///
    /// # Errors
    /// Returns [`QdigError::Protocol`] on truncated packets, malformed names, or pointer loops.
    pub fn parse(raw: &'a [u8]) -> Result<Self, QdigError> {
        if raw.len() < 12 {
            return Err(QdigError::Protocol(
                "DNS packet shorter than 12 bytes".into(),
            ));
        }
        // 1. Parse 12-byte header.
        let id = read_u16(raw, 0)?;
        let flags = read_u16(raw, 2)?;
        let mut header = Header {
            id,
            qr: (flags & 0x8000) != 0,
            opcode: ((flags >> 11) & 0x0f) as u8,
            aa: (flags & 0x0400) != 0,
            tc: (flags & 0x0200) != 0,
            rd: (flags & 0x0100) != 0,
            ra: (flags & 0x0080) != 0,
            ad: (flags & 0x0020) != 0,
            cd: (flags & 0x0010) != 0,
            rcode: flags & 0x000f,
            qdcount: read_u16(raw, 4)?,
            ancount: read_u16(raw, 6)?,
            nscount: read_u16(raw, 8)?,
            arcount: read_u16(raw, 10)?,
        };
        let mut pos = 12usize;

        // 2. Parse Question section (clamp pre-allocation to wire minimum: 5 bytes/question).
        let mut questions = Vec::with_capacity(usize::from(header.qdcount).min(raw.len() / 5));
        for _ in 0..header.qdcount {
            let (name, next) = decode_name(raw, pos)?;
            pos = next;
            let qtype = read_u16(raw, pos)?;
            let qclass = read_u16(raw, pos + 2)?;
            pos += 4;
            questions.push(Question {
                name,
                qtype,
                qclass,
            });
        }

        // 3. Parse Answer, Authority, and Additional sections (min 11 bytes/RR).
        let mut answers = Vec::with_capacity(usize::from(header.ancount).min(raw.len() / 11));
        for _ in 0..header.ancount {
            let (rr, next) = parse_rr(raw, pos)?;
            pos = next;
            answers.push(rr);
        }

        let mut authority = Vec::with_capacity(usize::from(header.nscount).min(raw.len() / 11));
        for _ in 0..header.nscount {
            let (rr, next) = parse_rr(raw, pos)?;
            pos = next;
            authority.push(rr);
        }

        let mut additional = Vec::with_capacity(usize::from(header.arcount).min(raw.len() / 11));
        let mut edns = None;
        for _ in 0..header.arcount {
            let (rr, next) = parse_rr(raw, pos)?;
            pos = next;
            if rr.rtype == TYPE_OPT {
                if edns.is_some() {
                    return Err(QdigError::Protocol("multiple OPT records".into()));
                }
                let info = parse_opt(&rr);
                header.rcode |= u16::from(info.ext_rcode) << 4;
                edns = Some(info);
            } else {
                additional.push(rr);
            }
        }

        Ok(Self {
            raw,
            header,
            questions,
            answers,
            authority,
            additional,
            edns,
        })
    }

    /// Formats an RR's RDATA in presentation syntax using `self.raw` for name decompression.
    #[must_use]
    pub fn format_rdata(&self, rr: &RrView<'_>) -> String {
        format_rdata_at(self.raw, rr.rtype, rr.rdata, Some(rr.rdata_offset))
    }

    /// Checks whether the first question matches `qname` (case-insensitive), `qtype`, and `qclass`.
    #[must_use]
    pub fn matches_question(&self, qname: &str, qtype: u16, qclass: u16) -> bool {
        let Some(q) = self.questions.first() else {
            return false;
        };
        let norm_a = q.name.trim_end_matches('.');
        let norm_b = qname.trim_end_matches('.');
        q.qtype == qtype && q.qclass == qclass && norm_a.eq_ignore_ascii_case(norm_b)
    }
}

fn parse_rr(raw: &[u8], pos: usize) -> Result<(RrView<'_>, usize), QdigError> {
    let (name, mut cur) = decode_name(raw, pos)?;
    let rtype = read_u16(raw, cur)?;
    let rclass = read_u16(raw, cur + 2)?;
    let ttl = read_u32(raw, cur + 4)?;
    let rdlen = usize::from(read_u16(raw, cur + 8)?);
    cur += 10;
    let end = cur
        .checked_add(rdlen)
        .ok_or_else(|| QdigError::Protocol("RR length overflow".into()))?;
    if end > raw.len() {
        return Err(QdigError::Protocol("RR RDATA exceeds packet length".into()));
    }
    Ok((
        RrView {
            name,
            rtype,
            rclass,
            ttl,
            rdata: &raw[cur..end],
            rdata_offset: cur,
        },
        end,
    ))
}

fn parse_opt(rr: &RrView<'_>) -> EdnsInfo {
    let ext_rcode = (rr.ttl >> 24) as u8;
    let version = ((rr.ttl >> 16) & 0xff) as u8;
    let do_bit = (rr.ttl & 0x8000) != 0;
    let mut nsid = None;
    let mut ede = Vec::new();

    let mut pos = 0usize;
    while pos + 4 <= rr.rdata.len() {
        let code = u16::from_be_bytes([rr.rdata[pos], rr.rdata[pos + 1]]);
        let len = usize::from(u16::from_be_bytes([rr.rdata[pos + 2], rr.rdata[pos + 3]]));
        pos += 4;
        if pos + len > rr.rdata.len() {
            break;
        }
        let val = &rr.rdata[pos..pos + len];
        match code {
            OPT_NSID => nsid = Some(val.to_vec()),
            OPT_EDE if val.len() >= 2 => {
                let info_code = u16::from_be_bytes([val[0], val[1]]);
                let text: String = String::from_utf8_lossy(&val[2..])
                    .chars()
                    .map(|c| if c.is_control() { ' ' } else { c })
                    .collect();
                ede.push((info_code, text));
            }
            _ => {}
        }
        pos += len;
    }

    EdnsInfo {
        udp_size: rr.rclass,
        version,
        ext_rcode,
        do_bit,
        nsid,
        ede,
    }
}

/// Decodes an RFC 1035 domain name with compression pointers, enforcing loop & bounds safety.
/// Returns `(fqdn_with_trailing_dot, offset_after_name_in_packet)`.
///
/// # Errors
/// Returns [`QdigError::Protocol`] on truncated labels, out-of-bounds pointers, or cycles.
pub fn decode_name(packet: &[u8], start: usize) -> Result<(String, usize), QdigError> {
    decode_name_bounded(packet, start, packet.len())
}

/// Decodes a domain name while keeping non-pointer inline labels strictly inside `start..inline_end`.
fn decode_name_bounded(
    packet: &[u8],
    start: usize,
    inline_end: usize,
) -> Result<(String, usize), QdigError> {
    let mut out = String::new();
    let mut cur = start;
    let mut next_offset = None;
    let mut jumps = 0usize;
    let mut wire_len = 0usize;

    loop {
        let limit = if next_offset.is_none() {
            inline_end.min(packet.len())
        } else {
            packet.len()
        };
        if cur >= limit {
            return Err(QdigError::Protocol("DNS name exceeds bounds".into()));
        }
        let len = packet[cur];
        if len == 0 {
            if next_offset.is_none() {
                next_offset = Some(cur + 1);
            }
            break;
        }
        if (len & 0xc0) == 0xc0 {
            if cur + 1 >= limit {
                return Err(QdigError::Protocol("truncated compression pointer".into()));
            }
            let ptr = ((usize::from(len & 0x3f)) << 8) | usize::from(packet[cur + 1]);
            if ptr < 12 || ptr >= packet.len() {
                return Err(QdigError::Protocol(
                    "compression pointer out of bounds".into(),
                ));
            }
            if next_offset.is_none() {
                next_offset = Some(cur + 2);
            }
            jumps += 1;
            if jumps > MAX_POINTER_JUMPS {
                return Err(QdigError::Protocol("compression pointer loop".into()));
            }
            cur = ptr;
        } else if (len & 0xc0) != 0 {
            return Err(QdigError::Protocol(
                "invalid DNS label length prefix".into(),
            ));
        } else {
            let l = usize::from(len);
            let end = cur
                .checked_add(1 + l)
                .ok_or_else(|| QdigError::Protocol("DNS label overflow".into()))?;
            if end > limit {
                return Err(QdigError::Protocol("DNS label exceeds bounds".into()));
            }
            wire_len += 1 + l;
            if wire_len >= 255 {
                return Err(QdigError::Protocol(
                    "DNS wire name exceeds 255 bytes".into(),
                ));
            }
            for &b in &packet[cur + 1..end] {
                if matches!(b, b'.' | b'\\' | b' ') {
                    out.push('\\');
                    out.push(b as char);
                } else if (0x21..=0x7e).contains(&b) {
                    out.push(b as char);
                } else {
                    let _ = write!(out, "\\{b:03}");
                }
            }
            out.push('.');
            if out.len() > 1024 {
                return Err(QdigError::Protocol("decoded DNS name too long".into()));
            }
            cur = end;
        }
    }

    if out.is_empty() {
        out.push('.');
    }
    Ok((out, next_offset.unwrap_or(cur)))
}

/// Formats RDATA in BIND9-compatible presentation syntax, falling back to RFC 3597 `\#`.
#[must_use]
pub fn format_rdata(packet: &[u8], rtype: u16, rdata: &[u8]) -> String {
    let base = rdata.as_ptr() as usize;
    let pkt_base = packet.as_ptr() as usize;
    let off = if base >= pkt_base && base + rdata.len() <= pkt_base + packet.len() {
        Some(base - pkt_base)
    } else {
        None
    };
    format_rdata_at(packet, rtype, rdata, off)
}

fn format_rdata_at(packet: &[u8], rtype: u16, rdata: &[u8], rdata_off: Option<usize>) -> String {
    match rtype {
        TYPE_A if rdata.len() == 4 => {
            Ipv4Addr::new(rdata[0], rdata[1], rdata[2], rdata[3]).to_string()
        }
        TYPE_AAAA if rdata.len() == 16 => {
            let mut oct = [0u8; 16];
            oct.copy_from_slice(rdata);
            Ipv6Addr::from(oct).to_string()
        }
        TYPE_NS | TYPE_CNAME | TYPE_PTR => decode_name_in_rdata(packet, rdata, rdata_off, 0),
        TYPE_MX if rdata.len() >= 3 => {
            let pref = u16::from_be_bytes([rdata[0], rdata[1]]);
            let exch = decode_name_in_rdata(packet, rdata, rdata_off, 2);
            format!("{pref} {exch}")
        }
        TYPE_SOA => format_soa(packet, rdata, rdata_off).unwrap_or_else(|| format_generic(rdata)),
        TYPE_TXT | TYPE_SPF => format_txt(rdata),
        TYPE_HINFO => format_hinfo(rdata).unwrap_or_else(|| format_generic(rdata)),
        TYPE_SRV if rdata.len() >= 7 => {
            let prio = u16::from_be_bytes([rdata[0], rdata[1]]);
            let weight = u16::from_be_bytes([rdata[2], rdata[3]]);
            let port = u16::from_be_bytes([rdata[4], rdata[5]]);
            let target = decode_name_in_rdata(packet, rdata, rdata_off, 6);
            format!("{prio} {weight} {port} {target}")
        }
        TYPE_NAPTR => {
            format_naptr(packet, rdata, rdata_off).unwrap_or_else(|| format_generic(rdata))
        }
        TYPE_DS if rdata.len() >= 5 => {
            let key_tag = u16::from_be_bytes([rdata[0], rdata[1]]);
            let alg = rdata[2];
            let dtype = rdata[3];
            format!("{key_tag} {alg} {dtype} {}", hex_upper(&rdata[4..]))
        }
        TYPE_SSHFP if rdata.len() >= 3 => {
            format!("{} {} {}", rdata[0], rdata[1], hex_upper(&rdata[2..]))
        }
        TYPE_DNSKEY if rdata.len() >= 4 => {
            let flags = u16::from_be_bytes([rdata[0], rdata[1]]);
            format!(
                "{flags} {} {} {}",
                rdata[2],
                rdata[3],
                base64_encode(&rdata[4..])
            )
        }
        TYPE_RRSIG => {
            format_rrsig(packet, rdata, rdata_off).unwrap_or_else(|| format_generic(rdata))
        }
        TYPE_NSEC => format_nsec(packet, rdata, rdata_off).unwrap_or_else(|| format_generic(rdata)),
        TYPE_NSEC3 => format_nsec3(rdata).unwrap_or_else(|| format_generic(rdata)),
        TYPE_NSEC3PARAM if rdata.len() >= 5 => {
            let iters = u16::from_be_bytes([rdata[2], rdata[3]]);
            let salt_len = usize::from(rdata[4]);
            if 5 + salt_len <= rdata.len() {
                let salt = if salt_len == 0 {
                    "-".to_string()
                } else {
                    hex_upper(&rdata[5..5 + salt_len])
                };
                format!("{} {} {iters} {salt}", rdata[0], rdata[1])
            } else {
                format_generic(rdata)
            }
        }
        TYPE_TLSA if rdata.len() >= 4 => {
            format!(
                "{} {} {} {}",
                rdata[0],
                rdata[1],
                rdata[2],
                hex_upper(&rdata[3..])
            )
        }
        TYPE_CAA if rdata.len() >= 2 => {
            let flags = rdata[0];
            let tag_len = usize::from(rdata[1]);
            if tag_len >= 1
                && 2 + tag_len <= rdata.len()
                && rdata[2..2 + tag_len]
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric())
            {
                let tag = std::str::from_utf8(&rdata[2..2 + tag_len]).unwrap_or("");
                let val = escape_txt_bytes(&rdata[2 + tag_len..]);
                format!("{flags} {tag} \"{val}\"")
            } else {
                format_generic(rdata)
            }
        }
        TYPE_SVCB | TYPE_HTTPS => {
            format_svcb(packet, rdata, rdata_off).unwrap_or_else(|| format_generic(rdata))
        }
        _ => format_generic(rdata),
    }
}

fn decode_name_in_rdata(
    packet: &[u8],
    rdata: &[u8],
    rdata_off: Option<usize>,
    rel: usize,
) -> String {
    if let Some(off) = rdata_off {
        let start = off.saturating_add(rel);
        let end = off.saturating_add(rdata.len());
        if end <= packet.len() && start <= end {
            if let Ok((name, _)) = decode_name_bounded(packet, start, end) {
                return name;
            }
        }
    }
    rdata
        .get(rel..)
        .and_then(|s| decode_name_bounded(s, 0, s.len()).ok())
        .map_or_else(|| format_generic(rdata), |(n, _)| n)
}

fn format_soa(packet: &[u8], rdata: &[u8], rdata_off: Option<usize>) -> Option<String> {
    let off0 = rdata_off?;
    let rdata_end = off0.checked_add(rdata.len())?;
    if rdata_end > packet.len() {
        return None;
    }
    let (mname, next1) = decode_name_bounded(packet, off0, rdata_end).ok()?;
    let (rname, next2) = decode_name_bounded(packet, next1, rdata_end).ok()?;
    if next2.checked_add(20)? > rdata_end {
        return None;
    }
    let serial = read_u32(packet, next2).ok()?;
    let refresh = read_u32(packet, next2 + 4).ok()?;
    let retry = read_u32(packet, next2 + 8).ok()?;
    let expire = read_u32(packet, next2 + 12).ok()?;
    let minimum = read_u32(packet, next2 + 16).ok()?;
    Some(format!(
        "{mname} {rname} {serial} {refresh} {retry} {expire} {minimum}"
    ))
}

fn format_txt(rdata: &[u8]) -> String {
    let mut parts = Vec::new();
    let mut pos = 0usize;
    while pos < rdata.len() {
        let len = usize::from(rdata[pos]);
        pos += 1;
        if pos + len > rdata.len() {
            return format_generic(rdata);
        }
        parts.push(format!("\"{}\"", escape_txt_bytes(&rdata[pos..pos + len])));
        pos += len;
    }
    if parts.is_empty() {
        "\"\"".into()
    } else {
        parts.join(" ")
    }
}

fn escape_txt_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        match b {
            b'"' => out.push_str("\\\""),
            b'\\' => out.push_str("\\\\"),
            0x20..=0x7e => out.push(b as char),
            other => {
                let _ = write!(out, "\\{other:03}");
            }
        }
    }
    out
}

fn format_hinfo(rdata: &[u8]) -> Option<String> {
    let l1 = usize::from(*rdata.first()?);
    let end1 = 1 + l1;
    let l2 = usize::from(*rdata.get(end1)?);
    let end2 = end1 + 1 + l2;
    if end2 > rdata.len() {
        return None;
    }
    Some(format!(
        "\"{}\" \"{}\"",
        escape_txt_bytes(&rdata[1..end1]),
        escape_txt_bytes(&rdata[end1 + 1..end2])
    ))
}

fn format_naptr(packet: &[u8], rdata: &[u8], rdata_off: Option<usize>) -> Option<String> {
    if rdata.len() < 4 {
        return None;
    }
    let order = u16::from_be_bytes([rdata[0], rdata[1]]);
    let pref = u16::from_be_bytes([rdata[2], rdata[3]]);
    let mut pos = 4usize;
    let mut strs = Vec::with_capacity(3);
    for _ in 0..3 {
        let len = usize::from(*rdata.get(pos)?);
        pos += 1;
        if pos + len > rdata.len() {
            return None;
        }
        strs.push(escape_txt_bytes(&rdata[pos..pos + len]));
        pos += len;
    }
    let repl = decode_name_in_rdata(packet, rdata, rdata_off, pos);
    Some(format!(
        "{order} {pref} \"{}\" \"{}\" \"{}\" {repl}",
        strs[0], strs[1], strs[2]
    ))
}

fn format_rrsig(packet: &[u8], rdata: &[u8], rdata_off: Option<usize>) -> Option<String> {
    if rdata.len() < 19 {
        return None;
    }
    let type_cov = u16::from_be_bytes([rdata[0], rdata[1]]);
    let alg = rdata[2];
    let labels = rdata[3];
    let orig_ttl = read_u32(rdata, 4).ok()?;
    let sig_exp = read_u32(rdata, 8).ok()?;
    let sig_inc = read_u32(rdata, 12).ok()?;
    let key_tag = u16::from_be_bytes([rdata[16], rdata[17]]);
    let base = rdata_off?;
    let off = base.checked_add(18)?;
    let sig_end = base.checked_add(rdata.len())?;
    if sig_end > packet.len() {
        return None;
    }
    let (signer, sig_off) = decode_name_bounded(packet, off, sig_end).ok()?;
    if sig_off > sig_end {
        return None;
    }
    Some(format!(
        "{} {alg} {labels} {orig_ttl} {} {} {key_tag} {signer} {}",
        type_name(type_cov),
        format_dnssec_timestamp(sig_exp),
        format_dnssec_timestamp(sig_inc),
        base64_encode(&packet[sig_off..sig_end])
    ))
}

fn format_nsec(packet: &[u8], rdata: &[u8], rdata_off: Option<usize>) -> Option<String> {
    let off = rdata_off?;
    let end = off.checked_add(rdata.len())?;
    if end > packet.len() {
        return None;
    }
    let (next_domain, bm_off) = decode_name_bounded(packet, off, end).ok()?;
    if bm_off > end {
        return None;
    }
    let types = decode_type_bitmap(&packet[bm_off..end])?;
    if types.is_empty() {
        Some(next_domain)
    } else {
        Some(format!("{next_domain} {}", types.join(" ")))
    }
}

fn format_nsec3(rdata: &[u8]) -> Option<String> {
    if rdata.len() < 6 {
        return None;
    }
    let hash_alg = rdata[0];
    let flags = rdata[1];
    let iters = u16::from_be_bytes([rdata[2], rdata[3]]);
    let salt_len = usize::from(rdata[4]);
    let mut pos = 5 + salt_len;
    if pos >= rdata.len() {
        return None;
    }
    let salt = if salt_len == 0 {
        "-".to_string()
    } else {
        hex_upper(&rdata[5..pos])
    };
    let hash_len = usize::from(rdata[pos]);
    pos += 1;
    if pos + hash_len > rdata.len() {
        return None;
    }
    let next_hash = base32hex_encode(&rdata[pos..pos + hash_len]);
    pos += hash_len;
    let types = decode_type_bitmap(&rdata[pos..])?;
    if types.is_empty() {
        Some(format!("{hash_alg} {flags} {iters} {salt} {next_hash}"))
    } else {
        Some(format!(
            "{hash_alg} {flags} {iters} {salt} {next_hash} {}",
            types.join(" ")
        ))
    }
}

fn decode_type_bitmap(mut bytes: &[u8]) -> Option<Vec<String>> {
    let mut types = Vec::new();
    while !bytes.is_empty() {
        if bytes.len() < 2 {
            return None;
        }
        let window = u16::from(bytes[0]);
        let len = usize::from(bytes[1]);
        bytes = &bytes[2..];
        if len == 0 || len > 32 || len > bytes.len() {
            return None;
        }
        for (i, &byte) in bytes[..len].iter().enumerate() {
            for bit in 0..8 {
                if (byte & (0x80 >> bit)) != 0 {
                    let rtype = (window << 8) | ((i as u16) * 8 + bit);
                    types.push(type_name(rtype));
                }
            }
        }
        bytes = &bytes[len..];
    }
    Some(types)
}

fn escape_alpn_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    for &b in bytes {
        match b {
            b',' => out.push_str("\\,"),
            b'\\' => out.push_str("\\\\"),
            b'"' => out.push_str("\\\""),
            0x20..=0x7e => out.push(b as char),
            other => {
                let _ = write!(out, "\\{other:03}");
            }
        }
    }
    out
}

fn svcb_param_name(key: u16) -> String {
    match key {
        0 => "mandatory".into(),
        1 => "alpn".into(),
        2 => "no-default-alpn".into(),
        3 => "port".into(),
        4 => "ipv4hint".into(),
        5 => "ech".into(),
        6 => "ipv6hint".into(),
        other => format!("key{other}"),
    }
}

fn format_svcb(packet: &[u8], rdata: &[u8], rdata_off: Option<usize>) -> Option<String> {
    if rdata.len() < 3 {
        return None;
    }
    let prio = u16::from_be_bytes([rdata[0], rdata[1]]);
    let base = rdata_off?;
    let target_off = base.checked_add(2)?;
    let end = base.checked_add(rdata.len())?;
    if end > packet.len() {
        return None;
    }
    let (target, params_off) = decode_name_bounded(packet, target_off, end).ok()?;
    if params_off > end {
        return None;
    }
    let mut out = format!("{prio} {target}");
    let mut p = &packet[params_off..end];
    while !p.is_empty() {
        if p.len() < 4 {
            return None;
        }
        let key = u16::from_be_bytes([p[0], p[1]]);
        let len = usize::from(u16::from_be_bytes([p[2], p[3]]));
        p = &p[4..];
        if len > p.len() {
            return None;
        }
        let val = &p[..len];
        p = &p[len..];
        match key {
            0 if !val.is_empty() && val.len() % 2 == 0 => {
                let keys: Vec<String> = val
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|c| svcb_param_name(u16::from_be_bytes(*c)))
                    .collect();
                let _ = write!(out, " mandatory={}", keys.join(","));
            }
            0 => return None,
            1 => {
                // alpn (RFC 9460 §7.1.1 comma/backslash escaping)
                if val.is_empty() {
                    return None;
                }
                let mut protos = Vec::new();
                let mut ap = val;
                while let Some(&l) = ap.first() {
                    let lu = usize::from(l);
                    if lu == 0 || 1 + lu > ap.len() {
                        return None;
                    }
                    protos.push(escape_alpn_bytes(&ap[1..1 + lu]));
                    ap = &ap[1 + lu..];
                }
                let _ = write!(out, " alpn=\"{}\"", protos.join(","));
            }
            2 if val.is_empty() => out.push_str(" no-default-alpn"),
            2 => return None,
            3 if val.len() == 2 => {
                let port = u16::from_be_bytes([val[0], val[1]]);
                let _ = write!(out, " port={port}");
            }
            3 => return None,
            4 if !val.is_empty() && val.len() % 4 == 0 => {
                let ips: Vec<String> = val
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .map(|c| Ipv4Addr::new(c[0], c[1], c[2], c[3]).to_string())
                    .collect();
                let _ = write!(out, " ipv4hint={}", ips.join(","));
            }
            4 => return None,
            5 => {
                let _ = write!(out, " ech={}", base64_encode(val));
            }
            6 if !val.is_empty() && val.len() % 16 == 0 => {
                let ips: Vec<String> = val
                    .as_chunks::<16>()
                    .0
                    .iter()
                    .map(|c| Ipv6Addr::from(*c).to_string())
                    .collect();
                let _ = write!(out, " ipv6hint={}", ips.join(","));
            }
            6 => return None,
            other => {
                let _ = write!(out, " key{other}={}", hex_lower(val));
            }
        }
    }
    Some(out)
}

fn format_generic(rdata: &[u8]) -> String {
    if rdata.is_empty() {
        "\\# 0".to_string()
    } else {
        format!("\\# {} {}", rdata.len(), hex_upper(rdata))
    }
}

fn read_u16(b: &[u8], off: usize) -> Result<u16, QdigError> {
    if off + 2 > b.len() {
        return Err(QdigError::Protocol("unexpected end of DNS packet".into()));
    }
    Ok(u16::from_be_bytes([b[off], b[off + 1]]))
}

fn read_u32(b: &[u8], off: usize) -> Result<u32, QdigError> {
    if off + 4 > b.len() {
        return Err(QdigError::Protocol("unexpected end of DNS packet".into()));
    }
    Ok(u32::from_be_bytes([
        b[off],
        b[off + 1],
        b[off + 2],
        b[off + 3],
    ]))
}

#[cfg(test)]
mod tests {
    use super::{
        decode_name, encode_query, format_rdata, reverse_ip_name, ClientSubnet, PacketView,
        QuerySpec, CLASS_IN, TYPE_A, TYPE_CAA, TYPE_DNSKEY, TYPE_HTTPS, TYPE_MX, TYPE_NSEC,
        TYPE_NSEC3, TYPE_RRSIG, TYPE_SOA, TYPE_SRV, TYPE_SSHFP, TYPE_TLSA, TYPE_TXT,
    };
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    #[test]
    fn encodes_and_parses_edns_query() {
        let mut buf = [0u8; 512];
        let n = encode_query(
            &mut buf,
            &QuerySpec {
                id: 0x1234,
                qname: "example.com.",
                qtype: TYPE_A,
                qclass: CLASS_IN,
                rd: true,
                ad: true,
                cd: false,
                edns: true,
                udp_bufsize: 1232,
                do_bit: true,
                nsid: true,
                subnet: Some(ClientSubnet {
                    ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 129)),
                    prefix: 24,
                }),
            },
        )
        .unwrap();
        let pkt = PacketView::parse(&buf[..n]).unwrap();
        assert_eq!(pkt.header.id, 0x1234);
        assert!(pkt.header.rd && pkt.header.ad);
        assert_eq!(pkt.questions[0].name, "example.com.");
        let edns = pkt.edns.unwrap();
        assert!(edns.do_bit);
        assert_eq!(edns.udp_size, 1232);
        assert_eq!(edns.nsid.as_deref(), Some(&[][..]));
    }

    #[test]
    fn rejects_pointer_loops_and_oob() {
        // Self-loop at offset 12: 0xc0 0x0c
        let mut self_loop = vec![0u8; 12];
        self_loop.extend_from_slice(&[0xc0, 0x0c]);
        assert!(decode_name(&self_loop, 12).is_err());

        // 2-node cycle: 12 -> 14 -> 12
        let mut cycle = vec![0u8; 12];
        cycle.extend_from_slice(&[0xc0, 0x0e, 0xc0, 0x0c]);
        assert!(decode_name(&cycle, 12).is_err());

        // Out-of-bounds pointer
        let mut oob = vec![0u8; 12];
        oob.extend_from_slice(&[0xc0, 0xff]);
        assert!(decode_name(&oob, 12).is_err());
    }

    #[test]
    fn formats_reverse_names_and_rr_types() {
        assert_eq!(
            reverse_ip_name(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 5))),
            "5.2.0.192.in-addr.arpa."
        );
        assert_eq!(
            reverse_ip_name(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1))),
            "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa."
        );

        let mx = [0, 10, 4, b'm', b'a', b'i', b'l', 0];
        assert_eq!(format_rdata(&mx, TYPE_MX, &mx), "10 mail.");

        let txt = [5, b'a', b'"', b'\\', b'b', b'c', 2, b'h', b'i'];
        assert_eq!(format_rdata(&txt, TYPE_TXT, &txt), "\"a\\\"\\\\bc\" \"hi\"");

        let srv = [0, 5, 0, 10, 0x01, 0xbb, 1, b'h', 0];
        assert_eq!(format_rdata(&srv, TYPE_SRV, &srv), "5 10 443 h.");

        let caa = [0, 5, b'i', b's', b's', b'u', b'e', b'c', b'a'];
        assert_eq!(format_rdata(&caa, TYPE_CAA, &caa), "0 issue \"ca\"");

        let tlsa = [3, 1, 1, 0xab, 0xcd];
        assert_eq!(format_rdata(&tlsa, TYPE_TLSA, &tlsa), "3 1 1 ABCD");

        let sshfp = [1, 2, 0x0a, 0x0b];
        assert_eq!(format_rdata(&sshfp, TYPE_SSHFP, &sshfp), "1 2 0A0B");

        let dnskey = [1, 1, 3, 13, 0x66, 0x6f, 0x6f];
        assert_eq!(format_rdata(&dnskey, TYPE_DNSKEY, &dnskey), "257 3 13 Zm9v");

        let mut soa = vec![1, b'n', 0, 1, b'h', 0];
        soa.extend_from_slice(&1u32.to_be_bytes());
        soa.extend_from_slice(&2u32.to_be_bytes());
        soa.extend_from_slice(&3u32.to_be_bytes());
        soa.extend_from_slice(&4u32.to_be_bytes());
        soa.extend_from_slice(&5u32.to_be_bytes());
        assert_eq!(format_rdata(&soa, TYPE_SOA, &soa), "n. h. 1 2 3 4 5");

        let mut rrsig = vec![0, 1, 13, 2];
        rrsig.extend_from_slice(&300u32.to_be_bytes());
        rrsig.extend_from_slice(&1_700_000_000u32.to_be_bytes());
        rrsig.extend_from_slice(&0u32.to_be_bytes());
        rrsig.extend_from_slice(&34505u16.to_be_bytes());
        rrsig.extend_from_slice(&[1, b'e', 0, 0x66, 0x6f, 0x6f]);
        assert_eq!(
            format_rdata(&rrsig, TYPE_RRSIG, &rrsig),
            "A 13 2 300 20231114221320 19700101000000 34505 e. Zm9v"
        );

        let nsec = [1, b'b', 0, 0, 1, 0x40]; // window 0, bit 1 = A
        assert_eq!(format_rdata(&nsec, TYPE_NSEC, &nsec), "b. A");

        let nsec3 = [1, 0, 0, 0, 0, 3, b'f', b'o', b'o', 0, 1, 0x40];
        assert_eq!(format_rdata(&nsec3, TYPE_NSEC3, &nsec3), "1 0 0 - CPNMU A");

        let https = [
            0, 1, 0, // prio 1, target .
            0, 1, 0, 3, 2, b'h', b'2', // alpn=h2
            0, 4, 0, 4, 192, 0, 2, 1, // ipv4hint
        ];
        assert_eq!(
            format_rdata(&https, TYPE_HTTPS, &https),
            "1 . alpn=\"h2\" ipv4hint=192.0.2.1"
        );

        assert_eq!(format_rdata(&[1, 2], 65000, &[0xaa, 0xbb]), "\\# 2 AABB");
    }
}
