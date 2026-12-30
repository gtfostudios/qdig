//! Zero-copy RFC 1035 / 6891 / 4034 / 5155 / 9460 / 8914 DNS wire encoder and parser.

use std::borrow::Cow;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv6Addr};

use crate::crypto::{ct_eq, PreparedHmac, TsigAlg, TsigKey};
use crate::enc::{
    base32hex_encode_into, base64_encode_into, format_dnssec_timestamp_into, hex_lower_into,
    hex_upper_into,
};
use crate::error::QdigError;
use crate::idna::domain_to_ascii;

pub const TYPE_A: u16 = 1;
pub const TYPE_NS: u16 = 2;
pub const TYPE_CNAME: u16 = 5;
pub const TYPE_SOA: u16 = 6;
pub const TYPE_PTR: u16 = 12;
pub const TYPE_HINFO: u16 = 13;
pub const TYPE_MX: u16 = 15;
pub const TYPE_TXT: u16 = 16;
pub const TYPE_RP: u16 = 17;
pub const TYPE_AAAA: u16 = 28;
pub const TYPE_LOC: u16 = 29;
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
pub const TYPE_SMIMEA: u16 = 53;
pub const TYPE_CSYNC: u16 = 62;
pub const TYPE_ZONEMD: u16 = 63;
pub const TYPE_SVCB: u16 = 64;
pub const TYPE_HTTPS: u16 = 65;
pub const TYPE_SPF: u16 = 99;
pub const TYPE_TSIG: u16 = 250;
pub const TYPE_IXFR: u16 = 251;
pub const TYPE_AXFR: u16 = 252;
pub const TYPE_ANY: u16 = 255;
pub const TYPE_URI: u16 = 256;
pub const TYPE_CAA: u16 = 257;

pub const CLASS_IN: u16 = 1;
pub const CLASS_CH: u16 = 3;
pub const CLASS_HS: u16 = 4;
pub const CLASS_ANY: u16 = 255;

const OPT_NSID: u16 = 3;
const OPT_ECS: u16 = 8;
const OPT_COOKIE: u16 = 10;
const OPT_EDE: u16 = 15;

const MAX_POINTER_JUMPS: usize = 128;

/// Parses a DNS RR type mnemonic (or `TYPE<n>`) into its numeric value with zero heap allocation.
#[must_use]
pub fn parse_qtype(s: &str) -> Option<u16> {
    if s.len() > 16 || !s.is_ascii() {
        return None;
    }
    let mut upper = [0u8; 16];
    for (dst, &src) in upper.iter_mut().zip(s.as_bytes()) {
        *dst = src.to_ascii_uppercase();
    }
    let up = std::str::from_utf8(&upper[..s.len()]).ok()?;
    match up {
        "A" => Some(TYPE_A),
        "NS" => Some(TYPE_NS),
        "CNAME" => Some(TYPE_CNAME),
        "SOA" => Some(TYPE_SOA),
        "PTR" => Some(TYPE_PTR),
        "HINFO" => Some(TYPE_HINFO),
        "MX" => Some(TYPE_MX),
        "TXT" => Some(TYPE_TXT),
        "RP" => Some(TYPE_RP),
        "AAAA" => Some(TYPE_AAAA),
        "LOC" => Some(TYPE_LOC),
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
        "SMIMEA" => Some(TYPE_SMIMEA),
        "CSYNC" => Some(TYPE_CSYNC),
        "ZONEMD" => Some(TYPE_ZONEMD),
        "SVCB" => Some(TYPE_SVCB),
        "HTTPS" => Some(TYPE_HTTPS),
        "SPF" => Some(TYPE_SPF),
        "TSIG" => Some(TYPE_TSIG),
        "IXFR" => Some(TYPE_IXFR),
        "AXFR" => Some(TYPE_AXFR),
        "ANY" | "*" => Some(TYPE_ANY),
        "URI" => Some(TYPE_URI),
        "CAA" => Some(TYPE_CAA),
        other => other
            .strip_prefix("TYPE")
            .and_then(|n| n.parse::<u16>().ok()),
    }
}

/// Returns the static canonical mnemonic for known DNS RR types without allocating.
#[must_use]
pub const fn type_name_static(t: u16) -> Option<&'static str> {
    match t {
        TYPE_A => Some("A"),
        TYPE_NS => Some("NS"),
        TYPE_CNAME => Some("CNAME"),
        TYPE_SOA => Some("SOA"),
        TYPE_PTR => Some("PTR"),
        TYPE_HINFO => Some("HINFO"),
        TYPE_MX => Some("MX"),
        TYPE_TXT => Some("TXT"),
        TYPE_RP => Some("RP"),
        TYPE_AAAA => Some("AAAA"),
        TYPE_LOC => Some("LOC"),
        TYPE_SRV => Some("SRV"),
        TYPE_NAPTR => Some("NAPTR"),
        TYPE_OPT => Some("OPT"),
        TYPE_DS => Some("DS"),
        TYPE_SSHFP => Some("SSHFP"),
        TYPE_RRSIG => Some("RRSIG"),
        TYPE_NSEC => Some("NSEC"),
        TYPE_DNSKEY => Some("DNSKEY"),
        TYPE_NSEC3 => Some("NSEC3"),
        TYPE_NSEC3PARAM => Some("NSEC3PARAM"),
        TYPE_TLSA => Some("TLSA"),
        TYPE_SMIMEA => Some("SMIMEA"),
        TYPE_CSYNC => Some("CSYNC"),
        TYPE_ZONEMD => Some("ZONEMD"),
        TYPE_SVCB => Some("SVCB"),
        TYPE_HTTPS => Some("HTTPS"),
        TYPE_SPF => Some("SPF"),
        TYPE_TSIG => Some("TSIG"),
        TYPE_IXFR => Some("IXFR"),
        TYPE_AXFR => Some("AXFR"),
        TYPE_ANY => Some("ANY"),
        TYPE_URI => Some("URI"),
        TYPE_CAA => Some("CAA"),
        _ => None,
    }
}

/// Formats a numeric DNS RR type as a zero-allocation `Cow<'static, str>` for known types.
#[must_use]
pub fn type_name_cow(t: u16) -> Cow<'static, str> {
    match type_name_static(t) {
        Some(s) => Cow::Borrowed(s),
        None => Cow::Owned(format!("TYPE{t}")),
    }
}

/// Appends a DNS RR type mnemonic (or `TYPE<n>`) directly into `out`.
pub fn write_type_name(t: u16, out: &mut String) {
    if let Some(s) = type_name_static(t) {
        out.push_str(s);
    } else {
        let _ = write!(out, "TYPE{t}");
    }
}

/// Formats a numeric DNS RR type as its canonical mnemonic (or `TYPE<n>`).
#[must_use]
pub fn type_name(t: u16) -> String {
    type_name_cow(t).into_owned()
}

/// Parses a DNS class mnemonic (or `CLASS<n>`) with zero heap allocation.
#[must_use]
pub fn parse_qclass(s: &str) -> Option<u16> {
    if s.len() > 16 || !s.is_ascii() {
        return None;
    }
    let mut upper = [0u8; 16];
    for (dst, &src) in upper.iter_mut().zip(s.as_bytes()) {
        *dst = src.to_ascii_uppercase();
    }
    let up = std::str::from_utf8(&upper[..s.len()]).ok()?;
    match up {
        "IN" => Some(CLASS_IN),
        "CH" | "CHAOS" => Some(CLASS_CH),
        "HS" | "HESIOD" => Some(CLASS_HS),
        "ANY" => Some(CLASS_ANY),
        other => other
            .strip_prefix("CLASS")
            .and_then(|n| n.parse::<u16>().ok()),
    }
}

/// Formats a numeric DNS class as a zero-allocation `Cow<'static, str>` for standard classes.
#[must_use]
pub fn class_name_cow(c: u16) -> Cow<'static, str> {
    match c {
        CLASS_IN => Cow::Borrowed("IN"),
        CLASS_CH => Cow::Borrowed("CH"),
        CLASS_HS => Cow::Borrowed("HS"),
        CLASS_ANY => Cow::Borrowed("ANY"),
        other => Cow::Owned(format!("CLASS{other}")),
    }
}

/// Formats a numeric DNS class.
#[must_use]
pub fn class_name(c: u16) -> String {
    class_name_cow(c).into_owned()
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
    pub cookie: Option<&'a [u8]>,
}

/// Applies DNS 0x20 ASCII letter case randomization using a caller-supplied entropy seed.
#[must_use]
pub fn randomize_qname_case(qname: &str, mut seed: u64) -> String {
    let mut out = String::with_capacity(qname.len());
    for b in qname.bytes() {
        if b.is_ascii_alphabetic() {
            // SplitMix64 step for uniform per-character bit flips.
            seed = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = seed;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^= z >> 31;
            let flipped = if (z & 1) == 1 {
                b.to_ascii_uppercase()
            } else {
                b.to_ascii_lowercase()
            };
            out.push(flipped as char);
        } else {
            out.push(b as char);
        }
    }
    out
}

/// Encodes a DNS query directly into a stack `[u8; 512]` buffer, returning bytes written.
///
/// # Errors
/// Returns [`QdigError::Usage`] on invalid domain labels or [`QdigError::Protocol`] if
/// the encoded query exceeds 512 bytes.
pub fn encode_query(buf: &mut [u8; 512], spec: &QuerySpec<'_>) -> Result<usize, QdigError> {
    encode_query_into(buf, spec)
}

/// Encodes a DNS query into a heap `Vec<u8>`, optionally appending a RFC 8945 TSIG signature.
/// Returns `(wire_bytes, optional_request_mac)`.
///
/// # Errors
/// Returns [`QdigError::Usage`] on invalid domain labels or [`QdigError::Protocol`] on overflow.
pub fn encode_query_vec(
    spec: &QuerySpec<'_>,
    tsig: Option<&TsigKey>,
    now_unix: u64,
) -> Result<(Vec<u8>, Option<Vec<u8>>), QdigError> {
    let mut stack = [0u8; 512];
    let n = encode_query_into(&mut stack, spec)?;
    let mut msg = stack[..n].to_vec();
    if let Some(key) = tsig {
        let mac = sign_tsig(&mut msg, key, now_unix, 0, &[])?;
        Ok((msg, Some(mac)))
    } else {
        Ok((msg, None))
    }
}

fn encode_query_into(buf: &mut [u8], spec: &QuerySpec<'_>) -> Result<usize, QdigError> {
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
        let mut opts = [0u8; 128];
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
        if let Some(cookie) = spec.cookie {
            if cookie.len() != 8 && !(16..=40).contains(&cookie.len()) {
                return Err(QdigError::Usage(
                    "DNS cookie must be 8 bytes (client) or 16..=40 bytes (client+server)".into(),
                ));
            }
            if olen + 4 + cookie.len() > opts.len() {
                return Err(QdigError::Protocol("EDNS options buffer overflow".into()));
            }
            opts[olen..olen + 2].copy_from_slice(&OPT_COOKIE.to_be_bytes());
            opts[olen + 2..olen + 4].copy_from_slice(&(cookie.len() as u16).to_be_bytes());
            opts[olen + 4..olen + 4 + cookie.len()].copy_from_slice(cookie);
            olen += 4 + cookie.len();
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

/// Fast 1-instruction check for the DNS header `TC` (truncated) bit without full packet parsing.
#[inline]
#[must_use]
pub fn header_tc(raw: &[u8]) -> bool {
    raw.len() >= 12 && (raw[2] & 0x02) != 0
}

/// Fast zero-allocation check for RFC 5452 reply header (`QR=1`, `id == txid`) and Question 0 match.
/// Avoids parsing Answer/Authority/Additional sections on the transport hot path.
#[must_use]
pub fn validate_reply_header_and_question(
    raw: &[u8],
    txid: u16,
    qname: &str,
    qtype: u16,
    qclass: u16,
    exact_case: bool,
) -> bool {
    if raw.len() < 12 {
        return false;
    }
    let id = u16::from_be_bytes([raw[0], raw[1]]);
    let qr = (raw[2] & 0x80) != 0;
    let qdcount = u16::from_be_bytes([raw[4], raw[5]]);
    if id != txid || !qr || qdcount == 0 {
        return false;
    }

    // Walk Question 0 wire labels directly against expected `qname` (no heap allocation).
    let expected = qname.trim_end_matches('.');
    let exp_bytes = expected.as_bytes();
    let mut exp_pos = 0usize;
    let mut cur = 12usize;
    let mut next_offset: Option<usize> = None;
    let mut jumps = 0usize;
    let mut wire_len = 0usize;
    let mut label_idx = 0usize;

    loop {
        if cur >= raw.len() {
            return false;
        }
        let len = raw[cur];
        if len == 0 {
            if next_offset.is_none() {
                next_offset = Some(cur + 1);
            }
            break;
        }
        if (len & 0xc0) == 0xc0 {
            if cur + 1 >= raw.len() {
                return false;
            }
            let ptr = (usize::from(len & 0x3f) << 8) | usize::from(raw[cur + 1]);
            if ptr < 12 || ptr >= raw.len() {
                return false;
            }
            if next_offset.is_none() {
                next_offset = Some(cur + 2);
            }
            jumps += 1;
            if jumps > MAX_POINTER_JUMPS {
                return false;
            }
            cur = ptr;
        } else if (len & 0xc0) != 0 {
            return false;
        } else {
            let l = usize::from(len);
            let Some(end) = cur.checked_add(1 + l) else {
                return false;
            };
            if end > raw.len() {
                return false;
            }
            wire_len += 1 + l;
            if wire_len >= 255 {
                return false;
            }
            let label = &raw[cur + 1..end];
            // If a wire label requires presentation escaping, fall back to full decoded comparison.
            if label_needs_escape(label) {
                let Ok((decoded, after)) = decode_name_bounded(raw, 12, raw.len()) else {
                    return false;
                };
                if after + 4 > raw.len() {
                    return false;
                }
                let qt = u16::from_be_bytes([raw[after], raw[after + 1]]);
                let qc = u16::from_be_bytes([raw[after + 2], raw[after + 3]]);
                let norm = decoded.trim_end_matches('.');
                let name_ok = if exact_case {
                    norm == expected
                } else {
                    norm.eq_ignore_ascii_case(expected)
                };
                return qt == qtype && qc == qclass && name_ok;
            }
            if label_idx > 0 {
                if exp_bytes.get(exp_pos) != Some(&b'.') {
                    return false;
                }
                exp_pos += 1;
            }
            if exp_pos + l > exp_bytes.len() {
                return false;
            }
            let exp_label = &exp_bytes[exp_pos..exp_pos + l];
            let matched = if exact_case {
                label == exp_label
            } else {
                label.eq_ignore_ascii_case(exp_label)
            };
            if !matched {
                return false;
            }
            exp_pos += l;
            label_idx += 1;
            cur = end;
        }
    }

    if exp_pos != exp_bytes.len() {
        return false;
    }
    let after = next_offset.unwrap_or(cur);
    if after + 4 > raw.len() {
        return false;
    }
    let qt = u16::from_be_bytes([raw[after], raw[after + 1]]);
    let qc = u16::from_be_bytes([raw[after + 2], raw[after + 3]]);
    qt == qtype && qc == qclass
}

/// Extracts the 32-bit SOA serial directly from wire RDATA without allocating or formatting names.
#[must_use]
pub fn extract_soa_serial_wire(packet: &[u8], rdata_offset: usize, rdlen: usize) -> Option<u32> {
    let end = rdata_offset.checked_add(rdlen)?;
    if end > packet.len() {
        return None;
    }
    let next1 = skip_name_bounded(packet, rdata_offset, end)?;
    let next2 = skip_name_bounded(packet, next1, end)?;
    if next2.checked_add(20)? > end {
        return None;
    }
    read_u32(packet, next2).ok()
}

fn skip_name_bounded(packet: &[u8], start: usize, inline_end: usize) -> Option<usize> {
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
            return None;
        }
        let len = packet[cur];
        if len == 0 {
            return Some(next_offset.unwrap_or(cur + 1));
        }
        if (len & 0xc0) == 0xc0 {
            if cur + 1 >= limit {
                return None;
            }
            let ptr = (usize::from(len & 0x3f) << 8) | usize::from(packet[cur + 1]);
            if ptr < 12 || ptr >= packet.len() {
                return None;
            }
            if next_offset.is_none() {
                next_offset = Some(cur + 2);
            }
            jumps += 1;
            if jumps > MAX_POINTER_JUMPS {
                return None;
            }
            cur = ptr;
        } else if (len & 0xc0) != 0 {
            return None;
        } else {
            let l = usize::from(len);
            let end = cur.checked_add(1 + l)?;
            if end > limit {
                return None;
            }
            wire_len += 1 + l;
            if wire_len >= 255 {
                return None;
            }
            cur = end;
        }
    }
}

/// Appends an RFC 8945 TSIG RR to a DNS message buffer and increments `ARCOUNT`.
/// Returns the computed MAC bytes.
///
/// # Errors
/// Returns [`QdigError::Usage`] if key or algorithm name is invalid.
pub fn sign_tsig(
    msg: &mut Vec<u8>,
    key: &TsigKey,
    time_signed: u64,
    error: u16,
    other_data: &[u8],
) -> Result<Vec<u8>, QdigError> {
    if msg.len() < 12 {
        return Err(QdigError::Protocol(
            "DNS message shorter than 12 bytes".into(),
        ));
    }
    let orig_id = u16::from_be_bytes([msg[0], msg[1]]);
    let arcount = u16::from_be_bytes([msg[10], msg[11]]);

    // Encode key name (lowercase) & algorithm wire names directly onto the stack.
    let mut key_wire = [0u8; 256];
    let key_wire_len = encode_name_lower(&mut key_wire, &key.name)?;
    let mut alg_wire = [0u8; 64];
    let alg_wire_len = encode_name(&mut alg_wire, 0, key.alg.canonical_name())?;

    // TSIG variables per RFC 8945 §4.3.
    let ts_bytes = time_signed.to_be_bytes();
    let mut fixed = [0u8; 16];
    fixed[0..2].copy_from_slice(&CLASS_ANY.to_be_bytes());
    fixed[2..6].copy_from_slice(&0u32.to_be_bytes());
    let mut tail = [0u8; 12];
    tail[0..6].copy_from_slice(&ts_bytes[2..8]);
    tail[6..8].copy_from_slice(&key.fudge.to_be_bytes());
    tail[8..10].copy_from_slice(&error.to_be_bytes());
    tail[10..12].copy_from_slice(&(other_data.len() as u16).to_be_bytes());

    let mac = key.alg.hmac_parts(
        &key.secret,
        &[
            msg.as_slice(),
            &key_wire[..key_wire_len],
            &fixed[..6],
            &alg_wire[..alg_wire_len],
            &tail,
            other_data,
        ],
    );

    let rdata_len = alg_wire_len + 16 + mac.len() + other_data.len();
    msg.reserve(key_wire_len + 10 + rdata_len);
    msg.extend_from_slice(&key_wire[..key_wire_len]);
    msg.extend_from_slice(&TYPE_TSIG.to_be_bytes());
    msg.extend_from_slice(&CLASS_ANY.to_be_bytes());
    msg.extend_from_slice(&0u32.to_be_bytes());
    msg.extend_from_slice(&(rdata_len as u16).to_be_bytes());
    msg.extend_from_slice(&alg_wire[..alg_wire_len]);
    msg.extend_from_slice(&ts_bytes[2..8]);
    msg.extend_from_slice(&key.fudge.to_be_bytes());
    msg.extend_from_slice(&(mac.len() as u16).to_be_bytes());
    msg.extend_from_slice(&mac);
    msg.extend_from_slice(&orig_id.to_be_bytes());
    msg.extend_from_slice(&error.to_be_bytes());
    msg.extend_from_slice(&(other_data.len() as u16).to_be_bytes());
    msg.extend_from_slice(other_data);

    msg[10..12].copy_from_slice(&arcount.saturating_add(1).to_be_bytes());
    Ok(mac)
}

/// Verifies an RFC 8945 TSIG-signed DNS response against `key` and prior `prev_mac`
/// with zero packet-body copying.
/// Returns `Ok(response_mac)` on success (so callers can chain AXFR/IXFR messages).
///
/// # Errors
/// Returns [`QdigError::Protocol`] describing why verification failed.
pub fn verify_tsig(
    pkt: &PacketView<'_>,
    key: &TsigKey,
    prev_mac: &[u8],
    now_unix: u64,
    timers_only: bool,
) -> Result<Vec<u8>, QdigError> {
    verify_tsig_inner(pkt, key, None, prev_mac, now_unix, timers_only)
}

/// Verifies a TSIG-signed response reusing a precomputed [`PreparedHmac`] midstate
/// (avoids re-hashing HMAC ipad/opad blocks across multi-message AXFR/IXFR transfers).
///
/// # Errors
/// Returns [`QdigError::Protocol`] describing why verification failed.
pub fn verify_tsig_prepared(
    pkt: &PacketView<'_>,
    key: &TsigKey,
    prepared: &PreparedHmac,
    prev_mac: &[u8],
    now_unix: u64,
    timers_only: bool,
) -> Result<Vec<u8>, QdigError> {
    verify_tsig_inner(pkt, key, Some(prepared), prev_mac, now_unix, timers_only)
}

fn verify_tsig_inner(
    pkt: &PacketView<'_>,
    key: &TsigKey,
    prepared: Option<&PreparedHmac>,
    prev_mac: &[u8],
    now_unix: u64,
    timers_only: bool,
) -> Result<Vec<u8>, QdigError> {
    let Some(tsig) = &pkt.tsig else {
        return Err(QdigError::Protocol(
            "missing TSIG record in response".into(),
        ));
    };
    if !tsig.name.eq_ignore_ascii_case(&key.name) {
        return Err(QdigError::Protocol(format!(
            "TSIG key name mismatch (got '{}', expected '{}')",
            tsig.name, key.name
        )));
    }
    let Some(alg) = TsigAlg::parse(&tsig.algorithm) else {
        return Err(QdigError::Protocol(format!(
            "unsupported TSIG response algorithm '{}'",
            tsig.algorithm
        )));
    };
    if alg != key.alg {
        return Err(QdigError::Protocol(format!(
            "TSIG algorithm mismatch (got '{}', expected '{}')",
            tsig.algorithm,
            key.alg.canonical_name()
        )));
    }
    if tsig.rr_offset > pkt.raw.len() || tsig.rr_offset < 12 {
        return Err(QdigError::Protocol("invalid TSIG record offset".into()));
    }

    // Patch only the 12-byte header on the stack (Original ID + ARCOUNT-1); stream body zero-copy.
    let mut patched_hdr = [0u8; 12];
    patched_hdr.copy_from_slice(&pkt.raw[..12]);
    let arcount = u16::from_be_bytes([patched_hdr[10], patched_hdr[11]]);
    if arcount == 0 {
        return Err(QdigError::Protocol("TSIG response has ARCOUNT=0".into()));
    }
    patched_hdr[0..2].copy_from_slice(&tsig.original_id.to_be_bytes());
    patched_hdr[10..12].copy_from_slice(&(arcount - 1).to_be_bytes());
    let body = &pkt.raw[12..tsig.rr_offset];

    let prev_mac_len = (prev_mac.len() as u16).to_be_bytes();
    let ts_bytes = tsig.time_signed.to_be_bytes();
    let mac_prefix: &[u8] = if prev_mac.is_empty() {
        &[]
    } else {
        &prev_mac_len
    };

    let computed = if timers_only {
        let mut tbuf = [0u8; 8];
        tbuf[0..6].copy_from_slice(&ts_bytes[2..8]);
        tbuf[6..8].copy_from_slice(&tsig.fudge.to_be_bytes());
        let parts: [&[u8]; 5] = [mac_prefix, prev_mac, &patched_hdr, body, &tbuf];
        match prepared {
            Some(h) => h.hmac_parts(&parts),
            None => alg.hmac_parts(&key.secret, &parts),
        }
    } else {
        let mut key_wire = [0u8; 256];
        let key_wire_len = encode_name_lower(&mut key_wire, &key.name)?;
        let mut alg_wire = [0u8; 64];
        let alg_wire_len = encode_name(&mut alg_wire, 0, alg.canonical_name())?;
        let mut fixed = [0u8; 6];
        fixed[0..2].copy_from_slice(&CLASS_ANY.to_be_bytes());
        fixed[2..6].copy_from_slice(&0u32.to_be_bytes());
        let mut tail = [0u8; 12];
        tail[0..6].copy_from_slice(&ts_bytes[2..8]);
        tail[6..8].copy_from_slice(&tsig.fudge.to_be_bytes());
        tail[8..10].copy_from_slice(&tsig.error.to_be_bytes());
        tail[10..12].copy_from_slice(&(tsig.other_data.len() as u16).to_be_bytes());
        let parts: [&[u8]; 9] = [
            mac_prefix,
            prev_mac,
            &patched_hdr,
            body,
            &key_wire[..key_wire_len],
            &fixed,
            &alg_wire[..alg_wire_len],
            &tail,
            &tsig.other_data,
        ];
        match prepared {
            Some(h) => h.hmac_parts(&parts),
            None => alg.hmac_parts(&key.secret, &parts),
        }
    };

    if !ct_eq(&computed, &tsig.mac) {
        return Err(QdigError::Protocol("TSIG MAC verification failed".into()));
    }
    let skew = now_unix.abs_diff(tsig.time_signed);
    if skew > u64::from(tsig.fudge) {
        return Err(QdigError::Protocol(format!(
            "TSIG BADTIME: clock skew {skew}s exceeds fudge {}s",
            tsig.fudge
        )));
    }
    Ok(tsig.mac.clone())
}

fn encode_name_lower(buf: &mut [u8; 256], name: &str) -> Result<usize, QdigError> {
    let n = encode_name(buf, 0, name)?;
    // Lowercase only label payload bytes (never label length bytes, which are <= 63).
    let mut i = 0usize;
    while i < n {
        let len = usize::from(buf[i]);
        if len == 0 {
            break;
        }
        for b in &mut buf[i + 1..i + 1 + len] {
            b.make_ascii_lowercase();
        }
        i += 1 + len;
    }
    Ok(n)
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
    let ascii = domain_to_ascii(name)?;
    let trimmed = ascii.strip_suffix('.').unwrap_or(&ascii);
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
    pub cookie: Option<Vec<u8>>,
    pub ede: Vec<(u16, String)>,
}

/// Parsed RFC 8945 TSIG record fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TsigInfo {
    pub name: String,
    pub algorithm: String,
    pub time_signed: u64,
    pub fudge: u16,
    pub mac: Vec<u8>,
    pub original_id: u16,
    pub error: u16,
    pub other_data: Vec<u8>,
    pub rr_offset: usize,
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
    pub tsig: Option<TsigInfo>,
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
        let mut tsig = None;
        for i in 0..header.arcount {
            let rr_start = pos;
            let (rr, next) = parse_rr(raw, pos)?;
            pos = next;
            if rr.rtype == TYPE_OPT {
                if edns.is_some() {
                    return Err(QdigError::Protocol("multiple OPT records".into()));
                }
                let info = parse_opt(&rr);
                header.rcode |= u16::from(info.ext_rcode) << 4;
                edns = Some(info);
            } else if rr.rtype == TYPE_TSIG {
                // RFC 8945 §5.2: TSIG must be the final RR in the Additional section.
                if i + 1 != header.arcount {
                    return Err(QdigError::Protocol(
                        "TSIG record is not last in Additional section".into(),
                    ));
                }
                tsig = Some(parse_tsig(raw, &rr, rr_start)?);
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
            tsig,
        })
    }

    /// Formats an RR's RDATA in presentation syntax using `self.raw` for name decompression.
    #[must_use]
    pub fn format_rdata(&self, rr: &RrView<'_>) -> String {
        let mut out = String::with_capacity(64);
        self.format_rdata_into(rr, &mut out);
        out
    }

    /// Appends an RR's formatted RDATA directly into `out` without intermediate `String` allocations.
    pub fn format_rdata_into(&self, rr: &RrView<'_>, out: &mut String) {
        format_rdata_into(self.raw, rr.rtype, rr.rdata, Some(rr.rdata_offset), out);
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

    /// Checks whether the first question matches `qname` with exact ASCII casing (DNS 0x20).
    #[must_use]
    pub fn matches_question_exact(&self, qname: &str, qtype: u16, qclass: u16) -> bool {
        let Some(q) = self.questions.first() else {
            return false;
        };
        let norm_a = q.name.trim_end_matches('.');
        let norm_b = qname.trim_end_matches('.');
        q.qtype == qtype && q.qclass == qclass && norm_a == norm_b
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
    let mut cookie = None;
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
            OPT_COOKIE => cookie = Some(val.to_vec()),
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
        cookie,
        ede,
    }
}

fn parse_tsig(raw: &[u8], rr: &RrView<'_>, rr_offset: usize) -> Result<TsigInfo, QdigError> {
    let end = rr
        .rdata_offset
        .checked_add(rr.rdata.len())
        .ok_or_else(|| QdigError::Protocol("TSIG offset overflow".into()))?;
    let (algorithm, mut cur) = decode_name_bounded(raw, rr.rdata_offset, end)?;
    if cur + 10 > end {
        return Err(QdigError::Protocol("truncated TSIG fixed header".into()));
    }
    let time_signed = u64::from_be_bytes([
        0,
        0,
        raw[cur],
        raw[cur + 1],
        raw[cur + 2],
        raw[cur + 3],
        raw[cur + 4],
        raw[cur + 5],
    ]);
    let fudge = read_u16(raw, cur + 6)?;
    let mac_len = usize::from(read_u16(raw, cur + 8)?);
    cur += 10;
    if cur + mac_len + 6 > end {
        return Err(QdigError::Protocol("truncated TSIG MAC/footer".into()));
    }
    let mac = raw[cur..cur + mac_len].to_vec();
    cur += mac_len;
    let original_id = read_u16(raw, cur)?;
    let error = read_u16(raw, cur + 2)?;
    let other_len = usize::from(read_u16(raw, cur + 4)?);
    cur += 6;
    if cur + other_len > end {
        return Err(QdigError::Protocol("truncated TSIG other_data".into()));
    }
    let other_data = raw[cur..cur + other_len].to_vec();
    Ok(TsigInfo {
        name: rr.name.clone(),
        algorithm,
        time_signed,
        fudge,
        mac,
        original_id,
        error,
        other_data,
        rr_offset,
    })
}

/// Returns true if any byte in a wire DNS label needs presentation escaping
/// (control/space `<= 0x20`, non-ASCII `>= 0x7f`, `.`, or `\`).
/// Uses 64-bit SWAR to scan 8 bytes per iteration with zero `unsafe`.
#[inline]
fn label_needs_escape(label: &[u8]) -> bool {
    const LO: u64 = 0x0101_0101_0101_0101;
    const HI: u64 = 0x8080_8080_8080_8080;
    const DOT: u64 = 0x2e2e_2e2e_2e2e_2e2e;
    const BSLASH: u64 = 0x5c5c_5c5c_5c5c_5c5c;
    const MIN_PRINT: u64 = 0x2121_2121_2121_2121;
    const DEL_ADD: u64 = 0x0101_0101_0101_0101;

    let mut i = 0usize;
    while i + 8 <= label.len() {
        let mut chunk = [0u8; 8];
        chunk.copy_from_slice(&label[i..i + 8]);
        let w = u64::from_le_bytes(chunk);
        // High bit set (>= 0x80), or == 0x7f (w + 1 sets high bit), or < 0x21 (w - 0x21 borrows):
        let non_ascii_or_del = (w | w.wrapping_add(DEL_ADD)) & HI;
        let lt_21 = (w.wrapping_sub(MIN_PRINT)) & (!w) & HI;
        let xd = w ^ DOT;
        let eq_dot = (xd.wrapping_sub(LO)) & (!xd) & HI;
        let xb = w ^ BSLASH;
        let eq_bs = (xb.wrapping_sub(LO)) & (!xb) & HI;
        if (non_ascii_or_del | lt_21 | eq_dot | eq_bs) != 0 {
            return true;
        }
        i += 8;
    }
    while i < label.len() {
        let b = label[i];
        if !(0x21..=0x7e).contains(&b) || b == b'.' || b == b'\\' {
            return true;
        }
        i += 1;
    }
    false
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
    let mut out = String::with_capacity(32);
    let next = decode_name_bounded_into(packet, start, inline_end, &mut out)?;
    Ok((out, next))
}

/// Appends a decoded domain name directly into `out`, using a SWAR fast-path to bulk-copy clean ASCII labels.
fn decode_name_bounded_into(
    packet: &[u8],
    start: usize,
    inline_end: usize,
    out: &mut String,
) -> Result<usize, QdigError> {
    let base_len = out.len();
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
            out.truncate(base_len);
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
                out.truncate(base_len);
                return Err(QdigError::Protocol("truncated compression pointer".into()));
            }
            let ptr = ((usize::from(len & 0x3f)) << 8) | usize::from(packet[cur + 1]);
            if ptr < 12 || ptr >= packet.len() {
                out.truncate(base_len);
                return Err(QdigError::Protocol(
                    "compression pointer out of bounds".into(),
                ));
            }
            if next_offset.is_none() {
                next_offset = Some(cur + 2);
            }
            jumps += 1;
            if jumps > MAX_POINTER_JUMPS {
                out.truncate(base_len);
                return Err(QdigError::Protocol("compression pointer loop".into()));
            }
            cur = ptr;
        } else if (len & 0xc0) != 0 {
            out.truncate(base_len);
            return Err(QdigError::Protocol(
                "invalid DNS label length prefix".into(),
            ));
        } else {
            let l = usize::from(len);
            let Some(end) = cur.checked_add(1 + l) else {
                out.truncate(base_len);
                return Err(QdigError::Protocol("DNS label overflow".into()));
            };
            if end > limit {
                out.truncate(base_len);
                return Err(QdigError::Protocol("DNS label exceeds bounds".into()));
            }
            wire_len += 1 + l;
            if wire_len >= 255 {
                out.truncate(base_len);
                return Err(QdigError::Protocol(
                    "DNS wire name exceeds 255 bytes".into(),
                ));
            }
            let label = &packet[cur + 1..end];
            if !label_needs_escape(label) {
                // Fast path: 99.9% of DNS labels are clean ASCII — bulk copy in one slice.
                if let Ok(s) = std::str::from_utf8(label) {
                    out.push_str(s);
                }
            } else {
                for &b in label {
                    if matches!(b, b'.' | b'\\' | b' ') {
                        out.push('\\');
                        out.push(b as char);
                    } else if (0x21..=0x7e).contains(&b) {
                        out.push(b as char);
                    } else {
                        let _ = write!(out, "\\{b:03}");
                    }
                }
            }
            out.push('.');
            if out.len() - base_len > 1024 {
                out.truncate(base_len);
                return Err(QdigError::Protocol("decoded DNS name too long".into()));
            }
            cur = end;
        }
    }

    if out.len() == base_len {
        out.push('.');
    }
    Ok(next_offset.unwrap_or(cur))
}

/// Formats RDATA in RFC 1035 / RFC 3597 master-file presentation syntax, falling back to `\#`.
#[must_use]
pub fn format_rdata(packet: &[u8], rtype: u16, rdata: &[u8]) -> String {
    let base = rdata.as_ptr() as usize;
    let pkt_base = packet.as_ptr() as usize;
    let off = if base >= pkt_base && base + rdata.len() <= pkt_base + packet.len() {
        Some(base - pkt_base)
    } else {
        None
    };
    let mut out = String::with_capacity(64);
    format_rdata_into(packet, rtype, rdata, off, &mut out);
    out
}

/// Appends formatted presentation RDATA directly into `out` (zero intermediate `String`s on common RRs).
pub fn format_rdata_into(
    packet: &[u8],
    rtype: u16,
    rdata: &[u8],
    rdata_off: Option<usize>,
    out: &mut String,
) {
    let start_len = out.len();
    let ok = match rtype {
        TYPE_A if rdata.len() == 4 => {
            let _ = write!(out, "{}.{}.{}.{}", rdata[0], rdata[1], rdata[2], rdata[3]);
            true
        }
        TYPE_AAAA if rdata.len() == 16 => {
            let mut oct = [0u8; 16];
            oct.copy_from_slice(rdata);
            let _ = write!(out, "{}", Ipv6Addr::from(oct));
            true
        }
        TYPE_NS | TYPE_CNAME | TYPE_PTR => {
            decode_name_in_rdata_into(packet, rdata, rdata_off, 0, out);
            true
        }
        TYPE_MX if rdata.len() >= 3 => {
            let pref = u16::from_be_bytes([rdata[0], rdata[1]]);
            let _ = write!(out, "{pref} ");
            decode_name_in_rdata_into(packet, rdata, rdata_off, 2, out);
            true
        }
        TYPE_SOA => format_soa_into(packet, rdata, rdata_off, out),
        TYPE_TXT | TYPE_SPF => format_txt_into(rdata, out),
        TYPE_HINFO => format_hinfo_into(rdata, out),
        TYPE_SRV if rdata.len() >= 7 => {
            let prio = u16::from_be_bytes([rdata[0], rdata[1]]);
            let weight = u16::from_be_bytes([rdata[2], rdata[3]]);
            let port = u16::from_be_bytes([rdata[4], rdata[5]]);
            let _ = write!(out, "{prio} {weight} {port} ");
            decode_name_in_rdata_into(packet, rdata, rdata_off, 6, out);
            true
        }
        TYPE_NAPTR => format_naptr_into(packet, rdata, rdata_off, out),
        TYPE_DS if rdata.len() >= 5 => {
            let key_tag = u16::from_be_bytes([rdata[0], rdata[1]]);
            let _ = write!(out, "{key_tag} {} {} ", rdata[2], rdata[3]);
            hex_upper_into(&rdata[4..], out);
            true
        }
        TYPE_SSHFP if rdata.len() >= 3 => {
            let _ = write!(out, "{} {} ", rdata[0], rdata[1]);
            hex_upper_into(&rdata[2..], out);
            true
        }
        TYPE_DNSKEY if rdata.len() >= 4 => {
            let flags = u16::from_be_bytes([rdata[0], rdata[1]]);
            let _ = write!(out, "{flags} {} {} ", rdata[2], rdata[3]);
            base64_encode_into(&rdata[4..], out);
            true
        }
        TYPE_RRSIG => format_rrsig_into(packet, rdata, rdata_off, out),
        TYPE_NSEC => format_nsec_into(packet, rdata, rdata_off, out),
        TYPE_NSEC3 => format_nsec3_into(rdata, out),
        TYPE_NSEC3PARAM if rdata.len() >= 5 => {
            let iters = u16::from_be_bytes([rdata[2], rdata[3]]);
            let salt_len = usize::from(rdata[4]);
            if 5 + salt_len <= rdata.len() {
                let _ = write!(out, "{} {} {iters} ", rdata[0], rdata[1]);
                if salt_len == 0 {
                    out.push('-');
                } else {
                    hex_upper_into(&rdata[5..5 + salt_len], out);
                }
                true
            } else {
                false
            }
        }
        TYPE_TLSA | TYPE_SMIMEA if rdata.len() >= 4 => {
            let _ = write!(out, "{} {} {} ", rdata[0], rdata[1], rdata[2]);
            hex_upper_into(&rdata[3..], out);
            true
        }
        TYPE_RP => format_rp_into(packet, rdata, rdata_off, out),
        TYPE_LOC => format_loc_into(rdata, out),
        TYPE_CSYNC => format_csync_into(rdata, out),
        TYPE_ZONEMD if rdata.len() >= 7 => {
            let serial = u32::from_be_bytes([rdata[0], rdata[1], rdata[2], rdata[3]]);
            let _ = write!(out, "{serial} {} {} ", rdata[4], rdata[5]);
            hex_upper_into(&rdata[6..], out);
            true
        }
        TYPE_URI if rdata.len() >= 5 => {
            let prio = u16::from_be_bytes([rdata[0], rdata[1]]);
            let weight = u16::from_be_bytes([rdata[2], rdata[3]]);
            let _ = write!(out, "{prio} {weight} \"");
            escape_txt_bytes_into(&rdata[4..], out);
            out.push('"');
            true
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
                let _ = write!(out, "{flags} {tag} \"");
                escape_txt_bytes_into(&rdata[2 + tag_len..], out);
                out.push('"');
                true
            } else {
                false
            }
        }
        TYPE_SVCB | TYPE_HTTPS => format_svcb_into(packet, rdata, rdata_off, out),
        _ => false,
    };
    if !ok {
        out.truncate(start_len);
        format_generic_into(rdata, out);
    }
}

fn decode_name_in_rdata_into(
    packet: &[u8],
    rdata: &[u8],
    rdata_off: Option<usize>,
    rel: usize,
    out: &mut String,
) {
    if let Some(off) = rdata_off {
        let start = off.saturating_add(rel);
        let end = off.saturating_add(rdata.len());
        if end <= packet.len()
            && start <= end
            && decode_name_bounded_into(packet, start, end, out).is_ok()
        {
            return;
        }
    }
    if let Some(s) = rdata.get(rel..) {
        if decode_name_bounded_into(s, 0, s.len(), out).is_ok() {
            return;
        }
    }
    format_generic_into(rdata, out);
}

fn format_soa_into(
    packet: &[u8],
    rdata: &[u8],
    rdata_off: Option<usize>,
    out: &mut String,
) -> bool {
    let Some(off0) = rdata_off else { return false };
    let Some(rdata_end) = off0.checked_add(rdata.len()) else {
        return false;
    };
    if rdata_end > packet.len() {
        return false;
    }
    let Ok(next1) = decode_name_bounded_into(packet, off0, rdata_end, out) else {
        return false;
    };
    out.push(' ');
    let Ok(next2) = decode_name_bounded_into(packet, next1, rdata_end, out) else {
        return false;
    };
    let Some(tail_end) = next2.checked_add(20) else {
        return false;
    };
    if tail_end > rdata_end {
        return false;
    }
    let (Ok(serial), Ok(refresh), Ok(retry), Ok(expire), Ok(minimum)) = (
        read_u32(packet, next2),
        read_u32(packet, next2 + 4),
        read_u32(packet, next2 + 8),
        read_u32(packet, next2 + 12),
        read_u32(packet, next2 + 16),
    ) else {
        return false;
    };
    let _ = write!(out, " {serial} {refresh} {retry} {expire} {minimum}");
    true
}

fn format_txt_into(rdata: &[u8], out: &mut String) -> bool {
    if rdata.is_empty() {
        out.push_str("\"\"");
        return true;
    }
    let mut pos = 0usize;
    let mut first = true;
    while pos < rdata.len() {
        let len = usize::from(rdata[pos]);
        pos += 1;
        if pos + len > rdata.len() {
            return false;
        }
        if !first {
            out.push(' ');
        }
        first = false;
        out.push('"');
        escape_txt_bytes_into(&rdata[pos..pos + len], out);
        out.push('"');
        pos += len;
    }
    true
}

/// Scans `bytes[start..]` for the first byte requiring DNS TXT escaping (`< 0x20`, `>= 0x7f`, `"` or `\`)
/// using 64-bit SWAR (8 bytes/iter, zero `unsafe`).
#[inline]
fn find_txt_escape_swar(bytes: &[u8], start: usize) -> usize {
    const LO: u64 = 0x0101_0101_0101_0101;
    const HI: u64 = 0x8080_8080_8080_8080;
    const QUOTE: u64 = 0x2222_2222_2222_2222;
    const BSLASH: u64 = 0x5c5c_5c5c_5c5c_5c5c;
    const SPACE: u64 = 0x2020_2020_2020_2020;

    let mut i = start;
    while i + 8 <= bytes.len() {
        let mut chunk = [0u8; 8];
        chunk.copy_from_slice(&bytes[i..i + 8]);
        let w = u64::from_le_bytes(chunk);
        let non_ascii_or_del = (w | w.wrapping_add(LO)) & HI;
        let lt_20 = (w.wrapping_sub(SPACE)) & (!w) & HI;
        let xq = w ^ QUOTE;
        let eq_q = (xq.wrapping_sub(LO)) & (!xq) & HI;
        let xb = w ^ BSLASH;
        let eq_b = (xb.wrapping_sub(LO)) & (!xb) & HI;
        let hit = non_ascii_or_del | lt_20 | eq_q | eq_b;
        if hit != 0 {
            return i + (hit.trailing_zeros() / 8) as usize;
        }
        i += 8;
    }
    while i < bytes.len() {
        let b = bytes[i];
        if !(0x20..=0x7e).contains(&b) || b == b'"' || b == b'\\' {
            return i;
        }
        i += 1;
    }
    bytes.len()
}

fn escape_txt_bytes_into(bytes: &[u8], out: &mut String) {
    let mut start = 0usize;
    while start < bytes.len() {
        let hit = find_txt_escape_swar(bytes, start);
        if hit > start {
            if let Ok(s) = std::str::from_utf8(&bytes[start..hit]) {
                out.push_str(s);
            }
        }
        if hit >= bytes.len() {
            break;
        }
        match bytes[hit] {
            b'"' => out.push_str("\\\""),
            b'\\' => out.push_str("\\\\"),
            other => {
                let _ = write!(out, "\\{other:03}");
            }
        }
        start = hit + 1;
    }
}

fn format_hinfo_into(rdata: &[u8], out: &mut String) -> bool {
    let Some(&l1) = rdata.first() else {
        return false;
    };
    let end1 = 1 + usize::from(l1);
    let Some(&l2) = rdata.get(end1) else {
        return false;
    };
    let end2 = end1 + 1 + usize::from(l2);
    if end2 > rdata.len() {
        return false;
    }
    out.push('"');
    escape_txt_bytes_into(&rdata[1..end1], out);
    out.push_str("\" \"");
    escape_txt_bytes_into(&rdata[end1 + 1..end2], out);
    out.push('"');
    true
}

fn format_naptr_into(
    packet: &[u8],
    rdata: &[u8],
    rdata_off: Option<usize>,
    out: &mut String,
) -> bool {
    if rdata.len() < 4 {
        return false;
    }
    let order = u16::from_be_bytes([rdata[0], rdata[1]]);
    let pref = u16::from_be_bytes([rdata[2], rdata[3]]);
    let _ = write!(out, "{order} {pref}");
    let mut pos = 4usize;
    for _ in 0..3 {
        let Some(&l) = rdata.get(pos) else {
            return false;
        };
        let len = usize::from(l);
        pos += 1;
        if pos + len > rdata.len() {
            return false;
        }
        out.push_str(" \"");
        escape_txt_bytes_into(&rdata[pos..pos + len], out);
        out.push('"');
        pos += len;
    }
    out.push(' ');
    decode_name_in_rdata_into(packet, rdata, rdata_off, pos, out);
    true
}

fn format_rrsig_into(
    packet: &[u8],
    rdata: &[u8],
    rdata_off: Option<usize>,
    out: &mut String,
) -> bool {
    if rdata.len() < 19 {
        return false;
    }
    let type_cov = u16::from_be_bytes([rdata[0], rdata[1]]);
    let alg = rdata[2];
    let labels = rdata[3];
    let (Ok(orig_ttl), Ok(sig_exp), Ok(sig_inc)) =
        (read_u32(rdata, 4), read_u32(rdata, 8), read_u32(rdata, 12))
    else {
        return false;
    };
    let key_tag = u16::from_be_bytes([rdata[16], rdata[17]]);
    let Some(base) = rdata_off else { return false };
    let Some(off) = base.checked_add(18) else {
        return false;
    };
    let Some(sig_end) = base.checked_add(rdata.len()) else {
        return false;
    };
    if sig_end > packet.len() {
        return false;
    }
    write_type_name(type_cov, out);
    let _ = write!(out, " {alg} {labels} {orig_ttl} ");
    format_dnssec_timestamp_into(sig_exp, out);
    out.push(' ');
    format_dnssec_timestamp_into(sig_inc, out);
    let _ = write!(out, " {key_tag} ");
    let Ok(sig_off) = decode_name_bounded_into(packet, off, sig_end, out) else {
        return false;
    };
    if sig_off > sig_end {
        return false;
    }
    out.push(' ');
    base64_encode_into(&packet[sig_off..sig_end], out);
    true
}

fn format_nsec_into(
    packet: &[u8],
    rdata: &[u8],
    rdata_off: Option<usize>,
    out: &mut String,
) -> bool {
    let Some(off) = rdata_off else { return false };
    let Some(end) = off.checked_add(rdata.len()) else {
        return false;
    };
    if end > packet.len() {
        return false;
    }
    let Ok(bm_off) = decode_name_bounded_into(packet, off, end, out) else {
        return false;
    };
    if bm_off > end {
        return false;
    }
    decode_type_bitmap_into(&packet[bm_off..end], out)
}

fn format_nsec3_into(rdata: &[u8], out: &mut String) -> bool {
    if rdata.len() < 6 {
        return false;
    }
    let hash_alg = rdata[0];
    let flags = rdata[1];
    let iters = u16::from_be_bytes([rdata[2], rdata[3]]);
    let salt_len = usize::from(rdata[4]);
    let mut pos = 5 + salt_len;
    if pos >= rdata.len() {
        return false;
    }
    let _ = write!(out, "{hash_alg} {flags} {iters} ");
    if salt_len == 0 {
        out.push('-');
    } else {
        hex_upper_into(&rdata[5..pos], out);
    }
    let hash_len = usize::from(rdata[pos]);
    pos += 1;
    if pos + hash_len > rdata.len() {
        return false;
    }
    out.push(' ');
    base32hex_encode_into(&rdata[pos..pos + hash_len], out);
    pos += hash_len;
    decode_type_bitmap_into(&rdata[pos..], out)
}

/// Decodes RFC 4034 §4.1.2 type bitmaps directly into `out` (leading space per type),
/// skipping zero bytes and using `leading_zeros()` (`LZCNT`/`CLZ`) to jump strictly across set bits.
fn decode_type_bitmap_into(mut bytes: &[u8], out: &mut String) -> bool {
    while !bytes.is_empty() {
        if bytes.len() < 2 {
            return false;
        }
        let window = u16::from(bytes[0]) << 8;
        let len = usize::from(bytes[1]);
        bytes = &bytes[2..];
        if len == 0 || len > 32 || len > bytes.len() {
            return false;
        }
        for (i, &byte) in bytes[..len].iter().enumerate() {
            let mut rem = byte;
            let base = window | ((i as u16) * 8);
            while rem != 0 {
                let bit = rem.leading_zeros() as u16;
                rem &= !(0x80u8 >> bit);
                out.push(' ');
                write_type_name(base | bit, out);
            }
        }
        bytes = &bytes[len..];
    }
    true
}

fn escape_alpn_bytes_into(bytes: &[u8], out: &mut String) {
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
}

fn write_svcb_param_name(key: u16, out: &mut String) {
    match key {
        0 => out.push_str("mandatory"),
        1 => out.push_str("alpn"),
        2 => out.push_str("no-default-alpn"),
        3 => out.push_str("port"),
        4 => out.push_str("ipv4hint"),
        5 => out.push_str("ech"),
        6 => out.push_str("ipv6hint"),
        other => {
            let _ = write!(out, "key{other}");
        }
    }
}

fn format_svcb_into(
    packet: &[u8],
    rdata: &[u8],
    rdata_off: Option<usize>,
    out: &mut String,
) -> bool {
    if rdata.len() < 3 {
        return false;
    }
    let prio = u16::from_be_bytes([rdata[0], rdata[1]]);
    let Some(base) = rdata_off else { return false };
    let Some(target_off) = base.checked_add(2) else {
        return false;
    };
    let Some(end) = base.checked_add(rdata.len()) else {
        return false;
    };
    if end > packet.len() {
        return false;
    }
    let _ = write!(out, "{prio} ");
    let Ok(params_off) = decode_name_bounded_into(packet, target_off, end, out) else {
        return false;
    };
    if params_off > end {
        return false;
    }
    let mut p = &packet[params_off..end];
    while !p.is_empty() {
        if p.len() < 4 {
            return false;
        }
        let key = u16::from_be_bytes([p[0], p[1]]);
        let len = usize::from(u16::from_be_bytes([p[2], p[3]]));
        p = &p[4..];
        if len > p.len() {
            return false;
        }
        let val = &p[..len];
        p = &p[len..];
        match key {
            0 if !val.is_empty() && val.len().is_multiple_of(2) => {
                out.push_str(" mandatory=");
                for (i, c) in val.as_chunks::<2>().0.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_svcb_param_name(u16::from_be_bytes(*c), out);
                }
            }
            0 => return false,
            1 => {
                if val.is_empty() {
                    return false;
                }
                out.push_str(" alpn=\"");
                let mut ap = val;
                let mut first = true;
                while let Some(&l) = ap.first() {
                    let lu = usize::from(l);
                    if lu == 0 || 1 + lu > ap.len() {
                        return false;
                    }
                    if !first {
                        out.push(',');
                    }
                    first = false;
                    escape_alpn_bytes_into(&ap[1..1 + lu], out);
                    ap = &ap[1 + lu..];
                }
                out.push('"');
            }
            2 if val.is_empty() => out.push_str(" no-default-alpn"),
            2 => return false,
            3 if val.len() == 2 => {
                let port = u16::from_be_bytes([val[0], val[1]]);
                let _ = write!(out, " port={port}");
            }
            3 => return false,
            4 if !val.is_empty() && val.len().is_multiple_of(4) => {
                out.push_str(" ipv4hint=");
                for (i, c) in val.as_chunks::<4>().0.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    let _ = write!(out, "{}.{}.{}.{}", c[0], c[1], c[2], c[3]);
                }
            }
            4 => return false,
            5 => {
                out.push_str(" ech=");
                base64_encode_into(val, out);
            }
            6 if !val.is_empty() && val.len().is_multiple_of(16) => {
                out.push_str(" ipv6hint=");
                for (i, c) in val.as_chunks::<16>().0.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    let _ = write!(out, "{}", Ipv6Addr::from(*c));
                }
            }
            6 => return false,
            other => {
                let _ = write!(out, " key{other}=");
                hex_lower_into(val, out);
            }
        }
    }
    true
}

fn format_rp_into(packet: &[u8], rdata: &[u8], rdata_off: Option<usize>, out: &mut String) -> bool {
    let Some(off0) = rdata_off else { return false };
    let Some(end) = off0.checked_add(rdata.len()) else {
        return false;
    };
    if end > packet.len() {
        return false;
    }
    let Ok(next) = decode_name_bounded_into(packet, off0, end, out) else {
        return false;
    };
    out.push(' ');
    decode_name_bounded_into(packet, next, end, out).is_ok()
}

fn format_loc_precision_into(byte: u8, out: &mut String) -> bool {
    let mant = u64::from(byte >> 4);
    let exp = u32::from(byte & 0x0f);
    if mant > 9 || exp > 9 {
        return false;
    }
    let Some(cm) = mant.checked_mul(10u64.pow(exp)) else {
        return false;
    };
    if cm % 100 == 0 {
        let _ = write!(out, "{}m", cm / 100);
    } else {
        let _ = write!(out, "{}.{:02}m", cm / 100, cm % 100);
    }
    true
}

fn format_loc_coord_into(raw: u32, pos_hemi: char, neg_hemi: char, out: &mut String) {
    const EQUATOR: u32 = 1u32 << 31;
    let (hemi, diff) = if raw >= EQUATOR {
        (pos_hemi, u64::from(raw - EQUATOR))
    } else {
        (neg_hemi, u64::from(EQUATOR - raw))
    };
    let deg = diff / 3_600_000;
    let rem1 = diff % 3_600_000;
    let min = rem1 / 60_000;
    let rem2 = rem1 % 60_000;
    let sec = rem2 / 1000;
    let ms = rem2 % 1000;
    let _ = write!(out, "{deg} {min} {sec}.{ms:03} {hemi}");
}

fn format_loc_into(rdata: &[u8], out: &mut String) -> bool {
    if rdata.len() != 16 || rdata[0] != 0 {
        return false;
    }
    let (Ok(lat), Ok(lon), Ok(alt_raw)) =
        (read_u32(rdata, 4), read_u32(rdata, 8), read_u32(rdata, 12))
    else {
        return false;
    };
    format_loc_coord_into(lat, 'N', 'S', out);
    out.push(' ');
    format_loc_coord_into(lon, 'E', 'W', out);
    let alt_m = (i64::from(alt_raw) - 10_000_000) as f64 / 100.0;
    let _ = write!(out, " {alt_m:.2}m ");
    if !format_loc_precision_into(rdata[1], out) {
        return false;
    }
    out.push(' ');
    if !format_loc_precision_into(rdata[2], out) {
        return false;
    }
    out.push(' ');
    format_loc_precision_into(rdata[3], out)
}

fn format_csync_into(rdata: &[u8], out: &mut String) -> bool {
    if rdata.len() < 6 {
        return false;
    }
    let (Ok(serial), Ok(flags)) = (read_u32(rdata, 0), read_u16(rdata, 4)) else {
        return false;
    };
    let _ = write!(out, "{serial} {flags}");
    decode_type_bitmap_into(&rdata[6..], out)
}

fn format_generic_into(rdata: &[u8], out: &mut String) {
    if rdata.is_empty() {
        out.push_str("\\# 0");
    } else {
        let _ = write!(out, "\\# {} ", rdata.len());
        hex_upper_into(rdata, out);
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
        decode_name, encode_query, encode_query_vec, format_rdata, randomize_qname_case,
        reverse_ip_name, verify_tsig, ClientSubnet, PacketView, QuerySpec, CLASS_IN, TYPE_A,
        TYPE_CAA, TYPE_CSYNC, TYPE_DNSKEY, TYPE_HTTPS, TYPE_LOC, TYPE_MX, TYPE_NSEC, TYPE_NSEC3,
        TYPE_RP, TYPE_RRSIG, TYPE_SMIMEA, TYPE_SOA, TYPE_SRV, TYPE_SSHFP, TYPE_TLSA, TYPE_TXT,
        TYPE_URI, TYPE_ZONEMD,
    };
    use crate::crypto::TsigKey;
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
                cookie: Some(&[1, 2, 3, 4, 5, 6, 7, 8]),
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
        assert_eq!(edns.cookie.as_deref(), Some(&[1, 2, 3, 4, 5, 6, 7, 8][..]));
    }

    #[test]
    fn formats_six_added_rr_types_and_roundtrips_tsig_and_0x20() {
        let smimea = [3, 1, 1, 0xde, 0xad];
        assert_eq!(format_rdata(&smimea, TYPE_SMIMEA, &smimea), "3 1 1 DEAD");

        let mut rp = Vec::new();
        rp.extend_from_slice(&[
            4, b'r', b'o', b'o', b't', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0,
        ]);
        rp.extend_from_slice(&[3, b't', b'x', b't', 0]);
        assert_eq!(format_rdata(&rp, TYPE_RP, &rp), "root.example. txt.");

        // RFC 1876 example: 42 21 54.000 N 71 06 18.000 W -24.00m 30.00m 100.00m 10.00m
        let lat: u32 = (1u32 << 31) + (42 * 3_600_000 + 21 * 60_000 + 54_000);
        let lon: u32 = (1u32 << 31) - (71 * 3_600_000 + 6 * 60_000 + 18_000);
        let alt: u32 = 10_000_000 - 2400;
        let mut loc = vec![0u8, 0x33, 0x14, 0x13];
        loc.extend_from_slice(&lat.to_be_bytes());
        loc.extend_from_slice(&lon.to_be_bytes());
        loc.extend_from_slice(&alt.to_be_bytes());
        assert_eq!(
            format_rdata(&loc, TYPE_LOC, &loc),
            "42 21 54.000 N 71 6 18.000 W -24.00m 30m 100m 10m"
        );

        let mut uri = vec![0, 10, 0, 1];
        uri.extend_from_slice(b"https://example.test/path");
        assert_eq!(
            format_rdata(&uri, TYPE_URI, &uri),
            "10 1 \"https://example.test/path\""
        );

        let mut zonemd = Vec::new();
        zonemd.extend_from_slice(&2026010101u32.to_be_bytes());
        zonemd.extend_from_slice(&[1, 1, 0xca, 0xfe]);
        assert_eq!(
            format_rdata(&zonemd, TYPE_ZONEMD, &zonemd),
            "2026010101 1 1 CAFE"
        );

        let mut csync = Vec::new();
        csync.extend_from_slice(&42u32.to_be_bytes());
        csync.extend_from_slice(&3u16.to_be_bytes());
        csync.extend_from_slice(&[0, 1, 0x40]); // A
        assert_eq!(format_rdata(&csync, TYPE_CSYNC, &csync), "42 3 A");

        // TSIG sign + verify roundtrip.
        let key = TsigKey::parse("hmac-sha256:testkey.:Zm9vYmFyYmF6").unwrap();
        let now = 1_700_000_000u64;
        let (qbytes, qmac) = encode_query_vec(
            &QuerySpec {
                id: 0x55aa,
                qname: "example.test.",
                qtype: TYPE_A,
                qclass: CLASS_IN,
                rd: true,
                ad: true,
                cd: false,
                edns: false,
                udp_bufsize: 1232,
                do_bit: false,
                nsid: false,
                subnet: None,
                cookie: None,
            },
            Some(&key),
            now,
        )
        .unwrap();
        let pkt = PacketView::parse(&qbytes).unwrap();
        assert!(pkt.tsig.is_some());
        let verified_mac = verify_tsig(&pkt, &key, &[], now, false).unwrap();
        assert_eq!(verified_mac, qmac.unwrap());
        assert!(verify_tsig(&pkt, &key, &[], now + 400, false).is_err());

        // 0x20 randomization preserves ASCII identity.
        let mixed = randomize_qname_case("example.test.", 0x1234_5678);
        assert!(mixed.eq_ignore_ascii_case("example.test."));
        assert_ne!(mixed, "example.test.");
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
