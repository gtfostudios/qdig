//! Zero-dependency encoders for DNSSEC, NSEC3, SVCB/HTTPS, and UTC timestamps.

use std::fmt::Write as _;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::error::QdigError;

const B64_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B32HEX_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHIJKLMNOPQRSTUV";
const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";
const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

/// Encodes bytes as standard RFC 4648 Base64 with `=` padding.
#[must_use]
pub fn base64_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_ALPHABET[((triple >> 18) & 0x3f) as usize] as char);
        out.push(B64_ALPHABET[((triple >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            B64_ALPHABET[((triple >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            B64_ALPHABET[(triple & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

/// Encodes bytes using RFC 4648 §7 Base32hex alphabet (`0-9A-V`) with no padding (for NSEC3).
#[must_use]
pub fn base32hex_encode(input: &[u8]) -> String {
    if input.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity((input.len() * 8).div_ceil(5));
    let mut acc: u64 = 0;
    let mut bits: u32 = 0;
    for &b in input {
        acc = (acc << 8) | u64::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(B32HEX_ALPHABET[((acc >> bits) & 0x1f) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(B32HEX_ALPHABET[((acc << (5 - bits)) & 0x1f) as usize] as char);
    }
    out
}

/// Encodes bytes as uppercase hexadecimal.
#[must_use]
pub fn hex_upper(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len() * 2);
    for &b in input {
        out.push(HEX_UPPER[(b >> 4) as usize] as char);
        out.push(HEX_UPPER[(b & 0x0f) as usize] as char);
    }
    out
}

/// Encodes bytes as lowercase hexadecimal.
#[must_use]
pub fn hex_lower(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len() * 2);
    for &b in input {
        out.push(HEX_LOWER[(b >> 4) as usize] as char);
        out.push(HEX_LOWER[(b & 0x0f) as usize] as char);
    }
    out
}

/// Converts Unix timestamp seconds into `(year, month, day, hour, min, sec, weekday)` UTC.
/// Uses Howard Hinnant's civil-from-days algorithm (0 = Thursday 1970-01-01).
#[must_use]
pub fn civil_from_unix(secs: u64) -> (i64, u32, u32, u32, u32, u32, u32) {
    let days = (secs / 86_400) as i64;
    let sod = (secs % 86_400) as u32;
    let hour = sod / 3600;
    let min = (sod % 3600) / 60;
    let sec = sod % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let year = if m <= 2 { y + 1 } else { y };
    let wday = ((days + 4).rem_euclid(7)) as u32; // 0 = Sun
    (year, m, d, hour, min, sec, wday)
}

/// Formats a DNSSEC 32-bit UTC epoch timestamp as `YYYYMMDDHHMMSS`.
#[must_use]
pub fn format_dnssec_timestamp(ts: u32) -> String {
    let (y, m, d, hh, mm, ss, _) = civil_from_unix(u64::from(ts));
    format!("{y:04}{m:02}{d:02}{hh:02}{mm:02}{ss:02}")
}

/// Formats current UTC time in BIND9 `dig`'s `WHEN` format.
#[must_use]
pub fn format_when_now() -> String {
    const WDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let (y, m, d, hh, mm, ss, wday) = civil_from_unix(secs);
    let mut s = String::with_capacity(32);
    let _ = write!(
        s,
        "{} {} {:02} {:02}:{:02}:{:02} UTC {}",
        WDAYS[wday as usize],
        MONTHS[(m - 1) as usize],
        d,
        hh,
        mm,
        ss,
        y
    );
    s
}

/// Formats a TTL in human units (`+ttlunits`), e.g. `1d2h3m4s`.
#[must_use]
pub fn format_ttl_units(mut ttl: u32) -> String {
    if ttl == 0 {
        return "0s".to_string();
    }
    let mut out = String::new();
    for (unit, secs) in [
        ('w', 604_800),
        ('d', 86_400),
        ('h', 3_600),
        ('m', 60),
        ('s', 1),
    ] {
        if ttl >= secs {
            let v = ttl / secs;
            ttl %= secs;
            let _ = write!(out, "{v}{unit}");
        }
    }
    out
}

/// Decodes standard RFC 4648 Base64 (ignoring ASCII whitespace).
///
/// # Errors
/// Returns [`QdigError::Usage`] on invalid Base64 characters or length.
pub fn base64_decode(input: &str) -> Result<Vec<u8>, QdigError> {
    let clean: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if clean.is_empty() {
        return Ok(Vec::new());
    }
    if !clean.len().is_multiple_of(4) {
        return Err(QdigError::Usage(
            "base64 length must be a multiple of 4".into(),
        ));
    }
    let mut out = Vec::with_capacity((clean.len() / 4) * 3);
    for (ci, chunk) in clean.as_chunks::<4>().0.iter().enumerate() {
        let is_last = (ci + 1) * 4 == clean.len();
        let pad_count = usize::from(chunk[2] == b'=') + usize::from(chunk[3] == b'=');
        if pad_count > 0 && !is_last {
            return Err(QdigError::Usage("unexpected '=' padding in base64".into()));
        }
        if chunk[2] == b'=' && chunk[3] != b'=' {
            return Err(QdigError::Usage("invalid '=' padding in base64".into()));
        }
        let v0 = b64_val(chunk[0])?;
        let v1 = b64_val(chunk[1])?;
        let v2 = if chunk[2] == b'=' {
            0
        } else {
            b64_val(chunk[2])?
        };
        let v3 = if chunk[3] == b'=' {
            0
        } else {
            b64_val(chunk[3])?
        };
        let triple =
            (u32::from(v0) << 18) | (u32::from(v1) << 12) | (u32::from(v2) << 6) | u32::from(v3);
        out.push(((triple >> 16) & 0xff) as u8);
        if chunk[2] != b'=' {
            out.push(((triple >> 8) & 0xff) as u8);
        }
        if chunk[3] != b'=' {
            out.push((triple & 0xff) as u8);
        }
    }
    Ok(out)
}

fn b64_val(b: u8) -> Result<u8, QdigError> {
    match b {
        b'A'..=b'Z' => Ok(b - b'A'),
        b'a'..=b'z' => Ok(b - b'a' + 26),
        b'0'..=b'9' => Ok(b - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err(QdigError::Usage(format!(
            "invalid base64 character '{}'",
            b as char
        ))),
    }
}

/// Decodes a hexadecimal string (case-insensitive) into raw bytes.
///
/// # Errors
/// Returns [`QdigError::Usage`] on odd length or non-hex digits.
pub fn hex_decode(input: &str) -> Result<Vec<u8>, QdigError> {
    let bytes = input.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return Err(QdigError::Usage("hex string must have even length".into()));
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, QdigError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(QdigError::Usage(format!(
            "invalid hex character '{}'",
            b as char
        ))),
    }
}

/// Escapes a string for JSON emission.
#[must_use]
pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{
        base32hex_encode, base64_decode, base64_encode, format_dnssec_timestamp, format_ttl_units,
        hex_decode, hex_upper,
    };

    #[test]
    fn encoders_match_rfc4648_vectors() {
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
        assert_eq!(base64_decode("Zm9vYmFy").unwrap(), b"foobar");
        assert_eq!(base64_decode("Zg==").unwrap(), b"f");
        assert_eq!(base64_decode("Zm8=").unwrap(), b"fo");
        assert_eq!(base64_decode("").unwrap(), b"");
        assert!(base64_decode("abc").is_err());
        assert!(base64_decode("ab=d").is_err());
        assert_eq!(hex_decode("deAD0f").unwrap(), vec![0xde, 0xad, 0x0f]);
        assert!(hex_decode("abc").is_err());
        assert_eq!(base32hex_encode(b""), "");
        assert_eq!(base32hex_encode(b"f"), "CO");
        assert_eq!(base32hex_encode(b"fo"), "CPNG");
        assert_eq!(base32hex_encode(b"foo"), "CPNMU");
        assert_eq!(base32hex_encode(b"foob"), "CPNMUOG");
        assert_eq!(base32hex_encode(b"fooba"), "CPNMUOJ1");
        assert_eq!(base32hex_encode(b"foobar"), "CPNMUOJ1E8");
        assert_eq!(hex_upper(&[0xde, 0xad, 0x0f]), "DEAD0F");
    }

    #[test]
    fn timestamps_and_ttl_units() {
        assert_eq!(format_dnssec_timestamp(0), "19700101000000");
        assert_eq!(format_dnssec_timestamp(1_700_000_000), "20231114221320");
        assert_eq!(format_ttl_units(0), "0s");
        assert_eq!(format_ttl_units(90_061), "1d1h1m1s");
        assert_eq!(format_ttl_units(604_800), "1w");
    }
}
