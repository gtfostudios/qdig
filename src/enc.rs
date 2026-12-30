//! Zero-dependency encoders for DNSSEC, NSEC3, SVCB/HTTPS, and UTC timestamps.

use std::fmt::Write as _;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::error::QdigError;

#[cfg(not(feature = "simd"))]
const B64_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64URL_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const B32HEX_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHIJKLMNOPQRSTUV";
#[cfg(not(feature = "simd"))]
const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";
#[cfg(not(feature = "simd"))]
const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

/// Branchless 256-entry RFC 4648 Base64 decode LUT (`0xFF` = invalid).
const B64_DEC_LUT: [u8; 256] = {
    let mut t = [0xffu8; 256];
    let mut i = 0usize;
    while i < 26 {
        t[(b'A' as usize) + i] = i as u8;
        t[(b'a' as usize) + i] = (i + 26) as u8;
        i += 1;
    }
    let mut d = 0usize;
    while d < 10 {
        t[(b'0' as usize) + d] = (d + 52) as u8;
        d += 1;
    }
    t[b'+' as usize] = 62;
    t[b'/' as usize] = 63;
    t
};

/// Branchless 256-entry hex nibble decode LUT (`0xFF` = invalid).
const HEX_DEC_LUT: [u8; 256] = {
    let mut t = [0xffu8; 256];
    let mut d = 0usize;
    while d < 10 {
        t[(b'0' as usize) + d] = d as u8;
        d += 1;
    }
    let mut h = 0usize;
    while h < 6 {
        t[(b'a' as usize) + h] = (h + 10) as u8;
        t[(b'A' as usize) + h] = (h + 10) as u8;
        h += 1;
    }
    t
};

/// Appends RFC 4648 Base64 with `=` padding directly into `out` via stack chunks
/// (dispatches to runtime SIMD under `--features simd` while keeping `qdig` `#![forbid(unsafe_code)]`).
pub fn base64_encode_into(input: &[u8], out: &mut String) {
    if input.is_empty() {
        return;
    }
    out.reserve(input.len().div_ceil(3) * 4);
    #[cfg(feature = "simd")]
    {
        // 384 raw bytes -> 512 Base64 bytes per stack chunk (keeps AVX2/NEON loops saturated).
        let mut buf = [0u8; 512];
        for chunk in input.chunks(384) {
            let n = qdig_simd::base64_encode_bytes(chunk, &mut buf);
            if let Ok(s) = std::str::from_utf8(&buf[..n]) {
                out.push_str(s);
            }
        }
    }
    #[cfg(not(feature = "simd"))]
    {
        // 192 raw bytes -> 256 Base64 ASCII bytes per stack chunk.
        let mut buf = [0u8; 256];
        let (full_chunks, rem) = input.as_chunks::<3>();
        let mut pos = 0usize;
        for &[b0, b1, b2] in full_chunks {
            let triple = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
            buf[pos] = B64_ALPHABET[((triple >> 18) & 0x3f) as usize];
            buf[pos + 1] = B64_ALPHABET[((triple >> 12) & 0x3f) as usize];
            buf[pos + 2] = B64_ALPHABET[((triple >> 6) & 0x3f) as usize];
            buf[pos + 3] = B64_ALPHABET[(triple & 0x3f) as usize];
            pos += 4;
            if pos == buf.len() {
                if let Ok(s) = std::str::from_utf8(&buf) {
                    out.push_str(s);
                }
                pos = 0;
            }
        }
        if !rem.is_empty() {
            if pos + 4 > buf.len() {
                if let Ok(s) = std::str::from_utf8(&buf[..pos]) {
                    out.push_str(s);
                }
                pos = 0;
            }
            let b0 = u32::from(rem[0]);
            let b1 = if rem.len() > 1 { u32::from(rem[1]) } else { 0 };
            let triple = (b0 << 16) | (b1 << 8);
            buf[pos] = B64_ALPHABET[((triple >> 18) & 0x3f) as usize];
            buf[pos + 1] = B64_ALPHABET[((triple >> 12) & 0x3f) as usize];
            buf[pos + 2] = if rem.len() > 1 {
                B64_ALPHABET[((triple >> 6) & 0x3f) as usize]
            } else {
                b'='
            };
            buf[pos + 3] = b'=';
            pos += 4;
        }
        if pos > 0 {
            if let Ok(s) = std::str::from_utf8(&buf[..pos]) {
                out.push_str(s);
            }
        }
    }
}

/// Encodes bytes as standard RFC 4648 Base64 with `=` padding.
#[must_use]
pub fn base64_encode(input: &[u8]) -> String {
    #[cfg(feature = "simd")]
    {
        if input.is_empty() {
            return String::new();
        }
        let mut bytes = vec![0u8; input.len().div_ceil(3) * 4];
        let n = qdig_simd::base64_encode_bytes(input, &mut bytes);
        bytes.truncate(n);
        String::from_utf8(bytes).unwrap_or_default()
    }
    #[cfg(not(feature = "simd"))]
    {
        let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
        base64_encode_into(input, &mut out);
        out
    }
}

/// Appends RFC 4648 §5 Base64url without `=` padding directly into `out` (used by DoH GET, RFC 8484 §4.1).
pub fn base64url_encode_nopad_into(input: &[u8], out: &mut String) {
    if input.is_empty() {
        return;
    }
    out.reserve((input.len() * 4).div_ceil(3));
    let mut buf = [0u8; 256];
    let (full_chunks, rem) = input.as_chunks::<3>();
    let mut pos = 0usize;
    for &[b0, b1, b2] in full_chunks {
        let triple = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        buf[pos] = B64URL_ALPHABET[((triple >> 18) & 0x3f) as usize];
        buf[pos + 1] = B64URL_ALPHABET[((triple >> 12) & 0x3f) as usize];
        buf[pos + 2] = B64URL_ALPHABET[((triple >> 6) & 0x3f) as usize];
        buf[pos + 3] = B64URL_ALPHABET[(triple & 0x3f) as usize];
        pos += 4;
        if pos == buf.len() {
            if let Ok(s) = std::str::from_utf8(&buf) {
                out.push_str(s);
            }
            pos = 0;
        }
    }
    if !rem.is_empty() {
        if pos + 3 > buf.len() {
            if let Ok(s) = std::str::from_utf8(&buf[..pos]) {
                out.push_str(s);
            }
            pos = 0;
        }
        let b0 = u32::from(rem[0]);
        let b1 = if rem.len() > 1 { u32::from(rem[1]) } else { 0 };
        let triple = (b0 << 16) | (b1 << 8);
        buf[pos] = B64URL_ALPHABET[((triple >> 18) & 0x3f) as usize];
        buf[pos + 1] = B64URL_ALPHABET[((triple >> 12) & 0x3f) as usize];
        pos += 2;
        if rem.len() > 1 {
            buf[pos] = B64URL_ALPHABET[((triple >> 6) & 0x3f) as usize];
            pos += 1;
        }
    }
    if pos > 0 {
        if let Ok(s) = std::str::from_utf8(&buf[..pos]) {
            out.push_str(s);
        }
    }
}

/// Encodes bytes as RFC 4648 §5 Base64url without `=` padding.
#[must_use]
pub fn base64url_encode_nopad(input: &[u8]) -> String {
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
    base64url_encode_nopad_into(input, &mut out);
    out
}

/// Appends RFC 4648 §7 Base32hex (`0-9A-V`, no padding) directly into `out`.
pub fn base32hex_encode_into(input: &[u8], out: &mut String) {
    if input.is_empty() {
        return;
    }
    out.reserve((input.len() * 8).div_ceil(5));
    let mut buf = [0u8; 128];
    let mut pos = 0usize;
    let mut acc: u64 = 0;
    let mut bits: u32 = 0;
    for &b in input {
        acc = (acc << 8) | u64::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            buf[pos] = B32HEX_ALPHABET[((acc >> bits) & 0x1f) as usize];
            pos += 1;
            if pos == buf.len() {
                if let Ok(s) = std::str::from_utf8(&buf) {
                    out.push_str(s);
                }
                pos = 0;
            }
        }
    }
    if bits > 0 {
        buf[pos] = B32HEX_ALPHABET[((acc << (5 - bits)) & 0x1f) as usize];
        pos += 1;
    }
    if pos > 0 {
        if let Ok(s) = std::str::from_utf8(&buf[..pos]) {
            out.push_str(s);
        }
    }
}

/// Encodes bytes using RFC 4648 §7 Base32hex alphabet (`0-9A-V`) with no padding (for NSEC3).
#[must_use]
pub fn base32hex_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity((input.len() * 8).div_ceil(5));
    base32hex_encode_into(input, &mut out);
    out
}

#[cfg(not(feature = "simd"))]
#[inline]
fn hex_encode_into(input: &[u8], lut: &[u8; 16], out: &mut String) {
    if input.is_empty() {
        return;
    }
    out.reserve(input.len() * 2);
    let mut buf = [0u8; 256];
    let mut pos = 0usize;
    for &b in input {
        buf[pos] = lut[(b >> 4) as usize];
        buf[pos + 1] = lut[(b & 0x0f) as usize];
        pos += 2;
        if pos == buf.len() {
            if let Ok(s) = std::str::from_utf8(&buf) {
                out.push_str(s);
            }
            pos = 0;
        }
    }
    if pos > 0 {
        if let Ok(s) = std::str::from_utf8(&buf[..pos]) {
            out.push_str(s);
        }
    }
}

/// Appends uppercase hexadecimal directly into `out`.
pub fn hex_upper_into(input: &[u8], out: &mut String) {
    #[cfg(feature = "simd")]
    {
        if input.is_empty() {
            return;
        }
        out.reserve(input.len() * 2);
        let mut buf = [0u8; 512];
        for chunk in input.chunks(256) {
            let dst = &mut buf[..chunk.len() * 2];
            qdig_simd::hex_encode_upper(chunk, dst);
            if let Ok(s) = std::str::from_utf8(dst) {
                out.push_str(s);
            }
        }
    }
    #[cfg(not(feature = "simd"))]
    hex_encode_into(input, HEX_UPPER, out);
}

/// Appends lowercase hexadecimal directly into `out`.
pub fn hex_lower_into(input: &[u8], out: &mut String) {
    #[cfg(feature = "simd")]
    {
        if input.is_empty() {
            return;
        }
        out.reserve(input.len() * 2);
        let mut buf = [0u8; 512];
        for chunk in input.chunks(256) {
            let dst = &mut buf[..chunk.len() * 2];
            qdig_simd::hex_encode_lower(chunk, dst);
            if let Ok(s) = std::str::from_utf8(dst) {
                out.push_str(s);
            }
        }
    }
    #[cfg(not(feature = "simd"))]
    hex_encode_into(input, HEX_LOWER, out);
}

/// Encodes bytes as uppercase hexadecimal.
#[must_use]
pub fn hex_upper(input: &[u8]) -> String {
    #[cfg(feature = "simd")]
    {
        if input.is_empty() {
            return String::new();
        }
        let mut bytes = vec![0u8; input.len() * 2];
        qdig_simd::hex_encode_upper(input, &mut bytes);
        String::from_utf8(bytes).unwrap_or_default()
    }
    #[cfg(not(feature = "simd"))]
    {
        let mut out = String::with_capacity(input.len() * 2);
        hex_upper_into(input, &mut out);
        out
    }
}

/// Encodes bytes as lowercase hexadecimal.
#[must_use]
pub fn hex_lower(input: &[u8]) -> String {
    #[cfg(feature = "simd")]
    {
        if input.is_empty() {
            return String::new();
        }
        let mut bytes = vec![0u8; input.len() * 2];
        qdig_simd::hex_encode_lower(input, &mut bytes);
        String::from_utf8(bytes).unwrap_or_default()
    }
    #[cfg(not(feature = "simd"))]
    {
        let mut out = String::with_capacity(input.len() * 2);
        hex_lower_into(input, &mut out);
        out
    }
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

/// Appends a DNSSEC 32-bit UTC epoch timestamp (`YYYYMMDDHHMMSS`) directly into `out`.
pub fn format_dnssec_timestamp_into(ts: u32, out: &mut String) {
    let (y, m, d, hh, mm, ss, _) = civil_from_unix(u64::from(ts));
    let _ = write!(out, "{y:04}{m:02}{d:02}{hh:02}{mm:02}{ss:02}");
}

/// Formats a DNSSEC 32-bit UTC epoch timestamp as `YYYYMMDDHHMMSS`.
#[must_use]
pub fn format_dnssec_timestamp(ts: u32) -> String {
    let mut s = String::with_capacity(14);
    format_dnssec_timestamp_into(ts, &mut s);
    s
}

/// Appends current UTC time in classic DNS `WHEN` footer format directly into `out`.
pub fn format_when_now_into(out: &mut String) {
    const WDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let (y, m, d, hh, mm, ss, wday) = civil_from_unix(secs);
    let _ = write!(
        out,
        "{} {} {:02} {:02}:{:02}:{:02} UTC {}",
        WDAYS[wday as usize],
        MONTHS[(m - 1) as usize],
        d,
        hh,
        mm,
        ss,
        y
    );
}

/// Formats current UTC time in classic DNS `WHEN` footer format.
#[must_use]
pub fn format_when_now() -> String {
    let mut s = String::with_capacity(32);
    format_when_now_into(&mut s);
    s
}

/// Appends a TTL in human units (`+ttlunits`, e.g. `1d2h3m4s`) directly into `out`.
pub fn format_ttl_units_into(mut ttl: u32, out: &mut String) {
    if ttl == 0 {
        out.push_str("0s");
        return;
    }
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
}

/// Formats a TTL in human units (`+ttlunits`), e.g. `1d2h3m4s`.
#[must_use]
pub fn format_ttl_units(ttl: u32) -> String {
    let mut out = String::with_capacity(16);
    format_ttl_units_into(ttl, &mut out);
    out
}

/// Decodes standard RFC 4648 Base64 (ignoring ASCII whitespace).
///
/// # Errors
/// Returns [`QdigError::Usage`] on invalid Base64 characters or length.
pub fn base64_decode(input: &str) -> Result<Vec<u8>, QdigError> {
    // Fast path: avoid intermediate Vec copy when input has no ASCII whitespace.
    let raw_bytes = input.as_bytes();
    let owned_clean: Vec<u8>;
    let clean: &[u8] = if raw_bytes.iter().any(u8::is_ascii_whitespace) {
        owned_clean = raw_bytes
            .iter()
            .copied()
            .filter(|b| !b.is_ascii_whitespace())
            .collect();
        &owned_clean
    } else {
        raw_bytes
    };
    if clean.is_empty() {
        return Ok(Vec::new());
    }
    if !clean.len().is_multiple_of(4) {
        return Err(QdigError::Usage(
            "base64 length must be a multiple of 4".into(),
        ));
    }
    let chunks = clean.as_chunks::<4>().0;
    let last_idx = chunks.len() - 1;
    let mut out = Vec::with_capacity(chunks.len() * 3);

    // Interior quads cannot contain '=' padding; decode branchlessly via LUT.
    for &[c0, c1, c2, c3] in &chunks[..last_idx] {
        let v0 = B64_DEC_LUT[c0 as usize];
        let v1 = B64_DEC_LUT[c1 as usize];
        let v2 = B64_DEC_LUT[c2 as usize];
        let v3 = B64_DEC_LUT[c3 as usize];
        if (v0 | v1 | v2 | v3) == 0xff {
            if c2 == b'=' || c3 == b'=' {
                return Err(QdigError::Usage("unexpected '=' padding in base64".into()));
            }
            return Err(QdigError::Usage("invalid base64 character".into()));
        }
        let triple =
            (u32::from(v0) << 18) | (u32::from(v1) << 12) | (u32::from(v2) << 6) | u32::from(v3);
        out.extend_from_slice(&[
            ((triple >> 16) & 0xff) as u8,
            ((triple >> 8) & 0xff) as u8,
            (triple & 0xff) as u8,
        ]);
    }

    // Final quad handles optional `=` or `==` padding.
    let [c0, c1, c2, c3] = chunks[last_idx];
    if c2 == b'=' && c3 != b'=' {
        return Err(QdigError::Usage("invalid '=' padding in base64".into()));
    }
    let v0 = b64_val(c0)?;
    let v1 = b64_val(c1)?;
    let v2 = if c2 == b'=' { 0 } else { b64_val(c2)? };
    let v3 = if c3 == b'=' { 0 } else { b64_val(c3)? };
    let triple =
        (u32::from(v0) << 18) | (u32::from(v1) << 12) | (u32::from(v2) << 6) | u32::from(v3);
    out.push(((triple >> 16) & 0xff) as u8);
    if c2 != b'=' {
        out.push(((triple >> 8) & 0xff) as u8);
    }
    if c3 != b'=' {
        out.push((triple & 0xff) as u8);
    }
    Ok(out)
}

#[inline]
fn b64_val(b: u8) -> Result<u8, QdigError> {
    let v = B64_DEC_LUT[b as usize];
    if v == 0xff {
        Err(QdigError::Usage(format!(
            "invalid base64 character '{}'",
            b as char
        )))
    } else {
        Ok(v)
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
    for &[h, l] in bytes.as_chunks::<2>().0 {
        let hi = HEX_DEC_LUT[h as usize];
        let lo = HEX_DEC_LUT[l as usize];
        if (hi | lo) == 0xff {
            let bad = if hi == 0xff { h } else { l };
            return Err(QdigError::Usage(format!(
                "invalid hex character '{}'",
                bad as char
            )));
        }
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

/// Finds the first byte index in `bytes[start..]` needing JSON escaping (`< 0x20`, `"` or `\`)
/// using 64-bit SWAR (checks 8 bytes per loop iteration, `#![forbid(unsafe_code)]`).
#[inline]
fn find_json_escape_swar(bytes: &[u8], start: usize) -> usize {
    const LO: u64 = 0x0101_0101_0101_0101;
    const HI: u64 = 0x8080_8080_8080_8080;
    const QUOTE: u64 = 0x2222_2222_2222_2222;
    const BSLASH: u64 = 0x5c5c_5c5c_5c5c_5c5c;
    const CTRL_BOUND: u64 = 0x2020_2020_2020_2020;

    let mut i = start;
    while i + 8 <= bytes.len() {
        let mut chunk = [0u8; 8];
        chunk.copy_from_slice(&bytes[i..i + 8]);
        let w = u64::from_le_bytes(chunk);
        // Any byte < 0x20 (excluding non-ASCII >= 0x80, which is valid UTF-8 in JSON):
        let lt20 = (w.wrapping_sub(CTRL_BOUND)) & (!w) & HI;
        let xq = w ^ QUOTE;
        let eq_q = (xq.wrapping_sub(LO)) & (!xq) & HI;
        let xb = w ^ BSLASH;
        let eq_b = (xb.wrapping_sub(LO)) & (!xb) & HI;
        let hit = lt20 | eq_q | eq_b;
        if hit != 0 {
            return i + (hit.trailing_zeros() / 8) as usize;
        }
        i += 8;
    }
    while i < bytes.len() {
        let b = bytes[i];
        if b < 0x20 || b == b'"' || b == b'\\' {
            return i;
        }
        i += 1;
    }
    bytes.len()
}

/// Appends a JSON-escaped string directly into `out`, bulk-copying clean runs via SWAR.
pub fn json_escape_into(s: &str, out: &mut String) {
    let bytes = s.as_bytes();
    let mut start = 0usize;
    while start < bytes.len() {
        let hit = find_json_escape_swar(bytes, start);
        if hit > start {
            out.push_str(&s[start..hit]);
        }
        if hit >= bytes.len() {
            break;
        }
        match bytes[hit] {
            b'"' => out.push_str("\\\""),
            b'\\' => out.push_str("\\\\"),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            c => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
        }
        start = hit + 1;
    }
}

/// Escapes a string for JSON emission.
#[must_use]
pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    json_escape_into(s, &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::{
        base32hex_encode, base64_decode, base64_encode, base64url_encode_nopad,
        format_dnssec_timestamp, format_ttl_units, hex_decode, hex_upper,
    };

    #[test]
    fn encoders_match_rfc4648_vectors() {
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
        assert_eq!(base64url_encode_nopad(b""), "");
        assert_eq!(base64url_encode_nopad(b"f"), "Zg");
        assert_eq!(base64url_encode_nopad(b"fo"), "Zm8");
        assert_eq!(base64url_encode_nopad(b"foo"), "Zm9v");
        assert_eq!(base64url_encode_nopad(&[0xfb, 0xff, 0xfe]), "-__-");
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
