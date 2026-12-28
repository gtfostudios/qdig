//! Pure-Rust RFC 3492 Punycode encoder and IDNA2008 A-label conversion.

use crate::error::QdigError;

const BASE: u32 = 36;
const TMIN: u32 = 1;
const TMAX: u32 = 26;
const SKEW: u32 = 38;
const DAMP: u32 = 700;
const INITIAL_BIAS: u32 = 72;
const INITIAL_N: u32 = 128;
const DELIMITER: char = '-';

/// Converts a domain name (possibly containing Unicode labels) into ASCII A-label form.
/// Pure-ASCII domains are returned unchanged (preserving case for 0x20 randomization).
///
/// # Errors
/// Returns [`QdigError::Usage`] on invalid labels, overflow, or length violations.
pub fn domain_to_ascii(domain: &str) -> Result<String, QdigError> {
    if domain.is_ascii() {
        return Ok(domain.to_string());
    }
    let has_trailing_dot = matches!(
        domain.chars().last(),
        Some('.' | '\u{3002}' | '\u{ff0e}' | '\u{ff61}')
    );
    let mut out_labels = Vec::new();
    for raw_label in domain.split(['.', '\u{3002}', '\u{ff0e}', '\u{ff61}']) {
        if raw_label.is_empty() {
            continue;
        }
        if raw_label.is_ascii() {
            validate_label_len(raw_label, domain)?;
            out_labels.push(raw_label.to_string());
        } else {
            let lowered: String = raw_label.chars().flat_map(char::to_lowercase).collect();
            let encoded = if lowered.is_ascii() {
                lowered
            } else {
                let puny = punycode_encode(&lowered)?;
                format!("xn--{puny}")
            };
            validate_label_len(&encoded, domain)?;
            out_labels.push(encoded);
        }
    }
    if out_labels.is_empty() {
        return Ok(".".to_string());
    }
    let mut joined = out_labels.join(".");
    if has_trailing_dot {
        joined.push('.');
    }
    let wire_cmp = joined.strip_suffix('.').unwrap_or(&joined);
    if wire_cmp.len() > 253 {
        return Err(QdigError::Usage(format!(
            "IDNA domain exceeds 253 octets: '{domain}'"
        )));
    }
    Ok(joined)
}

fn validate_label_len(label: &str, full: &str) -> Result<(), QdigError> {
    if label.is_empty() || label.len() > 63 {
        return Err(QdigError::Usage(format!(
            "invalid DNS label length after IDNA conversion in '{full}'"
        )));
    }
    Ok(())
}

/// Encodes a Unicode label string using RFC 3492 Punycode (without the `xn--` prefix).
///
/// # Errors
/// Returns [`QdigError::Usage`] on arithmetic overflow or disallowed control/whitespace chars.
pub fn punycode_encode(input: &str) -> Result<String, QdigError> {
    let chars: Vec<char> = input.chars().collect();
    for &c in &chars {
        if c.is_control() || c.is_whitespace() {
            return Err(QdigError::Usage(format!(
                "invalid character in IDNA label: '{input}'"
            )));
        }
    }

    let mut output = String::new();
    let mut basic_count: u32 = 0;
    for &c in &chars {
        if (c as u32) < 0x80 {
            output.push(c);
            basic_count += 1;
        }
    }

    let mut handled = basic_count;
    if basic_count > 0 {
        output.push(DELIMITER);
    }

    let total = chars.len() as u32;
    let mut n = INITIAL_N;
    let mut delta: u32 = 0;
    let mut bias = INITIAL_BIAS;

    while handled < total {
        let mut m = u32::MAX;
        for &c in &chars {
            let code = c as u32;
            if code >= n && code < m {
                m = code;
            }
        }
        let step = (m - n)
            .checked_mul(handled + 1)
            .ok_or_else(|| QdigError::Usage("punycode overflow".into()))?;
        delta = delta
            .checked_add(step)
            .ok_or_else(|| QdigError::Usage("punycode overflow".into()))?;
        n = m;

        for &c in &chars {
            let code = c as u32;
            if code < n {
                delta = delta
                    .checked_add(1)
                    .ok_or_else(|| QdigError::Usage("punycode overflow".into()))?;
            }
            if code == n {
                let mut q = delta;
                let mut k = BASE;
                loop {
                    let t = if k <= bias {
                        TMIN
                    } else if k >= bias + TMAX {
                        TMAX
                    } else {
                        k - bias
                    };
                    if q < t {
                        break;
                    }
                    let digit = t + ((q - t) % (BASE - t));
                    output.push(encode_digit(digit));
                    q = (q - t) / (BASE - t);
                    k += BASE;
                }
                output.push(encode_digit(q));
                bias = adapt(delta, handled + 1, handled == basic_count);
                delta = 0;
                handled += 1;
            }
        }
        delta = delta
            .checked_add(1)
            .ok_or_else(|| QdigError::Usage("punycode overflow".into()))?;
        n = n
            .checked_add(1)
            .ok_or_else(|| QdigError::Usage("punycode overflow".into()))?;
    }

    Ok(output)
}

fn adapt(mut delta: u32, num_points: u32, first_time: bool) -> u32 {
    delta = if first_time { delta / DAMP } else { delta >> 1 };
    delta += delta / num_points;
    let mut k = 0;
    while delta > ((BASE - TMIN) * TMAX) / 2 {
        delta /= BASE - TMIN;
        k += BASE;
    }
    k + (((BASE - TMIN + 1) * delta) / (delta + SKEW))
}

fn encode_digit(d: u32) -> char {
    if d < 26 {
        (b'a' + (d as u8)) as char
    } else {
        (b'0' + ((d - 26) as u8)) as char
    }
}

#[cfg(test)]
mod tests {
    use super::{domain_to_ascii, punycode_encode};

    #[test]
    fn rfc_3492_punycode_vectors() {
        // RFC 3492 §7.1 sample strings
        assert_eq!(punycode_encode("bücher").unwrap(), "bcher-kva");
        assert_eq!(
            punycode_encode("ليهمابتكلموشعربي؟").unwrap(),
            "egbpdaj6bu4bxfgehfvwxn"
        );
        assert_eq!(
            punycode_encode("他们为什么不说中文").unwrap(),
            "ihqwcrb4cv8a8dqg056pqjye"
        );
        assert_eq!(
            punycode_encode("Pročprostěnemluvíčesky").unwrap(),
            "Proprostnemluvesky-uyb24dma41a"
        );
        assert_eq!(
            punycode_encode("3年B組金八先生").unwrap(),
            "3B-ww4c5e180e575a65lsy2b"
        );
        assert_eq!(
            domain_to_ascii("bücher.example.").unwrap(),
            "xn--bcher-kva.example."
        );
        assert_eq!(domain_to_ascii("münchen。de").unwrap(), "xn--mnchen-3ya.de");
        assert_eq!(domain_to_ascii("ExAmPlE.CoM.").unwrap(), "ExAmPlE.CoM.");
    }
}
