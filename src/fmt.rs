//! Classic DNS presentation text renderer and structured `+json` formatter.

use std::fmt::Write as _;

use crate::cli::{Config, VERSION};
use crate::enc::{format_ttl_units_into, format_when_now_into, hex_lower_into, json_escape_into};
use crate::net::ExchangeResult;
use crate::wire::{
    class_name_cow, rcode_name, type_name_cow, PacketView, RrView, TYPE_ANY, TYPE_AXFR, TYPE_CNAME,
    TYPE_IXFR, TYPE_RRSIG,
};

/// Renders a single DNS exchange according to `cfg.display`.
#[must_use]
pub fn render_exchange(cfg: &Config, res: &ExchangeResult, pkt: &PacketView<'_>) -> String {
    let mut out = String::with_capacity(if cfg.display.short { 64 } else { 512 });
    render_exchange_into(cfg, res, pkt, &mut out);
    out
}

/// Appends a rendered DNS exchange directly into `out`, reusing caller capacity across batch/XFR queries.
pub fn render_exchange_into(
    cfg: &Config,
    res: &ExchangeResult,
    pkt: &PacketView<'_>,
    out: &mut String,
) {
    if cfg.display.ai {
        render_ai_into(cfg, res, pkt, out);
        return;
    }
    if cfg.display.json {
        render_json_into(res, pkt, out);
        return;
    }
    if cfg.display.short {
        render_short_into(cfg, pkt, out);
        return;
    }

    let d = cfg.display;

    if d.cmd {
        out.push_str("\n; <<>> qdig ");
        out.push_str(VERSION);
        out.push_str(" <<>> ");
        for (i, a) in cfg.raw_args.iter().enumerate() {
            if i > 0 {
                out.push(' ');
            }
            out.push_str(a);
        }
        out.push_str("\n; (1 server found)\n;; global options: +cmd\n");
    }

    if res.truncated_fallback && d.comments {
        out.push_str(";; Truncated, retrying in TCP mode.\n");
    }

    if d.comments {
        let h = &pkt.header;
        let _ = writeln!(out, ";; Got answer:");
        let _ = writeln!(
            out,
            ";; ->>HEADER<<- opcode: QUERY, status: {}, id: {}",
            rcode_name(h.rcode),
            h.id
        );
        out.push_str(";; flags: ");
        write_flags_into(h, out);
        let _ = writeln!(
            out,
            "; QUERY: {}, ANSWER: {}, AUTHORITY: {}, ADDITIONAL: {}\n",
            h.qdcount, h.ancount, h.nscount, h.arcount
        );

        if let Some(edns) = &pkt.edns {
            let _ = writeln!(out, ";; OPT PSEUDOSECTION:");
            let do_str = if edns.do_bit { " do" } else { "" };
            let _ = writeln!(
                out,
                "; EDNS: version: {}, flags:{do_str}; udp: {}",
                edns.version, edns.udp_size
            );
            if let Some(nsid) = &edns.nsid {
                out.push_str("; NSID: ");
                hex_lower_into(nsid, out);
                out.push_str(" (\"");
                write_ascii_preview_into(nsid, out);
                out.push_str("\")\n");
            }
            if let Some(cookie) = &edns.cookie {
                let status = cookie_status(cookie, res.sent_cookie);
                out.push_str("; COOKIE: ");
                hex_lower_into(cookie, out);
                let _ = writeln!(out, " ({status})");
            }
            for (code, text) in &edns.ede {
                if text.is_empty() {
                    let _ = writeln!(out, "; EDE: {code}");
                } else {
                    let _ = writeln!(out, "; EDE: {code} ({text})");
                }
            }
        }
    }

    if d.question && !pkt.questions.is_empty() {
        let _ = writeln!(out, ";; QUESTION SECTION:");
        for q in &pkt.questions {
            let _ = writeln!(
                out,
                ";{:<31}{}\t{}",
                q.name,
                class_name_cow(q.qclass),
                type_name_cow(q.qtype)
            );
        }
        out.push('\n');
    }

    if d.answer && !pkt.answers.is_empty() {
        if d.comments {
            let _ = writeln!(out, ";; ANSWER SECTION:");
        }
        for rr in &pkt.answers {
            write_rr(out, pkt, rr, d.ttlunits);
        }
        if d.comments {
            out.push('\n');
        }
    }

    if d.authority && !pkt.authority.is_empty() {
        if d.comments {
            let _ = writeln!(out, ";; AUTHORITY SECTION:");
        }
        for rr in &pkt.authority {
            write_rr(out, pkt, rr, d.ttlunits);
        }
        if d.comments {
            out.push('\n');
        }
    }

    if d.additional && !pkt.additional.is_empty() {
        if d.comments {
            let _ = writeln!(out, ";; ADDITIONAL SECTION:");
        }
        for rr in &pkt.additional {
            write_rr(out, pkt, rr, d.ttlunits);
        }
        if d.comments {
            out.push('\n');
        }
    }

    if d.comments {
        if let Some(tsig) = &pkt.tsig {
            let _ = writeln!(out, ";; TSIG PSEUDOSECTION:");
            let status = match res.tsig_verified {
                Some(true) => "verified",
                Some(false) => res.tsig_error.as_deref().unwrap_or("failed"),
                None => rcode_name(tsig.error),
            };
            let _ = writeln!(
                out,
                "{:<23}\t0\tANY\tTSIG\t{} {} {} {} {} {} ({status})\n",
                tsig.name,
                tsig.algorithm,
                tsig.time_signed,
                tsig.fudge,
                tsig.mac.len(),
                tsig.original_id,
                rcode_name(tsig.error),
            );
        }
    }

    if d.stats {
        let _ = writeln!(out, ";; Query time: {} msec", res.elapsed.as_millis());
        let _ = writeln!(
            out,
            ";; SERVER: {}#{}({}) ({})",
            res.server_addr.ip(),
            res.server_addr.port(),
            res.server_label,
            res.proto.as_str()
        );
        out.push_str(";; WHEN: ");
        format_when_now_into(out);
        let _ = writeln!(out, "\n;; MSG SIZE  rcvd: {}\n", res.bytes.len());
    }
}

fn write_ascii_preview_into(bytes: &[u8], out: &mut String) {
    for &b in bytes {
        out.push(if (0x20..=0x7e).contains(&b) {
            b as char
        } else {
            '.'
        });
    }
}

fn cookie_status(cookie: &[u8], sent: Option<[u8; 8]>) -> &'static str {
    if cookie.len() < 8 {
        return "bad";
    }
    if let Some(client) = sent {
        if cookie[..8] != client {
            return "bad";
        }
    }
    if cookie.len() >= 16 {
        "good"
    } else {
        "echoed"
    }
}

fn render_short_into(cfg: &Config, pkt: &PacketView<'_>, out: &mut String) {
    for rr in &pkt.answers {
        // Print target type answers, CNAME hops, all records on ANY/AXFR/IXFR, and RRSIG when +dnssec is active.
        if rr.rtype == cfg.qtype
            || rr.rtype == TYPE_CNAME
            || cfg.qtype == TYPE_ANY
            || cfg.qtype == TYPE_AXFR
            || cfg.qtype == TYPE_IXFR
            || (cfg.dnssec && rr.rtype == TYPE_RRSIG)
        {
            pkt.format_rdata_into(rr, out);
            out.push('\n');
        }
    }
}

fn write_rr(out: &mut String, pkt: &PacketView<'_>, rr: &RrView<'_>, ttlunits: bool) {
    let _ = write!(out, "{:<23}\t", rr.name);
    if ttlunits {
        format_ttl_units_into(rr.ttl, out);
    } else {
        let _ = write!(out, "{}", rr.ttl);
    }
    let _ = write!(
        out,
        "\t{}\t{}\t",
        class_name_cow(rr.rclass),
        type_name_cow(rr.rtype)
    );
    pkt.format_rdata_into(rr, out);
    out.push('\n');
}

fn write_flags_into(h: &crate::wire::Header, out: &mut String) {
    let mut first = true;
    for (set, name) in [
        (h.qr, "qr"),
        (h.aa, "aa"),
        (h.tc, "tc"),
        (h.rd, "rd"),
        (h.ra, "ra"),
        (h.ad, "ad"),
        (h.cd, "cd"),
    ] {
        if set {
            if !first {
                out.push(' ');
            }
            first = false;
            out.push_str(name);
        }
    }
}

fn render_json_into(res: &ExchangeResult, pkt: &PacketView<'_>, out: &mut String) {
    let h = &pkt.header;
    let _ = write!(
        out,
        "{{\"id\":{},\"status\":\"{}\",\"flags\":\"",
        h.id,
        rcode_name(h.rcode)
    );
    write_flags_into(h, out);
    let _ = write!(
        out,
        "\",\"protocol\":\"{}\",\"server\":\"{}#{}\",\"query_time_ms\":{},\"msg_size\":{},\"answers\":[",
        res.proto.as_str(),
        res.server_addr.ip(),
        res.server_addr.port(),
        res.elapsed.as_millis(),
        res.bytes.len(),
    );
    let mut scratch = String::with_capacity(128);
    write_json_rrs(out, pkt, &pkt.answers, &mut scratch);
    out.push_str("],\"authority\":[");
    write_json_rrs(out, pkt, &pkt.authority, &mut scratch);
    out.push_str("],\"additional\":[");
    write_json_rrs(out, pkt, &pkt.additional, &mut scratch);
    out.push(']');
    if let Some(edns) = &pkt.edns {
        let _ = write!(
            out,
            ",\"edns\":{{\"version\":{},\"udp_size\":{},\"do\":{}",
            edns.version, edns.udp_size, edns.do_bit
        );
        if let Some(nsid) = &edns.nsid {
            out.push_str(",\"nsid\":{\"hex\":\"");
            hex_lower_into(nsid, out);
            out.push_str("\",\"text\":\"");
            scratch.clear();
            write_ascii_preview_into(nsid, &mut scratch);
            json_escape_into(&scratch, out);
            out.push_str("\"}");
        }
        if !edns.ede.is_empty() {
            out.push_str(",\"ede\":[");
            for (i, (code, text)) in edns.ede.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                let _ = write!(out, "{{\"code\":{code},\"text\":\"");
                json_escape_into(text, out);
                out.push_str("\"}");
            }
            out.push(']');
        }
        if let Some(cookie) = &edns.cookie {
            let status = cookie_status(cookie, res.sent_cookie);
            let client = if cookie.len() >= 8 {
                &cookie[..8]
            } else {
                cookie.as_slice()
            };
            out.push_str(",\"cookie\":{\"client\":\"");
            hex_lower_into(client, out);
            let _ = write!(out, "\",\"status\":\"{status}\"");
            if cookie.len() > 8 {
                out.push_str(",\"server\":\"");
                hex_lower_into(&cookie[8..], out);
                out.push('"');
            }
            out.push('}');
        }
        out.push('}');
    }
    if let Some(tsig) = &pkt.tsig {
        let verified_s = match res.tsig_verified {
            Some(true) => "true",
            Some(false) => "false",
            None => "null",
        };
        out.push_str(",\"tsig\":{\"name\":\"");
        json_escape_into(&tsig.name, out);
        out.push_str("\",\"algorithm\":\"");
        json_escape_into(&tsig.algorithm, out);
        let _ = write!(
            out,
            "\",\"time_signed\":{},\"fudge\":{},\"error\":\"{}\",\"verified\":{verified_s}",
            tsig.time_signed,
            tsig.fudge,
            rcode_name(tsig.error),
        );
        if let Some(err) = &res.tsig_error {
            out.push_str(",\"detail\":\"");
            json_escape_into(err, out);
            out.push('"');
        }
        out.push('}');
    }
    out.push_str("}\n");
}

fn write_json_rrs(
    out: &mut String,
    pkt: &PacketView<'_>,
    rrs: &[RrView<'_>],
    scratch: &mut String,
) {
    for (i, rr) in rrs.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str("{\"name\":\"");
        json_escape_into(&rr.name, out);
        let _ = write!(
            out,
            "\",\"ttl\":{},\"class\":\"{}\",\"type\":\"{}\",\"data\":\"",
            rr.ttl,
            class_name_cow(rr.rclass),
            type_name_cow(rr.rtype)
        );
        scratch.clear();
        pkt.format_rdata_into(rr, scratch);
        json_escape_into(scratch, out);
        out.push_str("\"}");
    }
}

/// Emits token-lean, single-line-safe AI-compact DNS output (`@qdig` scalar header +
/// non-empty `#answer`/`#authority`/`#additional` TSV tables + optional `> omitted=...` receipt).
fn render_ai_into(
    cfg: &Config,
    res: &ExchangeResult,
    pkt: &PacketView<'_>,
    out: &mut String,
) {
    let h = &pkt.header;
    let qname = pkt
        .questions
        .first()
        .map_or(cfg.qname.as_str(), |q| q.name.as_str());
    let qtype = pkt
        .questions
        .first()
        .map_or(cfg.qtype, |q| q.qtype);
    let qclass = pkt
        .questions
        .first()
        .map_or(cfg.qclass, |q| q.qclass);

    // 1. Single-line `@qdig` summary header with explicit units and diagnostic flags
    out.push_str("@qdig q=");
    push_tsv_sanitized(out, qname, 128);
    let _ = write!(out, " type={}", type_name_cow(qtype));
    if qclass != crate::wire::CLASS_IN {
        let _ = write!(out, " class={}", class_name_cow(qclass));
    }
    let _ = write!(out, " status={} flags=", rcode_name(h.rcode));
    write_flags_csv_into(h, out);
    let _ = write!(
        out,
        " proto={} srv={}#{} ms={} size={}",
        res.proto.as_str(),
        res.server_addr.ip(),
        res.server_addr.port(),
        res.elapsed.as_millis(),
        res.bytes.len(),
    );
    if res.truncated_fallback {
        out.push_str(" tc_retry=tcp");
    }
    if let Some(edns) = &pkt.edns {
        let _ = write!(
            out,
            " edns={}/{}{}",
            edns.version,
            edns.udp_size,
            if edns.do_bit { "+do" } else { "" }
        );
        if let Some(nsid) = &edns.nsid {
            out.push_str(" nsid=");
            let mut nsid_s = String::with_capacity(nsid.len());
            write_ascii_preview_into(nsid, &mut nsid_s);
            push_tsv_sanitized(out, &nsid_s, 48);
        }
        if let Some((code, text)) = edns.ede.first() {
            let _ = write!(out, " ede={code}");
            if !text.is_empty() {
                out.push(':');
                push_tsv_sanitized(out, text, 48);
            }
        }
    }
    if let Some(tsig) = &pkt.tsig {
        let status = match res.tsig_verified {
            Some(true) => "verified",
            Some(false) => "failed",
            None => rcode_name(tsig.error),
        };
        let _ = write!(out, " tsig={status}");
    }
    out.push('\n');

    // 2. Emit non-empty RR sections as bounded, sanitized TSV tables
    let max_rr = cfg.display.max_rr.max(1);
    let max_rdata = cfg.display.max_rdata.max(16);
    let mut rdata_scratch = String::with_capacity(128);
    let mut total_omitted = 0usize;
    let mut max_section_len = 0usize;

    let sections: [(&str, bool, &[RrView<'_>]); 3] = [
        ("answer", cfg.display.answer, &pkt.answers),
        ("authority", cfg.display.authority, &pkt.authority),
        ("additional", cfg.display.additional, &pkt.additional),
    ];

    for (sec_name, enabled, rrs) in sections {
        if !enabled || rrs.is_empty() {
            continue;
        }
        let total = rrs.len();
        let shown = total.min(max_rr);
        if total > shown {
            total_omitted += total - shown;
            max_section_len = max_section_len.max(total);
        }
        let _ = writeln!(out, "#{sec_name}[{shown}/{total}]\tname\tttl\ttype\tdata");
        for rr in rrs.iter().take(shown) {
            push_tsv_sanitized(out, &rr.name, 128);
            let _ = write!(out, "\t{}\t{}\t", rr.ttl, type_name_cow(rr.rtype));
            rdata_scratch.clear();
            pkt.format_rdata_into(rr, &mut rdata_scratch);
            push_tsv_middle_truncated(out, &rdata_scratch, max_rdata);
            out.push('\n');
        }
    }

    // 3. Emit explicit omission receipt only when records were clipped
    if total_omitted > 0 {
        let _ = writeln!(
            out,
            "> omitted={total_omitted} next=\"--max-rr {max_section_len} | +json\""
        );
    }
}

fn write_flags_csv_into(h: &crate::wire::Header, out: &mut String) {
    let mut first = true;
    for (set, name) in [
        (h.qr, "qr"),
        (h.aa, "aa"),
        (h.tc, "tc"),
        (h.rd, "rd"),
        (h.ra, "ra"),
        (h.ad, "ad"),
        (h.cd, "cd"),
    ] {
        if set {
            if !first {
                out.push(',');
            }
            first = false;
            out.push_str(name);
        }
    }
    if first {
        out.push('-');
    }
}

#[inline]
fn push_tsv_safe_char(out: &mut String, ch: char) {
    if ch == '\t' || ch == '\n' || ch == '\r' || ch.is_control() {
        out.push(' ');
    } else {
        out.push(ch);
    }
}

fn push_tsv_sanitized(out: &mut String, s: &str, max_chars: usize) {
    let mut written = 0usize;
    let keep = max_chars.saturating_sub(1);
    let mut iter = s.chars().peekable();
    while let Some(ch) = iter.next() {
        if written == keep && iter.peek().is_some() {
            out.push('~');
            return;
        }
        push_tsv_safe_char(out, ch);
        written += 1;
        if written >= max_chars {
            return;
        }
    }
}

fn push_tsv_middle_truncated(out: &mut String, s: &str, max_chars: usize) {
    let total = s.chars().count();
    if total <= max_chars {
        for ch in s.chars() {
            push_tsv_safe_char(out, ch);
        }
        return;
    }
    let budget = max_chars.saturating_sub(1);
    let head = (budget * 6) / 10;
    let tail = budget - head;
    let skip = total - head - tail;
    let mut iter = s.chars();
    for _ in 0..head {
        if let Some(ch) = iter.next() {
            push_tsv_safe_char(out, ch);
        }
    }
    out.push('~');
    for ch in iter.skip(skip) {
        push_tsv_safe_char(out, ch);
    }
}

#[cfg(test)]
mod ai_tests {
    use super::*;
    use crate::net::Proto;
    use crate::wire::{EdnsInfo, Header, Question, RrView, CLASS_IN, TYPE_A, TYPE_NS, TYPE_TXT};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::time::Duration;

    #[test]
    fn renders_ai_multi_section_with_omission_and_sanitization() {
        let mut cfg = Config::default();
        cfg.display.ai = true;
        cfg.display.max_rr = 1;
        cfg.display.max_rdata = 32;

        let res = ExchangeResult {
            bytes: vec![0u8; 96],
            elapsed: Duration::from_millis(7),
            server_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53),
            server_label: "1.1.1.1".into(),
            proto: Proto::Udp,
            truncated_fallback: false,
            sent_cookie: None,
            tsig_verified: None,
            tsig_error: None,
            warnings: Vec::new(),
        };

        let pkt = PacketView {
            raw: &[],
            header: Header {
                id: 1,
                qr: true,
                opcode: 0,
                aa: false,
                tc: false,
                rd: true,
                ra: true,
                ad: false,
                cd: false,
                rcode: 0,
                qdcount: 1,
                ancount: 2,
                nscount: 1,
                arcount: 0,
            },
            questions: vec![Question {
                name: "example.com.".into(),
                qtype: TYPE_A,
                qclass: CLASS_IN,
            }],
            answers: vec![
                RrView {
                    name: "example.com.".into(),
                    rtype: TYPE_A,
                    rclass: CLASS_IN,
                    ttl: 300,
                    rdata: &[93, 184, 216, 34],
                    rdata_offset: 0,
                },
                RrView {
                    name: "example.com.".into(),
                    rtype: TYPE_TXT,
                    rclass: CLASS_IN,
                    ttl: 60,
                    rdata: b"\x04abcd",
                    rdata_offset: 0,
                },
            ],
            authority: vec![RrView {
                name: "example.com.".into(),
                rtype: TYPE_NS,
                rclass: CLASS_IN,
                ttl: 3600,
                rdata: b"\x03ns1\x07example\x03com\x00",
                rdata_offset: 0,
            }],
            additional: Vec::new(),
            edns: Some(EdnsInfo {
                udp_size: 1232,
                ext_rcode: 0,
                version: 0,
                do_bit: false,
                nsid: None,
                cookie: None,
                ede: Vec::new(),
            }),
            tsig: None,
        };

        let rendered = render_exchange(&cfg, &res, &pkt);
        let lines: Vec<&str> = rendered.lines().collect();
        assert_eq!(
            lines[0],
            "@qdig q=example.com. type=A status=NOERROR flags=qr,rd,ra proto=UDP srv=1.1.1.1#53 ms=7 size=96 edns=0/1232"
        );
        assert_eq!(lines[1], "#answer[1/2]\tname\tttl\ttype\tdata");
        assert_eq!(lines[2], "example.com.\t300\tA\t93.184.216.34");
        assert_eq!(lines[3], "#authority[1/1]\tname\tttl\ttype\tdata");
        assert_eq!(lines[4], "example.com.\t3600\tNS\tns1.example.com.");
        assert_eq!(lines[5], "> omitted=1 next=\"--max-rr 2 | +json\"");
    }
}
