//! BIND9 `dig`-compatible text renderer and structured `+json` formatter.

use std::fmt::Write as _;

use crate::cli::{Config, VERSION};
use crate::enc::{format_ttl_units, format_when_now, hex_lower, json_escape};
use crate::net::ExchangeResult;
use crate::wire::{class_name, rcode_name, type_name, PacketView, RrView, TYPE_CNAME, TYPE_RRSIG};

/// Renders a single DNS exchange according to `cfg.display`.
#[must_use]
pub fn render_exchange(cfg: &Config, res: &ExchangeResult, pkt: &PacketView<'_>) -> String {
    if cfg.display.json {
        return render_json(res, pkt);
    }
    if cfg.display.short {
        return render_short(cfg, pkt);
    }

    let mut out = String::with_capacity(512);
    let d = cfg.display;

    if d.cmd {
        let _ = writeln!(
            out,
            "\n; <<>> qdig {VERSION} <<>> {}",
            cfg.raw_args.join(" ")
        );
        let _ = writeln!(out, "; (1 server found)");
        let _ = writeln!(out, ";; global options: +cmd");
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
        let flags = format_flags(h);
        let _ = writeln!(
            out,
            ";; flags: {flags}; QUERY: {}, ANSWER: {}, AUTHORITY: {}, ADDITIONAL: {}",
            h.qdcount, h.ancount, h.nscount, h.arcount
        );
        out.push('\n');

        if let Some(edns) = &pkt.edns {
            let _ = writeln!(out, ";; OPT PSEUDOSECTION:");
            let do_str = if edns.do_bit { " do" } else { "" };
            let _ = writeln!(
                out,
                "; EDNS: version: {}, flags:{do_str}; udp: {}",
                edns.version, edns.udp_size
            );
            if let Some(nsid) = &edns.nsid {
                let text = ascii_preview(nsid);
                let _ = writeln!(out, "; NSID: {} (\"{text}\")", hex_lower(nsid));
            }
            if let Some(cookie) = &edns.cookie {
                let status = cookie_status(cookie, res.sent_cookie);
                let _ = writeln!(out, "; COOKIE: {} ({status})", hex_lower(cookie));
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
                class_name(q.qclass),
                type_name(q.qtype)
            );
        }
        out.push('\n');
    }

    if d.answer && !pkt.answers.is_empty() {
        if d.comments {
            let _ = writeln!(out, ";; ANSWER SECTION:");
        }
        for rr in &pkt.answers {
            write_rr(&mut out, pkt, rr, d.ttlunits);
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
            write_rr(&mut out, pkt, rr, d.ttlunits);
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
            write_rr(&mut out, pkt, rr, d.ttlunits);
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
                "{:<23}\t0\tANY\tTSIG\t{} {} {} {} {} {} ({status})",
                tsig.name,
                tsig.algorithm,
                tsig.time_signed,
                tsig.fudge,
                tsig.mac.len(),
                tsig.original_id,
                rcode_name(tsig.error),
            );
            out.push('\n');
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
        let _ = writeln!(out, ";; WHEN: {}", format_when_now());
        let _ = writeln!(out, ";; MSG SIZE  rcvd: {}\n", res.bytes.len());
    }

    out
}

fn ascii_preview(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|&b| {
            if (0x20..=0x7e).contains(&b) {
                b as char
            } else {
                '.'
            }
        })
        .collect()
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

fn render_short(cfg: &Config, pkt: &PacketView<'_>) -> String {
    let mut out = String::new();
    for rr in &pkt.answers {
        // Print target type answers, CNAME hops, and RRSIG when +dnssec is active (matching BIND9 dig +short).
        if rr.rtype == cfg.qtype
            || rr.rtype == TYPE_CNAME
            || cfg.qtype == 255
            || (cfg.dnssec && rr.rtype == TYPE_RRSIG)
        {
            let _ = writeln!(out, "{}", pkt.format_rdata(rr));
        }
    }
    out
}

fn write_rr(out: &mut String, pkt: &PacketView<'_>, rr: &RrView<'_>, ttlunits: bool) {
    let ttl_s = if ttlunits {
        format_ttl_units(rr.ttl)
    } else {
        rr.ttl.to_string()
    };
    let _ = writeln!(
        out,
        "{:<23}\t{ttl_s}\t{}\t{}\t{}",
        rr.name,
        class_name(rr.rclass),
        type_name(rr.rtype),
        pkt.format_rdata(rr)
    );
}

fn format_flags(h: &crate::wire::Header) -> String {
    let mut f = Vec::with_capacity(7);
    if h.qr {
        f.push("qr");
    }
    if h.aa {
        f.push("aa");
    }
    if h.tc {
        f.push("tc");
    }
    if h.rd {
        f.push("rd");
    }
    if h.ra {
        f.push("ra");
    }
    if h.ad {
        f.push("ad");
    }
    if h.cd {
        f.push("cd");
    }
    f.join(" ")
}

fn render_json(res: &ExchangeResult, pkt: &PacketView<'_>) -> String {
    let h = &pkt.header;
    let mut out = String::with_capacity(512);
    let _ = write!(
        out,
        "{{\"id\":{},\"status\":\"{}\",\"flags\":\"{}\",\"protocol\":\"{}\",\"server\":\"{}#{}\",\"query_time_ms\":{},\"msg_size\":{},\"answers\":[",
        h.id,
        rcode_name(h.rcode),
        format_flags(h),
        res.proto.as_str(),
        res.server_addr.ip(),
        res.server_addr.port(),
        res.elapsed.as_millis(),
        res.bytes.len(),
    );
    write_json_rrs(&mut out, pkt, &pkt.answers);
    out.push_str("],\"authority\":[");
    write_json_rrs(&mut out, pkt, &pkt.authority);
    out.push_str("],\"additional\":[");
    write_json_rrs(&mut out, pkt, &pkt.additional);
    out.push(']');
    if let Some(edns) = &pkt.edns {
        let _ = write!(
            out,
            ",\"edns\":{{\"version\":{},\"udp_size\":{},\"do\":{}",
            edns.version, edns.udp_size, edns.do_bit
        );
        if let Some(nsid) = &edns.nsid {
            let _ = write!(
                out,
                ",\"nsid\":{{\"hex\":\"{}\",\"text\":\"{}\"}}",
                hex_lower(nsid),
                json_escape(&ascii_preview(nsid))
            );
        }
        if !edns.ede.is_empty() {
            out.push_str(",\"ede\":[");
            for (i, (code, text)) in edns.ede.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                let _ = write!(
                    out,
                    "{{\"code\":{code},\"text\":\"{}\"}}",
                    json_escape(text)
                );
            }
            out.push(']');
        }
        if let Some(cookie) = &edns.cookie {
            let status = cookie_status(cookie, res.sent_cookie);
            let client = if cookie.len() >= 8 {
                hex_lower(&cookie[..8])
            } else {
                hex_lower(cookie)
            };
            let _ = write!(
                out,
                ",\"cookie\":{{\"client\":\"{client}\",\"status\":\"{status}\"",
            );
            if cookie.len() > 8 {
                let _ = write!(out, ",\"server\":\"{}\"", hex_lower(&cookie[8..]));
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
        let _ = write!(
            out,
            ",\"tsig\":{{\"name\":\"{}\",\"algorithm\":\"{}\",\"time_signed\":{},\"fudge\":{},\"error\":\"{}\",\"verified\":{verified_s}",
            json_escape(&tsig.name),
            json_escape(&tsig.algorithm),
            tsig.time_signed,
            tsig.fudge,
            rcode_name(tsig.error),
        );
        if let Some(err) = &res.tsig_error {
            let _ = write!(out, ",\"detail\":\"{}\"", json_escape(err));
        }
        out.push('}');
    }
    out.push_str("}\n");
    out
}

fn write_json_rrs(out: &mut String, pkt: &PacketView<'_>, rrs: &[RrView<'_>]) {
    for (i, rr) in rrs.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let data = json_escape(&pkt.format_rdata(rr));
        let _ = write!(
            out,
            "{{\"name\":\"{}\",\"ttl\":{},\"class\":\"{}\",\"type\":\"{}\",\"data\":\"{data}\"}}",
            json_escape(&rr.name),
            rr.ttl,
            class_name(rr.rclass),
            type_name(rr.rtype)
        );
    }
}
