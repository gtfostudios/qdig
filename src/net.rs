//! UDP/TCP DNS exchange with RFC 5452 checks, TC=1 TCP fallback, `+trace`, `+keepopen`,
//! `+search`, `+cookie`, `+0x20`, TSIG (RFC 8945), AXFR/IXFR streaming, and optional DoT/DoH.

use std::collections::hash_map::RandomState;
use std::collections::HashMap;
use std::hash::{BuildHasher, Hasher};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::cli::{Config, IpVersion};
use crate::crypto::PreparedHmac;
use crate::error::QdigError;
use crate::resolv;
use crate::wire::{
    encode_query, encode_query_vec, extract_soa_serial_wire, header_tc, randomize_qname_case,
    validate_reply_header_and_question, verify_tsig, verify_tsig_prepared, PacketView, QuerySpec,
    TYPE_A, TYPE_AAAA, TYPE_AXFR, TYPE_IXFR, TYPE_NS, TYPE_SOA,
};

/// Built-in public IANA root hint IPv4 addresses (`a`-`f.root-servers.net`).
const ROOT_HINTS_V4: &[Ipv4Addr] = &[
    Ipv4Addr::new(198, 41, 0, 4),     // a.root-servers.net
    Ipv4Addr::new(170, 247, 170, 2),  // b.root-servers.net
    Ipv4Addr::new(192, 33, 4, 12),    // c.root-servers.net
    Ipv4Addr::new(199, 7, 91, 13),    // d.root-servers.net
    Ipv4Addr::new(192, 203, 230, 10), // e.root-servers.net
    Ipv4Addr::new(192, 5, 5, 241),    // f.root-servers.net
];

/// Built-in public IANA root hint IPv6 addresses (`a`-`f.root-servers.net`).
const ROOT_HINTS_V6: &[Ipv6Addr] = &[
    Ipv6Addr::new(0x2001, 0x0503, 0xba3e, 0, 0, 0, 0x0002, 0x0030), // a.root-servers.net
    Ipv6Addr::new(0x2001, 0x0500, 0x0200, 0, 0, 0, 0, 0x000b),      // b.root-servers.net
    Ipv6Addr::new(0x2001, 0x0500, 0x0002, 0, 0, 0, 0, 0x000c),      // c.root-servers.net
    Ipv6Addr::new(0x2001, 0x0500, 0x002d, 0, 0, 0, 0, 0x000d),      // d.root-servers.net
    Ipv6Addr::new(0x2001, 0x0500, 0x00a8, 0, 0, 0, 0, 0x000e),      // e.root-servers.net
    Ipv6Addr::new(0x2001, 0x0500, 0x002f, 0, 0, 0, 0, 0x000f),      // f.root-servers.net
];

const MAX_XFR_MESSAGES: usize = 65_536;

/// Transport used for a completed DNS exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proto {
    Udp,
    Tcp,
    #[cfg(feature = "tls")]
    Tls,
    #[cfg(feature = "tls")]
    Https,
}

impl Proto {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Udp => "UDP",
            Self::Tcp => "TCP",
            #[cfg(feature = "tls")]
            Self::Tls => "TLS",
            #[cfg(feature = "tls")]
            Self::Https => "HTTPS",
        }
    }
}

/// Completed DNS wire exchange plus metadata and any non-fatal warnings.
#[derive(Debug, Clone)]
pub struct ExchangeResult {
    pub bytes: Vec<u8>,
    pub server_addr: SocketAddr,
    pub server_label: String,
    pub proto: Proto,
    pub elapsed: Duration,
    pub truncated_fallback: bool,
    pub warnings: Vec<String>,
    pub sent_cookie: Option<[u8; 8]>,
    pub tsig_verified: Option<bool>,
    pub tsig_error: Option<String>,
}

/// Persistent TCP/TLS connection pool used by `+keepopen` across batch/multi-query runs.
#[derive(Debug, Default)]
pub struct TcpPool {
    streams: HashMap<SocketAddr, TcpStream>,
    #[cfg(feature = "tls")]
    tls: crate::tls::TlsPool,
}

impl TcpPool {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

/// Generates an unpredictable 64-bit entropy seed with zero external crates.
fn next_entropy() -> u64 {
    let mut h = RandomState::new().build_hasher();
    h.write_u32(std::process::id());
    h.write_u128(Instant::now().elapsed().as_nanos());
    let s = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    h.write_u128(s);
    h.finish()
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn bind_addr_tcp_warning(context: &str) -> String {
    format!(
        "source address (-b) cannot be applied to {context} in zero-dependency mode (std::net::TcpStream lacks pre-bind support)"
    )
}

/// Resolves target DNS servers from `@server` or system configuration (preserving IPv6 `%zone`).
///
/// # Errors
/// Returns [`QdigError::NoReply`] when `@server` cannot be resolved.
pub fn resolve_servers(cfg: &Config) -> Result<Vec<(SocketAddr, String)>, QdigError> {
    let (servers, _warnings) = resolve_servers_with_warnings(cfg)?;
    Ok(servers)
}

type ServerList = Vec<(SocketAddr, String)>;

fn resolve_servers_with_warnings(cfg: &Config) -> Result<(ServerList, Vec<String>), QdigError> {
    if let Some(srv) = &cfg.server {
        if let Some((addr_s, zone_s)) = srv.split_once('%') {
            let v6 = addr_s.parse::<Ipv6Addr>().map_err(|_| {
                QdigError::NoReply(format!("couldn't get address for '{srv}': not found"))
            })?;
            let scope_id = resolv::resolve_zone_id(zone_s).ok_or_else(|| {
                QdigError::NoReply(format!(
                    "cannot resolve IPv6 zone identifier '{zone_s}' in '{srv}'"
                ))
            })?;
            return Ok((
                vec![(
                    SocketAddr::V6(std::net::SocketAddrV6::new(v6, cfg.port, 0, scope_id)),
                    srv.clone(),
                )],
                Vec::new(),
            ));
        }
        if let Ok(ip) = srv.parse::<IpAddr>() {
            return Ok((
                vec![(SocketAddr::new(ip, cfg.port), srv.clone())],
                Vec::new(),
            ));
        }
        let addrs: Vec<SocketAddr> = (srv.as_str(), cfg.port)
            .to_socket_addrs()
            .map_err(|_| {
                QdigError::NoReply(format!("couldn't get address for '{srv}': not found"))
            })?
            .filter(|sa| match cfg.ip_version {
                IpVersion::Any => true,
                IpVersion::V4 => sa.is_ipv4(),
                IpVersion::V6 => sa.is_ipv6(),
            })
            .collect();
        if addrs.is_empty() {
            return Err(QdigError::NoReply(format!(
                "couldn't get address for '{srv}': not found"
            )));
        }
        return Ok((
            addrs.into_iter().map(|a| (a, srv.clone())).collect(),
            Vec::new(),
        ));
    }

    Ok(resolv::system_socket_addrs(cfg.ip_version, cfg.port))
}

fn prepare_cookie(cfg: &Config, entropy: u64) -> (Option<Vec<u8>>, Option<[u8; 8]>) {
    if let Some(c) = &cfg.cookie {
        let mut client = [0u8; 8];
        if c.len() >= 8 {
            client.copy_from_slice(&c[..8]);
        }
        (Some(c.clone()), Some(client))
    } else if cfg.cookie_auto {
        // Mix entropy with SplitMix64 finalizer so cookie bytes are independent of TXID bits.
        let mut z = entropy.wrapping_add(0x9e37_79b9_7f4a_7c15);
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^= z >> 31;
        let client = z.to_le_bytes();
        (Some(client.to_vec()), Some(client))
    } else {
        (None, None)
    }
}

fn build_root_hints(ip_version: IpVersion, port: u16) -> Vec<(SocketAddr, String)> {
    let mut out = Vec::new();
    if ip_version != IpVersion::V6 {
        for &ip in ROOT_HINTS_V4 {
            out.push((SocketAddr::new(IpAddr::V4(ip), port), ip.to_string()));
        }
    }
    if ip_version != IpVersion::V4 {
        for &ip in ROOT_HINTS_V6 {
            out.push((SocketAddr::new(IpAddr::V6(ip), port), ip.to_string()));
        }
    }
    out
}

/// Executes a single configured DNS query (UDP with `TC=1` TCP fallback, TCP, DoT, or DoH).
///
/// # Errors
/// Returns [`QdigError::NoReply`] (exit 9) or [`QdigError::Protocol`] (exit 10) on failure.
pub fn execute_query(cfg: &Config) -> Result<ExchangeResult, QdigError> {
    let mut pool = TcpPool::new();
    execute_query_with_pool(cfg, &mut pool)
}

/// Executes a single query reusing persistent TCP connections in `pool` when `+keepopen` is set.
///
/// # Errors
/// Returns [`QdigError::NoReply`] (exit 9) or [`QdigError::Protocol`] (exit 10) on failure.
pub fn execute_query_with_pool(
    cfg: &Config,
    pool: &mut TcpPool,
) -> Result<ExchangeResult, QdigError> {
    let (servers, mut sys_warnings) = resolve_servers_with_warnings(cfg)?;

    let candidates = if cfg.search {
        let rcfg = resolv::system_resolver_config_cached();
        resolv::expand_search_list(&cfg.raw_qname, cfg.explicit_fqdn, &rcfg.search, rcfg.ndots)
    } else {
        vec![cfg.qname.clone()]
    };

    let mut last_res = None;
    let multi_cand = candidates.len() > 1;
    for candidate in candidates {
        let mut res = execute_single_qname(cfg, &servers, &candidate, pool)?;
        if !sys_warnings.is_empty() {
            let mut merged = std::mem::take(&mut sys_warnings);
            merged.append(&mut res.warnings);
            res.warnings = merged;
        }
        // Only check NXDOMAIN when there are additional search-list candidates to try.
        let is_nxdomain = multi_cand
            && res.bytes.len() >= 12
            && ((res.bytes[3] & 0x0f) == 3)
            && PacketView::parse(&res.bytes).is_ok_and(|p| p.header.rcode == 3);
        last_res = Some(res);
        if !is_nxdomain {
            break;
        }
    }
    last_res.ok_or_else(|| QdigError::NoReply("no query candidates".into()))
}

fn execute_single_qname(
    cfg: &Config,
    servers: &[(SocketAddr, String)],
    qname: &str,
    pool: &mut TcpPool,
) -> Result<ExchangeResult, QdigError> {
    // Draw a single OS-seeded entropy word per query (instead of 3 separate RandomState syscalls).
    let entropy = next_entropy();
    let txid = (entropy & 0xffff) as u16;
    let wire_qname_owned: String;
    let wire_qname: &str = if cfg.bit_flip_0x20 {
        wire_qname_owned = randomize_qname_case(qname, entropy ^ 0xa076_1d64_78bd_642f);
        &wire_qname_owned
    } else {
        qname
    };
    let (cookie_bytes, sent_cookie) = prepare_cookie(cfg, entropy);
    let now = if cfg.tsig.is_some() { now_unix() } else { 0 };
    let spec = QuerySpec {
        id: txid,
        qname: wire_qname,
        qtype: cfg.qtype,
        qclass: cfg.qclass,
        rd: cfg.rd,
        ad: cfg.ad,
        cd: cfg.cd,
        edns: cfg.edns,
        udp_bufsize: cfg.udp_bufsize,
        do_bit: cfg.dnssec,
        nsid: cfg.nsid,
        subnet: cfg.subnet,
        cookie: cookie_bytes.as_deref(),
    };

    // Fast path: encode directly into stack [u8; 512] with zero heap allocation when TSIG is unused.
    let mut stack_q = [0u8; 512];
    let heap_q: Vec<u8>;
    let (query, req_mac): (&[u8], Option<Vec<u8>>) = if let Some(key) = cfg.tsig.as_ref() {
        let (q, mac) = encode_query_vec(&spec, Some(key), now)?;
        heap_q = q;
        (&heap_q, mac)
    } else {
        let n = encode_query(&mut stack_q, &spec)?;
        (&stack_q[..n], None)
    };

    let mut res = query_targets(servers, query, txid, wire_qname, cfg, pool)?;
    res.sent_cookie = sent_cookie;

    if let Some(key) = &cfg.tsig {
        let pkt = PacketView::parse(&res.bytes)?;
        match verify_tsig(&pkt, key, req_mac.as_deref().unwrap_or(&[]), now, false) {
            Ok(_) => {
                res.tsig_verified = Some(true);
            }
            Err(e) => {
                res.tsig_verified = Some(false);
                res.tsig_error = Some(e.to_string());
                res.warnings.push(format!("TSIG verification failed: {e}"));
            }
        }
    }

    Ok(res)
}

/// Executes an `AXFR` or `IXFR` zone transfer over TCP, streaming each verified frame
/// directly to `on_frame` for constant `O(1)` memory on large zones.
///
/// # Errors
/// Returns [`QdigError::NoReply`] or [`QdigError::Protocol`] on transport or framing errors.
pub fn execute_xfr_streaming<F>(cfg: &Config, mut on_frame: F) -> Result<(), QdigError>
where
    F: FnMut(ExchangeResult, &PacketView<'_>),
{
    let (servers, sys_warnings) = resolve_servers_with_warnings(cfg)?;
    let mut warnings = sys_warnings;
    if cfg.bind_addr.is_some() {
        warnings.push(bind_addr_tcp_warning("AXFR/IXFR TCP transfer"));
    }

    let entropy = next_entropy();
    let txid = (entropy & 0xffff) as u16;
    let wire_qname = if cfg.bit_flip_0x20 {
        randomize_qname_case(&cfg.qname, entropy ^ 0xa076_1d64_78bd_642f)
    } else {
        cfg.qname.clone()
    };
    let (cookie_bytes, sent_cookie) = prepare_cookie(cfg, entropy);
    let now = now_unix();
    let (query, req_mac) = encode_query_vec(
        &QuerySpec {
            id: txid,
            qname: &wire_qname,
            qtype: cfg.qtype,
            qclass: cfg.qclass,
            rd: false,
            ad: cfg.ad,
            cd: cfg.cd,
            edns: cfg.edns,
            udp_bufsize: cfg.udp_bufsize,
            do_bit: cfg.dnssec,
            nsid: cfg.nsid,
            subnet: cfg.subnet,
            cookie: cookie_bytes.as_deref(),
        },
        cfg.tsig.as_ref(),
        now,
    )?;

    // Precompute HMAC ipad/opad midstates once across all zone-transfer messages.
    let prepared_hmac = cfg
        .tsig
        .as_ref()
        .map(|k| PreparedHmac::new(k.alg, &k.secret));

    let mut last_err = String::from("no servers could be reached");
    for &(addr, ref label) in &servers {
        let start = Instant::now();
        let mut prev_mac = req_mac.clone().unwrap_or_default();
        let mut first_frame_warnings = std::mem::take(&mut warnings);
        match stream_xfr_tcp_streaming(
            addr,
            &query,
            txid,
            &wire_qname,
            cfg.qtype,
            cfg.qclass,
            cfg.bit_flip_0x20,
            cfg.timeout,
            |idx, bytes, pkt| {
                let mut msg_warnings = if idx == 0 {
                    std::mem::take(&mut first_frame_warnings)
                } else {
                    Vec::new()
                };
                let (tsig_verified, tsig_error) =
                    if let (Some(key), Some(hmac)) = (&cfg.tsig, &prepared_hmac) {
                        // RFC 8945 §5.3.1: subsequent transfer messages verify with timers-only chaining.
                        match verify_tsig_prepared(pkt, key, hmac, &prev_mac, now, idx > 0) {
                            Ok(mac) => {
                                prev_mac = mac;
                                (Some(true), None)
                            }
                            Err(e) => {
                                msg_warnings.push(format!("TSIG verification failed: {e}"));
                                (Some(false), Some(e.to_string()))
                            }
                        }
                    } else {
                        (None, None)
                    };
                let res = ExchangeResult {
                    bytes,
                    server_addr: addr,
                    server_label: label.clone(),
                    proto: Proto::Tcp,
                    elapsed: start.elapsed(),
                    truncated_fallback: false,
                    warnings: msg_warnings,
                    sent_cookie,
                    tsig_verified,
                    tsig_error,
                };
                on_frame(res, pkt);
            },
        ) {
            Ok(()) => return Ok(()),
            Err(e) => {
                warnings = first_frame_warnings;
                last_err = e.to_string();
            }
        }
    }
    Err(QdigError::NoReply(format!(
        "zone transfer failed; {last_err}"
    )))
}

/// Executes an `AXFR` or `IXFR` zone transfer over TCP, collecting all messages until closing SOA.
///
/// # Errors
/// Returns [`QdigError::NoReply`] or [`QdigError::Protocol`] on transport or framing errors.
pub fn execute_xfr(cfg: &Config) -> Result<Vec<ExchangeResult>, QdigError> {
    let mut results = Vec::new();
    execute_xfr_streaming(cfg, |res, _pkt| results.push(res))?;
    Ok(results)
}

#[allow(clippy::too_many_arguments)]
fn stream_xfr_tcp_streaming<F>(
    addr: SocketAddr,
    query: &[u8],
    txid: u16,
    qname: &str,
    qtype: u16,
    qclass: u16,
    exact_case: bool,
    timeout: Duration,
    mut on_msg: F,
) -> Result<(), QdigError>
where
    F: FnMut(usize, Vec<u8>, &PacketView<'_>),
{
    let mut stream = TcpStream::connect_timeout(&addr, timeout)
        .map_err(|e| QdigError::NoReply(e.to_string()))?;
    let _ = stream.set_nodelay(true);
    let _ = stream.set_write_timeout(Some(timeout));
    let _ = stream.set_read_timeout(Some(timeout));

    write_tcp_dns_frame(&mut stream, query).map_err(|e| QdigError::NoReply(e.to_string()))?;

    let mut received = 0usize;
    let mut soa_count = 0usize;
    let mut opening_soa_serial: Option<u32> = None;

    for idx in 0..MAX_XFR_MESSAGES {
        let mut rlen_b = [0u8; 2];
        match stream.read_exact(&mut rlen_b) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof && received > 0 => break,
            Err(e) => return Err(QdigError::NoReply(e.to_string())),
        }
        let rlen = usize::from(u16::from_be_bytes(rlen_b));
        if rlen == 0 {
            break;
        }
        let mut resp = vec![0u8; rlen];
        stream
            .read_exact(&mut resp)
            .map_err(|e| QdigError::NoReply(e.to_string()))?;

        // Parse once per XFR frame (validate + SOA check + TSIG + render all reuse this PacketView).
        let (rcode, last_is_opening_soa, single_ixfr_uptodate) = {
            let pkt = PacketView::parse(&resp)?;
            if idx == 0 {
                if !pkt.header.matches_id(txid) {
                    return Err(QdigError::Protocol("XFR response TXID mismatch".into()));
                }
                if !pkt.questions.is_empty() {
                    let matched = if exact_case {
                        pkt.matches_question_exact(qname, qtype, qclass)
                    } else {
                        pkt.matches_question(qname, qtype, qclass)
                    };
                    if !matched {
                        return Err(QdigError::Protocol("XFR response question mismatch".into()));
                    }
                }
            }

            let rcode = pkt.header.rcode;
            for rr in &pkt.answers {
                if rr.rtype == TYPE_SOA {
                    soa_count += 1;
                    if opening_soa_serial.is_none() {
                        opening_soa_serial =
                            extract_soa_serial_wire(pkt.raw, rr.rdata_offset, rr.rdata.len());
                    }
                }
            }
            let last_is_opening_soa = pkt.answers.last().is_some_and(|rr| {
                rr.rtype == TYPE_SOA
                    && extract_soa_serial_wire(pkt.raw, rr.rdata_offset, rr.rdata.len())
                        == opening_soa_serial
            });
            let single_ixfr_uptodate =
                qtype == TYPE_IXFR && idx == 0 && soa_count == 1 && pkt.answers.len() == 1;
            let bytes_copy = resp.clone();
            on_msg(idx, bytes_copy, &pkt);
            (rcode, last_is_opening_soa, single_ixfr_uptodate)
        };
        received += 1;

        if rcode != 0 || single_ixfr_uptodate || (soa_count >= 2 && last_is_opening_soa) {
            break;
        }
        if qtype == TYPE_AXFR && soa_count >= 2 {
            break;
        }
    }

    if received == 0 {
        return Err(QdigError::NoReply("empty zone transfer response".into()));
    }
    Ok(())
}

/// Writes a 2-byte big-endian length-prefixed DNS TCP frame without heap-allocating for `<= 512` B queries.
fn write_tcp_dns_frame(stream: &mut TcpStream, query: &[u8]) -> io::Result<()> {
    let len_prefix = (query.len() as u16).to_be_bytes();
    if query.len() <= 512 {
        let mut stack_frame = [0u8; 514];
        stack_frame[0..2].copy_from_slice(&len_prefix);
        stack_frame[2..2 + query.len()].copy_from_slice(query);
        stream.write_all(&stack_frame[..2 + query.len()])
    } else {
        let mut frame = Vec::with_capacity(2 + query.len());
        frame.extend_from_slice(&len_prefix);
        frame.extend_from_slice(query);
        stream.write_all(&frame)
    }
}

/// Executes iterative delegation trace (`+trace`), starting at `@server` or IPv4+IPv6 root hints.
///
/// # Errors
/// Returns [`QdigError::NoReply`] if a hop cannot reach any candidate nameserver.
pub fn execute_trace(cfg: &Config) -> Result<Vec<ExchangeResult>, QdigError> {
    let mut hops = Vec::new();
    let mut current_servers: Vec<(SocketAddr, String)> = if cfg.server.is_some() {
        resolve_servers(cfg)?
    } else {
        build_root_hints(cfg.ip_version, cfg.port)
    };
    let mut pool = TcpPool::new();
    let mut trace_cfg = cfg.clone();
    trace_cfg.rd = false; // iterative trace sends RD=0

    for _ in 0..20 {
        let entropy = next_entropy();
        let txid = (entropy & 0xffff) as u16;
        let wire_qname_owned: String;
        let wire_qname: &str = if trace_cfg.bit_flip_0x20 {
            wire_qname_owned =
                randomize_qname_case(&trace_cfg.qname, entropy ^ 0xa076_1d64_78bd_642f);
            &wire_qname_owned
        } else {
            &trace_cfg.qname
        };
        let (cookie_bytes, sent_cookie) = prepare_cookie(&trace_cfg, entropy);
        let mut stack_q = [0u8; 512];
        let qlen = encode_query(
            &mut stack_q,
            &QuerySpec {
                id: txid,
                qname: wire_qname,
                qtype: trace_cfg.qtype,
                qclass: trace_cfg.qclass,
                rd: false,
                ad: trace_cfg.ad,
                cd: trace_cfg.cd,
                edns: trace_cfg.edns,
                udp_bufsize: trace_cfg.udp_bufsize,
                do_bit: trace_cfg.dnssec,
                nsid: trace_cfg.nsid,
                subnet: trace_cfg.subnet,
                cookie: cookie_bytes.as_deref(),
            },
        )?;
        let mut res = query_targets(
            &current_servers,
            &stack_q[..qlen],
            txid,
            wire_qname,
            &trace_cfg,
            &mut pool,
        )?;
        res.sent_cookie = sent_cookie;
        let pkt = PacketView::parse(&res.bytes)?;
        let done = !pkt.answers.is_empty() || pkt.header.aa || pkt.authority.is_empty();

        let next_servers = if done {
            Vec::new()
        } else {
            extract_referral_servers(&pkt, &trace_cfg)
        };
        hops.push(res);
        if done || next_servers.is_empty() {
            break;
        }
        current_servers = next_servers;
    }

    Ok(hops)
}

fn extract_referral_servers(pkt: &PacketView<'_>, cfg: &Config) -> Vec<(SocketAddr, String)> {
    let mut ns_names = Vec::new();
    for rr in &pkt.authority {
        if rr.rtype == TYPE_NS {
            ns_names.push(pkt.format_rdata(rr));
        }
    }
    let mut out = Vec::new();
    for rr in &pkt.additional {
        let family_ok = (rr.rtype == TYPE_A && cfg.ip_version != IpVersion::V6)
            || (rr.rtype == TYPE_AAAA && cfg.ip_version != IpVersion::V4);
        if family_ok && ns_names.iter().any(|n| n.eq_ignore_ascii_case(&rr.name)) {
            if let Ok(ip) = pkt.format_rdata(rr).parse::<IpAddr>() {
                out.push((SocketAddr::new(ip, cfg.port), rr.name.clone()));
            }
        }
    }
    if !out.is_empty() {
        return out;
    }
    for ns in ns_names {
        let host = ns.trim_end_matches('.');
        if let Ok(iter) = (host, cfg.port).to_socket_addrs() {
            for sa in iter {
                if (cfg.ip_version != IpVersion::V6 || sa.is_ipv6())
                    && (cfg.ip_version != IpVersion::V4 || sa.is_ipv4())
                {
                    out.push((sa, ns.clone()));
                }
            }
        }
        if !out.is_empty() {
            break;
        }
    }
    out
}

fn query_targets(
    servers: &[(SocketAddr, String)],
    query: &[u8],
    txid: u16,
    wire_qname: &str,
    cfg: &Config,
    pool: &mut TcpPool,
) -> Result<ExchangeResult, QdigError> {
    let mut last_err = String::from("no servers could be reached");
    let exact_case = cfg.bit_flip_0x20;
    let force_tcp = cfg.use_tcp || cfg.qtype == TYPE_AXFR || cfg.qtype == TYPE_IXFR;

    for _attempt in 0..cfg.tries {
        for &(addr, ref label) in servers {
            let start = Instant::now();
            #[cfg(feature = "tls")]
            if cfg.use_tls {
                let sni = cfg.tls_hostname.as_deref().unwrap_or(label.as_str());
                let mut warnings = Vec::new();
                if cfg.bind_addr.is_some() {
                    warnings.push(bind_addr_tcp_warning("DoT (+tls)"));
                }
                match crate::tls::exchange_dot_pooled(
                    addr,
                    sni,
                    query,
                    txid,
                    wire_qname,
                    cfg.qtype,
                    cfg.qclass,
                    exact_case,
                    cfg.timeout,
                    cfg.keepopen,
                    &mut pool.tls,
                ) {
                    Ok(bytes) => {
                        return Ok(ExchangeResult {
                            bytes,
                            server_addr: addr,
                            server_label: label.clone(),
                            proto: Proto::Tls,
                            elapsed: start.elapsed(),
                            truncated_fallback: false,
                            warnings,
                            sent_cookie: None,
                            tsig_verified: None,
                            tsig_error: None,
                        });
                    }
                    Err(e) => last_err = e.to_string(),
                }
                continue;
            }
            #[cfg(feature = "tls")]
            if cfg.use_https {
                let host = cfg.tls_hostname.as_deref().unwrap_or(label.as_str());
                let mut warnings = Vec::new();
                if cfg.bind_addr.is_some() {
                    warnings.push(bind_addr_tcp_warning("DoH (+https)"));
                }
                match crate::tls::exchange_doh_pooled(
                    addr,
                    host,
                    &cfg.https_path,
                    query,
                    txid,
                    wire_qname,
                    cfg.qtype,
                    cfg.qclass,
                    exact_case,
                    cfg.timeout,
                    cfg.keepopen,
                    cfg.https_get,
                    &mut pool.tls,
                ) {
                    Ok(bytes) => {
                        return Ok(ExchangeResult {
                            bytes,
                            server_addr: addr,
                            server_label: label.clone(),
                            proto: Proto::Https,
                            elapsed: start.elapsed(),
                            truncated_fallback: false,
                            warnings,
                            sent_cookie: None,
                            tsig_verified: None,
                            tsig_error: None,
                        });
                    }
                    Err(e) => last_err = e.to_string(),
                }
                continue;
            }

            if force_tcp {
                let mut warnings = Vec::new();
                if cfg.bind_addr.is_some() {
                    warnings.push(bind_addr_tcp_warning("+tcp"));
                }
                match exchange_tcp(
                    addr,
                    query,
                    txid,
                    wire_qname,
                    cfg.qtype,
                    cfg.qclass,
                    exact_case,
                    cfg.timeout,
                    cfg.keepopen,
                    pool,
                ) {
                    Ok(bytes) => {
                        return Ok(ExchangeResult {
                            bytes,
                            server_addr: addr,
                            server_label: label.clone(),
                            proto: Proto::Tcp,
                            elapsed: start.elapsed(),
                            truncated_fallback: false,
                            warnings,
                            sent_cookie: None,
                            tsig_verified: None,
                            tsig_error: None,
                        });
                    }
                    Err(e) => last_err = e.to_string(),
                }
                continue;
            }

            match exchange_udp(
                addr,
                query,
                txid,
                wire_qname,
                cfg.qtype,
                cfg.qclass,
                exact_case,
                cfg.udp_bufsize,
                cfg.timeout,
                cfg.bind_addr,
            ) {
                Ok(bytes) => {
                    let is_tc = header_tc(&bytes);
                    if is_tc && !cfg.ignore_tc {
                        let mut warnings = Vec::new();
                        if cfg.bind_addr.is_some() {
                            warnings.push(
                                "source address (-b) was applied to UDP, but cannot be applied to TC=1 TCP fallback in zero-dependency mode".into(),
                            );
                        }
                        match exchange_tcp(
                            addr,
                            query,
                            txid,
                            wire_qname,
                            cfg.qtype,
                            cfg.qclass,
                            exact_case,
                            cfg.timeout,
                            cfg.keepopen,
                            pool,
                        ) {
                            Ok(tcp_bytes) => {
                                return Ok(ExchangeResult {
                                    bytes: tcp_bytes,
                                    server_addr: addr,
                                    server_label: label.clone(),
                                    proto: Proto::Tcp,
                                    elapsed: start.elapsed(),
                                    truncated_fallback: true,
                                    warnings,
                                    sent_cookie: None,
                                    tsig_verified: None,
                                    tsig_error: None,
                                });
                            }
                            Err(e) => {
                                last_err = format!("TCP fallback failed: {e}");
                                continue;
                            }
                        }
                    }
                    return Ok(ExchangeResult {
                        bytes,
                        server_addr: addr,
                        server_label: label.clone(),
                        proto: Proto::Udp,
                        elapsed: start.elapsed(),
                        truncated_fallback: false,
                        warnings: Vec::new(),
                        sent_cookie: None,
                        tsig_verified: None,
                        tsig_error: None,
                    });
                }
                Err(e) => last_err = e.to_string(),
            }
        }
    }
    Err(QdigError::NoReply(format!(
        "connection timed out; {last_err}"
    )))
}

#[allow(clippy::too_many_arguments)]
fn exchange_udp(
    addr: SocketAddr,
    query: &[u8],
    txid: u16,
    qname: &str,
    qtype: u16,
    qclass: u16,
    exact_case: bool,
    udp_bufsize: u16,
    timeout: Duration,
    bind_addr: Option<(IpAddr, u16)>,
) -> Result<Vec<u8>, QdigError> {
    let local = match bind_addr {
        Some((ip, port)) => SocketAddr::new(ip, port),
        None => {
            if addr.is_ipv4() {
                SocketAddr::from(([0, 0, 0, 0], 0))
            } else {
                SocketAddr::from(([0u16; 8], 0))
            }
        }
    };
    let sock = UdpSocket::bind(local).map_err(|e| QdigError::NoReply(e.to_string()))?;
    sock.send_to(query, addr)
        .map_err(|e| QdigError::NoReply(e.to_string()))?;

    let deadline = Instant::now().checked_add(timeout);
    let mut stack_buf = [0u8; 4096];
    let mut heap_buf;
    let recv_buf: &mut [u8] = if usize::from(udp_bufsize) > stack_buf.len() {
        heap_buf = vec![0u8; usize::from(udp_bufsize)];
        &mut heap_buf
    } else {
        &mut stack_buf
    };

    // RFC 5452 (+ optional 0x20): ignore spoofed packets whose TXID, QR, or Question does not match.
    loop {
        let rem = match deadline {
            Some(dl) => {
                let now = Instant::now();
                if now >= dl {
                    return Err(QdigError::NoReply("UDP timeout".into()));
                }
                dl - now
            }
            None => timeout,
        };
        let _ = sock.set_read_timeout(Some(rem));
        match sock.recv_from(recv_buf) {
            Ok((n, src)) => {
                if src != addr {
                    continue;
                }
                let slice = &recv_buf[..n];
                // Zero-allocation RFC 5452 header + Question 0 check (skips parsing RR sections here).
                if validate_reply_header_and_question(slice, txid, qname, qtype, qclass, exact_case)
                {
                    return Ok(slice.to_vec());
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(QdigError::NoReply(e.to_string())),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn exchange_tcp(
    addr: SocketAddr,
    query: &[u8],
    txid: u16,
    qname: &str,
    qtype: u16,
    qclass: u16,
    exact_case: bool,
    timeout: Duration,
    keepopen: bool,
    pool: &mut TcpPool,
) -> Result<Vec<u8>, QdigError> {
    let attempts = if keepopen && pool.streams.contains_key(&addr) {
        2
    } else {
        1
    };

    for attempt in 0..attempts {
        let reused = keepopen && pool.streams.contains_key(&addr);
        let mut stream = if reused {
            match pool.streams.remove(&addr) {
                Some(s) => s,
                None => TcpStream::connect_timeout(&addr, timeout)
                    .map_err(|e| QdigError::NoReply(e.to_string()))?,
            }
        } else {
            TcpStream::connect_timeout(&addr, timeout)
                .map_err(|e| QdigError::NoReply(e.to_string()))?
        };
        let _ = stream.set_nodelay(true);

        match send_recv_tcp_once(
            &mut stream,
            query,
            txid,
            qname,
            qtype,
            qclass,
            exact_case,
            timeout,
        ) {
            Ok(resp) => {
                if keepopen {
                    pool.streams.insert(addr, stream);
                }
                return Ok(resp);
            }
            Err(e) if reused && attempt + 1 < attempts => {
                let _ = e;
                continue;
            }
            Err(e) => return Err(e),
        }
    }
    Err(QdigError::NoReply("TCP exchange failed".into()))
}

#[allow(clippy::too_many_arguments)]
fn send_recv_tcp_once(
    stream: &mut TcpStream,
    query: &[u8],
    txid: u16,
    qname: &str,
    qtype: u16,
    qclass: u16,
    exact_case: bool,
    timeout: Duration,
) -> Result<Vec<u8>, QdigError> {
    let deadline = Instant::now().checked_add(timeout);
    let rem_time = || -> Result<Duration, QdigError> {
        match deadline {
            Some(dl) => {
                let now = Instant::now();
                if now >= dl {
                    Err(QdigError::NoReply("TCP timeout".into()))
                } else {
                    Ok(dl - now)
                }
            }
            None => Ok(timeout),
        }
    };

    let _ = stream.set_write_timeout(Some(rem_time()?));
    write_tcp_dns_frame(stream, query).map_err(|e| QdigError::NoReply(e.to_string()))?;

    let _ = stream.set_read_timeout(Some(rem_time()?));
    let mut rlen_b = [0u8; 2];
    stream
        .read_exact(&mut rlen_b)
        .map_err(|e| QdigError::NoReply(e.to_string()))?;
    let rlen = usize::from(u16::from_be_bytes(rlen_b));
    if rlen == 0 {
        return Err(QdigError::NoReply("empty TCP DNS response".into()));
    }
    let _ = stream.set_read_timeout(Some(rem_time()?));
    let mut resp = vec![0u8; rlen];
    stream
        .read_exact(&mut resp)
        .map_err(|e| QdigError::NoReply(e.to_string()))?;

    if !validate_reply_header_and_question(&resp, txid, qname, qtype, qclass, exact_case) {
        return Err(QdigError::Protocol(if exact_case {
            "TCP response does not match query TXID/question (or 0x20 case mismatch)".into()
        } else {
            "TCP response does not match query TXID/question".into()
        }));
    }
    Ok(resp)
}
