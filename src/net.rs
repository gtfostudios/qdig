//! UDP/TCP DNS exchange with RFC 5452 TXID checks, TC=1 TCP fallback, and `+trace`.

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs, UdpSocket};
use std::time::{Duration, Instant};

use crate::cli::{Config, IpVersion};
use crate::error::QdigError;
use crate::resolv;
use crate::wire::{encode_query, PacketView, QuerySpec, TYPE_A, TYPE_AAAA, TYPE_NS};

/// Built-in public IANA root hint IPv4 addresses used when `+trace` omits `@server`.
const ROOT_HINTS_V4: &[Ipv4Addr] = &[
    Ipv4Addr::new(198, 41, 0, 4),     // a.root-servers.net
    Ipv4Addr::new(170, 247, 170, 2),  // b.root-servers.net
    Ipv4Addr::new(192, 33, 4, 12),    // c.root-servers.net
    Ipv4Addr::new(199, 7, 91, 13),    // d.root-servers.net
    Ipv4Addr::new(192, 203, 230, 10), // e.root-servers.net
    Ipv4Addr::new(192, 5, 5, 241),    // f.root-servers.net
];

/// Transport used for a completed DNS exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proto {
    Udp,
    Tcp,
}

impl Proto {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Udp => "UDP",
            Self::Tcp => "TCP",
        }
    }
}

/// Completed DNS wire exchange plus metadata.
#[derive(Debug, Clone)]
pub struct ExchangeResult {
    pub bytes: Vec<u8>,
    pub server_addr: SocketAddr,
    pub server_label: String,
    pub proto: Proto,
    pub elapsed: Duration,
    pub truncated_fallback: bool,
}

/// Generates an unpredictable 16-bit DNS transaction ID with zero external crates.
fn next_txid() -> u16 {
    let mut h = RandomState::new().build_hasher();
    h.write_u32(std::process::id());
    h.write_u128(Instant::now().elapsed().as_nanos());
    let s = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    h.write_u128(s);
    (h.finish() & 0xffff) as u16
}

/// Resolves target DNS servers from `@server` or system configuration.
///
/// # Errors
/// Returns [`QdigError::NoReply`] when `@server` cannot be resolved.
pub fn resolve_servers(cfg: &Config) -> Result<Vec<(SocketAddr, String)>, QdigError> {
    if let Some(srv) = &cfg.server {
        if let Ok(ip) = srv.parse::<IpAddr>() {
            return Ok(vec![(SocketAddr::new(ip, cfg.port), srv.clone())]);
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
        return Ok(addrs.into_iter().map(|a| (a, srv.clone())).collect());
    }

    Ok(resolv::system_nameservers(cfg.ip_version)
        .into_iter()
        .map(|ip| (SocketAddr::new(ip, cfg.port), ip.to_string()))
        .collect())
}

/// Executes a single configured DNS query (UDP with automatic `TC=1` TCP fallback, or direct TCP).
///
/// # Errors
/// Returns [`QdigError::NoReply`] (exit 9) if all servers/attempts time out or fail.
pub fn execute_query(cfg: &Config) -> Result<ExchangeResult, QdigError> {
    let servers = resolve_servers(cfg)?;
    let mut query_buf = [0u8; 512];
    let txid = next_txid();
    let qlen = encode_query(
        &mut query_buf,
        &QuerySpec {
            id: txid,
            qname: &cfg.qname,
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
        },
    )?;
    let query = &query_buf[..qlen];

    query_targets(
        &servers,
        query,
        txid,
        &cfg.qname,
        cfg.qtype,
        cfg.qclass,
        cfg.use_tcp,
        cfg.ignore_tc,
        cfg.udp_bufsize,
        cfg.timeout,
        cfg.tries,
        cfg.bind_addr,
    )
}

/// Executes iterative delegation trace (`+trace`), starting at `@server` or root hints.
///
/// # Errors
/// Returns [`QdigError::NoReply`] if a hop cannot reach any candidate nameserver.
pub fn execute_trace(cfg: &Config) -> Result<Vec<ExchangeResult>, QdigError> {
    let mut hops = Vec::new();
    let mut current_servers: Vec<(SocketAddr, String)> = if cfg.server.is_some() {
        resolve_servers(cfg)?
    } else {
        ROOT_HINTS_V4
            .iter()
            .map(|&ip| (SocketAddr::new(IpAddr::V4(ip), cfg.port), ip.to_string()))
            .collect()
    };

    for _ in 0..20 {
        let mut qbuf = [0u8; 512];
        let txid = next_txid();
        let qlen = encode_query(
            &mut qbuf,
            &QuerySpec {
                id: txid,
                qname: &cfg.qname,
                qtype: cfg.qtype,
                qclass: cfg.qclass,
                rd: false, // iterative trace sends RD=0
                ad: cfg.ad,
                cd: cfg.cd,
                edns: cfg.edns,
                udp_bufsize: cfg.udp_bufsize,
                do_bit: cfg.dnssec,
                nsid: cfg.nsid,
                subnet: cfg.subnet,
            },
        )?;
        let res = query_targets(
            &current_servers,
            &qbuf[..qlen],
            txid,
            &cfg.qname,
            cfg.qtype,
            cfg.qclass,
            cfg.use_tcp,
            cfg.ignore_tc,
            cfg.udp_bufsize,
            cfg.timeout,
            cfg.tries,
            cfg.bind_addr,
        )?;
        let pkt = PacketView::parse(&res.bytes)?;
        let done = !pkt.answers.is_empty() || pkt.header.aa || pkt.authority.is_empty();

        let next_servers = if done {
            Vec::new()
        } else {
            extract_referral_servers(&pkt, cfg)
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
    // Glue-less referral fallback via OS resolution.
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

#[allow(clippy::too_many_arguments)]
fn query_targets(
    servers: &[(SocketAddr, String)],
    query: &[u8],
    txid: u16,
    qname: &str,
    qtype: u16,
    qclass: u16,
    use_tcp: bool,
    ignore_tc: bool,
    udp_bufsize: u16,
    timeout: Duration,
    tries: u32,
    bind_addr: Option<(IpAddr, u16)>,
) -> Result<ExchangeResult, QdigError> {
    let mut last_err = String::from("no servers could be reached");
    for _attempt in 0..tries {
        for &(addr, ref label) in servers {
            let start = Instant::now();
            if use_tcp {
                match exchange_tcp(addr, query, txid, qname, qtype, qclass, timeout) {
                    Ok(bytes) => {
                        return Ok(ExchangeResult {
                            bytes,
                            server_addr: addr,
                            server_label: label.clone(),
                            proto: Proto::Tcp,
                            elapsed: start.elapsed(),
                            truncated_fallback: false,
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
                qname,
                qtype,
                qclass,
                udp_bufsize,
                timeout,
                bind_addr,
            ) {
                Ok(bytes) => {
                    let is_tc = PacketView::parse(&bytes).is_ok_and(|p| p.header.tc);
                    if is_tc && !ignore_tc {
                        match exchange_tcp(addr, query, txid, qname, qtype, qclass, timeout) {
                            Ok(tcp_bytes) => {
                                return Ok(ExchangeResult {
                                    bytes: tcp_bytes,
                                    server_addr: addr,
                                    server_label: label.clone(),
                                    proto: Proto::Tcp,
                                    elapsed: start.elapsed(),
                                    truncated_fallback: true,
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

    // RFC 5452: ignore spoofed/stray packets whose TXID, QR, or Question does not match.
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
                if let Ok(pkt) = PacketView::parse(slice) {
                    if pkt.header.matches_id(txid) && pkt.matches_question(qname, qtype, qclass) {
                        return Ok(slice.to_vec());
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(QdigError::NoReply(e.to_string())),
        }
    }
}

fn exchange_tcp(
    addr: SocketAddr,
    query: &[u8],
    txid: u16,
    qname: &str,
    qtype: u16,
    qclass: u16,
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

    let mut stream = TcpStream::connect_timeout(&addr, rem_time()?)
        .map_err(|e| QdigError::NoReply(e.to_string()))?;
    let _ = stream.set_nodelay(true);
    let _ = stream.set_write_timeout(Some(rem_time()?));

    let len_prefix = (query.len() as u16).to_be_bytes();
    let mut frame = Vec::with_capacity(2 + query.len());
    frame.extend_from_slice(&len_prefix);
    frame.extend_from_slice(query);
    stream
        .write_all(&frame)
        .map_err(|e| QdigError::NoReply(e.to_string()))?;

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

    let pkt = PacketView::parse(&resp)?;
    if !pkt.header.matches_id(txid) || !pkt.matches_question(qname, qtype, qclass) {
        return Err(QdigError::Protocol(
            "TCP response does not match query TXID/question".into(),
        ));
    }
    Ok(resp)
}
