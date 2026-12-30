//! Optional DNS-over-TLS (RFC 7858) and DNS-over-HTTPS (RFC 8484) transports (`--features tls`).

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

use crate::error::QdigError;
use crate::wire::validate_reply_header_and_question;

static DOT_CLIENT_CONFIG: OnceLock<Result<Arc<ClientConfig>, String>> = OnceLock::new();
static DOH_CLIENT_CONFIG: OnceLock<Result<Arc<ClientConfig>, String>> = OnceLock::new();

/// Persistent TLS connection pool for `+keepopen` across DoT and DoH batch/multi-query runs.
#[derive(Default)]
pub struct TlsPool {
    dot: HashMap<(SocketAddr, String), StreamOwned<ClientConnection, TcpStream>>,
    doh: HashMap<(SocketAddr, String), StreamOwned<ClientConnection, TcpStream>>,
}

impl std::fmt::Debug for TlsPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsPool")
            .field("dot_conns", &self.dot.len())
            .field("doh_conns", &self.doh.len())
            .finish()
    }
}

impl TlsPool {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
}

/// Returns a process-cached `ClientConfig` for DoT (`alpn = ["dot"]`), avoiding
/// rebuilding the ~140-anchor `webpki_roots` trust store on every query.
///
/// # Errors
/// Returns [`QdigError::Protocol`] if TLS provider initialization fails.
pub fn cached_dot_config() -> Result<Arc<ClientConfig>, QdigError> {
    DOT_CLIENT_CONFIG
        .get_or_init(|| build_client_config(&[b"dot"]).map_err(|e| e.to_string()))
        .as_ref()
        .map(Arc::clone)
        .map_err(|e| QdigError::Protocol(e.clone()))
}

/// Returns a process-cached `ClientConfig` for DoH (`alpn = ["http/1.1"]`).
///
/// # Errors
/// Returns [`QdigError::Protocol`] if TLS provider initialization fails.
pub fn cached_doh_config() -> Result<Arc<ClientConfig>, QdigError> {
    DOH_CLIENT_CONFIG
        .get_or_init(|| build_client_config(&[b"http/1.1"]).map_err(|e| e.to_string()))
        .as_ref()
        .map(Arc::clone)
        .map_err(|e| QdigError::Protocol(e.clone()))
}

/// Builds a default TLS client configuration trusting Mozilla roots via `webpki-roots`.
///
/// # Errors
/// Returns [`QdigError::Protocol`] if the crypto provider cannot be initialized.
pub fn build_client_config(alpn: &[&[u8]]) -> Result<Arc<ClientConfig>, QdigError> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    // Use ring provider to avoid requiring a C/CMake toolchain for the optional `tls` feature.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| QdigError::Protocol(format!("TLS init failed: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    if !alpn.is_empty() {
        cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    }
    Ok(Arc::new(cfg))
}

fn parse_server_name(host: &str, addr: SocketAddr) -> Result<ServerName<'static>, QdigError> {
    let trimmed = host.trim_end_matches('.');
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        Ok(ServerName::IpAddress(ip.into()))
    } else if !trimmed.is_empty() {
        ServerName::try_from(trimmed.to_string())
            .map_err(|_| QdigError::Usage(format!("invalid TLS server name: '{trimmed}'")))
    } else {
        Ok(ServerName::IpAddress(addr.ip().into()))
    }
}

fn remaining(deadline: Option<Instant>, fallback: Duration) -> Result<Duration, QdigError> {
    match deadline {
        Some(dl) => {
            let now = Instant::now();
            if now >= dl {
                Err(QdigError::NoReply("TLS timeout".into()))
            } else {
                Ok(dl - now)
            }
        }
        None => Ok(fallback),
    }
}

fn open_tls_stream(
    addr: SocketAddr,
    server_name: &str,
    tls_cfg: Arc<ClientConfig>,
    deadline: Option<Instant>,
    timeout: Duration,
) -> Result<StreamOwned<ClientConnection, TcpStream>, QdigError> {
    let tcp = TcpStream::connect_timeout(&addr, remaining(deadline, timeout)?)
        .map_err(|e| QdigError::NoReply(e.to_string()))?;
    let _ = tcp.set_nodelay(true);
    let _ = tcp.set_read_timeout(Some(remaining(deadline, timeout)?));
    let _ = tcp.set_write_timeout(Some(remaining(deadline, timeout)?));
    let sni = parse_server_name(server_name, addr)?;
    let conn = ClientConnection::new(tls_cfg, sni)
        .map_err(|e| QdigError::Protocol(format!("TLS handshake init failed: {e}")))?;
    Ok(StreamOwned::new(conn, tcp))
}

fn write_dot_frame(
    tls: &mut StreamOwned<ClientConnection, TcpStream>,
    query: &[u8],
) -> io::Result<()> {
    let len_prefix = (query.len() as u16).to_be_bytes();
    if query.len() <= 512 {
        let mut stack = [0u8; 514];
        stack[0..2].copy_from_slice(&len_prefix);
        stack[2..2 + query.len()].copy_from_slice(query);
        tls.write_all(&stack[..2 + query.len()])?;
    } else {
        let mut frame = Vec::with_capacity(2 + query.len());
        frame.extend_from_slice(&len_prefix);
        frame.extend_from_slice(query);
        tls.write_all(&frame)?;
    }
    tls.flush()
}

/// Executes a DNS-over-TLS (RFC 7858) exchange using cached webpki root certificates.
///
/// # Errors
/// Returns [`QdigError::NoReply`] on connection/I/O failures or [`QdigError::Protocol`] on bad frames.
#[allow(clippy::too_many_arguments)]
pub fn exchange_dot(
    addr: SocketAddr,
    server_name: &str,
    query: &[u8],
    txid: u16,
    qname: &str,
    qtype: u16,
    qclass: u16,
    exact_case: bool,
    timeout: Duration,
) -> Result<Vec<u8>, QdigError> {
    let cfg = cached_dot_config()?;
    exchange_dot_with_config(
        addr,
        server_name,
        cfg,
        query,
        txid,
        qname,
        qtype,
        qclass,
        exact_case,
        timeout,
    )
}

/// Executes a DNS-over-TLS exchange, reusing a pooled TLS connection when `keepopen` is enabled.
///
/// # Errors
/// Returns [`QdigError::NoReply`] on I/O errors or [`QdigError::Protocol`] on malformed replies.
#[allow(clippy::too_many_arguments)]
pub fn exchange_dot_pooled(
    addr: SocketAddr,
    server_name: &str,
    query: &[u8],
    txid: u16,
    qname: &str,
    qtype: u16,
    qclass: u16,
    exact_case: bool,
    timeout: Duration,
    keepopen: bool,
    pool: &mut TlsPool,
) -> Result<Vec<u8>, QdigError> {
    let cfg = cached_dot_config()?;
    if !keepopen {
        return exchange_dot_with_config(
            addr,
            server_name,
            cfg,
            query,
            txid,
            qname,
            qtype,
            qclass,
            exact_case,
            timeout,
        );
    }
    let key = (addr, server_name.to_string());
    let attempts = if pool.dot.contains_key(&key) { 2 } else { 1 };
    for attempt in 0..attempts {
        let deadline = Instant::now().checked_add(timeout);
        let reused = pool.dot.contains_key(&key);
        let mut tls = if let Some(s) = pool.dot.remove(&key) {
            s
        } else {
            open_tls_stream(addr, server_name, Arc::clone(&cfg), deadline, timeout)?
        };
        match dot_roundtrip(
            &mut tls, query, txid, qname, qtype, qclass, exact_case, deadline, timeout,
        ) {
            Ok(resp) => {
                pool.dot.insert(key, tls);
                return Ok(resp);
            }
            Err(_) if reused && attempt + 1 < attempts => continue,
            Err(e) => return Err(e),
        }
    }
    Err(QdigError::NoReply("DoT exchange failed".into()))
}

/// Executes a DNS-over-TLS (RFC 7858) exchange using a caller-supplied `ClientConfig`.
///
/// # Errors
/// Returns [`QdigError::NoReply`] on I/O errors or [`QdigError::Protocol`] on malformed replies.
#[allow(clippy::too_many_arguments)]
pub fn exchange_dot_with_config(
    addr: SocketAddr,
    server_name: &str,
    tls_cfg: Arc<ClientConfig>,
    query: &[u8],
    txid: u16,
    qname: &str,
    qtype: u16,
    qclass: u16,
    exact_case: bool,
    timeout: Duration,
) -> Result<Vec<u8>, QdigError> {
    let deadline = Instant::now().checked_add(timeout);
    let mut tls = open_tls_stream(addr, server_name, tls_cfg, deadline, timeout)?;
    dot_roundtrip(
        &mut tls, query, txid, qname, qtype, qclass, exact_case, deadline, timeout,
    )
}

#[allow(clippy::too_many_arguments)]
fn dot_roundtrip(
    tls: &mut StreamOwned<ClientConnection, TcpStream>,
    query: &[u8],
    txid: u16,
    qname: &str,
    qtype: u16,
    qclass: u16,
    exact_case: bool,
    deadline: Option<Instant>,
    timeout: Duration,
) -> Result<Vec<u8>, QdigError> {
    let _ = tls
        .sock
        .set_write_timeout(Some(remaining(deadline, timeout)?));
    write_dot_frame(tls, query)
        .map_err(|e| QdigError::NoReply(format!("DoT write failed: {e}")))?;

    let _ = tls
        .sock
        .set_read_timeout(Some(remaining(deadline, timeout)?));
    let mut rlen_b = [0u8; 2];
    tls.read_exact(&mut rlen_b)
        .map_err(|e| QdigError::NoReply(format!("DoT read failed: {e}")))?;
    let rlen = usize::from(u16::from_be_bytes(rlen_b));
    if rlen == 0 {
        return Err(QdigError::NoReply("empty DoT DNS response".into()));
    }
    let mut resp = vec![0u8; rlen];
    tls.read_exact(&mut resp)
        .map_err(|e| QdigError::NoReply(format!("DoT body read failed: {e}")))?;

    verify_response(&resp, txid, qname, qtype, qclass, exact_case, "DoT")?;
    Ok(resp)
}

/// Executes a DNS-over-HTTPS (RFC 8484 POST) exchange using cached webpki root certificates.
///
/// # Errors
/// Returns [`QdigError::NoReply`] on network failures or [`QdigError::Protocol`] on HTTP/DNS errors.
#[allow(clippy::too_many_arguments)]
pub fn exchange_doh(
    addr: SocketAddr,
    host: &str,
    path: &str,
    query: &[u8],
    txid: u16,
    qname: &str,
    qtype: u16,
    qclass: u16,
    exact_case: bool,
    timeout: Duration,
) -> Result<Vec<u8>, QdigError> {
    let cfg = cached_doh_config()?;
    exchange_doh_with_config(
        addr, host, path, cfg, query, txid, qname, qtype, qclass, exact_case, timeout,
    )
}

/// Executes a DNS-over-HTTPS exchange with optional HTTP/1.1 Keep-Alive TLS pooling (`+keepopen`).
///
/// # Errors
/// Returns [`QdigError::NoReply`] on I/O failures or [`QdigError::Protocol`] on HTTP/DNS errors.
#[allow(clippy::too_many_arguments)]
pub fn exchange_doh_pooled(
    addr: SocketAddr,
    host: &str,
    path: &str,
    query: &[u8],
    txid: u16,
    qname: &str,
    qtype: u16,
    qclass: u16,
    exact_case: bool,
    timeout: Duration,
    keepopen: bool,
    use_get: bool,
    pool: &mut TlsPool,
) -> Result<Vec<u8>, QdigError> {
    let cfg = cached_doh_config()?;
    if !keepopen {
        return if use_get {
            exchange_doh_get_with_config(
                addr, host, path, cfg, query, txid, qname, qtype, qclass, exact_case, timeout,
            )
        } else {
            exchange_doh_with_config(
                addr, host, path, cfg, query, txid, qname, qtype, qclass, exact_case, timeout,
            )
        };
    }
    let key = (addr, host.to_string());
    let attempts = if pool.doh.contains_key(&key) { 2 } else { 1 };
    for attempt in 0..attempts {
        let deadline = Instant::now().checked_add(timeout);
        let reused = pool.doh.contains_key(&key);
        let mut tls = if let Some(s) = pool.doh.remove(&key) {
            s
        } else {
            open_tls_stream(addr, host, Arc::clone(&cfg), deadline, timeout)?
        };
        match doh_roundtrip(
            &mut tls, host, path, query, txid, qname, qtype, qclass, exact_case, true, use_get,
            deadline, timeout,
        ) {
            Ok((resp, server_kept_alive)) => {
                if server_kept_alive {
                    pool.doh.insert(key, tls);
                }
                return Ok(resp);
            }
            Err(_) if reused && attempt + 1 < attempts => continue,
            Err(e) => return Err(e),
        }
    }
    Err(QdigError::NoReply("DoH exchange failed".into()))
}

/// Executes a DNS-over-HTTPS (RFC 8484 POST) exchange using a caller-supplied `ClientConfig`.
///
/// # Errors
/// Returns [`QdigError::NoReply`] on I/O failures or [`QdigError::Protocol`] on HTTP/DNS errors.
#[allow(clippy::too_many_arguments)]
pub fn exchange_doh_with_config(
    addr: SocketAddr,
    host: &str,
    path: &str,
    tls_cfg: Arc<ClientConfig>,
    query: &[u8],
    txid: u16,
    qname: &str,
    qtype: u16,
    qclass: u16,
    exact_case: bool,
    timeout: Duration,
) -> Result<Vec<u8>, QdigError> {
    let deadline = Instant::now().checked_add(timeout);
    let mut tls = open_tls_stream(addr, host, tls_cfg, deadline, timeout)?;
    let (resp, _) = doh_roundtrip(
        &mut tls, host, path, query, txid, qname, qtype, qclass, exact_case, false, false,
        deadline, timeout,
    )?;
    Ok(resp)
}

/// Executes a DNS-over-HTTPS (RFC 8484 GET with `base64url`) exchange using a caller-supplied `ClientConfig`.
///
/// # Errors
/// Returns [`QdigError::NoReply`] on I/O failures or [`QdigError::Protocol`] on HTTP/DNS errors.
#[allow(clippy::too_many_arguments)]
pub fn exchange_doh_get_with_config(
    addr: SocketAddr,
    host: &str,
    path: &str,
    tls_cfg: Arc<ClientConfig>,
    query: &[u8],
    txid: u16,
    qname: &str,
    qtype: u16,
    qclass: u16,
    exact_case: bool,
    timeout: Duration,
) -> Result<Vec<u8>, QdigError> {
    let deadline = Instant::now().checked_add(timeout);
    let mut tls = open_tls_stream(addr, host, tls_cfg, deadline, timeout)?;
    let (resp, _) = doh_roundtrip(
        &mut tls, host, path, query, txid, qname, qtype, qclass, exact_case, false, true, deadline,
        timeout,
    )?;
    Ok(resp)
}

#[allow(clippy::too_many_arguments)]
fn doh_roundtrip(
    tls: &mut StreamOwned<ClientConnection, TcpStream>,
    host: &str,
    path: &str,
    query: &[u8],
    txid: u16,
    qname: &str,
    qtype: u16,
    qclass: u16,
    exact_case: bool,
    keep_alive: bool,
    use_get: bool,
    deadline: Option<Instant>,
    timeout: Duration,
) -> Result<(Vec<u8>, bool), QdigError> {
    let _ = tls
        .sock
        .set_write_timeout(Some(remaining(deadline, timeout)?));
    let req = if use_get {
        format_doh_get_request_conn(host, path, query, keep_alive)
    } else {
        format_doh_request_conn(host, path, query, keep_alive)
    };
    tls.write_all(&req)
        .map_err(|e| QdigError::NoReply(format!("DoH write failed: {e}")))?;
    tls.flush()
        .map_err(|e| QdigError::NoReply(format!("DoH flush failed: {e}")))?;

    let mut raw_http = Vec::with_capacity(1024);
    let mut chunk = [0u8; 4096];
    const MAX_HTTP_BYTES: usize = 256 * 1024;
    let mut header_end: Option<usize> = None;
    let mut expected_content_len: Option<usize> = None;
    let mut is_chunked = false;
    let mut server_close = !keep_alive;

    loop {
        if let Some(he) = header_end {
            let body = &raw_http[he + 4..];
            if let Some(cl) = expected_content_len {
                if body.len() >= cl {
                    break;
                }
            } else if is_chunked && chunked_is_complete(body) {
                break;
            }
        }
        let _ = tls
            .sock
            .set_read_timeout(Some(remaining(deadline, timeout)?));
        match tls.read(&mut chunk) {
            Ok(0) => {
                server_close = true;
                break;
            }
            Ok(n) => {
                raw_http.extend_from_slice(&chunk[..n]);
                if raw_http.len() > MAX_HTTP_BYTES {
                    return Err(QdigError::Protocol("DoH response exceeds 256 KiB".into()));
                }
                if header_end.is_none() {
                    if let Some(pos) = find_subslice_bytes(&raw_http, b"\r\n\r\n") {
                        header_end = Some(pos);
                        if let Ok(head) = std::str::from_utf8(&raw_http[..pos]) {
                            for line in head.split("\r\n").skip(1) {
                                if let Some((k, v)) = line.split_once(':') {
                                    let k = k.trim();
                                    let v = v.trim();
                                    if k.eq_ignore_ascii_case("content-length") {
                                        expected_content_len = v.parse::<usize>().ok();
                                    } else if k.eq_ignore_ascii_case("transfer-encoding")
                                        && v.to_ascii_lowercase().contains("chunked")
                                    {
                                        is_chunked = true;
                                    } else if k.eq_ignore_ascii_case("connection")
                                        && v.eq_ignore_ascii_case("close")
                                    {
                                        server_close = true;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof && !raw_http.is_empty() => {
                server_close = true;
                break;
            }
            Err(e) => return Err(QdigError::NoReply(format!("DoH read failed: {e}"))),
        }
    }

    let resp = parse_doh_response(&raw_http)?;
    verify_response(&resp, txid, qname, qtype, qclass, exact_case, "DoH")?;
    let can_reuse = keep_alive && !server_close && (expected_content_len.is_some() || is_chunked);
    Ok((resp, can_reuse))
}

fn chunked_is_complete(mut data: &[u8]) -> bool {
    loop {
        let Some(nl) = find_subslice_bytes(data, b"\r\n") else {
            return false;
        };
        let Ok(size_str) = std::str::from_utf8(&data[..nl]) else {
            return false;
        };
        let size_s = size_str.split(';').next().unwrap_or("").trim();
        let Ok(size) = usize::from_str_radix(size_s, 16) else {
            return false;
        };
        data = &data[nl + 2..];
        if size == 0 {
            return data.starts_with(b"\r\n");
        }
        if data.len() < size + 2 {
            return false;
        }
        data = &data[size + 2..];
    }
}

/// Builds an RFC 8484 HTTP/1.1 `POST` request frame (`Connection: close`).
#[must_use]
pub fn format_doh_request(host: &str, path: &str, query: &[u8]) -> Vec<u8> {
    format_doh_request_conn(host, path, query, false)
}

/// Builds an RFC 8484 §4.1 HTTP/1.1 `GET` request frame with `dns=<base64url>` (`Connection: close`).
#[must_use]
pub fn format_doh_get_request(host: &str, path: &str, query: &[u8]) -> Vec<u8> {
    format_doh_get_request_conn(host, path, query, false)
}

fn format_doh_get_request_conn(host: &str, path: &str, query: &[u8], keep_alive: bool) -> Vec<u8> {
    let b64url = crate::enc::base64url_encode_nopad(query);
    let conn = if keep_alive { "keep-alive" } else { "close" };
    let sep = if path.contains('?') { '&' } else { '?' };
    let mut out = Vec::with_capacity(140 + host.len() + path.len() + b64url.len());
    out.extend_from_slice(b"GET ");
    if !path.starts_with('/') {
        out.push(b'/');
    }
    out.extend_from_slice(path.as_bytes());
    out.push(sep as u8);
    out.extend_from_slice(b"dns=");
    out.extend_from_slice(b64url.as_bytes());
    out.extend_from_slice(b" HTTP/1.1\r\nHost: ");
    out.extend_from_slice(host.as_bytes());
    out.extend_from_slice(b"\r\nAccept: application/dns-message\r\nConnection: ");
    out.extend_from_slice(conn.as_bytes());
    out.extend_from_slice(b"\r\n\r\n");
    out
}

fn format_doh_request_conn(host: &str, path: &str, query: &[u8], keep_alive: bool) -> Vec<u8> {
    let norm_path = if path.starts_with('/') { path } else { "" };
    let conn = if keep_alive { "keep-alive" } else { "close" };
    let mut out = Vec::with_capacity(160 + host.len() + path.len() + query.len());
    out.extend_from_slice(b"POST ");
    if norm_path.is_empty() {
        out.push(b'/');
        out.extend_from_slice(path.as_bytes());
    } else {
        out.extend_from_slice(norm_path.as_bytes());
    }
    out.extend_from_slice(b" HTTP/1.1\r\nHost: ");
    out.extend_from_slice(host.as_bytes());
    out.extend_from_slice(
        b"\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: ",
    );
    let _ = write!(out, "{}", query.len());
    out.extend_from_slice(b"\r\nConnection: ");
    out.extend_from_slice(conn.as_bytes());
    out.extend_from_slice(b"\r\n\r\n");
    out.extend_from_slice(query);
    out
}

#[inline]
fn find_subslice_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    #[cfg(feature = "simd")]
    {
        qdig_simd::find_subslice(haystack, needle)
    }
    #[cfg(not(feature = "simd"))]
    {
        haystack.windows(needle.len()).position(|w| w == needle)
    }
}

/// Parses an HTTP/1.1 DoH response, handling `Content-Length` and chunked transfer encoding.
///
/// # Errors
/// Returns [`QdigError::Protocol`] on non-200 status or malformed HTTP framing.
pub fn parse_doh_response(raw: &[u8]) -> Result<Vec<u8>, QdigError> {
    let split = find_subslice_bytes(raw, b"\r\n\r\n")
        .ok_or_else(|| QdigError::Protocol("malformed DoH HTTP response".into()))?;
    let head = std::str::from_utf8(&raw[..split])
        .map_err(|_| QdigError::Protocol("non-UTF-8 DoH HTTP headers".into()))?;
    let body = &raw[split + 4..];

    let mut lines = head.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| QdigError::Protocol("empty DoH HTTP status line".into()))?;
    let status_code = status_line
        .split_ascii_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| QdigError::Protocol(format!("invalid DoH HTTP status: {status_line}")))?;
    if status_code != 200 {
        return Err(QdigError::Protocol(format!(
            "DoH server returned HTTP {status_code}"
        )));
    }

    let mut content_len = None;
    let mut chunked = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            let val = v.trim();
            if key.eq_ignore_ascii_case("content-length") {
                content_len = val.parse::<usize>().ok();
            } else if key.eq_ignore_ascii_case("transfer-encoding")
                && val.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            }
        }
    }

    if chunked {
        decode_chunked(body)
    } else if let Some(len) = content_len {
        if body.len() < len {
            return Err(QdigError::Protocol("truncated DoH HTTP body".into()));
        }
        Ok(body[..len].to_vec())
    } else {
        Ok(body.to_vec())
    }
}

fn decode_chunked(mut data: &[u8]) -> Result<Vec<u8>, QdigError> {
    let mut out = Vec::new();
    loop {
        let nl = find_subslice_bytes(data, b"\r\n")
            .ok_or_else(|| QdigError::Protocol("malformed chunked DoH body".into()))?;
        let size_s = std::str::from_utf8(&data[..nl])
            .map_err(|_| QdigError::Protocol("invalid chunk size".into()))?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let size = usize::from_str_radix(size_s, 16)
            .map_err(|_| QdigError::Protocol("invalid hex chunk size".into()))?;
        data = &data[nl + 2..];
        if size == 0 {
            break;
        }
        if data.len() < size + 2 {
            return Err(QdigError::Protocol("truncated DoH chunk".into()));
        }
        out.extend_from_slice(&data[..size]);
        data = &data[size + 2..];
    }
    Ok(out)
}

fn verify_response(
    resp: &[u8],
    txid: u16,
    qname: &str,
    qtype: u16,
    qclass: u16,
    exact_case: bool,
    proto_name: &str,
) -> Result<(), QdigError> {
    if !validate_reply_header_and_question(resp, txid, qname, qtype, qclass, exact_case) {
        return Err(QdigError::Protocol(format!(
            "{proto_name} response does not match query TXID/question{}",
            if exact_case {
                " (0x20 case mismatch)"
            } else {
                ""
            }
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        build_client_config, cached_doh_config, cached_dot_config, format_doh_get_request,
        format_doh_request, parse_doh_response,
    };

    #[test]
    fn doh_http_framing_and_tls_config() {
        let req = format_doh_request("dns.example", "dns-query", b"\x00\x01hello");
        let text = String::from_utf8_lossy(&req);
        assert!(text.starts_with("POST /dns-query HTTP/1.1\r\n"));
        assert!(text.contains("Content-Type: application/dns-message\r\n"));
        assert!(text.contains("Content-Length: 7\r\n"));

        let get_req = format_doh_get_request("dns.example", "dns-query", &[0xfb, 0xff, 0xfe]);
        let get_text = String::from_utf8_lossy(&get_req);
        assert!(get_text.starts_with("GET /dns-query?dns=-__- HTTP/1.1\r\n"));
        assert!(get_text.contains("Accept: application/dns-message\r\n"));

        let ok = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nABCD";
        assert_eq!(parse_doh_response(ok).unwrap(), b"ABCD");

        let chunked =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nAB\r\n2\r\nCD\r\n0\r\n\r\n";
        assert_eq!(parse_doh_response(chunked).unwrap(), b"ABCD");

        let err = b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n";
        assert!(parse_doh_response(err).is_err());

        assert!(build_client_config(&[b"dot"]).is_ok());
        assert!(std::sync::Arc::ptr_eq(
            &cached_dot_config().unwrap(),
            &cached_dot_config().unwrap()
        ));
        assert!(std::sync::Arc::ptr_eq(
            &cached_doh_config().unwrap(),
            &cached_doh_config().unwrap()
        ));
    }
}
