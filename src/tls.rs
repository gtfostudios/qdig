//! Optional DNS-over-TLS (RFC 7858) and DNS-over-HTTPS (RFC 8484) transports (`--features tls`).

use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};

use crate::error::QdigError;
use crate::wire::PacketView;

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

/// Executes a DNS-over-TLS (RFC 7858) exchange using default webpki root certificates.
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
    let cfg = build_client_config(&[b"dot"])?;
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

/// Executes a DNS-over-TLS (RFC 7858) exchange using a caller-supplied `ClientConfig`.
#[allow(clippy::too_many_arguments)]
///
/// # Errors
/// Returns [`QdigError::NoReply`] on I/O errors or [`QdigError::Protocol`] on malformed replies.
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
    let tcp = TcpStream::connect_timeout(&addr, remaining(deadline, timeout)?)
        .map_err(|e| QdigError::NoReply(e.to_string()))?;
    let _ = tcp.set_nodelay(true);
    let _ = tcp.set_read_timeout(Some(remaining(deadline, timeout)?));
    let _ = tcp.set_write_timeout(Some(remaining(deadline, timeout)?));

    let sni = parse_server_name(server_name, addr)?;
    let conn = ClientConnection::new(tls_cfg, sni)
        .map_err(|e| QdigError::Protocol(format!("TLS handshake init failed: {e}")))?;
    let mut tls = StreamOwned::new(conn, tcp);

    let len_prefix = (query.len() as u16).to_be_bytes();
    let mut frame = Vec::with_capacity(2 + query.len());
    frame.extend_from_slice(&len_prefix);
    frame.extend_from_slice(query);
    tls.write_all(&frame)
        .map_err(|e| QdigError::NoReply(format!("DoT write failed: {e}")))?;
    tls.flush()
        .map_err(|e| QdigError::NoReply(format!("DoT flush failed: {e}")))?;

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

/// Executes a DNS-over-HTTPS (RFC 8484 POST) exchange using default webpki root certificates.
#[allow(clippy::too_many_arguments)]
///
/// # Errors
/// Returns [`QdigError::NoReply`] on network failures or [`QdigError::Protocol`] on HTTP/DNS errors.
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
    let cfg = build_client_config(&[b"http/1.1"])?;
    exchange_doh_with_config(
        addr, host, path, cfg, query, txid, qname, qtype, qclass, exact_case, timeout,
    )
}

/// Executes a DNS-over-HTTPS (RFC 8484 POST) exchange using a caller-supplied `ClientConfig`.
#[allow(clippy::too_many_arguments)]
///
/// # Errors
/// Returns [`QdigError::NoReply`] on I/O failures or [`QdigError::Protocol`] on HTTP/DNS errors.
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
    let tcp = TcpStream::connect_timeout(&addr, remaining(deadline, timeout)?)
        .map_err(|e| QdigError::NoReply(e.to_string()))?;
    let _ = tcp.set_nodelay(true);
    let _ = tcp.set_read_timeout(Some(remaining(deadline, timeout)?));
    let _ = tcp.set_write_timeout(Some(remaining(deadline, timeout)?));

    let sni = parse_server_name(host, addr)?;
    let conn = ClientConnection::new(tls_cfg, sni)
        .map_err(|e| QdigError::Protocol(format!("TLS handshake init failed: {e}")))?;
    let mut tls = StreamOwned::new(conn, tcp);

    let req = format_doh_request(host, path, query);
    tls.write_all(&req)
        .map_err(|e| QdigError::NoReply(format!("DoH write failed: {e}")))?;
    tls.flush()
        .map_err(|e| QdigError::NoReply(format!("DoH flush failed: {e}")))?;

    let mut raw_http = Vec::with_capacity(1024);
    let mut chunk = [0u8; 4096];
    const MAX_HTTP_BYTES: usize = 256 * 1024;
    loop {
        let _ = tls
            .sock
            .set_read_timeout(Some(remaining(deadline, timeout)?));
        match tls.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                raw_http.extend_from_slice(&chunk[..n]);
                if raw_http.len() > MAX_HTTP_BYTES {
                    return Err(QdigError::Protocol("DoH response exceeds 256 KiB".into()));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof && !raw_http.is_empty() => {
                break;
            }
            Err(e) => return Err(QdigError::NoReply(format!("DoH read failed: {e}"))),
        }
    }

    let resp = parse_doh_response(&raw_http)?;
    verify_response(&resp, txid, qname, qtype, qclass, exact_case, "DoH")?;
    Ok(resp)
}

/// Builds an RFC 8484 HTTP/1.1 `POST` request frame.
#[must_use]
pub fn format_doh_request(host: &str, path: &str, query: &[u8]) -> Vec<u8> {
    let norm_path = if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    };
    let header = format!(
        "POST {norm_path} HTTP/1.1\r\n\
         Host: {host}\r\n\
         Content-Type: application/dns-message\r\n\
         Accept: application/dns-message\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         \r\n",
        query.len()
    );
    let mut out = Vec::with_capacity(header.len() + query.len());
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(query);
    out
}

/// Parses an HTTP/1.1 DoH response, handling `Content-Length` and chunked transfer encoding.
///
/// # Errors
/// Returns [`QdigError::Protocol`] on non-200 status or malformed HTTP framing.
pub fn parse_doh_response(raw: &[u8]) -> Result<Vec<u8>, QdigError> {
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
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
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if key == "content-length" {
                content_len = val.parse::<usize>().ok();
            } else if key == "transfer-encoding" && val.to_ascii_lowercase().contains("chunked") {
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
        let nl = data
            .windows(2)
            .position(|w| w == b"\r\n")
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
    let pkt = PacketView::parse(resp)?;
    if !pkt.header.matches_id(txid) {
        return Err(QdigError::Protocol(format!(
            "{proto_name} response TXID mismatch"
        )));
    }
    let matched = if exact_case {
        pkt.matches_question_exact(qname, qtype, qclass)
    } else {
        pkt.matches_question(qname, qtype, qclass)
    };
    if !matched {
        return Err(QdigError::Protocol(format!(
            "{proto_name} response does not match query question{}",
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
    use super::{build_client_config, format_doh_request, parse_doh_response};

    #[test]
    fn doh_http_framing_and_tls_config() {
        let req = format_doh_request("dns.example", "dns-query", b"\x00\x01hello");
        let text = String::from_utf8_lossy(&req);
        assert!(text.starts_with("POST /dns-query HTTP/1.1\r\n"));
        assert!(text.contains("Content-Type: application/dns-message\r\n"));
        assert!(text.contains("Content-Length: 7\r\n"));

        let ok = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nABCD";
        assert_eq!(parse_doh_response(ok).unwrap(), b"ABCD");

        let chunked =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nAB\r\n2\r\nCD\r\n0\r\n\r\n";
        assert_eq!(parse_doh_response(chunked).unwrap(), b"ABCD");

        let err = b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n";
        assert!(parse_doh_response(err).is_err());

        assert!(build_client_config(&[b"dot"]).is_ok());
    }
}
