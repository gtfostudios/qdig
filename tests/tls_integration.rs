//! Optional DoT (RFC 7858) and DoH (RFC 8484) integration tests (`--features tls`).
#![cfg(feature = "tls")]

use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::Command;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use qdig::enc::base64url_encode_nopad;
use qdig::tls::{
    exchange_doh_get_with_config, exchange_doh_with_config, exchange_dot_with_config,
    parse_doh_response,
};
use qdig::wire::{encode_query_vec, PacketView, QuerySpec, CLASS_IN, TYPE_A};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore, ServerConfig, ServerConnection, StreamOwned};

fn build_a_reply(req: &[u8], ip: [u8; 4]) -> Vec<u8> {
    let mut pos = 12;
    while pos < req.len() && req[pos] != 0 {
        pos += 1 + usize::from(req[pos]);
    }
    let qe = pos + 5;
    let mut resp = Vec::with_capacity(qe + 16);
    resp.extend_from_slice(&req[0..2]); // ID
    resp.extend_from_slice(&0x8180u16.to_be_bytes());
    resp.extend_from_slice(&1u16.to_be_bytes()); // QD
    resp.extend_from_slice(&1u16.to_be_bytes()); // AN
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&req[12..qe]);
    resp.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
    resp.extend_from_slice(&ip);
    resp
}

fn generate_ephemeral_tls_pair() -> Option<(Arc<ClientConfig>, Arc<ServerConfig>)> {
    let dir = std::env::temp_dir().join(format!("qdig_tls_test_{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let key_path = dir.join("key.der");
    let cert_path = dir.join("cert.der");
    let ok = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=localhost",
            "-addext",
            "subjectAltName=DNS:localhost,IP:127.0.0.1",
            "-keyout",
            key_path.to_str()?,
            "-out",
            cert_path.to_str()?,
            "-outform",
            "DER",
            "-keyform",
            "DER",
        ])
        .output()
        .ok()
        .is_some_and(|o| o.status.success());
    if !ok {
        let _ = std::fs::remove_dir_all(&dir);
        return None;
    }

    let cert_bytes = std::fs::read(&cert_path).ok()?;
    let key_bytes = std::fs::read(&key_path).ok()?;
    let _ = std::fs::remove_dir_all(&dir);

    let cert = CertificateDer::from(cert_bytes);
    let key = PrivateKeyDer::try_from(key_bytes).ok()?;

    let mut roots = RootCertStore::empty();
    roots.add(cert.clone()).ok()?;
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());

    let client_cfg = Arc::new(
        ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .ok()?
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );
    let server_cfg = Arc::new(
        ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .ok()?
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .ok()?,
    );
    Some((client_cfg, server_cfg))
}

#[test]
fn dot_and_doh_loopback_tls_roundtrip() {
    let Some((client_cfg, server_cfg)) = generate_ephemeral_tls_pair() else {
        eprintln!("skipping loopback TLS handshake test (openssl unavailable)");
        return;
    };

    // 1. DoT (RFC 7858) loopback test.
    let dot_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let dot_addr = dot_listener.local_addr().unwrap();
    let dot_srv_cfg = server_cfg.clone();
    let h_dot = thread::spawn(move || {
        let (sock, _) = dot_listener.accept().unwrap();
        let conn = ServerConnection::new(dot_srv_cfg).unwrap();
        let mut tls = StreamOwned::new(conn, sock);
        let mut lb = [0u8; 2];
        tls.read_exact(&mut lb).unwrap();
        let len = usize::from(u16::from_be_bytes(lb));
        let mut req = vec![0u8; len];
        tls.read_exact(&mut req).unwrap();
        let resp = build_a_reply(&req, [192, 0, 2, 85]);
        tls.write_all(&(resp.len() as u16).to_be_bytes()).unwrap();
        tls.write_all(&resp).unwrap();
        tls.flush().unwrap();
    });

    let (q, _) = encode_query_vec(
        &QuerySpec {
            id: 0x3344,
            qname: "dot.example.",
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
        None,
        0,
    )
    .unwrap();
    let dot_resp = exchange_dot_with_config(
        dot_addr,
        "localhost",
        client_cfg.clone(),
        &q,
        0x3344,
        "dot.example.",
        TYPE_A,
        CLASS_IN,
        false,
        Duration::from_secs(5),
    )
    .unwrap();
    let dot_pkt = PacketView::parse(&dot_resp).unwrap();
    assert_eq!(dot_pkt.format_rdata(&dot_pkt.answers[0]), "192.0.2.85");
    h_dot.join().unwrap();

    // 2. DoH (RFC 8484 POST) loopback test.
    let doh_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let doh_addr = doh_listener.local_addr().unwrap();
    let doh_srv_cfg = server_cfg.clone();
    let h_doh = thread::spawn(move || {
        let (sock, _) = doh_listener.accept().unwrap();
        let conn = ServerConnection::new(doh_srv_cfg).unwrap();
        let mut tls = StreamOwned::new(conn, sock);
        let mut buf = Vec::new();
        let mut tmp = [0u8; 2048];
        let split = loop {
            let n = tls.read(&mut tmp).unwrap();
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
        };
        let head = String::from_utf8_lossy(&buf[..split]).to_string();
        assert!(head.starts_with("POST /dns-query HTTP/1.1\r\n"));
        let cl = head
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                if k.eq_ignore_ascii_case("content-length") {
                    v.trim().parse::<usize>().ok()
                } else {
                    None
                }
            })
            .unwrap();
        while buf.len() < split + 4 + cl {
            let n = tls.read(&mut tmp).unwrap();
            buf.extend_from_slice(&tmp[..n]);
        }
        let body = &buf[split + 4..split + 4 + cl];
        let dns_resp = build_a_reply(body, [203, 0, 113, 84]);
        let http_resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            dns_resp.len()
        );
        tls.write_all(http_resp.as_bytes()).unwrap();
        tls.write_all(&dns_resp).unwrap();
        tls.flush().unwrap();
    });

    let doh_resp = exchange_doh_with_config(
        doh_addr,
        "localhost",
        "/dns-query",
        client_cfg.clone(),
        &q,
        0x3344,
        "dot.example.",
        TYPE_A,
        CLASS_IN,
        false,
        Duration::from_secs(5),
    )
    .unwrap();
    let doh_pkt = PacketView::parse(&doh_resp).unwrap();
    assert_eq!(doh_pkt.format_rdata(&doh_pkt.answers[0]), "203.0.113.84");
    h_doh.join().unwrap();

    // 3. DoH GET (RFC 8484 §4.1 base64url) loopback test.
    let expected_b64url = base64url_encode_nopad(&q);
    let expected_q = q.clone();
    let get_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let get_addr = get_listener.local_addr().unwrap();
    let h_get = thread::spawn(move || {
        let (sock, _) = get_listener.accept().unwrap();
        let conn = ServerConnection::new(server_cfg).unwrap();
        let mut tls = StreamOwned::new(conn, sock);
        let mut buf = Vec::new();
        let mut tmp = [0u8; 2048];
        let split = loop {
            let n = tls.read(&mut tmp).unwrap();
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
        };
        let head = String::from_utf8_lossy(&buf[..split]).to_string();
        let want_line = format!("GET /dns-query?dns={expected_b64url} HTTP/1.1\r\n");
        assert!(head.starts_with(&want_line), "unexpected GET head: {head}");
        let dns_resp = build_a_reply(&expected_q, [198, 51, 100, 84]);
        let http_resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            dns_resp.len()
        );
        tls.write_all(http_resp.as_bytes()).unwrap();
        tls.write_all(&dns_resp).unwrap();
        tls.flush().unwrap();
    });

    let get_resp = exchange_doh_get_with_config(
        get_addr,
        "localhost",
        "/dns-query",
        client_cfg,
        &q,
        0x3344,
        "dot.example.",
        TYPE_A,
        CLASS_IN,
        false,
        Duration::from_secs(5),
    )
    .unwrap();
    let get_pkt = PacketView::parse(&get_resp).unwrap();
    assert_eq!(get_pkt.format_rdata(&get_pkt.answers[0]), "198.51.100.84");
    h_get.join().unwrap();

    // Verify ServerName & parser imports exercised.
    let _ = ServerName::try_from("localhost").unwrap();
    assert!(parse_doh_response(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").is_ok());
}
