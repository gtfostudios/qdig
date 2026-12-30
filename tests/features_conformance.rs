//! End-to-end offline tests for `-b` warnings, `+json` metadata, batch/-f/`+keepopen`,
//! DNS Cookies (RFC 7873), TSIG (RFC 8945), 0x20, IDNA2008, and AXFR/IXFR TCP streaming.

use std::io::{Read, Write};
use std::net::{TcpListener, UdpSocket};
use std::process::Command;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use qdig::crypto::{TsigAlg, TsigKey};
use qdig::enc::hex_lower;
use qdig::wire::{encode_query_vec, PacketView, QuerySpec, CLASS_ANY, CLASS_IN, TYPE_A, TYPE_TSIG};

fn qdig_cmd() -> Command {
    Command::new(env!("CARGO_BIN_EXE_qdig"))
}

fn encode_name_vec(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let trimmed = name.trim_end_matches('.');
    if !trimmed.is_empty() {
        for label in trimmed.split('.') {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
    }
    out.push(0);
    out
}

fn qend(req: &[u8]) -> usize {
    let mut pos = 12;
    while pos < req.len() && req[pos] != 0 {
        pos += 1 + usize::from(req[pos]);
    }
    pos + 5
}

fn build_header(id: u16, flags: u16, qd: u16, an: u16, ns: u16, ar: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(12);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&qd.to_be_bytes());
    out.extend_from_slice(&an.to_be_bytes());
    out.extend_from_slice(&ns.to_be_bytes());
    out.extend_from_slice(&ar.to_be_bytes());
    out
}

fn build_rr(owner: &[u8], rtype: u16, rclass: u16, ttl: u32, rdata: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(owner);
    out.extend_from_slice(&rtype.to_be_bytes());
    out.extend_from_slice(&rclass.to_be_bytes());
    out.extend_from_slice(&ttl.to_be_bytes());
    out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    out.extend_from_slice(rdata);
    out
}

fn build_opt(opts: &[u8]) -> Vec<u8> {
    build_rr(&[0], 41, 1232, 0x8000, opts)
}

fn build_soa_rdata(serial: u32) -> Vec<u8> {
    let mut r = Vec::new();
    r.extend_from_slice(&encode_name_vec("ns1.zone.test"));
    r.extend_from_slice(&encode_name_vec("hostmaster.zone.test"));
    r.extend_from_slice(&serial.to_be_bytes());
    r.extend_from_slice(&3600u32.to_be_bytes());
    r.extend_from_slice(&600u32.to_be_bytes());
    r.extend_from_slice(&86400u32.to_be_bytes());
    r.extend_from_slice(&300u32.to_be_bytes());
    r
}

fn sign_tsig_response(
    msg: &mut Vec<u8>,
    key: &TsigKey,
    prev_mac: &[u8],
    orig_id: u16,
    time_signed: u64,
    timers_only: bool,
) -> Vec<u8> {
    let arcount = u16::from_be_bytes([msg[10], msg[11]]);
    let prev_len = (prev_mac.len() as u16).to_be_bytes();
    let ts_bytes = time_signed.to_be_bytes();
    let key_wire = encode_name_vec(&key.name);
    let alg_wire = encode_name_vec(key.alg.canonical_name());

    let mac = if timers_only {
        let mut tbuf = [0u8; 8];
        tbuf[0..6].copy_from_slice(&ts_bytes[2..8]);
        tbuf[6..8].copy_from_slice(&key.fudge.to_be_bytes());
        key.alg
            .hmac_parts(&key.secret, &[&prev_len, prev_mac, msg.as_slice(), &tbuf])
    } else {
        let mut vars = Vec::new();
        vars.extend_from_slice(&key_wire);
        vars.extend_from_slice(&CLASS_ANY.to_be_bytes());
        vars.extend_from_slice(&0u32.to_be_bytes());
        vars.extend_from_slice(&alg_wire);
        vars.extend_from_slice(&ts_bytes[2..8]);
        vars.extend_from_slice(&key.fudge.to_be_bytes());
        vars.extend_from_slice(&0u16.to_be_bytes()); // error
        vars.extend_from_slice(&0u16.to_be_bytes()); // other_len
        key.alg
            .hmac_parts(&key.secret, &[&prev_len, prev_mac, msg.as_slice(), &vars])
    };

    let mut rdata = Vec::new();
    rdata.extend_from_slice(&alg_wire);
    rdata.extend_from_slice(&ts_bytes[2..8]);
    rdata.extend_from_slice(&key.fudge.to_be_bytes());
    rdata.extend_from_slice(&(mac.len() as u16).to_be_bytes());
    rdata.extend_from_slice(&mac);
    rdata.extend_from_slice(&orig_id.to_be_bytes());
    rdata.extend_from_slice(&0u16.to_be_bytes());
    rdata.extend_from_slice(&0u16.to_be_bytes());

    let rr = build_rr(&key_wire, TYPE_TSIG, CLASS_ANY, 0, &rdata);
    msg.extend_from_slice(&rr);
    msg[10..12].copy_from_slice(&(arcount + 1).to_be_bytes());
    mac
}

#[test]
fn bind_addr_warns_on_tcp_and_tc_fallback() {
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = udp.local_addr().unwrap().port();
    let tcp = TcpListener::bind(("127.0.0.1", port)).unwrap();

    let h_udp = thread::spawn(move || {
        let mut buf = [0u8; 512];
        // 1. TC=1 reply to trigger fallback warning.
        let (n, src) = udp.recv_from(&mut buf).unwrap();
        let req = &buf[..n];
        let id = u16::from_be_bytes([req[0], req[1]]);
        let qe = qend(req);
        let mut resp = build_header(id, 0x8380, 1, 0, 0, 0);
        resp.extend_from_slice(&req[12..qe]);
        udp.send_to(&resp, src).unwrap();

        // 2. Normal UDP reply (no warning expected).
        let (n2, src2) = udp.recv_from(&mut buf).unwrap();
        let req2 = &buf[..n2];
        let id2 = u16::from_be_bytes([req2[0], req2[1]]);
        let qe2 = qend(req2);
        let mut resp2 = build_header(id2, 0x8180, 1, 1, 0, 0);
        resp2.extend_from_slice(&req2[12..qe2]);
        resp2.extend_from_slice(&build_rr(&[0xc0, 0x0c], 1, 1, 60, &[192, 0, 2, 1]));
        udp.send_to(&resp2, src2).unwrap();
    });

    let h_tcp = thread::spawn(move || {
        for _ in 0..2 {
            let (mut s, _) = tcp.accept().unwrap();
            let mut lb = [0u8; 2];
            s.read_exact(&mut lb).unwrap();
            let len = usize::from(u16::from_be_bytes(lb));
            let mut req = vec![0u8; len];
            s.read_exact(&mut req).unwrap();
            let id = u16::from_be_bytes([req[0], req[1]]);
            let qe = qend(&req);
            let mut resp = build_header(id, 0x8180, 1, 1, 0, 0);
            resp.extend_from_slice(&req[12..qe]);
            resp.extend_from_slice(&build_rr(&[0xc0, 0x0c], 1, 1, 60, &[192, 0, 2, 2]));
            let rlen = (resp.len() as u16).to_be_bytes();
            s.write_all(&rlen).unwrap();
            s.write_all(&resp).unwrap();
        }
    });

    // Direct +tcp with -b warns on stderr.
    let o_tcp = qdig_cmd()
        .args([
            "@127.0.0.1",
            "-p",
            &port.to_string(),
            "-b",
            "127.0.0.1",
            "+tcp",
            "example.test",
        ])
        .output()
        .unwrap();
    assert_eq!(o_tcp.status.code(), Some(0));
    let err_tcp = String::from_utf8(o_tcp.stderr).unwrap();
    assert!(
        err_tcp.contains("Warning:") && err_tcp.contains("-b"),
        "stderr: {err_tcp}"
    );

    // TC=1 fallback with -b warns on stderr.
    let o_fb = qdig_cmd()
        .args([
            "@127.0.0.1",
            "-p",
            &port.to_string(),
            "-b",
            "127.0.0.1",
            "example.test",
        ])
        .output()
        .unwrap();
    assert_eq!(o_fb.status.code(), Some(0));
    let err_fb = String::from_utf8(o_fb.stderr).unwrap();
    assert!(err_fb.contains("TC=1 TCP fallback"), "stderr: {err_fb}");

    // Pure UDP with -b succeeds silently without warning.
    let o_udp = qdig_cmd()
        .args([
            "@127.0.0.1",
            "-p",
            &port.to_string(),
            "-b",
            "127.0.0.1",
            "example.test",
        ])
        .output()
        .unwrap();
    assert_eq!(o_udp.status.code(), Some(0));
    assert!(o_udp.stderr.is_empty());

    h_udp.join().unwrap();
    h_tcp.join().unwrap();
}

#[test]
fn batch_file_multi_query_and_keepopen_reuse_single_tcp_conn() {
    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = tcp.local_addr().unwrap().port();

    let h = thread::spawn(move || {
        // Expect a SINGLE accepted TCP connection serving 3 sequential queries.
        let (mut s, _) = tcp.accept().unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        for idx in 1u8..=3 {
            let mut lb = [0u8; 2];
            s.read_exact(&mut lb).unwrap();
            let len = usize::from(u16::from_be_bytes(lb));
            let mut req = vec![0u8; len];
            s.read_exact(&mut req).unwrap();
            let id = u16::from_be_bytes([req[0], req[1]]);
            let qe = qend(&req);
            let mut resp = build_header(id, 0x8180, 1, 1, 0, 0);
            resp.extend_from_slice(&req[12..qe]);
            resp.extend_from_slice(&build_rr(&[0xc0, 0x0c], 1, 1, 60, &[192, 0, 2, idx]));
            let rlen = (resp.len() as u16).to_be_bytes();
            s.write_all(&rlen).unwrap();
            s.write_all(&resp).unwrap();
        }
    });

    let batch_path = std::env::temp_dir().join(format!("qdig_batch_{}.txt", std::process::id()));
    std::fs::write(
        &batch_path,
        "# sample batch\n\none.test A\n; skip\ntwo.test A\nthree.test A\n",
    )
    .unwrap();

    let out = qdig_cmd()
        .args([
            "@127.0.0.1",
            "-p",
            &port.to_string(),
            "+tcp",
            "+keepopen",
            "+short",
            "-f",
            batch_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let _ = std::fs::remove_file(&batch_path);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        "192.0.2.1\n192.0.2.2\n192.0.2.3\n"
    );
    h.join().unwrap();

    // Missing batch file -> exit 8 (QdigError::BatchError).
    let missing = qdig_cmd()
        .args(["-f", "/nonexistent/qdig_missing_batch.txt"])
        .output()
        .unwrap();
    assert_eq!(missing.status.code(), Some(8));

    // Malformed batch line -> exit 8.
    let bad_path = std::env::temp_dir().join(format!("qdig_bad_{}.txt", std::process::id()));
    std::fs::write(&bad_path, "valid.test\n+definitelynotavalidflag\n").unwrap();
    let bad = qdig_cmd()
        .args(["-f", bad_path.to_str().unwrap()])
        .output()
        .unwrap();
    let _ = std::fs::remove_file(&bad_path);
    assert_eq!(bad.status.code(), Some(8));

    // Multi-query CLI arguments.
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let uport = udp.local_addr().unwrap().port();
    let hu = thread::spawn(move || {
        let mut buf = [0u8; 512];
        for i in 10u8..=11 {
            let (n, src) = udp.recv_from(&mut buf).unwrap();
            let req = &buf[..n];
            let id = u16::from_be_bytes([req[0], req[1]]);
            let qe = qend(req);
            let mut resp = build_header(id, 0x8180, 1, 1, 0, 0);
            resp.extend_from_slice(&req[12..qe]);
            resp.extend_from_slice(&build_rr(&[0xc0, 0x0c], 1, 1, 60, &[198, 51, 100, i]));
            udp.send_to(&resp, src).unwrap();
        }
    });
    let om = qdig_cmd()
        .args([
            "@127.0.0.1",
            "-p",
            &uport.to_string(),
            "+short",
            "first.test",
            "A",
            "second.test",
            "A",
        ])
        .output()
        .unwrap();
    assert_eq!(om.status.code(), Some(0));
    assert_eq!(
        String::from_utf8(om.stdout).unwrap(),
        "198.51.100.10\n198.51.100.11\n"
    );
    hu.join().unwrap();
}

#[test]
fn cookie_tsig_json_idna_and_0x20_roundtrip() {
    let key = TsigKey {
        alg: TsigAlg::HmacSha256,
        name: "key.test.".to_string(),
        secret: b"supersecret".to_vec(),
        fudge: 300,
    };
    let key_b64 = qdig::enc::base64_encode(&key.secret);
    let key_arg = format!("hmac-sha256:key.test.:{key_b64}");
    let key_srv = key.clone();

    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = udp.local_addr().unwrap().port();
    let server_cookie = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11];

    let h = thread::spawn(move || {
        let mut buf = [0u8; 2048];
        let (n, src) = udp.recv_from(&mut buf).unwrap();
        let req = &buf[..n];
        let pkt = PacketView::parse(req).unwrap();
        assert_eq!(pkt.questions[0].name, "xn--bcher-kva.example.");
        let req_edns = pkt.edns.as_ref().unwrap();
        let client_cookie = req_edns.cookie.clone().unwrap();
        assert_eq!(client_cookie, vec![1, 2, 3, 4, 5, 6, 7, 8]);
        let req_tsig = pkt.tsig.as_ref().unwrap();
        let req_mac = req_tsig.mac.clone();

        let qe = qend(req);
        let mut resp = build_header(pkt.header.id, 0x8180, 1, 1, 0, 1);
        resp.extend_from_slice(&req[12..qe]);
        resp.extend_from_slice(&build_rr(&[0xc0, 0x0c], 1, 1, 60, &[203, 0, 113, 5]));

        let mut opts = Vec::new();
        // NSID = "ok"
        opts.extend_from_slice(&3u16.to_be_bytes());
        opts.extend_from_slice(&2u16.to_be_bytes());
        opts.extend_from_slice(b"ok");
        // COOKIE = client + server
        let mut full_cookie = client_cookie;
        full_cookie.extend_from_slice(&server_cookie);
        opts.extend_from_slice(&10u16.to_be_bytes());
        opts.extend_from_slice(&(full_cookie.len() as u16).to_be_bytes());
        opts.extend_from_slice(&full_cookie);
        // EDE(18, "filtered")
        opts.extend_from_slice(&15u16.to_be_bytes());
        opts.extend_from_slice(&10u16.to_be_bytes());
        opts.extend_from_slice(&18u16.to_be_bytes());
        opts.extend_from_slice(b"filtered");
        resp.extend_from_slice(&build_opt(&opts));

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        sign_tsig_response(&mut resp, &key_srv, &req_mac, pkt.header.id, now, false);
        udp.send_to(&resp, src).unwrap();

        // 2nd packet: tampered TSIG should emit verified:false and warning.
        let (n2, src2) = udp.recv_from(&mut buf).unwrap();
        let req2 = &buf[..n2];
        let pkt2 = PacketView::parse(req2).unwrap();
        let qe2 = qend(req2);
        let mut resp2 = build_header(pkt2.header.id, 0x8180, 1, 0, 0, 0);
        resp2.extend_from_slice(&req2[12..qe2]);
        sign_tsig_response(
            &mut resp2,
            &key_srv,
            b"wrongmac",
            pkt2.header.id,
            now,
            false,
        );
        udp.send_to(&resp2, src2).unwrap();
    });

    let o1 = qdig_cmd()
        .args([
            "@127.0.0.1",
            "-p",
            &port.to_string(),
            "bücher.example.",
            "+nsid",
            "+cookie=0102030405060708",
            "-y",
            &key_arg,
            "+json",
        ])
        .output()
        .unwrap();
    assert_eq!(o1.status.code(), Some(0));
    let j1 = String::from_utf8(o1.stdout).unwrap();
    assert!(
        j1.contains("\"nsid\":{\"hex\":\"6f6b\",\"text\":\"ok\"}"),
        "json: {j1}"
    );
    assert!(
        j1.contains("\"ede\":[{\"code\":18,\"text\":\"filtered\"}]"),
        "json: {j1}"
    );
    assert!(
        j1.contains(&format!(
            "\"cookie\":{{\"client\":\"0102030405060708\",\"status\":\"good\",\"server\":\"{}\"}}",
            hex_lower(&server_cookie)
        )),
        "json: {j1}"
    );
    assert!(j1.contains("\"tsig\":{"), "json: {j1}");
    assert!(j1.contains("\"verified\":true"), "json: {j1}");

    let o2 = qdig_cmd()
        .args([
            "@127.0.0.1",
            "-p",
            &port.to_string(),
            "badtsig.example.",
            "-y",
            &key_arg,
            "+json",
        ])
        .output()
        .unwrap();
    assert_eq!(o2.status.code(), Some(0));
    let j2 = String::from_utf8(o2.stdout).unwrap();
    assert!(j2.contains("\"verified\":false"), "json: {j2}");
    assert!(String::from_utf8(o2.stderr)
        .unwrap()
        .contains("TSIG verification failed"));
    h.join().unwrap();

    // 0x20 case mismatch on TCP fails cleanly.
    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let tport = tcp.local_addr().unwrap().port();
    let ht = thread::spawn(move || {
        let (mut s, _) = tcp.accept().unwrap();
        let mut lb = [0u8; 2];
        s.read_exact(&mut lb).unwrap();
        let len = usize::from(u16::from_be_bytes(lb));
        let mut req = vec![0u8; len];
        s.read_exact(&mut req).unwrap();
        let id = u16::from_be_bytes([req[0], req[1]]);
        let qe = qend(&req);
        let mut qcopy = req[12..qe].to_vec();
        // Force lowercased question to trigger 0x20 mismatch.
        for b in &mut qcopy {
            if b.is_ascii_uppercase() {
                *b = b.to_ascii_lowercase();
            }
        }
        let mut resp = build_header(id, 0x8180, 1, 0, 0, 0);
        resp.extend_from_slice(&qcopy);
        let rlen = (resp.len() as u16).to_be_bytes();
        let _ = s.write_all(&rlen);
        let _ = s.write_all(&resp);
    });
    let o0x20 = qdig_cmd()
        .args([
            "@127.0.0.1",
            "-p",
            &tport.to_string(),
            "abcdefghijklmnop.example.",
            "+tcp",
            "+0x20",
            "+tries=1",
        ])
        .output()
        .unwrap();
    assert_eq!(o0x20.status.code(), Some(9));
    assert!(String::from_utf8(o0x20.stderr).unwrap().contains("0x20"));
    ht.join().unwrap();
}

#[test]
fn axfr_streams_multiple_tcp_messages_with_chained_tsig() {
    let key = TsigKey {
        alg: TsigAlg::HmacSha256,
        name: "xfr.test.".to_string(),
        secret: b"zone-transfer-key".to_vec(),
        fudge: 300,
    };
    let key_b64 = qdig::enc::base64_encode(&key.secret);
    let key_arg = format!("hmac-sha256:xfr.test.:{key_b64}");
    let key_srv = key.clone();

    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = tcp.local_addr().unwrap().port();

    let h = thread::spawn(move || {
        let (mut s, _) = tcp.accept().unwrap();
        let mut lb = [0u8; 2];
        s.read_exact(&mut lb).unwrap();
        let len = usize::from(u16::from_be_bytes(lb));
        let mut req = vec![0u8; len];
        s.read_exact(&mut req).unwrap();
        let pkt = PacketView::parse(&req).unwrap();
        let id = pkt.header.id;
        let qe = qend(&req);
        let mut prev_mac = pkt.tsig.unwrap().mac;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let soa = build_soa_rdata(2026122801);

        // Frame 1: opening SOA + A record (full TSIG vars).
        let mut f1 = build_header(id, 0x8400, 1, 2, 0, 0);
        f1.extend_from_slice(&req[12..qe]);
        f1.extend_from_slice(&build_rr(
            &encode_name_vec("zone.test"),
            6,
            CLASS_IN,
            3600,
            &soa,
        ));
        f1.extend_from_slice(&build_rr(
            &encode_name_vec("www.zone.test"),
            TYPE_A,
            CLASS_IN,
            300,
            &[192, 0, 2, 50],
        ));
        prev_mac = sign_tsig_response(&mut f1, &key_srv, &prev_mac, id, now, false);
        s.write_all(&(f1.len() as u16).to_be_bytes()).unwrap();
        s.write_all(&f1).unwrap();

        // Frame 2: TXT record (chained timers-only TSIG).
        let mut f2 = build_header(id, 0x8400, 0, 1, 0, 0);
        f2.extend_from_slice(&build_rr(
            &encode_name_vec("zone.test"),
            16,
            CLASS_IN,
            300,
            &[5, b'h', b'e', b'l', b'l', b'o'],
        ));
        prev_mac = sign_tsig_response(&mut f2, &key_srv, &prev_mac, id, now, true);
        s.write_all(&(f2.len() as u16).to_be_bytes()).unwrap();
        s.write_all(&f2).unwrap();

        // Frame 3: closing SOA (chained timers-only TSIG).
        let mut f3 = build_header(id, 0x8400, 0, 1, 0, 0);
        f3.extend_from_slice(&build_rr(
            &encode_name_vec("zone.test"),
            6,
            CLASS_IN,
            3600,
            &soa,
        ));
        let _ = sign_tsig_response(&mut f3, &key_srv, &prev_mac, id, now, true);
        s.write_all(&(f3.len() as u16).to_be_bytes()).unwrap();
        s.write_all(&f3).unwrap();
    });

    let out = qdig_cmd()
        .args([
            "@127.0.0.1",
            "-p",
            &port.to_string(),
            "zone.test",
            "AXFR",
            "-y",
            &key_arg,
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let txt = String::from_utf8(out.stdout).unwrap();
    assert!(txt.contains("192.0.2.50"), "out: {txt}");
    assert!(txt.contains("\"hello\""), "out: {txt}");
    assert_eq!(txt.matches("(verified)").count(), 3, "out: {txt}");
    assert!(
        out.stderr.is_empty(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    h.join().unwrap();

    // Ensure helper signature stays exercised.
    let (_q, _m) = encode_query_vec(
        &QuerySpec {
            id: 1,
            qname: "zone.test.",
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
}

#[test]
#[cfg(not(feature = "tls"))]
fn tls_flags_report_feature_gate_without_tls_feature() {
    for flag in ["+tls", "+https", "+https-get"] {
        let out = qdig_cmd().args([flag, "example.test"]).output().unwrap();
        assert_eq!(out.status.code(), Some(1));
        assert!(String::from_utf8(out.stderr)
            .unwrap()
            .contains("--features tls"));
    }
}
