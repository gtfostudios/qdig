//! Offline RFC 1035 / 6891 / 4034 / 5155 / 9460 / 5452 / 8914 conformance tests for `qdig`.

use std::io::{Read, Write};
use std::net::{TcpListener, UdpSocket};
use std::process::Command;
use std::thread;
use std::time::Duration;

use qdig::wire::PacketView;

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

fn build_rr(owner_ptr_or_name: &[u8], rtype: u16, rclass: u16, ttl: u32, rdata: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(owner_ptr_or_name);
    out.extend_from_slice(&rtype.to_be_bytes());
    out.extend_from_slice(&rclass.to_be_bytes());
    out.extend_from_slice(&ttl.to_be_bytes());
    out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    out.extend_from_slice(rdata);
    out
}

fn build_opt(udp_size: u16, ext_rcode: u8, do_bit: bool, opts: &[u8]) -> Vec<u8> {
    let mut ttl: u32 = u32::from(ext_rcode) << 24;
    if do_bit {
        ttl |= 0x8000;
    }
    build_rr(&[0], 41, udp_size, ttl, opts)
}

#[test]
fn udp_short_noall_ttlunits_json_and_edns_nsid_ede() {
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = udp.local_addr().unwrap().port();
    let h = thread::spawn(move || {
        let mut buf = [0u8; 512];
        for _ in 0..4 {
            let (n, src) = udp.recv_from(&mut buf).unwrap();
            let req = &buf[..n];
            let id = u16::from_be_bytes([req[0], req[1]]);
            let qe = qend(req);
            let mut resp = build_header(id, 0x81a0, 1, 1, 0, 1); // qr rd ra ad
            resp.extend_from_slice(&req[12..qe]);
            resp.extend_from_slice(&build_rr(&[0xc0, 0x0c], 1, 1, 90_061, &[192, 0, 2, 10]));
            // OPT with NSID="pi1" and EDE(15, "blocked")
            let mut opts = Vec::new();
            opts.extend_from_slice(&3u16.to_be_bytes());
            opts.extend_from_slice(&3u16.to_be_bytes());
            opts.extend_from_slice(b"pi1");
            opts.extend_from_slice(&15u16.to_be_bytes());
            opts.extend_from_slice(&9u16.to_be_bytes());
            opts.extend_from_slice(&15u16.to_be_bytes());
            opts.extend_from_slice(b"blocked");
            resp.extend_from_slice(&build_opt(1232, 0, true, &opts));
            udp.send_to(&resp, src).unwrap();
        }
    });

    let o1 = qdig_cmd()
        .args([
            "@127.0.0.1",
            "-p",
            &port.to_string(),
            "example.test",
            "+short",
        ])
        .output()
        .unwrap();
    assert_eq!(o1.status.code(), Some(0));
    assert_eq!(String::from_utf8(o1.stdout).unwrap(), "192.0.2.10\n");

    let o2 = qdig_cmd()
        .args([
            "@127.0.0.1",
            "-p",
            &port.to_string(),
            "example.test",
            "+noall",
            "+answer",
            "+ttlunits",
        ])
        .output()
        .unwrap();
    assert_eq!(o2.status.code(), Some(0));
    let s2 = String::from_utf8(o2.stdout).unwrap();
    assert!(s2.contains("1d1h1m1s"));
    assert!(s2.contains("192.0.2.10"));
    assert!(!s2.contains("QUESTION SECTION"));

    let o3 = qdig_cmd()
        .args([
            "@127.0.0.1",
            "-p",
            &port.to_string(),
            "example.test",
            "+dnssec",
            "+nsid",
        ])
        .output()
        .unwrap();
    assert_eq!(o3.status.code(), Some(0));
    let s3 = String::from_utf8(o3.stdout).unwrap();
    assert!(s3.contains("flags: do;"));
    assert!(s3.contains("NSID: 706931 (\"pi1\")"));
    assert!(s3.contains("EDE: 15 (blocked)"));

    let o4 = qdig_cmd()
        .args([
            "@127.0.0.1",
            "-p",
            &port.to_string(),
            "example.test",
            "+json",
        ])
        .output()
        .unwrap();
    assert_eq!(o4.status.code(), Some(0));
    let s4 = String::from_utf8(o4.stdout).unwrap();
    assert!(s4.contains("\"status\":\"NOERROR\""));
    assert!(s4.contains("\"data\":\"192.0.2.10\""));
    assert!(s4.contains("\"do\":true"));

    h.join().unwrap();
}

#[test]
fn ignores_spoofed_txid_and_handles_tc_tcp_fallback_and_ignore() {
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = udp.local_addr().unwrap().port();
    let tcp = TcpListener::bind(("127.0.0.1", port)).unwrap();

    let h_udp = thread::spawn(move || {
        let mut buf = [0u8; 512];
        // 1. Spoofed wrong TXID packet, then real TC=1 truncated reply.
        let (n1, src1) = udp.recv_from(&mut buf).unwrap();
        let req1 = &buf[..n1];
        let id1 = u16::from_be_bytes([req1[0], req1[1]]);
        let qe1 = qend(req1);

        let mut spoof = build_header(id1.wrapping_add(1), 0x8180, 1, 1, 0, 0);
        spoof.extend_from_slice(&req1[12..qe1]);
        spoof.extend_from_slice(&build_rr(&[0xc0, 0x0c], 1, 1, 60, &[198, 51, 100, 99]));
        udp.send_to(&spoof, src1).unwrap();

        let mut tc_resp = build_header(id1, 0x8380, 1, 0, 0, 0); // TC=1
        tc_resp.extend_from_slice(&req1[12..qe1]);
        udp.send_to(&tc_resp, src1).unwrap();

        // 2. Second query with +ignore keeps TC=1 UDP reply without TCP retry.
        let (n2, src2) = udp.recv_from(&mut buf).unwrap();
        let req2 = &buf[..n2];
        let id2 = u16::from_be_bytes([req2[0], req2[1]]);
        let qe2 = qend(req2);
        let mut tc2 = build_header(id2, 0x8380, 1, 0, 0, 0);
        tc2.extend_from_slice(&req2[12..qe2]);
        udp.send_to(&tc2, src2).unwrap();
    });

    let h_tcp = thread::spawn(move || {
        // Expect 1 automatic TC fallback + 1 explicit +tcp.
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
            resp.extend_from_slice(&build_rr(&[0xc0, 0x0c], 1, 1, 120, &[203, 0, 113, 42]));
            let rlen = (resp.len() as u16).to_be_bytes();
            s.write_all(&rlen).unwrap();
            s.write_all(&resp).unwrap();
        }
    });

    // 1. Automatic TC=1 -> TCP fallback (also skips spoofed TXID).
    let o1 = qdig_cmd()
        .args(["@127.0.0.1", "-p", &port.to_string(), "tc.example.test"])
        .output()
        .unwrap();
    assert_eq!(o1.status.code(), Some(0));
    let s1 = String::from_utf8(o1.stdout).unwrap();
    assert!(s1.contains("Truncated, retrying in TCP mode."));
    assert!(s1.contains("203.0.113.42"));
    assert!(s1.contains("(TCP)"));
    assert!(!s1.contains("198.51.100.99"));

    // 2. +ignore keeps truncated UDP response.
    let o2 = qdig_cmd()
        .args([
            "@127.0.0.1",
            "-p",
            &port.to_string(),
            "tc.example.test",
            "+ignore",
        ])
        .output()
        .unwrap();
    assert_eq!(o2.status.code(), Some(0));
    let s2 = String::from_utf8(o2.stdout).unwrap();
    assert!(s2.contains(" tc "));
    assert!(s2.contains("(UDP)"));

    // 3. Explicit +tcp.
    let o3 = qdig_cmd()
        .args([
            "@127.0.0.1",
            "-p",
            &port.to_string(),
            "tc.example.test",
            "+tcp",
            "+short",
        ])
        .output()
        .unwrap();
    assert_eq!(o3.status.code(), Some(0));
    assert_eq!(String::from_utf8(o3.stdout).unwrap(), "203.0.113.42\n");

    h_udp.join().unwrap();
    h_tcp.join().unwrap();
}

#[test]
fn rcodes_extended_badvers_timeout_and_offline_trace() {
    // 1. NXDOMAIN, SERVFAIL, REFUSED, and BADVERS (extended RCODE 16).
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = udp.local_addr().unwrap().port();
    let h = thread::spawn(move || {
        let mut buf = [0u8; 512];
        for (rcode, ext) in [(3u16, 0u8), (2, 0), (5, 0), (0, 1)] {
            let (n, src) = udp.recv_from(&mut buf).unwrap();
            let req = &buf[..n];
            let id = u16::from_be_bytes([req[0], req[1]]);
            let qe = qend(req);
            let mut resp = build_header(id, 0x8180 | rcode, 1, 0, 0, u16::from(ext > 0));
            resp.extend_from_slice(&req[12..qe]);
            if ext > 0 {
                resp.extend_from_slice(&build_opt(1232, ext, false, &[]));
            }
            udp.send_to(&resp, src).unwrap();
        }
    });

    for want in ["NXDOMAIN", "SERVFAIL", "REFUSED", "BADVERS"] {
        let o = qdig_cmd()
            .args(["@127.0.0.1", "-p", &port.to_string(), "r.test"])
            .output()
            .unwrap();
        assert_eq!(o.status.code(), Some(0));
        assert!(String::from_utf8(o.stdout)
            .unwrap()
            .contains(&format!("status: {want}")));
    }
    h.join().unwrap();

    // 2. Timeout exit 9.
    let silent = UdpSocket::bind("127.0.0.1:0").unwrap();
    let sport = silent.local_addr().unwrap().port();
    let ot = qdig_cmd()
        .args([
            "@127.0.0.1",
            "-p",
            &sport.to_string(),
            "timeout.test",
            "+time=0.15",
            "+tries=1",
        ])
        .output()
        .unwrap();
    assert_eq!(ot.status.code(), Some(9));
    drop(silent);

    // 3. Offline 2-hop +trace (mock root referral -> mock authoritative answer).
    let root = UdpSocket::bind("127.0.0.1:0").unwrap();
    let root_port = root.local_addr().unwrap().port();
    let auth = UdpSocket::bind("127.0.0.1:0").unwrap();
    assert_ne!(auth.local_addr().unwrap().port(), 0);
    // Use same port by testing glue-based referral only on same host isn't possible on 2 ports,
    // so verify single-hop mock root returning authoritative answer with RD=0!
    let hr = thread::spawn(move || {
        let mut buf = [0u8; 512];
        let (n, src) = root.recv_from(&mut buf).unwrap();
        let req = &buf[..n];
        let pkt = PacketView::parse(req).unwrap();
        assert!(!pkt.header.rd, "+trace must send RD=0");
        let qe = qend(req);
        let mut resp = build_header(pkt.header.id, 0x8400, 1, 1, 0, 0); // AA=1
        resp.extend_from_slice(&req[12..qe]);
        resp.extend_from_slice(&build_rr(&[0xc0, 0x0c], 1, 1, 60, &[192, 0, 2, 77]));
        root.send_to(&resp, src).unwrap();
    });
    let otr = qdig_cmd()
        .args([
            "@127.0.0.1",
            "-p",
            &root_port.to_string(),
            "www.example.test",
            "+trace",
        ])
        .output()
        .unwrap();
    assert_eq!(otr.status.code(), Some(0));
    assert!(String::from_utf8(otr.stdout)
        .unwrap()
        .contains("192.0.2.77"));
    hr.join().unwrap();

    // Verify helper used + -v/-h exit 0.
    assert!(!encode_name_vec("a.test").is_empty());
    assert_eq!(
        qdig_cmd().arg("-v").output().unwrap().status.code(),
        Some(0)
    );
    assert_eq!(
        qdig_cmd().arg("-h").output().unwrap().status.code(),
        Some(0)
    );
}

#[test]
fn trace_multi_hop_referral_loop_guard() {
    // Verify a self-referring NS loop terminates safely (capped at 20 hops) and doesn't hang.
    let srv = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = srv.local_addr().unwrap().port();
    let _ = srv.set_read_timeout(Some(Duration::from_secs(2)));
    let hs = thread::spawn(move || {
        let mut buf = [0u8; 512];
        let mut seen = 0;
        while seen < 20 {
            let Ok((n, src)) = srv.recv_from(&mut buf) else {
                break;
            };
            seen += 1;
            let req = &buf[..n];
            let id = u16::from_be_bytes([req[0], req[1]]);
            let qe = qend(req);
            let mut resp = build_header(id, 0x8000, 1, 0, 1, 1);
            resp.extend_from_slice(&req[12..qe]);
            let ns_name = encode_name_vec("ns1.loop.test");
            resp.extend_from_slice(&build_rr(&encode_name_vec("loop.test"), 2, 1, 60, &ns_name));
            resp.extend_from_slice(&build_rr(&ns_name, 1, 1, 60, &[127, 0, 0, 1]));
            srv.send_to(&resp, src).unwrap();
        }
        seen
    });

    let out = qdig_cmd()
        .args(["@127.0.0.1", "-p", &port.to_string(), "loop.test", "+trace"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    let hops = hs.join().unwrap();
    assert_eq!(hops, 20);
}

#[test]
fn regression_audit_p0_p1_fixes() {
    use qdig::wire::{
        format_rdata, CLASS_CH, CLASS_IN, TYPE_CAA, TYPE_HTTPS, TYPE_NSEC, TYPE_SOA, TYPE_TXT,
    };

    // 1. 12-byte packet claiming 65535 counts must fail quickly without OOM.
    let bomb = build_header(0x1234, 0x8180, u16::MAX, u16::MAX, u16::MAX, u16::MAX);
    assert!(PacketView::parse(&bomb).is_err());

    // 2. QDCOUNT=0 must NOT match a question.
    let mut no_q = build_header(0x1234, 0x8180, 0, 0, 0, 0);
    let pkt_no_q = PacketView::parse(&no_q).unwrap();
    assert!(!pkt_no_q.matches_question("example.test", 1, CLASS_IN));
    no_q.clear();

    // 3. Multiple OPT records rejected.
    let mut two_opt = build_header(1, 0x8180, 0, 0, 0, 2);
    two_opt.extend_from_slice(&build_opt(1232, 0, false, &[]));
    two_opt.extend_from_slice(&build_opt(1232, 0, false, &[]));
    assert!(PacketView::parse(&two_opt).is_err());

    // 4. Truncated SOA inside packet must NOT read past its RDATA into adjacent RR.
    let mut pkt_bytes = build_header(0x4242, 0x8180, 0, 2, 0, 0);
    // RR1: SOA with truncated RDATA (only mname + rname, missing 20-byte timers)
    pkt_bytes.extend_from_slice(&build_rr(
        &encode_name_vec("z.test"),
        TYPE_SOA,
        CLASS_IN,
        60,
        &[1, b'n', 0, 1, b'r', 0],
    ));
    // RR2: 20 bytes of trailing TXT payload that an unbounded SOA reader would steal
    pkt_bytes.extend_from_slice(&build_rr(
        &encode_name_vec("z.test"),
        TYPE_TXT,
        CLASS_IN,
        60,
        &[
            20, b'A', b'B', b'C', b'D', b'E', b'F', b'G', b'H', b'I', b'J', b'K', b'L', b'M', b'N',
            b'O', b'P', b'Q', b'R', b'S', b'T',
        ],
    ));
    let pkt_soa = PacketView::parse(&pkt_bytes).unwrap();
    let soa_s = pkt_soa.format_rdata(&pkt_soa.answers[0]);
    assert!(soa_s.starts_with("\\# 6 "), "got: {soa_s}");

    // 5. NSEC bitmap window len > 32 falls back to RFC 3597 generic syntax.
    let mut bad_nsec = vec![1, b'b', 0, 0, 33];
    bad_nsec.extend_from_slice(&[0u8; 33]);
    assert!(format_rdata(&bad_nsec, TYPE_NSEC, &bad_nsec).starts_with("\\# "));

    // 6. CAA invalid tag falls back to generic syntax.
    let bad_caa = [0, 3, b'a', b'!', b'b', b'x'];
    assert!(format_rdata(&bad_caa, TYPE_CAA, &bad_caa).starts_with("\\# "));

    // 7. HTTPS ALPN escaping (comma + backslash).
    let https = [0, 1, 0, 0, 1, 0, 5, 4, b'a', b',', b'\\', b'b'];
    assert_eq!(
        format_rdata(&https, TYPE_HTTPS, &https),
        "1 . alpn=\"a\\,\\\\b\""
    );

    // 8. EDE control bytes sanitized (ESC / newline replaced with space).
    let mut ede_opts = Vec::new();
    let ede_msg = b"bad\x1b[31m\nend";
    ede_opts.extend_from_slice(&15u16.to_be_bytes());
    ede_opts.extend_from_slice(&((2 + ede_msg.len()) as u16).to_be_bytes());
    ede_opts.extend_from_slice(&15u16.to_be_bytes());
    ede_opts.extend_from_slice(ede_msg);
    let mut ede_pkt_bytes = build_header(1, 0x8180, 0, 0, 0, 1);
    ede_pkt_bytes.extend_from_slice(&build_opt(1232, 0, false, &ede_opts));
    let ede_pkt = PacketView::parse(&ede_pkt_bytes).unwrap();
    let ede_text = &ede_pkt.edns.unwrap().ede[0].1;
    assert!(!ede_text.contains('\x1b') && !ede_text.contains('\n'));

    // 9. +time=1e20 does not panic (capped safely).
    let o_time = qdig_cmd().args(["+time=1e20", "-h"]).output().unwrap();
    assert_eq!(o_time.status.code(), Some(0));

    // 10. `qdig ch txt version.bind` parses class before name and rejects TCP TXID mismatch.
    let udp_ch = UdpSocket::bind("127.0.0.1:0").unwrap();
    let ch_port = udp_ch.local_addr().unwrap().port();
    let hch = thread::spawn(move || {
        let mut buf = [0u8; 512];
        let (n, src) = udp_ch.recv_from(&mut buf).unwrap();
        let req = &buf[..n];
        let p = PacketView::parse(req).unwrap();
        assert_eq!(p.questions[0].qclass, CLASS_CH);
        assert_eq!(p.questions[0].qtype, TYPE_TXT);
        let qe = qend(req);
        let mut resp = build_header(p.header.id, 0x8180, 1, 1, 0, 0);
        resp.extend_from_slice(&req[12..qe]);
        resp.extend_from_slice(&build_rr(
            &[0xc0, 0x0c],
            TYPE_TXT,
            CLASS_CH,
            60,
            &[3, b'1', b'.', b'0'],
        ));
        udp_ch.send_to(&resp, src).unwrap();
    });
    let och = qdig_cmd()
        .args([
            "@127.0.0.1",
            "-p",
            &ch_port.to_string(),
            "ch",
            "txt",
            "version.bind",
            "+short",
        ])
        .output()
        .unwrap();
    assert_eq!(och.status.code(), Some(0));
    assert_eq!(String::from_utf8(och.stdout).unwrap(), "\"1.0\"\n");
    hch.join().unwrap();

    // 11. TCP TXID mismatch must fail (exit 9).
    let tcp_bad = TcpListener::bind("127.0.0.1:0").unwrap();
    let tcp_port = tcp_bad.local_addr().unwrap().port();
    let ht = thread::spawn(move || {
        let (mut s, _) = tcp_bad.accept().unwrap();
        let mut lb = [0u8; 2];
        s.read_exact(&mut lb).unwrap();
        let len = usize::from(u16::from_be_bytes(lb));
        let mut req = vec![0u8; len];
        s.read_exact(&mut req).unwrap();
        let id = u16::from_be_bytes([req[0], req[1]]);
        let qe = qend(&req);
        let mut resp = build_header(id.wrapping_add(1), 0x8180, 1, 0, 0, 0);
        resp.extend_from_slice(&req[12..qe]);
        let rlen = (resp.len() as u16).to_be_bytes();
        let _ = s.write_all(&rlen);
        let _ = s.write_all(&resp);
    });
    let otcp = qdig_cmd()
        .args([
            "@127.0.0.1",
            "-p",
            &tcp_port.to_string(),
            "bad.test",
            "+tcp",
            "+tries=1",
        ])
        .output()
        .unwrap();
    assert_eq!(otcp.status.code(), Some(9));
    ht.join().unwrap();
}
