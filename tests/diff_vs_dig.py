#!/usr/bin/env python3
"""Differential parity suite: runs identical DNS cases on qdig and BIND9 dig."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import shutil
import socket
import socketserver
import struct
import subprocess
import sys
import threading
import time

TSIG_KEY_NAME = "testkey."
TSIG_SECRET = b"qdig-diff-suite-hmac-sha256-key!"
TSIG_SECRET_B64 = base64.b64encode(TSIG_SECRET).decode("ascii")


def _enc_name(name: str) -> bytes:
    out = bytearray()
    t = name.strip(".")
    if t:
        for lbl in t.split("."):
            b = lbl.encode("ascii")
            out.append(len(b))
            out.extend(b)
    out.append(0)
    return bytes(out)


def _rr(owner: bytes, rtype: int, rclass: int, ttl: int, rdata: bytes) -> bytes:
    return owner + struct.pack("!HHIH", rtype, rclass, ttl, len(rdata)) + rdata


def _opt(do_bit: bool, want_nsid: bool = False, client_cookie: bytes | None = None) -> bytes:
    ttl = 0x8000 if do_bit else 0
    opts = bytearray()
    if want_nsid:
        nsid = b"mock-ns1"
        opts.extend(struct.pack("!HH", 3, len(nsid)) + nsid)
    if client_cookie is not None and len(client_cookie) >= 8:
        server_cookie = client_cookie[:8] + b"\x11\x22\x33\x44\x55\x66\x77\x88"
        opts.extend(struct.pack("!HH", 10, len(server_cookie)) + server_cookie)
    return _rr(b"\x00", 41, 1232, ttl, bytes(opts))


def _skip_name(pkt: bytes, pos: int) -> int:
    while pos < len(pkt):
        ln = pkt[pos]
        if ln == 0:
            return pos + 1
        if (ln & 0xC0) == 0xC0:
            return pos + 2
        pos += 1 + ln
    return pos


def _parse_q(req: bytes) -> dict[str, object]:
    txid, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", req[:12])
    pos = 12
    labels = []
    while req[pos] != 0:
        ln = req[pos]
        labels.append(req[pos + 1 : pos + 1 + ln].decode("ascii"))
        pos += 1 + ln
    qname = ".".join(labels) + "." if labels else "."
    qtype = struct.unpack("!H", req[pos + 1 : pos + 3])[0]
    qslice = req[12 : pos + 5]
    rd = bool(flags & 0x0100)

    cur = pos + 5
    for _ in range(an + ns):
        cur = _skip_name(req, cur)
        rdlen = struct.unpack("!H", req[cur + 8 : cur + 10])[0]
        cur += 10 + rdlen

    has_opt = False
    do_bit = False
    want_nsid = False
    client_cookie: bytes | None = None
    req_tsig_mac: bytes | None = None
    req_tsig_fudge = 300

    for _ in range(ar):
        if cur >= len(req):
            break
        cur = _skip_name(req, cur)
        rtype, _rclass, rttl, rdlen = struct.unpack("!HHIH", req[cur : cur + 10])
        rdata = req[cur + 10 : cur + 10 + rdlen]
        cur += 10 + rdlen
        if rtype == 41:
            has_opt = True
            do_bit = bool(rttl & 0x8000)
            op = 0
            while op + 4 <= len(rdata):
                ocode, olen = struct.unpack("!HH", rdata[op : op + 4])
                oval = rdata[op + 4 : op + 4 + olen]
                op += 4 + olen
                if ocode == 3:
                    want_nsid = True
                elif ocode == 10 and len(oval) >= 8:
                    client_cookie = oval[:8]
        elif rtype == 250:
            # Extract request MAC from TSIG RDATA (alg_name + 6B time + 2B fudge + 2B mac_len + mac)
            p = _skip_name(rdata, 0)
            req_tsig_fudge = struct.unpack("!H", rdata[p + 6 : p + 8])[0]
            mac_len = struct.unpack("!H", rdata[p + 8 : p + 10])[0]
            req_tsig_mac = rdata[p + 10 : p + 10 + mac_len]

    return {
        "txid": txid,
        "qname": qname.lower(),
        "qtype": qtype,
        "qslice": qslice,
        "rd": rd,
        "has_opt": has_opt,
        "do_bit": do_bit,
        "want_nsid": want_nsid,
        "client_cookie": client_cookie,
        "req_tsig_mac": req_tsig_mac,
        "req_tsig_fudge": req_tsig_fudge,
    }


def _sign_tsig_response(unsigned_pkt: bytes, req_mac: bytes, fudge: int) -> bytes:
    """Appends an RFC 8945 HMAC-SHA256 TSIG RR to `unsigned_pkt`."""
    txid, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", unsigned_pkt[:12])
    alg_wire = _enc_name("hmac-sha256.")
    key_wire = _enc_name(TSIG_KEY_NAME)
    now = int(time.time())
    time_bytes = now.to_bytes(6, "big")

    tsig_vars = (
        key_wire
        + struct.pack("!HI", 255, 0)
        + alg_wire
        + time_bytes
        + struct.pack("!HHH", fudge, 0, 0)
    )
    msg_to_mac = struct.pack("!H", len(req_mac)) + req_mac + unsigned_pkt + tsig_vars
    mac = hmac.new(TSIG_SECRET, msg_to_mac, hashlib.sha256).digest()

    tsig_rdata = (
        alg_wire
        + time_bytes
        + struct.pack("!HH", fudge, len(mac))
        + mac
        + struct.pack("!HHH", txid, 0, 0)
    )
    tsig_rr = _rr(key_wire, 250, 255, 0, tsig_rdata)
    new_hdr = struct.pack("!HHHHHH", txid, flags, qd, an, ns, ar + 1)
    return new_hdr + unsigned_pkt[12:] + tsig_rr


def _build_resp_frames(req: bytes, is_tcp: bool) -> list[bytes]:
    q = _parse_q(req)
    txid = int(q["txid"])  # type: ignore[arg-type]
    qname = str(q["qname"])
    qtype = int(q["qtype"])  # type: ignore[arg-type]
    qslice = bytes(q["qslice"])  # type: ignore[arg-type]
    rd = bool(q["rd"])
    has_opt = bool(q["has_opt"])
    do_bit = bool(q["do_bit"])
    want_nsid = bool(q["want_nsid"])
    client_cookie = q["client_cookie"] if isinstance(q["client_cookie"], bytes) else None
    req_tsig_mac = q["req_tsig_mac"] if isinstance(q["req_tsig_mac"], bytes) else None
    req_tsig_fudge = int(q["req_tsig_fudge"])  # type: ignore[arg-type]

    # AXFR (252) returns two framed TCP messages bounded by identical SOA records.
    if qtype == 252 and is_tcp:
        rd_soa = _enc_name("ns1.example.test") + _enc_name("hostmaster.example.test") + struct.pack(
            "!IIIII", 2026123001, 3600, 900, 604800, 300
        )
        soa_rr_q1 = _rr(b"\xc0\x0c", 6, 1, 300, rd_soa)
        soa_rr_full = _rr(_enc_name("example.test"), 6, 1, 300, rd_soa)
        a_rr = _rr(_enc_name("www.example.test"), 1, 1, 300, socket.inet_aton("192.0.2.77"))
        flags = 0x8400 | (0x0100 if rd else 0)
        f1 = struct.pack("!HHHHHH", txid, flags, 1, 2, 0, 0) + qslice + soa_rr_q1 + a_rr
        f2 = struct.pack("!HHHHHH", txid, flags, 0, 1, 0, 0) + soa_rr_full
        return [f1, f2]

    flags = 0x8080 | (0x0100 if rd else 0)
    ans: list[bytes] = []

    if qname == "tc.test." and not is_tcp:
        flags |= 0x0200  # TC=1
    elif qname == "nx.test.":
        flags |= 3  # NXDOMAIN
    elif qname == "sf.test.":
        flags |= 2  # SERVFAIL
    elif qname == "norec.test.":
        ans.append(_rr(b"\xc0\x0c", 1, 1, 60, socket.inet_aton("192.0.2.9" if not rd else "192.0.2.8")))
    elif qname == "xn--mnchen-3ya.test." and qtype == 1:
        ans.append(_rr(b"\xc0\x0c", 1, 1, 300, socket.inet_aton("198.51.100.22")))
    elif qtype == 1:  # A
        ans.append(_rr(b"\xc0\x0c", 1, 1, 300, socket.inet_aton("192.0.2.1")))
        if do_bit:
            sig = (
                struct.pack("!HBBIIIH", 1, 13, 2, 300, 1_767_225_600, 1_735_689_600, 34505)
                + _enc_name("example.test")
                + b"foo"
            )
            ans.append(_rr(b"\xc0\x0c", 46, 1, 300, sig))
    elif qtype == 28:  # AAAA
        ans.append(_rr(b"\xc0\x0c", 28, 1, 300, socket.inet_pton(socket.AF_INET6, "2001:db8::1")))
    elif qtype == 5:  # CNAME
        ans.append(_rr(b"\xc0\x0c", 5, 1, 300, _enc_name("target.example.test")))
    elif qtype == 15:  # MX
        ans.append(_rr(b"\xc0\x0c", 15, 1, 300, struct.pack("!H", 10) + _enc_name("mail.example.test")))
    elif qtype == 16:  # TXT
        s1 = b'hello "world"'
        s2 = b"part2"
        ans.append(_rr(b"\xc0\x0c", 16, 1, 300, bytes([len(s1)]) + s1 + bytes([len(s2)]) + s2))
    elif qtype == 6:  # SOA
        rd_soa = _enc_name("ns1.example.test") + _enc_name("hostmaster.example.test") + struct.pack(
            "!IIIII", 2026122701, 3600, 900, 604800, 300
        )
        ans.append(_rr(b"\xc0\x0c", 6, 1, 300, rd_soa))
    elif qtype == 2:  # NS
        ans.append(_rr(b"\xc0\x0c", 2, 1, 300, _enc_name("ns1.example.test")))
    elif qtype == 17:  # RP
        ans.append(_rr(b"\xc0\x0c", 17, 1, 300, _enc_name("admin.example.test") + _enc_name("info.example.test")))
    elif qtype == 29:  # LOC (version=0, size=0x12=1m, hp=0x16=10km, vp=0x13=10m, 0N 0E 0m)
        rd_loc = struct.pack("!BBBBIII", 0, 0x12, 0x16, 0x13, 1 << 31, 1 << 31, 10_000_000)
        ans.append(_rr(b"\xc0\x0c", 29, 1, 300, rd_loc))
    elif qtype == 33:  # SRV
        ans.append(_rr(b"\xc0\x0c", 33, 1, 300, struct.pack("!HHH", 10, 20, 443) + _enc_name("svc.example.test")))
    elif qtype == 53:  # SMIMEA
        ans.append(_rr(b"\xc0\x0c", 53, 1, 300, bytes([3, 0, 1]) + bytes.fromhex("aabbccddeeff00112233")))
    elif qtype == 62:  # CSYNC (serial=42, flags=3, bitmap A+NS+AAAA)
        # Window 0, len 4: A(1)=0x40, NS(2)=0x20 -> byte0=0x60; AAAA(28) -> byte3 bit 4 = 0x08
        rd_csync = struct.pack("!IH", 42, 3) + bytes([0, 4, 0x60, 0x00, 0x00, 0x08])
        ans.append(_rr(b"\xc0\x0c", 62, 1, 300, rd_csync))
    elif qtype == 63:  # ZONEMD (serial=2026123001, scheme=1, hash_alg=1, 48-byte SHA-384 digest)
        rd_zmd = struct.pack("!IBB", 2026123001, 1, 1) + (bytes(range(48)))
        ans.append(_rr(b"\xc0\x0c", 63, 1, 300, rd_zmd))
    elif qtype == 256:  # URI
        ans.append(_rr(b"\xc0\x0c", 256, 1, 300, struct.pack("!HH", 10, 1) + b"https://example.test/"))
    elif qtype == 257:  # CAA
        tag = b"issue"
        val = b"letsencrypt.org"
        ans.append(_rr(b"\xc0\x0c", 257, 1, 300, bytes([0, len(tag)]) + tag + val))
    elif qtype == 43:  # DS (SHA-256 digest must be 32 bytes per RFC 4509)
        ans.append(
            _rr(
                b"\xc0\x0c",
                43,
                1,
                300,
                struct.pack("!HBB", 20326, 8, 2)
                + bytes.fromhex("e06d44b80b8f1d39a95c0b0d7c65d08458e880409bbc683457104237c7f8ec8d"),
            )
        )
    elif qtype == 48:  # DNSKEY
        ans.append(_rr(b"\xc0\x0c", 48, 1, 300, struct.pack("!HBB", 257, 3, 13) + b"foo"))
    elif qtype == 65:  # HTTPS
        alpn = b"\x02h2"
        ipv4 = socket.inet_aton("192.0.2.5")
        rd_h = (
            struct.pack("!H", 1)
            + b"\x00"
            + struct.pack("!HH", 1, len(alpn))
            + alpn
            + struct.pack("!HH", 4, len(ipv4))
            + ipv4
        )
        ans.append(_rr(b"\xc0\x0c", 65, 1, 300, rd_h))
    elif qtype == 12:  # PTR
        if "in-addr.arpa" in qname:
            ans.append(_rr(b"\xc0\x0c", 12, 1, 300, _enc_name("host.example.test")))
        else:
            ans.append(_rr(b"\xc0\x0c", 12, 1, 300, _enc_name("v6host.example.test")))

    ar_bytes = _opt(do_bit, want_nsid=want_nsid, client_cookie=client_cookie) if has_opt else b""
    ar_cnt = 1 if has_opt else 0
    hdr = struct.pack("!HHHHHH", txid, flags, 1, len(ans), 0, ar_cnt)
    pkt = hdr + qslice + b"".join(ans) + ar_bytes
    if req_tsig_mac is not None:
        pkt = _sign_tsig_response(pkt, req_tsig_mac, req_tsig_fudge)
    return [pkt]


class _UDP(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        data, sock = self.request
        frames = _build_resp_frames(data, is_tcp=False)
        sock.sendto(frames[0], self.client_address)


class _TCP(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        # Loop to support persistent +keepopen TCP connections.
        while True:
            lb = b""
            while len(lb) < 2:
                chunk = self.request.recv(2 - len(lb))
                if not chunk:
                    return
                lb += chunk
            ln = struct.unpack("!H", lb)[0]
            data = b""
            while len(data) < ln:
                chunk = self.request.recv(ln - len(data))
                if not chunk:
                    return
                data += chunk
            for resp in _build_resp_frames(data, is_tcp=True):
                self.request.sendall(struct.pack("!H", len(resp)) + resp)


def _norm_ws(s: str) -> str:
    return re.sub(r"\s+", " ", s).strip()


def _extract_status(out: str) -> str:
    m = re.search(r"status:\s*([A-Z]+)", out)
    return m.group(1) if m else ""


def _run(tool: str, args: list[str], stdin_text: str | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run([tool, *args], input=stdin_text, capture_output=True, text=True, timeout=10)


def main() -> int:
    if len(sys.argv) < 2:
        print("usage: diff_vs_dig.py <qdig_bin> [dig_bin]", file=sys.stderr)
        return 2
    qdig = sys.argv[1]
    dig = sys.argv[2] if len(sys.argv) >= 3 else (shutil.which("dig") or "/usr/bin/dig")

    udp_srv = socketserver.ThreadingUDPServer(("127.0.0.1", 0), _UDP)
    port = udp_srv.server_address[1]
    tcp_srv = socketserver.ThreadingTCPServer(("127.0.0.1", port), _TCP)
    threading.Thread(target=udp_srv.serve_forever, daemon=True).start()
    threading.Thread(target=tcp_srv.serve_forever, daemon=True).start()

    # Bind an unresponsive UDP socket for timeout exit 9 comparison
    dead = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    dead.bind(("127.0.0.1", 0))
    dead_port = dead.getsockname()[1]

    batch_stdin = "example.test A\nexample.test AAAA\n"

    base = ["@127.0.0.1", "-p", str(port), "+time=2", "+tries=1"]
    results: list[dict[str, object]] = []

    def cmp_short(
        name: str, extra: list[str], collapse_all_ws: bool = False, stdin_text: str | None = None
    ) -> None:
        args = [*base, *extra, "+short"]
        qr = _run(qdig, args, stdin_text=stdin_text)
        dr = _run(dig, args, stdin_text=stdin_text)
        norm = (lambda s: re.sub(r"\s+", "", s)) if collapse_all_ws else _norm_ws
        ok = qr.returncode == dr.returncode == 0 and norm(qr.stdout) == norm(dr.stdout)
        results.append(
            {
                "name": name,
                "ok": ok,
                "q": qr.stdout.strip(),
                "d": dr.stdout.strip(),
                "rc": f"{qr.returncode}/{dr.returncode}",
            }
        )

    def cmp_status(name: str, extra: list[str], require_substr: str = "") -> None:
        args = [*base, *extra]
        qr = _run(qdig, args)
        dr = _run(dig, args)
        qs = _extract_status(qr.stdout)
        ds = _extract_status(dr.stdout)
        ok = (
            qr.returncode == dr.returncode == 0
            and qs == ds
            and (not require_substr or (require_substr in qr.stdout and require_substr in dr.stdout))
        )
        results.append(
            {"name": name, "ok": ok, "q": qs, "d": ds, "rc": f"{qr.returncode}/{dr.returncode}"}
        )

    try:
        # Core record types and DNSSEC
        cmp_short("A_short", ["example.test", "A"])
        cmp_status("A_full", ["example.test", "A"], "192.0.2.1")
        cmp_short("AAAA", ["example.test", "AAAA"])
        cmp_short("CNAME", ["example.test", "CNAME"])
        cmp_short("MX", ["example.test", "MX"])
        cmp_short("TXT_escaped_multi", ["example.test", "TXT"])
        cmp_short("SOA", ["example.test", "SOA"])
        cmp_short("NS", ["example.test", "NS"])
        cmp_short("SRV", ["example.test", "SRV"])
        cmp_short("CAA", ["example.test", "CAA"])
        # BIND9 dig wraps long hex digests with a visual space every 56 chars (RFC 4034 allows whitespace).
        cmp_short("DS", ["example.test", "DS"], collapse_all_ws=True)
        cmp_short("DNSKEY", ["example.test", "DNSKEY"])
        cmp_short("HTTPS_svcparams", ["example.test", "HTTPS"])
        cmp_short("PTR_v4", ["-x", "192.0.2.1"])
        cmp_short("PTR_v6", ["-x", "2001:db8::1"])
        cmp_status("DNSSEC_RRSIG", ["example.test", "A", "+dnssec"], "RRSIG")
        cmp_status("NXDOMAIN", ["nx.test", "A"])
        cmp_status("SERVFAIL", ["sf.test", "A"])
        cmp_short("TCP", ["example.test", "A", "+tcp"])
        cmp_short("TC_tcp_fallback", ["tc.test", "A"])
        cmp_status("TC_ignore", ["tc.test", "A", "+ignore"], " tc ")
        cmp_short("norecurse", ["norec.test", "A", "+norecurse"])

        # +noall +answer formatting sanity
        na_args = [*base, "example.test", "A", "+noall", "+answer"]
        qna = _run(qdig, na_args)
        dna = _run(dig, na_args)
        ok_na = qna.returncode == dna.returncode == 0 and _norm_ws(qna.stdout) == _norm_ws(dna.stdout)
        results.append(
            {
                "name": "noall_answer",
                "ok": ok_na,
                "q": qna.stdout.strip(),
                "d": dna.stdout.strip(),
                "rc": f"{qna.returncode}/{dna.returncode}",
            }
        )

        # Timeout exit code 9
        t_args = ["@127.0.0.1", "-p", str(dead_port), "timeout.test", "+time=1", "+tries=1"]
        qt = _run(qdig, t_args)
        dt = _run(dig, t_args)
        ok_t = qt.returncode == dt.returncode == 9
        results.append({"name": "timeout_exit_9", "ok": ok_t, "rc": f"{qt.returncode}/{dt.returncode}"})

        # Post-0.1.0 record types: RP, LOC, SMIMEA, CSYNC, ZONEMD, URI
        cmp_short("RP", ["example.test", "RP"])
        cmp_short("LOC", ["example.test", "LOC"])
        cmp_short("SMIMEA", ["example.test", "SMIMEA"], collapse_all_ws=True)
        cmp_short("CSYNC", ["example.test", "CSYNC"])
        cmp_short("ZONEMD", ["example.test", "ZONEMD"], collapse_all_ws=True)
        cmp_short("URI", ["example.test", "URI"])

        # Multi-query CLI, -f - batch stdin, and +keepopen TCP connection reuse
        cmp_short("multi_query_cli", ["example.test", "A", "example.test", "AAAA"])
        cmp_short("batch_file_f", ["-f", "-"], stdin_text=batch_stdin)
        cmp_short("keepopen_tcp_batch", ["-f", "-", "+tcp", "+keepopen"], stdin_text=batch_stdin)

        # EDNS NSID, DNS Cookie, +ttlunits, AXFR, and TSIG (-y hmac-sha256)
        cmp_status("edns_nsid", ["example.test", "A", "+nsid"], "mock-ns1")
        cmp_status("edns_cookie", ["example.test", "A", "+cookie"], "COOKIE:")
        ttl_args = [*base, "example.test", "A", "+noall", "+answer", "+ttlunits"]
        qttl = _run(qdig, ttl_args)
        dttl = _run(dig, ttl_args)
        ok_ttl = qttl.returncode == dttl.returncode == 0 and _norm_ws(qttl.stdout) == _norm_ws(dttl.stdout)
        results.append(
            {
                "name": "ttlunits",
                "ok": ok_ttl,
                "q": qttl.stdout.strip(),
                "d": dttl.stdout.strip(),
                "rc": f"{qttl.returncode}/{dttl.returncode}",
            }
        )
        cmp_short("AXFR_streaming", ["example.test", "AXFR"])
        cmp_status(
            "TSIG_hmac_sha256",
            ["example.test", "A", "-y", f"hmac-sha256:{TSIG_KEY_NAME}:{TSIG_SECRET_B64}"],
            "TSIG PSEUDOSECTION",
        )
    finally:
        udp_srv.shutdown()
        tcp_srv.shutdown()
        dead.close()

    passed = sum(1 for r in results if r["ok"])
    failed = [r for r in results if not r["ok"]]
    print(
        json.dumps(
            {
                "qdig": qdig,
                "dig": dig,
                "passed": passed,
                "total": len(results),
                "failed": failed,
            },
            indent=2,
        )
    )
    return 0 if not failed else 1


if __name__ == "__main__":
    raise SystemExit(main())
