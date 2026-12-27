#!/usr/bin/env python3
"""Differential parity suite: runs identical DNS cases on qdig and BIND9 dig."""
from __future__ import annotations

import json
import re
import shutil
import socket
import socketserver
import struct
import subprocess
import sys
import threading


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


def _opt(do_bit: bool) -> bytes:
    ttl = 0x8000 if do_bit else 0
    return _rr(b"\x00", 41, 1232, ttl, b"")


def _parse_q(req: bytes) -> tuple[int, str, int, bytes, bool, bool, bool]:
    txid, flags, _qd, _an, _ns, ar = struct.unpack("!HHHHHH", req[:12])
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
    has_opt = ar > 0
    do_bit = False
    if has_opt and pos + 15 <= len(req):
        opt_ttl = struct.unpack("!I", req[pos + 10 : pos + 14])[0]
        do_bit = bool(opt_ttl & 0x8000)
    return txid, qname.lower(), qtype, qslice, rd, has_opt, do_bit


def _build_resp(req: bytes, is_tcp: bool) -> bytes:
    txid, qname, qtype, qslice, rd, has_opt, do_bit = _parse_q(req)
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
    elif qtype == 1:  # A
        ans.append(_rr(b"\xc0\x0c", 1, 1, 300, socket.inet_aton("192.0.2.1")))
        if do_bit:
            sig = struct.pack("!HBBIIIH", 1, 13, 2, 300, 1_767_225_600, 1_735_689_600, 34505) + _enc_name("example.test") + b"foo"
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
        rd_soa = _enc_name("ns1.example.test") + _enc_name("hostmaster.example.test") + struct.pack("!IIIII", 2026122701, 3600, 900, 604800, 300)
        ans.append(_rr(b"\xc0\x0c", 6, 1, 300, rd_soa))
    elif qtype == 2:  # NS
        ans.append(_rr(b"\xc0\x0c", 2, 1, 300, _enc_name("ns1.example.test")))
    elif qtype == 33:  # SRV
        ans.append(_rr(b"\xc0\x0c", 33, 1, 300, struct.pack("!HHH", 10, 20, 443) + _enc_name("svc.example.test")))
    elif qtype == 257:  # CAA
        tag = b"issue"
        val = b"letsencrypt.org"
        ans.append(_rr(b"\xc0\x0c", 257, 1, 300, bytes([0, len(tag)]) + tag + val))
    elif qtype == 43:  # DS (SHA-256 digest must be 32 bytes per RFC 4509)
        ans.append(_rr(b"\xc0\x0c", 43, 1, 300, struct.pack("!HBB", 20326, 8, 2) + bytes.fromhex("e06d44b80b8f1d39a95c0b0d7c65d08458e880409bbc683457104237c7f8ec8d")))
    elif qtype == 48:  # DNSKEY
        ans.append(_rr(b"\xc0\x0c", 48, 1, 300, struct.pack("!HBB", 257, 3, 13) + b"foo"))
    elif qtype == 65:  # HTTPS
        alpn = b"\x02h2"
        ipv4 = socket.inet_aton("192.0.2.5")
        rd_h = struct.pack("!H", 1) + b"\x00" + struct.pack("!HH", 1, len(alpn)) + alpn + struct.pack("!HH", 4, len(ipv4)) + ipv4
        ans.append(_rr(b"\xc0\x0c", 65, 1, 300, rd_h))
    elif qtype == 12:  # PTR
        if "in-addr.arpa" in qname:
            ans.append(_rr(b"\xc0\x0c", 12, 1, 300, _enc_name("host.example.test")))
        else:
            ans.append(_rr(b"\xc0\x0c", 12, 1, 300, _enc_name("v6host.example.test")))

    ar_bytes = _opt(do_bit) if has_opt else b""
    ar_cnt = 1 if has_opt else 0
    hdr = struct.pack("!HHHHHH", txid, flags, 1, len(ans), 0, ar_cnt)
    return hdr + qslice + b"".join(ans) + ar_bytes


class _UDP(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        data, sock = self.request
        sock.sendto(_build_resp(data, is_tcp=False), self.client_address)


class _TCP(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        lb = self.request.recv(2)
        if len(lb) < 2:
            return
        ln = struct.unpack("!H", lb)[0]
        data = b""
        while len(data) < ln:
            chunk = self.request.recv(ln - len(data))
            if not chunk:
                break
            data += chunk
        resp = _build_resp(data, is_tcp=True)
        self.request.sendall(struct.pack("!H", len(resp)) + resp)


def _norm_ws(s: str) -> str:
    return re.sub(r"\s+", " ", s).strip()


def _extract_status(out: str) -> str:
    m = re.search(r"status:\s*([A-Z]+)", out)
    return m.group(1) if m else ""


def _run(tool: str, args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run([tool, *args], capture_output=True, text=True, timeout=10)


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

    base = ["@127.0.0.1", "-p", str(port), "+time=2", "+tries=1"]
    results: list[dict[str, object]] = []

    def cmp_short(name: str, extra: list[str], collapse_all_ws: bool = False) -> None:
        args = [*base, *extra, "+short"]
        qr = _run(qdig, args)
        dr = _run(dig, args)
        norm = (lambda s: re.sub(r"\s+", "", s)) if collapse_all_ws else _norm_ws
        ok = qr.returncode == dr.returncode == 0 and norm(qr.stdout) == norm(dr.stdout)
        results.append({"name": name, "ok": ok, "q": qr.stdout.strip(), "d": dr.stdout.strip(), "rc": f"{qr.returncode}/{dr.returncode}"})

    def cmp_status(name: str, extra: list[str], require_substr: str = "") -> None:
        args = [*base, *extra]
        qr = _run(qdig, args)
        dr = _run(dig, args)
        qs = _extract_status(qr.stdout)
        ds = _extract_status(dr.stdout)
        ok = qr.returncode == dr.returncode == 0 and qs == ds and (not require_substr or (require_substr in qr.stdout and require_substr in dr.stdout))
        results.append({"name": name, "ok": ok, "q": qs, "d": ds, "rc": f"{qr.returncode}/{dr.returncode}"})

    try:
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
        # BIND9 dig wraps DS hex digests with a visual space every 56 chars (RFC 4034 allows whitespace).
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
        results.append({"name": "noall_answer", "ok": ok_na, "q": qna.stdout.strip(), "d": dna.stdout.strip(), "rc": f"{qna.returncode}/{dna.returncode}"})

        # Timeout exit code 9
        t_args = ["@127.0.0.1", "-p", str(dead_port), "timeout.test", "+time=1", "+tries=1"]
        qt = _run(qdig, t_args)
        dt = _run(dig, t_args)
        ok_t = qt.returncode == dt.returncode == 9
        results.append({"name": "timeout_exit_9", "ok": ok_t, "rc": f"{qt.returncode}/{dt.returncode}"})
    finally:
        udp_srv.shutdown()
        tcp_srv.shutdown()
        dead.close()

    passed = sum(1 for r in results if r["ok"])
    failed = [r for r in results if not r["ok"]]
    print(json.dumps({
        "qdig": qdig,
        "dig": dig,
        "passed": passed,
        "total": len(results),
        "failed": failed,
    }, indent=2))
    return 0 if not failed else 1


if __name__ == "__main__":
    raise SystemExit(main())
