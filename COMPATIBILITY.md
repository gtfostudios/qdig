# Compatibility with BIND9 `dig`

`qdig` is an independent RFC-first DNS client that targets drop-in compatibility with the everyday debugging and scripting surface of BIND9 `dig`. Upstream references:

- BIND9 `dig` manual: https://bind9.readthedocs.io/en/latest/manpages.html#dig-dns-lookup-utility
- DNS base protocol: [RFC 1035](https://datatracker.ietf.org/doc/html/rfc1035)
- EDNS0: [RFC 6891](https://datatracker.ietf.org/doc/html/rfc6891)
- DNSSEC records & validation flags: [RFC 4034](https://datatracker.ietf.org/doc/html/rfc4034), [RFC 5155](https://datatracker.ietf.org/doc/html/rfc5155)
- DNS Cookies: [RFC 7873](https://datatracker.ietf.org/doc/html/rfc7873)
- EDNS Client Subnet: [RFC 7871](https://datatracker.ietf.org/doc/html/rfc7871)
- DNS-over-TLS (`--features tls`): [RFC 7858](https://datatracker.ietf.org/doc/html/rfc7858)
- DNS-over-HTTPS (`--features tls`): [RFC 8484](https://datatracker.ietf.org/doc/html/rfc8484)
- Extended DNS Errors: [RFC 8914](https://datatracker.ietf.org/doc/html/rfc8914)
- TSIG: [RFC 8945](https://datatracker.ietf.org/doc/html/rfc8945)
- Punycode / IDNA2008: [RFC 3492](https://datatracker.ietf.org/doc/html/rfc3492)
- AXFR / IXFR: [RFC 5936](https://datatracker.ietf.org/doc/html/rfc5936), [RFC 1995](https://datatracker.ietf.org/doc/html/rfc1995)
- SVCB / HTTPS records: [RFC 9460](https://datatracker.ietf.org/doc/html/rfc9460)
- Forgery resilience: [RFC 5452](https://datatracker.ietf.org/doc/html/rfc5452)

## Supported CLI Flags

Arguments are accepted in any order (matching `dig`). Bare `qdig` queries `. NS`; `qdig <name>` defaults to `<name> A`. Multiple independent queries can be supplied in a single invocation, inheriting global options.

| Flag | Behavior | Notes |
| :--- | :--- | :--- |
| `@server` | Target server IP, hostname, or IPv6 `%zone` | Quote as `"@1.1.1.1"` in Windows PowerShell |
| `-x <ip>` | Reverse `PTR` lookup | Supports IPv4 (`in-addr.arpa.`) and IPv6 (`ip6.arpa.`) |
| `-f <file>` | Batch query file (`-` for stdin) | Exits `8` (`QdigError::BatchError`) on read/parse error |
| `-p <port>` | Destination port | Default `53` (`853` for `+tls`, `443` for `+https` / `+https-get`) |
| `-t <type>` | Query type | 34 named types (incl. `AXFR`/`IXFR`/`TSIG`) plus `TYPE<n>` |
| `-c <class>` | Query class | `IN`, `CH`, `HS` (and `CLASS<n>` in wire parser) |
| `-q <name>` | Explicit query name | Automatic IDNA2008 Punycode (`xn--`) conversion |
| `-b <addr[#port]>` | Local bind IP and optional port | Works on UDP; emits stderr warning on TCP/`TC=1`/DoT/DoH |
| `-y [alg:]name:b64` | TSIG signing & verification | Pure-Rust `hmac-sha256` (default), `hmac-sha384`, `hmac-sha512` |
| `-4` / `-6` | Force IPv4 or IPv6 | Filters `@server`, system nameservers, and `+trace` root hints |
| `--sandbox` | Linux `Landlock` + `W^X` `seccomp-bpf` confinement | `qdig` extension; requires `--features sandbox` |
| `-v`, `-V`, `--version` | Print `qdig <version>` and exit `0` | Matches script version checks |
| `-h`, `--help` | Print usage text and exit `0` | Concise summary |

## Supported `+` Options

| Option | Behavior |
| :--- | :--- |
| `+short` / `+noshort` | Answer RDATA only (includes `CNAME` hops, all records on `ANY`/`AXFR`/`IXFR`, and `RRSIG` under `+dnssec`) |
| `+all` / `+noall` | Toggle all text output sections |
| `+[no]cmd`, `+[no]comments`, `+[no]question`, `+[no]answer`, `+[no]authority`, `+[no]additional`, `+[no]stats` | Per-section toggles |
| `+[no]tcp` / `+[no]vc` | Force TCP transport (two-byte length prefix, `TCP_NODELAY`) |
| `+[no]keepopen` | Reuse persistent TCP, DoT, and HTTP/1.1 Keep-Alive DoH connections across batch/multi-query invocations |
| `+[no]ignore` | Disable automatic TCP retry on `TC=1` |
| `+[no]search` | Expand `/etc/resolv.conf` `search`/`domain` list respecting `ndots` (default off) |
| `+[no]dnssec` | Set EDNS `DO` bit (implies `+edns`) |
| `+[no]adflag`, `+[no]cdflag` | Set `AD` (default on) or `CD` header flags |
| `+[no]recurse` (`+[no]rec`) | Set `RD` flag (default on; `+trace` forces `RD=0`) |
| `+edns[=0]` / `+noedns` | Toggle EDNS0 (only version `0` is accepted) |
| `+bufsize=<n>` | EDNS UDP payload size (default `1232`) |
| `+[no]nsid` | Request and display EDNS `NSID` (RFC 5001) |
| `+cookie[=hex]` / `+nocookie` | Send and display EDNS DNS Cookie (RFC 7873; auto 8-byte client cookie if hex omitted) |
| `+[no]0x20` | Randomize ASCII QNAME casing and verify exact case echo |
| `+subnet=<ip/prefix>` | Send EDNS Client Subnet (RFC 7871) |
| `+[no]tls` | DNS-over-TLS (RFC 7858; requires `--features tls`) |
| `+https[=path]` / `+nohttps` | DNS-over-HTTPS POST (RFC 8484; default `/dns-query`; requires `--features tls`) |
| `+https-get[=path]` / `+nohttps-get` | DNS-over-HTTPS GET using `base64url` (`?dns=...`, RFC 8484 §4.1; requires `--features tls`) |
| `+tls-hostname=<name>` | Override TLS SNI / certificate verification hostname |
| `+time=<sec>` | Timeout per attempt (fractional seconds allowed, default `5`) |
| `+tries=<n>` | Total UDP/TCP attempts (default `3`, minimum `1`) |
| `+retry=<n>` | Retry count (`tries = retry + 1`) |
| `+[no]ttlunits` | Render TTLs as compact durations (`1d2h3m4s`) |
| `+[no]trace` | Iterative delegation trace from `@server` or built-in IPv4/IPv6 root hints (20-hop limit) |
| `+[no]json` | Emit structured single-line JSON including `nsid`, `ede`, `cookie`, and `tsig` metadata (`qdig` extension) |

## Supported Record Types

`A`, `NS`, `CNAME`, `SOA`, `PTR`, `HINFO`, `MX`, `TXT`, `RP`, `AAAA`, `LOC`, `SRV`, `NAPTR`, `OPT`, `DS`, `SSHFP`, `RRSIG`, `NSEC`, `DNSKEY`, `NSEC3`, `NSEC3PARAM`, `TLSA`, `SMIMEA`, `CSYNC`, `ZONEMD`, `SVCB`, `HTTPS`, `SPF`, `TSIG`, `IXFR`, `AXFR`, `ANY`, `URI`, `CAA`. Unknown types format using RFC 3597 generic syntax (`\# <len> <HEX>`), and queries accept `TYPE<n>`.

## Exit Codes

| Code | Meaning |
| :--- | :--- |
| `0` | Query completed (including `NXDOMAIN`, `SERVFAIL`, `REFUSED` answers) |
| `1` | Usage or argument error |
| `8` | Batch file read or syntax error (`QdigError::BatchError`) |
| `9` | No reply / connection timeout / unresolved `@server` |
| `10` | Wire protocol / malformed response error |

## Intentional Differences & Deltas

- **Optional features (`simd`, `tls`, `sandbox`):** Default builds stay strictly zero external dependencies and `#![forbid(unsafe_code)]`. Building with `--features simd` adds quarantined zero-dep runtime SIMD kernels (`crates/qdig-simd`), `--features tls` enables DoT/DoH via `rustls`, and `--features sandbox` enables Linux `--sandbox` self-confinement (`crates/qdig-sandbox`).
- **`-b` on TCP/TLS transports:** Standard library `std::net::TcpStream` cannot pre-bind a local address without OS FFI. `-b` binds UDP sockets directly and emits an explicit stderr warning whenever combined with `+tcp`, `TC=1` TCP fallback, `AXFR`/`IXFR`, `+tls`, `+https`, or `+https-get`.
- **Hex digest whitespace (`DS`, `SMIMEA`, `ZONEMD`):** `qdig` prints contiguous uppercase hex so scripts can parse digests without stripping BIND9's visual 56-character space wrap.
- **IPv6 `%zone` handling:** Scoped nameservers such as `fe80::1%eth0` are never stripped into bare unroutable addresses. Numeric scope IDs resolve everywhere, and Linux resolves interface names via `/sys/class/net/<iface>/ifindex` with zero `unsafe`.
- **Root hints for `+trace`:** Built-in hints cover `a` through `f.root-servers.net` for both IPv4 and IPv6, filtered by `-4` / `-6`.
- **Windows DNS discovery:** Uses PowerShell `Get-DnsClientServerAddress`, then `netsh`, then registry (`NameServer`/`DhcpNameServer`), and finally `ipconfig /all` (zero `unsafe` FFI). Falls back to `1.1.1.1` on Windows (`127.0.0.1` / `::1` on Unix).
- **PowerShell `@` splatting:** On Windows PowerShell, quote `"@1.1.1.1"` so PowerShell does not interpret `@` as splatting syntax.

## Remaining Limitations

- `+yaml` output mode and `SIG(0)` (`-k`) key-file signing
- DNSCrypt / DoQ (DNS-over-QUIC)
- Full cryptographic DNSSEC chain validation (use `delv` or a validating local resolver; `qdig` sets `DO` and displays `AD`, `RRSIG`, `DNSKEY`, `DS`, `NSEC`, `NSEC3`)
- Pre-binding local source IP (`-b`) on TCP/TLS sockets without adding `unsafe` / `socket2`
