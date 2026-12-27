# Compatibility with BIND9 `dig`

`qdig` targets the everyday debugging and scripting surface of BIND9 `dig` rather than its full enterprise feature set. Upstream references:

- BIND9 `dig` manual: https://bind9.readthedocs.io/en/latest/manpages.html#dig-dns-lookup-utility
- DNS base protocol: [RFC 1035](https://datatracker.ietf.org/doc/html/rfc1035)
- EDNS0: [RFC 6891](https://datatracker.ietf.org/doc/html/rfc6891)
- DNSSEC records & validation flags: [RFC 4034](https://datatracker.ietf.org/doc/html/rfc4034), [RFC 5155](https://datatracker.ietf.org/doc/html/rfc5155)
- EDNS Client Subnet: [RFC 7871](https://datatracker.ietf.org/doc/html/rfc7871)
- Extended DNS Errors: [RFC 8914](https://datatracker.ietf.org/doc/html/rfc8914)
- SVCB / HTTPS records: [RFC 9460](https://datatracker.ietf.org/doc/html/rfc9460)
- Forgery resilience: [RFC 5452](https://datatracker.ietf.org/doc/html/rfc5452)

## Supported CLI Flags

Arguments are accepted in any order (matching `dig`). Bare `qdig` queries `. NS`; `qdig <name>` defaults to `<name> A`.

| Flag | Behavior | Notes |
| :--- | :--- | :--- |
| `@server` | Target server IP or hostname | Quote as `"@1.1.1.1"` in Windows PowerShell |
| `-x <ip>` | Reverse `PTR` lookup | Supports IPv4 (`in-addr.arpa.`) and IPv6 (`ip6.arpa.`) |
| `-p <port>` | Destination port | Default `53` |
| `-t <type>` | Query type | Supports 25 named types plus `TYPE<n>` |
| `-c <class>` | Query class | `IN`, `CH`, `HS` (and `CLASS<n>` in wire parser) |
| `-q <name>` | Explicit query name | Normalized with trailing `.` |
| `-b <addr[#port]>` | Local bind IP and optional port | Default ephemeral port `0` |
| `-4` / `-6` | Force IPv4 or IPv6 | Filters `@server` DNS resolution and system nameservers |
| `-v`, `-V`, `--version` | Print `qdig <version>` and exit `0` | Matches script version checks |
| `-h`, `--help` | Print usage text and exit `0` | Concise summary |

## Supported `+` Options

| Option | Behavior |
| :--- | :--- |
| `+short` / `+noshort` | Answer RDATA only (includes `CNAME` hops like `dig +short`) |
| `+all` / `+noall` | Toggle all text output sections |
| `+[no]cmd`, `+[no]comments`, `+[no]question`, `+[no]answer`, `+[no]authority`, `+[no]additional`, `+[no]stats` | Per-section toggles |
| `+[no]tcp` / `+[no]vc` | Force TCP transport (two-byte length prefix, `TCP_NODELAY`) |
| `+[no]ignore` | Disable automatic TCP retry on `TC=1` |
| `+[no]dnssec` | Set EDNS `DO` bit (implies `+edns`) |
| `+[no]adflag`, `+[no]cdflag` | Set `AD` (default on) or `CD` header flags |
| `+[no]recurse` (`+[no]rec`) | Set `RD` flag (default on; `+trace` forces `RD=0`) |
| `+edns[=0]` / `+noedns` | Toggle EDNS0 (only version `0` is accepted) |
| `+bufsize=<n>` | EDNS UDP payload size (default `1232`) |
| `+[no]nsid` | Request and display EDNS `NSID` (RFC 5001) |
| `+subnet=<ip/prefix>` | Send EDNS Client Subnet (RFC 7871) |
| `+time=<sec>` | Timeout per attempt (fractional seconds allowed, default `5`) |
| `+tries=<n>` | Total UDP/TCP attempts (default `3`, minimum `1`) |
| `+retry=<n>` | Retry count (`tries = retry + 1`) |
| `+[no]ttlunits` | Render TTLs as compact durations (`1d2h3m4s`) |
| `+[no]trace` | Iterative delegation trace from `@server` or built-in IPv4 root hints (20-hop limit) |
| `+[no]json` | Emit structured single-line JSON (extension beyond `dig`) |

## Supported Record Types

`A`, `NS`, `CNAME`, `SOA`, `PTR`, `HINFO`, `MX`, `TXT`, `AAAA`, `SRV`, `NAPTR`, `OPT`, `DS`, `SSHFP`, `RRSIG`, `NSEC`, `DNSKEY`, `NSEC3`, `NSEC3PARAM`, `TLSA`, `SVCB`, `HTTPS`, `SPF`, `ANY`, `CAA`. Unknown types format using RFC 3597 generic syntax (`\# <len> <HEX>`), and queries accept `TYPE<n>`.

## Exit Codes

| Code | Meaning |
| :--- | :--- |
| `0` | Query completed (including `NXDOMAIN`, `SERVFAIL`, `REFUSED` answers) |
| `1` | Usage or argument error |
| `8` | Reserved for batch file errors (`QdigError::BatchError`) |
| `9` | No reply / connection timeout / unresolved `@server` |
| `10` | Wire protocol / malformed response error |

## Intentional Differences & Deltas

- **`DS` digest whitespace:** BIND9 `dig` inserts a visual space after 56 hex characters in `DS` digests. `qdig` prints contiguous uppercase hex so scripts can parse it without stripping whitespace. (RFC 4034 treats whitespace in digests as optional.)
- **`+json` scope:** Structured JSON output includes `id`, `status`, `flags`, `protocol`, `server`, `query_time_ms`, `msg_size`, `answers`, `authority`, `additional`, and optional `edns` (`version`, `udp_size`, `do`). `NSID` and `EDE` currently appear only in text mode.
- **Extra positional arguments:** After a name and type are parsed, extra unexpected positional arguments return exit code `1` instead of starting a second query in the same invocation.
- **PowerShell `@` splatting:** On Windows PowerShell, quote `"@1.1.1.1"` so PowerShell does not interpret `@` as splatting syntax.
- **Root hints for `+trace`:** `qdig` includes 6 public IPv4 IANA root hint addresses (`a` through `f.root-servers.net`) so `+trace` works without external hint files.
- **System resolver fallback on Windows:** Instead of linking Windows `iphlpapi` via `unsafe` FFI, `qdig` parses `ipconfig /all` output safely. If no DNS servers are discovered, Windows falls back to `1.1.1.1` (and Unix falls back to `127.0.0.1`, or `::1` under `-6`).

## Not Implemented (v0.1.0)

- Batch query files (`-f`)
- Multiple independent queries in one invocation
- Zone transfers (`AXFR`, `IXFR`) and `NOTIFY`
- TSIG / SIG(0) request signing (`-y`, `-k`)
- Encrypted transports: DNS-over-TLS (`+tls`), DNS-over-HTTPS (`+https`), DNSCrypt
- IDNA / punycode conversion for non-ASCII domain names
- `COOKIE` (`+cookie`) and `YAML` (`+yaml`) output modes
- Local DNSSEC cryptographic signature validation (use `delv` or a validating resolver; `qdig` sets `DO` and displays `AD`, `RRSIG`, `DNSKEY`, `DS`, `NSEC`, `NSEC3`)
- IPv6 root hints built into `+trace` (use `@<v6-root-ip>` explicitly)
