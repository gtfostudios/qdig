# Changelog

All notable changes to `qdig` are documented here. Versioning follows SemVer 2.0.0 (`0.MINOR.PATCH` pre-1.0).

## Unreleased

### Added
- Agent-compact `--ai` (`+ai` / `+noai`) output mode emitting a single `@qdig` summary header (status, timing, server, transport, EDNS/NSID/EDE/TSIG metadata), schema-once `#answer`/`#authority`/`#additional` TSV sections with explicit `[shown/total]` counts, bounded defaults (`--max-rr 20`, `--max-rdata 160` with 60/40 middle-truncation and single-line sanitization), `> omitted=` follow-up receipts, and single-line `!err dns:` stderr diagnostics.

## 0.2.0 - 2026-12-30

### Added
- Batch query file mode (`-f <file>`, `-` for stdin) returning exit code `8` (`QdigError::BatchError`) on read/parse failures, multi-query CLI arguments with trailing global switches (`+short`, `+json`, `+ttlunits`, `+keepopen`, `--sandbox`), and persistent TCP/DoT/DoH connection reuse (`+keepopen`) via `TcpPool` and `TlsPool`.
- Full `/etc/resolv.conf` parsing (`src/resolv.rs`) supporting `search`, `domain`, `ndots`, `timeout`, `attempts`, and `use-vc`, process-wide `OnceLock` config caching, `+search`/`+nosearch` candidate expansion, and safe IPv6 `%zone` handling (numeric scope IDs and Linux sysfs `ifindex` lookup without stripping `%zone` into bare link-local addresses).
- 4-tier zero-`unsafe` Windows DNS discovery parsers (PowerShell `Get-DnsClientServerAddress`, `netsh`, registry `NameServer`/`DhcpNameServer`, and `ipconfig /all` fallback with IPv6 continuation fix).
- Six named RR parsers/formatters (`src/wire.rs`): `SMIMEA` (53), `LOC` (29), `RP` (17), `URI` (256), `ZONEMD` (63), and `CSYNC` (62), plus `TSIG` (250), `IXFR` (251), and `AXFR` (252) constants (34 named types total).
- Pure-Rust, zero-dependency cryptography (`src/crypto.rs`): FIPS 180-4 SHA-256/384/512, RFC 2104 HMAC-SHA-256/384/512 with precomputed `PreparedHmac` midstates, constant-time MAC equality (`black_box`), and RFC 8945 TSIG signing & verification (`-y [alg:]name:base64secret`), including chained timers-only verification for multi-message transfers.
- Pure-Rust RFC 3492 Punycode / IDNA2008 A-label conversion (`src/idna.rs`) applied automatically to non-ASCII query names (including ideographic/fullwidth label separators).
- DNS Cookies (RFC 7873, `+cookie[=hex]` / `+nocookie`), DNS `0x20` case randomization and exact-echo verification (`+0x20` / `+no0x20`), and `O(1)`-memory multi-message `AXFR`/`IXFR` zone transfer streaming over TCP.
- Base64url (`base64url_encode_nopad`), Base64, and hexadecimal encoders/decoders with 256-entry decode LUTs (`src/enc.rs`).
- Structured `+json` output (`src/fmt.rs`) now includes `edns.nsid`, `edns.ede`, `edns.cookie`, and top-level `tsig` metadata, alongside text-mode `COOKIE` and `TSIG PSEUDOSECTION` rendering.
- Built-in IPv6 root hints (`a` to `f.root-servers.net`) for `+trace`.
- Optional Cargo feature `tls` (off by default, keeping default builds zero-dependency) enabling DoT (RFC 7858, `+tls`), DoH POST (RFC 8484, `+https[=path]`), DoH GET with `base64url` (`+https-get[=path]`), `+tls-hostname=<name>`, `OnceLock`-cached `rustls` `ClientConfig`, and HTTP/1.1 Keep-Alive + DoT pooling under `+keepopen` (`src/tls.rs`).
- Optional Cargo feature `simd` (off by default, 0 external crates) adding quarantined leaf crate `crates/qdig-simd` with runtime-dispatched `SHA-NI`/`ARMv8 SHA2` SHA-256 compression, `AVX2`/`SSSE3`/`NEON` Hex and Base64 encoders, and 2-byte SIMD subslice scanning (up to `12.6x` kernel speedups, zero `SIGILL` on non-AVX CPUs).
- Optional Cargo feature `sandbox` (off by default) adding quarantined Linux leaf crate `crates/qdig-sandbox` and `--sandbox` CLI flag for unprivileged `Landlock` + `W^X` `seccomp-bpf` self-confinement.
- `[profile.release-dist]` (`lto = "fat"`) and `packaging/nfpm.yaml` for `.deb` and `.rpm` Linux package builds.
- Explicit stderr warnings when `-b` (`bind_addr`) is combined with `+tcp`, `TC=1` TCP fallback, `AXFR`/`IXFR`, `+tls`, `+https`, or `+https-get`.

### Changed
- Eliminated redundant `PacketView::parse()` passes in UDP/TCP/TLS transport validation via zero-alloc `validate_reply_header_and_question()`, added 64-bit SWAR scanners for JSON/TXT/label escaping, `leading_zeros()` NSEC bitmap decoding, zero-copy stack header patching for TSIG verification, and direct-to-buffer `*_into` rendering (`1.8x` to `10x` pure-safe speedups).
- Kept default build strictly zero external dependencies and `#![forbid(unsafe_code)]` across the core crate on all targets and feature combinations.
- Preserved `encode_query(&mut [u8; 512], &QuerySpec)` and `parse_resolv_conf(&str)` compatibility while adding `encode_query_vec` and `parse_resolv_conf_full`.
- Expanded `tests/diff_vs_dig.py` from 24 to 38 differential cases (38/38 passing on ARM64 and Celeron J4105 `musl`).

### Fixed
- Formatted whole-meter `LOC` size/precision values without trailing `.00` (`1m`, `10000m`, `10m`) per RFC 1876.
- Printed all answer records under `AXFR +short` and `IXFR +short`.
- Propagated trailing global display/session switches (`+short`, `+json`, `+ttlunits`, `+keepopen`, `--sandbox`) across multi-query CLI invocations.

## 0.1.0 - 2026-12-27

Initial release of `qdig`, a zero-dependency, `#![forbid(unsafe_code)]` Rust DNS query CLI.

### Added
- Zero-copy DNS wire codec (`src/wire.rs`) covering RFC 1035, 6891 (EDNS0), 4034/5155 (DNSSEC records), 7871 (ECS), 8914 (EDE), and 9460 (`SVCB`/`HTTPS`), plus RFC 3597 generic `TYPE<n>` / `\#` formatting and 25 named record types.
- Loop-safe compression pointer decoder capped at 128 jumps, fixed `[u8; 512]` query encoding buffer, and `[u8; 4096]` stack receive buffer for standard UDP replies.
- Pure-Rust encoders and formatters (`src/enc.rs`) for Base64, RFC 4648 Base32hex (no padding), hex, DNSSEC timestamps, `;; WHEN:` UTC dates, `+ttlunits`, and JSON string escaping.
- Any-order DNS CLI argument parser (`src/cli.rs`) with `@server`, `-x`, `-p`, `-t`, `-c`, `-q`, `-b`, `-4`, `-6`, `-v`/`-V`/`--version`, `-h`/`--help`, `+short`, `+all`/`+noall`, per-section toggles, `+tcp`/`+vc`, `+ignore`, `+dnssec`, `+adflag`, `+cdflag`, `+recurse`, `+edns[=0]`/`+noedns`, `+bufsize=`, `+nsid`, `+subnet=`, `+time=`, `+tries=`, `+retry=`, `+ttlunits`, `+trace`, and `+json`.
- UDP and TCP transport (`src/net.rs`) with RFC 5452 source/TXID/question checks, automatic `TC=1` TCP fallback with `TCP_NODELAY`, and iterative `+trace` from `@server` or built-in IPv4 root hints (20-hop cap).
- Cross-platform resolver discovery (`src/resolv.rs`) reading `/etc/resolv.conf` on Unix and `ipconfig /all` on Windows with zero `unsafe`.
- Classic presentation text renderer and `+json` mode (`src/fmt.rs`), with exit codes `1`, `8`, `9`, and `10` (`src/error.rs`).
- Integration tests (`tests/rfc_conformance.rs`, 4 tests), unit tests (7 Unix / 6 Windows), and 24-case differential parity harness vs BIND9 `dig` (`tests/diff_vs_dig.py`).
- GitHub Actions CI matrix (`.github/workflows/ci.yml`) covering `linux-x86_64`, `linux-arm64`, static `linux-musl`, and `windows-x86_64` MSVC.
