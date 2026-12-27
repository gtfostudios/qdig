# Changelog

All notable changes to `qdig` are documented here. Versioning follows SemVer 2.0.0 (`0.MINOR.PATCH` pre-1.0).

## 0.1.0 - 2026-12-27

Initial release of `qdig`, a zero-dependency, `#![forbid(unsafe_code)]` Rust DNS query CLI modeled on BIND9 `dig`.

### Added
- Zero-copy DNS wire codec (`src/wire.rs`) covering RFC 1035, 6891 (EDNS0), 4034/5155 (DNSSEC records), 7871 (ECS), 8914 (EDE), and 9460 (`SVCB`/`HTTPS`), plus RFC 3597 generic `TYPE<n>` / `\#` formatting and 25 named record types.
- Loop-safe compression pointer decoder capped at 128 jumps, fixed `[u8; 512]` query encoding buffer, and `[u8; 4096]` stack receive buffer for standard UDP replies.
- Pure-Rust encoders and formatters (`src/enc.rs`) for Base64, RFC 4648 Base32hex (no padding), hex, DNSSEC timestamps, `;; WHEN:` UTC dates, `+ttlunits`, and JSON string escaping.
- Any-order BIND9 `dig`-compatible CLI parser (`src/cli.rs`) with `@server`, `-x`, `-p`, `-t`, `-c`, `-q`, `-b`, `-4`, `-6`, `-v`/`-V`/`--version`, `-h`/`--help`, `+short`, `+all`/`+noall`, per-section toggles, `+tcp`/`+vc`, `+ignore`, `+dnssec`, `+adflag`, `+cdflag`, `+recurse`, `+edns[=0]`/`+noedns`, `+bufsize=`, `+nsid`, `+subnet=`, `+time=`, `+tries=`, `+retry=`, `+ttlunits`, `+trace`, and `+json`.
- UDP and TCP transport (`src/net.rs`) with RFC 5452 source/TXID/question checks, automatic `TC=1` TCP fallback with `TCP_NODELAY`, and iterative `+trace` from `@server` or built-in IPv4 root hints (20-hop cap).
- Cross-platform resolver discovery (`src/resolv.rs`) reading `/etc/resolv.conf` on Unix and `ipconfig /all` on Windows with zero `unsafe`.
- BIND9-compatible text renderer and `+json` mode (`src/fmt.rs`), with exit codes `1`, `8`, `9`, and `10` (`src/error.rs`).
- Integration tests (`tests/rfc_conformance.rs`, 4 tests), unit tests (7 Unix / 6 Windows), and 24-case differential parity harness vs BIND9 `dig` (`tests/diff_vs_dig.py`).
- GitHub Actions CI matrix (`.github/workflows/ci.yml`) covering `linux-x86_64`, `linux-arm64`, static `linux-musl`, and `windows-x86_64` MSVC.
