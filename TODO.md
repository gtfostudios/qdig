# Roadmap & TODO

## Completed (Unreleased / Post-0.1.0)

- [x] Batch query file mode (`-f <file>` / `-` for stdin) using exit code `8` (`QdigError::BatchError`), multi-query CLI arguments, and `+keepopen` TCP connection reuse.
- [x] Full `/etc/resolv.conf` parsing (`search`, `domain`, `ndots`, `options`), `+search`/`+nosearch` expansion, and safe IPv6 `%zone` preservation.
- [x] 4-tier zero-`unsafe` Windows DNS discovery (`Get-DnsClientServerAddress`, `netsh`, registry, `ipconfig /all`).
- [x] `+json` metadata for `nsid`, `ede`, `cookie`, and `tsig` (matching text mode).
- [x] IPv6 root hints (`a`-`f.root-servers.net`) in `+trace`.
- [x] Six additional named RR parsers/formatters: `SMIMEA`, `LOC`, `RP`, `URI`, `ZONEMD`, `CSYNC`.
- [x] DNS Cookies (RFC 7873, `+cookie[=hex]` / `+nocookie`), DNS `0x20` case randomization (`+0x20`), IDNA2008 Punycode (RFC 3492), pure-Rust TSIG (RFC 8945, `-y`), and multi-message `AXFR`/`IXFR` TCP streaming.
- [x] Optional Cargo feature `tls` (off by default) for DoT (RFC 7858, `+tls`) and DoH (RFC 8484, `+https`).
- [x] Explicit stderr warning when `-b` is combined with TCP, `TC=1` fallback, `AXFR`/`IXFR`, DoT, or DoH.

## Planned

- Add `.deb` and `.rpm` packaging plus release checksums when cutting tagged binaries.
- Add DoH GET (`base64url`) option and persistent HTTP/1.1 keep-alive pooling for `+https`.
- Cut `0.2.0` once CLI differential parity harness (`tests/diff_vs_dig.py`) is expanded to cover new flags.

## Intentionally Out of Scope

- Full BIND9 zone-file authoring or authoritative/recursive server duties.
- Full cryptographic DNSSEC chain validation (use `delv` or a validating local resolver).
- `+yaml` output mode and `SIG(0)` (`-k`) key-file signing.
- Pulling external crates into the default (feature-free) build.
