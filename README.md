# qdig

`qdig` is a fast, zero-dependency, `#![forbid(unsafe_code)]` Rust DNS query CLI with `dig`-compatible flags, structured `+json` output, and token-compact `--ai` (`+ai`) output for LLM agents. It compiles to a single 580 to 705 KiB binary on Linux and Windows, parses DNS wire packets directly from borrowed byte slices, and adds opt-in hardware SIMD (`--features simd`), encrypted DNS (`--features tls`), and Linux self-sandboxing (`--features sandbox`).

Status: v0.2.0 (pre-1.0) | License: MIT OR Apache-2.0

[Install](INSTALL.md) | [Benchmarks](BENCHMARKS.md) | [Compatibility](COMPATIBILITY.md) | [Security](SECURITY.md) | [Roadmap](TODO.md) | [Changelog](CHANGELOG.md)

## Why We Built It

BIND9 `dig` is the standard tool for DNS debugging and it covers far more of the protocol than `qdig` ever will. On modern Ubuntu, though, invoking `/usr/bin/dig` drags in 33 shared libraries (OpenSSL, libisc, libdns, libuv, libxml2, and more) just to send a 40-byte UDP packet and print an IP address. In automation, health checks, and agent tool loops that shell out to DNS queries dozens of times per minute, that startup cost adds up.

We built `qdig` with three simple goals:
- Keep the default build strictly zero external crates with `#![forbid(unsafe_code)]` across the entire core crate.
- Minimize startup latency and memory use by writing queries into a stack `[u8; 512]` buffer, receiving UDP replies into a stack `[u8; 4096]` buffer, and borrowing names and RDATA directly from `PacketView<'a>`.
- Support familiar `dig` syntax (`@server`, `-x`, `-f`, `-y`, `+short`, `+dnssec`, `+trace`, `+keepopen`, `+noall +answer`) alongside structured `+json` and opt-in DoT/DoH, SIMD acceleration, and kernel sandboxing.

## Head-to-Head Numbers

Measured against BIND9 `DiG 9.20.24-1ubuntu0.5-Ubuntu` on local loopback UDP and TCP mocks (1 warmup + 7 runs, median wall time, `/usr/bin/time -f %M` max RSS).

| Host & Build | `dig` Latency / RSS | `qdig` Latency / RSS | Result |
| :--- | :--- | :--- | :--- |
| ARM64 Cortex-A76 (`aarch64-gnu`, Ubuntu 26.04.1) `+short` | 16.04 ms / 18.46 MiB | 1.37 ms / 1.94 MiB | 11.7x faster, 9.5x less RAM |
| ARM64 Cortex-A76 (`aarch64-gnu`) `-v` | 12.90 ms / 15.36 MiB | 0.84 ms / 1.70 MiB | 15.4x faster, 9.0x less RAM |
| ARM64 Cortex-A76 (`aarch64-gnu`) `+tcp` | 16.49 ms / 18.45 MiB | 1.54 ms / 1.82 MiB | 10.7x faster, 10.1x less RAM |
| Intel Celeron J4105 (`x86_64-musl`, Ubuntu 26.10) `+short` | 28.39 ms / 17.05 MiB | 1.13 ms / 0.53 MiB | 25.1x faster, 32.2x less RAM |
| Intel Celeron J4105 (`x86_64-gnu`, Ubuntu 26.10) `+short` | 28.39 ms / 17.05 MiB | 2.11 ms / 2.25 MiB | 13.5x faster, 7.6x less RAM |
| Intel Core i7-6700HQ (`x86_64-musl`, Ubuntu 26.04.1) `+short` | 12.92 ms / 17.52 MiB | 0.80 ms / 0.46 MiB | 16.2x faster, 38.1x less RAM |

Honest trade-off: `/usr/bin/dig` is smaller on disk (194.9 KiB vs 582 KiB for `qdig` on ARM64 and 705 KiB for static `musl` on x86_64 with `--features simd`) because BIND9 links dynamically against 33 pre-installed system libraries. `qdig` trades extra binary size for zero runtime DNS/TLS dependencies in the default build (4 base system libs on glibc, 0 on static `musl`). Full tables, micro-benchmarks, and reproduction commands are in [BENCHMARKS.md](BENCHMARKS.md).

## Quickstart

Build the default zero-dependency binary from source (requires only Rust 1.88+):

```bash
git clone https://github.com/gtfostudios/qdig.git
cd qdig
cargo build --release
sudo install -m 0755 target/release/qdig /usr/local/bin/qdig
```

Optional Cargo features (all off by default):

| Feature | Adds | Extra Crates |
| :--- | :--- | :--- |
| `--features simd` | Runtime-dispatched `SHA-NI`/`ARMv8 SHA2` and `AVX2`/`SSSE3`/`NEON` Hex, Base64, and subslice kernels (`crates/qdig-simd`) | 0 external crates |
| `--features tls` | DoT (`+tls`, RFC 7858), DoH POST (`+https`, RFC 8484), DoH GET (`+https-get`, `base64url`), and `+keepopen` TLS pooling | `rustls`, `rustls-pki-types`, `webpki-roots` |
| `--features sandbox` | Linux `Landlock` + `W^X` `seccomp-bpf` self-confinement via `--sandbox` (`crates/qdig-sandbox`) | `libc` (Linux only) |

Common queries:

```bash
# Short A lookup against Cloudflare
qdig @1.1.1.1 example.com A +short

# Reverse PTR lookup
qdig @1.1.1.1 -x 1.1.1.1 +short

# DNSSEC query with DO bit and RRSIG output
qdig @1.1.1.1 example.com A +dnssec

# Batch queries over one persistent TCP connection
printf "example.com A\nexample.com AAAA\n" | qdig @1.1.1.1 -f - +tcp +keepopen +short

# Iterative delegation trace from built-in IPv4/IPv6 root hints
qdig example.com A +trace

# Structured JSON output
qdig @1.1.1.1 example.com A +json

# Compact agent-friendly TSV output with explicit section counts and bounded RDATA
qdig @1.1.1.1 example.com TXT --ai --max-rr 20 --max-rdata 160

# Encrypted DoH GET query (when built with --features tls)
qdig @1.1.1.1 example.com A +https-get +tls-hostname=cloudflare-dns.com +short
```

Windows PowerShell note: `@` is the PowerShell splatting operator, so quote `@server` when invoking `qdig.exe`:

```powershell
.\qdig.exe "@1.1.1.1" example.com A +short
```

## Core Features & Compatibility

- **Transport & resilience:** UDP with automatic `TC=1` fallback to TCP (`+ignore` disables fallback, `+tcp` / `+vc` forces TCP), persistent `+keepopen` pooling across TCP/DoT/DoH, streaming multi-message `AXFR`/`IXFR`, `TCP_NODELAY`, configurable `+time=`, `+tries=`, `+retry=`, `-p`, `-b addr[#port]`, `-4` / `-6`, and optional DoT (`+tls`) / DoH (`+https`, `+https-get`).
- **Wire codec:** Zero-copy `PacketView<'a>` with loop-safe compression pointer decoding (max 128 jumps) and presentation formatters for 34 named record types (`A`, `AAAA`, `NS`, `CNAME`, `SOA`, `PTR`, `HINFO`, `MX`, `TXT`, `RP`, `LOC`, `SRV`, `NAPTR`, `OPT`, `DS`, `SSHFP`, `RRSIG`, `NSEC`, `DNSKEY`, `NSEC3`, `NSEC3PARAM`, `TLSA`, `SMIMEA`, `CSYNC`, `ZONEMD`, `SVCB`, `HTTPS`, `SPF`, `TSIG`, `IXFR`, `AXFR`, `ANY`, `URI`, `CAA`) plus RFC 3597 `TYPE<n>` / `\#`.
- **Auth, EDNS0 & IDNA:** Pure-Rust RFC 8945 TSIG signing & verification (`-y [alg:]name:b64`, `hmac-sha256`/`384`/`512`), DNS Cookies (`+cookie`, RFC 7873), `0x20` case randomization (`+0x20`), IDNA2008 Punycode (RFC 3492), `+dnssec`, `+edns[=0]` / `+noedns`, `+bufsize=`, `+nsid`, `+subnet=ip/prefix`, `EDE` (RFC 8914), `+ttlunits`, `+search`, `-f` batch files, `+json`, and `--ai` (`+ai`, `--max-rr`, `--max-rdata`).
- **System resolver discovery:** Parses `/etc/resolv.conf` (`search`, `domain`, `ndots`, `timeout`, `attempts`, `use-vc`, safe IPv6 `%zone`) on Unix and uses a 4-tier zero-`unsafe` discovery chain on Windows (`Get-DnsClientServerAddress`, `netsh`, registry, `ipconfig /all`).
- **Compatibility details:** `DS`, `SMIMEA`, and `ZONEMD` hex digests print contiguously without BIND9's visual 56-character space wrap. See [COMPATIBILITY.md](COMPATIBILITY.md) and the upstream [BIND9 `dig` manual](https://bind9.readthedocs.io/en/latest/manpages.html#dig-dns-lookup-utility).

## Testing & Verification

| Suite | Scope | Result |
| :--- | :--- | :--- |
| `cargo test --release` (x86_64 Linux) | 15 unit tests + 10 RFC/feature integration tests | 25/25 passed |
| `cargo test --release --all-features` (x86_64 Linux) | Unit, RFC, feature, loopback DoT/DoH POST/GET, SIMD, and Landlock+seccomp probes | 26/26 passed |
| `tests/diff_vs_dig.py` (ARM64 Cortex-A76, `--features simd`) | 38 differential cases vs BIND9 `dig` (NEON + ARMv8 SHA2) | 38/38 passed |
| `tests/diff_vs_dig.py` (Intel Celeron J4105 `musl`, `--features simd`) | 38 differential cases vs BIND9 `dig` (`SSSE3` + `SHA-NI`, no AVX/AVX2) | 38/38 passed |
| `cargo test --release` (Windows 11) | Native unit tests (Unix `resolv.conf` test cfg-gated) | Passed |

## Help Us Test & License

`qdig` is pre-1.0. If a record type prints differently from `dig`, or if a query flag you rely on in scripts is missing, open an issue with the exact `qdig` command, OS/architecture, and expected output (redact any private hostnames or internal IPs). Report security bugs privately as described in [SECURITY.md](SECURITY.md).

Dual-licensed under either the [MIT License](LICENSE-MIT) or the [Apache License, Version 2.0](LICENSE-APACHE), at your option.
