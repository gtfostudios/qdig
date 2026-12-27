# qdig

`qdig` is a zero-dependency, `#![forbid(unsafe_code)]` Rust DNS query CLI modeled on BIND9 `dig`. It compiles to a single 453 to 577 KiB binary on Linux and Windows, parses DNS wire packets directly from borrowed byte slices, and emits `dig`-compatible text or structured `+json`.

Status: v0.1.0 (pre-1.0) | License: MIT OR Apache-2.0

[Install](INSTALL.md) | [Benchmarks](BENCHMARKS.md) | [Compatibility](COMPATIBILITY.md) | [Security](SECURITY.md) | [Roadmap](TODO.md) | [Changelog](CHANGELOG.md)

## Why We Built It

BIND9 `dig` is the standard tool for DNS debugging and it handles far more of the protocol than `qdig` ever will. On modern Ubuntu, though, invoking `/usr/bin/dig` drags in 33 shared libraries (OpenSSL, libisc, libdns, libuv, libxml2, and more) just to send a 40-byte UDP packet and print an IP address. In automation, health checks, and AI tool loops that shell out to `dig` dozens of times per minute, that startup cost adds up.

We built `qdig` with three simple goals:
- Zero external crates in `Cargo.toml` and `#![forbid(unsafe_code)]` across the entire crate.
- Fast startup and low memory use by writing directly into a stack `[u8; 512]` query buffer, reading UDP replies into a stack `[u8; 4096]` buffer, and borrowing names and RDATA from `PacketView<'a>`.
- Familiar `dig` syntax (`@server`, `-x`, `-p`, `-t`, `+short`, `+dnssec`, `+trace`, `+noall +answer`) plus built-in `+json` when scripts want structured output.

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

Honest trade-off: `/usr/bin/dig` is smaller on disk (194.9 KiB vs 452.8 KiB for `qdig` on ARM64 and 576.8 KiB for static `musl` on x86_64) because BIND9 relies on 33 dynamically linked system libraries that are already installed on the machine. `qdig` trades ~260 KiB of extra file size for zero runtime DNS/TLS dependencies (only 4 base system libs on glibc, and 0 on static `musl`). Full tables and reproduction commands are in [BENCHMARKS.md](BENCHMARKS.md).

## Quickstart

Build from source (requires only a Rust toolchain, no C libraries):

```bash
git clone https://github.com/gtfostudios/qdig.git
cd qdig
cargo build --release
sudo install -m 0755 target/release/qdig /usr/local/bin/qdig
```

Common queries:

```bash
# Short A lookup against Cloudflare
qdig @1.1.1.1 example.com A +short

# Reverse PTR lookup
qdig @1.1.1.1 -x 1.1.1.1 +short

# DNSSEC query with DO bit and RRSIG output
qdig @1.1.1.1 example.com A +dnssec

# Iterative delegation trace from built-in IANA root hints
qdig example.com A +trace

# Structured JSON output
qdig @1.1.1.1 example.com A +json
```

Windows PowerShell note: `@` is the PowerShell splatting operator, so quote `@server` when invoking `qdig.exe`:

```powershell
.\qdig.exe "@1.1.1.1" example.com A +short
```

## Core Features & Compatibility

- **Transport & resilience:** UDP with automatic `TC=1` fallback to TCP (`+ignore` disables fallback, `+tcp` / `+vc` forces TCP), `TCP_NODELAY`, configurable `+time=`, `+tries=`, `+retry=`, `-p`, `-b addr[#port]`, and `-4` / `-6`.
- **Wire codec:** Zero-copy `PacketView<'a>` with loop-safe compression pointer decoding (max 128 jumps) and presentation formatters for 25 common record types (`A`, `AAAA`, `NS`, `CNAME`, `SOA`, `PTR`, `HINFO`, `MX`, `TXT`, `SRV`, `NAPTR`, `OPT`, `DS`, `SSHFP`, `RRSIG`, `NSEC`, `DNSKEY`, `NSEC3`, `NSEC3PARAM`, `TLSA`, `SVCB`, `HTTPS`, `SPF`, `ANY`, `CAA`) plus RFC 3597 `TYPE<n>` / `\#`.
- **EDNS0 & diagnostics:** `+dnssec`, `+edns[=0]` / `+noedns`, `+bufsize=`, `+nsid`, `+subnet=ip/prefix`, Extended DNS Errors (`EDE`, RFC 8914), `+ttlunits`, `+noall` / `+all`, per-section toggles, and `+json`.
- **System resolver discovery:** Reads `/etc/resolv.conf` on Unix and parses `ipconfig /all` on Windows, with no `unsafe` FFI calls.
- **BIND9 differences:** `DS` hex digests print contiguously without BIND9's visual 56-character space wrap, and features like TSIG, AXFR, DoT/DoH, IDNA, and batch `-f` files are not implemented. See [COMPATIBILITY.md](COMPATIBILITY.md) and the upstream [BIND9 `dig` manual](https://bind9.readthedocs.io/en/latest/manpages.html#dig-dns-lookup-utility).

## Testing & Verification

| Suite | Scope | Result |
| :--- | :--- | :--- |
| `cargo test --release` (ARM64 Linux) | 7 unit tests + 4 RFC conformance integration tests | 11/11 passed |
| `cargo test --release` (x86_64 WSL2) | 7 unit tests + 4 RFC conformance integration tests | 11/11 passed |
| `cargo test --release` (Windows 11) | 6 native unit tests (Unix `resolv.conf` test cfg-gated) | 6/6 passed |
| `tests/diff_vs_dig.py` (ARM64 Linux) | 24 differential cases vs BIND9 `dig` | 24/24 passed |
| `tests/diff_vs_dig.py` (Celeron J4105 `musl` & `gnu`) | 24 differential cases vs BIND9 `dig` (no AVX/AVX2) | 24/24 passed (both) |
| `tests/diff_vs_dig.py` (i7-6700HQ `musl`) | 24 differential cases vs BIND9 `dig` | 24/24 passed |

We also ran live checks against `1.1.1.1` on Linux (`A`, `-x`, `+dnssec`, `+trace`) and Windows 11 (`A`, `-x`, `+dnssec`, `+json`, and default resolver discovery without `@server`).

## Help Us Test & License

`qdig` is pre-1.0. If a record type prints differently from BIND9 `dig`, or if a query flag you rely on in scripts is missing, open an issue with the exact `qdig` command, OS/architecture, and expected output (redact any private hostnames or internal IPs). Report security bugs privately as described in [SECURITY.md](SECURITY.md).

Dual-licensed under either the [MIT License](LICENSE-MIT) or the [Apache License, Version 2.0](LICENSE-APACHE), at your option.
