# Roadmap & TODO

## Completed (v0.2.0)

- [x] Batch query file mode (`-f <file>` / `-` for stdin) using exit code `8` (`QdigError::BatchError`), multi-query CLI arguments with trailing global switches, and `+keepopen` persistent TCP/DoT/DoH connection reuse.
- [x] Full `/etc/resolv.conf` parsing (`search`, `domain`, `ndots`, `options`), `+search`/`+nosearch` expansion, `OnceLock` config caching, and safe IPv6 `%zone` preservation.
- [x] 4-tier zero-`unsafe` Windows DNS discovery (`Get-DnsClientServerAddress`, `netsh`, registry, `ipconfig /all`).
- [x] `+json` metadata for `nsid`, `ede`, `cookie`, and `tsig` (matching text mode).
- [x] IPv6 root hints (`a` to `f.root-servers.net`) in `+trace`.
- [x] Six additional named RR parsers/formatters: `SMIMEA`, `LOC`, `RP`, `URI`, `ZONEMD`, `CSYNC` (34 named types total).
- [x] DNS Cookies (RFC 7873, `+cookie[=hex]` / `+nocookie`), DNS `0x20` case randomization (`+0x20`), IDNA2008 Punycode (RFC 3492), pure-Rust TSIG (RFC 8945, `-y`), and `O(1)`-memory multi-message `AXFR`/`IXFR` TCP streaming.
- [x] Optional Cargo feature `tls` (off by default) for DoT (RFC 7858, `+tls`), DoH POST (RFC 8484, `+https`), DoH GET `base64url` (`+https-get`), cached `ClientConfig`, and HTTP/1.1 keep-alive pooling under `+keepopen`.
- [x] Pure-safe SWAR, LUT, `leading_zeros()`, and zero-alloc hot-path optimizations across wire parsing, encoding, and rendering (`1.8x` to `10x` in-process speedups with zero `unsafe`).
- [x] Optional zero-dep quarantined SIMD leaf crate (`--features simd`, `crates/qdig-simd`) with runtime-dispatched `SHA-NI`/`ARMv8 SHA2` and `AVX2`/`SSSE3`/`NEON` Hex/Base64/subslice kernels (up to `12.6x` speedup, zero `SIGILL` on non-AVX CPUs).
- [x] Optional Linux `Landlock` + `W^X` `seccomp-bpf` self-sandboxing (`--features sandbox`, `--sandbox`, `crates/qdig-sandbox`).
- [x] Explicit stderr warning when `-b` is combined with TCP, `TC=1` fallback, `AXFR`/`IXFR`, DoT, or DoH.
- [x] Expanded `tests/diff_vs_dig.py` to 38 differential cases verified on ARM64 and Celeron J4105 `musl`.
- [x] `nfpm` `.deb` and `.rpm` packaging config (`packaging/nfpm.yaml`) and `[profile.release-dist]`.

## Planned

- Publish signed `v0.2.0` GitHub Release binaries (`.deb`, `.rpm`, static `musl`, ARM64, Windows, `SHA256SUMS`) and APT repository packages.
- Add optional DNS-over-QUIC (`+quic`, RFC 9250) behind an opt-in feature flag once pure-Rust QUIC overhead fits `qdig`'s footprint goals.
- Add optional shell completions (`bash`, `zsh`, `fish`, `powershell`) to the Linux packages.

## Intentionally Out of Scope

- Full BIND9 zone-file authoring or authoritative/recursive server duties.
- Full cryptographic DNSSEC chain validation (use `delv` or a validating local resolver).
- `+yaml` output mode and `SIG(0)` (`-k`) key-file signing.
- Pulling external crates into the default (feature-free) build.
