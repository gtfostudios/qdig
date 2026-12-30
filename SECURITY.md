# Security

## Posture

- **Zero `unsafe` in core:** Both `src/lib.rs` and `src/main.rs` declare `#![forbid(unsafe_code)]`. System resolver discovery on Windows uses a 4-tier zero-FFI chain (`Get-DnsClientServerAddress`, `netsh`, registry, `ipconfig /all`) via `std::process::Command`.
- **Quarantined opt-in leaf crates:** Optional hardware acceleration (`--features simd` -> `crates/qdig-simd`) and Linux kernel self-sandboxing (`--features sandbox` -> `crates/qdig-sandbox`) are isolated in dedicated opt-in leaf crates so the core parser and network engine remain `#![forbid(unsafe_code)]`. Every `unsafe` block in those leaf crates carries an explicit `// SAFETY:` invariant and dispatches via cached runtime CPUID/HWCAP probes (`OnceLock<CpuCaps>`).
- **Zero third-party dependencies by default:** `[features] default = []` pulls zero external crates. There is no supply-chain exposure outside the Rust standard library and the platform C/OS runtime (none on static `musl`).
- **Response validation (RFC 5452):** Every UDP reply is checked for matching source IP/port, `QR=1`, matching 16-bit transaction ID, and matching question name/type/class (plus exact case echo when `+0x20` is enabled) before being accepted. Stray or spoofed packets are dropped until timeout. Each UDP query binds a fresh ephemeral local port to preserve Kaminsky-spoofing entropy.
- **Constant-time TSIG verification:** RFC 8945 TSIG MAC comparisons use constant-time byte comparison (`ct_eq` with `std::hint::black_box`) and verify fudge windows, original IDs, and chained MACs across multi-message `AXFR`/`IXFR` transfers.
- **Transaction ID and Cookie entropy:** `qdig` derives 16-bit DNS transaction IDs, 64-bit DNS client cookies, and `0x20` bit masks from `std::collections::hash_map::RandomState` (seeded by the OS CSPRNG in Rust's standard library), mixed with PID and timestamps.
- **Bounded parsing & streaming:**
  - Wire name compression (`decode_name`) aborts after 128 pointer jumps and checks every slice offset against packet and RDATA boundaries to prevent infinite loops and out-of-bounds panics.
  - Standard queries encode into a `[u8; 512]` stack buffer and UDP responses default to a `[u8; 4096]` stack buffer (growing only when `+bufsize=<n>` requests more than 4096 bytes).
  - `AXFR`/`IXFR` transfers stream frame-by-frame in `O(1)` memory capped at 65,536 messages.
  - Iterative `+trace` caps delegation following at 20 hops to stop referral loops.
- **Opt-in Linux self-sandboxing (`--features sandbox`, `--sandbox`):** On Linux 5.13+ / 6.7+, passing `--sandbox` applies `PR_SET_NO_NEW_PRIVS`, `Landlock` filesystem confinement (allowing only system runtime libs, `/etc/resolv.conf`, `/etc/hosts`, `/sys/class/net`, TLS roots, and target query TCP ports, while denying `~/.ssh`, `~/.aws`, `~/.gnupg`, and all `FS_EXECUTE` rights), and a `W^X` `seccomp-bpf` filter blocking `RWX`/`W->X` mappings, `execve`, `ptrace`, `bpf`, and `userfaultfd`. Batch `-f` files are read before the sandbox locks down.
- **Encrypted DNS transports (`--features tls`):** Supports DNS-over-TLS (RFC 7858, `+tls`) and DNS-over-HTTPS POST/GET (RFC 8484, `+https` / `+https-get`) using `rustls` (`ring` provider) with Mozilla `webpki-roots` and strict SNI/certificate verification (`+tls-hostname=<name>`).

## Known Limits

- **No DNSSEC cryptographic validation:** `+dnssec` sets the `DO` flag and prints `AD`, `RRSIG`, `DNSKEY`, `DS`, `NSEC`, and `NSEC3` records, but `qdig` does not verify cryptographic chains of trust locally.
- **Plaintext default transport:** Standard UDP and TCP port 53 queries are plaintext. Build with `--features tls` and use `+tls`, `+https`, or `+https-get` when querying over untrusted networks.
- **Windows cross-compile ASLR caveat:** Linux-to-MinGW builds require `--disable-dynamicbase` to work around an Ubuntu 24.04 `mingw-w64` GCC 13 relocation bug (see [INSTALL.md](INSTALL.md)). Prefer native MSVC builds on Windows when ASLR matters.

## Reporting a Vulnerability

Do not open a public issue for security bugs (memory exhaustion, infinite loops, parser panics, response spoofing bypasses). Report them privately via GitHub Security Advisories:

https://github.com/gtfostudios/qdig/security/advisories/new

Include the `qdig` version, OS/architecture, exact command line, and a minimal packet capture or reproduction script if available.
