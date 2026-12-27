# Security

## Posture

- **No `unsafe` code:** Both `src/lib.rs` and `src/main.rs` declare `#![forbid(unsafe_code)]`. System resolver discovery on Windows calls `ipconfig /all` via `std::process::Command` instead of using raw FFI bindings.
- **Zero third-party dependencies:** `[dependencies]` in `Cargo.toml` is empty. There is no supply-chain exposure outside the Rust standard library and the platform C/OS runtime (none on static `musl`).
- **Response validation (RFC 5452):** Every UDP reply is checked for matching source IP/port, `QR=1`, matching 16-bit transaction ID, and matching question name/type before being accepted. Stray or spoofed packets are dropped until timeout.
- **Transaction ID generation:** `qdig` derives 16-bit DNS transaction IDs from `std::collections::hash_map::RandomState` (seeded by the OS CSPRNG in Rust's standard library), mixed with PID and timestamps.
- **Bounded parsing & tracing:**
  - Wire name compression (`decode_name`) aborts after 128 pointer jumps and checks every slice offset against packet length to prevent infinite loops and out-of-bounds panics.
  - Queries are encoded into a fixed `[u8; 512]` stack buffer and UDP responses default to a `[u8; 4096]` stack buffer (growing only when `+bufsize=<n>` requests more than 4096 bytes).
  - Iterative `+trace` caps delegation following at 20 hops to stop referral loops.
- **No silent privilege escalation or persistence:** `qdig` reads only `/etc/resolv.conf` (Unix) or `ipconfig /all` stdout (Windows) when `@server` is omitted, sends only the requested DNS query, and writes nothing to disk.

## Known Limits

- **No DNSSEC cryptographic validation:** `+dnssec` sets the `DO` flag and prints `AD`, `RRSIG`, `DNSKEY`, `DS`, `NSEC`, and `NSEC3` records, but `qdig` does not verify cryptographic chains of trust locally.
- **No encrypted DNS transports yet:** Standard UDP and TCP port 53 traffic is plaintext. Do not send sensitive hostnames over untrusted networks without a VPN or encrypted local stub resolver.
- **Windows cross-compile ASLR caveat:** Linux-to-MinGW builds require `--disable-dynamicbase` to work around an Ubuntu 24.04 `mingw-w64` GCC 13 relocation bug (see [INSTALL.md](INSTALL.md)). Prefer native MSVC builds on Windows when ASLR matters.

## Reporting a Vulnerability

Do not open a public issue for security bugs (memory exhaustion, infinite loops, parser panics, response spoofing bypasses). Report them privately via GitHub Security Advisories:

https://github.com/gtfostudios/qdig/security/advisories/new

Include the `qdig` version, OS/architecture, exact command line, and a minimal packet capture or reproduction script if available.
