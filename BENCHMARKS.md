# Benchmarks

Every number below was measured on real machines using local loopback UDP/TCP mock servers (no internet jitter) and `/usr/bin/time -f %M` for peak resident set size (RSS). Warmup runs precede timing runs and medians are reported unless noted.

## Binary Footprint & Dynamic Libraries

Release profile: `opt-level = 3`, `lto = "thin"` (`lto = "fat"` in `release-dist`), `codegen-units = 1`, `strip = true`, `panic = "abort"`.

| Binary | Size | Dynamic Libraries (`ldd`) |
| :--- | :--- | :--- |
| `/usr/bin/dig` (`DiG 9.20.24-1ubuntu0.5-Ubuntu`, ARM64) | 194.9 KiB | 33 |
| `qdig` v0.2.0 (`aarch64-unknown-linux-gnu`, `release-dist`, `--features simd`) | 582 KiB | 4 (`vdso`, `libgcc_s`, `libc`, `ld-linux`) |
| `qdig` v0.2.0 (`x86_64-unknown-linux-gnu`, `release`, default zero-dep) | 662 KiB | 4 |
| `qdig` v0.2.0 (`x86_64-unknown-linux-gnu`, `release`, `--features simd`) | 690 KiB | 4 |
| `qdig` v0.2.0 (`x86_64-unknown-linux-musl`, `release-dist`, `--features simd`) | 705 KiB | 0 (statically linked) |

## In-Process Micro-Benchmarks (v0.2.0 SWAR + Opt-In SIMD)

Measured on Intel Core i9-14900K (Ubuntu 24.04.5, `x86_64`, `--release`, median ns/op across repeated iterations) comparing pre-optimization baseline against v0.2.0 pure-safe SWAR/LUT/zero-alloc (default) and v0.2.0 with `--features simd` (`AVX2` + `SHA-NI`).

| Hot Kernel | Baseline | v0.2.0 Default (0 `unsafe`) | v0.2.0 `--features simd` | Total Speedup |
| :--- | :--- | :--- | :--- | :--- |
| `hex_upper` (1 KiB RDATA) | 1100.7 ns | 626.3 ns | 87.6 ns | 12.6x |
| `json_escape` (clean ASCII) | 123.8 ns | 12.2 ns | 12.4 ns | 10.0x |
| `base64_encode` (1 KiB) | 1012.5 ns | 458.6 ns | 111.6 ns | 9.1x |
| `sha256` (1 KiB) | 2599.4 ns | 2607.3 ns | 430.4 ns | 6.0x |
| `hmac_sha256` (1 KiB) | 3080.4 ns | 3093.4 ns | 526.7 ns | 5.8x |
| `verify_tsig` (query reply) | 940.5 ns | 923.2 ns | 248.6 ns | 3.8x |
| `NSEC` type bitmap format (`leading_zeros`) | 237.3 ns | 90.7 ns | 80.5 ns | 2.9x |
| `render_exchange` (`+json`) | 2572.3 ns | 1044.2 ns | 964.2 ns | 2.7x |
| `base64_decode` (1 KiB, 256-entry LUT) | 1544.5 ns | 644.6 ns | 634.7 ns | 2.4x |
| `render_exchange` (text) | 2152.3 ns | 1352.8 ns | 1165.8 ns | 1.8x |

## Head-to-Head ARM64 Results (CLI End-to-End)

Host: ARM64 Cortex-A76, Ubuntu 26.04.1 (kernel `7.0.0-1024-raspi`). Both binaries ran back-to-back against the same local mock UDP+TCP server (1 warmup + 7 runs median).

| Scenario | `dig` Latency | `dig` Max RSS | `qdig` Latency | `qdig` Max RSS | Speedup / RAM Ratio |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `-v` (version exit) | 12.90 ms | 15.36 MiB | 0.84 ms | 1.70 MiB | 15.4x faster, 9.0x less RAM |
| `+short` (UDP) | 16.04 ms | 18.46 MiB | 1.37 ms | 1.94 MiB | 11.7x faster, 9.5x less RAM |
| Full output (UDP) | 16.22 ms | 18.46 MiB | 1.41 ms | 1.95 MiB | 11.5x faster, 9.5x less RAM |
| `+tcp` | 16.49 ms | 18.45 MiB | 1.54 ms | 1.82 MiB | 10.7x faster, 10.1x less RAM |
| `+dnssec` (DO + RRSIG) | 16.33 ms | 18.46 MiB | 1.24 ms | 1.95 MiB | 13.2x faster, 9.5x less RAM |

## Multi-Architecture Verification Matrix

| Hardware / CPU Features | OS / libc | Build | `+short` UDP Latency | Max RSS | `diff_vs_dig.py` |
| :--- | :--- | :--- | :--- | :--- | :--- |
| ARM64 Cortex-A76 (`neon`, `sha2`) | Ubuntu 26.04.1 | `aarch64-gnu` (`--features simd`) | 1.37 ms (`dig`: 16.04 ms) | 1.94 MiB (`dig`: 18.46 MiB) | 38/38 |
| Intel Celeron J4105 (`sse4_2`, `ssse3`, `sha_ni`, no AVX/AVX2) | Ubuntu 26.10 / glibc 2.44 | `x86_64-musl` (`--features simd`) | 1.13 ms (`dig`: 28.39 ms) | 0.53 MiB (`dig`: 17.05 MiB) | 38/38 |
| Intel Celeron J4105 (no AVX/AVX2) | Ubuntu 26.10 / glibc 2.44 | `x86_64-gnu` | 2.11 ms (`dig`: 28.39 ms) | 2.25 MiB (`dig`: 17.05 MiB) | 24/24 (v0.1.0) |
| Intel Core i7-6700HQ (`avx2`) | Ubuntu 26.04.1 / glibc 2.43 | `x86_64-musl` | 0.80 ms (`dig`: 12.92 ms) | 0.46 MiB (`dig`: 17.52 MiB) | 24/24 (v0.1.0) |
| Intel Core i9-14900K (`avx2`, `sha_ni`) | Ubuntu 24.04.5 / glibc 2.39 | `x86_64-gnu` (`--all-features`) | n/a (no `dig`) | n/a | 26/26 `cargo test --all-features` |
| Intel Core i9-14900K (Windows 11) | Windows 11 build 26300 | `x86_64-pc-windows-gnu` | 6.25 ms avg cold `-v` (5 runs) | n/a | unit tests + live checks |

Why is `musl` both faster and ~4x smaller in RSS than `gnu` on Linux? Dynamic glibc startup maps shared objects, runs relocations, and allocates larger initial arenas. A static `musl` binary maps straight into `main` with minimal memory overhead.

## Reproducing

Run the 38-case differential parity suite against your system `dig`:

```bash
python3 tests/diff_vs_dig.py target/release/qdig
```

Measure `-v` cold-start RSS and wall time with GNU `time`:

```bash
/usr/bin/time -f "elapsed=%e maxrss_kb=%M" ./target/release/qdig -v
/usr/bin/time -f "elapsed=%e maxrss_kb=%M" /usr/bin/dig -v
```

For UDP/TCP loopback timing, run the mock server from `tests/diff_vs_dig.py` or a local authoritative stub on `127.0.0.1:<port>` so external network latency does not pollute the numbers, discard 1 warmup run, and take the median of 7 runs.
