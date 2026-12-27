# Benchmarks

Every number below was measured on real machines using local loopback UDP/TCP mock servers (no internet jitter) and `/usr/bin/time -f %M` for peak resident set size (RSS). Warmup runs precede timing runs and medians are reported unless noted.

## Binary Footprint & Dynamic Libraries

Release profile: `opt-level = 3`, `lto = "thin"`, `codegen-units = 1`, `strip = true`, `panic = "abort"`, zero external crates. Cross-compiled with `rustc 1.101.0` on Ubuntu 24.04.5 (`x86_64`).

| Binary | Size (bytes) | Size | Dynamic Libraries (`ldd`) |
| :--- | :--- | :--- | :--- |
| `/usr/bin/dig` (`DiG 9.20.24-1ubuntu0.5-Ubuntu`, ARM64) | 199,584 | 194.9 KiB | 33 |
| `qdig` (`aarch64-unknown-linux-gnu`) | 463,664 | 452.8 KiB | 4 (`vdso`, `libgcc_s`, `libc`, `ld-linux`) |
| `qdig` (`x86_64-unknown-linux-gnu`) | 473,440 | 462.3 KiB | 4 |
| `qdig.exe` (`x86_64-pc-windows-gnu`) | 495,104 | 483.5 KiB | Windows system DLLs only |
| `qdig` (`x86_64-unknown-linux-musl`) | 590,600 | 576.8 KiB | 0 (statically linked) |

## Phase 0 Baseline (`dig` Alone, ARM64)

Measured before writing `qdig` on ARM64 Cortex-A76 (Ubuntu 26.04.1, kernel `7.0.0-1024-raspi`), 1 warmup + 7 runs median against a local mock UDP+TCP server:

| Command | Median Wall Time | Max RSS |
| :--- | :--- | :--- |
| `dig -v` | 15.82 ms | 13.80 MiB |
| `dig +short` (UDP) | 31.98 ms | 18.45 MiB |
| `dig` full output (UDP) | 31.98 ms | 18.45 MiB |
| `dig +tcp` | 31.99 ms | 18.46 MiB |
| `dig +dnssec` | 32.02 ms | 18.46 MiB |

Note: BIND9 `dig` showed lower wall times (~16 ms) in the later head-to-head run on the same host because the mock responder and host thermal/frequency state differed between sessions; the head-to-head numbers below were collected back-to-back in the same run.

## Head-to-Head ARM64 Results

Host: ARM64 Cortex-A76, Ubuntu 26.04.1 (kernel `7.0.0-1024-raspi`). Both binaries ran back-to-back against the same local mock UDP+TCP server (1 warmup + 7 runs median).

| Scenario | `dig` Latency | `dig` Max RSS | `qdig` Latency | `qdig` Max RSS | Speedup / RAM Ratio |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `-v` (version exit) | 12.90 ms | 15.36 MiB | 0.84 ms | 1.70 MiB | 15.4x faster, 9.0x less RAM |
| `+short` (UDP) | 16.04 ms | 18.46 MiB | 1.37 ms | 1.94 MiB | 11.7x faster, 9.5x less RAM |
| Full output (UDP) | 16.22 ms | 18.46 MiB | 1.41 ms | 1.95 MiB | 11.5x faster, 9.5x less RAM |
| `+tcp` | 16.49 ms | 18.45 MiB | 1.54 ms | 1.82 MiB | 10.7x faster, 10.1x less RAM |
| `+dnssec` (DO + RRSIG) | 16.33 ms | 18.46 MiB | 1.24 ms | 1.95 MiB | 13.2x faster, 9.5x less RAM |

## Multi-Architecture Fleet Matrix

| Hardware / CPU Features | OS / libc | Build | `+short` UDP Latency | Max RSS | `diff_vs_dig.py` |
| :--- | :--- | :--- | :--- | :--- | :--- |
| ARM64 Cortex-A76 | Ubuntu 26.04.1 | `aarch64-gnu` | 1.37 ms (`dig`: 16.04 ms) | 1.94 MiB (`dig`: 18.46 MiB) | 24/24 |
| Intel Celeron J4105 (`sse4_2`, `aes`, `sha_ni`, no AVX/AVX2) | Ubuntu 26.10 / glibc 2.44 | `x86_64-musl` | 1.13 ms (`dig`: 28.39 ms) | 0.53 MiB (`dig`: 17.05 MiB) | 24/24 |
| Intel Celeron J4105 (no AVX/AVX2) | Ubuntu 26.10 / glibc 2.44 | `x86_64-gnu` | 2.11 ms (`dig`: 28.39 ms) | 2.25 MiB (`dig`: 17.05 MiB) | 24/24 |
| Second Celeron J4105 (no AVX/AVX2) | Ubuntu 26.10 | `x86_64-musl` | smoke check only | n/a | live `1.1.1.1` passed |
| Intel Core i7-6700HQ | Ubuntu 26.04.1 / glibc 2.43 | `x86_64-musl` | 0.80 ms (`dig`: 12.92 ms) | 0.46 MiB (`dig`: 17.52 MiB) | 24/24 |
| Intel Core i9-14900K (WSL2) | Ubuntu 24.04.5 / glibc 2.39 | `x86_64-gnu` | no `dig` installed | n/a | 11/11 `cargo test --release` |
| Intel Core i9-14900K (Windows 11) | Windows 11 build 26300 | `x86_64-pc-windows-gnu` | 6.25 ms avg cold `-v` (5 runs) | n/a | 6/6 unit tests + live checks |

Why is `musl` both faster and ~4x smaller in RSS than `gnu` on Linux? Dynamic glibc startup maps shared objects, runs relocations, and allocates larger initial arenas. A static `musl` binary maps straight into `main` with minimal memory overhead.

## Reproducing

Run the differential parity suite against your system `dig`:

```bash
python3 tests/diff_vs_dig.py target/release/qdig
```

Measure `-v` cold-start RSS and wall time with GNU `time`:

```bash
/usr/bin/time -f "elapsed=%e maxrss_kb=%M" ./target/release/qdig -v
/usr/bin/time -f "elapsed=%e maxrss_kb=%M" /usr/bin/dig -v
```

For UDP/TCP loopback timing, run the mock server from `tests/diff_vs_dig.py` or your own local authoritative stub on `127.0.0.1:<port>` so external network latency does not pollute the numbers, discard 1 warmup run, and take the median of 7 runs.
