# Install

`qdig` has zero Cargo dependencies in its default build and needs no external C DNS or TLS libraries. Rust 1.88 or newer (edition 2021) is required.

## Build From Source (Linux / macOS)

Default zero-dependency build (`#![forbid(unsafe_code)]`):

```bash
git clone https://github.com/gtfostudios/qdig.git
cd qdig
cargo build --release
sudo install -m 0755 target/release/qdig /usr/local/bin/qdig
qdig -v
```

Maximum-optimization release build with opt-in features:

```bash
# Hardware SIMD acceleration (zero external crates, runtime CPUID/HWCAP dispatch, 0 SIGILL)
cargo build --profile release-dist --features simd

# Full feature build (SIMD + DoT/DoH TLS + Linux Landlock/seccomp --sandbox)
cargo build --profile release-dist --all-features
```

Do not pass `-C target-cpu=native` when building binaries intended for distribution across mixed CPUs (for example non-AVX Intel Celeron hosts). `--features simd` probes CPU capabilities once at startup via `OnceLock<CpuCaps>` and dispatches safely to `AVX2`, `SSSE3`, `SHA-NI`, `NEON`, ARMv8 `SHA2`, or scalar fallbacks.

## Static `musl` Binary (Linux x86_64)

Produces a statically linked binary (~705 KiB with `--features simd`) with ~0.5 MiB RSS that runs across older and newer glibc distributions and non-AVX x86_64 CPUs:

```bash
rustup target add x86_64-unknown-linux-musl
sudo apt-get install -y musl-tools
CC_x86_64_unknown_linux_musl=musl-gcc \
CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=musl-gcc \
cargo build --profile release-dist --target x86_64-unknown-linux-musl --features simd
```

Verify static linking:

```bash
ldd target/x86_64-unknown-linux-musl/release-dist/qdig
# Expected: statically linked (or: not a dynamic executable)
```

## Cross-Compile for ARM64 (`aarch64-unknown-linux-gnu`)

From an x86_64 Linux host:

```bash
rustup target add aarch64-unknown-linux-gnu
sudo apt-get install -y gcc-aarch64-linux-gnu
CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc \
cargo build --profile release-dist --target aarch64-unknown-linux-gnu --features simd
```

## Build `.deb` and `.rpm` Packages (`nfpm`)

From a host with `nfpm` and `envsubst` installed, package built `arm64` or `amd64` binaries into `.deb` and `.rpm` archives plus `SHA256SUMS`:

```bash
mkdir -p dist
PKG_VERSION=0.2.0 PKG_ARCH=arm64 PKG_BIN_PATH=target/aarch64-unknown-linux-gnu/release-dist/qdig \
  envsubst < packaging/nfpm.yaml > /tmp/qdig-nfpm.yaml
nfpm package -f /tmp/qdig-nfpm.yaml -p deb -t dist/
nfpm package -f /tmp/qdig-nfpm.yaml -p rpm -t dist/

PKG_VERSION=0.2.0 PKG_ARCH=amd64 PKG_BIN_PATH=target/x86_64-unknown-linux-musl/release-dist/qdig \
  envsubst < packaging/nfpm.yaml > /tmp/qdig-nfpm.yaml
nfpm package -f /tmp/qdig-nfpm.yaml -p deb -t dist/
nfpm package -f /tmp/qdig-nfpm.yaml -p rpm -t dist/

(cd dist && sha256sum *.deb *.rpm > SHA256SUMS)
```

## Windows Build

Native MSVC (recommended; keeps full ASLR enabled):

```powershell
git clone https://github.com/gtfostudios/qdig.git
cd qdig
cargo build --release
.\target\release\qdig.exe -v
```

Cross-compiling from Linux via `mingw-w64` (`x86_64-pc-windows-gnu`):

```bash
rustup target add x86_64-pc-windows-gnu
sudo apt-get install -y gcc-mingw-w64-x86-64
RUSTFLAGS="-C link-arg=-Wl,--disable-dynamicbase" \
CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=x86_64-w64-mingw32-gcc \
cargo build --release --target x86_64-pc-windows-gnu
```

Caveat: on Ubuntu 24.04 with `mingw-w64` GCC 13 and `rustc 1.101.0`, the linker emits `DYNAMIC_BASE` without valid Rust base relocations, which crashes at startup with `0xC0000005` on Windows 11. Passing `--disable-dynamicbase` only in the cross-compile environment avoids that crash. We intentionally do not commit that flag to `.cargo/config.toml` so native Windows MSVC builds keep ASLR turned on.

## Verification & Rollback

Check the installed binary against your system `dig` (38 differential cases):

```bash
python3 tests/diff_vs_dig.py /usr/local/bin/qdig
```

`qdig` does not replace `/usr/bin/dig`. To uninstall a manual install, remove `/usr/local/bin/qdig` (or `sudo apt remove qdig` for `.deb` installs):

```bash
sudo rm -f /usr/local/bin/qdig
```
