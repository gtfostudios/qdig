# Install

`qdig` has no Cargo dependencies and needs no external C DNS or TLS libraries. Any stable Rust toolchain (edition 2021) is enough.

## Build From Source (Linux / macOS)

```bash
git clone https://github.com/gtfostudios/qdig.git
cd qdig
cargo build --release
sudo install -m 0755 target/release/qdig /usr/local/bin/qdig
qdig -v
```

## Static `musl` Binary (Linux x86_64)

Produces a 577 KiB statically linked binary with ~0.5 MiB RSS that runs on older and newer glibc distributions alike (verified on Ubuntu 24.04 through 26.10 and non-AVX Intel Celeron J4105 CPUs):

```bash
rustup target add x86_64-unknown-linux-musl
sudo apt-get install -y musl-tools
CC_x86_64_unknown_linux_musl=musl-gcc \
CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=musl-gcc \
cargo build --release --target x86_64-unknown-linux-musl
```

Verify static linking:

```bash
ldd target/x86_64-unknown-linux-musl/release/qdig
# Expected: statically linked (or: not a dynamic executable)
```

## Cross-Compile for ARM64 (`aarch64-unknown-linux-gnu`)

From an x86_64 Ubuntu host:

```bash
rustup target add aarch64-unknown-linux-gnu
sudo apt-get install -y gcc-aarch64-linux-gnu
CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc \
cargo build --release --target aarch64-unknown-linux-gnu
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

Check the installed binary against your system `dig`:

```bash
python3 tests/diff_vs_dig.py /usr/local/bin/qdig
```

`qdig` does not replace `/usr/bin/dig`. To uninstall, remove `/usr/local/bin/qdig`:

```bash
sudo rm -f /usr/local/bin/qdig
```
