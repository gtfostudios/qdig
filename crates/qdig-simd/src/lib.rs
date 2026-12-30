//! Quarantined zero-dependency CPU SIMD leaf crate for `qdig` (`--features simd`).
//!
//! All `unsafe` CPU intrinsics live strictly inside this audited leaf crate behind safe
//! slice APIs so `qdig` itself keeps `#![forbid(unsafe_code)]`.
//!
//! Dispatches once per process via `OnceLock<CpuCaps>` — never requires `-C target-cpu=native`
//! and runs crash-free (`0` `SIGILL`) across baseline `x86_64` (SSE2/SSSE3/SSE4.2), `AVX2`,
//! `SHA-NI`, `aarch64` (`NEON`, ARMv8 `SHA2`), and portable scalar fallbacks.

pub mod bytes;
pub mod caps;
pub mod crypto;

pub use bytes::{
    base64_encode_bytes, base64_encode_scalar, find_subslice, find_subslice_scalar,
    hex_encode_lower, hex_encode_scalar, hex_encode_upper,
};
pub use caps::{cpu_caps, CpuCaps, CpuTier};
pub use crypto::{sha256_compress, sha256_compress_scalar};
