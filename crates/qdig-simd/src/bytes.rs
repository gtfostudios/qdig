//! Runtime-dispatched SIMD subslice search, Hex, and Base64 encoders
//! (`AVX2`, `SSSE3`, `SSE2`, `aarch64` `NEON`, and zero-unsafe scalar/SWAR fallbacks).

#[cfg(target_arch = "x86_64")]
use crate::caps::cpu_caps;

/// Portable 64-bit SWAR single-byte scanner (`0` unsafe).
#[inline]
#[must_use]
pub fn scan_byte_swar(bytes: &[u8], needle: u8, start: usize) -> usize {
    const LO_MAGIC: u64 = 0x0101_0101_0101_0101;
    const HI_MAGIC: u64 = 0x8080_8080_8080_8080;
    let broadcast = u64::from(needle) * LO_MAGIC;

    let mut i = start;
    while i + 8 <= bytes.len() {
        let mut chunk = [0u8; 8];
        chunk.copy_from_slice(&bytes[i..i + 8]);
        let word = u64::from_le_bytes(chunk) ^ broadcast;
        let has_zero = (word.wrapping_sub(LO_MAGIC)) & (!word) & HI_MAGIC;
        if has_zero != 0 {
            return i + (has_zero.trailing_zeros() / 8) as usize;
        }
        i += 8;
    }
    while i < bytes.len() {
        if bytes[i] == needle {
            return i;
        }
        i += 1;
    }
    bytes.len()
}

/// Finds the first occurrence of `needle` inside `haystack` using Mula's 2-byte
/// (first + last byte) SIMD pre-filter (`AVX2`, `SSE2`, `aarch64` `NEON`, or portable fallback).
#[inline]
#[must_use]
pub fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    let nlen = needle.len();
    if nlen == 0 {
        return Some(0);
    }
    if nlen > haystack.len() {
        return None;
    }
    if nlen == 1 {
        let pos = scan_byte_swar(haystack, needle[0], 0);
        return (pos < haystack.len()).then_some(pos);
    }
    #[cfg(target_arch = "x86_64")]
    {
        if cpu_caps().avx2 && haystack.len() >= nlen + 32 {
            // SAFETY: Cached runtime CPUID verified `avx2`; bounds checked inside.
            return unsafe { x86_impl::find_subslice_avx2(haystack, needle) };
        }
        if haystack.len() >= nlen + 16 {
            // SAFETY: `sse2` is baseline on `x86_64`; bounds checked inside.
            return unsafe { x86_impl::find_subslice_sse2(haystack, needle) };
        }
        find_subslice_scalar(haystack, needle)
    }
    #[cfg(target_arch = "aarch64")]
    {
        if haystack.len() >= nlen + 16 {
            // SAFETY: `neon` is baseline on `aarch64`; bounds checked inside.
            return unsafe { arm_impl::find_subslice_neon(haystack, needle) };
        }
        find_subslice_scalar(haystack, needle)
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        find_subslice_scalar(haystack, needle)
    }
}

/// Portable scalar fallback for [`find_subslice`] using fast first-byte anchor scan.
#[inline]
#[must_use]
pub fn find_subslice_scalar(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    let nlen = needle.len();
    if nlen == 0 {
        return Some(0);
    }
    if nlen > haystack.len() {
        return None;
    }
    let first = needle[0];
    let last = needle[nlen - 1];
    let max_start = haystack.len() - nlen;
    let mut i = 0usize;
    while i <= max_start {
        let pos = scan_byte_swar(&haystack[..=max_start], first, i);
        if pos > max_start {
            return None;
        }
        if haystack[pos + nlen - 1] == last && haystack[pos..pos + nlen] == *needle {
            return Some(pos);
        }
        i = pos + 1;
    }
    None
}

/// Encodes `src` as uppercase hexadecimal into `dst` (`dst.len() == src.len() * 2`)
/// using runtime-dispatched `AVX2` / `SSSE3` / `NEON` nibble shuffle LUTs (zero `SIGILL`).
///
/// # Panics
/// Panics if `dst.len() != src.len() * 2`.
#[inline]
pub fn hex_encode_upper(src: &[u8], dst: &mut [u8]) {
    assert_eq!(dst.len(), src.len() * 2);
    hex_encode_dispatch(src, dst, true);
}

/// Encodes `src` as lowercase hexadecimal into `dst` (`dst.len() == src.len() * 2`)
/// using runtime-dispatched `AVX2` / `SSSE3` / `NEON` nibble shuffle LUTs (zero `SIGILL`).
///
/// # Panics
/// Panics if `dst.len() != src.len() * 2`.
#[inline]
pub fn hex_encode_lower(src: &[u8], dst: &mut [u8]) {
    assert_eq!(dst.len(), src.len() * 2);
    hex_encode_dispatch(src, dst, false);
}

#[inline]
fn hex_encode_dispatch(src: &[u8], dst: &mut [u8], upper: bool) {
    #[cfg(target_arch = "x86_64")]
    {
        let caps = cpu_caps();
        if caps.avx2 && src.len() >= 16 {
            // SAFETY: Cached CPUID verified `avx2`; `dst.len() == src.len() * 2` asserted above.
            unsafe { x86_impl::hex_encode_avx2(src, dst, upper) };
            return;
        }
        if caps.ssse3 && src.len() >= 8 {
            // SAFETY: Cached CPUID verified `ssse3`; `dst.len() == src.len() * 2` asserted above.
            unsafe { x86_impl::hex_encode_ssse3(src, dst, upper) };
            return;
        }
        hex_encode_scalar(src, dst, upper);
    }
    #[cfg(target_arch = "aarch64")]
    {
        if src.len() >= 16 {
            // SAFETY: `neon` is baseline on `aarch64`; `dst.len() == src.len() * 2` asserted above.
            unsafe { arm_impl::hex_encode_neon(src, dst, upper) };
            return;
        }
        hex_encode_scalar(src, dst, upper);
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        hex_encode_scalar(src, dst, upper);
    }
}

/// Portable scalar hex encoder (`0` unsafe).
pub fn hex_encode_scalar(src: &[u8], dst: &mut [u8], upper: bool) {
    const UPPER: &[u8; 16] = b"0123456789ABCDEF";
    const LOWER: &[u8; 16] = b"0123456789abcdef";
    let lut = if upper { UPPER } else { LOWER };
    for (i, &b) in src.iter().enumerate() {
        dst[i * 2] = lut[(b >> 4) as usize];
        dst[i * 2 + 1] = lut[(b & 0x0f) as usize];
    }
}

/// Encodes `src` as standard RFC 4648 Base64 with `=` padding into `dst`, returning bytes written.
/// Uses runtime-dispatched `AVX2` (24B->32B), `SSSE3` (12B->16B), or `NEON` (48B->64B) kernels.
///
/// # Panics
/// Panics if `dst.len() < src.len().div_ceil(3) * 4`.
#[inline]
pub fn base64_encode_bytes(src: &[u8], dst: &mut [u8]) -> usize {
    let needed = src.len().div_ceil(3) * 4;
    assert!(dst.len() >= needed);
    if src.is_empty() {
        return 0;
    }
    #[cfg(target_arch = "x86_64")]
    {
        let caps = cpu_caps();
        if caps.avx2 && src.len() >= 28 {
            // SAFETY: Cached CPUID verified `avx2`; output capacity asserted above.
            return unsafe { x86_impl::base64_encode_avx2(src, dst) };
        }
        if caps.ssse3 && src.len() >= 16 {
            // SAFETY: Cached CPUID verified `ssse3`; output capacity asserted above.
            return unsafe { x86_impl::base64_encode_ssse3(src, dst) };
        }
        base64_encode_scalar(src, dst)
    }
    #[cfg(target_arch = "aarch64")]
    {
        if src.len() >= 48 {
            // SAFETY: `neon` is baseline on `aarch64`; output capacity asserted above.
            return unsafe { arm_impl::base64_encode_neon(src, dst) };
        }
        base64_encode_scalar(src, dst)
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        base64_encode_scalar(src, dst)
    }
}

/// Portable scalar RFC 4648 Base64 encoder (`0` unsafe), returning bytes written.
pub fn base64_encode_scalar(src: &[u8], dst: &mut [u8]) -> usize {
    const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let (chunks, rem) = src.as_chunks::<3>();
    let mut o = 0usize;
    for &[b0, b1, b2] in chunks {
        let t = (u32::from(b0) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        dst[o] = B64[((t >> 18) & 0x3f) as usize];
        dst[o + 1] = B64[((t >> 12) & 0x3f) as usize];
        dst[o + 2] = B64[((t >> 6) & 0x3f) as usize];
        dst[o + 3] = B64[(t & 0x3f) as usize];
        o += 4;
    }
    if !rem.is_empty() {
        let b0 = u32::from(rem[0]);
        let b1 = if rem.len() > 1 { u32::from(rem[1]) } else { 0 };
        let t = (b0 << 16) | (b1 << 8);
        dst[o] = B64[((t >> 18) & 0x3f) as usize];
        dst[o + 1] = B64[((t >> 12) & 0x3f) as usize];
        dst[o + 2] = if rem.len() > 1 {
            B64[((t >> 6) & 0x3f) as usize]
        } else {
            b'='
        };
        dst[o + 3] = b'=';
        o += 4;
    }
    o
}

#[cfg(target_arch = "x86_64")]
mod x86_impl {
    use core::arch::x86_64::*;

    // SAFETY: Caller verified `avx2` via `cpu_caps()` and `haystack.len() >= needle.len() + 32`.
    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn find_subslice_avx2(haystack: &[u8], needle: &[u8]) -> Option<usize> {
        let nlen = needle.len();
        let last_off = nlen - 1;
        let v_first = _mm256_set1_epi8(needle[0] as i8);
        let v_last = _mm256_set1_epi8(needle[last_off] as i8);
        let ptr = haystack.as_ptr();
        let limit = haystack.len() - nlen + 1;
        let mut i = 0usize;
        while i + 32 <= limit {
            // SAFETY: `i + last_off + 32 <= haystack.len()` guaranteed by loop condition.
            let (b_first, b_last) = unsafe {
                (
                    _mm256_loadu_si256(ptr.add(i).cast::<__m256i>()),
                    _mm256_loadu_si256(ptr.add(i + last_off).cast::<__m256i>()),
                )
            };
            let eq = _mm256_and_si256(
                _mm256_cmpeq_epi8(b_first, v_first),
                _mm256_cmpeq_epi8(b_last, v_last),
            );
            let mut mask = _mm256_movemask_epi8(eq) as u32;
            while mask != 0 {
                let bit = mask.trailing_zeros() as usize;
                let pos = i + bit;
                if nlen <= 2 || haystack[pos + 1..pos + last_off] == needle[1..last_off] {
                    return Some(pos);
                }
                mask &= mask - 1;
            }
            i += 32;
        }
        if i < limit {
            // SAFETY: `sse2` is baseline on `x86_64`; `&haystack[i..]` is valid.
            if let Some(rel) = unsafe { find_subslice_sse2(&haystack[i..], needle) } {
                return Some(i + rel);
            }
        }
        None
    }

    // SAFETY: `sse2` is baseline on `x86_64`; bounds checked by loop guard.
    #[target_feature(enable = "sse2")]
    pub(super) unsafe fn find_subslice_sse2(haystack: &[u8], needle: &[u8]) -> Option<usize> {
        let nlen = needle.len();
        if nlen > haystack.len() {
            return None;
        }
        let last_off = nlen - 1;
        let v_first = _mm_set1_epi8(needle[0] as i8);
        let v_last = _mm_set1_epi8(needle[last_off] as i8);
        let ptr = haystack.as_ptr();
        let limit = haystack.len() - nlen + 1;
        let mut i = 0usize;
        while i + 16 <= limit {
            // SAFETY: `i + last_off + 16 <= haystack.len()` guaranteed by loop condition.
            let (b_first, b_last) = unsafe {
                (
                    _mm_loadu_si128(ptr.add(i).cast::<__m128i>()),
                    _mm_loadu_si128(ptr.add(i + last_off).cast::<__m128i>()),
                )
            };
            let eq = _mm_and_si128(
                _mm_cmpeq_epi8(b_first, v_first),
                _mm_cmpeq_epi8(b_last, v_last),
            );
            let mut mask = _mm_movemask_epi8(eq) as u32;
            while mask != 0 {
                let bit = mask.trailing_zeros() as usize;
                let pos = i + bit;
                if nlen <= 2 || haystack[pos + 1..pos + last_off] == needle[1..last_off] {
                    return Some(pos);
                }
                mask &= mask - 1;
            }
            i += 16;
        }
        while i < limit {
            if haystack[i] == needle[0]
                && haystack[i + last_off] == needle[last_off]
                && haystack[i..i + nlen] == *needle
            {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    // SAFETY: Caller verified `avx2` via `cpu_caps()` and `dst.len() == src.len() * 2`.
    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn hex_encode_avx2(src: &[u8], dst: &mut [u8], upper: bool) {
        let lut_bytes: &[u8; 16] = if upper {
            b"0123456789ABCDEF"
        } else {
            b"0123456789abcdef"
        };
        // SAFETY: `lut_bytes` is a 16-byte array; unaligned 128-bit load is in-bounds.
        let lut128 = unsafe { _mm_loadu_si128(lut_bytes.as_ptr().cast::<__m128i>()) };
        let lut = _mm256_broadcastsi128_si256(lut128);
        let mask_0f = _mm_set1_epi8(0x0f);
        let sptr = src.as_ptr();
        let dptr = dst.as_mut_ptr();
        let mut i = 0usize;
        while i + 16 <= src.len() {
            // SAFETY: `i + 16 <= src.len()` and `(i + 16) * 2 <= dst.len()`.
            unsafe {
                let v = _mm_loadu_si128(sptr.add(i).cast::<__m128i>());
                let hi = _mm_and_si128(_mm_srli_epi16(v, 4), mask_0f);
                let lo = _mm_and_si128(v, mask_0f);
                let inter_lo = _mm_unpacklo_epi8(hi, lo);
                let inter_hi = _mm_unpackhi_epi8(hi, lo);
                let packed = _mm256_set_m128i(inter_hi, inter_lo);
                let encoded = _mm256_shuffle_epi8(lut, packed);
                _mm256_storeu_si256(dptr.add(i * 2).cast::<__m256i>(), encoded);
            }
            i += 16;
        }
        if i < src.len() {
            super::hex_encode_scalar(&src[i..], &mut dst[i * 2..], upper);
        }
    }

    // SAFETY: Caller verified `ssse3` via `cpu_caps()` and `dst.len() == src.len() * 2`.
    #[target_feature(enable = "ssse3")]
    pub(super) unsafe fn hex_encode_ssse3(src: &[u8], dst: &mut [u8], upper: bool) {
        let lut_bytes: &[u8; 16] = if upper {
            b"0123456789ABCDEF"
        } else {
            b"0123456789abcdef"
        };
        // SAFETY: `lut_bytes` is a 16-byte array; unaligned 128-bit load is in-bounds.
        let lut = unsafe { _mm_loadu_si128(lut_bytes.as_ptr().cast::<__m128i>()) };
        let mask_0f = _mm_set1_epi8(0x0f);
        let sptr = src.as_ptr();
        let dptr = dst.as_mut_ptr();
        let mut i = 0usize;
        while i + 16 <= src.len() {
            // SAFETY: `i + 16 <= src.len()` and `(i + 16) * 2 <= dst.len()`.
            unsafe {
                let v = _mm_loadu_si128(sptr.add(i).cast::<__m128i>());
                let hi = _mm_and_si128(_mm_srli_epi16(v, 4), mask_0f);
                let lo = _mm_and_si128(v, mask_0f);
                let enc_lo = _mm_shuffle_epi8(lut, _mm_unpacklo_epi8(hi, lo));
                let enc_hi = _mm_shuffle_epi8(lut, _mm_unpackhi_epi8(hi, lo));
                _mm_storeu_si128(dptr.add(i * 2).cast::<__m128i>(), enc_lo);
                _mm_storeu_si128(dptr.add(i * 2 + 16).cast::<__m128i>(), enc_hi);
            }
            i += 16;
        }
        while i + 8 <= src.len() {
            // SAFETY: `i + 8 <= src.len()` and `(i + 8) * 2 <= dst.len()`.
            unsafe {
                let v = _mm_loadl_epi64(sptr.add(i).cast::<__m128i>());
                let hi = _mm_and_si128(_mm_srli_epi16(v, 4), mask_0f);
                let lo = _mm_and_si128(v, mask_0f);
                let enc = _mm_shuffle_epi8(lut, _mm_unpacklo_epi8(hi, lo));
                _mm_storeu_si128(dptr.add(i * 2).cast::<__m128i>(), enc);
            }
            i += 8;
        }
        if i < src.len() {
            super::hex_encode_scalar(&src[i..], &mut dst[i * 2..], upper);
        }
    }

    // SAFETY: Caller verified `avx2` via `cpu_caps()` and output buffer capacity.
    #[target_feature(enable = "avx2")]
    pub(super) unsafe fn base64_encode_avx2(src: &[u8], dst: &mut [u8]) -> usize {
        let shuf128 = _mm_setr_epi8(1, 0, 2, 1, 4, 3, 5, 4, 7, 6, 8, 7, 10, 9, 11, 10);
        let shuf = _mm256_broadcastsi128_si256(shuf128);
        let mask_0 = _mm256_set1_epi32(0x0fc0_fc00);
        let mul_0 = _mm256_set1_epi32(0x0400_0040);
        let mask_1 = _mm256_set1_epi32(0x003f_03f0);
        let mul_1 = _mm256_set1_epi32(0x0100_0010);
        let v51 = _mm256_set1_epi8(51);
        let v26 = _mm256_set1_epi8(26);
        let v13 = _mm256_set1_epi8(13);
        let lut128 = _mm_setr_epi8(
            71, -4, -4, -4, -4, -4, -4, -4, -4, -4, -4, -19, -16, 65, 0, 0,
        );
        let lut = _mm256_broadcastsi128_si256(lut128);

        let sptr = src.as_ptr();
        let dptr = dst.as_mut_ptr();
        let mut i = 0usize;
        let mut o = 0usize;
        while i + 28 <= src.len() {
            // SAFETY: `i + 28 <= src.len()` covers both 16B loads (`i..i+16`, `i+12..i+28`) and `o + 32 <= dst.len()`.
            unsafe {
                let lo = _mm_loadu_si128(sptr.add(i).cast::<__m128i>());
                let hi = _mm_loadu_si128(sptr.add(i + 12).cast::<__m128i>());
                let v = _mm256_shuffle_epi8(_mm256_set_m128i(hi, lo), shuf);
                let t0 = _mm256_and_si256(v, mask_0);
                let t1 = _mm256_mulhi_epu16(t0, mul_0);
                let t2 = _mm256_and_si256(v, mask_1);
                let t3 = _mm256_mullo_epi16(t2, mul_1);
                let indices = _mm256_or_si256(t1, t3);

                let sub = _mm256_subs_epu8(indices, v51);
                let less = _mm256_cmpgt_epi8(v26, indices);
                let key = _mm256_or_si256(sub, _mm256_and_si256(less, v13));
                let offsets = _mm256_shuffle_epi8(lut, key);
                let out = _mm256_add_epi8(indices, offsets);
                _mm256_storeu_si256(dptr.add(o).cast::<__m256i>(), out);
            }
            i += 24;
            o += 32;
        }
        o + super::base64_encode_scalar(&src[i..], &mut dst[o..])
    }

    // SAFETY: Caller verified `ssse3` via `cpu_caps()` and output buffer capacity.
    #[target_feature(enable = "ssse3")]
    pub(super) unsafe fn base64_encode_ssse3(src: &[u8], dst: &mut [u8]) -> usize {
        let shuf = _mm_setr_epi8(1, 0, 2, 1, 4, 3, 5, 4, 7, 6, 8, 7, 10, 9, 11, 10);
        let mask_0 = _mm_set1_epi32(0x0fc0_fc00);
        let mul_0 = _mm_set1_epi32(0x0400_0040);
        let mask_1 = _mm_set1_epi32(0x003f_03f0);
        let mul_1 = _mm_set1_epi32(0x0100_0010);
        let v51 = _mm_set1_epi8(51);
        let v26 = _mm_set1_epi8(26);
        let v13 = _mm_set1_epi8(13);
        let lut = _mm_setr_epi8(
            71, -4, -4, -4, -4, -4, -4, -4, -4, -4, -4, -19, -16, 65, 0, 0,
        );

        let sptr = src.as_ptr();
        let dptr = dst.as_mut_ptr();
        let mut i = 0usize;
        let mut o = 0usize;
        while i + 16 <= src.len() {
            // SAFETY: `i + 16 <= src.len()` and `o + 16 <= dst.len()`.
            unsafe {
                let v = _mm_shuffle_epi8(_mm_loadu_si128(sptr.add(i).cast::<__m128i>()), shuf);
                let t0 = _mm_and_si128(v, mask_0);
                let t1 = _mm_mulhi_epu16(t0, mul_0);
                let t2 = _mm_and_si128(v, mask_1);
                let t3 = _mm_mullo_epi16(t2, mul_1);
                let indices = _mm_or_si128(t1, t3);

                let sub = _mm_subs_epu8(indices, v51);
                let less = _mm_cmpgt_epi8(v26, indices);
                let key = _mm_or_si128(sub, _mm_and_si128(less, v13));
                let offsets = _mm_shuffle_epi8(lut, key);
                let out = _mm_add_epi8(indices, offsets);
                _mm_storeu_si128(dptr.add(o).cast::<__m128i>(), out);
            }
            i += 12;
            o += 16;
        }
        o + super::base64_encode_scalar(&src[i..], &mut dst[o..])
    }
}

#[cfg(target_arch = "aarch64")]
mod arm_impl {
    use core::arch::aarch64::*;

    // SAFETY: `neon` is baseline on `aarch64`; bounds verified by loop guard.
    #[target_feature(enable = "neon")]
    pub(super) unsafe fn find_subslice_neon(haystack: &[u8], needle: &[u8]) -> Option<usize> {
        let nlen = needle.len();
        let last_off = nlen - 1;
        let v_first = vdupq_n_u8(needle[0]);
        let v_last = vdupq_n_u8(needle[last_off]);
        let ptr = haystack.as_ptr();
        let limit = haystack.len() - nlen + 1;
        let mut i = 0usize;
        while i + 16 <= limit {
            // SAFETY: `i + last_off + 16 <= haystack.len()` guaranteed by loop condition.
            let (b_first, b_last) =
                unsafe { (vld1q_u8(ptr.add(i)), vld1q_u8(ptr.add(i + last_off))) };
            let eq = vandq_u8(vceqq_u8(b_first, v_first), vceqq_u8(b_last, v_last));
            let narrow = vshrn_n_u16::<4>(vreinterpretq_u16_u8(eq));
            let mut mask = vget_lane_u64::<0>(vreinterpret_u64_u8(narrow));
            while mask != 0 {
                let bit = (mask.trailing_zeros() >> 2) as usize;
                let pos = i + bit;
                if nlen <= 2 || haystack[pos + 1..pos + last_off] == needle[1..last_off] {
                    return Some(pos);
                }
                mask &= !(0xFu64 << (bit * 4));
            }
            i += 16;
        }
        while i < limit {
            if haystack[i] == needle[0]
                && haystack[i + last_off] == needle[last_off]
                && haystack[i..i + nlen] == *needle
            {
                return Some(i);
            }
            i += 1;
        }
        None
    }

    // SAFETY: `neon` is baseline on `aarch64`; caller asserted `dst.len() == src.len() * 2`.
    #[target_feature(enable = "neon")]
    pub(super) unsafe fn hex_encode_neon(src: &[u8], dst: &mut [u8], upper: bool) {
        let lut_bytes: &[u8; 16] = if upper {
            b"0123456789ABCDEF"
        } else {
            b"0123456789abcdef"
        };
        // SAFETY: `lut_bytes` is a 16-byte array; NEON load is in-bounds.
        let lut = unsafe { vld1q_u8(lut_bytes.as_ptr()) };
        let mask_0f = vdupq_n_u8(0x0f);
        let sptr = src.as_ptr();
        let dptr = dst.as_mut_ptr();
        let mut i = 0usize;
        while i + 16 <= src.len() {
            // SAFETY: `i + 16 <= src.len()` and `(i + 16) * 2 <= dst.len()`.
            unsafe {
                let v = vld1q_u8(sptr.add(i));
                let hi = vqtbl1q_u8(lut, vshrq_n_u8::<4>(v));
                let lo = vqtbl1q_u8(lut, vandq_u8(v, mask_0f));
                vst2q_u8(dptr.add(i * 2), uint8x16x2_t(hi, lo));
            }
            i += 16;
        }
        if i < src.len() {
            super::hex_encode_scalar(&src[i..], &mut dst[i * 2..], upper);
        }
    }

    // SAFETY: `neon` is baseline on `aarch64`; caller asserted output buffer capacity.
    #[target_feature(enable = "neon")]
    pub(super) unsafe fn base64_encode_neon(src: &[u8], dst: &mut [u8]) -> usize {
        const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        // SAFETY: `B64` is a 64-byte static array; four 16B loads are in-bounds.
        let tbl = unsafe {
            uint8x16x4_t(
                vld1q_u8(B64.as_ptr()),
                vld1q_u8(B64.as_ptr().add(16)),
                vld1q_u8(B64.as_ptr().add(32)),
                vld1q_u8(B64.as_ptr().add(48)),
            )
        };
        let mask_3f = vdupq_n_u8(0x3f);
        let sptr = src.as_ptr();
        let dptr = dst.as_mut_ptr();
        let mut i = 0usize;
        let mut o = 0usize;
        while i + 48 <= src.len() {
            // SAFETY: `i + 48 <= src.len()` and `o + 64 <= dst.len()`.
            unsafe {
                let v = vld3q_u8(sptr.add(i));
                let idx0 = vshrq_n_u8::<2>(v.0);
                let idx1 = vandq_u8(
                    vorrq_u8(vshlq_n_u8::<4>(v.0), vshrq_n_u8::<4>(v.1)),
                    mask_3f,
                );
                let idx2 = vandq_u8(
                    vorrq_u8(vshlq_n_u8::<2>(v.1), vshrq_n_u8::<6>(v.2)),
                    mask_3f,
                );
                let idx3 = vandq_u8(v.2, mask_3f);
                let out = uint8x16x4_t(
                    vqtbl4q_u8(tbl, idx0),
                    vqtbl4q_u8(tbl, idx1),
                    vqtbl4q_u8(tbl, idx2),
                    vqtbl4q_u8(tbl, idx3),
                );
                vst4q_u8(dptr.add(o), out);
            }
            i += 48;
            o += 64;
        }
        o + super::base64_encode_scalar(&src[i..], &mut dst[o..])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn find_subslice_matches_scalar_across_lengths_and_offsets() {
        let mut hay = vec![b'a'; 197];
        hay[13] = b'x';
        hay[77..83].copy_from_slice(b"needle");
        hay[191..197].copy_from_slice(b"tail!!");
        for needle in [
            &b""[..],
            &b"x"[..],
            &b"ne"[..],
            &b"needle"[..],
            &b"tail!!"[..],
            &b"missing"[..],
            &b"aaaaaa"[..],
        ] {
            assert_eq!(
                find_subslice(&hay, needle),
                find_subslice_scalar(&hay, needle)
            );
        }
    }

    #[test]
    fn hex_and_base64_simd_match_scalar_across_lengths() {
        for len in 0..=260 {
            let data: Vec<u8> = (0..len).map(|i| ((i * 73 + 19) & 0xff) as u8).collect();
            let mut h_up_simd = vec![0u8; len * 2];
            let mut h_up_sc = vec![0u8; len * 2];
            hex_encode_upper(&data, &mut h_up_simd);
            hex_encode_scalar(&data, &mut h_up_sc, true);
            assert_eq!(h_up_simd, h_up_sc, "hex upper mismatch at len={len}");

            let mut h_lo_simd = vec![0u8; len * 2];
            let mut h_lo_sc = vec![0u8; len * 2];
            hex_encode_lower(&data, &mut h_lo_simd);
            hex_encode_scalar(&data, &mut h_lo_sc, false);
            assert_eq!(h_lo_simd, h_lo_sc, "hex lower mismatch at len={len}");

            let b64_len = len.div_ceil(3) * 4;
            let mut b64_simd = vec![0u8; b64_len];
            let mut b64_sc = vec![0u8; b64_len];
            let n_simd = base64_encode_bytes(&data, &mut b64_simd);
            let n_sc = base64_encode_scalar(&data, &mut b64_sc);
            assert_eq!(n_simd, n_sc, "b64 len mismatch at len={len}");
            assert_eq!(b64_simd, b64_sc, "b64 content mismatch at len={len}");
        }
    }
}
