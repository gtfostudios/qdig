//! Runtime-dispatched hardware cryptographic compression kernels
//! (`x86_64` `SHA-NI`, `aarch64` ARMv8 `SHA2`, and portable scalar fallback).

use crate::caps::cpu_caps;

const K256: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// Compresses one or more 64-byte FIPS 180-4 SHA-256 blocks into `state` using the fastest
/// hardware extension verified on this CPU (`x86_64` `SHA-NI`, `aarch64` `SHA2`, or scalar).
#[inline]
pub fn sha256_compress(state: &mut [u32; 8], blocks: &[[u8; 64]]) {
    if blocks.is_empty() {
        return;
    }
    #[cfg(target_arch = "x86_64")]
    {
        let caps = cpu_caps();
        if caps.sha_ni && caps.sse42 && caps.ssse3 {
            // SAFETY: Cached runtime CPUID verified `sha`, `sse4.1`/`sse4.2`, and `ssse3`.
            unsafe { x86_impl::sha256_compress_shani(state, blocks) };
            return;
        }
        sha256_compress_scalar(state, blocks);
    }
    #[cfg(target_arch = "aarch64")]
    {
        if cpu_caps().arm_sha2 {
            // SAFETY: Cached runtime HWCAP verified ARMv8 `sha2` crypto extension.
            unsafe { arm_impl::sha256_compress_arm_sha2(state, blocks) };
            return;
        }
        sha256_compress_scalar(state, blocks);
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        let _ = cpu_caps();
        sha256_compress_scalar(state, blocks);
    }
}

/// Portable scalar FIPS 180-4 SHA-256 block compression (`0` unsafe).
pub fn sha256_compress_scalar(state: &mut [u32; 8], blocks: &[[u8; 64]]) {
    for block in blocks {
        let mut w = [0u32; 64];
        for (i, word) in w[..16].iter_mut().enumerate() {
            let o = i * 4;
            *word = u32::from_be_bytes([block[o], block[o + 1], block[o + 2], block[o + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K256[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }
}

#[cfg(target_arch = "x86_64")]
mod x86_impl {
    use super::K256;
    use std::arch::x86_64::*;

    // SAFETY: Caller has verified SSE2+ baseline (`x86_64`) and `idx + 3 < K256.len()`.
    #[inline(always)]
    unsafe fn load_k4(idx: usize) -> __m128i {
        _mm_set_epi32(
            K256[idx + 3] as i32,
            K256[idx + 2] as i32,
            K256[idx + 1] as i32,
            K256[idx] as i32,
        )
    }

    // SAFETY: Caller verified `sha`, `ssse3`, and `sse4.1` via `cpu_caps()`.
    #[target_feature(enable = "sha,ssse3,sse4.1")]
    pub unsafe fn sha256_compress_shani(state: &mut [u32; 8], blocks: &[[u8; 64]]) {
        let shuf_mask = _mm_set_epi64x(0x0c0d_0e0f_0809_0a0b_u64 as i64, 0x0405_0607_0001_0203);

        // Pack [a,b,c,d,e,f,g,h] into SHA-NI register layout:
        // state0 = [a, b, e, f] (high->low: lane3=a, lane2=b, lane1=e, lane0=f)
        // state1 = [c, d, g, h] (high->low: lane3=c, lane2=d, lane1=g, lane0=h)
        let tmp = _mm_shuffle_epi32(_mm_loadu_si128(state.as_ptr().cast::<__m128i>()), 0xB1);
        let mut state1 = _mm_shuffle_epi32(
            _mm_loadu_si128(state.as_ptr().add(4).cast::<__m128i>()),
            0x1B,
        );
        let mut state0 = _mm_alignr_epi8(tmp, state1, 8);
        state1 = _mm_blend_epi16(state1, tmp, 0xF0);

        for block in blocks {
            let abef_save = state0;
            let cdgh_save = state1;

            let mut msg0 =
                _mm_shuffle_epi8(_mm_loadu_si128(block.as_ptr().cast::<__m128i>()), shuf_mask);
            let mut msg = _mm_add_epi32(msg0, load_k4(0));
            state1 = _mm_sha256rnds2_epu32(state1, state0, msg);
            msg = _mm_shuffle_epi32(msg, 0x0E);
            state0 = _mm_sha256rnds2_epu32(state0, state1, msg);

            let mut msg1 = _mm_shuffle_epi8(
                _mm_loadu_si128(block.as_ptr().add(16).cast::<__m128i>()),
                shuf_mask,
            );
            msg = _mm_add_epi32(msg1, load_k4(4));
            state1 = _mm_sha256rnds2_epu32(state1, state0, msg);
            msg = _mm_shuffle_epi32(msg, 0x0E);
            state0 = _mm_sha256rnds2_epu32(state0, state1, msg);
            msg0 = _mm_sha256msg1_epu32(msg0, msg1);

            let mut msg2 = _mm_shuffle_epi8(
                _mm_loadu_si128(block.as_ptr().add(32).cast::<__m128i>()),
                shuf_mask,
            );
            msg = _mm_add_epi32(msg2, load_k4(8));
            state1 = _mm_sha256rnds2_epu32(state1, state0, msg);
            msg = _mm_shuffle_epi32(msg, 0x0E);
            state0 = _mm_sha256rnds2_epu32(state0, state1, msg);
            msg1 = _mm_sha256msg1_epu32(msg1, msg2);

            let mut msg3 = _mm_shuffle_epi8(
                _mm_loadu_si128(block.as_ptr().add(48).cast::<__m128i>()),
                shuf_mask,
            );
            msg = _mm_add_epi32(msg3, load_k4(12));
            state1 = _mm_sha256rnds2_epu32(state1, state0, msg);
            let mut tmp_m = _mm_alignr_epi8(msg3, msg2, 4);
            msg0 = _mm_add_epi32(msg0, tmp_m);
            msg0 = _mm_sha256msg2_epu32(msg0, msg3);
            msg = _mm_shuffle_epi32(msg, 0x0E);
            state0 = _mm_sha256rnds2_epu32(state0, state1, msg);
            msg2 = _mm_sha256msg1_epu32(msg2, msg3);

            // Macro-free unrolled schedule rounds 16..64 (12 groups of 4 rounds).
            macro_rules! sha256_4rounds {
                ($k:expr, $m0:ident, $m1:ident, $m2:ident, $m3:ident, $do_msg:expr) => {
                    msg = _mm_add_epi32($m0, load_k4($k));
                    state1 = _mm_sha256rnds2_epu32(state1, state0, msg);
                    if $do_msg {
                        tmp_m = _mm_alignr_epi8($m0, $m3, 4);
                        $m1 = _mm_add_epi32($m1, tmp_m);
                        $m1 = _mm_sha256msg2_epu32($m1, $m0);
                    }
                    msg = _mm_shuffle_epi32(msg, 0x0E);
                    state0 = _mm_sha256rnds2_epu32(state0, state1, msg);
                    if $do_msg {
                        $m3 = _mm_sha256msg1_epu32($m3, $m0);
                    }
                };
            }

            sha256_4rounds!(16, msg0, msg1, msg2, msg3, true);
            sha256_4rounds!(20, msg1, msg2, msg3, msg0, true);
            sha256_4rounds!(24, msg2, msg3, msg0, msg1, true);
            sha256_4rounds!(28, msg3, msg0, msg1, msg2, true);
            sha256_4rounds!(32, msg0, msg1, msg2, msg3, true);
            sha256_4rounds!(36, msg1, msg2, msg3, msg0, true);
            sha256_4rounds!(40, msg2, msg3, msg0, msg1, true);
            sha256_4rounds!(44, msg3, msg0, msg1, msg2, true);
            sha256_4rounds!(48, msg0, msg1, msg2, msg3, true);

            // Rounds 52..55: still compute msg2/msg3 final schedule, skip unneeded msg1 step.
            msg = _mm_add_epi32(msg1, load_k4(52));
            state1 = _mm_sha256rnds2_epu32(state1, state0, msg);
            tmp_m = _mm_alignr_epi8(msg1, msg0, 4);
            msg2 = _mm_add_epi32(msg2, tmp_m);
            msg2 = _mm_sha256msg2_epu32(msg2, msg1);
            msg = _mm_shuffle_epi32(msg, 0x0E);
            state0 = _mm_sha256rnds2_epu32(state0, state1, msg);

            // Rounds 56..59
            msg = _mm_add_epi32(msg2, load_k4(56));
            state1 = _mm_sha256rnds2_epu32(state1, state0, msg);
            tmp_m = _mm_alignr_epi8(msg2, msg1, 4);
            msg3 = _mm_add_epi32(msg3, tmp_m);
            msg3 = _mm_sha256msg2_epu32(msg3, msg2);
            msg = _mm_shuffle_epi32(msg, 0x0E);
            state0 = _mm_sha256rnds2_epu32(state0, state1, msg);

            // Rounds 60..63
            msg = _mm_add_epi32(msg3, load_k4(60));
            state1 = _mm_sha256rnds2_epu32(state1, state0, msg);
            msg = _mm_shuffle_epi32(msg, 0x0E);
            state0 = _mm_sha256rnds2_epu32(state0, state1, msg);

            state0 = _mm_add_epi32(state0, abef_save);
            state1 = _mm_add_epi32(state1, cdgh_save);
        }

        // Unpack [a,b,e,f] & [c,d,g,h] back to [a,b,c,d,e,f,g,h].
        let tmp_out = _mm_shuffle_epi32(state0, 0x1B);
        let state1_shuf = _mm_shuffle_epi32(state1, 0xB1);
        let out0 = _mm_blend_epi16(tmp_out, state1_shuf, 0xF0);
        let out1 = _mm_alignr_epi8(state1_shuf, tmp_out, 8);
        _mm_storeu_si128(state.as_mut_ptr().cast::<__m128i>(), out0);
        _mm_storeu_si128(state.as_mut_ptr().add(4).cast::<__m128i>(), out1);
    }
}

#[cfg(target_arch = "aarch64")]
mod arm_impl {
    use super::K256;
    use std::arch::aarch64::*;

    // SAFETY: Caller verified ARMv8 `sha2` crypto extension via `cpu_caps()`.
    #[target_feature(enable = "sha2")]
    pub unsafe fn sha256_compress_arm_sha2(state: &mut [u32; 8], blocks: &[[u8; 64]]) {
        let mut abcd = vld1q_u32(state.as_ptr());
        let mut efgh = vld1q_u32(state.as_ptr().add(4));

        for block in blocks {
            let abcd_orig = abcd;
            let efgh_orig = efgh;

            let mut m0 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(block.as_ptr())));
            let mut m1 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(block.as_ptr().add(16))));
            let mut m2 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(block.as_ptr().add(32))));
            let mut m3 = vreinterpretq_u32_u8(vrev32q_u8(vld1q_u8(block.as_ptr().add(48))));

            macro_rules! arm_4rounds {
                ($k:expr, $m:ident) => {
                    let k = vld1q_u32(K256.as_ptr().add($k));
                    let tmp = vaddq_u32($m, k);
                    let abcd_prev = abcd;
                    abcd = vsha256hq_u32(abcd, efgh, tmp);
                    efgh = vsha256h2q_u32(efgh, abcd_prev, tmp);
                };
            }
            macro_rules! arm_sched {
                ($m0:ident, $m1:ident, $m2:ident, $m3:ident) => {
                    $m0 = vsha256su1q_u32(vsha256su0q_u32($m0, $m1), $m2, $m3);
                };
            }

            arm_4rounds!(0, m0);
            arm_4rounds!(4, m1);
            arm_4rounds!(8, m2);
            arm_4rounds!(12, m3);

            arm_sched!(m0, m1, m2, m3);
            arm_4rounds!(16, m0);
            arm_sched!(m1, m2, m3, m0);
            arm_4rounds!(20, m1);
            arm_sched!(m2, m3, m0, m1);
            arm_4rounds!(24, m2);
            arm_sched!(m3, m0, m1, m2);
            arm_4rounds!(28, m3);

            arm_sched!(m0, m1, m2, m3);
            arm_4rounds!(32, m0);
            arm_sched!(m1, m2, m3, m0);
            arm_4rounds!(36, m1);
            arm_sched!(m2, m3, m0, m1);
            arm_4rounds!(40, m2);
            arm_sched!(m3, m0, m1, m2);
            arm_4rounds!(44, m3);

            arm_sched!(m0, m1, m2, m3);
            arm_4rounds!(48, m0);
            arm_sched!(m1, m2, m3, m0);
            arm_4rounds!(52, m1);
            arm_sched!(m2, m3, m0, m1);
            arm_4rounds!(56, m2);
            arm_sched!(m3, m0, m1, m2);
            arm_4rounds!(60, m3);

            abcd = vaddq_u32(abcd, abcd_orig);
            efgh = vaddq_u32(efgh, efgh_orig);
        }

        vst1q_u32(state.as_mut_ptr(), abcd);
        vst1q_u32(state.as_mut_ptr().add(4), efgh);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const H256_INIT: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    #[test]
    fn sha256_hw_matches_scalar_and_fips_abc() {
        // FIPS 180-4 "abc" padded block
        let mut block = [0u8; 64];
        block[0..3].copy_from_slice(b"abc");
        block[3] = 0x80;
        block[63] = 24;

        let mut s_hw = H256_INIT;
        let mut s_sc = H256_INIT;
        sha256_compress(&mut s_hw, &[block]);
        sha256_compress_scalar(&mut s_sc, &[block]);
        assert_eq!(s_hw, s_sc);
        assert_eq!(
            s_hw,
            [
                0xba7816bf, 0x8f01cfea, 0x414140de, 0x5dae2223, 0xb00361a3, 0x96177a9c, 0xb410ff61,
                0xf20015ad
            ]
        );

        // Multi-block parity (16 blocks = 1024 bytes)
        let mut blocks = [[0u8; 64]; 16];
        for (i, b) in blocks.iter_mut().enumerate() {
            for (j, byte) in b.iter_mut().enumerate() {
                *byte = ((i * 31 + j * 17) & 0xff) as u8;
            }
        }
        let mut m_hw = H256_INIT;
        let mut m_sc = H256_INIT;
        sha256_compress(&mut m_hw, &blocks);
        sha256_compress_scalar(&mut m_sc, &blocks);
        assert_eq!(m_hw, m_sc);
    }
}
