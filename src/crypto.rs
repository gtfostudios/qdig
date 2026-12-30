//! Pure-Rust, zero-dependency FIPS 180-4 SHA-256/384/512 and RFC 2104 HMAC for TSIG (RFC 8945).

use crate::error::QdigError;

/// Supported RFC 8945 TSIG HMAC algorithms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TsigAlg {
    HmacSha256,
    HmacSha384,
    HmacSha512,
}

impl TsigAlg {
    /// Parses a CLI algorithm name (case-insensitive, trailing dot optional) with zero allocation.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        let trimmed = s.trim_end_matches('.');
        if trimmed.eq_ignore_ascii_case("hmac-sha256") {
            Some(Self::HmacSha256)
        } else if trimmed.eq_ignore_ascii_case("hmac-sha384") {
            Some(Self::HmacSha384)
        } else if trimmed.eq_ignore_ascii_case("hmac-sha512") {
            Some(Self::HmacSha512)
        } else {
            None
        }
    }

    /// Canonical wire/presentation DNS algorithm name (with trailing dot).
    #[must_use]
    pub const fn canonical_name(self) -> &'static str {
        match self {
            Self::HmacSha256 => "hmac-sha256.",
            Self::HmacSha384 => "hmac-sha384.",
            Self::HmacSha512 => "hmac-sha512.",
        }
    }

    /// Computes HMAC over `data` using `key` and returns the raw MAC bytes.
    #[must_use]
    pub fn hmac(self, key: &[u8], data: &[u8]) -> Vec<u8> {
        match self {
            Self::HmacSha256 => hmac_sha256(key, data).to_vec(),
            Self::HmacSha384 => hmac_sha384(key, data).to_vec(),
            Self::HmacSha512 => hmac_sha512(key, data).to_vec(),
        }
    }

    /// Computes HMAC over a sequence of byte slices without copying them into one buffer.
    #[must_use]
    pub fn hmac_parts(self, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
        match self {
            Self::HmacSha256 => hmac_sha256_parts(key, parts).to_vec(),
            Self::HmacSha384 => hmac_sha384_parts(key, parts).to_vec(),
            Self::HmacSha512 => hmac_sha512_parts(key, parts).to_vec(),
        }
    }
}

/// Parsed TSIG key specification from `-y [alg:]name:base64secret`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TsigKey {
    pub alg: TsigAlg,
    pub name: String,
    pub secret: Vec<u8>,
    pub fudge: u16,
}

impl TsigKey {
    /// Parses `-y [alg:]name:base64secret` (defaults to `hmac-sha256` if `alg:` is omitted).
    ///
    /// # Errors
    /// Returns [`QdigError::Usage`] on malformed key strings, unknown algorithms, or bad Base64.
    pub fn parse(raw: &str) -> Result<Self, QdigError> {
        let parts: Vec<&str> = raw.split(':').collect();
        let (alg, name_raw, secret_b64) = match parts.as_slice() {
            [name, secret] => (TsigAlg::HmacSha256, *name, *secret),
            [alg_s, name, secret] => {
                let alg = TsigAlg::parse(alg_s).ok_or_else(|| {
                    QdigError::Usage(format!(
                        "unsupported TSIG algorithm '{alg_s}' (supported: hmac-sha256, hmac-sha384, hmac-sha512)"
                    ))
                })?;
                (alg, *name, *secret)
            }
            _ => {
                return Err(QdigError::Usage(
                    "invalid -y format; expected [alg:]name:base64secret".into(),
                ));
            }
        };
        if name_raw.is_empty() {
            return Err(QdigError::Usage("TSIG key name cannot be empty".into()));
        }
        let secret = crate::enc::base64_decode(secret_b64)
            .map_err(|e| QdigError::Usage(format!("invalid TSIG base64 secret: {e}")))?;
        let mut name = name_raw.to_ascii_lowercase();
        if !name.ends_with('.') {
            name.push('.');
        }
        Ok(Self {
            alg,
            name,
            secret,
            fudge: 300,
        })
    }
}

/// Constant-time equality comparison for MAC verification.
/// Uses `black_box` to prevent LLVM from introducing short-circuiting branches.
#[must_use]
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

/// Precomputed HMAC ipad/opad midstates for amortized signing/verification across
/// multi-message AXFR/IXFR streams and `-f` batch runs (halves SHA compression calls on small packets).
#[derive(Clone)]
pub enum PreparedHmac {
    Sha256 {
        inner: Sha256,
        outer: Sha256,
    },
    Sha384 {
        inner: Sha512Core,
        outer: Sha512Core,
    },
    Sha512 {
        inner: Sha512Core,
        outer: Sha512Core,
    },
}

impl PreparedHmac {
    /// Precomputes HMAC ipad/opad block compressions once for `alg` + `key`.
    #[must_use]
    pub fn new(alg: TsigAlg, key: &[u8]) -> Self {
        match alg {
            TsigAlg::HmacSha256 => {
                let mut k_block = [0u8; 64];
                if key.len() > 64 {
                    let hashed = sha256(key);
                    k_block[..32].copy_from_slice(&hashed);
                } else {
                    k_block[..key.len()].copy_from_slice(key);
                }
                let mut ipad = [0u8; 64];
                let mut opad = [0u8; 64];
                for i in 0..64 {
                    ipad[i] = k_block[i] ^ 0x36;
                    opad[i] = k_block[i] ^ 0x5c;
                }
                let mut inner = Sha256::new();
                inner.update(&ipad);
                let mut outer = Sha256::new();
                outer.update(&opad);
                Self::Sha256 { inner, outer }
            }
            TsigAlg::HmacSha384 => {
                let (inner, outer) = prepare_512_hmac(H384_INIT, 48, key);
                Self::Sha384 { inner, outer }
            }
            TsigAlg::HmacSha512 => {
                let (inner, outer) = prepare_512_hmac(H512_INIT, 64, key);
                Self::Sha512 { inner, outer }
            }
        }
    }

    /// Computes HMAC over `parts` by cloning the precomputed ipad/opad midstates.
    #[must_use]
    pub fn hmac_parts(&self, parts: &[&[u8]]) -> Vec<u8> {
        match self {
            Self::Sha256 { inner, outer } => {
                let mut i = inner.clone();
                for p in parts {
                    i.update(p);
                }
                let inner_hash = i.finalize();
                let mut o = outer.clone();
                o.update(&inner_hash);
                o.finalize().to_vec()
            }
            Self::Sha384 { inner, outer } => {
                let mut i = inner.clone();
                for p in parts {
                    i.update(p);
                }
                let inner_hash = i.finalize_raw();
                let mut o = outer.clone();
                o.update(&inner_hash[..48]);
                o.finalize_raw()[..48].to_vec()
            }
            Self::Sha512 { inner, outer } => {
                let mut i = inner.clone();
                for p in parts {
                    i.update(p);
                }
                let inner_hash = i.finalize_raw();
                let mut o = outer.clone();
                o.update(&inner_hash);
                o.finalize_raw().to_vec()
            }
        }
    }
}

fn prepare_512_hmac(init: [u64; 8], out_len: usize, key: &[u8]) -> (Sha512Core, Sha512Core) {
    let mut k_block = [0u8; 128];
    if key.len() > 128 {
        let mut hk = Sha512Core::new(init);
        hk.update(key);
        let hashed = hk.finalize_raw();
        k_block[..out_len].copy_from_slice(&hashed[..out_len]);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0u8; 128];
    let mut opad = [0u8; 128];
    for i in 0..128 {
        ipad[i] = k_block[i] ^ 0x36;
        opad[i] = k_block[i] ^ 0x5c;
    }
    let mut inner = Sha512Core::new(init);
    inner.update(&ipad);
    let mut outer = Sha512Core::new(init);
    outer.update(&opad);
    (inner, outer)
}

// ---------------------------------------------------------------------------
// SHA-256 (FIPS 180-4)
// ---------------------------------------------------------------------------

#[cfg(not(feature = "simd"))]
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

const H256_INIT: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

#[derive(Clone)]
pub struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_bytes: u64,
}

impl Sha256 {
    const fn new() -> Self {
        Self {
            state: H256_INIT,
            buf: [0u8; 64],
            buf_len: 0,
            total_bytes: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_bytes = self.total_bytes.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                compress_256_blocks(&mut self.state, std::slice::from_ref(&block));
                self.buf_len = 0;
            }
        }
        // Compress full 64-byte blocks directly from the input slice (no stack copy).
        let (blocks, rem) = data.as_chunks::<64>();
        if !blocks.is_empty() {
            compress_256_blocks(&mut self.state, blocks);
        }
        if !rem.is_empty() {
            self.buf[..rem.len()].copy_from_slice(rem);
            self.buf_len = rem.len();
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_bytes.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            let block = self.buf;
            compress_256_blocks(&mut self.state, std::slice::from_ref(&block));
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        compress_256_blocks(&mut self.state, std::slice::from_ref(&block));

        let mut out = [0u8; 32];
        for (i, &w) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
        }
        out
    }
}

#[inline]
fn compress_256_blocks(state: &mut [u32; 8], blocks: &[[u8; 64]]) {
    #[cfg(feature = "simd")]
    {
        qdig_simd::sha256_compress(state, blocks);
    }
    #[cfg(not(feature = "simd"))]
    {
        for block in blocks {
            compress_256(state, block);
        }
    }
}

#[cfg(not(feature = "simd"))]
fn compress_256(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for (i, word) in w[..16].iter_mut().enumerate() {
        *word = u32::from_be_bytes([
            block[i * 4],
            block[i * 4 + 1],
            block[i * 4 + 2],
            block[i * 4 + 3],
        ]);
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

#[must_use]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize()
}

#[must_use]
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    hmac_sha256_parts(key, &[data])
}

fn hmac_sha256_parts(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha256(key);
        k_block[..32].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0u8; 64];
    let mut opad = [0u8; 64];
    for i in 0..64 {
        ipad[i] = k_block[i] ^ 0x36;
        opad[i] = k_block[i] ^ 0x5c;
    }
    let mut inner = Sha256::new();
    inner.update(&ipad);
    for p in parts {
        inner.update(p);
    }
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(&opad);
    outer.update(&inner_hash);
    outer.finalize()
}

// ---------------------------------------------------------------------------
// SHA-384 / SHA-512 (FIPS 180-4)
// ---------------------------------------------------------------------------

const K512: [u64; 80] = [
    0x428a2f98d728ae22,
    0x7137449123ef65cd,
    0xb5c0fbcfec4d3b2f,
    0xe9b5dba58189dbbc,
    0x3956c25bf348b538,
    0x59f111f1b605d019,
    0x923f82a4af194f9b,
    0xab1c5ed5da6d8118,
    0xd807aa98a3030242,
    0x12835b0145706fbe,
    0x243185be4ee4b28c,
    0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f,
    0x80deb1fe3b1696b1,
    0x9bdc06a725c71235,
    0xc19bf174cf692694,
    0xe49b69c19ef14ad2,
    0xefbe4786384f25e3,
    0x0fc19dc68b8cd5b5,
    0x240ca1cc77ac9c65,
    0x2de92c6f592b0275,
    0x4a7484aa6ea6e483,
    0x5cb0a9dcbd41fbd4,
    0x76f988da831153b5,
    0x983e5152ee66dfab,
    0xa831c66d2db43210,
    0xb00327c898fb213f,
    0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2,
    0xd5a79147930aa725,
    0x06ca6351e003826f,
    0x142929670a0e6e70,
    0x27b70a8546d22ffc,
    0x2e1b21385c26c926,
    0x4d2c6dfc5ac42aed,
    0x53380d139d95b3df,
    0x650a73548baf63de,
    0x766a0abb3c77b2a8,
    0x81c2c92e47edaee6,
    0x92722c851482353b,
    0xa2bfe8a14cf10364,
    0xa81a664bbc423001,
    0xc24b8b70d0f89791,
    0xc76c51a30654be30,
    0xd192e819d6ef5218,
    0xd69906245565a910,
    0xf40e35855771202a,
    0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8,
    0x1e376c085141ab53,
    0x2748774cdf8eeb99,
    0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63,
    0x4ed8aa4ae3418acb,
    0x5b9cca4f7763e373,
    0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc,
    0x78a5636f43172f60,
    0x84c87814a1f0ab72,
    0x8cc702081a6439ec,
    0x90befffa23631e28,
    0xa4506cebde82bde9,
    0xbef9a3f7b2c67915,
    0xc67178f2e372532b,
    0xca273eceea26619c,
    0xd186b8c721c0c207,
    0xeada7dd6cde0eb1e,
    0xf57d4f7fee6ed178,
    0x06f067aa72176fba,
    0x0a637dc5a2c898a6,
    0x113f9804bef90dae,
    0x1b710b35131c471b,
    0x28db77f523047d84,
    0x32caab7b40c72493,
    0x3c9ebe0a15c9bebc,
    0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6,
    0x597f299cfc657e2a,
    0x5fcb6fab3ad6faec,
    0x6c44198c4a475817,
];

const H384_INIT: [u64; 8] = [
    0xcbbb9d5dc1059ed8,
    0x629a292a367cd507,
    0x9159015a3070dd17,
    0x152fecd8f70e5939,
    0x67332667ffc00b31,
    0x8eb44a8768581511,
    0xdb0c2e0d64f98fa7,
    0x47b5481dbefa4fa4,
];

const H512_INIT: [u64; 8] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];

#[derive(Clone)]
pub struct Sha512Core {
    state: [u64; 8],
    buf: [u8; 128],
    buf_len: usize,
    total_bytes: u128,
}

impl Sha512Core {
    const fn new(init: [u64; 8]) -> Self {
        Self {
            state: init,
            buf: [0u8; 128],
            buf_len: 0,
            total_bytes: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_bytes = self.total_bytes.wrapping_add(data.len() as u128);
        if self.buf_len > 0 {
            let take = (128 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 128 {
                let block = self.buf;
                compress_512(&mut self.state, &block);
                self.buf_len = 0;
            }
        }
        // Compress full 128-byte blocks directly from the input slice (no stack copy).
        let (blocks, rem) = data.as_chunks::<128>();
        for block in blocks {
            compress_512(&mut self.state, block);
        }
        if !rem.is_empty() {
            self.buf[..rem.len()].copy_from_slice(rem);
            self.buf_len = rem.len();
        }
    }

    fn finalize_raw(mut self) -> [u8; 64] {
        let bit_len = self.total_bytes.wrapping_mul(8);
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 112 {
            self.buf[self.buf_len..128].fill(0);
            let block = self.buf;
            compress_512(&mut self.state, &block);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..112].fill(0);
        self.buf[112..128].copy_from_slice(&bit_len.to_be_bytes());
        let block = self.buf;
        compress_512(&mut self.state, &block);

        let mut out = [0u8; 64];
        for (i, &w) in self.state.iter().enumerate() {
            out[i * 8..i * 8 + 8].copy_from_slice(&w.to_be_bytes());
        }
        out
    }
}

fn compress_512(state: &mut [u64; 8], block: &[u8; 128]) {
    let mut w = [0u64; 80];
    for (i, word) in w[..16].iter_mut().enumerate() {
        let o = i * 8;
        *word = u64::from_be_bytes([
            block[o],
            block[o + 1],
            block[o + 2],
            block[o + 3],
            block[o + 4],
            block[o + 5],
            block[o + 6],
            block[o + 7],
        ]);
    }
    for i in 16..80 {
        let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
        let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..80 {
        let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
        let ch = (e & f) ^ ((!e) & g);
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(K512[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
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

#[must_use]
pub fn sha384(data: &[u8]) -> [u8; 48] {
    let mut h = Sha512Core::new(H384_INIT);
    h.update(data);
    let raw = h.finalize_raw();
    let mut out = [0u8; 48];
    out.copy_from_slice(&raw[..48]);
    out
}

#[must_use]
pub fn sha512(data: &[u8]) -> [u8; 64] {
    let mut h = Sha512Core::new(H512_INIT);
    h.update(data);
    h.finalize_raw()
}

#[must_use]
pub fn hmac_sha384(key: &[u8], data: &[u8]) -> [u8; 48] {
    hmac_sha384_parts(key, &[data])
}

fn hmac_sha384_parts(key: &[u8], parts: &[&[u8]]) -> [u8; 48] {
    let raw = hmac_512_core(H384_INIT, 48, key, parts);
    let mut out = [0u8; 48];
    out.copy_from_slice(&raw[..48]);
    out
}

#[must_use]
pub fn hmac_sha512(key: &[u8], data: &[u8]) -> [u8; 64] {
    hmac_sha512_parts(key, &[data])
}

fn hmac_sha512_parts(key: &[u8], parts: &[&[u8]]) -> [u8; 64] {
    hmac_512_core(H512_INIT, 64, key, parts)
}

fn hmac_512_core(init: [u64; 8], out_len: usize, key: &[u8], parts: &[&[u8]]) -> [u8; 64] {
    let mut k_block = [0u8; 128];
    if key.len() > 128 {
        let mut hk = Sha512Core::new(init);
        hk.update(key);
        let hashed = hk.finalize_raw();
        k_block[..out_len].copy_from_slice(&hashed[..out_len]);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0u8; 128];
    let mut opad = [0u8; 128];
    for i in 0..128 {
        ipad[i] = k_block[i] ^ 0x36;
        opad[i] = k_block[i] ^ 0x5c;
    }
    let mut inner = Sha512Core::new(init);
    inner.update(&ipad);
    for p in parts {
        inner.update(p);
    }
    let inner_hash = inner.finalize_raw();

    let mut outer = Sha512Core::new(init);
    outer.update(&opad);
    outer.update(&inner_hash[..out_len]);
    outer.finalize_raw()
}

#[cfg(test)]
mod tests {
    use super::{ct_eq, hmac_sha256, hmac_sha384, hmac_sha512, sha256, sha384, sha512, TsigKey};
    use crate::enc::hex_lower;

    #[test]
    fn fips_180_4_sha_vectors() {
        assert_eq!(
            hex_lower(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex_lower(&sha384(b"abc")),
            "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"
        );
        assert_eq!(
            hex_lower(&sha512(b"abc")),
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        );
    }

    #[test]
    fn rfc_4231_hmac_vectors_tc2() {
        // RFC 4231 Test Case 2: Key = "Jefe", Data = "what do ya want for nothing?"
        let key = b"Jefe";
        let data = b"what do ya want for nothing?";
        assert_eq!(
            hex_lower(&hmac_sha256(key, data)),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        assert_eq!(
            hex_lower(&hmac_sha384(key, data)),
            "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649"
        );
        assert_eq!(
            hex_lower(&hmac_sha512(key, data)),
            "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737"
        );
        assert!(ct_eq(b"abc", b"abc"));
        assert!(!ct_eq(b"abc", b"abd"));
        assert!(!ct_eq(b"ab", b"abc"));
    }

    #[test]
    fn parses_tsig_key_specs() {
        let k1 = TsigKey::parse("mykey:Zm9vYmFy").unwrap();
        assert_eq!(k1.name, "mykey.");
        assert_eq!(k1.secret, b"foobar");

        let k2 = TsigKey::parse("hmac-sha512:Test.Key.:aGVsbG8=").unwrap();
        assert_eq!(k2.name, "test.key.");
        assert_eq!(k2.secret, b"hello");

        assert!(TsigKey::parse("bad").is_err());
        assert!(TsigKey::parse("hmac-md5:k:Zm9v").is_err());
    }
}
