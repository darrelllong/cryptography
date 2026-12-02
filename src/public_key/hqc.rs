//! HQC, the Hamming Quasi-Cyclic key-encapsulation mechanism, implemented in
//! safe Rust from its specification (version 5.1, 9 November 2026; kept as
//! `pubs/hqc-specification-v5.1.pdf`), the code-based KEM NIST selected for
//! standardization in 2025.
//!
//! This module provides:
//! - the parameter sets HQC-1, HQC-3 and HQC-5 (Table 8);
//! - HQC-KEM key generation, encapsulation and decapsulation (§3.7) over
//!   HQC-PKE (§3.6), the decapsulation key being the 32-byte seed;
//! - strict wire/key-blob framing.
//!
//! SHAKE256, SHA3-256 and SHA3-512 come from this crate's hash module.
//!
//! # Correspondence with the specification
//!
//! | Specification | Procedure | Implementation |
//! |---|---|---|
//! | §3.1 | XOF, G, H, I, J | `Shake256`, `hash_g`, `hash_h`, `hash_i`, `hash_j` |
//! | §3.2 | Truncate | the first `code_bytes` of a vector, in `pke_encrypt` and `pke_decrypt` |
//! | §3.3 | SampleVect | `sample_vect` |
//! | §3.3 | SampleFixedWeightVect$, SampleSupport1 | `sample_fixed_weight_uniform` |
//! | §3.3 | SampleFixedWeightVect, SampleSupport2 | `sample_fixed_weight` |
//! | §3.3 | ComputeVectorFromSupport | `vector_from_support` |
//! | §3.4 | multiplication in R | `ring_mul`, over `karatsuba` |
//! | §3.5.1 | C.Encode, C.Decode | `code_encode`, `code_decode` |
//! | §3.5.2 | RS.Encode | `rs_encode` |
//! | §3.5.2 | RS.Decode | `rs_decode`, over `rs_syndromes`, `rs_error_locator`, `rs_correct` |
//! | §3.5.3 | dRM.Encode, RM.Encode | `rm_encode` |
//! | §3.5.3 | dRM.Decode | `rm_decode`, over `rm_bit_sums`, `hadamard`, `rm_peak` |
//! | §3.6 | HQC-PKE.Keygen, Encrypt, Decrypt | `pke_keygen`, `pke_encrypt`, `pke_decrypt` |
//! | §3.7 | HQC-KEM.Keygen, Encaps, Decaps | [`Hqc::keygen`], [`Hqc::encaps`], [`Hqc::decaps`] |
//!
//! # Arithmetic
//!
//! Vectors of R = F_2\[X\]/(X^n − 1) are held as little-endian 64-bit words,
//! bit i of the vector being bit i % 64 of word i / 64, as the byte encoding
//! of §2.1 lays them out. Every product the scheme forms has a public dense
//! factor (h, s or u) and a secret sparse one (y or r2), and §3.4 multiplies
//! them as dense polynomials, ignoring the sparsity: here by Karatsuba down to
//! schoolbook blocks whose 64×64-bit carry-less products read a table of the
//! secret word's multiples at indices taken from the public word. The field
//! F_256 is the shared `ct::gf2_mul_ct` with p(X) = X^8 + X^4 + X^3 + X + 1.
//!
//! # Side channels
//!
//! The decapsulation key, the vectors x, y, r1, r2 and e, the message m and
//! everything decoded from a ciphertext are secret. The vector arithmetic
//! and decoders use masked operations and public table indices. Fixed-weight
//! vectors are written by scanning every word. Berlekamp's iteration shifts
//! a polynomial one place per step instead of indexing by a secret shift.
//! Decapsulation compares the entire reconstructed ciphertext and selects
//! K′ or K̄ under a mask.
//!
//! SampleSupport1 branches on rejected draws while generating x and y.
//! Decapsulation repeats that sampling from the private-key seed, so the
//! complete operation is variable-time in the key, although the sampling
//! work does not depend on the ciphertext. `black_box` barriers constrain
//! compiler optimization; they do not establish a portable timing guarantee.
//! `scripts/ct_codegen.sh` emits code for checking these conditions on each
//! supported compiler and target, including the sampler's exception.

use core::fmt;
use core::hint::black_box;
use std::sync::OnceLock;

use crate::ct::{
    boxed_secret, constant_time_eq_mask, gf2_inverse_ct, gf2_mul, gf2_mul_ct, lt_mask_u64,
    nonzero_mask_u64, select_u64, select_u8, SecretVec,
};
use crate::hash::sha3::{Sha3_256, Sha3_512, Shake256};
use crate::hash::{Digest, Xof};
use crate::Csprng;

/// |seed|, |salt| and |K| of §4.2, in bytes.
const SEED_BYTES: usize = 32;
const SALT_BYTES: usize = 16;
const SHARED_SECRET_BYTES: usize = 32;
/// The domain separators of Table 2, appended to the input of G, H, I and J.
const G_DOMAIN: u8 = 0x00;
const H_DOMAIN: u8 = 0x01;
const I_DOMAIN: u8 = 0x02;
const J_DOMAIN: u8 = 0x03;

const BYTE_BITS: usize = u8::BITS as usize;
const WORD_BITS: usize = u64::BITS as usize;
const WORD_BYTES: usize = WORD_BITS / BYTE_BITS;

/// The field F_256 of §2.1: p(X) less its leading term, and the primitive
/// element alpha = 0x03 of Table 2.
const GF_BITS: u32 = u8::BITS;
const GF_REDUCTION: u8 = 0x1B;
const ALPHA: u8 = 0x03;
/// The order of alpha, the number of nonzero elements of F_256.
const GF_ORDER: usize = 255;

/// RM(1, 7) of Table 7: length n3 = 128, dimension k3 = 8, one byte of the
/// outer code per codeword; hadamard_stages = log2 n3 (Table 2).
const RM_LENGTH: usize = 128;
const RM_BYTES: usize = RM_LENGTH / BYTE_BITS;
const HADAMARD_STAGES: usize = 7;

/// Bits of a SampleSupport1 candidate (three bytes, §3.3).
const SUPPORT1_CANDIDATE_BITS: u32 = 24;
const SUPPORT1_CANDIDATE_BYTES: usize = 3;
/// Bytes of a SampleSupport2 draw, read as a 32-bit integer (§3.3).
const SUPPORT2_DRAW_BYTES: usize = 4;
/// The shift of the reciprocal that reduces a SampleSupport1 candidate
/// modulo n: 24 candidate bits plus 16 bits of n (every n of Table 8 is below
/// 2^16) make floor(c·⌈2^40/n⌉ / 2^40) = floor(c/n) for every c < 2^24
/// (Granlund and Montgomery, 1994, Theorem 4.2).
const RECIPROCAL_SHIFT: u32 = SUPPORT1_CANDIDATE_BITS + 16;

/// Switch from Karatsuba recursion to schoolbook multiplication at this
/// number of words per factor.
const SCHOOLBOOK_WORDS: usize = 16;
/// Bits of the window by which a public word indexes the table of a secret
/// word's multiples, and the table's size.
const WINDOW_BITS: usize = 4;
const WINDOW_ENTRIES: usize = 1 << WINDOW_BITS;

// ===========================================================================
// Parameters
// ===========================================================================

/// HQC parameter sets (Table 8).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HqcParameterSet {
    /// HQC-1 (NIST security level 1): n = 17 669; 2 241-byte encapsulation
    /// key, 4 433-byte ciphertext.
    Hqc1,
    /// HQC-3 (level 3): n = 35 851; 4 514-byte encapsulation key, 8 978-byte
    /// ciphertext.
    Hqc3,
    /// HQC-5 (level 5): n = 57 637; 7 237-byte encapsulation key, 14 421-byte
    /// ciphertext.
    Hqc5,
}

/// One row of Tables 6, 7 and 8.
#[derive(Clone, Copy)]
struct Profile {
    /// n, the length of the ring's vectors.
    n: usize,
    /// n1, k1 and t1 of the shortened Reed-Solomon code (Table 6); k1 = k/8.
    n1: usize,
    k1: usize,
    t1: usize,
    /// rm_multiplicity (Table 7).
    multiplicity: usize,
    /// ω, and ωr = ωe (Table 8).
    omega: usize,
    omega_r: usize,
    /// The coefficients of rs_generator_polynomial, lowest degree first.
    generator: &'static [u8],
}

const HQC_1: Profile = Profile {
    n: 17_669,
    n1: 46,
    k1: 16,
    t1: 15,
    multiplicity: 3,
    omega: 67,
    omega_r: 76,
    generator: &RS_GENERATOR_1,
};
const HQC_3: Profile = Profile {
    n: 35_851,
    n1: 56,
    k1: 24,
    t1: 16,
    multiplicity: 5,
    omega: 101,
    omega_r: 114,
    generator: &RS_GENERATOR_3,
};
const HQC_5: Profile = Profile {
    n: 57_637,
    n1: 90,
    k1: 32,
    t1: 29,
    multiplicity: 5,
    omega: 132,
    omega_r: 150,
    generator: &RS_GENERATOR_5,
};

/// alpha^i for i < 255.
const ALPHA_POWERS: [u8; GF_ORDER] = {
    let mut powers = [0; GF_ORDER];
    let mut power = 1;
    let mut i = 0;
    while i < GF_ORDER {
        powers[i] = power;
        power = gf2_mul(power, ALPHA, GF_BITS, GF_REDUCTION);
        i += 1;
    }
    powers
};

/// rs_generator_polynomial(X) = (X + alpha)(X + alpha^2)···(X + alpha^(2·t1))
/// (§3.5.2), lowest degree first; `N` = 2·t1 + 1 coefficients.
const fn rs_generator<const N: usize>() -> [u8; N] {
    let mut g = [0; N];
    g[0] = 1;
    let mut root = 1;
    while root < N {
        // g ← g·(X + alpha^root), from the top coefficient down.
        let factor = ALPHA_POWERS[root];
        let mut j = root;
        while j > 0 {
            g[j] = g[j - 1] ^ gf2_mul(g[j], factor, GF_BITS, GF_REDUCTION);
            j -= 1;
        }
        g[0] = gf2_mul(g[0], factor, GF_BITS, GF_REDUCTION);
        root += 1;
    }
    g
}

static RS_GENERATOR_1: [u8; 2 * 15 + 1] = rs_generator();
static RS_GENERATOR_3: [u8; 2 * 16 + 1] = rs_generator();
static RS_GENERATOR_5: [u8; 2 * 29 + 1] = rs_generator();

impl Profile {
    /// Bytes of a vector of R, ⌈n/8⌉.
    const fn vector_bytes(self) -> usize {
        self.n.div_ceil(BYTE_BITS)
    }

    /// Words of a vector of R, ⌈n/64⌉.
    const fn vector_words(self) -> usize {
        self.n.div_ceil(WORD_BITS)
    }

    /// n2, the bytes of one duplicated Reed-Muller codeword (Table 7).
    const fn rm_block_bytes(self) -> usize {
        RM_BYTES * self.multiplicity
    }

    /// Bytes of a codeword of C, n1·n2: the part of v and of a truncated
    /// vector (Truncate, §3.2).
    const fn code_bytes(self) -> usize {
        self.n1 * self.rm_block_bytes()
    }

    /// k/8, the byte the KEM appends to its seed (§3.7).
    const fn security_byte(self) -> u8 {
        self.k1 as u8
    }

    /// mask_n of Table 4: the bits of the last byte of a vector that lie
    /// below n.
    const fn last_byte_mask(self) -> u8 {
        match self.n % BYTE_BITS {
            0 => u8::MAX,
            used => (1 << used) - 1,
        }
    }

    /// The bits of the last word of a vector that lie below n.
    const fn last_word_mask(self) -> u64 {
        match self.n % WORD_BITS {
            0 => u64::MAX,
            used => (1 << used) - 1,
        }
    }

    /// rejection_threshold_n of Table 4: the largest multiple of n not above
    /// 2^24, so that an accepted candidate is uniform modulo n.
    const fn rejection_threshold(self) -> u32 {
        ((1 << SUPPORT1_CANDIDATE_BITS) / self.n * self.n) as u32
    }

    /// ⌈2^40/n⌉, the reciprocal behind `reduce_candidate`.
    const fn reciprocal(self) -> u64 {
        (1u64 << RECIPROCAL_SHIFT).div_ceil(self.n as u64)
    }

    /// |ek| = |seed| + ⌈n/8⌉ (§4.2).
    const fn public_key_bytes(self) -> usize {
        SEED_BYTES + self.vector_bytes()
    }

    /// |c| = ⌈n/8⌉ + n1·n2 + |salt| (§4.2).
    const fn ciphertext_bytes(self) -> usize {
        self.vector_bytes() + self.code_bytes() + SALT_BYTES
    }
}

impl HqcParameterSet {
    const ALL: [Self; 3] = [Self::Hqc1, Self::Hqc3, Self::Hqc5];

    const fn profile(self) -> Profile {
        match self {
            Self::Hqc1 => HQC_1,
            Self::Hqc3 => HQC_3,
            Self::Hqc5 => HQC_5,
        }
    }

    /// The key-blob tag: the NIST security level, 1, 3 or 5.
    const fn id(self) -> u8 {
        match self {
            Self::Hqc1 => 1,
            Self::Hqc3 => 3,
            Self::Hqc5 => 5,
        }
    }

    fn from_id(id: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|params| params.id() == id)
    }

    /// Encapsulation-key byte length (Table 9).
    #[must_use]
    pub const fn public_key_len(self) -> usize {
        self.profile().public_key_bytes()
    }

    /// Decapsulation-key byte length: the 32-byte seed (Table 9).
    #[must_use]
    pub const fn private_key_len(self) -> usize {
        SEED_BYTES
    }

    /// Ciphertext byte length (Table 9).
    #[must_use]
    pub const fn ciphertext_len(self) -> usize {
        self.profile().ciphertext_bytes()
    }

    /// Bytes of the message HQC-KEM.Encaps draws, k/8.
    #[must_use]
    pub const fn message_len(self) -> usize {
        self.profile().k1
    }
}

// ===========================================================================
// Hash functions and vector encoding (§2.1, §3.1)
// ===========================================================================

fn sha3_512(parts: &[&[u8]], domain: u8) -> [u8; 64] {
    let mut hash = Sha3_512::new();
    for part in parts {
        hash.update(part);
    }
    hash.update(&[domain]);
    let mut out = [0; 64];
    hash.finalize_into(&mut out);
    out
}

fn sha3_256(parts: &[&[u8]], domain: u8) -> [u8; 32] {
    let mut hash = Sha3_256::new();
    for part in parts {
        hash.update(part);
    }
    hash.update(&[domain]);
    let mut out = [0; 32];
    hash.finalize_into(&mut out);
    out
}

/// G(str) = SHA3-512(str ‖ 0x00), read as (K, θ).
fn hash_g(parts: &[&[u8]]) -> [u8; 64] {
    sha3_512(parts, G_DOMAIN)
}

/// H(str) = SHA3-256(str ‖ 0x01).
fn hash_h(ek: &[u8]) -> [u8; 32] {
    sha3_256(&[ek], H_DOMAIN)
}

/// I(str) = SHA3-512(str ‖ 0x02), read as (seed_dk, seed_ek).
fn hash_i(seed: &[u8]) -> [u8; 64] {
    sha3_512(&[seed], I_DOMAIN)
}

/// J(str) = SHA3-256(str ‖ 0x03).
fn hash_j(parts: &[&[u8]]) -> [u8; 32] {
    sha3_256(parts, J_DOMAIN)
}

fn shake(input: &[u8]) -> Shake256 {
    let mut xof = Shake256::new();
    xof.update(input);
    xof
}

/// Read a vector's little-endian byte encoding into its words.
fn load(bytes: &[u8], words: &mut [u64]) {
    for (word, chunk) in words.iter_mut().zip(bytes.chunks(WORD_BYTES)) {
        *word = chunk
            .iter()
            .rev()
            .fold(0, |word, &byte| (word << BYTE_BITS) | u64::from(byte));
    }
}

/// Append the first `len` bytes of the words' little-endian encoding.
fn store(words: &[u64], len: usize, out: &mut Vec<u8>) {
    for (i, word) in words.iter().enumerate() {
        let take = len.saturating_sub(i * WORD_BYTES).min(WORD_BYTES);
        for byte in 0..take {
            out.push((word >> (byte * BYTE_BITS)) as u8);
        }
    }
}

fn add(acc: &mut [u64], x: &[u64]) {
    for (a, b) in acc.iter_mut().zip(x) {
        *a ^= b;
    }
}

// ===========================================================================
// Vector sampling (§3.3)
// ===========================================================================

/// SampleVect: ⌈n/8⌉ XOF bytes, the bits from n on cleared by mask_n.
fn sample_vect(p: Profile, xof: &mut Shake256) -> Vec<u64> {
    let mut bytes = vec![0; p.vector_bytes()];
    xof.squeeze(&mut bytes);
    if let Some(last) = bytes.last_mut() {
        *last &= p.last_byte_mask();
    }
    let mut v = vec![0; p.vector_words()];
    load(&bytes, &mut v);
    v
}

/// c mod n for a candidate c below 2^24, by the reciprocal of
/// `Profile::reciprocal` in place of a division whose time could depend on c.
fn reduce_candidate(p: Profile, c: u32) -> u32 {
    let quotient = (u64::from(c) * p.reciprocal()) >> RECIPROCAL_SHIFT;
    c - (quotient as u32) * p.n as u32
}

/// SampleFixedWeightVect$ (SampleSupport1): `weight` distinct positions, each
/// a three-byte candidate below rejection_threshold_n reduced modulo n and
/// kept unless already taken. The duplicate scan has no early exit, but
/// both threshold rejection and duplicate acceptance branch on secret data.
fn sample_fixed_weight_uniform(p: Profile, xof: &mut Shake256, weight: usize) -> SecretVec<u64> {
    let mut support = SecretVec::<u64>::zeroed(weight);
    let mut candidate = [0u8; SUPPORT1_CANDIDATE_BYTES];
    let mut filled = 0;
    while filled < weight {
        xof.squeeze(&mut candidate);
        let value = candidate
            .iter()
            .rev()
            .fold(0, |value, &byte| (value << BYTE_BITS) | u32::from(byte));
        if value >= p.rejection_threshold() {
            continue;
        }
        let position = u64::from(reduce_candidate(p, value));
        let taken = support[..filled].iter().fold(0, |taken, &earlier| {
            taken | !nonzero_mask_u64(earlier ^ position)
        });
        if taken == 0 {
            support[filled] = position;
            filled += 1;
        }
    }
    crate::ct::zeroize_slice(&mut candidate);
    vector_from_support(p, &support)
}

/// SampleFixedWeightVect (SampleSupport2): position i is i + ⌊r_i·(n − i)/2^32⌋
/// for a 32-bit draw r_i, and a position repeated later in the list is
/// replaced by its own index, latest first; every replacement is a select.
fn sample_fixed_weight(p: Profile, xof: &mut Shake256, weight: usize) -> SecretVec<u64> {
    let mut draws = SecretVec::<u8>::zeroed(SUPPORT2_DRAW_BYTES * weight);
    xof.squeeze(&mut draws);
    let mut support = SecretVec::<u64>::zeroed(weight);
    for (i, (position, draw)) in support
        .iter_mut()
        .zip(draws.chunks_exact(SUPPORT2_DRAW_BYTES))
        .enumerate()
    {
        let r = draw
            .iter()
            .rev()
            .fold(0, |r, &byte| (r << BYTE_BITS) | u64::from(byte));
        *position = i as u64 + ((r * (p.n - i) as u64) >> u32::BITS);
    }
    for i in (0..weight).rev() {
        for j in i + 1..weight {
            let same = !nonzero_mask_u64(support[i] ^ support[j]);
            support[i] = select_u64(same, i as u64, support[i]);
        }
    }
    vector_from_support(p, &support)
}

/// ComputeVectorFromSupport, writing every word of the vector: each position
/// sets its bit in the word whose index it matches, under a mask.
fn vector_from_support(p: Profile, support: &[u64]) -> SecretVec<u64> {
    let mut v = SecretVec::zeroed(p.vector_words());
    for (index, word) in v.iter_mut().enumerate() {
        for &position in support {
            let here = !nonzero_mask_u64((position / WORD_BITS as u64) ^ index as u64);
            *word |= here & (1 << (position % WORD_BITS as u64));
        }
    }
    v
}

// ===========================================================================
// Multiplication in R (§3.4)
// ===========================================================================

/// The multiples a·w of a secret word a for every w of `WINDOW_BITS` bits,
/// each as the low and high words of the (64 + WINDOW_BITS)-bit product.
fn window_table(a: u64) -> [[u64; 2]; WINDOW_ENTRIES] {
    let mut table = [[0; 2]; WINDOW_ENTRIES];
    for w in 1..WINDOW_ENTRIES {
        // a·w = a·(w with its lowest set bit cleared) + a·x^bit.
        let bit = w.trailing_zeros();
        let [low, high] = table[w & (w - 1)];
        // Split the right shift so bit = 0 never shifts by 64.
        table[w] = [low ^ (a << bit), high ^ ((a >> 1) >> (u64::BITS - 1 - bit))];
    }
    table
}

/// The carry-less product of the secret word behind `table` and the public
/// word `b`, as (low, high): the multiple for each window of `b`, shifted
/// into place. The table is read at indices taken from `b` alone.
fn clmul(table: &[[u64; 2]; WINDOW_ENTRIES], b: u64) -> (u64, u64) {
    let mut low = 0;
    let mut high = 0;
    for window in 0..WORD_BITS / WINDOW_BITS {
        let shift = window * WINDOW_BITS;
        let [part_low, part_high] = table[((b >> shift) as usize) & (WINDOW_ENTRIES - 1)];
        low ^= part_low << shift;
        // The split right shift also handles shift = 0 without shifting by 64.
        high ^= (part_high << shift) | ((part_low >> 1) >> (WORD_BITS - 1 - shift));
    }
    (low, high)
}

/// out = a·b in F_2\[X\] for word slices of one length, a secret and b public;
/// `out` has twice their length.
fn schoolbook(a: &[u64], b: &[u64], out: &mut [u64]) {
    out.fill(0);
    for (i, &secret) in a.iter().enumerate() {
        let mut table = window_table(secret);
        for (j, &public) in b.iter().enumerate() {
            let (low, high) = clmul(&table, public);
            out[i + j] ^= low;
            out[i + j + 1] ^= high;
        }
        crate::ct::zeroize_slice(&mut table);
    }
}

/// out = a·b by Karatsuba's split, for word slices of one length (a secret,
/// b public, as in `schoolbook`); `out` has twice their length and `scratch`
/// at least four times.
fn karatsuba(a: &[u64], b: &[u64], out: &mut [u64], scratch: &mut [u64]) {
    let len = a.len();
    if len <= SCHOOLBOOK_WORDS {
        schoolbook(a, b, out);
        return;
    }
    let low = len / 2;
    let high = len - low;
    let (a0, a1) = a.split_at(low);
    let (b0, b1) = b.split_at(low);
    {
        let (z0, z2) = out.split_at_mut(2 * low);
        karatsuba(a0, b0, z0, scratch);
        karatsuba(a1, b1, z2, scratch);
    }
    let (sums, rest) = scratch.split_at_mut(2 * high);
    let (sum_a, sum_b) = sums.split_at_mut(high);
    sum_a.copy_from_slice(a1);
    sum_b.copy_from_slice(b1);
    add(&mut sum_a[..low], a0);
    add(&mut sum_b[..low], b0);
    let (middle, rest) = rest.split_at_mut(2 * high);
    karatsuba(sum_a, sum_b, middle, rest);
    // z1 = (a0 + a1)(b0 + b1) − z0 − z2, added at X^(64·low).
    add(&mut middle[..2 * low], &out[..2 * low]);
    add(middle, &out[2 * low..]);
    add(&mut out[low..low + 2 * high], middle);
}

/// public·secret in R, reduced by X^n = 1.
fn ring_mul(p: Profile, public: &[u64], secret: &[u64]) -> SecretVec<u64> {
    let words = p.vector_words();
    let mut product = SecretVec::zeroed(2 * words);
    let mut scratch = SecretVec::zeroed(4 * words);
    karatsuba(secret, public, &mut product, &mut scratch);
    let (whole, bits) = (p.n / WORD_BITS, p.n % WORD_BITS);
    let mut out = SecretVec::zeroed(words);
    for (i, word) in out.iter_mut().enumerate() {
        // The product below X^n, and the bits from n + 64·i on, which X^n = 1
        // folds onto X^(64·i).
        let below_n = if i + 1 == words {
            product[i] & p.last_word_mask()
        } else {
            product[i]
        };
        let low = product[whole + i];
        let high = product.get(whole + i + 1).copied().unwrap_or(0);
        *word = below_n ^ (low >> bits) ^ ((high << 1) << (WORD_BITS - 1 - bits));
    }
    out
}

// ===========================================================================
// Reed-Solomon code (§3.5.2)
// ===========================================================================

fn gf_mul(a: u8, b: u8) -> u8 {
    gf2_mul_ct(a, b, GF_BITS, GF_REDUCTION)
}

fn gf_inverse(a: u8) -> u8 {
    gf2_inverse_ct(a, GF_BITS, GF_REDUCTION)
}

/// All ones if `x` is nonzero.
fn nonzero_u8(x: u8) -> u8 {
    nonzero_mask_u64(u64::from(x)) as u8
}

/// alpha^(−position).
fn alpha_inverse_power(position: usize) -> u8 {
    ALPHA_POWERS[(GF_ORDER - position % GF_ORDER) % GF_ORDER]
}

/// EvaluatePoly at a public point: the coefficients may be secret.
fn rs_evaluate(polynomial: &[u8], point: u8) -> u8 {
    let mut power = 1;
    let mut value = 0;
    for &coefficient in polynomial {
        value ^= gf_mul(coefficient, power);
        power = gf2_mul(power, point, GF_BITS, GF_REDUCTION);
    }
    value
}

/// RS.Encode: the systematic codeword, parity from the LFSR of the generator
/// polynomial followed by the message.
fn rs_encode(p: Profile, message: &[u8], codeword: &mut [u8]) {
    let parity = p.n1 - p.k1;
    codeword.fill(0);
    for i in 0..p.k1 {
        let gate = message[p.k1 - 1 - i] ^ codeword[parity - 1];
        for j in (1..parity).rev() {
            codeword[j] = codeword[j - 1] ^ gf_mul(gate, p.generator[j]);
        }
        codeword[0] = gf_mul(gate, p.generator[0]);
    }
    codeword[parity..p.n1].copy_from_slice(&message[..p.k1]);
}

/// RS.Decode.ComputeSyndromes: S_i = r(alpha^(i+1)) for i < 2·t1.
fn rs_syndromes(p: Profile, received: &[u8]) -> SecretVec<u8> {
    let mut syndromes = SecretVec::zeroed(2 * p.t1);
    for (i, syndrome) in syndromes.iter_mut().enumerate() {
        *syndrome = rs_evaluate(&received[..p.n1], ALPHA_POWERS[i + 1]);
    }
    syndromes
}

/// RS.Decode.ComputeErrorLocatorPolynomial, Berlekamp's iteration of §3.5.2.
///
/// The specification adds d_mu·d_rho^(−1)·sigma_rho, shifted by mu − rho,
/// into sigma; here `shifted` holds X^(mu − rho)·sigma_rho itself, multiplied
/// by X at the end of every step, so the update reads fixed positions. sigma
/// and sigma_rho are zero above their degree bounds d and deg_sigma_rho, so
/// the specification's loop bounds change nothing. Every branch of the
/// specification is a mask, the degrees signed integers compared without
/// branching.
fn rs_error_locator(p: Profile, syndromes: &[u8]) -> SecretVec<u8> {
    let t1 = p.t1;
    let mut sigma = SecretVec::<u8>::zeroed(t1 + 1);
    let mut previous = SecretVec::<u8>::zeroed(t1 + 1);
    let mut shifted = SecretVec::<u8>::zeroed(t1 + 1);
    sigma[0] = 1;
    // rho = −1 and sigma_rho = 1: X^(0 − rho)·sigma_rho = X.
    shifted[1] = 1;
    let mut degree: i64 = 0;
    let mut rho: i64 = -1;
    let mut rho_degree: i64 = 0;
    let mut d_rho: u8 = 1;
    let mut d_mu = syndromes[0];
    for mu in 0..2 * t1 {
        let mu_i = mu as i64;
        let update_mask = nonzero_mask_u64(u64::from(d_mu));
        // A zero discrepancy already makes the polynomial update zero.
        let factor = gf_mul(d_mu, gf_inverse(d_rho));
        previous.copy_from_slice(&sigma);
        for (s, &b) in sigma.iter_mut().zip(shifted.iter()) {
            *s ^= gf_mul(factor, b);
        }
        // d ← min(t1, max(d, mu − rho + deg_sigma_rho)), when updating.
        let reach = mu_i - rho + rho_degree;
        let grown = select_i64(lt_i64(degree, reach), reach, degree);
        let bounded = select_i64(lt_i64(t1 as i64, grown), t1 as i64, grown);
        let previous_degree = degree;
        degree = select_i64(update_mask, bounded, degree);
        // sigma_rho ← sigma_mu when mu − deg_sigma_mu > rho − deg_sigma_rho.
        let swap = update_mask & lt_i64(rho - rho_degree, mu_i - previous_degree);
        let swap8 = swap as u8;
        for (b, &old) in shifted.iter_mut().zip(previous.iter()) {
            *b = select_u8(swap8, old, *b);
        }
        rho_degree = select_i64(swap, previous_degree, rho_degree);
        rho = select_i64(swap, mu_i, rho);
        d_rho = select_u8(swap8, d_mu, d_rho);
        // X^(mu + 1 − rho)·sigma_rho for the next step.
        shifted.copy_within(..t1, 1);
        shifted[0] = 0;
        if mu + 1 < 2 * t1 {
            d_mu = syndromes[mu + 1];
            for i in 1..=t1.min(mu + 1) {
                d_mu ^= gf_mul(sigma[i], syndromes[mu + 1 - i]);
            }
        }
    }
    sigma
}

/// All ones if `a < b`. Flipping the sign bit maps signed order to unsigned
/// order for `lt_mask_u64`.
fn lt_i64(a: i64, b: i64) -> u64 {
    lt_mask_u64((a as u64) ^ (1 << 63), (b as u64) ^ (1 << 63))
}

fn select_i64(mask: u64, chosen: i64, other: i64) -> i64 {
    select_u64(mask, chosen as u64, other as u64) as i64
}

/// RS.Decode.ComputeErrorPositions and RS.Decode.CorrectErrors together: for
/// each message position, sigma is evaluated at alpha^(−position) and, where
/// it vanishes and sigma_odd does not, the error value Z/sigma_odd is added.
fn rs_correct(p: Profile, received: &[u8], syndromes: &[u8], sigma: &[u8], message: &mut [u8]) {
    let t1 = p.t1;
    // The error-evaluator polynomial z.
    let mut z = SecretVec::<u8>::zeroed(t1 + 1);
    z[0] = 1;
    for i in 0..t1 {
        let mut value = syndromes[i] ^ sigma[i + 1];
        for j in 0..i {
            value ^= gf_mul(sigma[j + 1], syndromes[i - 1 - j]);
        }
        z[i + 1] = value;
    }
    let mut sigma_odd = SecretVec::<u8>::zeroed(t1 + 1);
    for i in (1..=t1).step_by(2) {
        sigma_odd[i] = sigma[i];
    }
    let parity = p.n1 - p.k1;
    for (i, byte) in message.iter_mut().enumerate().take(p.k1) {
        let position = parity + i;
        let point = alpha_inverse_power(position);
        let is_error = !nonzero_u8(rs_evaluate(sigma, point));
        let numerator = rs_evaluate(&z, point);
        let denominator = rs_evaluate(&sigma_odd, point);
        let correct = is_error & nonzero_u8(denominator);
        let value = gf_mul(numerator, gf_inverse(denominator));
        *byte = received[position] ^ (value & correct);
    }
}

/// RS.Decode: the best-effort message, without a failure signal.
fn rs_decode(p: Profile, received: &[u8], message: &mut [u8]) {
    let syndromes = rs_syndromes(p, received);
    let sigma = rs_error_locator(p, &syndromes);
    rs_correct(p, received, &syndromes, &sigma, message);
}

// ===========================================================================
// Duplicated Reed-Muller code (§3.5.3)
// ===========================================================================

/// Row i of rm_generator_matrix as RM_BYTES bytes: the all-ones row, then
/// the rows giving bit 6 − (i − 1) of the column index, column c being bit
/// 7 − c % 8 of byte c / 8.
const RM_GENERATOR: [[u8; RM_BYTES]; 8] = {
    let mut rows = [[0; RM_BYTES]; 8];
    let mut row = 0;
    while row < 8 {
        let mut column = 0;
        while column < RM_LENGTH {
            let set = row == 0 || (column >> (7 - row)) & 1 == 1;
            if set {
                rows[row][column / 8] |= 0x80 >> (column % 8);
            }
            column += 1;
        }
        row += 1;
    }
    rows
};

/// dRM.Encode: each byte of `symbols` encoded by RM.Encode (row i added when
/// bit 7 − i of the byte is set, under a mask) and repeated rm_multiplicity
/// times.
fn rm_encode(p: Profile, symbols: &[u8], codeword: &mut [u8]) {
    for (block, &symbol) in codeword.chunks_exact_mut(p.rm_block_bytes()).zip(symbols) {
        let mut encoded = [0u8; RM_BYTES];
        for (i, row) in RM_GENERATOR.iter().enumerate() {
            let take = 0u8.wrapping_sub((symbol >> (7 - i)) & 1);
            let take = black_box(take);
            for (byte, &r) in encoded.iter_mut().zip(row) {
                *byte ^= r & take;
            }
        }
        for copy in block.chunks_exact_mut(RM_BYTES) {
            copy.copy_from_slice(&encoded);
        }
        crate::ct::zeroize_slice(&mut encoded);
    }
}

/// dRM.Decode.ExpandAndSum: for each column, how many of the copies have it
/// set.
fn rm_bit_sums(block: &[u8], sums: &mut [i32; RM_LENGTH]) {
    sums.fill(0);
    for copy in block.chunks_exact(RM_BYTES) {
        for (j, &byte) in copy.iter().enumerate() {
            for k in 0..8 {
                sums[8 * j + k] += i32::from((byte >> (7 - k)) & 1);
            }
        }
    }
}

/// dRM.Decode.Hadamard, with the first coefficient corrected for {0, 1} in
/// place of {−1, 1}.
fn hadamard(p: Profile, sums: &[i32; RM_LENGTH]) -> [i32; RM_LENGTH] {
    let half = RM_LENGTH / 2;
    let mut source = *sums;
    let mut target = [0; RM_LENGTH];
    for _ in 0..HADAMARD_STAGES {
        for j in 0..half {
            let (a, b) = (source[2 * j], source[2 * j + 1]);
            target[j] = a + b;
            target[j + half] = a - b;
        }
        core::mem::swap(&mut source, &mut target);
    }
    source[0] -= (half * p.multiplicity) as i32;
    crate::ct::zeroize_slice(&mut target);
    source
}

/// dRM.Decode.FindPeaks: the first position of the largest magnitude, with
/// bit 7 set when the coefficient there is positive. Every comparison is a
/// mask.
fn rm_peak(coefficients: &[i32; RM_LENGTH]) -> u8 {
    let mut peak_magnitude = 0u64;
    let mut peak_index = 0u64;
    let mut peak_value = 0u64;
    for (i, &coefficient) in coefficients.iter().enumerate() {
        let sign = coefficient >> (i32::BITS - 1);
        let magnitude = ((coefficient ^ sign) - sign) as u64;
        let larger = lt_mask_u64(peak_magnitude, magnitude);
        peak_magnitude = select_u64(larger, magnitude, peak_magnitude);
        peak_index = select_u64(larger, i as u64, peak_index);
        peak_value = select_u64(larger, coefficient as u64, peak_value);
    }
    // The chosen coefficient is positive when its negation is negative.
    let positive = (0i64.wrapping_sub(peak_value as i32 as i64) >> 63) as u64;
    (peak_index as u8) | ((positive as u8) & 0x80)
}

/// dRM.Decode, block by block.
fn rm_decode(p: Profile, word: &[u8], symbols: &mut [u8]) {
    let mut sums = [0; RM_LENGTH];
    for (block, symbol) in word
        .chunks_exact(p.rm_block_bytes())
        .zip(symbols.iter_mut())
    {
        rm_bit_sums(block, &mut sums);
        let mut coefficients = hadamard(p, &sums);
        *symbol = rm_peak(&coefficients);
        crate::ct::zeroize_slice(&mut coefficients);
    }
    crate::ct::zeroize_slice(&mut sums);
}

/// C.Encode: RS.Encode, then dRM.Encode.
fn code_encode(p: Profile, message: &[u8]) -> SecretVec<u8> {
    let mut symbols = SecretVec::zeroed(p.n1);
    rs_encode(p, message, &mut symbols);
    let mut codeword = SecretVec::zeroed(p.code_bytes());
    rm_encode(p, &symbols, &mut codeword);
    codeword
}

/// C.Decode: dRM.Decode, then RS.Decode.
fn code_decode(p: Profile, word: &[u8]) -> SecretVec<u8> {
    let mut symbols = SecretVec::zeroed(p.n1);
    rm_decode(p, word, &mut symbols);
    let mut message = SecretVec::zeroed(p.k1);
    rs_decode(p, &symbols, &mut message);
    message
}

// ===========================================================================
// HQC-PKE (§3.6)
// ===========================================================================

/// An encryption key with h expanded from its seed: what HQC-PKE.Encrypt
/// reads.
struct EncryptionKey {
    /// ek = seed_ek ‖ s, as encoded.
    bytes: Vec<u8>,
    h: Vec<u64>,
    s: Vec<u64>,
}

impl EncryptionKey {
    /// Lines 2–4 of HQC-PKE.Encrypt: h from seed_ek, and s as encoded.
    fn new(p: Profile, bytes: Vec<u8>) -> Self {
        let (seed_ek, s_bytes) = bytes.split_at(SEED_BYTES);
        let h = sample_vect(p, &mut shake(seed_ek));
        let mut s = vec![0; p.vector_words()];
        load(s_bytes, &mut s);
        Self { bytes, h, s }
    }
}

/// HQC-PKE.Keygen: the encryption key, and y (all of dk_PKE that
/// HQC-PKE.Decrypt uses).
fn pke_keygen(p: Profile, seed_pke: &[u8]) -> (EncryptionKey, SecretVec<u64>) {
    let mut seeds = hash_i(seed_pke);
    let (seed_dk, seed_ek) = seeds.split_at(SEED_BYTES);
    let mut dk_xof = shake(seed_dk);
    let y = sample_fixed_weight_uniform(p, &mut dk_xof, p.omega);
    let x = sample_fixed_weight_uniform(p, &mut dk_xof, p.omega);
    let h = sample_vect(p, &mut shake(seed_ek));
    let mut s = ring_mul(p, &h, &y);
    add(&mut s, &x);
    let mut bytes = Vec::with_capacity(p.public_key_bytes());
    bytes.extend_from_slice(seed_ek);
    store(&s, p.vector_bytes(), &mut bytes);
    crate::ct::zeroize_slice(&mut seeds);
    let key = EncryptionKey {
        bytes,
        h,
        s: s.to_vec(),
    };
    (key, y)
}

/// HQC-PKE.Encrypt: (u, v) appended to `out`.
fn pke_encrypt(p: Profile, key: &EncryptionKey, message: &[u8], theta: &[u8], out: &mut Vec<u8>) {
    let mut xof = shake(theta);
    let r2 = sample_fixed_weight(p, &mut xof, p.omega_r);
    let e = sample_fixed_weight(p, &mut xof, p.omega_r);
    let r1 = sample_fixed_weight(p, &mut xof, p.omega_r);
    let mut u = ring_mul(p, &key.h, &r2);
    add(&mut u, &r1);
    let mut masked = ring_mul(p, &key.s, &r2);
    add(&mut masked, &e);
    store(&u, p.vector_bytes(), out);
    // v = C.Encode(m) + Truncate(s·r2 + e).
    let codeword = code_encode(p, message);
    let start = out.len();
    store(&masked, p.code_bytes(), out);
    for (v, c) in out[start..].iter_mut().zip(codeword.iter()) {
        *v ^= c;
    }
}

/// HQC-PKE.Decrypt: C.Decode(v − Truncate(u·y)).
fn pke_decrypt(p: Profile, y: &[u64], ciphertext: &[u8]) -> SecretVec<u8> {
    let (u_bytes, rest) = ciphertext.split_at(p.vector_bytes());
    let mut u = vec![0; p.vector_words()];
    load(u_bytes, &mut u);
    let last = u.len() - 1;
    // Decryption uses only n bits. Decapsulation still compares every byte,
    // so nonzero padding bits cause implicit rejection.
    u[last] &= p.last_word_mask();
    let product = ring_mul(p, &u, y);
    // Exactly sized, so that storing into it never reallocates a copy.
    let mut truncated = Vec::with_capacity(p.code_bytes());
    store(&product, p.code_bytes(), &mut truncated);
    let mut word = SecretVec::from_vec(truncated);
    for (w, v) in word.iter_mut().zip(&rest[..p.code_bytes()]) {
        *w ^= v;
    }
    code_decode(p, &word)
}

// ===========================================================================
// HQC-KEM (§3.7)
// ===========================================================================

/// The XOF of HQC-KEM.Keygen (lines 3–5) and HQC-KEM.Decaps (lines 2–4 and
/// 6): SHAKE256 of seed_KEM ‖ k/8, read first as seed_PKE and then as σ.
fn kem_xof(p: Profile, seed_kem: &[u8]) -> Shake256 {
    let mut xof = Shake256::new();
    xof.update(seed_kem);
    xof.update(&[p.security_byte()]);
    xof
}

/// HQC-KEM.Encaps lines 3–5, for a given message and salt.
fn kem_encaps(
    p: Profile,
    key: &EncryptionKey,
    key_hash: &[u8; 32],
    message: &[u8],
    salt: &[u8],
    shared_secret: &mut [u8; SHARED_SECRET_BYTES],
) -> Vec<u8> {
    let mut g = hash_g(&[key_hash, message, salt]);
    let (k, theta) = g.split_at(SHARED_SECRET_BYTES);
    shared_secret.copy_from_slice(k);
    let mut ciphertext = Vec::with_capacity(p.ciphertext_bytes());
    pke_encrypt(p, key, message, theta, &mut ciphertext);
    ciphertext.extend_from_slice(salt);
    crate::ct::zeroize_slice(&mut g);
    ciphertext
}

// ===========================================================================
// Keys, ciphertexts and shared secrets
// ===========================================================================

/// HQC encapsulation key ek = seed_ek ‖ s.
pub struct HqcPublicKey {
    params: HqcParameterSet,
    bytes: Vec<u8>,
    expanded: OnceLock<(EncryptionKey, [u8; 32])>,
}

/// HQC decapsulation key: the 32-byte seed seed_KEM.
pub struct HqcPrivateKey {
    params: HqcParameterSet,
    seed: Box<[u8; SEED_BYTES]>,
}

/// HQC ciphertext c = u ‖ v ‖ salt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HqcCiphertext {
    params: HqcParameterSet,
    bytes: Vec<u8>,
}

/// HQC shared secret (32 bytes).
#[derive(Clone)]
pub struct HqcSharedSecret {
    bytes: [u8; SHARED_SECRET_BYTES],
}

/// Namespace for HQC operations.
pub struct Hqc;

impl HqcPublicKey {
    /// h, s and H(ek), made on the first encapsulation and kept.
    fn expanded(&self) -> &(EncryptionKey, [u8; 32]) {
        self.expanded.get_or_init(|| {
            let p = self.params.profile();
            (
                EncryptionKey::new(p, self.bytes.clone()),
                hash_h(&self.bytes),
            )
        })
    }

    /// The parameter set this key belongs to.
    #[must_use]
    pub fn parameter_set(&self) -> HqcParameterSet {
        self.params
    }

    /// Serialize to the encoding seed_ek ‖ s (§4.2).
    #[must_use]
    pub fn to_wire_bytes(&self) -> Vec<u8> {
        self.bytes.clone()
    }

    /// Parse an encapsulation key: `None` unless exactly
    /// `params.public_key_len()` bytes whose bits of s from n on are zero, the
    /// unused bits that §3.3 sets to zero in every vector's encoding.
    #[must_use]
    pub fn from_wire_bytes(params: HqcParameterSet, bytes: &[u8]) -> Option<Self> {
        let p = params.profile();
        if bytes.len() != p.public_key_bytes() || bytes[bytes.len() - 1] & !p.last_byte_mask() != 0
        {
            return None;
        }
        Some(Self {
            params,
            bytes: bytes.to_vec(),
            expanded: OnceLock::new(),
        })
    }

    /// Serialize to this crate's self-describing framing: a one-byte
    /// parameter-set tag followed by the wire encoding.
    #[must_use]
    pub fn to_key_blob(&self) -> Vec<u8> {
        let mut out = vec![self.params.id()];
        out.extend_from_slice(&self.bytes);
        out
    }

    /// Parse a blob produced by [`Self::to_key_blob`].
    #[must_use]
    pub fn from_key_blob(blob: &[u8]) -> Option<Self> {
        let (&id, rest) = blob.split_first()?;
        Self::from_wire_bytes(HqcParameterSet::from_id(id)?, rest)
    }
}

impl Clone for HqcPublicKey {
    fn clone(&self) -> Self {
        Self {
            params: self.params,
            bytes: self.bytes.clone(),
            expanded: OnceLock::new(),
        }
    }
}

impl PartialEq for HqcPublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.params == other.params && self.bytes == other.bytes
    }
}

impl Eq for HqcPublicKey {}

impl fmt::Debug for HqcPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HqcPublicKey")
            .field("params", &self.params)
            .field("bytes_len", &self.bytes.len())
            .finish()
    }
}

impl HqcPrivateKey {
    /// The parameter set this key belongs to.
    #[must_use]
    pub fn parameter_set(&self) -> HqcParameterSet {
        self.params
    }

    /// Serialize to the encoding of dk_KEM, the 32-byte seed.
    /// The returned copy belongs to the caller and is not wiped on drop.
    #[must_use]
    pub fn to_wire_bytes(&self) -> Vec<u8> {
        self.seed.to_vec()
    }

    /// Parse a decapsulation key: `None` unless exactly 32 bytes; every seed
    /// is a key.
    #[must_use]
    pub fn from_wire_bytes(params: HqcParameterSet, bytes: &[u8]) -> Option<Self> {
        let seed: &[u8; SEED_BYTES] = bytes.try_into().ok()?;
        Some(Self {
            params,
            seed: boxed_secret(seed),
        })
    }

    /// The encapsulation key this decapsulation key derives (HQC-KEM.Keygen
    /// lines 2–7).
    #[must_use]
    pub fn public_key(&self) -> HqcPublicKey {
        let p = self.params.profile();
        let mut seed_pke = [0; SEED_BYTES];
        kem_xof(p, &self.seed[..]).squeeze(&mut seed_pke);
        let (key, _) = pke_keygen(p, &seed_pke);
        crate::ct::zeroize_slice(&mut seed_pke);
        HqcPublicKey {
            params: self.params,
            bytes: key.bytes,
            expanded: OnceLock::new(),
        }
    }

    /// Serialize to this crate's self-describing framing: a one-byte
    /// parameter-set tag followed by the wire encoding.
    #[must_use]
    pub fn to_key_blob(&self) -> Vec<u8> {
        let mut out = vec![self.params.id()];
        out.extend_from_slice(&self.seed[..]);
        out
    }

    /// Parse a blob produced by [`Self::to_key_blob`].
    #[must_use]
    pub fn from_key_blob(blob: &[u8]) -> Option<Self> {
        let (&id, rest) = blob.split_first()?;
        Self::from_wire_bytes(HqcParameterSet::from_id(id)?, rest)
    }
}

impl Clone for HqcPrivateKey {
    fn clone(&self) -> Self {
        Self {
            params: self.params,
            seed: boxed_secret(&self.seed),
        }
    }
}

impl PartialEq for HqcPrivateKey {
    fn eq(&self, other: &Self) -> bool {
        self.params == other.params
            && constant_time_eq_mask(&self.seed[..], &other.seed[..]) == u8::MAX
    }
}

impl Eq for HqcPrivateKey {}

impl fmt::Debug for HqcPrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HqcPrivateKey(<redacted>)")
    }
}

impl Drop for HqcPrivateKey {
    fn drop(&mut self) {
        crate::ct::zeroize_slice(self.seed.as_mut_slice());
    }
}

impl HqcCiphertext {
    /// The parameter set this ciphertext belongs to.
    #[must_use]
    pub fn parameter_set(&self) -> HqcParameterSet {
        self.params
    }

    /// Serialize to the encoding u ‖ v ‖ salt (§4.2).
    #[must_use]
    pub fn to_wire_bytes(&self) -> Vec<u8> {
        self.bytes.clone()
    }

    /// Parse a ciphertext: `None` unless exactly `params.ciphertext_len()`
    /// bytes. Any such string decapsulates; one that encryption would not
    /// produce, such as a u with bits set from n on, yields the
    /// implicit-rejection key.
    #[must_use]
    pub fn from_wire_bytes(params: HqcParameterSet, bytes: &[u8]) -> Option<Self> {
        (bytes.len() == params.ciphertext_len()).then(|| Self {
            params,
            bytes: bytes.to_vec(),
        })
    }
}

impl HqcSharedSecret {
    /// The 32-byte shared secret. This is keying material: the containing
    /// struct wipes itself on drop, but the returned copy is the caller's to
    /// scrub.
    #[must_use]
    pub fn to_wire_bytes(&self) -> [u8; SHARED_SECRET_BYTES] {
        self.bytes
    }

    /// A shared secret from its 32 bytes (e.g. from a known-answer vector).
    #[must_use]
    pub fn from_wire_bytes(bytes: &[u8]) -> Option<Self> {
        let bytes: &[u8; SHARED_SECRET_BYTES] = bytes.try_into().ok()?;
        let mut secret = Self {
            bytes: [0; SHARED_SECRET_BYTES],
        };
        secret.bytes.copy_from_slice(bytes);
        Some(secret)
    }
}

impl PartialEq for HqcSharedSecret {
    /// Compared in constant time.
    fn eq(&self, other: &Self) -> bool {
        constant_time_eq_mask(&self.bytes, &other.bytes) == u8::MAX
    }
}

impl Eq for HqcSharedSecret {}

impl fmt::Debug for HqcSharedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HqcSharedSecret(<redacted>)")
    }
}

impl Drop for HqcSharedSecret {
    fn drop(&mut self) {
        crate::ct::zeroize_slice(self.bytes.as_mut_slice());
    }
}

impl Hqc {
    /// HQC-KEM.Keygen lines 2–9 on the caller's seed_KEM, which is the
    /// decapsulation key. The caller must supply 32 uniformly random secret
    /// bytes and manage the lifetime of its copy. [`Self::keygen`] draws
    /// the seed from a cryptographic RNG.
    #[must_use]
    pub fn keygen_from_seed(
        params: HqcParameterSet,
        seed: &[u8; SEED_BYTES],
    ) -> (HqcPublicKey, HqcPrivateKey) {
        let private_key = HqcPrivateKey {
            params,
            seed: boxed_secret(seed),
        };
        (private_key.public_key(), private_key)
    }

    /// HQC-KEM.Keygen, seed_KEM drawn from `rng` (line 1).
    #[must_use]
    pub fn keygen<R: Csprng>(
        params: HqcParameterSet,
        rng: &mut R,
    ) -> (HqcPublicKey, HqcPrivateKey) {
        let mut seed = [0; SEED_BYTES];
        rng.fill_bytes(&mut seed);
        let keys = Self::keygen_from_seed(params, &seed);
        crate::ct::zeroize_slice(&mut seed);
        keys
    }

    /// HQC-KEM.Encaps with the caller's message m (k/8 bytes,
    /// [`HqcParameterSet::message_len`]) and salt in place of lines 1–2's
    /// draws; `None` if `message` has another length.
    ///
    /// `message` is fresh, uniformly random secret input, not application
    /// plaintext. The salt must also be freshly sampled. Prefer [`Self::encaps`]
    /// unless the caller supplies both draws from a cryptographic RNG, and
    /// scrub the caller's copy of `message` when it is no longer needed.
    #[must_use]
    pub fn encaps_with_randomness(
        public_key: &HqcPublicKey,
        message: &[u8],
        salt: &[u8; SALT_BYTES],
    ) -> Option<(HqcCiphertext, HqcSharedSecret)> {
        let p = public_key.params.profile();
        if message.len() != p.k1 {
            return None;
        }
        let (key, key_hash) = public_key.expanded();
        let mut shared_secret = HqcSharedSecret {
            bytes: [0; SHARED_SECRET_BYTES],
        };
        let bytes = kem_encaps(p, key, key_hash, message, salt, &mut shared_secret.bytes);
        Some((
            HqcCiphertext {
                params: public_key.params,
                bytes,
            },
            shared_secret,
        ))
    }

    /// HQC-KEM.Encaps, m and the salt drawn from `rng` in that order (lines
    /// 1–2).
    #[must_use]
    pub fn encaps<R: Csprng>(
        public_key: &HqcPublicKey,
        rng: &mut R,
    ) -> (HqcCiphertext, HqcSharedSecret) {
        let mut message = SecretVec::<u8>::zeroed(public_key.params.message_len());
        let mut salt = [0; SALT_BYTES];
        rng.fill_bytes(&mut message);
        rng.fill_bytes(&mut salt);
        Self::encaps_with_randomness(public_key, &message, &salt)
            .expect("the message has the parameter set's length")
    }

    /// HQC-KEM.Decaps: the shared secret for `ciphertext` under
    /// `private_key`, or `None` if they belong to different parameter sets.
    ///
    /// `Some` is not authentication: a ciphertext that re-encryption does not
    /// reproduce yields the implicit-rejection key K̄ = J(H(ek) ‖ σ ‖ c),
    /// chosen over K′ under a mask. Both outcomes return `Some`; the API
    /// does not return a ciphertext-validity flag.
    #[must_use]
    pub fn decaps(
        private_key: &HqcPrivateKey,
        ciphertext: &HqcCiphertext,
    ) -> Option<HqcSharedSecret> {
        if private_key.params != ciphertext.params {
            return None;
        }
        let p = private_key.params.profile();
        let c = &ciphertext.bytes;
        // Lines 1–6: (ek, dk) and σ from seed_KEM.
        let mut xof = kem_xof(p, &private_key.seed[..]);
        let mut seed_pke = [0; SEED_BYTES];
        xof.squeeze(&mut seed_pke);
        let mut sigma = SecretVec::<u8>::zeroed(p.k1);
        xof.squeeze(&mut sigma);
        let (key, y) = pke_keygen(p, &seed_pke);
        crate::ct::zeroize_slice(&mut seed_pke);
        let key_hash = hash_h(&key.bytes);
        // Lines 7–11: decrypt, then encrypt again.
        let salt = &c[c.len() - SALT_BYTES..];
        let message = pke_decrypt(p, &y, c);
        let mut candidate = HqcSharedSecret {
            bytes: [0; SHARED_SECRET_BYTES],
        };
        // On rejection this depends on a secretly decoded message, rather
        // than reproducing the public ciphertext. Scrub it on both paths.
        let reencrypted = SecretVec::from_vec(kem_encaps(
            p,
            &key,
            &key_hash,
            &message,
            salt,
            &mut candidate.bytes,
        ));
        // Lines 12–15: K̄, and the choice under a mask.
        let mut rejection = hash_j(&[&key_hash, &sigma, c]);
        let same = constant_time_eq_mask(&reencrypted, c);
        for (k, &r) in candidate.bytes.iter_mut().zip(&rejection) {
            *k = select_u8(same, *k, r);
        }
        crate::ct::zeroize_slice(&mut rejection);
        Some(candidate)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::{decode_hex, decode_hex_array, vector_fields};
    use crate::{CtrDrbgAes256, Sha256};
    use std::collections::HashMap;

    const SETS: [(HqcParameterSet, &str); 3] = [
        (HqcParameterSet::Hqc1, "hqc-1"),
        (HqcParameterSet::Hqc3, "hqc-3"),
        (HqcParameterSet::Hqc5, "hqc-5"),
    ];

    #[test]
    fn sizes_match_table_9() {
        // (|ek|, |dk|, |c|) of Table 9; |K| = 32.
        let table = [(2_241, 32, 4_433), (4_514, 32, 8_978), (7_237, 32, 14_421)];
        for ((params, _), (ek, dk, c)) in SETS.iter().zip(table) {
            assert_eq!(params.public_key_len(), ek, "{params:?}");
            assert_eq!(params.private_key_len(), dk, "{params:?}");
            assert_eq!(params.ciphertext_len(), c, "{params:?}");
        }
    }

    #[test]
    fn derived_constants_match_tables_4_and_7() {
        // (mask_n, rejection_threshold_n) of Table 4 and n2 of Table 7.
        let table = [
            (0x1F, 16_767_881, 48),
            (0x07, 16_742_417, 80),
            (0x1F, 16_772_367, 80),
        ];
        for ((params, _), (mask, threshold, n2)) in SETS.iter().zip(table) {
            let p = params.profile();
            assert_eq!(p.last_byte_mask(), mask, "{params:?}");
            assert_eq!(p.rejection_threshold(), threshold, "{params:?}");
            assert_eq!(p.rm_block_bytes(), n2, "{params:?}");
            assert_eq!(p.n1 - p.k1, 2 * p.t1, "{params:?}: d1 = 2·t1 + 1 (Table 6)");
        }
    }

    #[test]
    fn generator_polynomials_match_section_3_5_2() {
        // g1, g3 and g5 as §3.5.2 prints them, lowest degree first.
        let g1: [u8; 31] = [
            74, 81, 224, 114, 221, 115, 110, 88, 91, 151, 139, 151, 84, 184, 21, 242, 97, 199, 87,
            113, 104, 184, 197, 111, 89, 81, 156, 71, 128, 217, 1,
        ];
        let g3: [u8; 33] = [
            56, 180, 145, 30, 131, 105, 28, 60, 107, 33, 206, 184, 155, 249, 153, 231, 112, 11,
            231, 1, 144, 201, 71, 62, 8, 150, 142, 246, 33, 214, 26, 150, 1,
        ];
        let g5: [u8; 59] = [
            35, 203, 35, 52, 165, 121, 125, 73, 136, 42, 235, 82, 232, 122, 67, 98, 51, 188, 230,
            82, 164, 117, 103, 184, 209, 218, 244, 181, 122, 10, 25, 138, 216, 182, 225, 145, 100,
            244, 5, 142, 213, 238, 15, 150, 59, 28, 244, 222, 252, 85, 125, 59, 52, 215, 180, 34,
            173, 208, 1,
        ];
        assert_eq!(RS_GENERATOR_1, g1);
        assert_eq!(RS_GENERATOR_3, g3);
        assert_eq!(RS_GENERATOR_5, g5);
    }

    #[test]
    fn rm_generator_matches_section_3_5_3() {
        // rm_generator_matrix as §3.5.3 prints it: one byte repeated across a
        // row, or a repeating pattern of 0x00 and 0xFF.
        let pattern = |unit: usize| -> [u8; RM_BYTES] {
            core::array::from_fn(|j| if (j / unit) % 2 == 1 { 0xFF } else { 0x00 })
        };
        let expected = [
            [0xFF; RM_BYTES],
            pattern(8),
            pattern(4),
            pattern(2),
            pattern(1),
            [0x0F; RM_BYTES],
            [0x33; RM_BYTES],
            [0x55; RM_BYTES],
        ];
        assert_eq!(RM_GENERATOR, expected);
    }

    #[test]
    fn candidate_reduction_matches_division() {
        for (params, _) in SETS {
            let p = params.profile();
            for c in 0..p.rejection_threshold() {
                assert_eq!(reduce_candidate(p, c), c % p.n as u32, "{params:?} at {c}");
            }
        }
    }

    /// Sum over the set bits i of `sparse` of `dense` rotated by i: the
    /// product in R by its definition.
    fn reference_product(p: Profile, dense: &[u64], sparse: &[u64]) -> Vec<u64> {
        let bit = |v: &[u64], i: usize| (v[i / WORD_BITS] >> (i % WORD_BITS)) & 1;
        let mut out = vec![0u64; p.vector_words()];
        for i in (0..p.n).filter(|&i| bit(sparse, i) == 1) {
            for j in (0..p.n).filter(|&j| bit(dense, j) == 1) {
                let k = (i + j) % p.n;
                out[k / WORD_BITS] ^= 1 << (k % WORD_BITS);
            }
        }
        out
    }

    #[test]
    fn ring_product_matches_its_definition() {
        for (params, _) in SETS {
            let p = params.profile();
            let mut xof = shake(b"ring product");
            let dense = sample_vect(p, &mut xof);
            // A sparse factor, as every product in HQC has, and one with
            // bits in the last word, where the reduction folds.
            let mut sparse = sample_fixed_weight(p, &mut xof, p.omega_r);
            assert_eq!(
                ring_mul(p, &dense, &sparse).to_vec(),
                reference_product(p, &dense, &sparse),
                "{params:?}"
            );
            let last = p.vector_words() - 1;
            sparse[last] |= p.last_word_mask() & !(p.last_word_mask() >> 1);
            assert_eq!(
                ring_mul(p, &dense, &sparse).to_vec(),
                reference_product(p, &dense, &sparse),
                "{params:?} with x^(n−1)"
            );
        }
    }

    /// The HQC team's Reed-Solomon vectors (tests/vectors/hqc_rs.txt): each
    /// sample's encoding, syndromes, error-locator polynomial, error positions
    /// and decoded message, in every scenario including those beyond t1.
    #[test]
    fn reed_solomon_matches_published_vectors() {
        let mut params = None;
        let mut scenario = "";
        let mut sample: HashMap<&str, Vec<u8>> = HashMap::new();
        let mut checked = 0;
        let check = |params: HqcParameterSet, scenario: &str, sample: &HashMap<&str, Vec<u8>>| {
            let p = params.profile();
            let label = format!("{params:?} {scenario}");
            let mut codeword = vec![0; p.n1];
            rs_encode(p, &sample["message"], &mut codeword);
            assert_eq!(codeword, sample["codeword"], "{label}: encoding");
            let corrupted = &sample["corrupted"];
            let syndromes = rs_syndromes(p, corrupted);
            assert_eq!(
                syndromes.to_vec(),
                sample["syndromes"],
                "{label}: syndromes"
            );
            let sigma = rs_error_locator(p, &syndromes);
            assert_eq!(sigma.to_vec(), sample["sigma"], "{label}: sigma");
            let positions: Vec<u8> = (0..p.k1)
                .map(|i| u8::from(rs_evaluate(&sigma, alpha_inverse_power(p.n1 - p.k1 + i)) == 0))
                .collect();
            assert_eq!(
                positions, sample["error_positions"],
                "{label}: error positions"
            );
            let mut decoded = vec![0; p.k1];
            rs_decode(p, corrupted, &mut decoded);
            assert_eq!(decoded, sample["decoded"], "{label}: decoded");
        };
        for (key, value) in vector_fields(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/vectors/hqc_rs.txt"
        ))) {
            match key {
                "set" => {
                    params = SETS
                        .iter()
                        .find(|(_, name)| *name == value)
                        .map(|(p, _)| *p)
                }
                "scenario" => scenario = value,
                _ => {
                    sample.insert(key, decode_hex(value));
                    if key == "decoded" {
                        check(params.expect("set first"), scenario, &sample);
                        checked += 1;
                    }
                }
            }
        }
        assert_eq!(
            checked,
            3 * 8 * 5,
            "five samples of eight scenarios for three sets"
        );
    }

    #[test]
    fn reed_muller_decodes_within_its_distance() {
        for (params, _) in SETS {
            let p = params.profile();
            let symbols: Vec<u8> = (0..p.n1).map(|i| (i * 37 + 11) as u8).collect();
            let mut codeword = vec![0; p.code_bytes()];
            rm_encode(p, &symbols, &mut codeword);
            // Flip just under half of the minimum distance d2 in each block.
            let flips = RM_LENGTH / 4 * p.multiplicity - 1;
            for block in codeword.chunks_exact_mut(p.rm_block_bytes()) {
                for f in 0..flips {
                    let bit = (f * 7) % (8 * p.rm_block_bytes());
                    block[bit / 8] ^= 0x80 >> (bit % 8);
                }
            }
            let mut decoded = vec![0; p.n1];
            rm_decode(p, &codeword, &mut decoded);
            assert_eq!(decoded, symbols, "{params:?}");
        }
    }

    #[test]
    fn rejection_matches_independent_hashlib_answers() {
        let records = kat_records();
        let mut state = None;
        let mut mutation = "";
        let mut checked = 0;
        for (field, value) in vector_fields(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/vectors/hqc_rejection.txt"
        ))) {
            match field {
                "set" => {
                    let params = SETS.iter().find(|(_, name)| *name == value).unwrap().0;
                    let first = records
                        .iter()
                        .find(|r| r.params == params && r.count == 0)
                        .unwrap();
                    let second = records
                        .iter()
                        .find(|r| r.params == params && r.count == 1)
                        .unwrap();
                    let mut rng = CtrDrbgAes256::new(&decode_hex_array::<48>(first.fields["seed"]));
                    let (pk, sk) = Hqc::keygen(params, &mut rng);
                    let (ct, ss) = Hqc::encaps(&pk, &mut rng);
                    let other =
                        HqcPrivateKey::from_wire_bytes(params, &decode_hex(second.fields["sk"]))
                            .unwrap();
                    state = Some((params, sk, ct.to_wire_bytes(), ss, other));
                }
                "mutation" => mutation = value,
                "key" => {
                    let (params, sk, original, shared, other) = state.as_ref().expect("set first");
                    let mut bytes = original.clone();
                    let mut key = sk;
                    let parts: Vec<_> = mutation.split(':').collect();
                    match parts.as_slice() {
                        ["flip", index, bit] => {
                            bytes[index.parse::<usize>().unwrap()] ^=
                                1u8 << bit.parse::<u32>().unwrap();
                        }
                        ["fill", byte] => bytes.fill(byte.parse().unwrap()),
                        ["wrong-key"] => key = other,
                        _ => panic!("unknown mutation {mutation}"),
                    }
                    let ct = HqcCiphertext::from_wire_bytes(*params, &bytes).unwrap();
                    let result = Hqc::decaps(key, &ct).expect("same parameter set");
                    assert_eq!(
                        result.to_wire_bytes(),
                        decode_hex_array::<32>(value),
                        "{params:?} {mutation}"
                    );
                    assert_ne!(&result, shared, "{params:?} {mutation}");
                    checked += 1;
                }
                _ => panic!("unknown field {field}"),
            }
        }
        assert_eq!(checked, 32);
    }

    #[test]
    fn wire_round_trips_and_framing_boundaries() {
        for (params, _) in SETS {
            let (pk, sk) = Hqc::keygen_from_seed(params, &[0x42; SEED_BYTES]);
            let p = params.profile();
            let public = pk.to_wire_bytes();
            assert_eq!(
                HqcPublicKey::from_wire_bytes(params, &public),
                Some(pk.clone())
            );
            assert_eq!(
                HqcPrivateKey::from_wire_bytes(params, &sk.to_wire_bytes()),
                Some(sk.clone())
            );
            assert_eq!(sk.public_key(), pk);
            assert_eq!(format!("{sk:?}"), "HqcPrivateKey(<redacted>)");
            assert_eq!(
                HqcPublicKey::from_key_blob(&pk.to_key_blob()),
                Some(pk.clone())
            );
            assert_eq!(
                HqcPrivateKey::from_key_blob(&sk.to_key_blob()),
                Some(sk.clone())
            );
            for len in [0, 1, public.len() - 1, public.len() + 1] {
                assert!(HqcPublicKey::from_wire_bytes(params, &vec![0; len]).is_none());
            }
            for bit in p.n % BYTE_BITS..BYTE_BITS {
                let mut noncanonical = public.clone();
                *noncanonical.last_mut().unwrap() |= 1 << bit;
                assert!(HqcPublicKey::from_wire_bytes(params, &noncanonical).is_none());
            }
            for len in [0, 1, SEED_BYTES - 1, SEED_BYTES + 1] {
                assert!(HqcPrivateKey::from_wire_bytes(params, &vec![0; len]).is_none());
                assert!(HqcSharedSecret::from_wire_bytes(&vec![0; len]).is_none());
            }
            for len in [
                0,
                1,
                params.ciphertext_len() - 1,
                params.ciphertext_len() + 1,
            ] {
                assert!(HqcCiphertext::from_wire_bytes(params, &vec![0; len]).is_none());
            }
            for len in [0, params.message_len() - 1, params.message_len() + 1] {
                assert!(
                    Hqc::encaps_with_randomness(&pk, &vec![0; len], &[0; SALT_BYTES]).is_none()
                );
            }
            let ct =
                HqcCiphertext::from_wire_bytes(params, &vec![0; params.ciphertext_len()]).unwrap();
            for (other, _) in SETS {
                if other != params {
                    let wrong = HqcPrivateKey::from_wire_bytes(other, &[0x42; SEED_BYTES]).unwrap();
                    assert!(Hqc::decaps(&wrong, &ct).is_none());
                }
            }
        }
        for blob in [&[][..], &[0][..], &[2][..], &[255][..]] {
            assert!(HqcPublicKey::from_key_blob(blob).is_none());
            assert!(HqcPrivateKey::from_key_blob(blob).is_none());
        }
    }

    // ---- The HQC team's known answers ----
    //
    // tests/vectors/hqc_kat.txt holds every record of the published
    // PQCkemKAT_32.rsp files (scripts/gen_hqc_vectors.sh), with ek and c as
    // SHA-256 digests.

    struct KatRecord {
        params: HqcParameterSet,
        count: usize,
        fields: HashMap<&'static str, &'static str>,
    }

    fn kat_records() -> Vec<KatRecord> {
        let mut records: Vec<KatRecord> = Vec::new();
        let mut params = None;
        for (key, value) in vector_fields(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/vectors/hqc_kat.txt"
        ))) {
            match key {
                "set" => {
                    params = SETS
                        .iter()
                        .find(|(_, name)| *name == value)
                        .map(|(p, _)| *p)
                }
                "count" => records.push(KatRecord {
                    params: params.expect("set first"),
                    count: value.parse().expect("count"),
                    fields: HashMap::new(),
                }),
                _ => {
                    records
                        .last_mut()
                        .expect("count first")
                        .fields
                        .insert(key, value);
                }
            }
        }
        records
    }

    fn replay(record: &KatRecord) {
        let label = format!("{:?} count {}", record.params, record.count);
        let field = |name: &str| decode_hex(record.fields[name]);
        let mut drbg = CtrDrbgAes256::new(&decode_hex_array::<48>(record.fields["seed"]));
        let (pk, sk) = Hqc::keygen(record.params, &mut drbg);
        assert_eq!(sk.to_wire_bytes(), field("sk"), "{label} sk");
        assert_eq!(
            Sha256::digest(&pk.to_wire_bytes()).to_vec(),
            field("pk_sha256"),
            "{label} pk"
        );
        let (ct, ss) = Hqc::encaps(&pk, &mut drbg);
        assert_eq!(
            Sha256::digest(&ct.to_wire_bytes()).to_vec(),
            field("ct_sha256"),
            "{label} ct"
        );
        assert_eq!(ss.to_wire_bytes().to_vec(), field("ss"), "{label} ss");
        assert_eq!(Hqc::decaps(&sk, &ct), Some(ss), "{label} decaps");
    }

    /// The first record of each set in a debug build, and every record in a
    /// release build.
    #[test]
    fn reference_kat() {
        for record in kat_records()
            .iter()
            .filter(|r| r.count == 0 || !cfg!(debug_assertions))
        {
            replay(record);
        }
    }

    /// Every record in any build: `cargo test --lib hqc -- --ignored`.
    #[test]
    #[ignore = "replays 300 key generations; reference_kat covers them in release builds"]
    fn reference_kat_full() {
        let records = kat_records();
        assert_eq!(records.len(), 3 * 100, "every record of the three files");
        for record in &records {
            replay(record);
        }
    }
}
