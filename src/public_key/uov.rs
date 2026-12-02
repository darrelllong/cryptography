//! UOV, the Unbalanced Oil and Vinegar signature scheme, implemented in safe
//! Rust from its NIST Round-3 specification (UOV v3.0, 30 August 2026; kept
//! as `pubs/uov-round3-specification.pdf`).
//!
//! This module provides:
//! - the four parameter sets of Table 4: uov-Ip, uov-Is, uov-III and uov-V;
//! - the three variants of §3.2.4 (classic, pkc and pkc+skc), which differ
//!   only in how the keys are stored, so that a signature made under one
//!   verifies under the others;
//! - key generation, signing and verification, and the expansions
//!   UOV.ExpandPK and UOV.ExpandSK that convert a key to the larger form;
//! - strict wire/key-blob framing.
//!
//! SHAKE256 comes from this crate's hash module, and AES-128 in counter mode
//! from its cipher and mode modules.
//!
//! # Correspondence with the specification
//!
//! | Specification | Procedure | Implementation |
//! |---|---|---|
//! | §3.2.2 | Hash | `hash_message` |
//! | §3.2.2 | Expand_v | `expand_v` |
//! | §3.2.2 | Expand_sk | `expand_sk` |
//! | §3.2.2 | ExpandP | `ExpandP`, read whole by `expand_p` |
//! | Figure 2 | UOV.CompactKeyGen | `keygen_forms`, over `t_matrices` and `upper_p3` |
//! | Figure 2 | UOV.ExpandSK | [`UovPrivateKey::expand`], over `t_matrices` and `s_matrices` |
//! | Figure 2 | UOV.ExpandPK | [`UovPublicKey::expand`] |
//! | Figure 2 | UOV.Sign | `sign_core`, with L and y from S (`linearize_expanded`) or by the reordering of §5.1.3 (`linearize_compact`) |
//! | Figure 2 | UOV.Verify | `verify_map`, with the accumulators of §5.1.2 |
//! | Figure 3 | the three variants | [`Uov::keygen`], [`Uov::sign`], [`Uov::verify`] |
//! | §5.1.1, Algorithm 1 | Gaussian elimination | `solve` |
//! | §3.3 | data layout | `Profile`, `decode_vectors`, `encode_vectors` |
//!
//! # Arithmetic
//!
//! F_16 = F_2\[x\]/(x^4 + x + 1) and F_256 = F_2\[x\]/(x^8 + x^4 + x^3 + x + 1)
//! (§3.3). The public map and S are held as §3.3 lays them out, one m-vector
//! of field elements per monomial, read into little-endian 64-bit words so
//! that element i of a vector occupies the same b bits (b = log2 q) that it
//! does in the byte string. Nearly every product the scheme forms is such a
//! vector times a field element c, computed a word at a time: c is prepared
//! as a `Scalar`, the products c·x^i broadcast to every lane, and each word
//! as a `Spread`, its lanes' bits i widened to masks; the lanewise product
//! is the XOR over i of the masks ANDed with the products. Inverses are
//! c^(q−2) by a fixed square-and-multiply chain. The field is a type
//! parameter of the arithmetic, chosen at run time in one place,
//! `Profile::procedures`.
//!
//! # Side channels
//!
//! seed_sk, O and S are secret, and so are the vinegar vector, the system
//! \[L | t − y\] and everything derived from them before the signature is
//! formed. Arithmetic on them uses masks in place of branches and never
//! indexes memory by a secret value; the elimination adds every later row to
//! the pivot row under a mask, as Algorithm 1 does; private keys compare in
//! constant time. What varies is the number of signing attempts: an attempt
//! whose L is singular is retried with the next counter, which timing shows,
//! but its vinegar vector is then discarded (§5.1.1). Verification handles
//! only public values, indexes its accumulators by the products of the
//! signature's entries, and skips the coefficients of monomials whose product
//! is zero. `scripts/ct_codegen.sh` lists every conditional branch the
//! compiler emits for signing (`uov-sign-gf16` and `uov-sign-gf256`) on
//! three targets, and its budget files record what each one tests.
//!
//! # ExpandP
//!
//! ExpandP is [`Ctr`] mode over [`Aes128`] keyed by seed_pk, from the
//! all-zero initial counter block (§3.2.2), computed a few kilobytes at a
//! time as it is read, so no expansion holds the whole keystream. §3.2.2 also
//! offers 4-round AES as an option; the parameter sets of Table 4 and the
//! submission's known answers use the full cipher, and the option is not
//! provided.

use core::fmt;

use crate::ct::{boxed_secret, eq_mask_u64, gf2_inverse_ct, gf2_mul_ct, gf2_mul_x_ct, SecretVec};
use crate::hash::sha3::Shake256;
use crate::hash::Xof;
use crate::modes::Ctr;
use crate::{Aes128, Csprng};

/// salt_len, pk_seed_len and sk_seed_len of Table 4, in bytes.
const SALT_BYTES: usize = 16;
const PK_SEED_BYTES: usize = 16;
const SK_SEED_BYTES: usize = 32;

const BYTE_BITS: usize = u8::BITS as usize;
const WORD_BITS: usize = u64::BITS as usize;
const WORD_BYTES: usize = WORD_BITS / BYTE_BITS;
/// The AES block, which is also the CTR counter block.
const AES_BLOCK_BYTES: usize = 16;
/// AES blocks of ExpandP's keystream computed at a time: 4 KiB, enough that
/// each call into the cipher amortizes its setup, little enough to stay in
/// the L1 cache.
const EXPAND_P_BLOCKS: usize = 256;
/// The larger log2 q of §3.3, which sizes [`Scalar`] and [`Spread`].
const MAX_FIELD_BITS: usize = 8;

// ===========================================================================
// Parameters
// ===========================================================================

/// UOV parameter sets (Table 4). Each has salt_len = pk_seed_len = 128 and
/// sk_seed_len = 256.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UovParameterSet {
    /// uov-Ip (NIST security level 1): n = 119, m = 45, q = 256; the
    /// smaller level-1 public key. 135-byte signature.
    UovIp,
    /// uov-Is (level 1): n = 160, m = 64, q = 16; the shorter level-1
    /// signature. 96-byte signature.
    UovIs,
    /// uov-III (level 3): n = 193, m = 72, q = 256. 209-byte signature.
    UovIII,
    /// uov-V (level 5): n = 259, m = 96, q = 256. 275-byte signature.
    UovV,
}

/// UOV variants (§3.2.4, Figure 3): which keys stay compressed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UovVariant {
    /// Expanded public key epk and expanded secret key esk.
    Classic,
    /// Compressed public key cpk and expanded secret key esk.
    Pkc,
    /// Compressed public key cpk and compact secret key csk = seed_sk.
    PkcSkc,
}

#[derive(Clone, Copy)]
enum FieldKind {
    Gf16,
    Gf256,
}

/// One row of Table 4.
#[derive(Clone, Copy)]
struct Profile {
    n: usize,
    m: usize,
    field: FieldKind,
}

const UOV_IP: Profile = Profile {
    n: 119,
    m: 45,
    field: FieldKind::Gf256,
};
const UOV_IS: Profile = Profile {
    n: 160,
    m: 64,
    field: FieldKind::Gf16,
};
const UOV_III: Profile = Profile {
    n: 193,
    m: 72,
    field: FieldKind::Gf256,
};
const UOV_V: Profile = Profile {
    n: 259,
    m: 96,
    field: FieldKind::Gf256,
};

/// k(k + 1)/2, the entries of a k×k upper-triangular matrix.
const fn triangle(k: usize) -> usize {
    k * (k + 1) / 2
}

impl Profile {
    /// v = n − m, the number of vinegar variables.
    const fn v(self) -> usize {
        self.n - self.m
    }

    const fn bits(self) -> usize {
        match self.field {
            FieldKind::Gf16 => Gf16::BITS,
            FieldKind::Gf256 => Gf256::BITS,
        }
    }

    /// The scheme's procedures over this set's field.
    fn procedures(self) -> &'static dyn Procedures {
        match self.field {
            FieldKind::Gf16 => &Gf16,
            FieldKind::Gf256 => &Gf256,
        }
    }

    /// Bytes of `count` field elements bit-packed as §3.3 encodes them. Every
    /// count encoded for q = 16 is even.
    const fn bytes(self, count: usize) -> usize {
        count * self.bits() / BYTE_BITS
    }

    /// Words that hold one vector of `len` elements.
    const fn words(self, len: usize) -> usize {
        (len * self.bits()).div_ceil(WORD_BITS)
    }

    /// |epk| = m·n(n + 1)/2 elements (§3.3).
    const fn epk_bytes(self) -> usize {
        self.bytes(self.m * triangle(self.n))
    }

    /// |cpk| = pk_seed_len/8 + m·m(m + 1)/2 elements.
    const fn cpk_bytes(self) -> usize {
        PK_SEED_BYTES + self.bytes(self.m * triangle(self.m))
    }

    /// |esk| = sk_seed_len/8 + (mv + m·v(v + 1)/2 + m²v) elements.
    const fn esk_bytes(self) -> usize {
        let v = self.v();
        SK_SEED_BYTES + self.bytes(v * self.m + self.m * triangle(v) + self.m * v * self.m)
    }

    /// |σ| = n elements + salt_len/8.
    const fn signature_bytes(self) -> usize {
        self.bytes(self.n) + SALT_BYTES
    }
}

impl UovParameterSet {
    const ALL: [Self; 4] = [Self::UovIp, Self::UovIs, Self::UovIII, Self::UovV];

    const fn profile(self) -> Profile {
        match self {
            Self::UovIp => UOV_IP,
            Self::UovIs => UOV_IS,
            Self::UovIII => UOV_III,
            Self::UovV => UOV_V,
        }
    }

    /// The key-blob tag: the parameter set's row in Table 4, counting from 1.
    const fn id(self) -> u8 {
        match self {
            Self::UovIp => 1,
            Self::UovIs => 2,
            Self::UovIII => 3,
            Self::UovV => 4,
        }
    }

    fn from_id(id: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|params| params.id() == id)
    }

    /// Public-key byte length: |epk| for [`UovVariant::Classic`], |cpk|
    /// otherwise.
    #[must_use]
    pub const fn public_key_len(self, variant: UovVariant) -> usize {
        match variant {
            UovVariant::Classic => self.profile().epk_bytes(),
            UovVariant::Pkc | UovVariant::PkcSkc => self.profile().cpk_bytes(),
        }
    }

    /// Secret-key byte length: |csk| = 32 for [`UovVariant::PkcSkc`], |esk|
    /// otherwise.
    #[must_use]
    pub const fn private_key_len(self, variant: UovVariant) -> usize {
        match variant {
            UovVariant::PkcSkc => SK_SEED_BYTES,
            UovVariant::Classic | UovVariant::Pkc => self.profile().esk_bytes(),
        }
    }

    /// Signature byte length, the same in every variant.
    #[must_use]
    pub const fn signature_len(self) -> usize {
        self.profile().signature_bytes()
    }
}

// ===========================================================================
// Field arithmetic
// ===========================================================================

/// F_q for q = 2^BITS, with each element in the low BITS bits of a `u8` and
/// in a BITS-bit lane of a packed word.
trait Field {
    const BITS: usize;
    /// x^BITS reduced modulo the field polynomial of §3.3: x + 1 for F_16,
    /// x^4 + x^3 + x + 1 for F_256.
    const REDUCTION: u8;
    /// All BITS bits of an element.
    const ELEMENT: u8 = u8::MAX >> (BYTE_BITS - Self::BITS);
    /// One lane of a packed word.
    const LANE: u64 = Self::ELEMENT as u64;
    /// A one in the lowest bit of every lane.
    const LANE_ONES: u64 = u64::MAX / Self::LANE;
}

struct Gf16;
struct Gf256;

impl Field for Gf16 {
    const BITS: usize = 4;
    const REDUCTION: u8 = 0b0011;
}

impl Field for Gf256 {
    const BITS: usize = 8;
    const REDUCTION: u8 = 0b0001_1011;
}

fn xtime<F: Field>(a: u8) -> u8 {
    gf2_mul_x_ct(a, F::BITS as u32, F::REDUCTION)
}

fn mul<F: Field>(a: u8, b: u8) -> u8 {
    gf2_mul_ct(a, b, F::BITS as u32, F::REDUCTION)
}

/// a^(q−2): the inverse of a nonzero a, and 0 for 0.
fn inverse<F: Field>(a: u8) -> u8 {
    gf2_inverse_ct(a, F::BITS as u32, F::REDUCTION)
}

/// A field element c prepared as a multiplier: c·x^i for each i < BITS,
/// broadcast to every lane of a word.
type Scalar = [u64; MAX_FIELD_BITS];

/// One word of a vector prepared as a multiplicand: for each i < BITS, bit i
/// of every lane, widened to fill the lane.
type Spread = [u64; MAX_FIELD_BITS];

fn scalar<F: Field>(c: u8) -> Scalar {
    let mut products = [0; MAX_FIELD_BITS];
    let mut term = c;
    for product in &mut products[..F::BITS] {
        *product = F::LANE_ONES * u64::from(term);
        term = xtime::<F>(term);
    }
    products
}

fn spread_word<F: Field>(word: u64) -> Spread {
    let mut masks = [0; MAX_FIELD_BITS];
    for (i, mask) in masks[..F::BITS].iter_mut().enumerate() {
        *mask = ((word >> i) & F::LANE_ONES) * F::LANE;
    }
    masks
}

/// x·c lane by lane: each lane XORs together the c·x^i its bits i select.
fn lane_product<F: Field>(x: &Spread, c: &Scalar) -> u64 {
    x[..F::BITS]
        .iter()
        .zip(&c[..F::BITS])
        .fold(0, |product, (mask, term)| product ^ (mask & term))
}

/// acc += c·x.
fn mul_add<F: Field>(acc: &mut [u64], x: &[u64], c: &Scalar) {
    for (a, &word) in acc.iter_mut().zip(x) {
        *a ^= lane_product::<F>(&spread_word::<F>(word), c);
    }
}

/// acc += c·x for an x already spread, which pays when one vector meets
/// many field elements.
fn mul_add_spread<F: Field>(acc: &mut [u64], x: &[Spread], c: &Scalar) {
    for (a, word) in acc.iter_mut().zip(x) {
        *a ^= lane_product::<F>(word, c);
    }
}

fn spread<F: Field>(x: &[u64], out: &mut [Spread]) {
    for (spread, &word) in out.iter_mut().zip(x) {
        *spread = spread_word::<F>(word);
    }
}

fn add(acc: &mut [u64], x: &[u64]) {
    for (a, b) in acc.iter_mut().zip(x) {
        *a ^= b;
    }
}

/// Element `i` of a packed vector.
fn get<F: Field>(x: &[u64], i: usize) -> u8 {
    let bit = i * F::BITS;
    ((x[bit / WORD_BITS] >> (bit % WORD_BITS)) & F::LANE) as u8
}

fn set<F: Field>(x: &mut [u64], i: usize, value: u8) {
    let bit = i * F::BITS;
    let word = &mut x[bit / WORD_BITS];
    let shift = bit % WORD_BITS;
    *word = (*word & !(F::LANE << shift)) | (u64::from(value) << shift);
}

/// Vector `index` of a run of vectors `width` words wide.
fn vector(words: &[u64], index: usize, width: usize) -> &[u64] {
    &words[index * width..(index + 1) * width]
}

fn vector_mut(words: &mut [u64], index: usize, width: usize) -> &mut [u64] {
    &mut words[index * width..(index + 1) * width]
}

/// The pairs (j, k) with j ≤ k < size in row-major order: the monomial
/// order of the Macaulay matrices M1 and M3 (§3.3).
fn upper_pairs(size: usize) -> impl Iterator<Item = (usize, usize)> {
    (0..size).flat_map(move |j| (j..size).map(move |k| (j, k)))
}

/// The monomials x_j·x_k whose coefficients ExpandP produces, in its order:
/// those of P1, (j, k) with j ≤ k < v, then those of P2, j < v ≤ k (§3.3).
fn expand_p_monomials(p: Profile) -> impl Iterator<Item = (usize, usize)> {
    let (v, n) = (p.v(), p.n);
    upper_pairs(v).chain((0..v).flat_map(move |j| (v..n).map(move |k| (j, k))))
}

// ===========================================================================
// Encoding (§3.3)
// ===========================================================================

/// Read one vector's encoding into its words, little-endian; a final
/// partial word is assembled from the bytes it has.
fn decode_into(encoding: &[u8], words: &mut [u64]) {
    let mut chunks = encoding.chunks_exact(WORD_BYTES);
    for (word, chunk) in words.iter_mut().zip(&mut chunks) {
        *word = u64::from_le_bytes(chunk.try_into().expect("a whole word"));
    }
    let tail = chunks.remainder();
    if !tail.is_empty() {
        words[encoding.len() / WORD_BYTES] = tail
            .iter()
            .rev()
            .fold(0, |word, &byte| (word << BYTE_BITS) | u64::from(byte));
    }
}

/// Read consecutive encodings of `len`-element vectors into words, one
/// vector per `p.words(len)` words.
fn decode_vectors(p: Profile, bytes: &[u8], len: usize) -> Vec<u64> {
    let (stride, width) = (p.bytes(len), p.words(len));
    let mut words = vec![0; bytes.len() / stride * width];
    for (vector, encoding) in words
        .chunks_exact_mut(width)
        .zip(bytes.chunks_exact(stride))
    {
        decode_into(encoding, vector);
    }
    words
}

/// Append the encodings of a run of `len`-element vectors.
fn encode_vectors(p: Profile, words: &[u64], len: usize, out: &mut Vec<u8>) {
    let (stride, width) = (p.bytes(len), p.words(len));
    for vector in words.chunks_exact(width) {
        // Never append padding: an exactly sized secret-key buffer must
        // not reallocate and leave its previous allocation unscrubbed.
        for (i, word) in vector.iter().enumerate() {
            let mut bytes = word.to_le_bytes();
            let take = (stride - i * WORD_BYTES).min(WORD_BYTES);
            out.extend_from_slice(&bytes[..take]);
            crate::ct::zeroize_slice(&mut bytes);
        }
    }
}

// ===========================================================================
// Symmetric primitives (§3.2.2)
// ===========================================================================

/// Hash: t = SHAKE256(µ ‖ salt), read as a vector of F_q^m.
fn hash_message(p: Profile, message: &[u8], salt: &[u8]) -> Vec<u64> {
    let mut xof = Shake256::new();
    xof.update(message);
    xof.update(salt);
    let mut t = vec![0; p.bytes(p.m)];
    xof.squeeze(&mut t);
    decode_vectors(p, &t, p.m)
}

/// Expand_v: SHAKE256(µ ‖ salt ‖ seed_sk ‖ ctr), the encoding of the
/// vinegar vector in F_q^v, written to `out`.
fn expand_v(message: &[u8], salt: &[u8], seed_sk: &[u8], ctr: u8, out: &mut [u8]) {
    let mut xof = Shake256::new();
    xof.update(message);
    xof.update(salt);
    xof.update(seed_sk);
    xof.update(&[ctr]);
    xof.squeeze(out);
}

/// Expand_sk: SHAKE256(seed_sk), read as seed_pk ‖ O, O column by column.
fn expand_sk(p: Profile, seed_sk: &[u8]) -> ([u8; PK_SEED_BYTES], SecretVec<u64>) {
    let mut xof = Shake256::new();
    xof.update(seed_sk);
    let mut seed_pk = [0; PK_SEED_BYTES];
    xof.squeeze(&mut seed_pk);
    let mut o = SecretVec::<u8>::zeroed(p.bytes(p.v() * p.m));
    xof.squeeze(&mut o);
    (seed_pk, SecretVec::from_vec(decode_vectors(p, &o, p.v())))
}

/// ExpandP's keystream: AES-128-CTR under seed_pk from the zero counter
/// block, computed `EXPAND_P_BLOCKS` blocks at a time as it is read. `skip`
/// passes over bytes without computing them, the lazy sampling of §5.1.2.
struct ExpandP {
    ctr: Ctr<Aes128>,
    buffer: Vec<u8>,
    /// Keystream offset of `buffer[0]`, once the buffer holds keystream.
    start: Option<usize>,
    /// Keystream offset of the next byte to read.
    offset: usize,
}

impl ExpandP {
    fn new(seed_pk: &[u8; PK_SEED_BYTES]) -> Self {
        Self {
            ctr: Ctr::new(Aes128::new(seed_pk)),
            buffer: vec![0; EXPAND_P_BLOCKS * AES_BLOCK_BYTES],
            start: None,
            offset: 0,
        }
    }

    fn read(&mut self, out: &mut [u8]) {
        let mut done = 0;
        while done < out.len() {
            let start = match self.start {
                Some(start) if (start..start + self.buffer.len()).contains(&self.offset) => start,
                _ => self.refill(),
            };
            let available = &self.buffer[self.offset - start..];
            let take = available.len().min(out.len() - done);
            out[done..done + take].copy_from_slice(&available[..take]);
            done += take;
            self.offset += take;
        }
    }

    fn skip(&mut self, len: usize) {
        self.offset += len;
    }

    /// Compute the buffer's worth of keystream from the block holding
    /// `offset`, whose counter is its index (SP 800-38A §B.1).
    fn refill(&mut self) -> usize {
        let block = self.offset / AES_BLOCK_BYTES;
        let counter = (block as u128).to_be_bytes();
        self.buffer.fill(0);
        self.ctr.apply_keystream(&counter, &mut self.buffer);
        let start = block * AES_BLOCK_BYTES;
        self.start = Some(start);
        start
    }
}

/// ExpandP read whole: {P1_i} and {P2_i}, one m-vector per monomial.
fn expand_p(p: Profile, seed_pk: &[u8; PK_SEED_BYTES]) -> (Vec<u64>, Vec<u64>) {
    let (stride, width) = (p.bytes(p.m), p.words(p.m));
    let mut stream = ExpandP::new(seed_pk);
    let mut encoding = vec![0; stride];
    let mut read = |count: usize| {
        let mut words = vec![0; count * width];
        for vector in words.chunks_exact_mut(width) {
            stream.read(&mut encoding);
            decode_into(&encoding, vector);
        }
        words
    };
    let p1 = read(triangle(p.v()));
    let p2 = read(p.v() * p.m);
    (p1, p2)
}

// ===========================================================================
// Key generation (Figures 2 and 3)
// ===========================================================================

/// O's entries as scalars, O\[j\]\[c\] at index j·m + c, from O's packed
/// columns.
fn oil_scalars<F: Field>(p: Profile, o: &[u64]) -> SecretVec<Scalar> {
    let (v, m, width) = (p.v(), p.m, p.words(p.v()));
    let mut table = SecretVec::zeroed(v * m);
    for j in 0..v {
        for c in 0..m {
            table[j * m + c] = scalar::<F>(get::<F>(vector(o, c, width), j));
        }
    }
    table
}

/// T_i = P1_i·O + P2_i, an m-vector per (j, c) ∈ \[v\]×\[m\]. P1_i is upper
/// triangular, so monomial (j, k) adds P1\[(j, k)\]·O\[k\]\[c\] to T\[(j, c)\].
///
/// This and the other two matrix products of key generation (`s_matrices`,
/// `upper_p3`) run once per key and are kept out of line, so that their loops
/// compile the same whatever calls them; inlined into `Procedures::keygen`,
/// `upper_p3` measures 14% slower in a default release build.
#[inline(never)]
fn t_matrices<F: Field>(p: Profile, om: &[Scalar], p1: &[u64], p2: &[u64]) -> SecretVec<u64> {
    let (v, m, width) = (p.v(), p.m, p.words(p.m));
    let mut t = SecretVec::from_vec(p2.to_vec());
    let mut x = vec![[0; MAX_FIELD_BITS]; width];
    for (index, (j, k)) in upper_pairs(v).enumerate() {
        spread::<F>(vector(p1, index, width), &mut x);
        for c in 0..m {
            mul_add_spread::<F>(vector_mut(&mut t, j * m + c, width), &x, &om[k * m + c]);
        }
    }
    t
}

/// S_i = (P1_i + P1_iᵀ)·O + P2_i = T_i + P1_iᵀ·O (ExpandSK line 4), indexed
/// as T is: monomial (j, k) adds P1\[(j, k)\]·O\[j\]\[c\] to entry (k, c).
#[inline(never)]
fn s_matrices<F: Field>(p: Profile, om: &[Scalar], p1: &[u64], t: &[u64]) -> SecretVec<u64> {
    let (v, m, width) = (p.v(), p.m, p.words(p.m));
    let mut s = SecretVec::from_vec(t.to_vec());
    let mut x = vec![[0; MAX_FIELD_BITS]; width];
    for (index, (j, k)) in upper_pairs(v).enumerate() {
        spread::<F>(vector(p1, index, width), &mut x);
        for c in 0..m {
            mul_add_spread::<F>(vector_mut(&mut s, k * m + c, width), &x, &om[j * m + c]);
        }
    }
    s
}

/// P3_i = Upper(−Oᵀ·P1_i·O − Oᵀ·P2_i) = Upper(Oᵀ·T_i) (CompactKeyGen line 5,
/// in characteristic 2). Upper keeps the diagonal and adds each entry below
/// it to its mirror above, the upper-triangular M′ with M′ − M alternating.
#[inline(never)]
fn upper_p3<F: Field>(p: Profile, om: &[Scalar], t: &[u64]) -> Vec<u64> {
    let (v, m, width) = (p.v(), p.m, p.words(p.m));
    let mut product = SecretVec::zeroed(m * m * width);
    let mut x = SecretVec::zeroed(width);
    for j in 0..v {
        for b in 0..m {
            spread::<F>(vector(t, j * m + b, width), &mut x);
            for a in 0..m {
                let entry = vector_mut(&mut product, a * m + b, width);
                mul_add_spread::<F>(entry, &x, &om[j * m + a]);
            }
        }
    }
    let mut p3 = Vec::with_capacity(triangle(m) * width);
    for (a, b) in upper_pairs(m) {
        let start = p3.len();
        p3.extend_from_slice(vector(&product, a * m + b, width));
        if a != b {
            add(&mut p3[start..], vector(&product, b * m + a, width));
        }
    }
    p3
}

/// What a variant's KeyGen (Figure 3) stores: the public key in its form,
/// and the expanded secret unless the variant keeps only seed_sk.
fn keygen_forms<F: Field>(
    p: Profile,
    variant: UovVariant,
    seed_sk: &[u8; SK_SEED_BYTES],
) -> (PublicKeyForm, Option<ExpandedSecret>) {
    let (seed_pk, o) = expand_sk(p, seed_sk);
    let (p1, p2) = expand_p(p, &seed_pk);
    let om = oil_scalars::<F>(p, &o);
    let t = t_matrices::<F>(p, &om, &p1, &p2);
    let p3 = upper_p3::<F>(p, &om, &t);
    let expanded = (variant != UovVariant::PkcSkc).then(|| ExpandedSecret {
        s: s_matrices::<F>(p, &om, &p1, &t),
        p1: p1.clone(),
        o,
    });
    let public = match variant {
        UovVariant::Classic => PublicKeyForm::Expanded { p1, p2, p3 },
        UovVariant::Pkc | UovVariant::PkcSkc => PublicKeyForm::Compressed { seed_pk, p3 },
    };
    (public, expanded)
}

/// UOV.ExpandSK lines 1–4: O, {P1_i} and {S_i} from seed_sk.
fn expand_secret<F: Field>(p: Profile, seed_sk: &[u8; SK_SEED_BYTES]) -> ExpandedSecret {
    let (seed_pk, o) = expand_sk(p, seed_sk);
    let (p1, p2) = expand_p(p, &seed_pk);
    let om = oil_scalars::<F>(p, &o);
    let t = t_matrices::<F>(p, &om, &p1, &p2);
    let s = s_matrices::<F>(p, &om, &p1, &t);
    ExpandedSecret { o, p1, s }
}

// ===========================================================================
// Signing and verification (Figure 2)
// ===========================================================================

/// Algorithm 1 (§5.1.1) on \[L | b\], one packed row of m + 1 elements per
/// equation: x with Lx = b, or `None` when L is singular. Every later row is
/// added to the pivot row under a mask that is set only while the pivot is
/// zero, so the work does not depend on the matrix; the singular case is
/// decided once, at the end.
fn solve<F: Field>(m: usize, rows: &mut [u64], scaled: &mut [u64]) -> Option<Vec<u64>> {
    let width = scaled.len();
    let mut invertible = u64::MAX;
    for i in 0..m {
        let (head, below) = rows.split_at_mut((i + 1) * width);
        let pivot_row = &mut head[i * width..];
        // Lines 3–6.
        for other in below.chunks_exact(width) {
            // Without the barrier LLVM can skip this row when the pivot is
            // nonzero, introducing a secret-dependent branch on x86_64.
            let zero = core::hint::black_box(eq_mask_u64(0, get::<F>(pivot_row, i)));
            for (a, b) in pivot_row.iter_mut().zip(other) {
                *a ^= b & zero;
            }
        }
        // Lines 7–11: a zero pivot now means L is singular.
        let pivot = get::<F>(pivot_row, i);
        invertible &= !eq_mask_u64(0, pivot);
        scaled.fill(0);
        mul_add::<F>(scaled, pivot_row, &scalar::<F>(inverse::<F>(pivot)));
        pivot_row.copy_from_slice(scaled);
        // Lines 12–14.
        for other in below.chunks_exact_mut(width) {
            let factor = scalar::<F>(get::<F>(other, i));
            mul_add::<F>(other, pivot_row, &factor);
        }
    }
    if invertible == 0 {
        return None;
    }
    // Lines 15–17: back-substitution on the last column.
    let mut x = vec![0; (m * F::BITS).div_ceil(WORD_BITS)];
    for i in 0..m {
        set::<F>(&mut x, i, get::<F>(vector(rows, i, width), m));
    }
    for i in (1..m).rev() {
        let xi = get::<F>(&x, i);
        for j in 0..i {
            let term = mul::<F>(get::<F>(vector(rows, j, width), i), xi);
            let updated = get::<F>(&x, j) ^ term;
            set::<F>(&mut x, j, updated);
        }
    }
    Some(x)
}

/// UOV.Sign lines 2–13 for a fixed salt. `linearize` takes the vinegar
/// vector as scalars and adds into L, by columns (column k is the m-vector
/// over i of (vᵀ·S_i)_k), and into y = {vᵀ·P1_i·v}. The buffers are made
/// once and cleared for each attempt.
fn sign_core<F: Field>(
    p: Profile,
    seed_sk: &[u8],
    o: &[u64],
    message: &[u8],
    salt: &[u8; SALT_BYTES],
    mut linearize: impl FnMut(&[Scalar], &mut [u64], &mut [u64]),
) -> Option<Vec<u8>> {
    let (v, m) = (p.v(), p.m);
    let (wv, wm, wr) = (p.words(v), p.words(m), p.words(m + 1));
    let t = hash_message(p, message, salt);
    let mut encoding = SecretVec::<u8>::zeroed(p.bytes(v));
    let mut vinegar = SecretVec::zeroed(wv);
    let mut vm = SecretVec::<Scalar>::zeroed(v);
    let mut columns = SecretVec::zeroed(m * wm);
    let mut y = SecretVec::zeroed(wm);
    let mut rows = SecretVec::zeroed(m * wr);
    let mut scaled = SecretVec::zeroed(wr);
    for ctr in 0..=u8::MAX {
        expand_v(message, salt, seed_sk, ctr, &mut encoding);
        decode_into(&encoding, &mut vinegar);
        for (j, vj) in vm.iter_mut().enumerate() {
            *vj = scalar::<F>(get::<F>(&vinegar, j));
        }
        columns.fill(0);
        y.fill(0);
        linearize(&vm, &mut columns, &mut y);
        rows.fill(0);
        for i in 0..m {
            let row = vector_mut(&mut rows, i, wr);
            for k in 0..m {
                set::<F>(row, k, get::<F>(vector(&columns, k, wm), i));
            }
            set::<F>(row, m, get::<F>(&t, i) ^ get::<F>(&y, i));
        }
        let Some(x) = solve::<F>(m, &mut rows, &mut scaled) else {
            continue;
        };
        // Line 11: s = (v + O·x, x).
        for k in 0..m {
            mul_add::<F>(
                &mut vinegar,
                vector(o, k, wv),
                &scalar::<F>(get::<F>(&x, k)),
            );
        }
        let mut signature = Vec::with_capacity(p.signature_bytes());
        encode_vectors(p, &vinegar, v, &mut signature);
        encode_vectors(p, &x, m, &mut signature);
        signature.extend_from_slice(salt);
        return Some(signature);
    }
    None
}

/// L and y from an expanded secret: column k of L is Σ_j v_j·S\[(j, k)\]
/// (line 7), and y = Σ_j v_j·Σ_{k≥j} v_k·P1\[(j, k)\] (line 9).
fn linearize_expanded<F: Field>(
    p: Profile,
    key: &ExpandedSecret,
) -> impl FnMut(&[Scalar], &mut [u64], &mut [u64]) + '_ {
    let (m, wm) = (p.m, p.words(p.m));
    let mut row = SecretVec::zeroed(wm);
    move |vm, columns, y| {
        for (j, vj) in vm.iter().enumerate() {
            for k in 0..m {
                mul_add::<F>(
                    vector_mut(columns, k, wm),
                    vector(&key.s, j * m + k, wm),
                    vj,
                );
            }
        }
        let mut index = 0;
        for (j, vj) in vm.iter().enumerate() {
            row.fill(0);
            for vk in &vm[j..] {
                mul_add::<F>(&mut row, vector(&key.p1, index, wm), vk);
                index += 1;
            }
            mul_add::<F>(y, &row, vj);
        }
    }
}

/// L and y without S (§5.1.3): with u_c = Σ_{k≥c} v_k·P1\[(c, k)\] and
/// w_c = Σ_{j≤c} v_j·P1\[(j, c)\], y = Σ_j v_j·u_j, (vᵀ·(P1_i + P1_iᵀ))_c =
/// u_c + w_c, and column k of L is Σ_c O\[c\]\[k\]·(u_c + w_c) + Σ_j
/// v_j·P2\[(j, k)\].
fn linearize_compact<'a, F: Field>(
    p: Profile,
    om: &'a [Scalar],
    p1: &'a [u64],
    p2: &'a [u64],
) -> impl FnMut(&[Scalar], &mut [u64], &mut [u64]) + 'a {
    let (v, m, wm) = (p.v(), p.m, p.words(p.m));
    let mut u = SecretVec::zeroed(v * wm);
    let mut w = SecretVec::zeroed(v * wm);
    let mut z = SecretVec::<Spread>::zeroed(wm);
    move |vm, columns, y| {
        u.fill(0);
        w.fill(0);
        for (index, (j, k)) in upper_pairs(v).enumerate() {
            let coefficient = vector(p1, index, wm);
            mul_add::<F>(vector_mut(&mut u, j, wm), coefficient, &vm[k]);
            mul_add::<F>(vector_mut(&mut w, k, wm), coefficient, &vm[j]);
        }
        for (c, vc) in vm.iter().enumerate() {
            mul_add::<F>(y, vector(&u, c, wm), vc);
            let uc = vector_mut(&mut u, c, wm);
            add(uc, vector(&w, c, wm));
            spread::<F>(uc, &mut z);
            for k in 0..m {
                let column = vector_mut(columns, k, wm);
                mul_add_spread::<F>(column, &z, &om[c * m + k]);
                mul_add::<F>(column, vector(p2, c * m + k, wm), vc);
            }
        }
    }
}

/// UOV.Verify: t = Hash(µ ‖ salt) against P(s) = {sᵀ·P_i·s}. The products
/// s_j·s_k are public, so each monomial's coefficient vector is added into
/// the accumulator for its product's value, and the accumulators are
/// multiplied out once at the end (§5.1.2). A monomial whose product is zero
/// adds nothing, and under a cpk its coefficients are skipped in the
/// keystream rather than computed.
fn verify_map<F: Field>(p: Profile, key: &PublicKeyForm, message: &[u8], signature: &[u8]) -> bool {
    let (n, v, wm) = (p.n, p.v(), p.words(p.m));
    let (s_encoding, salt) = signature.split_at(p.bytes(n));
    let s_words = decode_vectors(p, s_encoding, n);
    let s: Vec<u8> = (0..n).map(|j| get::<F>(&s_words, j)).collect();
    let value = |(j, k): (usize, usize)| usize::from(mul::<F>(s[j], s[k]));
    let mut accumulators = vec![0; (1 << F::BITS) * wm];
    let mut accumulate = |value: usize, coefficient: &[u64]| {
        add(vector_mut(&mut accumulators, value, wm), coefficient);
    };
    let p3 = match key {
        PublicKeyForm::Expanded { p1, p2, p3 } => {
            let coefficients = p1.chunks_exact(wm).chain(p2.chunks_exact(wm));
            for (monomial, coefficient) in expand_p_monomials(p).zip(coefficients) {
                accumulate(value(monomial), coefficient);
            }
            p3
        }
        PublicKeyForm::Compressed { seed_pk, p3 } => {
            let mut stream = ExpandP::new(seed_pk);
            let mut encoding = vec![0; p.bytes(p.m)];
            let mut coefficient = vec![0; wm];
            for monomial in expand_p_monomials(p) {
                match value(monomial) {
                    0 => stream.skip(encoding.len()),
                    product => {
                        stream.read(&mut encoding);
                        decode_into(&encoding, &mut coefficient);
                        accumulate(product, &coefficient);
                    }
                }
            }
            p3
        }
    };
    for ((a, b), coefficient) in upper_pairs(p.m).zip(p3.chunks_exact(wm)) {
        accumulate(value((v + a, v + b)), coefficient);
    }
    let mut evaluation = vec![0; wm];
    for (value, accumulator) in accumulators.chunks_exact(wm).enumerate().skip(1) {
        mul_add::<F>(&mut evaluation, accumulator, &scalar::<F>(value as u8));
    }
    evaluation == hash_message(p, message, salt)
}

/// The scheme's procedures over one field, each instantiated for it;
/// `Profile::procedures` chooses among them.
trait Procedures {
    fn keygen(
        &self,
        p: Profile,
        variant: UovVariant,
        seed_sk: &[u8; SK_SEED_BYTES],
    ) -> (PublicKeyForm, Option<ExpandedSecret>);
    fn expand_secret(&self, p: Profile, seed_sk: &[u8; SK_SEED_BYTES]) -> ExpandedSecret;
    fn sign(
        &self,
        p: Profile,
        key: &UovPrivateKey,
        message: &[u8],
        salt: &[u8; SALT_BYTES],
    ) -> Option<Vec<u8>>;
    fn verify(&self, p: Profile, key: &PublicKeyForm, message: &[u8], signature: &[u8]) -> bool;
}

impl<F: Field> Procedures for F {
    fn keygen(
        &self,
        p: Profile,
        variant: UovVariant,
        seed_sk: &[u8; SK_SEED_BYTES],
    ) -> (PublicKeyForm, Option<ExpandedSecret>) {
        keygen_forms::<F>(p, variant, seed_sk)
    }

    fn expand_secret(&self, p: Profile, seed_sk: &[u8; SK_SEED_BYTES]) -> ExpandedSecret {
        expand_secret::<F>(p, seed_sk)
    }

    fn sign(
        &self,
        p: Profile,
        key: &UovPrivateKey,
        message: &[u8],
        salt: &[u8; SALT_BYTES],
    ) -> Option<Vec<u8>> {
        let seed_sk = &key.seed_sk[..];
        match &key.expanded {
            Some(expanded) => {
                let linearize = linearize_expanded::<F>(p, expanded);
                sign_core::<F>(p, seed_sk, &expanded.o, message, salt, linearize)
            }
            None => {
                // UOV.pkc+skc.Sign: ExpandSK's inputs, derived again for this
                // signature; §5.1.3 needs no S.
                let (seed_pk, o) = expand_sk(p, seed_sk);
                let (p1, p2) = expand_p(p, &seed_pk);
                let om = oil_scalars::<F>(p, &o);
                let linearize = linearize_compact::<F>(p, &om, &p1, &p2);
                sign_core::<F>(p, seed_sk, &o, message, salt, linearize)
            }
        }
    }

    fn verify(&self, p: Profile, key: &PublicKeyForm, message: &[u8], signature: &[u8]) -> bool {
        verify_map::<F>(p, key, message, signature)
    }
}

// ===========================================================================
// Keys and signatures
// ===========================================================================

#[derive(Clone, PartialEq, Eq)]
enum PublicKeyForm {
    /// epk = {P_i}, stored as {P1_i}, {P2_i}, {P3_i}.
    Expanded {
        p1: Vec<u64>,
        p2: Vec<u64>,
        p3: Vec<u64>,
    },
    /// cpk = (seed_pk, {P3_i}).
    Compressed {
        seed_pk: [u8; PK_SEED_BYTES],
        p3: Vec<u64>,
    },
}

/// esk less its seed: O (packed by column), {P1_i} and {S_i}.
#[derive(Clone)]
struct ExpandedSecret {
    o: SecretVec<u64>,
    p1: Vec<u64>,
    s: SecretVec<u64>,
}

/// UOV public key, expanded (epk) or compressed (cpk).
#[derive(Clone, PartialEq, Eq)]
pub struct UovPublicKey {
    params: UovParameterSet,
    form: PublicKeyForm,
}

/// UOV secret key, expanded (esk) or compact (csk = seed_sk).
pub struct UovPrivateKey {
    params: UovParameterSet,
    seed_sk: Box<[u8; SK_SEED_BYTES]>,
    expanded: Option<ExpandedSecret>,
}

/// UOV signature σ = (s, salt).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UovSignature {
    params: UovParameterSet,
    bytes: Vec<u8>,
}

/// Namespace wrapper for UOV operations.
pub struct Uov;

impl fmt::Debug for UovPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UovPublicKey")
            .field("params", &self.params)
            .field("compressed", &self.is_compressed())
            .finish()
    }
}

impl fmt::Debug for UovPrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("UovPrivateKey(<redacted>)")
    }
}

impl Clone for UovPrivateKey {
    fn clone(&self) -> Self {
        Self {
            params: self.params,
            seed_sk: boxed_secret(&self.seed_sk),
            expanded: self.expanded.clone(),
        }
    }
}

impl PartialEq for UovPrivateKey {
    fn eq(&self, other: &Self) -> bool {
        // The rest of an expanded key is a function of seed_sk, checked on import.
        self.params == other.params
            && self.expanded.is_some() == other.expanded.is_some()
            && crate::ct::constant_time_eq_mask(&self.seed_sk[..], &other.seed_sk[..]) == u8::MAX
    }
}

impl Eq for UovPrivateKey {}

impl Drop for UovPrivateKey {
    fn drop(&mut self) {
        crate::ct::zeroize_slice(self.seed_sk.as_mut_slice());
    }
}

impl UovPublicKey {
    /// The parameter set this key belongs to.
    #[must_use]
    pub fn parameter_set(&self) -> UovParameterSet {
        self.params
    }

    /// Whether the key is the compressed cpk rather than the expanded epk.
    #[must_use]
    pub fn is_compressed(&self) -> bool {
        matches!(self.form, PublicKeyForm::Compressed { .. })
    }

    /// UOV.ExpandPK: the expanded form epk of this key (a copy, if it is
    /// already expanded). Verifying many signatures under one cpk is faster
    /// through its epk, which does not rerun ExpandP for each.
    #[must_use]
    pub fn expand(&self) -> Self {
        let form = match &self.form {
            PublicKeyForm::Compressed { seed_pk, p3 } => {
                let (p1, p2) = expand_p(self.params.profile(), seed_pk);
                PublicKeyForm::Expanded {
                    p1,
                    p2,
                    p3: p3.clone(),
                }
            }
            expanded @ PublicKeyForm::Expanded { .. } => expanded.clone(),
        };
        Self {
            params: self.params,
            form,
        }
    }

    /// Serialize to the §3.3 encoding of epk (P1 ‖ P2 ‖ P3) or cpk
    /// (seed_pk ‖ P3).
    #[must_use]
    pub fn to_wire_bytes(&self) -> Vec<u8> {
        let p = self.params.profile();
        let mut out;
        match &self.form {
            PublicKeyForm::Expanded { p1, p2, p3 } => {
                out = Vec::with_capacity(p.epk_bytes());
                for block in [p1, p2, p3] {
                    encode_vectors(p, block, p.m, &mut out);
                }
            }
            PublicKeyForm::Compressed { seed_pk, p3 } => {
                out = Vec::with_capacity(p.cpk_bytes());
                out.extend_from_slice(seed_pk);
                encode_vectors(p, p3, p.m, &mut out);
            }
        }
        out
    }

    /// Parse an epk or a cpk, told apart by length (`None` for any other
    /// length). Every byte string of either length is a valid encoding.
    #[must_use]
    pub fn from_wire_bytes(params: UovParameterSet, bytes: &[u8]) -> Option<Self> {
        let p = params.profile();
        let form = if bytes.len() == p.epk_bytes() {
            let (p1, rest) = bytes.split_at(p.bytes(p.m * triangle(p.v())));
            let (p2, p3) = rest.split_at(p.bytes(p.m * p.v() * p.m));
            PublicKeyForm::Expanded {
                p1: decode_vectors(p, p1, p.m),
                p2: decode_vectors(p, p2, p.m),
                p3: decode_vectors(p, p3, p.m),
            }
        } else if bytes.len() == p.cpk_bytes() {
            let (seed_pk, p3) = bytes.split_at(PK_SEED_BYTES);
            PublicKeyForm::Compressed {
                seed_pk: seed_pk.try_into().expect("PK_SEED_BYTES"),
                p3: decode_vectors(p, p3, p.m),
            }
        } else {
            return None;
        };
        Some(Self { params, form })
    }

    /// Serialize to this crate's self-describing framing: a one-byte
    /// parameter-set tag followed by the wire encoding.
    #[must_use]
    pub fn to_key_blob(&self) -> Vec<u8> {
        let mut out = vec![self.params.id()];
        out.extend_from_slice(&self.to_wire_bytes());
        out
    }

    /// Parse a blob produced by [`Self::to_key_blob`].
    #[must_use]
    pub fn from_key_blob(blob: &[u8]) -> Option<Self> {
        let (&id, rest) = blob.split_first()?;
        Self::from_wire_bytes(UovParameterSet::from_id(id)?, rest)
    }
}

impl UovPrivateKey {
    /// The parameter set this key belongs to.
    #[must_use]
    pub fn parameter_set(&self) -> UovParameterSet {
        self.params
    }

    /// Whether the key is the compact csk = seed_sk rather than the expanded esk.
    #[must_use]
    pub fn is_compact(&self) -> bool {
        self.expanded.is_none()
    }

    /// UOV.ExpandSK: the expanded form esk of this key (a copy, if it is
    /// already expanded). Signing under an esk skips the expansion that a
    /// csk repeats for every signature.
    #[must_use]
    pub fn expand(&self) -> Self {
        let p = self.params.profile();
        let expanded = self
            .expanded
            .clone()
            .unwrap_or_else(|| p.procedures().expand_secret(p, &self.seed_sk));
        Self {
            params: self.params,
            seed_sk: boxed_secret(&self.seed_sk),
            expanded: Some(expanded),
        }
    }

    /// The compact form csk = seed_sk of this key, which esk begins with.
    #[must_use]
    pub fn compact(&self) -> Self {
        Self {
            params: self.params,
            seed_sk: boxed_secret(&self.seed_sk),
            expanded: None,
        }
    }

    /// Serialize to the §3.3 encoding of esk (seed_sk ‖ O ‖ P1 ‖ S) or csk
    /// (seed_sk). The caller owns the returned copy; it is not wiped on drop.
    #[must_use]
    pub fn to_wire_bytes(&self) -> Vec<u8> {
        let p = self.params.profile();
        let len = if self.is_compact() {
            SK_SEED_BYTES
        } else {
            p.esk_bytes()
        };
        let mut out = Vec::with_capacity(len);
        out.extend_from_slice(&self.seed_sk[..]);
        if let Some(key) = &self.expanded {
            encode_vectors(p, &key.o, p.v(), &mut out);
            encode_vectors(p, &key.p1, p.m, &mut out);
            encode_vectors(p, &key.s, p.m, &mut out);
        }
        out
    }

    /// Parse an esk or a csk, told apart by length (`None` for any other
    /// length). esk is UOV.ExpandSK of the seed it begins with, so an esk
    /// is accepted only if it equals the expansion of that seed, compared
    /// in constant time.
    #[must_use]
    pub fn from_wire_bytes(params: UovParameterSet, bytes: &[u8]) -> Option<Self> {
        let p = params.profile();
        if bytes.len() != SK_SEED_BYTES && bytes.len() != p.esk_bytes() {
            return None;
        }
        let compact = Self {
            params,
            seed_sk: boxed_secret(bytes[..SK_SEED_BYTES].try_into().expect("SK_SEED_BYTES")),
            expanded: None,
        };
        if bytes.len() == SK_SEED_BYTES {
            return Some(compact);
        }
        let expanded = compact.expand();
        let mut encoding = expanded.to_wire_bytes();
        let consistent = crate::ct::constant_time_eq_mask(&encoding, bytes) == u8::MAX;
        crate::ct::zeroize_slice(&mut encoding);
        consistent.then_some(expanded)
    }

    /// Serialize to this crate's self-describing framing: a one-byte
    /// parameter-set tag followed by the wire encoding.
    #[must_use]
    pub fn to_key_blob(&self) -> Vec<u8> {
        let mut out = vec![self.params.id()];
        let mut wire = self.to_wire_bytes();
        out.extend_from_slice(&wire);
        crate::ct::zeroize_slice(&mut wire);
        out
    }

    /// Parse a blob produced by [`Self::to_key_blob`].
    #[must_use]
    pub fn from_key_blob(blob: &[u8]) -> Option<Self> {
        let (&id, rest) = blob.split_first()?;
        Self::from_wire_bytes(UovParameterSet::from_id(id)?, rest)
    }
}

impl UovSignature {
    /// The parameter set this signature belongs to.
    #[must_use]
    pub fn parameter_set(&self) -> UovParameterSet {
        self.params
    }

    /// Serialize to the §3.3 encoding s ‖ salt.
    #[must_use]
    pub fn to_wire_bytes(&self) -> Vec<u8> {
        self.bytes.clone()
    }

    /// Parse a signature: `None` unless exactly `params.signature_len()`
    /// bytes, every string of which is a valid encoding.
    #[must_use]
    pub fn from_wire_bytes(params: UovParameterSet, bytes: &[u8]) -> Option<Self> {
        (bytes.len() == params.signature_len()).then(|| Self {
            params,
            bytes: bytes.to_vec(),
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
        Self::from_wire_bytes(UovParameterSet::from_id(id)?, rest)
    }
}

impl Uov {
    /// The KeyGen of `variant` (Figure 3) on the caller's seed_sk, which
    /// determines the whole key pair: every variant derives the same map
    /// from it and stores it in its own forms. Supply 32 uniformly random
    /// secret bytes and manage the lifetime of the caller's copy.
    /// [`Self::keygen`] draws the seed from a cryptographic RNG.
    #[must_use]
    pub fn keygen_from_seed(
        params: UovParameterSet,
        variant: UovVariant,
        seed_sk: &[u8; SK_SEED_BYTES],
    ) -> (UovPublicKey, UovPrivateKey) {
        let p = params.profile();
        let (form, expanded) = p.procedures().keygen(p, variant, seed_sk);
        (
            UovPublicKey { params, form },
            UovPrivateKey {
                params,
                seed_sk: boxed_secret(seed_sk),
                expanded,
            },
        )
    }

    /// KeyGen (Figure 3) with seed_sk drawn from `rng` (line 1).
    #[must_use]
    pub fn keygen<R: Csprng>(
        params: UovParameterSet,
        variant: UovVariant,
        rng: &mut R,
    ) -> (UovPublicKey, UovPrivateKey) {
        let mut seed_sk = [0; SK_SEED_BYTES];
        rng.fill_bytes(&mut seed_sk);
        let keys = Self::keygen_from_seed(params, variant, &seed_sk);
        crate::ct::zeroize_slice(&mut seed_sk);
        keys
    }

    /// UOV.Sign (Figure 2) with the caller's salt in place of line 1's
    /// random draw. Supply a fresh, uniformly random 16-byte salt for the
    /// randomized procedure; [`Self::sign`] obtains it from a cryptographic
    /// RNG. A compact key's expansion inputs are derived for this signature
    /// only, without materializing S (§5.1.3). `None` is the procedure's ⊥:
    /// L was singular for all 256 counter values.
    #[must_use]
    pub fn sign_with_salt(
        private_key: &UovPrivateKey,
        message: &[u8],
        salt: &[u8; SALT_BYTES],
    ) -> Option<UovSignature> {
        let p = private_key.params.profile();
        let bytes = p.procedures().sign(p, private_key, message, salt)?;
        Some(UovSignature {
            params: private_key.params,
            bytes,
        })
    }

    /// UOV.Sign (Figure 2) with the salt drawn from `rng` (line 1).
    #[must_use]
    pub fn sign<R: Csprng>(
        private_key: &UovPrivateKey,
        message: &[u8],
        rng: &mut R,
    ) -> Option<UovSignature> {
        let mut salt = [0; SALT_BYTES];
        rng.fill_bytes(&mut salt);
        Self::sign_with_salt(private_key, message, &salt)
    }

    /// UOV.Verify (Figure 2). Under a compressed key the coefficients P1 and
    /// P2 are computed from seed_pk as verification reaches them, which is
    /// UOV.pkc.Verify without holding the expanded key. A signature from
    /// another parameter set is rejected.
    #[must_use]
    pub fn verify(public_key: &UovPublicKey, message: &[u8], signature: &UovSignature) -> bool {
        let p = public_key.params.profile();
        public_key.params == signature.params
            && p.procedures()
                .verify(p, &public_key.form, message, &signature.bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::{decode_hex, decode_hex_array, vector_fields, Xorshift64Star};
    use crate::{CtrDrbgAes256, Sha256};

    const VARIANTS: [UovVariant; 3] = [UovVariant::Classic, UovVariant::Pkc, UovVariant::PkcSkc];

    #[test]
    fn encoding_does_not_reallocate_an_exactly_sized_secret_buffer() {
        for params in UovParameterSet::ALL {
            let p = params.profile();
            for len in [p.v(), p.m] {
                // Two vectors, including the partially occupied final word
                // of uov-Ip's O and S. Padding must never reach the output.
                let words = vec![u64::MAX; 2 * p.words(len)];
                let bytes = 2 * p.bytes(len);
                let mut out = Vec::with_capacity(bytes);
                encode_vectors(p, &words, len, &mut out);
                assert_eq!(out, vec![u8::MAX; bytes]);
                assert_eq!(out.capacity(), bytes, "{params:?}, {len} elements");
            }
        }
    }

    #[test]
    fn expand_p_reads_and_skips_follow_the_keystream() {
        let buffer = EXPAND_P_BLOCKS * AES_BLOCK_BYTES;
        // (read, skip) pairs: short and unaligned, a read across a refill,
        // a whole buffer, a skip past more than a buffer, and a read after it.
        let steps = [
            (1, 0),
            (45, 3),
            (buffer, 0),
            (100, buffer + 7),
            (33, 1),
            (buffer / 2, 0),
        ];
        let total: usize = steps.iter().map(|(read, skip)| read + skip).sum();
        let seed = [0x5a; PK_SEED_BYTES];
        let mut whole = vec![0; total];
        Ctr::new(Aes128::new(&seed)).apply_keystream(&[0; AES_BLOCK_BYTES], &mut whole);
        let mut stream = ExpandP::new(&seed);
        let mut offset = 0;
        for (read, skip) in steps {
            let mut out = vec![0; read];
            stream.read(&mut out);
            assert_eq!(out, whole[offset..offset + read], "read at {offset}");
            stream.skip(skip);
            offset += read + skip;
        }
    }

    #[test]
    fn sizes_match_table_4() {
        // (parameter set, |epk|, |esk|, |cpk|, |σ|) from Table 4; |csk| = 32.
        let table = [
            (UovParameterSet::UovIp, 321_300, 278_087, 46_591, 135),
            (UovParameterSet::UovIs, 412_160, 348_704, 66_576, 96),
            (UovParameterSet::UovIII, 1_347_912, 1_167_440, 189_232, 209),
            (UovParameterSet::UovV, 3_232_320, 2_801_024, 446_992, 275),
        ];
        for (params, epk, esk, cpk, sig) in table {
            assert_eq!(
                params.public_key_len(UovVariant::Classic),
                epk,
                "{params:?}"
            );
            assert_eq!(params.public_key_len(UovVariant::Pkc), cpk, "{params:?}");
            assert_eq!(params.public_key_len(UovVariant::PkcSkc), cpk, "{params:?}");
            assert_eq!(
                params.private_key_len(UovVariant::Classic),
                esk,
                "{params:?}"
            );
            assert_eq!(params.private_key_len(UovVariant::Pkc), esk, "{params:?}");
            assert_eq!(params.private_key_len(UovVariant::PkcSkc), 32, "{params:?}");
            assert_eq!(params.signature_len(), sig, "{params:?}");
        }
    }

    fn check_field<F: Field>() {
        let q = 1u16 << F::BITS;
        for a in 0..q {
            let a = a as u8;
            assert_eq!(mul::<F>(a, inverse::<F>(a)), u8::from(a != 0), "{a:#x}");
            for b in 0..q {
                let b = b as u8;
                assert_eq!(mul::<F>(a, b), mul::<F>(b, a));
                // (a + b)·x = a·x + b·x, with x the generator 0b10.
                assert_eq!(mul::<F>(a ^ b, 2), xtime::<F>(a) ^ xtime::<F>(b));
            }
        }
    }

    #[test]
    fn field_arithmetic() {
        // FIPS 197 §4.2: {57}·{83} = {c1} in the AES field, which is F_256 here.
        assert_eq!(mul::<Gf256>(0x57, 0x83), 0xc1);
        // x^3·x = x^4 = x + 1 in F_16.
        assert_eq!(mul::<Gf16>(0b1000, 0b0010), 0b0011);
        check_field::<Gf16>();
        check_field::<Gf256>();
    }

    fn check_lanes<F: Field>() {
        let lanes = WORD_BITS / F::BITS;
        let q = 1usize << F::BITS;
        // Words whose lanes, taken together, hold every element.
        let words: Vec<u64> = (0..q.div_ceil(lanes))
            .map(|w| {
                (0..lanes).fold(0, |word, lane| {
                    word | ((((w * lanes + lane) % q) as u64) << (lane * F::BITS))
                })
            })
            .collect();
        let mut spread_words = vec![[0; MAX_FIELD_BITS]; words.len()];
        spread::<F>(&words, &mut spread_words);
        for c in 0..q {
            let c = c as u8;
            let mut direct = vec![0; words.len()];
            let mut spread_product = vec![0; words.len()];
            mul_add::<F>(&mut direct, &words, &scalar::<F>(c));
            mul_add_spread::<F>(&mut spread_product, &spread_words, &scalar::<F>(c));
            assert_eq!(direct, spread_product);
            for i in 0..words.len() * lanes {
                assert_eq!(get::<F>(&direct, i), mul::<F>(get::<F>(&words, i), c));
            }
        }
    }

    #[test]
    fn lanewise_products_match_scalar_products() {
        check_lanes::<Gf16>();
        check_lanes::<Gf256>();
    }

    /// Seeds the systems `check_solve` draws. A random L over F_16 is
    /// singular with probability about 1/15; 3 is the least seed for which
    /// the fifteen L after the first are invertible over both fields.
    const SOLVE_SEED: u64 = 3;

    fn check_solve<F: Field>(m: usize) {
        let width = ((m + 1) * F::BITS).div_ceil(WORD_BITS);
        let mut rng = Xorshift64Star::new(SOLVE_SEED);
        let mut random = || rng.below(1 << F::BITS) as u8;
        let dot = |row: &[u8], y: &[u8]| {
            row.iter()
                .zip(y)
                .fold(0, |sum, (&a, &b)| sum ^ mul::<F>(a, b))
        };
        // Reuse the same dirty scratch after the singular first trial.
        let mut scaled = vec![u64::MAX; width];
        for trial in 0..16 {
            let x: Vec<u8> = (0..m).map(|_| random()).collect();
            let mut equations: Vec<Vec<u8>> =
                (0..m).map(|_| (0..m).map(|_| random()).collect()).collect();
            if trial == 0 {
                // Row 2 = row 0 + row 1: a singular L.
                equations[2] = equations[0]
                    .iter()
                    .zip(&equations[1])
                    .map(|(a, b)| a ^ b)
                    .collect();
            }
            // Each equation is its row of L followed by b_i = (Lx)_i.
            for row in &mut equations {
                let b = dot(row, &x);
                row.push(b);
            }
            let mut rows = vec![0; m * width];
            for (packed, row) in rows.chunks_exact_mut(width).zip(&equations) {
                for (k, &value) in row.iter().enumerate() {
                    set::<F>(packed, k, value);
                }
            }
            let found = solve::<F>(m, &mut rows, &mut scaled);
            assert_eq!(found.is_none(), trial == 0, "trial {trial}");
            if let Some(found) = found {
                let found: Vec<u8> = (0..m).map(|k| get::<F>(&found, k)).collect();
                for row in &equations {
                    assert_eq!(dot(&row[..m], &found), row[m]);
                }
            }
        }
    }

    #[test]
    fn gaussian_elimination_solves_or_refuses() {
        check_solve::<Gf16>(UOV_IS.m);
        check_solve::<Gf256>(UOV_IP.m);
    }

    #[test]
    fn variants_store_one_key_pair() {
        let params = UovParameterSet::UovIp;
        let seed = [0x3c; SK_SEED_BYTES];
        let [(classic_pk, classic_sk), (pkc_pk, pkc_sk), (skc_pk, skc_sk)] =
            VARIANTS.map(|variant| Uov::keygen_from_seed(params, variant, &seed));
        assert!(!classic_pk.is_compressed() && pkc_pk.is_compressed());
        assert!(!pkc_sk.is_compact() && skc_sk.is_compact());
        assert_eq!(pkc_pk, skc_pk);
        assert_eq!(pkc_pk.expand(), classic_pk);
        assert_eq!(classic_sk, pkc_sk);
        assert_eq!(pkc_sk.compact(), skc_sk);
        assert_eq!(skc_sk.expand().to_wire_bytes(), pkc_sk.to_wire_bytes());

        let salt = [0xa5; SALT_BYTES];
        let message = b"one map, three forms";
        let sig = Uov::sign_with_salt(&classic_sk, message, &salt).expect("sign");
        assert_eq!(
            Uov::sign_with_salt(&skc_sk, message, &salt),
            Some(sig.clone())
        );
        for pk in [&classic_pk, &pkc_pk] {
            assert!(Uov::verify(pk, message, &sig));
            assert!(!Uov::verify(pk, b"another message", &sig));
        }
    }

    #[test]
    fn verification_rejects_tampering() {
        let params = UovParameterSet::UovIs;
        let (pk, sk) = Uov::keygen(
            params,
            UovVariant::Classic,
            &mut CtrDrbgAes256::new(&[7; 48]),
        );
        let message = b"tamper";
        let sig = Uov::sign(&sk, message, &mut CtrDrbgAes256::new(&[8; 48])).expect("sign");
        assert!(Uov::verify(&pk, message, &sig));
        let bytes = sig.to_wire_bytes();
        // A bit of s, and a bit of the salt.
        for index in [0, bytes.len() - 1] {
            let mut tampered = bytes.clone();
            tampered[index] ^= 1;
            let tampered = UovSignature::from_wire_bytes(params, &tampered).expect("length");
            assert!(!Uov::verify(&pk, message, &tampered), "byte {index}");
        }
        let foreign =
            UovSignature::from_wire_bytes(UovParameterSet::UovIp, &[0; 135]).expect("Ip length");
        assert!(!Uov::verify(&pk, message, &foreign));
    }

    #[test]
    fn wire_and_blob_round_trips() {
        let params = UovParameterSet::UovIp;
        let (cpk, esk) = Uov::keygen_from_seed(params, UovVariant::Pkc, &[0x11; SK_SEED_BYTES]);
        for pk in [cpk.clone(), cpk.expand()] {
            let bytes = pk.to_wire_bytes();
            assert_eq!(
                UovPublicKey::from_wire_bytes(params, &bytes),
                Some(pk.clone())
            );
            assert_eq!(
                UovPublicKey::from_key_blob(&pk.to_key_blob()),
                Some(pk.clone())
            );
            assert_eq!(UovPublicKey::from_wire_bytes(params, &bytes[1..]), None);
            assert_eq!(
                UovPublicKey::from_wire_bytes(UovParameterSet::UovIs, &bytes),
                None
            );
        }
        for sk in [esk.clone(), esk.compact()] {
            let bytes = sk.to_wire_bytes();
            assert_eq!(
                UovPrivateKey::from_wire_bytes(params, &bytes),
                Some(sk.clone())
            );
            assert_eq!(
                UovPrivateKey::from_key_blob(&sk.to_key_blob()),
                Some(sk.clone())
            );
            assert_eq!(UovPrivateKey::from_wire_bytes(params, &bytes[1..]), None);
        }
        // An esk is accepted only as the expansion of its own seed: alter a
        // byte of O, of P1 and of S in turn.
        let p = params.profile();
        let esk_bytes = esk.to_wire_bytes();
        let o_end = SK_SEED_BYTES + p.bytes(p.v() * p.m);
        for index in [SK_SEED_BYTES, o_end, esk_bytes.len() - 1] {
            let mut altered = esk_bytes.clone();
            altered[index] ^= 0x80;
            assert_eq!(
                UovPrivateKey::from_wire_bytes(params, &altered),
                None,
                "byte {index}"
            );
        }
        let sig = Uov::sign_with_salt(&esk, b"blob", &[0; SALT_BYTES]).expect("sign");
        assert_eq!(
            UovSignature::from_key_blob(&sig.to_key_blob()),
            Some(sig.clone())
        );
        assert_eq!(
            UovSignature::from_wire_bytes(params, &sig.to_wire_bytes()[1..]),
            None
        );
        assert_eq!(UovPublicKey::from_key_blob(&[0]), None);
        assert_eq!(format!("{esk:?}"), "UovPrivateKey(<redacted>)");
    }

    // ---- Reference-implementation known answers ----
    //
    // tests/vectors/uov_r3_kat.txt is produced by running the Round-3
    // reference implementation as an oracle through NIST's KAT harness
    // (scripts/gen_uov_ref_vectors.sh). Each record's seed starts the KAT
    // DRBG, from which key generation draws seed_sk and signing the salt.

    struct KatRecord {
        params: UovParameterSet,
        count: usize,
        fields: std::collections::HashMap<&'static str, &'static str>,
    }

    fn kat_records() -> Vec<KatRecord> {
        let mut records: Vec<KatRecord> = Vec::new();
        let mut params = None;
        for (key, value) in vector_fields(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/vectors/uov_r3_kat.txt"
        ))) {
            match key {
                "set" => {
                    params = UovParameterSet::ALL.into_iter().find(|p| {
                        format!("{p:?}").to_lowercase() == value.replace('-', "").to_lowercase()
                    });
                    assert!(params.is_some(), "unknown set {value}");
                }
                "count" => records.push(KatRecord {
                    params: params.expect("set before count"),
                    count: value.parse().expect("count"),
                    fields: std::collections::HashMap::new(),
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
        let field = |name: &str| decode_hex(record.fields[name]);
        let label = format!("{:?} count {}", record.params, record.count);
        let mut drbg = CtrDrbgAes256::new(&decode_hex_array::<48>(record.fields["seed"]));
        let (cpk, esk) = Uov::keygen(record.params, UovVariant::Pkc, &mut drbg);
        let epk = cpk.expand();
        let csk = esk.compact();
        assert_eq!(csk.to_wire_bytes(), field("csk"), "{label} csk");
        assert_eq!(
            Sha256::digest(&cpk.to_wire_bytes()).to_vec(),
            field("cpk_sha256"),
            "{label} cpk"
        );
        assert_eq!(
            Sha256::digest(&epk.to_wire_bytes()).to_vec(),
            field("epk_sha256"),
            "{label} epk"
        );
        let esk_bytes = esk.to_wire_bytes();
        assert_eq!(
            Sha256::digest(&esk_bytes).to_vec(),
            field("esk_sha256"),
            "{label} esk"
        );
        assert_eq!(
            UovPrivateKey::from_wire_bytes(record.params, &esk_bytes),
            Some(esk.clone())
        );

        let message = field("msg");
        let expected = field("sig");
        let sig = Uov::sign(&esk, &message, &mut drbg).expect("sign");
        assert_eq!(sig.to_wire_bytes(), expected, "{label} signature");
        let salt: [u8; SALT_BYTES] = expected[expected.len() - SALT_BYTES..]
            .try_into()
            .expect("salt");
        assert_eq!(
            Uov::sign_with_salt(&csk, &message, &salt),
            Some(sig.clone()),
            "{label} csk signs alike"
        );
        assert!(Uov::verify(&cpk, &message, &sig), "{label} cpk");
        assert!(Uov::verify(&epk, &message, &sig), "{label} epk");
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

    /// Every record in any build: `cargo test --lib uov -- --ignored`.
    #[test]
    #[ignore = "replays 40 key generations; reference_kat covers them in release builds"]
    fn reference_kat_full() {
        for record in &kat_records() {
            replay(record);
        }
    }
}
