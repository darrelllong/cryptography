//! Kuznyechik (Grasshopper) block cipher — RFC 7801 / GOST R 34.12-2015.
//!
//! 128-bit block, 256-bit key, 10 rounds.
//! All tables and test vectors from RFC 7801.
//!
//! `Grasshopper` is the fast table-driven software path (fused S∘L tables,
//! secret-indexed; not constant-time). `GrasshopperCt` is separate and keeps
//! the same round structure, but removes secret-indexed tables by using a
//! packed ANF bitset form for the S-box and direct arithmetic for the linear
//! transform; it is the constant-time path.

/// Block size in bytes: Kuznyechik is a 128-bit block cipher (RFC 7801 §2).
const BLOCK_BYTES: usize = 16;

/// Key size in bytes: 256 bits (RFC 7801 §2).
const KEY_BYTES: usize = 32;

/// Round keys, `K₁..K₁₀` (RFC 7801 §4.4).
const ROUND_KEYS: usize = 10;

/// The key schedule runs 32 Feistel steps, emitting a pair of round keys
/// every eighth step (RFC 7801 §4.4): `K₁, K₂` are the key itself, and each
/// of the four groups yields the next two.
const SCHEDULE_GROUPS: usize = 4;
const STEPS_PER_GROUP: usize = 8;

// ── GF(2⁸) with primitive polynomial p(x) = x⁸ + x⁷ + x⁶ + x + 1 ──────────
//
// Reduction: x⁸ ≡ x⁷ + x⁶ + x + 1  ⟹  modulus byte 0xC3.

/// x^7 + x^6 + x + 1, the polynomial less its leading term.
const GF_REDUCTION: u8 = 0xC3;

/// The product for the tables built at compile time: it stops once `b` has
/// no bits left, which keeps their construction within the const-evaluation
/// budget. Products taken at run time use [`gf_mul`].
const fn gf_mul_const(mut a: u8, mut b: u8) -> u8 {
    let mut r = 0u8;
    while b != 0 {
        if b & 1 != 0 {
            r ^= a;
        }
        a = crate::ct::gf2_mul_x(a, u8::BITS, GF_REDUCTION);
        b >>= 1;
    }
    r
}

#[inline]
fn gf_mul(a: u8, b: u8) -> u8 {
    crate::ct::gf2_mul(a, b, u8::BITS, GF_REDUCTION)
}

// ── S-box and inverse (RFC 7801 §4.1) ────────────────────────────────────────
//
// Pi  : forward substitution (256-entry bijection over GF(2⁸))
// Pi' : inverse substitution

const PI: [u8; 256] = [
    252, 238, 221, 17, 207, 110, 49, 22, 251, 196, 250, 218, 35, 197, 4, 77, 233, 119, 240, 219,
    147, 46, 153, 186, 23, 54, 241, 187, 20, 205, 95, 193, 249, 24, 101, 90, 226, 92, 239, 33, 129,
    28, 60, 66, 139, 1, 142, 79, 5, 132, 2, 174, 227, 106, 143, 160, 6, 11, 237, 152, 127, 212,
    211, 31, 235, 52, 44, 81, 234, 200, 72, 171, 242, 42, 104, 162, 253, 58, 206, 204, 181, 112,
    14, 86, 8, 12, 118, 18, 191, 114, 19, 71, 156, 183, 93, 135, 21, 161, 150, 41, 16, 123, 154,
    199, 243, 145, 120, 111, 157, 158, 178, 177, 50, 117, 25, 61, 255, 53, 138, 126, 109, 84, 198,
    128, 195, 189, 13, 87, 223, 245, 36, 169, 62, 168, 67, 201, 215, 121, 214, 246, 124, 34, 185,
    3, 224, 15, 236, 222, 122, 148, 176, 188, 220, 232, 40, 80, 78, 51, 10, 74, 167, 151, 96, 115,
    30, 0, 98, 68, 26, 184, 56, 130, 100, 159, 38, 65, 173, 69, 70, 146, 39, 94, 85, 47, 140, 163,
    165, 125, 105, 213, 149, 59, 7, 88, 179, 64, 134, 172, 29, 247, 48, 55, 107, 228, 136, 217,
    231, 137, 225, 27, 131, 73, 76, 63, 248, 254, 141, 83, 170, 144, 202, 216, 133, 97, 32, 113,
    103, 164, 45, 43, 9, 91, 203, 155, 37, 208, 190, 229, 108, 82, 89, 166, 116, 210, 230, 244,
    180, 192, 209, 102, 175, 194, 57, 75, 99, 182,
];

const PI_INV: [u8; 256] = [
    165, 45, 50, 143, 14, 48, 56, 192, 84, 230, 158, 57, 85, 126, 82, 145, 100, 3, 87, 90, 28, 96,
    7, 24, 33, 114, 168, 209, 41, 198, 164, 63, 224, 39, 141, 12, 130, 234, 174, 180, 154, 99, 73,
    229, 66, 228, 21, 183, 200, 6, 112, 157, 65, 117, 25, 201, 170, 252, 77, 191, 42, 115, 132,
    213, 195, 175, 43, 134, 167, 177, 178, 91, 70, 211, 159, 253, 212, 15, 156, 47, 155, 67, 239,
    217, 121, 182, 83, 127, 193, 240, 35, 231, 37, 94, 181, 30, 162, 223, 166, 254, 172, 34, 249,
    226, 74, 188, 53, 202, 238, 120, 5, 107, 81, 225, 89, 163, 242, 113, 86, 17, 106, 137, 148,
    101, 140, 187, 119, 60, 123, 40, 171, 210, 49, 222, 196, 95, 204, 207, 118, 44, 184, 216, 46,
    54, 219, 105, 179, 20, 149, 190, 98, 161, 59, 22, 102, 233, 92, 108, 109, 173, 55, 97, 75, 185,
    227, 186, 241, 160, 133, 131, 218, 71, 197, 176, 51, 250, 150, 111, 110, 194, 246, 80, 255, 93,
    169, 142, 23, 27, 151, 125, 236, 88, 247, 31, 251, 124, 9, 13, 122, 103, 69, 135, 220, 232, 79,
    29, 78, 4, 235, 248, 243, 62, 61, 189, 138, 136, 221, 205, 11, 19, 152, 2, 147, 128, 144, 208,
    36, 52, 203, 237, 244, 206, 153, 16, 68, 64, 146, 58, 1, 38, 18, 26, 72, 104, 245, 129, 139,
    199, 214, 32, 10, 8, 0, 76, 215, 116,
];

/// Packed ANF coefficients for the Grasshopper S-box (forward or inverse).
///
/// Two `u128`s per output bit — 256 monomials for 8 input variables.
/// `GrasshopperCt` evaluates with parity instead of indexing the 256-byte table.
const fn build_pi_anf(table: &[u8; 256]) -> [[u128; 2]; 8] {
    crate::ct::build_byte_sbox_anf(table)
}

const PI_ANF: [[u128; 2]; 8] = build_pi_anf(&PI);
const PI_INV_ANF: [[u128; 2]; 8] = build_pi_anf(&PI_INV);

// ── Linear transformation l (RFC 7801 §4.2) and R, L (§4.3) ───────────────────
//
// l(a₁₅,...,a₀) = 148·a₁₅ ⊕ 32·a₁₄ ⊕ 133·a₁₃ ⊕ 16·a₁₂ ⊕ 194·a₁₁ ⊕ 192·a₁₀
//               ⊕   1·a₉  ⊕ 251·a₈  ⊕   1·a₇  ⊕ 192·a₆  ⊕ 194·a₅  ⊕  16·a₄
//               ⊕ 133·a₃  ⊕  32·a₂  ⊕ 148·a₁  ⊕   1·a₀
//
// In our byte array, block[0] = a₁₅ and block[15] = a₀.
//
// R(block) = [l(block), block[0], …, block[14]]   ← push l to front, drop last
// L = R¹⁶
//
// `Grasshopper` keeps these tables for throughput. `GrasshopperCt` computes the
// products directly instead so the linear layer does not depend on secret-
// indexed byte lookups.

const L_COEFF: [u8; BLOCK_BYTES] = [
    148, 32, 133, 16, 194, 192, 1, 251, 1, 192, 194, 16, 133, 32, 148, 1,
];

const fn build_l_tables() -> [[u8; 256]; BLOCK_BYTES] {
    let mut t = [[0u8; 256]; 16];
    let mut i = 0usize;
    while i < 16 {
        let mut v = 0u8;
        loop {
            t[i][v as usize] = gf_mul_const(L_COEFF[i], v);
            if v == u8::MAX {
                break;
            }
            v = v.wrapping_add(1);
        }
        i += 1;
    }
    t
}

static L_TABLES: [[u8; 256]; BLOCK_BYTES] = build_l_tables();

// ── Fused S∘L lookup tables (fast path only) ─────────────────────────────────
//
// A full "S then L" round is L applied to the substituted bytes, and L is
// GF(2⁸)-linear, so the round collapses to
//
//     round(state) = XOR_i  T[i][ state[i] ]
//
// where each T[i] is a 256-entry table of 128-bit column contributions that
// already folds the S-box into the linear layer. This replaces the 16×16 = 256
// dependent byte lookups of `apply_l` (16 R-steps × 16 GF lookups) with 16 u128
// lookups per round.
//
//   LS_ENC[i][x] = L(eᵢ · Pi[x])         (forward: S then L)
//   LS_DEC[i][x] = L⁻¹(eᵢ · Pi'[x])      (inverse: S⁻¹ then L⁻¹)
//
// Both tables are key-independent and built at compile time from the fixed
// S-box and L matrix (same `const fn` machinery as `L_TABLES`), so no
// runtime/lazy init is required.
//
// Side-channel posture of the fast path: every lookup is indexed by a secret
// state byte. The entries are 16 bytes, so a 64-byte cache line holds four of
// them and a cache-line-granular observer learns the top six bits of each
// index (for the 1-byte entries of `L_TABLES`, 64 per line, it is the top
// two). The working set is 16 × 256 × 16 B = 64 KiB per direction, 128 KiB
// for encryption and decryption together, which exceeds a typical L1 data
// cache. `Grasshopper` is therefore variable-time in both time and memory
// access pattern; `GrasshopperCt` is the constant-time path.

/// Const l-function, used only while building the fused tables at compile time.
const fn l_func_const(block: &[u8; BLOCK_BYTES]) -> u8 {
    let mut r = 0u8;
    let mut i = 0;
    while i < 16 {
        r ^= gf_mul_const(L_COEFF[i], block[i]);
        i += 1;
    }
    r
}

/// Const L = R¹⁶ (compile-time only).
const fn apply_l_const(mut block: [u8; BLOCK_BYTES]) -> [u8; BLOCK_BYTES] {
    let mut n = 0;
    while n < 16 {
        let lc = l_func_const(&block);
        let mut i = 15;
        while i > 0 {
            block[i] = block[i - 1];
            i -= 1;
        }
        block[0] = lc;
        n += 1;
    }
    block
}

/// Const L⁻¹ = (R⁻¹)¹⁶ (compile-time only).
const fn apply_l_inv_const(mut block: [u8; BLOCK_BYTES]) -> [u8; BLOCK_BYTES] {
    let mut n = 0;
    while n < 16 {
        let mut sum = 0u8;
        let mut i = 0;
        while i < 15 {
            sum ^= gf_mul_const(L_COEFF[i], block[i + 1]);
            i += 1;
        }
        let new_last = block[0] ^ sum;
        let mut j = 0;
        while j < 15 {
            block[j] = block[j + 1];
            j += 1;
        }
        block[BLOCK_BYTES - 1] = new_last;
        n += 1;
    }
    block
}

/// Build a fused S∘L table at compile time.
///
/// `inv = false` builds the forward (S then L) table, `inv = true` the inverse
/// (S⁻¹ then L⁻¹) table. Column `i` is `(L or L⁻¹)(eᵢ)` where `eᵢ` is the unit
/// vector with value 1 at position `i`; by GF(2⁸)-linearity the contribution of
/// input byte value `v` at position `i` is `v · col[i]` componentwise.
const fn build_fused_tables(inv: bool) -> [[u128; 256]; BLOCK_BYTES] {
    let mut col = [[0u8; 16]; 16];
    let mut i = 0;
    while i < 16 {
        let mut e = [0u8; 16];
        e[i] = 1;
        col[i] = if inv {
            apply_l_inv_const(e)
        } else {
            apply_l_const(e)
        };
        i += 1;
    }

    let mut t = [[0u128; 256]; 16];
    let mut idx = 0;
    while idx < 16 {
        let mut x = 0u16;
        while x < 256 {
            let s = if inv {
                PI_INV[x as usize]
            } else {
                PI[x as usize]
            };
            let mut bytes = [0u8; 16];
            let mut j = 0;
            while j < 16 {
                bytes[j] = gf_mul_const(s, col[idx][j]);
                j += 1;
            }
            t[idx][x as usize] = u128::from_be_bytes(bytes);
            x += 1;
        }
        idx += 1;
    }
    t
}

/// Forward fused table: `LS_ENC[i][x] = L(eᵢ · Pi[x])`.
static LS_ENC: [[u128; 256]; BLOCK_BYTES] = build_fused_tables(false);
/// Inverse fused table: `LS_DEC[i][x] = L⁻¹(eᵢ · Pi'[x])`.
static LS_DEC: [[u128; 256]; BLOCK_BYTES] = build_fused_tables(true);

/// One fused round: `XOR_i table[i][state[i]]`, packed big-endian into a u128.
#[inline]
fn fused_round(table: &[[u128; 256]; BLOCK_BYTES], state: &[u8; BLOCK_BYTES]) -> u128 {
    let mut acc = 0u128;
    for (i, &b) in state.iter().enumerate() {
        acc ^= table[i][b as usize];
    }
    acc
}

// ── Core transforms ───────────────────────────────────────────────────────────

#[inline]
fn xor_block(a: &mut [u8; BLOCK_BYTES], b: &[u8; BLOCK_BYTES]) {
    for (x, y) in a.iter_mut().zip(b.iter()) {
        *x ^= y;
    }
}

#[inline]
fn apply_s(block: &mut [u8; BLOCK_BYTES]) {
    for b in block.iter_mut() {
        *b = PI[*b as usize];
    }
}

#[inline]
fn apply_s_inv(block: &mut [u8; BLOCK_BYTES]) {
    for b in block.iter_mut() {
        *b = PI_INV[*b as usize];
    }
}

/// l-function: linear combination of 16 bytes over GF(2⁸).
#[inline]
fn l_func(block: &[u8; BLOCK_BYTES]) -> u8 {
    let mut r = 0u8;
    for i in 0..BLOCK_BYTES {
        r ^= L_TABLES[i][block[i] as usize];
    }
    r
}

/// R step: push l(block) to front, shift right, drop last byte.
#[inline]
fn r_step(block: &mut [u8; BLOCK_BYTES]) {
    let lc = l_func(block);
    block.copy_within(0..BLOCK_BYTES - 1, 1); // block[1..=15] ← old block[0..=14]
    block[0] = lc;
}

/// R⁻¹ step: shift left, recover and append the missing last byte.
///
/// Since l-coefficient for the last input byte (a₀) is 1, the missing byte
/// equals block[0] XOR l(block[1..16] ∥ 0), with no modular inversion needed.
#[inline]
fn r_inv_step(block: &mut [u8; BLOCK_BYTES]) {
    // sum = L_COEFF[0..15] · block[1..16]
    let sum: u8 = (0..BLOCK_BYTES - 1).fold(0u8, |acc, i| acc ^ L_TABLES[i][block[i + 1] as usize]);
    let new_last = block[0] ^ sum;
    block.copy_within(1..BLOCK_BYTES, 0); // block[0..=14] ← old block[1..=15]
    block[BLOCK_BYTES - 1] = new_last;
}

/// L = R¹⁶.
fn apply_l(block: &mut [u8; BLOCK_BYTES]) {
    for _ in 0..BLOCK_BYTES {
        r_step(block);
    }
}

/// L⁻¹ = (R⁻¹)¹⁶.
fn apply_l_inv(block: &mut [u8; BLOCK_BYTES]) {
    for _ in 0..BLOCK_BYTES {
        r_inv_step(block);
    }
}

#[inline]
fn pi_eval(coeffs: &[[u128; 2]; 8], input: u8) -> u8 {
    crate::ct::eval_byte_sbox(coeffs, input)
}

#[inline]
fn apply_s_ct(block: &mut [u8; BLOCK_BYTES]) {
    // Same S layer as `apply_s()`, but each byte is evaluated through the
    // packed ANF representation instead of indexing the 256-byte table.
    for b in block.iter_mut() {
        *b = pi_eval(&PI_ANF, *b);
    }
}

#[inline]
fn apply_s_inv_ct(block: &mut [u8; BLOCK_BYTES]) {
    // Inverse S layer using the packed ANF form of `PI_INV`.
    for b in block.iter_mut() {
        *b = pi_eval(&PI_INV_ANF, *b);
    }
}

#[inline]
fn l_func_ct(block: &[u8; BLOCK_BYTES]) -> u8 {
    // Same linear map as `l_func()`. The Ct path computes the field products
    // directly instead of indexing `L_TABLES` with secret bytes.
    let mut r = 0u8;
    for i in 0..BLOCK_BYTES {
        r ^= gf_mul(L_COEFF[i], block[i]);
    }
    r
}

#[inline]
fn r_step_ct(block: &mut [u8; BLOCK_BYTES]) {
    let lc = l_func_ct(block);
    block.copy_within(0..BLOCK_BYTES - 1, 1);
    block[0] = lc;
}

#[inline]
fn r_inv_step_ct(block: &mut [u8; BLOCK_BYTES]) {
    let sum: u8 = (0..BLOCK_BYTES - 1).fold(0u8, |acc, i| acc ^ gf_mul(L_COEFF[i], block[i + 1]));
    let new_last = block[0] ^ sum;
    block.copy_within(1..BLOCK_BYTES, 0);
    block[BLOCK_BYTES - 1] = new_last;
}

fn apply_l_ct(block: &mut [u8; BLOCK_BYTES]) {
    for _ in 0..BLOCK_BYTES {
        r_step_ct(block);
    }
}

fn apply_l_inv_ct(block: &mut [u8; BLOCK_BYTES]) {
    for _ in 0..BLOCK_BYTES {
        r_inv_step_ct(block);
    }
}

// ── Key schedule (RFC 7801 §4.4) ──────────────────────────────────────────────
//
// Round constants C_i = L(Vec₁₂₈(i)), i = 1..32.
// Vec₁₂₈(i): 128-bit big-endian representation of i (stored as [u8; BLOCK_BYTES]).
// For i ≤ 255 this is [0, …, 0, i] with i in byte[15].
//
// Feistel step F[C](a₁, a₀) = (L(S(a₁ ⊕ C)) ⊕ a₀, a₁).
//
// Key K = k₁ ∥ k₀  (two 128-bit halves).
// K₁ = k₁, K₂ = k₀; round keys K₃–K₁₀ derived by 4 groups of 8 F steps
// using constants C₁–C₃₂.

fn round_const(i: u8) -> [u8; BLOCK_BYTES] {
    let mut v = [0u8; 16];
    v[15] = i;
    apply_l(&mut v);
    v
}

fn round_const_ct(i: u8) -> [u8; BLOCK_BYTES] {
    let mut v = [0u8; 16];
    v[15] = i;
    apply_l_ct(&mut v);
    v
}

fn f_step(a1: &mut [u8; BLOCK_BYTES], a0: &mut [u8; BLOCK_BYTES], c: &[u8; BLOCK_BYTES]) {
    let mut tmp = *a1;
    xor_block(&mut tmp, c); // X[C]
    apply_s(&mut tmp); // S
    apply_l(&mut tmp); // L
    xor_block(&mut tmp, a0); // XOR a₀
    *a0 = *a1; // old a₁ becomes new a₀
    *a1 = tmp; // new a₁

    // `tmp` still holds a copy of the new key-schedule half.
    crate::ct::zeroize_slice(tmp.as_mut_slice());
}

fn f_step_ct(a1: &mut [u8; BLOCK_BYTES], a0: &mut [u8; BLOCK_BYTES], c: &[u8; BLOCK_BYTES]) {
    let mut tmp = *a1;
    xor_block(&mut tmp, c);
    apply_s_ct(&mut tmp);
    apply_l_ct(&mut tmp);
    xor_block(&mut tmp, a0);
    *a0 = *a1;
    *a1 = tmp;
    crate::ct::zeroize_slice(tmp.as_mut_slice());
}

/// Expand the key into the ten round keys, written directly into `rk` (the
/// caller's struct field).
fn key_schedule(key: &[u8; KEY_BYTES], rk: &mut [[u8; BLOCK_BYTES]; ROUND_KEYS]) {
    rk[0].copy_from_slice(&key[..BLOCK_BYTES]); // K₁
    rk[1].copy_from_slice(&key[BLOCK_BYTES..]); // K₂

    let mut a1 = rk[0];
    let mut a0 = rk[1];

    for group in 0usize..SCHEDULE_GROUPS {
        for step in 0usize..STEPS_PER_GROUP {
            let ci = u8::try_from(group * STEPS_PER_GROUP + step + 1)
                .expect("round constant index fits in u8"); // 1..=32
            let c = round_const(ci);
            f_step(&mut a1, &mut a0, &c);
        }
        rk[2 + group * 2] = a1; // K₃, K₅, K₇, K₉
        rk[3 + group * 2] = a0; // K₄, K₆, K₈, K₁₀
    }

    // The Feistel pair ends as copies of K₉ and K₁₀.
    crate::ct::zeroize_slice(a1.as_mut_slice());
    crate::ct::zeroize_slice(a0.as_mut_slice());
}

/// [`key_schedule`] with the constant-time S and L layers.
fn key_schedule_ct(key: &[u8; KEY_BYTES], rk: &mut [[u8; BLOCK_BYTES]; ROUND_KEYS]) {
    rk[0].copy_from_slice(&key[..BLOCK_BYTES]);
    rk[1].copy_from_slice(&key[BLOCK_BYTES..]);

    let mut a1 = rk[0];
    let mut a0 = rk[1];

    for group in 0usize..SCHEDULE_GROUPS {
        for step in 0usize..STEPS_PER_GROUP {
            let ci = u8::try_from(group * STEPS_PER_GROUP + step + 1)
                .expect("round constant index fits in u8");
            let c = round_const_ct(ci);
            f_step_ct(&mut a1, &mut a0, &c);
        }
        rk[2 + group * 2] = a1;
        rk[3 + group * 2] = a0;
    }

    crate::ct::zeroize_slice(a1.as_mut_slice());
    crate::ct::zeroize_slice(a0.as_mut_slice());
}

// ── Public interface ──────────────────────────────────────────────────────────

/// Kuznyechik (Grasshopper) block cipher — RFC 7801 / GOST R 34.12-2015,
/// fast software path.
///
/// 128-bit block, 256-bit key.  Pure Rust, no unsafe, no heap allocation.
/// The rounds run through the fused S∘L tables, indexed by secret state
/// bytes: not constant-time (see the table comments); [`GrasshopperCt`] is
/// the constant-time path.
pub struct Grasshopper {
    rk: [[u8; BLOCK_BYTES]; ROUND_KEYS],
    /// `dk[i] = L⁻¹(rk[i])` for i = 1..=8, used by the fully-fused decryption
    /// path (index 0 is unused). Derived key material — zeroized on drop.
    dk: [[u8; BLOCK_BYTES]; 9],
}

impl Grasshopper {
    /// Construct from a 32-byte (256-bit) key. The round keys and their
    /// L⁻¹-transformed copies are written directly into the new instance's
    /// fields.
    #[must_use]
    pub fn new(key: &[u8; KEY_BYTES]) -> Self {
        let mut cipher = Grasshopper {
            rk: [[0u8; 16]; 10],
            dk: [[0u8; 16]; 9],
        };
        key_schedule(key, &mut cipher.rk);
        // L⁻¹-transformed round keys for the restructured decryption that
        // uses the fused inverse table (see `decrypt_block`).
        for i in 1..9 {
            cipher.dk[i] = cipher.rk[i];
            apply_l_inv(&mut cipher.dk[i]);
        }
        cipher
    }

    /// Construct from a 32-byte key and wipe the provided key buffer.
    pub fn new_wiping(key: &mut [u8; KEY_BYTES]) -> Self {
        let out = Self::new(key);
        crate::ct::zeroize_slice(key.as_mut_slice());
        out
    }

    /// Encrypt a 128-bit block (ECB mode).
    #[must_use]
    pub fn encrypt_block(&self, block: &[u8; BLOCK_BYTES]) -> [u8; BLOCK_BYTES] {
        let mut s = *block;
        for round_key in &self.rk[..9] {
            xor_block(&mut s, round_key);
            // Fused S then L: one round in 16 u128 lookups instead of 256.
            s = fused_round(&LS_ENC, &s).to_be_bytes();
        }
        xor_block(&mut s, &self.rk[9]);
        s
    }

    /// Decrypt a 128-bit block (ECB mode).
    ///
    /// The naïve inverse round is `S⁻¹(L⁻¹(·))`, whose outer S⁻¹ cannot be folded
    /// into an XOR of input-indexed tables. The standard fix restructures the
    /// round to `L⁻¹(S⁻¹(·))` — which *is* fusable as `LS_DEC` — by carrying the
    /// state through L⁻¹ and pre-transforming the round keys (`dk = L⁻¹(rk)`):
    ///
    ///   v₀ = L⁻¹(c ⊕ K₁₀)                       [= LS_DEC(S(c ⊕ K₁₀))]
    ///   vₖ = LS_DEC(vₖ₋₁) ⊕ L⁻¹(rk)            for the 8 inner rounds
    ///   pt = S⁻¹(v₈) ⊕ K₁
    #[must_use]
    pub fn decrypt_block(&self, block: &[u8; BLOCK_BYTES]) -> [u8; BLOCK_BYTES] {
        let mut s = *block;
        xor_block(&mut s, &self.rk[9]);
        // v₀ = L⁻¹(c ⊕ K₁₀). Since LS_DEC folds in S⁻¹, feed it S(c ⊕ K₁₀) so the
        // S⁻¹ cancels, leaving a pure L⁻¹ via the fused table.
        apply_s(&mut s);
        s = fused_round(&LS_DEC, &s).to_be_bytes();
        for i in (1..9).rev() {
            let acc = fused_round(&LS_DEC, &s) ^ u128::from_be_bytes(self.dk[i]);
            s = acc.to_be_bytes();
        }
        apply_s_inv(&mut s);
        xor_block(&mut s, &self.rk[0]);
        s
    }
}

/// A software-only constant-time Grasshopper path.
///
/// `GrasshopperCt` keeps the standard round/key schedule structure, but avoids
/// the fast path's table-driven S and L layers: the S-box uses the packed ANF
/// bitset form above and the linear layer uses direct GF(2^8) arithmetic.
pub struct GrasshopperCt {
    rk: [[u8; BLOCK_BYTES]; ROUND_KEYS],
}

impl GrasshopperCt {
    /// Construct from a 32-byte (256-bit) key. The round keys are written
    /// directly into the new instance.
    #[must_use]
    pub fn new(key: &[u8; KEY_BYTES]) -> Self {
        let mut cipher = GrasshopperCt {
            rk: [[0u8; 16]; 10],
        };
        key_schedule_ct(key, &mut cipher.rk);
        cipher
    }

    /// Construct from a 32-byte key and wipe the provided key buffer.
    pub fn new_wiping(key: &mut [u8; KEY_BYTES]) -> Self {
        let out = Self::new(key);
        crate::ct::zeroize_slice(key.as_mut_slice());
        out
    }

    /// Encrypt a 128-bit block (ECB mode).
    #[must_use]
    pub fn encrypt_block(&self, block: &[u8; BLOCK_BYTES]) -> [u8; BLOCK_BYTES] {
        let mut s = *block;
        for round_key in &self.rk[..9] {
            xor_block(&mut s, round_key);
            apply_s_ct(&mut s);
            apply_l_ct(&mut s);
        }
        xor_block(&mut s, &self.rk[9]);
        s
    }

    /// Decrypt a 128-bit block (ECB mode).
    #[must_use]
    pub fn decrypt_block(&self, block: &[u8; BLOCK_BYTES]) -> [u8; BLOCK_BYTES] {
        let mut s = *block;
        xor_block(&mut s, &self.rk[9]);
        for i in (0..9).rev() {
            apply_l_inv_ct(&mut s);
            apply_s_inv_ct(&mut s);
            xor_block(&mut s, &self.rk[i]);
        }
        s
    }
}

impl crate::BlockCipher for Grasshopper {
    const BLOCK_LEN: usize = 16;
    fn encrypt(&self, block: &mut [u8]) {
        let arr: &[u8; BLOCK_BYTES] = (&*block).try_into().expect("wrong block length");
        block.copy_from_slice(&self.encrypt_block(arr));
    }
    fn decrypt(&self, block: &mut [u8]) {
        let arr: &[u8; BLOCK_BYTES] = (&*block).try_into().expect("wrong block length");
        block.copy_from_slice(&self.decrypt_block(arr));
    }
}

impl crate::BlockCipher for GrasshopperCt {
    const BLOCK_LEN: usize = 16;
    fn encrypt(&self, block: &mut [u8]) {
        let arr: &[u8; BLOCK_BYTES] = (&*block).try_into().expect("wrong block length");
        block.copy_from_slice(&self.encrypt_block(arr));
    }
    fn decrypt(&self, block: &mut [u8]) {
        let arr: &[u8; BLOCK_BYTES] = (&*block).try_into().expect("wrong block length");
        block.copy_from_slice(&self.decrypt_block(arr));
    }
}

impl Drop for Grasshopper {
    fn drop(&mut self) {
        // Grasshopper keeps all 10 round keys in memory for repeated use.
        for rk in &mut self.rk {
            crate::ct::zeroize_slice(rk.as_mut_slice());
        }
        // The L⁻¹-transformed decryption round keys are derived key material too.
        for dk in &mut self.dk {
            crate::ct::zeroize_slice(dk.as_mut_slice());
        }
    }
}

impl Drop for GrasshopperCt {
    fn drop(&mut self) {
        for rk in &mut self.rk {
            crate::ct::zeroize_slice(rk.as_mut_slice());
        }
    }
}

// ── Tests (all vectors from RFC 7801) ────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::decode_hex_array;

    /// Deterministic xorshift64 PRNG — no external rng dependency.
    struct XorShift64(u64);

    impl XorShift64 {
        fn next_u64(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }

        fn fill(&mut self, buf: &mut [u8]) {
            for chunk in buf.chunks_mut(8) {
                let bytes = self.next_u64().to_le_bytes();
                for (b, &r) in chunk.iter_mut().zip(bytes.iter()) {
                    *b = r;
                }
            }
        }
    }

    // ── Fused-table equivalence to the reference S/L composition ──────────────

    #[test]
    fn fused_round_matches_composition() {
        // Forward fused round must equal apply_l(apply_s(x)); inverse fused round
        // must equal apply_l_inv(apply_s_inv(x)) for a broad spread of inputs.
        let mut rng = XorShift64(0x0123_4567_89ab_cdef);
        for _ in 0..4000 {
            let mut x = [0u8; 16];
            rng.fill(&mut x);

            let mut fwd = x;
            apply_s(&mut fwd);
            apply_l(&mut fwd);
            assert_eq!(
                fused_round(&LS_ENC, &x).to_be_bytes(),
                fwd,
                "forward S then L"
            );

            let mut inv = x;
            apply_s_inv(&mut inv);
            apply_l_inv(&mut inv);
            assert_eq!(
                fused_round(&LS_DEC, &x).to_be_bytes(),
                inv,
                "inverse S_inv then L_inv"
            );
        }
        // Also pin the boundary byte values explicitly.
        for &v in &[0u8, 1, 2, 0x7f, 0x80, 0xfe, 0xff] {
            let x = [v; 16];
            let mut fwd = x;
            apply_s(&mut fwd);
            apply_l(&mut fwd);
            assert_eq!(
                fused_round(&LS_ENC, &x).to_be_bytes(),
                fwd,
                "forward const {v}"
            );
        }
    }

    // ── Differential round-trip over thousands of random keys/blocks ──────────

    #[test]
    fn differential_roundtrip_random() {
        let mut rng = XorShift64(0xdead_beef_cafe_f00d);
        for n in 0..5000u32 {
            let mut key = [0u8; 32];
            let mut pt = [0u8; 16];
            rng.fill(&mut key);
            rng.fill(&mut pt);

            let fast = Grasshopper::new(&key);
            let ct = fast.encrypt_block(&pt);
            assert_eq!(fast.decrypt_block(&ct), pt, "fast round-trip @{n}");

            // Cross-check the fast path against the constant-time path on a subset
            // (the Ct path is deliberately slow, so sample rather than run all).
            if n % 25 == 0 {
                let slow = GrasshopperCt::new(&key);
                assert_eq!(slow.encrypt_block(&pt), ct, "fast vs ct encrypt @{n}");
                assert_eq!(slow.decrypt_block(&ct), pt, "ct decrypt @{n}");
            }
        }
    }

    #[test]
    fn ct_sboxes_match_tables() {
        for x in 0u16..=255 {
            let b = u8::try_from(x).expect("table index fits in u8");
            assert_eq!(pi_eval(&PI_ANF, b), PI[x as usize], "pi {x:02x}");
            assert_eq!(
                pi_eval(&PI_INV_ANF, b),
                PI_INV[x as usize],
                "pi_inv {x:02x}"
            );
        }
    }

    // ── S-transform (RFC 7801 §5.1) ───────────────────────────────────────────

    #[test]
    fn s_vectors() {
        let cases = [
            (
                "ffeeddccbbaa99881122334455667700",
                "b66cd8887d38e8d77765aeea0c9a7efc",
            ),
            (
                "b66cd8887d38e8d77765aeea0c9a7efc",
                "559d8dd7bd06cbfe7e7b262523280d39",
            ),
            (
                "559d8dd7bd06cbfe7e7b262523280d39",
                "0c3322fed531e4630d80ef5c5a81c50b",
            ),
            (
                "0c3322fed531e4630d80ef5c5a81c50b",
                "23ae65633f842d29c5df529c13f5acda",
            ),
        ];
        for (inp, exp) in cases {
            let mut b = decode_hex_array::<16>(inp);
            apply_s(&mut b);
            assert_eq!(b, decode_hex_array::<16>(exp), "S({inp})");
        }
    }

    // ── R-transform (RFC 7801 §5.2) ───────────────────────────────────────────

    #[test]
    fn r_vectors() {
        let cases = [
            (
                "00000000000000000000000000000100",
                "94000000000000000000000000000001",
            ),
            (
                "94000000000000000000000000000001",
                "a5940000000000000000000000000000",
            ),
            (
                "a5940000000000000000000000000000",
                "64a59400000000000000000000000000",
            ),
            (
                "64a59400000000000000000000000000",
                "0d64a594000000000000000000000000",
            ),
        ];
        for (inp, exp) in cases {
            let mut b = decode_hex_array::<16>(inp);
            r_step(&mut b);
            assert_eq!(b, decode_hex_array::<16>(exp), "R({inp})");
        }
    }

    // ── L-transform (RFC 7801 §5.3) ───────────────────────────────────────────

    #[test]
    fn l_vectors() {
        let cases = [
            (
                "64a59400000000000000000000000000",
                "d456584dd0e3e84cc3166e4b7fa2890d",
            ),
            (
                "d456584dd0e3e84cc3166e4b7fa2890d",
                "79d26221b87b584cd42fbc4ffea5de9a",
            ),
            (
                "79d26221b87b584cd42fbc4ffea5de9a",
                "0e93691a0cfc60408b7b68f66b513c13",
            ),
            (
                "0e93691a0cfc60408b7b68f66b513c13",
                "e6a8094fee0aa204fd97bcb0b44b8580",
            ),
        ];
        for (inp, exp) in cases {
            let mut b = decode_hex_array::<16>(inp);
            apply_l(&mut b);
            assert_eq!(b, decode_hex_array::<16>(exp), "L({inp})");
        }
    }

    // ── Encrypt / Decrypt (RFC 7801 §5.5 / §5.6) ─────────────────────────────

    #[test]
    fn encrypt_decrypt_rfc() {
        let key = decode_hex_array::<32>(
            "8899aabbccddeeff0011223344556677fedcba98765432100123456789abcdef",
        );
        let pt = decode_hex_array::<16>("1122334455667700ffeeddccbbaa9988");
        let ct = decode_hex_array::<16>("7f679d90bebc24305a468d42b9d4edcd");
        let c = Grasshopper::new(&key);
        assert_eq!(c.encrypt_block(&pt), ct, "encrypt");
        assert_eq!(c.decrypt_block(&ct), pt, "decrypt");
    }

    #[test]
    fn encrypt_decrypt_rfc_ct() {
        let key = decode_hex_array::<32>(
            "8899aabbccddeeff0011223344556677fedcba98765432100123456789abcdef",
        );
        let pt = decode_hex_array::<16>("1122334455667700ffeeddccbbaa9988");
        let ct = decode_hex_array::<16>("7f679d90bebc24305a468d42b9d4edcd");
        let fast = Grasshopper::new(&key);
        let slow = GrasshopperCt::new(&key);
        assert_eq!(slow.encrypt_block(&pt), ct, "encrypt");
        assert_eq!(slow.decrypt_block(&ct), pt, "decrypt");
        assert_eq!(
            slow.encrypt_block(&pt),
            fast.encrypt_block(&pt),
            "match fast"
        );
    }

    // ── Key schedule (RFC 7801 §5.4) ─────────────────────────────────────────

    #[test]
    fn key_schedule_vectors() {
        let key = decode_hex_array::<32>(
            "8899aabbccddeeff0011223344556677fedcba98765432100123456789abcdef",
        );
        let mut rk = [[0u8; 16]; 10];
        key_schedule(&key, &mut rk);
        let mut rk_ct = [[0u8; 16]; 10];
        key_schedule_ct(&key, &mut rk_ct);
        assert_eq!(rk, rk_ct, "table and constant-time schedules agree");
        assert_eq!(
            rk[0],
            decode_hex_array::<16>("8899aabbccddeeff0011223344556677"),
            "K_1"
        );
        assert_eq!(
            rk[1],
            decode_hex_array::<16>("fedcba98765432100123456789abcdef"),
            "K_2"
        );
        assert_eq!(
            rk[2],
            decode_hex_array::<16>("db31485315694343228d6aef8cc78c44"),
            "K_3"
        );
        assert_eq!(
            rk[3],
            decode_hex_array::<16>("3d4553d8e9cfec6815ebadc40a9ffd04"),
            "K_4"
        );
        assert_eq!(
            rk[4],
            decode_hex_array::<16>("57646468c44a5e28d3e59246f429f1ac"),
            "K_5"
        );
        assert_eq!(
            rk[9],
            decode_hex_array::<16>("72e9dd7416bcf45b755dbaa88e4a4043"),
            "K_10"
        );
    }

    // ── Roundtrip ─────────────────────────────────────────────────────────────

    #[test]
    fn roundtrip() {
        let key = [0xABu8; 32];
        let pt = [0x42u8; 16];
        let c = Grasshopper::new(&key);
        assert_eq!(c.decrypt_block(&c.encrypt_block(&pt)), pt);
    }

    /// The `BlockCipher` entry points reject a wrong-length block.
    #[test]
    #[should_panic(expected = "wrong block length")]
    fn block_cipher_rejects_wrong_length() {
        use crate::BlockCipher;
        let cipher = Grasshopper::new(&[0u8; 32]);
        let mut short = [0u8; 15];
        cipher.encrypt(&mut short);
    }

    // ── Round constants (RFC 7801 §5.4) ──────────────────────────────────────

    #[test]
    fn round_const_vectors() {
        assert_eq!(
            round_const(1),
            decode_hex_array::<16>("6ea276726c487ab85d27bd10dd849401"),
            "C_1"
        );
        assert_eq!(
            round_const(2),
            decode_hex_array::<16>("dc87ece4d890f4b3ba4eb92079cbeb02"),
            "C_2"
        );
        assert_eq!(
            round_const(3),
            decode_hex_array::<16>("b2259a96b4d88e0be7690430a44f7f03"),
            "C_3"
        );
        assert_eq!(
            round_const(4),
            decode_hex_array::<16>("7bcd1b0b73e32ba5b79cb140f2551504"),
            "C_4"
        );
        assert_eq!(
            round_const(5),
            decode_hex_array::<16>("156f6d791fab511deabb0c502fd18105"),
            "C_5"
        );
        assert_eq!(
            round_const(6),
            decode_hex_array::<16>("a74af7efab73df160dd208608b9efe06"),
            "C_6"
        );
        assert_eq!(
            round_const(7),
            decode_hex_array::<16>("c9e8819dc73ba5ae50f5b570561a6a07"),
            "C_7"
        );
        assert_eq!(
            round_const(8),
            decode_hex_array::<16>("f6593616e6055689adfba18027aa2a08"),
            "C_8"
        );
    }
}
