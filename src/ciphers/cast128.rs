//! CAST-128 / CAST5 block cipher — RFC 2144.
//!
//! 64-bit block cipher with variable key sizes from 40 to 128 bits in 8-bit
//! increments. The default `Cast128::new` constructor uses the full 128-bit
//! key size and therefore all 16 rounds. `with_key_bytes` supports the RFC's
//! shorter key sizes and automatically drops to 12 rounds for keys up to
//! and including 80 bits.
//!
//! The fast path keeps the direct 8-bit S-box tables from RFC 2144 Appendix A.
//! `Cast128Ct` uses a fixed-scan table selection helper so the round function
//! and key schedule avoid secret-indexed table reads in portable software.

use crate::ct::{ct_lookup_u32, zeroize_slice};

include!("cast128_tables.rs");

/// CAST-128 enciphers a 64-bit block (RFC 2144 §2); its key sizes are named
/// with the schedule below.
const BLOCK_BYTES: usize = 8;

/// Keys of 80 bits or less take twelve rounds, longer keys sixteen
/// (RFC 2144 §2.5).
const SHORT_KEY_BITS: usize = 80;
const SHORT_KEY_ROUNDS: usize = 12;
const ROUNDS: usize = 16;

/// The key schedule runs two x/z cycles, each emitting sixteen of the RFC's
/// intermediate `K` words: masking subkeys first, then rotation subkeys.
const SCHEDULE_CYCLES: usize = 2;
const WORDS_PER_CYCLE: usize = 16;

/// A rotation subkey is the least significant five bits of its `K` word
/// (RFC 2144 §2.4.1).
const ROTATION_MASK: u32 = 0x1f;

#[inline]
fn sbox<const CT: bool>(table: &[u32; 256], idx: u8) -> u32 {
    if CT {
        ct_lookup_u32(table, idx)
    } else {
        table[idx as usize]
    }
}

#[inline]
fn pack(bytes: &[u8; MAX_KEY_BYTES], a: usize, b: usize, c: usize, d: usize) -> u32 {
    u32::from_be_bytes([bytes[a], bytes[b], bytes[c], bytes[d]])
}

#[inline]
fn unpack(bytes: &mut [u8; MAX_KEY_BYTES], start: usize, value: u32) {
    bytes[start..start + 4].copy_from_slice(&value.to_be_bytes());
}

// The RFC key schedule alternates between 16-byte `x` and `z` states; these
// helpers implement those byte-to-byte recurrences directly so the published
// K1..K32 formulas stay readable. Each writes into a caller-owned buffer, so
// the key-derived states and intermediate K words live only in the caller's
// frame, where the key schedule wipes them.
fn x_to_z<const CT: bool>(x: &[u8; MAX_KEY_BYTES], z: &mut [u8; MAX_KEY_BYTES]) {
    let w0 = pack(x, 0, 1, 2, 3)
        ^ sbox::<CT>(&S5, x[13])
        ^ sbox::<CT>(&S6, x[15])
        ^ sbox::<CT>(&S7, x[12])
        ^ sbox::<CT>(&S8, x[14])
        ^ sbox::<CT>(&S7, x[8]);
    unpack(z, 0, w0);

    let w1 = pack(x, 8, 9, 10, 11)
        ^ sbox::<CT>(&S5, z[0])
        ^ sbox::<CT>(&S6, z[2])
        ^ sbox::<CT>(&S7, z[1])
        ^ sbox::<CT>(&S8, z[3])
        ^ sbox::<CT>(&S8, x[10]);
    unpack(z, 4, w1);

    let w2 = pack(x, 12, 13, 14, 15)
        ^ sbox::<CT>(&S5, z[7])
        ^ sbox::<CT>(&S6, z[6])
        ^ sbox::<CT>(&S7, z[5])
        ^ sbox::<CT>(&S8, z[4])
        ^ sbox::<CT>(&S5, x[9]);
    unpack(z, 8, w2);

    let w3 = pack(x, 4, 5, 6, 7)
        ^ sbox::<CT>(&S5, z[10])
        ^ sbox::<CT>(&S6, z[9])
        ^ sbox::<CT>(&S7, z[11])
        ^ sbox::<CT>(&S8, z[8])
        ^ sbox::<CT>(&S6, x[11]);
    unpack(z, 12, w3);
}

fn z_to_x<const CT: bool>(z: &[u8; MAX_KEY_BYTES], x: &mut [u8; MAX_KEY_BYTES]) {
    let w0 = pack(z, 8, 9, 10, 11)
        ^ sbox::<CT>(&S5, z[5])
        ^ sbox::<CT>(&S6, z[7])
        ^ sbox::<CT>(&S7, z[4])
        ^ sbox::<CT>(&S8, z[6])
        ^ sbox::<CT>(&S7, z[0]);
    unpack(x, 0, w0);

    let w1 = pack(z, 0, 1, 2, 3)
        ^ sbox::<CT>(&S5, x[0])
        ^ sbox::<CT>(&S6, x[2])
        ^ sbox::<CT>(&S7, x[1])
        ^ sbox::<CT>(&S8, x[3])
        ^ sbox::<CT>(&S8, z[2]);
    unpack(x, 4, w1);

    let w2 = pack(z, 4, 5, 6, 7)
        ^ sbox::<CT>(&S5, x[7])
        ^ sbox::<CT>(&S6, x[6])
        ^ sbox::<CT>(&S7, x[5])
        ^ sbox::<CT>(&S8, x[4])
        ^ sbox::<CT>(&S5, z[1]);
    unpack(x, 8, w2);

    let w3 = pack(z, 12, 13, 14, 15)
        ^ sbox::<CT>(&S5, x[10])
        ^ sbox::<CT>(&S6, x[9])
        ^ sbox::<CT>(&S7, x[11])
        ^ sbox::<CT>(&S8, x[8])
        ^ sbox::<CT>(&S6, z[3]);
    unpack(x, 12, w3);
}

fn extract_z_a<const CT: bool>(z: &[u8; MAX_KEY_BYTES], out: &mut [u32]) {
    out[0] = sbox::<CT>(&S5, z[8])
        ^ sbox::<CT>(&S6, z[9])
        ^ sbox::<CT>(&S7, z[7])
        ^ sbox::<CT>(&S8, z[6])
        ^ sbox::<CT>(&S5, z[2]);
    out[1] = sbox::<CT>(&S5, z[10])
        ^ sbox::<CT>(&S6, z[11])
        ^ sbox::<CT>(&S7, z[5])
        ^ sbox::<CT>(&S8, z[4])
        ^ sbox::<CT>(&S6, z[6]);
    out[2] = sbox::<CT>(&S5, z[12])
        ^ sbox::<CT>(&S6, z[13])
        ^ sbox::<CT>(&S7, z[3])
        ^ sbox::<CT>(&S8, z[2])
        ^ sbox::<CT>(&S7, z[9]);
    out[3] = sbox::<CT>(&S5, z[14])
        ^ sbox::<CT>(&S6, z[15])
        ^ sbox::<CT>(&S7, z[1])
        ^ sbox::<CT>(&S8, z[0])
        ^ sbox::<CT>(&S8, z[12]);
}

fn extract_x_a<const CT: bool>(x: &[u8; MAX_KEY_BYTES], out: &mut [u32]) {
    out[0] = sbox::<CT>(&S5, x[3])
        ^ sbox::<CT>(&S6, x[2])
        ^ sbox::<CT>(&S7, x[12])
        ^ sbox::<CT>(&S8, x[13])
        ^ sbox::<CT>(&S5, x[8]);
    out[1] = sbox::<CT>(&S5, x[1])
        ^ sbox::<CT>(&S6, x[0])
        ^ sbox::<CT>(&S7, x[14])
        ^ sbox::<CT>(&S8, x[15])
        ^ sbox::<CT>(&S6, x[13]);
    out[2] = sbox::<CT>(&S5, x[7])
        ^ sbox::<CT>(&S6, x[6])
        ^ sbox::<CT>(&S7, x[8])
        ^ sbox::<CT>(&S8, x[9])
        ^ sbox::<CT>(&S7, x[3]);
    out[3] = sbox::<CT>(&S5, x[5])
        ^ sbox::<CT>(&S6, x[4])
        ^ sbox::<CT>(&S7, x[10])
        ^ sbox::<CT>(&S8, x[11])
        ^ sbox::<CT>(&S8, x[7]);
}

fn extract_z_b<const CT: bool>(z: &[u8; MAX_KEY_BYTES], out: &mut [u32]) {
    out[0] = sbox::<CT>(&S5, z[3])
        ^ sbox::<CT>(&S6, z[2])
        ^ sbox::<CT>(&S7, z[12])
        ^ sbox::<CT>(&S8, z[13])
        ^ sbox::<CT>(&S5, z[9]);
    out[1] = sbox::<CT>(&S5, z[1])
        ^ sbox::<CT>(&S6, z[0])
        ^ sbox::<CT>(&S7, z[14])
        ^ sbox::<CT>(&S8, z[15])
        ^ sbox::<CT>(&S6, z[12]);
    out[2] = sbox::<CT>(&S5, z[7])
        ^ sbox::<CT>(&S6, z[6])
        ^ sbox::<CT>(&S7, z[8])
        ^ sbox::<CT>(&S8, z[9])
        ^ sbox::<CT>(&S7, z[2]);
    out[3] = sbox::<CT>(&S5, z[5])
        ^ sbox::<CT>(&S6, z[4])
        ^ sbox::<CT>(&S7, z[10])
        ^ sbox::<CT>(&S8, z[11])
        ^ sbox::<CT>(&S8, z[6]);
}

fn extract_x_b<const CT: bool>(x: &[u8; MAX_KEY_BYTES], out: &mut [u32]) {
    out[0] = sbox::<CT>(&S5, x[8])
        ^ sbox::<CT>(&S6, x[9])
        ^ sbox::<CT>(&S7, x[7])
        ^ sbox::<CT>(&S8, x[6])
        ^ sbox::<CT>(&S5, x[3]);
    out[1] = sbox::<CT>(&S5, x[10])
        ^ sbox::<CT>(&S6, x[11])
        ^ sbox::<CT>(&S7, x[5])
        ^ sbox::<CT>(&S8, x[4])
        ^ sbox::<CT>(&S6, x[7]);
    out[2] = sbox::<CT>(&S5, x[12])
        ^ sbox::<CT>(&S6, x[13])
        ^ sbox::<CT>(&S7, x[3])
        ^ sbox::<CT>(&S8, x[2])
        ^ sbox::<CT>(&S7, x[8]);
    out[3] = sbox::<CT>(&S5, x[14])
        ^ sbox::<CT>(&S6, x[15])
        ^ sbox::<CT>(&S7, x[1])
        ^ sbox::<CT>(&S8, x[0])
        ^ sbox::<CT>(&S8, x[13]);
}

// Inlined into the round loops: as a function of its own per `CT` it stays out
// of line, which costs the table-driven type a tenth of its throughput.
#[inline]
fn round_f<const CT: bool>(data: u32, km: u32, kr: u8, round: usize) -> u32 {
    // CAST cycles through three different mixing formulas. The modulo on the
    // round index is the exact RFC rule for selecting F1 / F2 / F3.
    let i = match round % 3 {
        0 => km.wrapping_add(data).rotate_left(u32::from(kr)),
        1 => (km ^ data).rotate_left(u32::from(kr)),
        _ => km.wrapping_sub(data).rotate_left(u32::from(kr)),
    };
    let [ia, ib, ic, id] = i.to_be_bytes();
    match round % 3 {
        0 => (sbox::<CT>(&S1, ia) ^ sbox::<CT>(&S2, ib))
            .wrapping_sub(sbox::<CT>(&S3, ic))
            .wrapping_add(sbox::<CT>(&S4, id)),
        1 => {
            (sbox::<CT>(&S1, ia).wrapping_sub(sbox::<CT>(&S2, ib)))
                .wrapping_add(sbox::<CT>(&S3, ic))
                ^ sbox::<CT>(&S4, id)
        }
        _ => ((sbox::<CT>(&S1, ia).wrapping_add(sbox::<CT>(&S2, ib))) ^ sbox::<CT>(&S3, ic))
            .wrapping_sub(sbox::<CT>(&S4, id)),
    }
}

/// CAST-128 masking (`km`) and rotation (`kr`) subkeys plus the round count.
///
/// Not `Copy`, so it is never silently duplicated by value; it wipes itself on
/// drop, which covers both `Cast128` and `Cast128Ct`.
struct Subkeys {
    km: [u32; ROUNDS],
    kr: [u8; ROUNDS],
    rounds: usize,
}

impl Subkeys {
    /// An all-zero schedule, to be filled in place by [`expand_subkeys`].
    const fn empty() -> Self {
        Self {
            km: [0u32; ROUNDS],
            kr: [0u8; ROUNDS],
            rounds: 0,
        }
    }
}

impl Drop for Subkeys {
    fn drop(&mut self) {
        zeroize_slice(&mut self.km);
        zeroize_slice(&mut self.kr);
    }
}

/// Shortest key RFC 2144 §2.5 admits, in bytes (40 bits).
const MIN_KEY_BYTES: usize = 5;
/// Longest key RFC 2144 §2.5 admits, in bytes (128 bits).
const MAX_KEY_BYTES: usize = 16;

/// RFC 2144 §2.5 admits key sizes of 40 to 128 bits in 8-bit steps.
const fn key_len_is_valid(len: usize) -> bool {
    len >= MIN_KEY_BYTES && len <= MAX_KEY_BYTES
}

fn check_key_len(len: usize) {
    assert!(
        key_len_is_valid(len),
        "CAST-128 key length must be {MIN_KEY_BYTES}..={MAX_KEY_BYTES} bytes, got {len}"
    );
}

/// Expand a 5- to 16-byte key into `subkeys` (the caller's struct field).
/// Panics if the key length is outside RFC 2144 §2.5's range.
fn expand_subkeys<const CT: bool>(key: &[u8], subkeys: &mut Subkeys) {
    check_key_len(key.len());

    let mut x = [0u8; MAX_KEY_BYTES];
    x[..key.len()].copy_from_slice(key);
    // RFC 2144 §2.5: keys shorter than 128 bits are padded with zero bytes in
    // the least significant positions, and keys of 80 bits or less use 12
    // rounds instead of 16.
    subkeys.rounds = if key.len() * 8 <= SHORT_KEY_BITS {
        SHORT_KEY_ROUNDS
    } else {
        ROUNDS
    };

    let mut z = [0u8; MAX_KEY_BYTES];
    let mut k = [0u32; SCHEDULE_CYCLES * WORDS_PER_CYCLE];
    let mut offset = 0usize;

    for _ in 0..SCHEDULE_CYCLES {
        x_to_z::<CT>(&x, &mut z);
        extract_z_a::<CT>(&z, &mut k[offset..offset + 4]);
        z_to_x::<CT>(&z, &mut x);
        extract_x_a::<CT>(&x, &mut k[offset + 4..offset + 8]);
        x_to_z::<CT>(&x, &mut z);
        extract_z_b::<CT>(&z, &mut k[offset + 8..offset + 12]);
        z_to_x::<CT>(&z, &mut x);
        extract_x_b::<CT>(&x, &mut k[offset + 12..offset + 16]);
        offset += WORDS_PER_CYCLE;
    }

    let mut i = 0usize;
    while i < ROUNDS {
        subkeys.km[i] = k[i];
        subkeys.kr[i] = (k[WORDS_PER_CYCLE + i] & ROTATION_MASK) as u8;
        i += 1;
    }

    // `x` starts as the padded key, and `z` and `k` are its expansions: only
    // the subkeys may outlive this call.
    zeroize_slice(&mut x);
    zeroize_slice(&mut z);
    zeroize_slice(&mut k);
}

fn cast_encrypt<const CT: bool>(block: [u8; BLOCK_BYTES], subkeys: &Subkeys) -> [u8; BLOCK_BYTES] {
    let mut l = u32::from_be_bytes(block[0..4].try_into().expect("four block bytes"));
    let mut r = u32::from_be_bytes(block[4..8].try_into().expect("four block bytes"));

    let mut i = 0usize;
    while i < subkeys.rounds {
        // Standard Feistel step: the right half becomes the next left half,
        // and the previous left half is mixed with F(right, subkey).
        let new_l = r;
        let new_r = l ^ round_f::<CT>(r, subkeys.km[i], subkeys.kr[i], i);
        l = new_l;
        r = new_r;
        i += 1;
    }

    let mut out = [0u8; BLOCK_BYTES];
    out[0..4].copy_from_slice(&r.to_be_bytes());
    out[4..8].copy_from_slice(&l.to_be_bytes());
    out
}

fn cast_decrypt<const CT: bool>(block: [u8; BLOCK_BYTES], subkeys: &Subkeys) -> [u8; BLOCK_BYTES] {
    let mut l = u32::from_be_bytes(block[0..4].try_into().expect("four block bytes"));
    let mut r = u32::from_be_bytes(block[4..8].try_into().expect("four block bytes"));

    let mut idx = subkeys.rounds;
    while idx > 0 {
        idx -= 1;
        // Decryption is the same Feistel structure with the round keys applied
        // in reverse order.
        let new_l = r;
        let new_r = l ^ round_f::<CT>(r, subkeys.km[idx], subkeys.kr[idx], idx);
        l = new_l;
        r = new_r;
    }

    let mut out = [0u8; BLOCK_BYTES];
    out[0..4].copy_from_slice(&r.to_be_bytes());
    out[4..8].copy_from_slice(&l.to_be_bytes());
    out
}

/// CAST-128 fast software path: 64-bit block Feistel cipher of RFC 2144,
/// using the direct S-box tables from Appendix A (not constant-time).
pub struct Cast128 {
    subkeys: Subkeys,
}

impl Cast128 {
    /// Expand a full-length 16-byte (128-bit) key into the masking and
    /// rotation subkeys, written directly into the new instance; the cipher
    /// then runs all 16 rounds.
    #[must_use]
    pub fn new(key: &[u8; MAX_KEY_BYTES]) -> Self {
        Self::with_key_bytes(key)
    }

    /// Expand a variable-length key of 5 to 16 bytes, the CAST5-40 through
    /// CAST5-128 range of RFC 2144 §2.5. Keys of 80 bits or less run 12
    /// rounds instead of 16. Panics if `key.len()` is outside `5..=16`.
    #[must_use]
    pub fn with_key_bytes(key: &[u8]) -> Self {
        let mut cipher = Self {
            subkeys: Subkeys::empty(),
        };
        expand_subkeys::<false>(key, &mut cipher.subkeys);
        cipher
    }

    /// Expand the key as `with_key_bytes` does, then wipe the caller-owned
    /// key buffer. The buffer is wiped whatever its length; if `key.len()`
    /// is outside `5..=16` the panic follows the wipe.
    pub fn with_key_bytes_wiping(key: &mut [u8]) -> Self {
        let mut cipher = Self {
            subkeys: Subkeys::empty(),
        };
        if key_len_is_valid(key.len()) {
            expand_subkeys::<false>(key, &mut cipher.subkeys);
        }
        zeroize_slice(key);
        check_key_len(key.len());
        cipher
    }

    /// Expand the key as `new` does, then wipe the caller-owned key buffer.
    pub fn new_wiping(key: &mut [u8; MAX_KEY_BYTES]) -> Self {
        let out = Self::new(key);
        zeroize_slice(key);
        out
    }

    /// Encrypt one 8-byte block through the 12 or 16 Feistel rounds selected
    /// by the key size; not constant-time.
    #[must_use]
    pub fn encrypt_block(&self, block: &[u8; BLOCK_BYTES]) -> [u8; BLOCK_BYTES] {
        cast_encrypt::<false>(*block, &self.subkeys)
    }

    /// Decrypt one 8-byte block by applying the rounds with the subkeys in
    /// reverse order; not constant-time.
    #[must_use]
    pub fn decrypt_block(&self, block: &[u8; BLOCK_BYTES]) -> [u8; BLOCK_BYTES] {
        cast_decrypt::<false>(*block, &self.subkeys)
    }
}

/// CAST-128 constant-time software path: every S-box lookup scans the whole
/// 256-entry table with masked selection, so neither the rounds nor the key
/// schedule perform secret-indexed table reads (slower than `Cast128`).
pub struct Cast128Ct {
    subkeys: Subkeys,
}

impl Cast128Ct {
    /// Expand a full-length 16-byte (128-bit) key into the masking and
    /// rotation subkeys with fixed-scan S-box lookups, written directly into
    /// the new instance; all 16 rounds are used.
    #[must_use]
    pub fn new(key: &[u8; MAX_KEY_BYTES]) -> Self {
        Self::with_key_bytes(key)
    }

    /// Expand a variable-length key of 5 to 16 bytes, the CAST5-40 through
    /// CAST5-128 range of RFC 2144 §2.5, with fixed-scan S-box lookups. Keys
    /// of 80 bits or less run 12 rounds instead of 16. Panics if `key.len()`
    /// is outside `5..=16`.
    #[must_use]
    pub fn with_key_bytes(key: &[u8]) -> Self {
        let mut cipher = Self {
            subkeys: Subkeys::empty(),
        };
        expand_subkeys::<true>(key, &mut cipher.subkeys);
        cipher
    }

    /// Expand the key as `with_key_bytes` does, then wipe the caller-owned
    /// key buffer. The buffer is wiped whatever its length; if `key.len()`
    /// is outside `5..=16` the panic follows the wipe.
    pub fn with_key_bytes_wiping(key: &mut [u8]) -> Self {
        let mut cipher = Self {
            subkeys: Subkeys::empty(),
        };
        if key_len_is_valid(key.len()) {
            expand_subkeys::<true>(key, &mut cipher.subkeys);
        }
        zeroize_slice(key);
        check_key_len(key.len());
        cipher
    }

    /// Expand the key as `new` does, then wipe the caller-owned key buffer.
    pub fn new_wiping(key: &mut [u8; MAX_KEY_BYTES]) -> Self {
        let out = Self::new(key);
        zeroize_slice(key);
        out
    }

    /// Encrypt one 8-byte block through the 12 or 16 Feistel rounds selected
    /// by the key size, with fixed-scan S-box lookups in place of direct
    /// indexing.
    #[must_use]
    pub fn encrypt_block(&self, block: &[u8; BLOCK_BYTES]) -> [u8; BLOCK_BYTES] {
        cast_encrypt::<true>(*block, &self.subkeys)
    }

    /// Decrypt one 8-byte block by applying the rounds with the subkeys in
    /// reverse order, with fixed-scan S-box lookups in place of direct
    /// indexing.
    #[must_use]
    pub fn decrypt_block(&self, block: &[u8; BLOCK_BYTES]) -> [u8; BLOCK_BYTES] {
        cast_decrypt::<true>(*block, &self.subkeys)
    }
}

super::impl_block_cipher!(BLOCK_BYTES; Cast128, Cast128Ct);

/// RFC 2144 also names this cipher CAST5; alias for `Cast128`.
pub type Cast5 = Cast128;
/// Constant-time CAST5 alias for `Cast128Ct`.
pub type Cast5Ct = Cast128Ct;

#[cfg(test)]
mod tests {
    // Known answers: RFC 2144 Appendix B.1, the single plaintext/key/ciphertext
    // sets for 128-, 80- and 40-bit keys, and Appendix B.2, the Full
    // Maintenance Test. `cast128_matches_openssl_ecb` is a cross-check against
    // OpenSSL's `cast5-ecb`, not a known answer.
    use super::*;
    use crate::test_utils::{decode_hex, decode_hex_array};
    use crate::BlockCipher;

    /// RFC 2144 Appendix B.2, Full Maintenance Test: 1,000,000 iterations in
    /// which the halves of `a` are encrypted under key `b` and then the
    /// halves of `b` under key `a`. Each iteration re-keys twice, so the run
    /// is 2,000,000 key schedules and 4,000,000 block encryptions.
    #[test]
    #[ignore = "RFC 2144 B.2 Full Maintenance Test: 2,000,000 key schedules and 4,000,000 encryptions; run with `cargo test --release -- --ignored`"]
    fn cast128_full_maintenance_test() {
        let mut a = decode_hex_array::<16>("0123456712345678234567893456789A");
        let mut b = a;
        for _ in 0..1_000_000 {
            let under_b = Cast128::new(&b);
            let (al, ar) = a.split_at_mut(8);
            under_b.encrypt(al);
            under_b.encrypt(ar);
            let under_a = Cast128::new(&a);
            let (bl, br) = b.split_at_mut(8);
            under_a.encrypt(bl);
            under_a.encrypt(br);
        }
        assert_eq!(
            a,
            decode_hex_array::<16>("EEA9D0A249FD3BA6B3436FB89D6DCA92")
        );
        assert_eq!(
            b,
            decode_hex_array::<16>("B2C95EB00C31AD7180AC05B8E83D696E")
        );
    }

    #[test]
    #[should_panic(expected = "CAST-128 key length must be 5..=16 bytes, got 4")]
    fn key_length_below_range_rejected() {
        let _ = Cast128::with_key_bytes(&[0u8; 4]);
    }

    #[test]
    #[should_panic(expected = "CAST-128 key length must be 5..=16 bytes, got 17")]
    fn key_length_above_range_rejected() {
        let _ = Cast128Ct::with_key_bytes(&[0u8; 17]);
    }

    #[test]
    #[should_panic(expected = "CAST-128 key length must be 5..=16 bytes, got 0")]
    fn empty_key_rejected() {
        let _ = Cast128::with_key_bytes(&[]);
    }

    /// `with_key_bytes_wiping` clears the caller's buffer even when it then
    /// panics on the key length.
    #[test]
    fn wiping_constructor_wipes_before_rejecting() {
        let mut key = [0xA5u8; 17];
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            Cast128::with_key_bytes_wiping(&mut key)
        }));
        assert!(result.is_err(), "length 17 must be rejected");
        assert_eq!(key, [0u8; 17], "key buffer wiped despite the rejection");

        let mut key = [0xA5u8; 16];
        let cipher = Cast128Ct::with_key_bytes_wiping(&mut key);
        assert_eq!(key, [0u8; 16]);
        assert_eq!(
            cipher.encrypt_block(&[0u8; 8]),
            Cast128Ct::new(&[0xA5u8; 16]).encrypt_block(&[0u8; 8])
        );
    }

    /// The `BlockCipher` entry points reject a wrong-length block.
    #[test]
    #[should_panic(expected = "wrong block length")]
    fn block_cipher_rejects_wrong_length() {
        let cipher = Cast128::new(&[0u8; 16]);
        let mut long = [0u8; 16];
        cipher.encrypt(&mut long);
    }

    #[test]
    fn cast128_128bit_kat() {
        let key = decode_hex_array::<16>("0123456712345678234567893456789A");
        let pt = decode_hex_array::<8>("0123456789ABCDEF");
        let ct = decode_hex_array::<8>("238B4FE5847E44B2");
        let cipher = Cast128::new(&key);
        assert_eq!(cipher.encrypt_block(&pt), ct);
        assert_eq!(cipher.decrypt_block(&ct), pt);
        let cipher_ct = Cast128Ct::new(&key);
        assert_eq!(cipher_ct.encrypt_block(&pt), ct);
        assert_eq!(cipher_ct.decrypt_block(&ct), pt);
    }

    #[test]
    fn cast128_80bit_kat() {
        let key = decode_hex("01234567123456782345");
        let pt = decode_hex_array::<8>("0123456789ABCDEF");
        let ct = decode_hex_array::<8>("EB6A711A2C02271B");
        let cipher = Cast128::with_key_bytes(&key);
        assert_eq!(cipher.encrypt_block(&pt), ct);
        assert_eq!(cipher.decrypt_block(&ct), pt);
        let cipher_ct = Cast128Ct::with_key_bytes(&key);
        assert_eq!(cipher_ct.encrypt_block(&pt), ct);
        assert_eq!(cipher_ct.decrypt_block(&ct), pt);
    }

    #[test]
    fn cast128_40bit_kat() {
        let key = decode_hex("0123456712");
        let pt = decode_hex_array::<8>("0123456789ABCDEF");
        let ct = decode_hex_array::<8>("7AC816D16E9B302E");
        let cipher = Cast128::with_key_bytes(&key);
        assert_eq!(cipher.encrypt_block(&pt), ct);
        assert_eq!(cipher.decrypt_block(&ct), pt);
        let cipher_ct = Cast128Ct::with_key_bytes(&key);
        assert_eq!(cipher_ct.encrypt_block(&pt), ct);
        assert_eq!(cipher_ct.decrypt_block(&ct), pt);
    }

    #[test]
    fn cast128_matches_openssl_ecb() {
        let key_hex = "0123456712345678234567893456789a";
        let pt_hex = "0123456789abcdef";
        let pt = decode_hex_array::<8>(pt_hex);
        let Some(expected) = crate::test_utils::openssl_enc("-cast5-ecb", key_hex, None, &pt)
            .or_skip("cast128_matches_openssl_ecb")
        else {
            return;
        };

        let key = decode_hex_array::<16>(key_hex);
        let cipher = Cast128::new(&key);
        assert_eq!(cipher.encrypt_block(&pt).as_slice(), expected.as_slice());
    }
}
