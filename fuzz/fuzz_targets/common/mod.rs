//! Helpers shared by the fuzz targets.
//!
//! Each target is a binary of its own and names this module with
//! `mod common;`. A target uses a few of the helpers, so the rest are dead
//! code in it.
#![allow(dead_code)]

use cryptography::public_key::ec::{
    b163, b233, b283, b409, b571, k163, k233, k283, k409, k571, p192, p224, p256, p384, p521,
    secp256k1, CurveParams,
};
use cryptography::vt::BigUint;
use cryptography::BlockCipher;

/// Flip bit `bit % 8` of the byte at `at % buf.len()`. Returns `false`, with
/// nothing changed, when `buf` is empty.
pub fn flip(buf: &mut [u8], at: usize, bit: u8) -> bool {
    if buf.is_empty() {
        return false;
    }
    let index = at % buf.len();
    buf[index] ^= 1 << (bit % 8);
    true
}

/// A copy of `bytes` with one bit flipped as [`flip`] chooses it. `bytes`
/// must not be empty.
pub fn flipped(bytes: &[u8], at: usize, bit: u8) -> Vec<u8> {
    let mut out = bytes.to_vec();
    assert!(
        flip(&mut out, at, bit),
        "an empty string has no bit to flip"
    );
    out
}

/// Every named curve of the crate, in the order a curve selector indexes
/// them.
pub const NAMED_CURVES: [fn() -> CurveParams; 16] = [
    p192, p224, p256, p384, p521, secp256k1, b163, k163, b233, k233, b283, k283, b409, k409, b571,
    k571,
];

/// The leftmost `min(bits, 8 * digest.len())` bits of `digest` as an integer:
/// the reduction FIPS 186-4 applies to a digest before signing or verifying,
/// with `bits` the bit length of the group order (§4.6 step 2 for DSA, §6.4
/// for ECDSA).
pub fn leftmost_bits(digest: &[u8], bits: usize) -> BigUint {
    let mut value = BigUint::from_be_bytes(digest);
    let digest_bits = digest.len() * 8;
    if digest_bits > bits {
        value.shr_bits(digest_bits - bits);
    }
    value
}

/// A `K`-byte key and one block of `block_len` bytes from the front of
/// `data`, or `None` when `data` is shorter than the two together.
pub fn key_and_block<const K: usize>(data: &[u8], block_len: usize) -> Option<([u8; K], &[u8])> {
    if data.len() < K + block_len {
        return None;
    }
    let key = data[..K].try_into().expect("K bytes");
    Some((key, &data[K..K + block_len]))
}

/// One block through `cipher`: decryption must invert encryption. Returns
/// the ciphertext block.
pub fn round_trip<C: BlockCipher>(name: &str, cipher: &C, block: &[u8]) -> Vec<u8> {
    let mut buffer = block.to_vec();
    cipher.encrypt(&mut buffer);
    let ciphertext = buffer.clone();
    cipher.decrypt(&mut buffer);
    assert_eq!(
        buffer, block,
        "{name}: decryption does not invert encryption"
    );
    ciphertext
}

/// One block through the table-driven and the constant-time implementation
/// of one cipher, keyed alike: each must round-trip it, and the two
/// ciphertexts must be equal.
pub fn fast_and_ct_agree<A: BlockCipher, B: BlockCipher>(
    name: &str,
    fast: &A,
    ct: &B,
    block: &[u8],
) {
    let by_fast = round_trip(name, fast, block);
    let by_ct = round_trip(name, ct, block);
    assert_eq!(
        by_fast, by_ct,
        "{name}: the table-driven and constant-time implementations encrypt differently"
    );
}

/// Input `[K-byte key][block]`: [`round_trip`] under the cipher `new` builds
/// from the key. Shorter input is ignored.
pub fn keyed_round_trip<const K: usize, C: BlockCipher>(
    name: &str,
    data: &[u8],
    new: impl FnOnce(&[u8; K]) -> C,
) {
    if let Some((key, block)) = key_and_block::<K>(data, C::BLOCK_LEN) {
        round_trip(name, &new(&key), block);
    }
}

/// Input `[K-byte key][block]`: [`fast_and_ct_agree`] under the two ciphers
/// `fast` and `ct` build from the key. Shorter input is ignored.
pub fn keyed_fast_and_ct<const K: usize, A: BlockCipher, B: BlockCipher>(
    name: &str,
    data: &[u8],
    fast: impl FnOnce(&[u8; K]) -> A,
    ct: impl FnOnce(&[u8; K]) -> B,
) {
    if let Some((key, block)) = key_and_block::<K>(data, A::BLOCK_LEN) {
        fast_and_ct_agree(name, &fast(&key), &ct(&key), block);
    }
}
