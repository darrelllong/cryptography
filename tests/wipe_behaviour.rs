//! Drop-time wiping, observed.
//!
//! `tests/wipe_policy.rs` and the manifest gate in `src/scrub.rs` establish
//! what the sources and the manifest say. This file looks at the bytes: a
//! secret-bearing value is written into storage this test owns, dropped in
//! place, and the storage is read back. Before the drop the storage holds the
//! secret; after it, every byte must be zero.
//!
//! The instrument is `src/test_utils/drop_probe.rs`, which the unit tests
//! use as well.

#![allow(unsafe_code)] // explicit drop-probe contracts below

mod common;

use core::mem::size_of;

use common::{bytes_before_and_after_drop, bytes_in_ranges_before_and_after_drop};
use cryptography::vt::{MlKemSharedSecret, X25519PrivateKey};
use cryptography::{Aes256, Aes256Ct, ChaCha20, CtrDrbgAes256, Hmac, Poly1305, Sha256};

/// Assert the experiment's two halves: the secret was there, and it is gone.
///
/// `secret_bytes_at_least` is how many nonzero bytes the live value must
/// show, so a type that never held the secret in its own storage cannot pass
/// by having nothing to wipe.
unsafe fn assert_wiped<T>(
    what: &str,
    value: T,
    expected_size: usize,
    secret_bytes_at_least: usize,
) {
    assert_eq!(
        size_of::<T>(),
        expected_size,
        "{what}: layout is not the sum of its fields; this test assumes no padding"
    );
    // SAFETY: the caller guarantees primitive storage; the size check excludes padding.
    let (before, after) = unsafe { bytes_before_and_after_drop(value) };
    let live = before.iter().filter(|byte| **byte != 0).count();
    assert!(
        live >= secret_bytes_at_least,
        "{what}: only {live} nonzero bytes while live; the secret is not in this storage"
    );
    let leftover = after.iter().filter(|byte| **byte != 0).count();
    assert_eq!(
        leftover, 0,
        "{what}: {leftover} of {expected_size} bytes still nonzero after drop"
    );
}

const KEY_32: [u8; 32] = [
    0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe, 0x2b, 0x73, 0xae, 0xf0, 0x85, 0x7d, 0x77, 0x81,
    0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61, 0x08, 0xd7, 0x2d, 0x98, 0x10, 0xa3, 0x09, 0x14, 0xdf, 0xf4,
];

/// A plain array has no `Drop`, so its bytes survive `drop_in_place`: the
/// instrument reads back what is there and does not report zeros on its own.
#[test]
fn control_a_plain_array_is_not_wiped_by_drop() {
    // SAFETY: a byte array has no padding and remains initialized after its no-op drop.
    let (before, after) = unsafe { bytes_before_and_after_drop(KEY_32) };
    assert_eq!(before, KEY_32);
    assert_eq!(after, KEY_32);
}

#[test]
fn aes256_round_keys_are_zero_after_drop() {
    // Two schedules of 60 words each.
    // SAFETY: the expected size is the sum of initialized primitive fields;
    // Drop overwrites those fields without changing their layout.
    unsafe {
        assert_wiped("Aes256", Aes256::new(&KEY_32), 2 * 60 * 4, 400);
    }
}

#[test]
fn aes256ct_round_keys_are_zero_after_drop() {
    // SAFETY: the expected size is the sum of initialized primitive fields;
    // Drop overwrites those fields without changing their layout.
    unsafe {
        assert_wiped("Aes256Ct", Aes256Ct::new(&KEY_32), 2 * 60 * 4, 400);
    }
}

/// `ChaCha20` is `#[repr(C)]` with its key-bearing state (16 words) and its
/// buffered keystream block (64 bytes) first; the offset and exhaustion flag
/// that follow carry no secret, and the struct's tail padding is not a field,
/// so only the leading 128 bytes are inspected.
#[test]
fn chacha20_state_and_keystream_block_are_zero_after_drop() {
    const SECRET_BYTES: usize = 16 * 4 + 64;
    // Zero bytes the live value may hold: the block counter word is 1 after
    // one block (three zero bytes, little-endian), the constants, `KEY_32`
    // and the 0x24 nonce have none, and a 64-byte keystream block has more
    // than five zero bytes with probability below 10^-6.
    const LIVE_ZERO_BYTES_ALLOWED: usize = 3 + 5;
    let mut cipher = ChaCha20::new(&KEY_32, &[0x24; 12]);
    let mut buffer = [0u8; 10];
    cipher.apply_keystream(&mut buffer);
    // SAFETY: repr(C) puts two initialized arrays in these first 128 bytes;
    // Drop wipes them. Offset, exhaustion flag and padding are excluded.
    let (before, after) = unsafe {
        bytes_in_ranges_before_and_after_drop(cipher, core::slice::from_ref(&(0..SECRET_BYTES)))
    };
    let live = before[..SECRET_BYTES]
        .iter()
        .filter(|byte| **byte != 0)
        .count();
    assert!(
        live >= SECRET_BYTES - LIVE_ZERO_BYTES_ALLOWED,
        "ChaCha20: only {live} nonzero secret bytes while live"
    );
    let leftover = after[..SECRET_BYTES]
        .iter()
        .filter(|byte| **byte != 0)
        .count();
    assert_eq!(
        leftover, 0,
        "ChaCha20: {leftover} of {SECRET_BYTES} state and block bytes nonzero after drop"
    );
}

#[test]
fn ctr_drbg_key_and_v_are_zero_after_drop() {
    let mut seed = [0u8; 48];
    seed[..32].copy_from_slice(&KEY_32);
    seed[32..].copy_from_slice(&KEY_32[..16]);
    let mut rng = CtrDrbgAes256::new(&seed);
    let mut discard = [0u8; 64];
    cryptography::Csprng::fill_bytes(&mut rng, &mut discard);
    // One forward AES-256 schedule (60 words), V (16 bytes), the reseed
    // counter (u64).
    // SAFETY: the expected size is the sum of initialized primitive fields;
    // Drop overwrites those fields without changing their layout.
    unsafe {
        assert_wiped("CtrDrbgAes256", rng, 60 * 4 + 16 + 8, 200);
    }
}

#[test]
fn hmac_sha256_keyed_states_are_zero_after_drop() {
    // Two SHA-256 cores, each: state (8 words), block (64 bytes), position
    // (usize) and bit length (u64). After keying, each core's chaining state
    // is a function of the key and its bit length is 512.
    let core = 8 * 4 + 64 + size_of::<usize>() + 8;
    // SAFETY: the expected size is the sum of initialized primitive fields;
    // Drop overwrites those fields without changing their layout.
    unsafe {
        assert_wiped("Hmac<Sha256>", Hmac::<Sha256>::new(&KEY_32), 2 * core, 48);
    }
}

#[test]
fn poly1305_key_is_zero_after_drop() {
    // SAFETY: the expected size is the sum of initialized primitive fields;
    // Drop overwrites those fields without changing their layout.
    unsafe {
        assert_wiped("Poly1305", Poly1305::new(&KEY_32), 32, 24);
    }
}

#[test]
fn x25519_private_key_is_zero_after_drop() {
    let private = X25519PrivateKey::from_raw_bytes(&KEY_32);
    // SAFETY: the expected size is the sum of initialized primitive fields;
    // Drop overwrites those fields without changing their layout.
    unsafe {
        assert_wiped("X25519PrivateKey", private, 32, 24);
    }
}

#[test]
fn ml_kem_shared_secret_is_zero_after_drop() {
    let secret = MlKemSharedSecret::from_wire_bytes(&KEY_32).expect("32 bytes");
    // SAFETY: the expected size is the sum of initialized primitive fields;
    // Drop overwrites those fields without changing their layout.
    unsafe {
        assert_wiped("MlKemSharedSecret", secret, 32, 24);
    }
}
