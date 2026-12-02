//! Fuzz Serpent-128/192/256: encrypt/decrypt round trips through the
//! `BlockCipher` trait, and the inherent `encrypt_block` against it. The
//! `*Ct` names are aliases of the same types, so there is no second path to
//! compare against.
//!
//! Layout: `[key size selector][key][16-byte block]`.
#![no_main]

mod common;

use cryptography::{BlockCipher, Serpent128, Serpent192, Serpent256};
use libfuzzer_sys::fuzz_target;

/// `[key][block]` under one key size: `$C` round-trips the block through the
/// trait, and its inherent `encrypt_block` gives the same ciphertext.
macro_rules! roundtrip {
    ($data:expr, $key_len:expr, $C:ty) => {{
        if let Some((key, block)) = common::key_and_block::<$key_len>($data, <$C>::BLOCK_LEN) {
            let cipher = <$C>::new(&key);
            let ciphertext = common::round_trip(stringify!($C), &cipher, block);
            let block = block.try_into().expect("one block");
            assert_eq!(
                cipher.encrypt_block(block)[..],
                ciphertext[..],
                "{} trait/inherent mismatch",
                stringify!($C)
            );
        }
    }};
}

fuzz_target!(|data: &[u8]| {
    let Some((&selector, rest)) = data.split_first() else {
        return;
    };
    match selector % 3 {
        0 => roundtrip!(rest, 16, Serpent128),
        1 => roundtrip!(rest, 24, Serpent192),
        _ => roundtrip!(rest, 32, Serpent256),
    }
});
