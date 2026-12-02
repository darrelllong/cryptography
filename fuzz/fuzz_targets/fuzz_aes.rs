//! Fuzz AES-128/192/256: roundtrip (decrypt(encrypt(pt)) == pt) and
//! consistency between the table-based and constant-time variants.
//!
//! Layout: `[key size selector][key][16-byte block]`.
#![no_main]

mod common;

use cryptography::{Aes128, Aes128Ct, Aes192, Aes192Ct, Aes256, Aes256Ct};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&selector, rest)) = data.split_first() else {
        return;
    };
    match selector % 3 {
        0 => common::keyed_fast_and_ct("AES-128", rest, Aes128::new, Aes128Ct::new),
        1 => common::keyed_fast_and_ct("AES-192", rest, Aes192::new, Aes192Ct::new),
        _ => common::keyed_fast_and_ct("AES-256", rest, Aes256::new, Aes256Ct::new),
    }
});
