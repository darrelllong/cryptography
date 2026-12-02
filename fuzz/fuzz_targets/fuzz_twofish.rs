//! Fuzz Twofish-128/192/256: roundtrip and regular-vs-Ct consistency.
//!
//! Layout: `[key size selector][key][16-byte block]`.
#![no_main]

mod common;

use cryptography::{Twofish128, Twofish128Ct, Twofish192, Twofish192Ct, Twofish256, Twofish256Ct};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&selector, rest)) = data.split_first() else {
        return;
    };
    match selector % 3 {
        0 => common::keyed_fast_and_ct("Twofish-128", rest, Twofish128::new, Twofish128Ct::new),
        1 => common::keyed_fast_and_ct("Twofish-192", rest, Twofish192::new, Twofish192Ct::new),
        _ => common::keyed_fast_and_ct("Twofish-256", rest, Twofish256::new, Twofish256Ct::new),
    }
});
