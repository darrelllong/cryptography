//! Fuzz Camellia-128/192/256: roundtrip and regular-vs-Ct consistency.
//!
//! Layout: `[key size selector][key][16-byte block]`.
#![no_main]

mod common;

use cryptography::{
    Camellia128, Camellia128Ct, Camellia192, Camellia192Ct, Camellia256, Camellia256Ct,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&selector, rest)) = data.split_first() else {
        return;
    };
    match selector % 3 {
        0 => common::keyed_fast_and_ct("Camellia-128", rest, Camellia128::new, Camellia128Ct::new),
        1 => common::keyed_fast_and_ct("Camellia-192", rest, Camellia192::new, Camellia192Ct::new),
        _ => common::keyed_fast_and_ct("Camellia-256", rest, Camellia256::new, Camellia256Ct::new),
    }
});
