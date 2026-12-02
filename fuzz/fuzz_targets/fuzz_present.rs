//! Fuzz PRESENT-80 and PRESENT-128: roundtrip and regular-vs-Ct consistency.
//!
//! Layout: `[key size selector][10- or 16-byte key][8-byte block]`.
#![no_main]

mod common;

use cryptography::{Present128, Present128Ct, Present80, Present80Ct};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&selector, rest)) = data.split_first() else {
        return;
    };
    match selector % 2 {
        0 => common::keyed_fast_and_ct("PRESENT-80", rest, Present80::new, Present80Ct::new),
        _ => common::keyed_fast_and_ct("PRESENT-128", rest, Present128::new, Present128Ct::new),
    }
});
