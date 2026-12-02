//! Fuzz CAST-128 (Cast5): roundtrip and regular-vs-Ct consistency.
//!
//! Layout: `[16-byte key][8-byte block]`.
#![no_main]

mod common;

use cryptography::{Cast128, Cast128Ct};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    common::keyed_fast_and_ct("CAST-128", data, Cast128::new, Cast128Ct::new);
});
