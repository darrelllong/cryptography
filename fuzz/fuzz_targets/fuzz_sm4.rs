//! Fuzz SM4: roundtrip and regular-vs-Ct consistency.
//!
//! Layout: `[16-byte key][16-byte block]`.
#![no_main]

mod common;

use cryptography::{Sm4, Sm4Ct};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    common::keyed_fast_and_ct("SM4", data, Sm4::new, Sm4Ct::new);
});
