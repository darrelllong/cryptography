//! Fuzz Magma (GOST R 34.12-2015 / RFC 8891):
//! roundtrip and regular-vs-Ct consistency.
//!
//! Layout: `[32-byte key][8-byte block]`.
#![no_main]

mod common;

use cryptography::{Magma, MagmaCt};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    common::keyed_fast_and_ct("Magma", data, Magma::new, MagmaCt::new);
});
