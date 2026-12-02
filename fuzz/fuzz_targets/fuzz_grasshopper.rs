//! Fuzz Grasshopper (GOST R 34.12-2015 / RFC 7801):
//! roundtrip and regular-vs-Ct consistency.
//!
//! Layout: `[32-byte key][16-byte block]`.
#![no_main]

mod common;

use cryptography::{Grasshopper, GrasshopperCt};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    common::keyed_fast_and_ct("Grasshopper", data, Grasshopper::new, GrasshopperCt::new);
});
