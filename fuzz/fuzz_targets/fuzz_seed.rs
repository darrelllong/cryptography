//! Fuzz SEED: roundtrip and regular-vs-Ct consistency.
//!
//! Layout: `[16-byte key][16-byte block]`.
#![no_main]

mod common;

use cryptography::{Seed, SeedCt};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    common::keyed_fast_and_ct("SEED", data, Seed::new, SeedCt::new);
});
