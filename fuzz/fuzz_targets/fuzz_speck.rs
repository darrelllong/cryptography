//! Fuzz all 10 Speck variants: roundtrip (decrypt(encrypt(pt)) == pt).
//! Speck is ARX-based with no table-lookup variant.
//!
//! Layout: `[variant selector][key][block]`, the key and block as long as the
//! variant's name says, in bits.
#![no_main]

mod common;

use cryptography::{
    Speck128_128, Speck128_192, Speck128_256, Speck32_64, Speck48_72, Speck48_96, Speck64_128,
    Speck64_96, Speck96_144, Speck96_96,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&selector, rest)) = data.split_first() else {
        return;
    };
    match selector % 10 {
        0 => common::keyed_round_trip("Speck 32/64", rest, Speck32_64::new),
        1 => common::keyed_round_trip("Speck 48/72", rest, Speck48_72::new),
        2 => common::keyed_round_trip("Speck 48/96", rest, Speck48_96::new),
        3 => common::keyed_round_trip("Speck 64/96", rest, Speck64_96::new),
        4 => common::keyed_round_trip("Speck 64/128", rest, Speck64_128::new),
        5 => common::keyed_round_trip("Speck 96/96", rest, Speck96_96::new),
        6 => common::keyed_round_trip("Speck 96/144", rest, Speck96_144::new),
        7 => common::keyed_round_trip("Speck 128/128", rest, Speck128_128::new),
        8 => common::keyed_round_trip("Speck 128/192", rest, Speck128_192::new),
        _ => common::keyed_round_trip("Speck 128/256", rest, Speck128_256::new),
    }
});
