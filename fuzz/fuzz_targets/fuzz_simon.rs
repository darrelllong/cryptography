//! Fuzz all 10 Simon variants: roundtrip (decrypt(encrypt(pt)) == pt).
//! Simon is ARX-based with no table-lookup variant, so no Ct consistency check.
//!
//! Layout: `[variant selector][key][block]`, the key and block as long as the
//! variant's name says, in bits.
#![no_main]

mod common;

use cryptography::{
    Simon128_128, Simon128_192, Simon128_256, Simon32_64, Simon48_72, Simon48_96, Simon64_128,
    Simon64_96, Simon96_144, Simon96_96,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&selector, rest)) = data.split_first() else {
        return;
    };
    match selector % 10 {
        0 => common::keyed_round_trip("Simon 32/64", rest, Simon32_64::new),
        1 => common::keyed_round_trip("Simon 48/72", rest, Simon48_72::new),
        2 => common::keyed_round_trip("Simon 48/96", rest, Simon48_96::new),
        3 => common::keyed_round_trip("Simon 64/96", rest, Simon64_96::new),
        4 => common::keyed_round_trip("Simon 64/128", rest, Simon64_128::new),
        5 => common::keyed_round_trip("Simon 96/96", rest, Simon96_96::new),
        6 => common::keyed_round_trip("Simon 96/144", rest, Simon96_144::new),
        7 => common::keyed_round_trip("Simon 128/128", rest, Simon128_128::new),
        8 => common::keyed_round_trip("Simon 128/192", rest, Simon128_192::new),
        _ => common::keyed_round_trip("Simon 128/256", rest, Simon128_256::new),
    }
});
