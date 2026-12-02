//! Helpers shared by the integration tests.
//!
//! Every file under `tests/` is its own crate and cannot see the library's
//! `#[cfg(test)]` helpers, so this module compiles the files the unit tests
//! use, `src/test_utils/vectors.rs` and `src/test_utils/drop_probe.rs`, rather
//! than copies of them: a known answer decodes identically, and a drop is
//! observed by the same instrument, in unit and integration tests by
//! construction.
//!
//! The submodules hold what only the integration tests need: readers for the
//! NIST CAVP response files ([`cavp`], [`drbgvs`]) and a DER encoder for
//! published signatures ([`der`]).
//!
//! Each test crate compiles this module separately and calls only some of the
//! helpers, so the ones a given crate leaves unused are not dead code.

#[allow(dead_code)]
pub(crate) mod cavp;
#[allow(dead_code)]
pub(crate) mod der;
#[allow(dead_code)]
pub(crate) mod drbgvs;
#[allow(dead_code)]
#[path = "../../src/test_utils/drop_probe.rs"]
mod drop_probe;
#[allow(dead_code)]
#[path = "../../src/test_utils/vectors.rs"]
mod vectors;

#[allow(unused_imports)]
pub(crate) use drop_probe::{
    bytes_before_and_after_drop, bytes_in_ranges_before_and_after_drop,
    nonzero_bytes_before_and_after_drop,
};
#[allow(unused_imports)]
pub(crate) use vectors::{
    decode_hex, decode_hex_array, encode_hex, parse_vector_map, tagged_field,
    tagged_field_or_empty, vector_fields,
};

/// Fail, listing every collected failure on its own line, when there is one.
/// A test that checks many records collects their failures and reports them
/// together, so one run shows every record that is wrong.
#[allow(dead_code)]
pub(crate) fn assert_no_failures(failures: &[String]) {
    assert!(
        failures.is_empty(),
        "{} checks failed:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

/// Call `$function::<H>(arguments)` with `H` the hash that `$name` spells as
/// FIPS 180-4 does: `"SHA-1"`, `"SHA-224"`, `"SHA-256"`, `"SHA-384"` or
/// `"SHA-512"`. The vector files name the hash of a group in text, and the
/// functions that check a record are generic over it. Any other name panics.
#[allow(unused_macros)]
macro_rules! with_sha {
    ($name:expr, $function:ident($($argument:expr),* $(,)?)) => {
        match $name {
            "SHA-1" => $function::<::cryptography::Sha1>($($argument),*),
            "SHA-224" => $function::<::cryptography::Sha224>($($argument),*),
            "SHA-256" => $function::<::cryptography::Sha256>($($argument),*),
            "SHA-384" => $function::<::cryptography::Sha384>($($argument),*),
            "SHA-512" => $function::<::cryptography::Sha512>($($argument),*),
            other => panic!("unexpected hash {other}"),
        }
    };
}
#[allow(unused_imports)]
pub(crate) use with_sha;
