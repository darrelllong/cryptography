//! ECDSA on every named curve, from a fuzzer-chosen secret scalar, nonce and
//! digest.
//!
//! Layout: `[curve][secret scalar][nonce][digest]`, the three fields each as
//! wide as the curve's order rounded up to bytes, the scalar and nonce
//! masked to the order's bit width so that about half the draws are in
//! range and the rest exercise the range checks. A signature verifies under
//! its digest reduced as FIPS 186-4 §6.4 reduces it (the leftmost
//! `min(N, outlen)` bits), the low-`s` form verifies too, a digest with one
//! flipped bit does not verify, and the DER form re-encodes to the bytes it
//! was parsed from.
#![no_main]

mod common;

use common::{leftmost_bits, NAMED_CURVES};
use cryptography::public_key::ecdsa::{Ecdsa, EcdsaSignature};
use cryptography::vt::BigUint;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&selector, rest)) = data.split_first() else {
        return;
    };
    let curve = NAMED_CURVES[usize::from(selector) % NAMED_CURVES.len()]();
    let n_bits = curve.n.bits();
    let width = n_bits.div_ceil(8);
    if rest.len() < 3 * width {
        return;
    }
    let masked = |bytes: &[u8]| {
        let mut v = bytes.to_vec();
        v[0] &= 0xFFu8 >> (8 * width - n_bits);
        BigUint::from_be_bytes(&v)
    };
    let secret = masked(&rest[..width]);
    let nonce = masked(&rest[width..2 * width]);
    let digest = &rest[2 * width..3 * width];

    let Some((pk, sk)) = Ecdsa::from_secret_scalar(curve.clone(), &secret) else {
        return;
    };
    let Some(sig) = sk.sign_digest_with_nonce(digest, &nonce) else {
        return;
    };
    let e = leftmost_bits(digest, n_bits);
    assert!(
        pk.verify_digest_scalar(&e, &sig),
        "ECDSA: the honest signature verifies"
    );
    assert!(
        pk.verify_digest_scalar(&e, &sig.to_low_s(&curve)),
        "ECDSA: the low-s form verifies"
    );

    let mut bad = digest.to_vec();
    bad[0] ^= 1;
    assert!(
        !pk.verify_digest_scalar(&leftmost_bits(&bad, n_bits), &sig),
        "ECDSA: a flipped digest verified"
    );

    let der = sig.to_der();
    let again = EcdsaSignature::from_der(&der).expect("own DER parses");
    assert_eq!(again.to_der(), der, "ECDSA: ECDSA-Sig-Value re-encodes");
});
