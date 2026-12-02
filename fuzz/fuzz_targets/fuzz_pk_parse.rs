//! The crate-defined key encodings under hostile input: ML-KEM, ML-DSA and
//! ECDSA wire bytes (every parameter set and named curve), and the
//! `from_key_blob` readers of ML-KEM, ML-DSA, ECDSA, ECDH, DSA, DH and
//! Ed25519 keys. The first two bytes select the parser; the rest is the
//! payload. A parser may refuse anything and may not panic; a key blob it
//! accepts must re-encode to bytes that parse again to the same encoding.
//!
//! The standard containers (PKCS #8, SubjectPublicKeyInfo, SEC 1, the RFC
//! 3279 parameter and signature structures) are `fuzz_pkix_parse`.
#![no_main]

use cryptography::public_key::{
    dh::{DhPrivateKey, DhPublicKey},
    dsa::{DsaPrivateKey, DsaPublicKey},
    ec::{
        b163, b233, b283, b409, b571, k163, k233, k283, k409, k571, p192, p224, p256, p384, p521,
        secp256k1, CurveParams,
    },
    ecdh::{EcdhPrivateKey, EcdhPublicKey},
    ecdsa::{EcdsaPrivateKey, EcdsaPublicKey},
    ed25519::{Ed25519PrivateKey, Ed25519PublicKey},
    ml_dsa::{MlDsaParameterSet, MlDsaPrivateKey, MlDsaPublicKey, MlDsaSignature},
    ml_kem::{MlKemCiphertext, MlKemParameterSet, MlKemPrivateKey, MlKemPublicKey},
};
use cryptography::CtrDrbgAes256;
use libfuzzer_sys::fuzz_target;

/// Parsers the selector chooses among; `fuzz/seed_corpus.rs` names its seeds
/// by these numbers.
const PARSERS: u16 = 48;

/// The parameter sets of the wire-format arms, in selector order within each
/// group of three.
const MLKEM_SETS: [MlKemParameterSet; 3] = [
    MlKemParameterSet::MlKem512,
    MlKemParameterSet::MlKem768,
    MlKemParameterSet::MlKem1024,
];
const MLDSA_SETS: [MlDsaParameterSet; 3] = [
    MlDsaParameterSet::MlDsa44,
    MlDsaParameterSet::MlDsa65,
    MlDsaParameterSet::MlDsa87,
];

/// The selector of the first ECDSA wire-format arm, and the curves of those
/// arms in selector order: the prime curves, then the binary ones.
const ECDSA_WIRE_FIRST: u16 = 22;
const ECDSA_WIRE_CURVES: [fn() -> CurveParams; 16] = [
    p256, p384, p521, p192, p224, secp256k1, b163, k163, b233, k233, b283, k283, b409, k409, b571,
    k571,
];

/// Fixed-seed randomness for the ML-KEM import's pair-wise consistency test;
/// the parse result does not depend on it.
fn rng() -> CtrDrbgAes256 {
    CtrDrbgAes256::new(&[0u8; 48])
}

/// A key blob the parser accepts must re-encode to bytes that parse again to
/// the same encoding.
fn blob_round_trip<T>(
    name: &str,
    payload: &[u8],
    mut parse: impl FnMut(&[u8]) -> Option<T>,
    encode: impl Fn(&T) -> Vec<u8>,
) {
    let Some(key) = parse(payload) else {
        return;
    };
    let reencoded = encode(&key);
    let again = parse(&reencoded)
        .unwrap_or_else(|| panic!("{name}: the re-encoded key blob does not parse"));
    assert_eq!(
        reencoded,
        encode(&again),
        "{name}: the key blob does not re-encode to itself"
    );
}

fuzz_target!(|data: &[u8]| {
    let Some(&low) = data.first() else {
        return;
    };
    // A one-byte input selects with a zero high byte and an empty payload.
    let parser = u16::from_le_bytes([low, data.get(1).copied().unwrap_or(0)]) % PARSERS;
    let payload = data.get(2..).unwrap_or(&[]);

    match parser {
        // ML-KEM wire bytes: public keys, private keys and ciphertexts, three
        // selectors each, one per parameter set.
        0..=2 => {
            let _ = MlKemPublicKey::from_wire_bytes(MLKEM_SETS[usize::from(parser)], payload);
        }
        3..=5 => {
            let _ = MlKemPrivateKey::from_wire_bytes(
                MLKEM_SETS[usize::from(parser - 3)],
                payload,
                &mut rng(),
            );
        }
        6..=8 => {
            let _ = MlKemCiphertext::from_wire_bytes(MLKEM_SETS[usize::from(parser - 6)], payload);
        }
        9 => blob_round_trip(
            "ML-KEM public key",
            payload,
            MlKemPublicKey::from_key_blob,
            MlKemPublicKey::to_key_blob,
        ),
        10 => {
            let mut rng = rng();
            blob_round_trip(
                "ML-KEM private key",
                payload,
                |blob| MlKemPrivateKey::from_key_blob(blob, &mut rng),
                MlKemPrivateKey::to_key_blob,
            );
        }

        // ML-DSA wire bytes: public keys, private keys and signatures, laid
        // out the same way.
        11..=13 => {
            let _ = MlDsaPublicKey::from_wire_bytes(MLDSA_SETS[usize::from(parser - 11)], payload);
        }
        14..=16 => {
            let _ = MlDsaPrivateKey::from_wire_bytes(MLDSA_SETS[usize::from(parser - 14)], payload);
        }
        17..=19 => {
            let _ = MlDsaSignature::from_wire_bytes(MLDSA_SETS[usize::from(parser - 17)], payload);
        }
        20 => blob_round_trip(
            "ML-DSA public key",
            payload,
            MlDsaPublicKey::from_key_blob,
            MlDsaPublicKey::to_key_blob,
        ),
        21 => blob_round_trip(
            "ML-DSA private key",
            payload,
            MlDsaPrivateKey::from_key_blob,
            MlDsaPrivateKey::to_key_blob,
        ),

        // ECDSA public-key wire bytes on every named curve.
        22..=37 => {
            let curve = ECDSA_WIRE_CURVES[usize::from(parser - ECDSA_WIRE_FIRST)];
            let _ = EcdsaPublicKey::from_wire_bytes(curve(), payload);
        }

        // Key blobs of the classical schemes.
        38 => blob_round_trip(
            "ECDSA public key",
            payload,
            EcdsaPublicKey::from_key_blob,
            EcdsaPublicKey::to_key_blob,
        ),
        39 => blob_round_trip(
            "ECDSA private key",
            payload,
            EcdsaPrivateKey::from_key_blob,
            EcdsaPrivateKey::to_key_blob,
        ),
        40 => blob_round_trip(
            "ECDH public key",
            payload,
            EcdhPublicKey::from_key_blob,
            EcdhPublicKey::to_key_blob,
        ),
        41 => blob_round_trip(
            "ECDH private key",
            payload,
            EcdhPrivateKey::from_key_blob,
            EcdhPrivateKey::to_key_blob,
        ),
        42 => blob_round_trip(
            "DSA public key",
            payload,
            DsaPublicKey::from_key_blob,
            DsaPublicKey::to_key_blob,
        ),
        43 => blob_round_trip(
            "DSA private key",
            payload,
            DsaPrivateKey::from_key_blob,
            DsaPrivateKey::to_key_blob,
        ),
        44 => blob_round_trip(
            "DH public key",
            payload,
            DhPublicKey::from_key_blob,
            DhPublicKey::to_key_blob,
        ),
        45 => blob_round_trip(
            "DH private key",
            payload,
            DhPrivateKey::from_key_blob,
            DhPrivateKey::to_key_blob,
        ),
        46 => blob_round_trip(
            "Ed25519 public key",
            payload,
            Ed25519PublicKey::from_key_blob,
            Ed25519PublicKey::to_key_blob,
        ),
        _ => blob_round_trip(
            "Ed25519 private key",
            payload,
            Ed25519PrivateKey::from_key_blob,
            Ed25519PrivateKey::to_key_blob,
        ),
    }
});
