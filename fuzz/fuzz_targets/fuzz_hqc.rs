//! HQC (specification v5.1) for all three parameter sets, from fuzzer-chosen
//! seed_KEM, message and salt.
//!
//! Layout: `[set][flip position, 2 bytes][flip bit][32-byte seed_KEM][32
//! message bytes, of which the set's k/8 are used][16-byte salt]`.
//! Decapsulation of the honest ciphertext gives the encapsulated key, with
//! the keys as generated and after a wire round trip; the decapsulation key
//! derives the encapsulation key; the same message and salt under the
//! re-parsed public key give the same ciphertext. A ciphertext with one
//! flipped bit, in u, v or the salt, must decapsulate to a different key;
//! exact rejection keys are checked by the independent unit-test vectors. A public
//! key with one flipped bit is refused by the parser or, since H(ek) enters
//! G(H(ek) ‖ m ‖ salt), yields a different shared key. The input is also
//! parsed as key blobs, which must not panic.
#![no_main]

use cryptography::public_key::hqc::{
    Hqc, HqcCiphertext, HqcParameterSet, HqcPrivateKey, HqcPublicKey,
};
use libfuzzer_sys::fuzz_target;

const SEED: usize = 32;
/// The largest k/8, HQC-5's.
const MESSAGE: usize = 32;
const SALT: usize = 16;
const MIN: usize = 4 + SEED + MESSAGE + SALT;

fn flipped(bytes: &[u8], at: usize, bit: u8) -> Vec<u8> {
    let mut out = bytes.to_vec();
    let index = at % out.len();
    out[index] ^= 1 << (bit % 8);
    out
}

fuzz_target!(|data: &[u8]| {
    let _ = HqcPublicKey::from_key_blob(data);
    let _ = HqcPrivateKey::from_key_blob(data);
    if data.len() < MIN {
        return;
    }
    let params = match data[0] % 3 {
        0 => HqcParameterSet::Hqc1,
        1 => HqcParameterSet::Hqc3,
        _ => HqcParameterSet::Hqc5,
    };
    let at = usize::from(u16::from_le_bytes([data[1], data[2]]));
    let bit = data[3];
    let seed: [u8; SEED] = data[4..4 + SEED].try_into().expect("32 bytes");
    let message = &data[4 + SEED..4 + SEED + params.message_len()];
    let salt: [u8; SALT] = data[MIN - SALT..MIN].try_into().expect("16 bytes");

    let (pk, sk) = Hqc::keygen_from_seed(params, &seed);
    let (ct, shared) = Hqc::encaps_with_randomness(&pk, message, &salt).expect("k/8 bytes");
    let shared = shared.to_wire_bytes();
    assert_eq!(
        Hqc::decaps(&sk, &ct)
            .expect("matching parameter sets")
            .to_wire_bytes(),
        shared,
        "{params:?}: decapsulation of the honest ciphertext"
    );
    assert_eq!(sk.public_key(), pk, "{params:?}: dk derives ek");

    let pk_bytes = pk.to_wire_bytes();
    let ct_bytes = ct.to_wire_bytes();
    let pk2 = HqcPublicKey::from_wire_bytes(params, &pk_bytes).expect("own public key parses");
    let sk2 = HqcPrivateKey::from_wire_bytes(params, &sk.to_wire_bytes())
        .expect("own private key parses");
    let ct2 = HqcCiphertext::from_wire_bytes(params, &ct_bytes).expect("own ciphertext parses");
    assert_eq!(pk2, pk, "{params:?}: public key round trip");
    assert_eq!(sk2, sk, "{params:?}: private key round trip");
    assert_eq!(
        Hqc::decaps(&sk2, &ct2)
            .expect("matching parameter sets")
            .to_wire_bytes(),
        shared,
        "{params:?}: decapsulation with re-parsed keys"
    );
    let (ct3, shared3) = Hqc::encaps_with_randomness(&pk2, message, &salt).expect("k/8 bytes");
    assert_eq!(
        ct3.to_wire_bytes(),
        ct_bytes,
        "{params:?}: encapsulation under the re-parsed public key"
    );
    assert_eq!(
        shared3.to_wire_bytes(),
        shared,
        "{params:?}: key under the re-parsed public key"
    );

    let bad_ct = HqcCiphertext::from_wire_bytes(params, &flipped(&ct_bytes, at, bit))
        .expect("a ciphertext of the right length parses");
    assert_ne!(
        Hqc::decaps(&sk, &bad_ct)
            .expect("matching parameter sets")
            .to_wire_bytes(),
        shared,
        "{params:?}: a flipped ciphertext decapsulated to the honest key"
    );

    if let Some(bad_pk) = HqcPublicKey::from_wire_bytes(params, &flipped(&pk_bytes, at, bit)) {
        let (_, shared4) = Hqc::encaps_with_randomness(&bad_pk, message, &salt).expect("k/8");
        assert_ne!(
            shared4.to_wire_bytes(),
            shared,
            "{params:?}: a flipped public key gave the same shared key"
        );
    }
});
