//! UOV (NIST additional signatures, round 3) for all four parameter sets and
//! three variants, from fuzzer-chosen seed_sk, salt and message.
//!
//! Layout: `[set and variant][flip position, 2 bytes][flip bit][32-byte
//! seed_sk][16-byte salt][message]`. A signature verifies under both forms of
//! the public key, the compact and expanded private keys sign identically,
//! and keys and signature survive a wire round trip. It does not verify under
//! a message or with a signature that has one flipped bit, nor under a cpk
//! whose seed_pk has one: a public key is not hashed into the signature, so a
//! flipped coefficient whose monomial vanishes at s would still verify, but
//! seed_pk regenerates every coefficient of P1 and P2. The input is also
//! parsed as a key blob and a signature blob, which must not panic.
#![no_main]

use cryptography::public_key::uov::{
    Uov, UovParameterSet, UovPrivateKey, UovPublicKey, UovSignature, UovVariant,
};
use libfuzzer_sys::fuzz_target;

const SEED: usize = 32;
const SALT: usize = 16;
const PK_SEED: usize = 16;
const MIN: usize = 4 + SEED + SALT;

fn flipped(bytes: &[u8], at: usize, bit: u8) -> Vec<u8> {
    let mut out = bytes.to_vec();
    let index = at % out.len();
    out[index] ^= 1 << (bit % 8);
    out
}

fuzz_target!(|data: &[u8]| {
    let _ = UovPublicKey::from_key_blob(data);
    let _ = UovPrivateKey::from_key_blob(data);
    let _ = UovSignature::from_key_blob(data);
    if data.len() < MIN {
        return;
    }
    let params = match data[0] % 4 {
        0 => UovParameterSet::UovIp,
        1 => UovParameterSet::UovIs,
        2 => UovParameterSet::UovIII,
        _ => UovParameterSet::UovV,
    };
    let variant = match (data[0] / 4) % 3 {
        0 => UovVariant::Classic,
        1 => UovVariant::Pkc,
        _ => UovVariant::PkcSkc,
    };
    let at = usize::from(u16::from_le_bytes([data[1], data[2]]));
    let bit = data[3];
    let seed: [u8; SEED] = data[4..4 + SEED].try_into().expect("32 bytes");
    let salt: [u8; SALT] = data[4 + SEED..MIN].try_into().expect("16 bytes");
    let message = &data[MIN..];
    let label = format!("{params:?} {variant:?}");

    let (pk, sk) = Uov::keygen_from_seed(params, variant, &seed);
    let sig = Uov::sign_with_salt(&sk, message, &salt).expect("L is singular 256 times");
    let (cpk, epk) = if pk.is_compressed() {
        (Some(&pk), pk.expand())
    } else {
        (None, pk.clone())
    };
    assert!(Uov::verify(&pk, message, &sig), "{label}: honest signature");
    assert!(Uov::verify(&epk, message, &sig), "{label}: under epk");
    let other_form = if sk.is_compact() { sk.expand() } else { sk.compact() };
    assert_eq!(
        Uov::sign_with_salt(&other_form, message, &salt),
        Some(sig.clone()),
        "{label}: the other private-key form signs differently"
    );

    let pk_bytes = pk.to_wire_bytes();
    let sk_bytes = sk.to_wire_bytes();
    let sig_bytes = sig.to_wire_bytes();
    let pk2 = UovPublicKey::from_wire_bytes(params, &pk_bytes).expect("own public key parses");
    let sk2 = UovPrivateKey::from_wire_bytes(params, &sk_bytes).expect("own private key parses");
    let sig2 = UovSignature::from_wire_bytes(params, &sig_bytes).expect("own signature parses");
    assert_eq!(pk2, pk, "{label}: public key round trip");
    assert_eq!(sk2, sk, "{label}: private key round trip");
    assert_eq!(sig2, sig, "{label}: signature round trip");

    if !message.is_empty() {
        let bad_message = flipped(message, at, bit);
        assert!(
            !Uov::verify(&pk, &bad_message, &sig),
            "{label}: a flipped message verified"
        );
    }
    let bad_sig = UovSignature::from_wire_bytes(params, &flipped(&sig_bytes, at, bit))
        .expect("same length");
    assert!(
        !Uov::verify(&pk, message, &bad_sig),
        "{label}: a flipped signature verified"
    );
    if let Some(cpk) = cpk {
        let bytes = cpk.to_wire_bytes();
        let mut bad = flipped(&bytes[..PK_SEED], at, bit);
        bad.extend_from_slice(&bytes[PK_SEED..]);
        let bad_pk = UovPublicKey::from_wire_bytes(params, &bad).expect("same length");
        assert!(
            !Uov::verify(&bad_pk, message, &sig),
            "{label}: verified under a flipped seed_pk"
        );
    }
});
