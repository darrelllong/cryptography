//! ECDH on every named curve: two key pairs from input-seeded DRBGs agree on
//! the same x-coordinate; a public key re-encodes to the bytes it was parsed
//! from; arbitrary bytes presented as a peer key are refused, or accepted as
//! a point that agreement then completes without panicking (the parser
//! accepts compressed and uncompressed forms, so an accepted encoding need
//! not be the canonical one).
//!
//! Layout: `[curve][48-byte seed][48-byte seed][hostile public key bytes]`.
#![no_main]

mod common;

use common::NAMED_CURVES;
use cryptography::{
    public_key::ecdh::{Ecdh, EcdhPublicKey},
    CtrDrbgAes256,
};
use libfuzzer_sys::fuzz_target;

const SEED: usize = 48;

fuzz_target!(|data: &[u8]| {
    if data.len() < 1 + 2 * SEED {
        return;
    }
    let curve = NAMED_CURVES[usize::from(data[0]) % NAMED_CURVES.len()];
    let s1: [u8; SEED] = data[1..1 + SEED].try_into().expect("48 bytes");
    let s2: [u8; SEED] = data[1 + SEED..1 + 2 * SEED].try_into().expect("48 bytes");
    let hostile = &data[1 + 2 * SEED..];

    let (pk1, sk1) = Ecdh::generate(curve(), &mut CtrDrbgAes256::new(&s1));
    let (pk2, sk2) = Ecdh::generate(curve(), &mut CtrDrbgAes256::new(&s2));
    assert_eq!(
        sk1.agree_x_coordinate(&pk2),
        sk2.agree_x_coordinate(&pk1),
        "ECDH: agreement is symmetric"
    );

    let wire = pk1.to_wire_bytes();
    let again = EcdhPublicKey::from_wire_bytes(curve(), &wire).expect("own public key parses");
    assert_eq!(again.to_wire_bytes(), wire, "ECDH: public key re-encodes");

    if let Some(peer) = EcdhPublicKey::from_wire_bytes(curve(), hostile) {
        let _ = sk1.agree_x_coordinate(&peer);
    }
});
