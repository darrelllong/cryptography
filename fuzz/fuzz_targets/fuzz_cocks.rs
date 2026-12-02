//! Fuzz Cocks IBE: encrypt/decrypt roundtrip.
//!
//! Uses hardcoded primes p ≡ q ≡ 3 (mod 4) so encryption is always
//! exercisable.  The message is arbitrary bytes from the corpus.
//!
//! Invariant: decrypt(encrypt(msg)) == msg as integers. `encrypt` reads the
//! message as a big-endian integer and `decrypt` returns that integer's
//! minimal encoding, so leading zero bytes of the message do not come back.
#![no_main]

use cryptography::public_key::cocks::{Cocks, CocksPrivateKey, CocksPublicKey};
use cryptography::vt::BigUint;
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

static KEY: OnceLock<(CocksPublicKey, CocksPrivateKey)> = OnceLock::new();

fn key() -> &'static (CocksPublicKey, CocksPrivateKey) {
    KEY.get_or_init(|| {
        let p = BigUint::from_u64(1019);
        let q = BigUint::from_u64(1031);
        Cocks::from_primes(&p, &q).expect("Cocks keygen with p=1019,q=1031 failed")
    })
}

fuzz_target!(|data: &[u8]| {
    if data.is_empty() {
        return;
    }
    let (pk, sk) = key();

    if let Some(ct) = pk.encrypt(data) {
        let recovered = sk.decrypt(&ct);
        let msg_int = BigUint::from_be_bytes(data);
        let rec_int = BigUint::from_be_bytes(&recovered);
        assert_eq!(
            rec_int, msg_int,
            "Cocks: decrypt(encrypt(msg)) integer mismatch"
        );
    }
});
