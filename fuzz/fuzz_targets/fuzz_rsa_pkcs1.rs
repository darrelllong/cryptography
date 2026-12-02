//! Fuzz RSA-PKCS1: OAEP-SHA-1 roundtrip, PSS-SHA-256 sign/verify, and the
//! PKCS #1 v1.5 schemes (signatures with SHA-256, encryption).
//!
//! An RSA-1024 keypair is generated once (via a fixed seed) and cached.
//! For every corpus entry:
//! - OAEP-SHA-1: encrypt→decrypt must round-trip (if the message fits).
//! - PSS-SHA-256: sign→verify must succeed; a one-byte-modified message must
//!   be rejected.
//! - PKCS1-v1_5-SHA-256: sign→verify must succeed; a one-byte-modified
//!   message must be rejected.
//! - PKCS1-v1_5 encryption: a message of at most `k - 11` bytes must encrypt
//!   and round-trip, a longer one must be refused, and decrypting the first
//!   `k` input bytes as a ciphertext must return `None` or at most `k - 11`
//!   bytes (`k` is the modulus length in bytes).
#![no_main]

use cryptography::{
    public_key::{
        rsa::{Rsa, RsaPrivateKey, RsaPublicKey},
        rsa_pkcs1::{RsaOaep, RsaPkcs1v15Encrypt, RsaPkcs1v15Sign, RsaPss},
    },
    CtrDrbgAes256, Sha1, Sha256,
};
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

static KEY: OnceLock<(RsaPublicKey, RsaPrivateKey)> = OnceLock::new();

fn key() -> &'static (RsaPublicKey, RsaPrivateKey) {
    KEY.get_or_init(|| {
        let mut rng = CtrDrbgAes256::new(&[0u8; 48]);
        Rsa::generate(&mut rng, 1024).expect("RSA-1024 key generation failed")
    })
}

// SHA-1 output = 20 bytes (OAEP seed); SHA-256 output = 32 bytes (PSS salt).
const SHA1_OUT: usize = 20;
const SHA256_OUT: usize = 32;
const HDR: usize = SHA1_OUT + SHA256_OUT;

// A PKCS1-v1_5 encryption block (RFC 8017 §7.2.1) is three framing bytes, a
// padding string of at least eight bytes, and the message.
const V15_FRAME: usize = 3;
const V15_MIN_PADDING: usize = 8;

fuzz_target!(|data: &[u8]| {
    if data.len() < HDR {
        return;
    }
    let (pk, sk) = key();

    let oaep_seed = &data[..SHA1_OUT];
    let pss_salt = &data[SHA1_OUT..HDR];
    let message = &data[HDR..];

    // OAEP-SHA-1 roundtrip.
    if let Some(ciphertext) = RsaOaep::<Sha1>::encrypt(pk, b"", message, oaep_seed) {
        let plaintext = RsaOaep::<Sha1>::decrypt(sk, b"", &ciphertext)
            .expect("OAEP: decrypt returned None for a valid ciphertext");
        assert_eq!(plaintext, message, "OAEP: roundtrip mismatch");
    }

    // PSS-SHA-256 roundtrip.
    if let Some(sig) = RsaPss::<Sha256>::sign(sk, message, pss_salt) {
        assert!(
            RsaPss::<Sha256>::verify(pk, message, &sig, pss_salt.len()),
            "PSS: verify returned false for a freshly generated signature",
        );
        if !message.is_empty() {
            let mut bad = message.to_vec();
            bad[0] ^= 1;
            assert!(
                !RsaPss::<Sha256>::verify(pk, &bad, &sig, pss_salt.len()),
                "PSS: verify returned true for a modified message",
            );
        }
    }

    // PKCS1-v1_5-SHA-256 roundtrip.
    if let Some(sig) = RsaPkcs1v15Sign::<Sha256>::sign(sk, message) {
        assert!(
            RsaPkcs1v15Sign::<Sha256>::verify(pk, message, &sig),
            "PKCS1-v1_5: verify returned false for a freshly generated signature",
        );
        if !message.is_empty() {
            let mut bad = message.to_vec();
            bad[0] ^= 1;
            assert!(
                !RsaPkcs1v15Sign::<Sha256>::verify(pk, &bad, &sig),
                "PKCS1-v1_5: verify returned true for a modified message",
            );
        }
    }

    // PKCS1-v1_5 encryption roundtrip. The padding string is the header
    // repeated, with each zero byte replaced by 1.
    let k = pk.modulus().bits().div_ceil(8);
    let longest = k - V15_FRAME - V15_MIN_PADDING;
    let padding: Vec<u8> = data[..HDR]
        .iter()
        .map(|&byte| byte.max(1))
        .cycle()
        .take((k - V15_FRAME).saturating_sub(message.len()))
        .collect();
    let ciphertext = RsaPkcs1v15Encrypt::encrypt(pk, message, &padding);
    if message.len() <= longest {
        let ciphertext =
            ciphertext.expect("PKCS1-v1_5: encrypt returned None for a message that fits");
        let plaintext = RsaPkcs1v15Encrypt::decrypt(sk, &ciphertext)
            .expect("PKCS1-v1_5: decrypt returned None for a valid ciphertext");
        assert_eq!(plaintext, message, "PKCS1-v1_5: roundtrip mismatch");
    } else {
        assert!(
            ciphertext.is_none(),
            "PKCS1-v1_5: encrypt accepted a message longer than k - 11 bytes",
        );
    }

    // PKCS1-v1_5 decryption of the input taken as a ciphertext.
    if let Some(ciphertext) = data.get(..k) {
        if let Some(plaintext) = RsaPkcs1v15Encrypt::decrypt(sk, ciphertext) {
            assert!(
                plaintext.len() <= longest,
                "PKCS1-v1_5: decrypt returned more than k - 11 bytes",
            );
        }
    }
});
