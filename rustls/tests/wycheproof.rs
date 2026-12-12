//! Project Wycheproof's vectors through this provider's primitives.
//!
//! The vectors are not in the repository. `interop/wycheproof.py` fetches
//! and flattens them, and this test reads the file `WYCHEPROOF_VECTORS`
//! names:
//!
//! ```text
//! python3 interop/wycheproof.py /tmp/wycheproof
//! WYCHEPROOF_VECTORS=/tmp/wycheproof/vectors.txt \
//!     cargo test --release --test wycheproof -- --ignored --nocapture
//! ```
//!
//! Signature vectors go through the verifiers rustls calls, and through
//! aws-lc-rs's as well, so a disagreement between the two is reported even
//! where Wycheproof accepts either answer. The other vectors go through the
//! library types the adapters wrap, with the calls the adapters make.

use std::collections::BTreeMap;

use cryptography::vt::{
    MlKem, MlKemCiphertext, MlKemParameterSet, MlKemPublicKey, X25519PrivateKey, X25519PublicKey,
};
use cryptography::{Aes128Ct, Aes256Ct, ChaCha20Poly1305, Gcm};
use rustls::crypto::tls13::OkmBlock;
use rustls::pki_types::{alg_id, AlgorithmIdentifier, SignatureVerificationAlgorithm};
use rustls::{CipherSuite, Tls13CipherSuite};

fn hex(text: &str) -> Vec<u8> {
    if text == "-" {
        return Vec::new();
    }
    assert!(text.len().is_multiple_of(2), "odd hex {text}");
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn verifier(
    all: &'static [&'static dyn SignatureVerificationAlgorithm],
    key: AlgorithmIdentifier,
    sig: AlgorithmIdentifier,
) -> &'static dyn SignatureVerificationAlgorithm {
    all.iter()
        .copied()
        .find(|a| a.public_key_alg_id() == key && a.signature_alg_id() == sig)
        .unwrap()
}

fn suite(name: CipherSuite) -> &'static Tls13CipherSuite {
    cryptography_rustls::provider()
        .cipher_suites
        .into_iter()
        .find(|suite| suite.suite() == name)
        .and_then(|suite| suite.tls13())
        .unwrap()
}

/// The key and signature identifiers of one signature vector.
fn identifiers(kind: &str, fields: &[&str]) -> (AlgorithmIdentifier, AlgorithmIdentifier) {
    let hash = |name: &str, ids: [AlgorithmIdentifier; 3]| match name {
        "sha256" => ids[0],
        "sha384" => ids[1],
        "sha512" => ids[2],
        other => panic!("hash {other}"),
    };
    match kind {
        "ecdsa" => (
            match fields[0] {
                "p256" => alg_id::ECDSA_P256,
                "p384" => alg_id::ECDSA_P384,
                "p521" => alg_id::ECDSA_P521,
                other => panic!("curve {other}"),
            },
            hash(
                fields[1],
                [
                    alg_id::ECDSA_SHA256,
                    alg_id::ECDSA_SHA384,
                    alg_id::ECDSA_SHA512,
                ],
            ),
        ),
        "rsa-pkcs1" => (
            alg_id::RSA_ENCRYPTION,
            hash(
                fields[0],
                [
                    alg_id::RSA_PKCS1_SHA256,
                    alg_id::RSA_PKCS1_SHA384,
                    alg_id::RSA_PKCS1_SHA512,
                ],
            ),
        ),
        "rsa-pss" => (
            alg_id::RSA_ENCRYPTION,
            hash(
                fields[0],
                [
                    alg_id::RSA_PSS_SHA256,
                    alg_id::RSA_PSS_SHA384,
                    alg_id::RSA_PSS_SHA512,
                ],
            ),
        ),
        "mldsa" => {
            let id = match fields[0] {
                "mldsa44" => alg_id::ML_DSA_44,
                "mldsa65" => alg_id::ML_DSA_65,
                "mldsa87" => alg_id::ML_DSA_87,
                other => panic!("parameter set {other}"),
            };
            (id, id)
        }
        "ed25519" => (alg_id::ED25519, alg_id::ED25519),
        other => panic!("kind {other}"),
    }
}

#[test]
#[ignore = "needs WYCHEPROOF_VECTORS; see interop/wycheproof.py"]
fn wycheproof() {
    let file = std::env::var("WYCHEPROOF_VECTORS").expect("WYCHEPROOF_VECTORS names the file");
    let text = std::fs::read_to_string(&file).unwrap();
    let ours = cryptography_rustls::verify::SUPPORTED_ALGORITHMS.all;
    let aws = rustls::crypto::aws_lc_rs::default_provider()
        .signature_verification_algorithms
        .all;

    let mut counts = BTreeMap::<String, usize>::new();
    let mut wrong = Vec::new();
    let mut disagreements = Vec::new();
    for line in text.lines() {
        let fields: Vec<&str> = line.split(' ').collect();
        let kind = fields[0];
        let (result, id, source) = (
            fields[fields.len() - 3],
            fields[fields.len() - 2],
            fields[fields.len() - 1],
        );
        let fields = &fields[1..fields.len() - 3];
        let label = format!("{source} #{id} ({result})");
        // `accepted`: what this provider did. `Some(true)` must go with
        // "valid" and `Some(false)` with "invalid"; either with "acceptable".
        let accepted: bool = match kind {
            "ecdsa" | "rsa-pkcs1" | "rsa-pss" | "mldsa" | "ed25519" => {
                let (key_id, sig_id) = identifiers(kind, fields);
                let n = fields.len();
                let (key, message, sig) =
                    (hex(fields[n - 3]), hex(fields[n - 2]), hex(fields[n - 1]));
                let mine = verifier(ours, key_id, sig_id)
                    .verify_signature(&key, &message, &sig)
                    .is_ok();
                let theirs = verifier(aws, key_id, sig_id)
                    .verify_signature(&key, &message, &sig)
                    .is_ok();
                if mine != theirs {
                    disagreements.push(format!("{label}: ours {mine}, aws-lc-rs {theirs}"));
                }
                mine
            }
            "x25519" => {
                let private: [u8; 32] = hex(fields[0]).try_into().unwrap();
                let public: [u8; 32] = hex(fields[1]).try_into().unwrap();
                let shared = hex(fields[2]);
                let agreed = X25519PrivateKey::from_raw_bytes(&private)
                    .agree(&X25519PublicKey::from_raw_bytes(&public));
                if shared.iter().all(|&b| b == 0) {
                    // RFC 8446 §7.4.2: the all-zero output must be refused.
                    // Wycheproof lists these as "acceptable".
                    assert_eq!(agreed, None, "{label}: all-zero output not refused");
                    counts
                        .entry(format!("{kind} zero refused"))
                        .and_modify(|c| *c += 1)
                        .or_insert(1);
                    continue;
                }
                assert_eq!(agreed.map(|s| s.to_vec()), Some(shared), "{label}");
                true
            }
            "mlkem768" => {
                let seed: [u8; 64] = hex(fields[0]).try_into().unwrap();
                let (public_key, private_key) =
                    MlKem::keygen_from_seed(MlKemParameterSet::MlKem768, &seed);
                assert_eq!(public_key.to_wire_bytes(), hex(fields[1]), "{label}: ek");
                let shared =
                    MlKemCiphertext::from_wire_bytes(MlKemParameterSet::MlKem768, &hex(fields[2]))
                        .and_then(|c| MlKem::decaps(&private_key, &c));
                match shared {
                    Some(shared) => {
                        assert_eq!(
                            shared.to_wire_bytes().to_vec(),
                            hex(fields[3]),
                            "{label}: K"
                        );
                        true
                    }
                    None => false,
                }
            }
            "mlkem768-encaps" => {
                match MlKemPublicKey::from_wire_bytes(MlKemParameterSet::MlKem768, &hex(fields[0]))
                {
                    Some(public_key) => {
                        let m: [u8; 32] = hex(fields[1]).try_into().unwrap();
                        let (c, k) = MlKem::encaps_with_randomness(&public_key, &m);
                        if result == "valid" {
                            assert_eq!(c.to_wire_bytes(), hex(fields[2]), "{label}: c");
                            assert_eq!(k.to_wire_bytes().to_vec(), hex(fields[3]), "{label}: K");
                        }
                        true
                    }
                    None => false,
                }
            }
            "aes-gcm" | "chacha20" => {
                let (key, iv, aad) = (hex(fields[0]), hex(fields[1]), hex(fields[2]));
                let (message, ct, tag) = (hex(fields[3]), hex(fields[4]), hex(fields[5]));
                let nonce: [u8; 12] = iv.try_into().unwrap();
                let tag: [u8; 16] = tag.try_into().unwrap();
                let mut sealed = message.clone();
                let mut opened = ct.clone();
                let (made, ok) = match (kind, key.len()) {
                    ("aes-gcm", 16) => {
                        let cipher = Gcm::new(Aes128Ct::new(&key.try_into().unwrap()));
                        (
                            cipher.encrypt(&nonce, &aad, &mut sealed),
                            cipher.decrypt(&nonce, &aad, &mut opened, &tag),
                        )
                    }
                    ("aes-gcm", 32) => {
                        let cipher = Gcm::new(Aes256Ct::new(&key.try_into().unwrap()));
                        (
                            cipher.encrypt(&nonce, &aad, &mut sealed),
                            cipher.decrypt(&nonce, &aad, &mut opened, &tag),
                        )
                    }
                    ("chacha20", 32) => {
                        let cipher = ChaCha20Poly1305::new(&key.try_into().unwrap());
                        (
                            cipher.encrypt_in_place(&nonce, &aad, &mut sealed),
                            cipher.decrypt_in_place(&nonce, &aad, &mut opened, &tag),
                        )
                    }
                    other => panic!("{label}: {other:?}"),
                };
                if ok {
                    assert_eq!(opened, message, "{label}: plaintext");
                    assert_eq!(sealed, ct, "{label}: ciphertext");
                    assert_eq!(made, tag, "{label}: tag");
                }
                ok
            }
            "hkdf" => {
                let hkdf = match fields[0] {
                    "sha256" => suite(CipherSuite::TLS13_AES_128_GCM_SHA256).hkdf_provider,
                    _ => suite(CipherSuite::TLS13_AES_256_GCM_SHA384).hkdf_provider,
                };
                let (ikm, salt, info) = (hex(fields[1]), hex(fields[2]), hex(fields[3]));
                let size = usize::from_str_radix(fields[4], 16).unwrap();
                let mut out = vec![0u8; size];
                let expanded = hkdf
                    .extract_from_secret(Some(&salt), &ikm)
                    .expand_slice(&[&info], &mut out)
                    .is_ok();
                if expanded {
                    assert_eq!(out, hex(fields[5]), "{label}: okm");
                }
                expanded
            }
            "hmac" => {
                let hkdf = match fields[0] {
                    "sha256" => suite(CipherSuite::TLS13_AES_128_GCM_SHA256).hkdf_provider,
                    _ => suite(CipherSuite::TLS13_AES_256_GCM_SHA384).hkdf_provider,
                };
                let tag = hkdf.hmac_sign(&OkmBlock::new(&hex(fields[1])), &hex(fields[2]));
                tag.as_ref() == &hex(fields[3])[..]
            }
            other => panic!("unknown kind {other}"),
        };
        match (result, accepted) {
            ("valid", false) | ("invalid", true) => {
                wrong.push(format!("{label}: accepted = {accepted}"));
            }
            _ => {}
        }
        *counts
            .entry(format!(
                "{kind} {result} {}",
                if accepted { "accepted" } else { "refused" }
            ))
            .or_default() += 1;
    }

    for (what, count) in &counts {
        println!("{count:6}  {what}");
    }
    println!("{} disagreements with aws-lc-rs", disagreements.len());
    for line in &disagreements {
        println!("  {line}");
    }
    assert!(
        wrong.is_empty(),
        "{} wrong answers:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
    assert!(counts.values().sum::<usize>() > 9000, "too few vectors");
}
