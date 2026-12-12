//! The exported functions, called as a C program calls them, against the
//! published answers the library's own tests replay: the pq-crystals
//! reference vectors for ML-KEM and ML-DSA, the HQC team's v5.1.0 response
//! files and the UOV round-3 reference KAT. The vector files are the parent
//! crate's, in `tests/vectors/`; their headers give their provenance.

use core::ffi::{c_int, CStr};
use core::ptr::{null, null_mut};
use std::collections::HashMap;

use cryptography::{Csprng, CtrDrbgAes256, Sha256};
use cryptography_c::*;

fn vectors(name: &str) -> String {
    let path = format!("{}/../tests/vectors/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn hex(text: &str) -> Vec<u8> {
    assert!(text.len().is_multiple_of(2), "odd hex length");
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
        .collect()
}

/// `NAME=HEX` lines, as the ML-KEM and ML-DSA files have them.
fn flat(text: &str) -> HashMap<String, Vec<u8>> {
    text.lines()
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.trim().to_string(), hex(v.trim())))
        .collect()
}

/// The record with `count = 0` of each `set = …` block, as the HQC and UOV
/// files have them.
fn first_records(text: &str) -> Vec<(String, HashMap<String, Vec<u8>>)> {
    let mut out: Vec<(String, HashMap<String, Vec<u8>>)> = Vec::new();
    let mut taking = false;
    for line in text.lines().filter(|l| !l.starts_with('#')) {
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let (key, value) = (key.trim(), value.trim());
        match key {
            "set" => out.push((value.to_string(), HashMap::new())),
            "count" => taking = value == "0",
            _ if taking => {
                out.last_mut()
                    .expect("set before fields")
                    .1
                    .insert(key.to_string(), hex(value));
            }
            _ => {}
        }
    }
    out
}

fn array<const N: usize>(bytes: &[u8]) -> [u8; N] {
    bytes.try_into().expect("length")
}

#[test]
fn version_is_the_crate_version() {
    let version = unsafe { CStr::from_ptr(cry_version()) };
    assert_eq!(version.to_str().unwrap(), env!("CARGO_PKG_VERSION"));
}

#[test]
fn mlkem_reproduces_the_reference_answers() {
    let kat = flat(&vectors("ml_kem_ref_kat.txt"));
    for set in [512, 768, 1024] {
        let field = |name: &str| &kat[&format!("MLKEM{set}_{name}")];
        let seed = [field("D").as_slice(), field("Z").as_slice()].concat();
        let (mut pk, mut sk) = (null_mut(), null_mut());
        unsafe {
            assert_eq!(
                cry_mlkem_keygen(set, seed.as_ptr(), &mut pk, &mut sk),
                CRY_OK
            );
            assert_eq!(cry_mlkem_public_key_set(pk), set);
            assert_eq!(cry_mlkem_private_key_set(sk), set);

            let mut pk_bytes = vec![0u8; cry_mlkem_public_key_encoded_len(pk)];
            let mut sk_bytes = vec![0u8; cry_mlkem_private_key_encoded_len(sk)];
            assert_eq!(pk_bytes.len(), cry_mlkem_public_key_len(set));
            assert_eq!(sk_bytes.len(), cry_mlkem_private_key_len(set));
            assert_eq!(
                cry_mlkem_public_key_to_bytes(pk, pk_bytes.as_mut_ptr(), pk_bytes.len()),
                CRY_OK
            );
            assert_eq!(
                cry_mlkem_private_key_to_bytes(sk, sk_bytes.as_mut_ptr(), sk_bytes.len()),
                CRY_OK
            );
            assert_eq!(&pk_bytes, field("PK"), "ML-KEM-{set} pk");
            assert_eq!(&sk_bytes, field("SK"), "ML-KEM-{set} sk");

            let mut ct = vec![0u8; cry_mlkem_ciphertext_len(set)];
            let mut ss = [0u8; 32];
            assert_eq!(
                cry_mlkem_encaps(
                    pk,
                    field("M").as_ptr(),
                    ct.as_mut_ptr(),
                    ct.len(),
                    ss.as_mut_ptr()
                ),
                CRY_OK
            );
            assert_eq!(&ct, field("CT"), "ML-KEM-{set} ct");
            assert_eq!(&ss[..], &field("SS")[..], "ML-KEM-{set} ss");

            // The keys read back from their encodings behave alike.
            let (mut pk2, mut sk2) = (null_mut(), null_mut());
            assert_eq!(
                cry_mlkem_public_key_from_bytes(set, pk_bytes.as_ptr(), pk_bytes.len(), &mut pk2),
                CRY_OK
            );
            assert_eq!(
                cry_mlkem_private_key_from_bytes(
                    set,
                    sk_bytes.as_ptr(),
                    sk_bytes.len(),
                    [0x5a; 32].as_ptr(),
                    &mut sk2
                ),
                CRY_OK
            );
            let mut out = [0u8; 32];
            assert_eq!(
                cry_mlkem_decaps(sk2, ct.as_ptr(), ct.len(), out.as_mut_ptr()),
                CRY_OK
            );
            assert_eq!(out, ss);

            // Implicit rejection: the published answer for a corrupted
            // ciphertext, returned as a success.
            ct[usize::from(field("CTBAD_INDEX")[0])] ^= field("CTBAD_XOR")[0];
            assert_eq!(
                cry_mlkem_decaps(sk, ct.as_ptr(), ct.len(), out.as_mut_ptr()),
                CRY_OK
            );
            assert_eq!(&out[..], &field("SSBAD")[..], "ML-KEM-{set} rejection");

            // A coefficient of 4095 fails the modulus check of §7.2.
            pk_bytes[0] = 0xff;
            pk_bytes[1] |= 0x0f;
            let mut refused = null_mut();
            assert_eq!(
                cry_mlkem_public_key_from_bytes(
                    set,
                    pk_bytes.as_ptr(),
                    pk_bytes.len(),
                    &mut refused
                ),
                CRY_ERR_ENCODING
            );
            assert!(refused.is_null());

            cry_mlkem_public_key_free(pk);
            cry_mlkem_public_key_free(pk2);
            cry_mlkem_private_key_free(sk);
            cry_mlkem_private_key_free(sk2);
        }
    }
}

#[test]
fn mldsa_reproduces_the_reference_answers() {
    let kat = flat(&vectors("ml_dsa_ref_kat.txt"));
    for set in [44, 65, 87] {
        let field = |name: &str| &kat[&format!("MLDSA{set}_{name}")];
        let (mut pk, mut sk) = (null_mut(), null_mut());
        unsafe {
            assert_eq!(
                cry_mldsa_keygen(set, field("XI").as_ptr(), &mut pk, &mut sk),
                CRY_OK
            );
            let mut pk_bytes = vec![0u8; cry_mldsa_public_key_encoded_len(pk)];
            let mut sk_bytes = vec![0u8; cry_mldsa_private_key_encoded_len(sk)];
            assert_eq!(
                cry_mldsa_public_key_to_bytes(pk, pk_bytes.as_mut_ptr(), pk_bytes.len()),
                CRY_OK
            );
            assert_eq!(
                cry_mldsa_private_key_to_bytes(sk, sk_bytes.as_mut_ptr(), sk_bytes.len()),
                CRY_OK
            );
            assert_eq!(&pk_bytes, field("PK"), "ML-DSA-{set} pk");
            assert_eq!(&sk_bytes, field("SK"), "ML-DSA-{set} sk");

            let (mut pk2, mut sk2) = (null_mut(), null_mut());
            assert_eq!(
                cry_mldsa_public_key_from_bytes(set, pk_bytes.as_ptr(), pk_bytes.len(), &mut pk2),
                CRY_OK
            );
            assert_eq!(
                cry_mldsa_private_key_from_bytes(set, sk_bytes.as_ptr(), sk_bytes.len(), &mut sk2),
                CRY_OK
            );

            let zero = [0u8; 32];
            for i in 0..3 {
                let msg = field(&format!("MSG{i}"));
                let expected = field(&format!("SIG{i}"));
                let mut sig = vec![0u8; cry_mldsa_signature_len(set)];
                // MSG0 is empty: a null pointer with length 0.
                let msg_ptr = if msg.is_empty() { null() } else { msg.as_ptr() };
                assert_eq!(
                    cry_mldsa_sign(
                        sk2,
                        msg_ptr,
                        msg.len(),
                        null(),
                        0,
                        zero.as_ptr(),
                        sig.as_mut_ptr(),
                        sig.len()
                    ),
                    CRY_OK
                );
                assert_eq!(&sig, expected, "ML-DSA-{set} signature {i}");
                let verify = |sig: &[u8], ctx: &[u8]| {
                    cry_mldsa_verify(
                        pk2,
                        msg_ptr,
                        msg.len(),
                        ctx.as_ptr(),
                        ctx.len(),
                        sig.as_ptr(),
                        sig.len(),
                    )
                };
                assert_eq!(verify(&sig, &[]), CRY_OK);
                assert_eq!(verify(&sig, b"another context"), CRY_ERR_VERIFY);
                assert_eq!(verify(&sig[1..], &[]), CRY_ERR_VERIFY);
                assert_eq!(verify(&sig, &[0u8; 256]), CRY_ERR_CONTEXT);
                sig[7] ^= 1;
                assert_eq!(verify(&sig, &[]), CRY_ERR_VERIFY);
            }

            // An s1 coefficient out of range is refused (η = 2 or 4, and the
            // all-ones field is outside both).
            let s1 = 32 + 32 + 64;
            sk_bytes[s1] = 0xff;
            let mut refused = null_mut();
            assert_eq!(
                cry_mldsa_private_key_from_bytes(
                    set,
                    sk_bytes.as_ptr(),
                    sk_bytes.len(),
                    &mut refused
                ),
                CRY_ERR_ENCODING
            );
            assert!(refused.is_null());

            cry_mldsa_public_key_free(pk);
            cry_mldsa_public_key_free(pk2);
            cry_mldsa_private_key_free(sk);
            cry_mldsa_private_key_free(sk2);
        }
    }
}

#[test]
fn hqc_reproduces_the_published_answers() {
    let records = first_records(&vectors("hqc_kat.txt"));
    assert_eq!(records.len(), 3);
    for (name, record) in &records {
        let set: c_int = name
            .strip_prefix("hqc-")
            .expect("set name")
            .parse()
            .expect("set");
        // The response files draw the seed, then m, then the salt from the
        // NIST KAT generator.
        let mut drbg = CtrDrbgAes256::new(&array::<48>(&record["seed"]));
        let mut seed = [0u8; 32];
        drbg.fill_bytes(&mut seed);
        let mut m = vec![0u8; cry_hqc_message_len(set)];
        drbg.fill_bytes(&mut m);
        let mut salt = [0u8; 16];
        drbg.fill_bytes(&mut salt);

        let (mut pk, mut sk) = (null_mut(), null_mut());
        unsafe {
            assert_eq!(cry_hqc_keygen(set, seed.as_ptr(), &mut pk, &mut sk), CRY_OK);
            let mut sk_bytes = vec![0u8; cry_hqc_private_key_encoded_len(sk)];
            assert_eq!(
                cry_hqc_private_key_to_bytes(sk, sk_bytes.as_mut_ptr(), sk_bytes.len()),
                CRY_OK
            );
            assert_eq!(sk_bytes, record["sk"], "{name} sk");
            let mut pk_bytes = vec![0u8; cry_hqc_public_key_encoded_len(pk)];
            assert_eq!(pk_bytes.len(), cry_hqc_public_key_len(set));
            assert_eq!(
                cry_hqc_public_key_to_bytes(pk, pk_bytes.as_mut_ptr(), pk_bytes.len()),
                CRY_OK
            );
            assert_eq!(
                Sha256::digest(&pk_bytes).to_vec(),
                record["pk_sha256"],
                "{name} pk"
            );

            let mut ct = vec![0u8; cry_hqc_ciphertext_len(set)];
            let mut ss = [0u8; 32];
            assert_eq!(
                cry_hqc_encaps(
                    pk,
                    m.as_ptr(),
                    m.len(),
                    salt.as_ptr(),
                    ct.as_mut_ptr(),
                    ct.len(),
                    ss.as_mut_ptr()
                ),
                CRY_OK
            );
            assert_eq!(
                Sha256::digest(&ct).to_vec(),
                record["ct_sha256"],
                "{name} ct"
            );
            assert_eq!(ss.to_vec(), record["ss"], "{name} ss");

            // A key read from its 32 bytes derives the same public key and
            // decapsulates; a corrupted ciphertext yields another secret.
            let (mut sk2, mut pk2) = (null_mut(), null_mut());
            assert_eq!(
                cry_hqc_private_key_from_bytes(set, sk_bytes.as_ptr(), sk_bytes.len(), &mut sk2),
                CRY_OK
            );
            assert_eq!(cry_hqc_private_key_public_key(sk2, &mut pk2), CRY_OK);
            let mut pk2_bytes = vec![0u8; pk_bytes.len()];
            assert_eq!(
                cry_hqc_public_key_to_bytes(pk2, pk2_bytes.as_mut_ptr(), pk2_bytes.len()),
                CRY_OK
            );
            assert_eq!(pk2_bytes, pk_bytes);
            let mut out = [0u8; 32];
            assert_eq!(
                cry_hqc_decaps(sk2, ct.as_ptr(), ct.len(), out.as_mut_ptr()),
                CRY_OK
            );
            assert_eq!(out, ss);
            ct[0] ^= 1;
            assert_eq!(
                cry_hqc_decaps(sk2, ct.as_ptr(), ct.len(), out.as_mut_ptr()),
                CRY_OK
            );
            assert_ne!(out, ss);

            // The message must have the set's length.
            assert_eq!(
                cry_hqc_encaps(
                    pk,
                    m.as_ptr(),
                    m.len() - 1,
                    salt.as_ptr(),
                    ct.as_mut_ptr(),
                    ct.len(),
                    ss.as_mut_ptr()
                ),
                CRY_ERR_LENGTH
            );

            cry_hqc_public_key_free(pk);
            cry_hqc_public_key_free(pk2);
            cry_hqc_private_key_free(sk);
            cry_hqc_private_key_free(sk2);
        }
    }
}

#[test]
fn uov_reproduces_the_reference_answers() {
    let records = first_records(&vectors("uov_r3_kat.txt"));
    assert_eq!(records.len(), 4);
    for (name, record) in &records {
        let set: c_int = match name.as_str() {
            "uov-Ip" => 1,
            "uov-Is" => 2,
            "uov-III" => 3,
            "uov-V" => 5,
            other => panic!("unknown set {other}"),
        };
        // csk is seed_sk, and a signature ends with its salt.
        let seed = &record["csk"];
        let expected = &record["sig"];
        let salt = &expected[expected.len() - 16..];
        let msg = &record["msg"];
        let digest_of = |bytes: &[u8]| Sha256::digest(bytes).to_vec();

        unsafe {
            // pkc: compressed public key, expanded secret key.
            let (mut cpk, mut esk) = (null_mut(), null_mut());
            assert_eq!(
                cry_uov_keygen(set, 1, seed.as_ptr(), &mut cpk, &mut esk),
                CRY_OK
            );
            assert_eq!(cry_uov_public_key_set(cpk), set);
            assert_eq!(
                cry_uov_public_key_encoded_len(cpk),
                cry_uov_public_key_len(set, 1)
            );
            assert_eq!(
                cry_uov_private_key_encoded_len(esk),
                cry_uov_private_key_len(set, 1)
            );

            let mut cpk_bytes = vec![0u8; cry_uov_public_key_encoded_len(cpk)];
            assert_eq!(
                cry_uov_public_key_to_bytes(cpk, cpk_bytes.as_mut_ptr(), cpk_bytes.len()),
                CRY_OK
            );
            assert_eq!(digest_of(&cpk_bytes), record["cpk_sha256"], "{name} cpk");

            let mut epk = null_mut();
            assert_eq!(cry_uov_public_key_expand(cpk, &mut epk), CRY_OK);
            let mut epk_bytes = vec![0u8; cry_uov_public_key_encoded_len(epk)];
            assert_eq!(epk_bytes.len(), cry_uov_public_key_len(set, 0));
            assert_eq!(
                cry_uov_public_key_to_bytes(epk, epk_bytes.as_mut_ptr(), epk_bytes.len()),
                CRY_OK
            );
            assert_eq!(digest_of(&epk_bytes), record["epk_sha256"], "{name} epk");

            let mut esk_bytes = vec![0u8; cry_uov_private_key_encoded_len(esk)];
            assert_eq!(
                cry_uov_private_key_to_bytes(esk, esk_bytes.as_mut_ptr(), esk_bytes.len()),
                CRY_OK
            );
            assert_eq!(digest_of(&esk_bytes), record["esk_sha256"], "{name} esk");

            let mut csk = null_mut();
            assert_eq!(cry_uov_private_key_compact(esk, &mut csk), CRY_OK);
            assert_eq!(cry_uov_private_key_encoded_len(csk), 32);
            let mut csk_bytes = [0u8; 32];
            assert_eq!(
                cry_uov_private_key_to_bytes(csk, csk_bytes.as_mut_ptr(), 32),
                CRY_OK
            );
            assert_eq!(&csk_bytes[..], &seed[..], "{name} csk");

            // Both forms of the secret key make the published signature, and
            // both forms of the public key accept it.
            for key in [esk, csk] {
                let mut sig = vec![0u8; cry_uov_signature_len(set)];
                assert_eq!(
                    cry_uov_sign(
                        key,
                        msg.as_ptr(),
                        msg.len(),
                        salt.as_ptr(),
                        sig.as_mut_ptr(),
                        sig.len()
                    ),
                    CRY_OK
                );
                assert_eq!(&sig, expected, "{name} signature");
            }
            let mut sig = expected.clone();
            for key in [cpk, epk] {
                let verify = |sig: &[u8]| {
                    cry_uov_verify(key, msg.as_ptr(), msg.len(), sig.as_ptr(), sig.len())
                };
                assert_eq!(verify(&sig), CRY_OK);
                assert_eq!(verify(&sig[1..]), CRY_ERR_VERIFY);
                sig[3] ^= 1;
                assert_eq!(verify(&sig), CRY_ERR_VERIFY);
                sig[3] ^= 1;
            }

            // An expanded key that is not ExpandSK of its seed is refused.
            let last = esk_bytes.len() - 1;
            esk_bytes[last] ^= 1;
            let mut refused = null_mut();
            assert_eq!(
                cry_uov_private_key_from_bytes(
                    set,
                    esk_bytes.as_ptr(),
                    esk_bytes.len(),
                    &mut refused
                ),
                CRY_ERR_ENCODING
            );
            assert!(refused.is_null());

            cry_uov_public_key_free(cpk);
            cry_uov_public_key_free(epk);
            cry_uov_private_key_free(esk);
            cry_uov_private_key_free(csk);
        }
    }
}

#[test]
fn misuse_is_refused_and_writes_nothing() {
    let seed = [7u8; 64];
    unsafe {
        // Unknown sets.
        assert_eq!(cry_mlkem_public_key_len(513), 0);
        assert_eq!(cry_uov_public_key_len(1, 3), 0);
        let (mut pk, mut sk) = (null_mut(), null_mut());
        assert_eq!(
            cry_mlkem_keygen(0, seed.as_ptr(), &mut pk, &mut sk),
            CRY_ERR_PARAMETER_SET
        );
        assert_eq!(
            cry_uov_keygen(4, 0, seed.as_ptr(), null_mut(), null_mut()),
            CRY_ERR_PARAMETER_SET
        );
        assert!(pk.is_null() && sk.is_null());

        // Null pointers.
        assert_eq!(
            cry_mlkem_keygen(512, null(), &mut pk, &mut sk),
            CRY_ERR_NULL
        );
        assert_eq!(
            cry_mlkem_keygen(512, seed.as_ptr(), null_mut(), &mut sk),
            CRY_ERR_NULL
        );
        assert!(sk.is_null());
        assert_eq!(cry_mlkem_public_key_set(null()), 0);
        assert_eq!(cry_mlkem_public_key_encoded_len(null()), 0);
        cry_mlkem_public_key_free(null_mut());
        cry_hqc_private_key_free(null_mut());

        assert_eq!(
            cry_mlkem_keygen(512, seed.as_ptr(), &mut pk, &mut sk),
            CRY_OK
        );
        let mut ss = [0xa5u8; 32];
        let mut ct = vec![0xa5u8; cry_mlkem_ciphertext_len(512)];
        assert_eq!(
            cry_mlkem_encaps(
                null(),
                seed.as_ptr(),
                ct.as_mut_ptr(),
                ct.len(),
                ss.as_mut_ptr()
            ),
            CRY_ERR_NULL
        );
        assert_eq!(
            cry_mlkem_encaps(pk, seed.as_ptr(), ct.as_mut_ptr(), ct.len(), null_mut()),
            CRY_ERR_NULL
        );
        // A buffer one byte short, and one byte long.
        for len in [ct.len() - 1, ct.len() + 1] {
            assert_eq!(
                cry_mlkem_encaps(pk, seed.as_ptr(), ct.as_mut_ptr(), len, ss.as_mut_ptr()),
                CRY_ERR_LENGTH
            );
            assert_eq!(
                cry_mlkem_decaps(sk, ct.as_ptr(), len, ss.as_mut_ptr()),
                CRY_ERR_LENGTH
            );
        }
        assert!(
            ct.iter().chain(&ss).all(|&b| b == 0xa5),
            "a refused call wrote output"
        );

        let mut small = [0u8; 8];
        assert_eq!(
            cry_mlkem_private_key_to_bytes(sk, small.as_mut_ptr(), 8),
            CRY_ERR_LENGTH
        );
        let mut out = null_mut();
        assert_eq!(
            cry_mlkem_public_key_from_bytes(512, small.as_ptr(), 8, &mut out),
            CRY_ERR_LENGTH
        );
        assert_eq!(
            cry_mlkem_private_key_from_bytes(512, small.as_ptr(), 8, seed.as_ptr(), null_mut()),
            CRY_ERR_NULL
        );
        cry_mlkem_public_key_free(pk);
        cry_mlkem_private_key_free(sk);
    }
}
