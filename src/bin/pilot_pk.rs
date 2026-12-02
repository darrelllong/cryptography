//! Public-key latency benchmark for pilot-bench.
//!
//! Usage: `pilot_pk <operation>`
//!
//! Performs the named operation N times and prints ms/op to stdout.
//! Pilot-bench calls this repeatedly until statistical confidence is reached.
//! `BENCHMARKING.md` lists the operation names; the families are these.
//!
//! EC and Edwards, on P-256 and the Ed25519 curve, and the RFC 7748 functions:
//!
//! ```text
//! ecdsa_keygen, ecdsa_sign, ecdsa_verify
//! ecdh_keygen, ecdh_agree, ecdh_serialize
//! ecies_keygen, ecies_encrypt, ecies_decrypt
//! ec_elgamal_keygen, ec_elgamal_encrypt, ec_elgamal_decrypt
//! ed25519_keygen, ed25519_sign, ed25519_verify
//! edwards_dh_keygen, edwards_dh_agree, edwards_dh_serialize
//! edwards_elgamal_keygen, edwards_elgamal_encrypt, edwards_elgamal_decrypt
//! x25519_<keygen|agree|scalar_mult_base|scalar_mult>
//! x448_<keygen|agree|scalar_mult_base|scalar_mult>
//! ```
//!
//! Integer arithmetic. DSA and ElGamal work over FIPS 186-4 (L = 1024,
//! N = 160) domain parameters, and their keygen includes generating them:
//!
//! ```text
//! dsa_keygen_1024, dsa_sign_1024, dsa_verify_1024
//! elgamal_keygen_1024, elgamal_encrypt_1024, elgamal_decrypt_1024
//! paillier_keygen_1024, paillier_encrypt_1024, paillier_decrypt_1024
//! paillier_rerandomize_1024, paillier_add_1024
//! cocks_keygen_1024, cocks_encrypt_1024, cocks_decrypt_1024
//! rabin_keygen_1024, rabin_encrypt_1024, rabin_decrypt_1024
//! schmidt_samoa_keygen_1024, schmidt_samoa_encrypt_1024,
//! schmidt_samoa_decrypt_1024
//! rsa_<keygen|encrypt|decrypt|sign|verify>_<1024|2048>
//! ```
//!
//! Post-quantum. The NTRUEncrypt sets are 401ep1, 443ep1, 449ep1, 541ep1,
//! 677ep1, 1087ep1, 1087ep2, 1171ep1 and 1499ep1:
//!
//! ```text
//! mlkem<512|768|1024>_<keygen|encaps|decaps>
//! mldsa<44|65|87>_<keygen|sign|verify>
//! ntruhps<509|677|821>_<keygen|encaps|decaps>
//! ntruhrss701_<keygen|encaps|decaps>
//! ntruees<set>_<keygen|encrypt|decrypt>
//! hqc_<1|3|5>_<keygen|encaps|decaps>
//! uov_<ip|is|iii|v>_<classic|pkc|pkcskc>_<keygen|sign|verify>
//! ```
//!
//! Each operation runs a base iteration count, between 3 and 5000, which
//! `PILOT_PK_ITERS_PERCENT` (1..=100, default 25) scales.
use std::hint::black_box;
use std::sync::OnceLock;
use std::time::Instant;

use cryptography::public_key::ec_edwards::ed25519 as ed25519_curve;
use cryptography::public_key::ecies::EciesSetup;
use cryptography::public_key::primes::{FfcHash, FfcParameterSize};
use cryptography::vt::{
    p256, BigUint, Cocks, Dsa, EcElGamal, Ecdh, Ecdsa, Ecies, Ed25519, EdwardsDh, EdwardsElGamal,
    ElGamal, Hqc, HqcParameterSet, MlDsa, MlDsaParameterSet, MlKem, MlKemParameterSet,
    NtruEes1087Ep1, NtruEes1087Ep2, NtruEes1171Ep1, NtruEes1499Ep1, NtruEes401Ep1, NtruEes443Ep1,
    NtruEes449Ep1, NtruEes541Ep1, NtruEes677Ep1, NtruHps509, NtruHps677, NtruHps821, NtruHrss701,
    Paillier, Rabin, Rsa, RsaOaep, RsaPss, SchmidtSamoa, Uov, UovParameterSet, UovVariant, X25519,
    X448,
};
use cryptography::{Csprng, CtrDrbgAes256, Sha256};

const MSG: [u8; 32] = [0x42; 32];
const EC_MSG: [u8; 16] = [0x24; 16];
const OAEP_LABEL: &[u8] = b"pilot-pk-oaep";
const OAEP_SEED: [u8; 32] = [0x11; 32];
const PSS_SALT: [u8; 32] = [0x22; 32];

/// The share of each base iteration count that runs when
/// `PILOT_PK_ITERS_PERCENT` is unset.
const DEFAULT_ITERS_PERCENT: usize = 25;

/// ML-DSA signing runs this many times the iterations of key generation and
/// verification for the same parameter set.
const MLDSA_SIGN_ITERS_FACTOR: usize = 4;

fn ms_per_op(elapsed: std::time::Duration, n: usize) -> f64 {
    elapsed.as_secs_f64() * 1000.0 / n as f64
}

/// The DRBG seed for one run. Each process draws a different seed unless
/// `PILOT_PK_SEED` pins one (any string; hashed into the seed), so repeated
/// runs average over the randomized paths of the operations measured: the
/// rejection loops of ML-DSA signing and the retry loops of key generation
/// follow a different trajectory in every run instead of replaying one.
fn bench_seed() -> [u8; 48] {
    use cryptography::Sha384;
    let material = match std::env::var("PILOT_PK_SEED") {
        Ok(pinned) => pinned.into_bytes(),
        Err(_) => {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let mut material = now.to_le_bytes().to_vec();
            material.extend_from_slice(&std::process::id().to_le_bytes());
            material
        }
    };
    let mut seed = [0u8; 48];
    seed.copy_from_slice(&Sha384::digest(&material));
    seed
}

fn pk_iters(base: usize) -> usize {
    static SCALE_PERCENT: OnceLock<usize> = OnceLock::new();
    let scale = *SCALE_PERCENT.get_or_init(|| {
        std::env::var("PILOT_PK_ITERS_PERCENT")
            .ok()
            .and_then(|s| s.parse::<usize>().ok())
            .map(|v| v.clamp(1, 100))
            .unwrap_or(DEFAULT_ITERS_PERCENT)
    });
    base.saturating_mul(scale).div_ceil(100).max(1)
}

/// Mean wall-clock time of one call of `op`, in ms, over `pk_iters(base)`
/// calls. Each result goes through `black_box`, so the call is not optimised
/// away; whatever `op` needs is set up by the caller, outside the timed span.
fn time_op<T>(base: usize, mut op: impl FnMut() -> T) -> f64 {
    let n = pk_iters(base);
    let t0 = Instant::now();
    for _ in 0..n {
        black_box(op());
    }
    ms_per_op(t0.elapsed(), n)
}

fn unknown_operation(op: &str) -> ! {
    eprintln!("unknown operation: {op}");
    std::process::exit(1);
}

fn main() {
    let op = std::env::args().nth(1).unwrap_or_else(|| {
        eprintln!("usage: pilot_pk <operation>");
        std::process::exit(1);
    });

    let mut rng = CtrDrbgAes256::new(&bench_seed());

    let ms: f64 = match op.to_ascii_lowercase().as_str() {
        // ── ECDSA (P-256) ─────────────────────────────────────────────────────
        "ecdsa_keygen" => time_op(1000, || Ecdsa::generate(p256(), &mut rng)),
        "ecdsa_sign" => {
            let (_, priv_key) = Ecdsa::generate(p256(), &mut rng);
            time_op(1000, || {
                priv_key.sign_message_bytes::<Sha256>(&MSG).unwrap()
            })
        }
        "ecdsa_verify" => {
            let (pub_key, priv_key) = Ecdsa::generate(p256(), &mut rng);
            let sig = priv_key.sign_message_bytes::<Sha256>(&MSG).unwrap();
            time_op(500, || pub_key.verify_message_bytes::<Sha256>(&MSG, &sig))
        }
        // ── ECDH (P-256) ──────────────────────────────────────────────────────
        "ecdh_keygen" => time_op(1000, || Ecdh::generate(p256(), &mut rng)),
        "ecdh_agree" => {
            let (pub_a, _) = Ecdh::generate(p256(), &mut rng);
            let (_, priv_b) = Ecdh::generate(p256(), &mut rng);
            time_op(1000, || priv_b.agree_x_coordinate(&pub_a).unwrap())
        }
        "ecdh_serialize" => {
            let (pub_key, _) = Ecdh::generate(p256(), &mut rng);
            time_op(1000, || pub_key.to_wire_bytes())
        }
        // ── ECIES (P-256) ─────────────────────────────────────────────────────
        "ecies_keygen" => time_op(1000, || Ecies::generate(p256(), &mut rng)),
        "ecies_encrypt" => {
            let (pub_key, _) = Ecies::generate(p256(), &mut rng);
            time_op(500, || {
                pub_key
                    .encrypt(EciesSetup::RECOMMENDED, &MSG, &[], &[], &mut rng)
                    .expect("ECIES encrypt")
            })
        }
        "ecies_decrypt" => {
            let (pub_key, priv_key) = Ecies::generate(p256(), &mut rng);
            let ct = pub_key
                .encrypt(EciesSetup::RECOMMENDED, &MSG, &[], &[], &mut rng)
                .expect("ECIES encrypt");
            time_op(500, || {
                priv_key
                    .decrypt(EciesSetup::RECOMMENDED, &ct, &[], &[])
                    .unwrap()
            })
        }
        // ── EC ElGamal (P-256) ────────────────────────────────────────────────
        "ec_elgamal_keygen" => time_op(1000, || EcElGamal::generate(p256(), &mut rng)),
        "ec_elgamal_encrypt" => {
            let (pub_key, _) = EcElGamal::generate(p256(), &mut rng);
            time_op(500, || pub_key.encrypt(&EC_MSG, &mut rng).unwrap())
        }
        "ec_elgamal_decrypt" => {
            let (pub_key, priv_key) = EcElGamal::generate(p256(), &mut rng);
            let ct = pub_key.encrypt(&EC_MSG, &mut rng).unwrap();
            time_op(500, || priv_key.decrypt(&ct))
        }
        // ── Ed25519 ───────────────────────────────────────────────────────────
        "ed25519_keygen" => time_op(1000, || Ed25519::generate(&mut rng)),
        "ed25519_sign" => {
            let (_, priv_key) = Ed25519::generate(&mut rng);
            time_op(1000, || priv_key.sign_message_bytes(&MSG))
        }
        "ed25519_verify" => {
            let (pub_key, priv_key) = Ed25519::generate(&mut rng);
            let sig = priv_key.sign_message_bytes(&MSG);
            time_op(1000, || pub_key.verify_message_bytes(&MSG, &sig))
        }
        // ── Edwards DH (Ed25519 curve) ────────────────────────────────────────
        "edwards_dh_keygen" => time_op(1000, || EdwardsDh::generate(ed25519_curve(), &mut rng)),
        "edwards_dh_agree" => {
            let (pub_a, _) = EdwardsDh::generate(ed25519_curve(), &mut rng);
            let (_, priv_b) = EdwardsDh::generate(ed25519_curve(), &mut rng);
            time_op(1000, || priv_b.agree_compressed_point(&pub_a).unwrap())
        }
        "edwards_dh_serialize" => {
            let (pub_key, _) = EdwardsDh::generate(ed25519_curve(), &mut rng);
            time_op(1000, || pub_key.to_wire_bytes())
        }
        // ── Edwards ElGamal (Ed25519 curve) ───────────────────────────────────
        "edwards_elgamal_keygen" => {
            time_op(1000, || EdwardsElGamal::generate(ed25519_curve(), &mut rng))
        }
        "edwards_elgamal_encrypt" => {
            let (pub_key, _) = EdwardsElGamal::generate(ed25519_curve(), &mut rng);
            time_op(500, || pub_key.encrypt_int(7, &mut rng))
        }
        "edwards_elgamal_decrypt" => {
            let (pub_key, priv_key) = EdwardsElGamal::generate(ed25519_curve(), &mut rng);
            let ct = pub_key.encrypt_int(7, &mut rng);
            time_op(500, || priv_key.decrypt_int(&ct, 32).unwrap())
        }
        // ── DSA (1024-bit) ────────────────────────────────────────────────────
        "dsa_keygen_1024" => time_op(10, || {
            let params =
                Dsa::generate_params(&mut rng, FfcParameterSize::L1024N160, FfcHash::Sha256)
                    .unwrap();
            Dsa::generate(&params, &mut rng)
        }),
        "dsa_sign_1024" => {
            let params =
                Dsa::generate_params(&mut rng, FfcParameterSize::L1024N160, FfcHash::Sha256)
                    .unwrap();
            let (_, priv_key) = Dsa::generate(&params, &mut rng);
            time_op(100, || priv_key.sign_message_bytes::<Sha256>(&MSG).unwrap())
        }
        "dsa_verify_1024" => {
            let params =
                Dsa::generate_params(&mut rng, FfcParameterSize::L1024N160, FfcHash::Sha256)
                    .unwrap();
            let (pub_key, priv_key) = Dsa::generate(&params, &mut rng);
            let sig = priv_key.sign_message_bytes::<Sha256>(&MSG).unwrap();
            time_op(100, || pub_key.verify_message_bytes::<Sha256>(&MSG, &sig))
        }
        // ── ElGamal (1024-bit) ────────────────────────────────────────────────
        "elgamal_keygen_1024" => time_op(5, || {
            ElGamal::generate(&mut rng, FfcParameterSize::L1024N160, FfcHash::Sha256).unwrap()
        }),
        "elgamal_encrypt_1024" => {
            let (pub_key, _) =
                ElGamal::generate(&mut rng, FfcParameterSize::L1024N160, FfcHash::Sha256).unwrap();
            time_op(100, || pub_key.encrypt(&MSG, &mut rng).unwrap())
        }
        "elgamal_decrypt_1024" => {
            let (pub_key, priv_key) =
                ElGamal::generate(&mut rng, FfcParameterSize::L1024N160, FfcHash::Sha256).unwrap();
            let ct = pub_key.encrypt(&MSG, &mut rng).unwrap();
            time_op(100, || priv_key.decrypt(&ct))
        }
        // ── Paillier (1024-bit) ───────────────────────────────────────────────
        "paillier_keygen_1024" => time_op(20, || Paillier::generate(&mut rng, 1024).unwrap()),
        "paillier_encrypt_1024" => {
            let (pub_key, _) = Paillier::generate(&mut rng, 1024).unwrap();
            time_op(30, || pub_key.encrypt(&MSG, &mut rng).unwrap())
        }
        "paillier_decrypt_1024" => {
            let (pub_key, priv_key) = Paillier::generate(&mut rng, 1024).unwrap();
            let ct = pub_key.encrypt(&MSG, &mut rng).unwrap();
            time_op(30, || priv_key.decrypt(&ct))
        }
        "paillier_rerandomize_1024" => {
            let (pub_key, _) = Paillier::generate(&mut rng, 1024).unwrap();
            let ct = pub_key.encrypt(&MSG, &mut rng).unwrap();
            time_op(50, || pub_key.rerandomize(&ct, &mut rng).unwrap())
        }
        "paillier_add_1024" => {
            let (pub_key, priv_key) = Paillier::generate(&mut rng, 1024).unwrap();
            let ct_a = pub_key.encrypt(&MSG, &mut rng).unwrap();
            let ct_b = pub_key.encrypt(&[0x01], &mut rng).unwrap();
            let ms = time_op(2000, || pub_key.add_ciphertexts(&ct_a, &ct_b).unwrap());
            // The sum that was timed decrypts to the sum of the plaintexts.
            let combined = pub_key.add_ciphertexts(&ct_a, &ct_b).unwrap();
            let expected = BigUint::from_be_bytes(&MSG).add(&BigUint::from_u64(1));
            assert_eq!(priv_key.decrypt(&combined), Some(expected.to_be_bytes()));
            ms
        }
        // ── Cocks (1024-bit) ──────────────────────────────────────────────────
        "cocks_keygen_1024" => time_op(20, || Cocks::generate(&mut rng, 1024).unwrap()),
        "cocks_encrypt_1024" => {
            let (pub_key, _) = Cocks::generate(&mut rng, 1024).unwrap();
            time_op(300, || pub_key.encrypt(&MSG).unwrap())
        }
        "cocks_decrypt_1024" => {
            let (pub_key, priv_key) = Cocks::generate(&mut rng, 1024).unwrap();
            let ct = pub_key.encrypt(&MSG).unwrap();
            time_op(1500, || priv_key.decrypt(&ct))
        }
        // ── Rabin (1024-bit) ──────────────────────────────────────────────────
        "rabin_keygen_1024" => time_op(20, || Rabin::generate(&mut rng, 1024).unwrap()),
        "rabin_encrypt_1024" => {
            let (pub_key, _) = Rabin::generate(&mut rng, 1024).unwrap();
            time_op(5000, || pub_key.encrypt(&MSG).unwrap())
        }
        "rabin_decrypt_1024" => {
            let (pub_key, priv_key) = Rabin::generate(&mut rng, 1024).unwrap();
            let ct = pub_key.encrypt(&MSG).unwrap();
            time_op(200, || priv_key.decrypt(&ct).unwrap())
        }
        // ── Schmidt-Samoa (1024-bit) ──────────────────────────────────────────
        "schmidt_samoa_keygen_1024" => {
            time_op(20, || SchmidtSamoa::generate(&mut rng, 1024).unwrap())
        }
        "schmidt_samoa_encrypt_1024" => {
            let (pub_key, _) = SchmidtSamoa::generate(&mut rng, 1024).unwrap();
            time_op(300, || pub_key.encrypt(&MSG).unwrap())
        }
        "schmidt_samoa_decrypt_1024" => {
            let (pub_key, priv_key) = SchmidtSamoa::generate(&mut rng, 1024).unwrap();
            let ct = pub_key.encrypt(&MSG).unwrap();
            time_op(1000, || priv_key.decrypt(&ct))
        }
        // ── Families whose names carry the parameter set ──────────────────────
        rsa if rsa.starts_with("rsa_") => rsa_ms(rsa, &mut rng),
        x25519 if x25519.starts_with("x25519_") => x25519_ms(x25519, &mut rng),
        x448 if x448.starts_with("x448_") => x448_ms(x448, &mut rng),
        mlkem if mlkem.starts_with("mlkem") => mlkem_ms(mlkem, &mut rng),
        mldsa if mldsa.starts_with("mldsa") => mldsa_ms(mldsa, &mut rng),
        ntru if ntru.starts_with("ntruh") => ntru_kem_ms(ntru, &mut rng),
        ees if ees.starts_with("ntruees") => ntru_ees_ms(ees, &mut rng),
        uov if uov.starts_with("uov_") => uov_ms(uov, &mut rng),
        hqc if hqc.starts_with("hqc_") => hqc_ms(hqc, &mut rng),
        _ => unknown_operation(&op),
    };

    println!("{:.6}", ms);
}

/// `rsa_<operation>_<bits>`: operation `keygen`, `encrypt`, `decrypt`, `sign`
/// or `verify`; bits `1024` or `2048`. Encryption is RSAES-OAEP and signing
/// RSASSA-PSS, both with SHA-256.
fn rsa_ms(op: &str, rng: &mut CtrDrbgAes256) -> f64 {
    let fields: Vec<&str> = op.split('_').collect();
    let ["rsa", operation, bits] = fields[..] else {
        unknown_operation(op)
    };
    // Base iteration counts: [keygen, encrypt, decrypt, sign, verify].
    let (bits, [keygen, encrypt, decrypt, sign, verify]) = match bits {
        "1024" => (1024, [10, 1000, 100, 100, 1000]),
        "2048" => (2048, [3, 500, 20, 20, 200]),
        _ => unknown_operation(op),
    };
    match operation {
        "keygen" => time_op(keygen, || Rsa::generate(rng, bits).unwrap()),
        "encrypt" => {
            let (pub_key, _) = Rsa::generate(rng, bits).unwrap();
            time_op(encrypt, || {
                RsaOaep::<Sha256>::encrypt(&pub_key, OAEP_LABEL, &MSG, &OAEP_SEED).unwrap()
            })
        }
        "decrypt" => {
            let (pub_key, priv_key) = Rsa::generate(rng, bits).unwrap();
            let ct = RsaOaep::<Sha256>::encrypt(&pub_key, OAEP_LABEL, &MSG, &OAEP_SEED).unwrap();
            time_op(decrypt, || {
                RsaOaep::<Sha256>::decrypt(&priv_key, OAEP_LABEL, &ct).unwrap()
            })
        }
        "sign" => {
            let (_, priv_key) = Rsa::generate(rng, bits).unwrap();
            time_op(sign, || {
                RsaPss::<Sha256>::sign(&priv_key, &MSG, &PSS_SALT).unwrap()
            })
        }
        "verify" => {
            let (pub_key, priv_key) = Rsa::generate(rng, bits).unwrap();
            let sig = RsaPss::<Sha256>::sign(&priv_key, &MSG, &PSS_SALT).unwrap();
            time_op(verify, || {
                RsaPss::<Sha256>::verify(&pub_key, &MSG, &sig, PSS_SALT.len())
            })
        }
        _ => unknown_operation(op),
    }
}

/// The four RFC 7748 operations of one Montgomery-curve type: `keygen`,
/// `agree`, `scalar_mult_base` and `scalar_mult`, the last on the curve's
/// base point `$base_u` (RFC 7748 §4.1 and §4.2).
macro_rules! montgomery_dh_ms {
    ($scheme:ty, $len:expr, $base_u:expr, $base_iters:expr, $operation:expr, $op:expr, $rng:expr) => {{
        let base_iters: usize = $base_iters;
        match $operation {
            "keygen" => time_op(base_iters, || <$scheme>::generate($rng)),
            "agree" => {
                let (pub_a, _) = <$scheme>::generate($rng);
                let (_, priv_b) = <$scheme>::generate($rng);
                time_op(base_iters, || priv_b.agree(&pub_a).unwrap())
            }
            "scalar_mult_base" => {
                let mut secret = [0u8; $len];
                $rng.fill_bytes(&mut secret);
                time_op(base_iters, || <$scheme>::scalar_mult_base(&secret))
            }
            "scalar_mult" => {
                let mut secret = [0u8; $len];
                $rng.fill_bytes(&mut secret);
                let mut u = [0u8; $len];
                u[0] = $base_u;
                time_op(base_iters, || <$scheme>::scalar_mult(&secret, &u))
            }
            _ => unknown_operation($op),
        }
    }};
}

/// `x25519_<operation>`.
fn x25519_ms(op: &str, rng: &mut CtrDrbgAes256) -> f64 {
    let operation = op.strip_prefix("x25519_").unwrap_or(op);
    montgomery_dh_ms!(X25519, 32, 9, 2000, operation, op, rng)
}

/// `x448_<operation>`.
fn x448_ms(op: &str, rng: &mut CtrDrbgAes256) -> f64 {
    let operation = op.strip_prefix("x448_").unwrap_or(op);
    montgomery_dh_ms!(X448, 56, 5, 500, operation, op, rng)
}

/// `mlkem<512|768|1024>_<operation>`: operation `keygen`, `encaps` or
/// `decaps`.
fn mlkem_ms(op: &str, rng: &mut CtrDrbgAes256) -> f64 {
    let Some((set, operation)) = op.split_once('_') else {
        unknown_operation(op)
    };
    let (params, base) = match set {
        "mlkem512" => (MlKemParameterSet::MlKem512, 200),
        "mlkem768" => (MlKemParameterSet::MlKem768, 120),
        "mlkem1024" => (MlKemParameterSet::MlKem1024, 80),
        _ => unknown_operation(op),
    };
    match operation {
        "keygen" => time_op(base, || MlKem::keygen(params, rng).unwrap()),
        "encaps" => {
            let (pk, _) = MlKem::keygen(params, rng).unwrap();
            time_op(base, || MlKem::encaps(&pk, rng))
        }
        "decaps" => {
            let (pk, sk) = MlKem::keygen(params, rng).unwrap();
            let (ct, _) = MlKem::encaps(&pk, rng);
            time_op(base, || MlKem::decaps(&sk, &ct).unwrap())
        }
        _ => unknown_operation(op),
    }
}

/// `mldsa<44|65|87>_<operation>`: operation `keygen`, `sign` or `verify`.
fn mldsa_ms(op: &str, rng: &mut CtrDrbgAes256) -> f64 {
    let Some((set, operation)) = op.split_once('_') else {
        unknown_operation(op)
    };
    let (params, base) = match set {
        "mldsa44" => (MlDsaParameterSet::MlDsa44, 120),
        "mldsa65" => (MlDsaParameterSet::MlDsa65, 80),
        "mldsa87" => (MlDsaParameterSet::MlDsa87, 60),
        _ => unknown_operation(op),
    };
    match operation {
        "keygen" => time_op(base, || MlDsa::keygen(params, rng)),
        "sign" => {
            let (_, sk) = MlDsa::keygen(params, rng);
            time_op(MLDSA_SIGN_ITERS_FACTOR * base, || {
                MlDsa::sign(&sk, &MSG, rng).unwrap()
            })
        }
        "verify" => {
            let (pk, sk) = MlDsa::keygen(params, rng);
            let sig = MlDsa::sign(&sk, &MSG, rng).unwrap();
            time_op(base, || MlDsa::verify(&pk, &MSG, &sig))
        }
        _ => unknown_operation(op),
    }
}

/// `ntruhps<509|677|821>_<operation>` and `ntruhrss701_<operation>`, the NTRU
/// KEMs of NIST PQC round 3: operation `keygen`, `encaps` or `decaps`.
fn ntru_kem_ms(op: &str, rng: &mut CtrDrbgAes256) -> f64 {
    /// The three operations of one KEM type, all at one base iteration count.
    macro_rules! kem {
        ($scheme:ty, $base:expr, $operation:expr) => {{
            let base: usize = $base;
            match $operation {
                "keygen" => time_op(base, || <$scheme>::keygen(rng)),
                "encaps" => {
                    let (pk, _) = <$scheme>::keygen(rng);
                    time_op(base, || <$scheme>::encaps(&pk, rng))
                }
                "decaps" => {
                    let (pk, sk) = <$scheme>::keygen(rng);
                    let (ct, _) = <$scheme>::encaps(&pk, rng);
                    time_op(base, || <$scheme>::decaps(&sk, &ct))
                }
                _ => unknown_operation(op),
            }
        }};
    }
    let Some((set, operation)) = op.split_once('_') else {
        unknown_operation(op)
    };
    match set {
        "ntruhps509" => kem!(NtruHps509, 80, operation),
        "ntruhps677" => kem!(NtruHps677, 60, operation),
        "ntruhps821" => kem!(NtruHps821, 40, operation),
        "ntruhrss701" => kem!(NtruHrss701, 60, operation),
        _ => unknown_operation(op),
    }
}

/// `ntruees<set>_<operation>`, NTRUEncrypt of IEEE Std 1363.1-2008 (EESS #1
/// for the product-form set 443ep1): operation `keygen`, `encrypt` or
/// `decrypt`.
fn ntru_ees_ms(op: &str, rng: &mut CtrDrbgAes256) -> f64 {
    /// The three operations of one parameter-set type; encryption and
    /// decryption share a base iteration count.
    macro_rules! ees {
        ($scheme:ty, $keygen_base:expr, $crypt_base:expr, $operation:expr) => {{
            let (keygen_base, crypt_base): (usize, usize) = ($keygen_base, $crypt_base);
            match $operation {
                "keygen" => time_op(keygen_base, || <$scheme>::keygen(rng)),
                "encrypt" => {
                    let (pk, _) = <$scheme>::keygen(rng);
                    time_op(crypt_base, || <$scheme>::encrypt(&pk, &MSG, rng).unwrap())
                }
                "decrypt" => {
                    let (pk, sk) = <$scheme>::keygen(rng);
                    let ct = <$scheme>::encrypt(&pk, &MSG, rng).unwrap();
                    time_op(crypt_base, || <$scheme>::decrypt(&sk, &ct).unwrap())
                }
                _ => unknown_operation(op),
            }
        }};
    }
    let Some((set, operation)) = op.split_once('_') else {
        unknown_operation(op)
    };
    match set {
        "ntruees401ep1" => ees!(NtruEes401Ep1, 20, 40, operation),
        "ntruees443ep1" => ees!(NtruEes443Ep1, 40, 80, operation),
        "ntruees449ep1" => ees!(NtruEes449Ep1, 20, 40, operation),
        "ntruees541ep1" => ees!(NtruEes541Ep1, 20, 40, operation),
        "ntruees677ep1" => ees!(NtruEes677Ep1, 15, 30, operation),
        "ntruees1087ep1" => ees!(NtruEes1087Ep1, 15, 30, operation),
        "ntruees1087ep2" => ees!(NtruEes1087Ep2, 10, 20, operation),
        "ntruees1171ep1" => ees!(NtruEes1171Ep1, 8, 15, operation),
        "ntruees1499ep1" => ees!(NtruEes1499Ep1, 8, 15, operation),
        _ => unknown_operation(op),
    }
}

/// `hqc_<level>_<operation>`: level `1`, `3` or `5`; operation `keygen`,
/// `encaps` or `decaps`.
fn hqc_ms(op: &str, rng: &mut CtrDrbgAes256) -> f64 {
    let fields: Vec<&str> = op.split('_').collect();
    let ["hqc", level, operation] = fields[..] else {
        unknown_operation(op)
    };
    // Base iteration counts follow the dense products of §3.4, which
    // Karatsuba makes grow as n^(log2 3): from the ring lengths, HQC-1's cost
    // about a sixth of HQC-5's and HQC-3's about a half.
    let (params, scale) = match level {
        "1" => (HqcParameterSet::Hqc1, 6),
        "3" => (HqcParameterSet::Hqc3, 2),
        "5" => (HqcParameterSet::Hqc5, 1),
        _ => unknown_operation(op),
    };
    let base = 40 * scale;
    match operation {
        "keygen" => time_op(base, || Hqc::keygen(params, rng)),
        "encaps" => {
            let (pk, _) = Hqc::keygen(params, rng);
            time_op(base, || Hqc::encaps(&pk, rng))
        }
        "decaps" => {
            let (pk, sk) = Hqc::keygen(params, rng);
            let (ct, _) = Hqc::encaps(&pk, rng);
            time_op(base, || Hqc::decaps(&sk, &ct))
        }
        _ => unknown_operation(op),
    }
}

/// `uov_<set>_<variant>_<operation>`: set `ip`, `is`, `iii` or `v`; variant
/// `classic`, `pkc` or `pkcskc`; operation `keygen`, `sign` or `verify`.
fn uov_ms(op: &str, rng: &mut CtrDrbgAes256) -> f64 {
    let fields: Vec<&str> = op.split('_').collect();
    let ["uov", set, variant, operation] = fields[..] else {
        unknown_operation(op)
    };
    // Base iteration counts scale with the work: n²m field products for key
    // generation and a compressed key's ExpandP, and the per-attempt solve
    // for signing, all roughly 10× larger for uov-V than for uov-Ip.
    let (params, scale) = match set {
        "ip" => (UovParameterSet::UovIp, 10),
        "is" => (UovParameterSet::UovIs, 8),
        "iii" => (UovParameterSet::UovIII, 3),
        "v" => (UovParameterSet::UovV, 1),
        _ => unknown_operation(op),
    };
    let variant = match variant {
        "classic" => UovVariant::Classic,
        "pkc" => UovVariant::Pkc,
        "pkcskc" => UovVariant::PkcSkc,
        _ => unknown_operation(op),
    };
    match operation {
        "keygen" => time_op(4 * scale, || Uov::keygen(params, variant, rng)),
        "sign" => {
            let (_, sk) = Uov::keygen(params, variant, rng);
            time_op(40 * scale, || Uov::sign(&sk, &MSG, rng).unwrap())
        }
        "verify" => {
            let (pk, sk) = Uov::keygen(params, variant, rng);
            let sig = Uov::sign(&sk, &MSG, rng).unwrap();
            time_op(40 * scale, || Uov::verify(&pk, &MSG, &sig))
        }
        _ => unknown_operation(op),
    }
}
