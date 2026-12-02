//! Latency benchmark for variable-time public-key primitives in `cryptography::vt`.
//!
//! This binary reports one-shot operation latency in milliseconds (`ms/op`) for:
//! key generation, encryption/decryption, signing/verification, and agreement.
//! It is intentionally simple so it can be wrapped by Pilot or shell scripts.
//!
//! Usage:
//! - `cargo run --release --bin bench_public_key -- 1024`
//! - `cargo run --release --bin bench_public_key -- 2048 --skip-dsa`
//! - `cargo run --release --bin bench_public_key -- 2048 --skip-elgamal`
//!
//! Notes:
//! - The positional integer argument is finite-field key size in bits.
//! - ElGamal and DSA run over FIPS 186-4 domain parameters, which exist only
//!   at L = 1024 (N = 160) and L = 2048 or 3072 (benchmarked with N = 256);
//!   at any other size they are skipped. Their keygen row includes generating
//!   the domain parameters.
//! - EC/Edwards operations are benchmarked on fixed curves (`p256`, `ed25519`).
//! - Output values are wall-clock durations per operation, not throughput.

use std::io::{self, Write};
use std::time::{Duration, Instant};

use cryptography::public_key::ec_edwards::ed25519 as edwards25519_curve;
use cryptography::public_key::ecies::EciesSetup;
use cryptography::public_key::primes::{FfcHash, FfcParameterSize};
use cryptography::vt::{
    p256, BigUint, Cocks, Dsa, EcElGamal, Ecdh, EcdhPublicKey, Ecdsa, Ecies, Ed25519, EdwardsDh,
    EdwardsDhPublicKey, EdwardsElGamal, ElGamal, Paillier, Rabin, Rsa, RsaOaep, RsaPss,
    SchmidtSamoa,
};
use cryptography::{CtrDrbgAes256, Sha256};

const MESSAGE: [u8; 32] = [0x42; 32];
const EC_MESSAGE: [u8; 16] = [0x24; 16];
const OAEP_LABEL: &[u8] = b"cryptography-rsa-oaep";
// Fixed OAEP/PSS randomness keeps benchmark input deterministic across runs.
const OAEP_SEED: [u8; 32] = [0x11; 32];
const PSS_SALT: [u8; 32] = [0x22; 32];

/// The modulus length, in octets, below which RSAES-OAEP with SHA-256 refuses
/// `MESSAGE`: RFC 8017 §7.1.1 step 1b requires mLen <= k - 2 hLen - 2.
const MIN_MODULUS_OCTETS: usize = MESSAGE.len() + 2 * Sha256::OUTPUT_LEN + 2;

/// The smallest modulus, in bits, this benchmark runs at: the first even
/// length that fills `MIN_MODULUS_OCTETS` octets. `Rsa::generate` takes only
/// even lengths, since it draws two primes of half the length each (FIPS
/// 186-4 B.3.1).
const MIN_MODULUS_BITS: usize = 8 * (MIN_MODULUS_OCTETS - 1) + 2;

/// One table of the report: its heading and its rows, each an operation and
/// the time one call took.
struct Section {
    title: &'static str,
    rows: Vec<(&'static str, Duration)>,
}

fn print_section(section: &Section) {
    println!("{}", section.title);
    for (operation, duration) in &section.rows {
        println!(
            "{operation:<24} {:>10.3} ms",
            duration.as_secs_f64() * 1000.0
        );
    }
    println!();
}

fn announce(stage: &str) {
    println!("{stage}...");
    io::stdout().flush().expect("flush benchmark progress");
}

fn parse_args() -> (usize, bool, bool) {
    let mut bits = 1024usize;
    let mut skip_elgamal = false;
    let mut skip_dsa = false;
    for arg in std::env::args().skip(1) {
        if arg == "--skip-elgamal" {
            skip_elgamal = true;
        } else if arg == "--skip-dsa" {
            skip_dsa = true;
        } else if let Ok(parsed) = arg.parse::<usize>() {
            bits = parsed;
        }
    }
    (bits, skip_elgamal, skip_dsa)
}

fn bench_rsa(rng: &mut CtrDrbgAes256, bits: usize) -> Section {
    announce("Generating RSA key");
    let start = Instant::now();
    let (rsa_public, rsa_private) = Rsa::generate(rng, bits).expect("RSA key generation");
    let rsa_keygen = start.elapsed();

    announce("Measuring RSA OAEP/PSS");
    let start = Instant::now();
    let rsa_ciphertext =
        RsaOaep::<Sha256>::encrypt(&rsa_public, OAEP_LABEL, &MESSAGE, &OAEP_SEED).expect("OAEP");
    let rsa_encrypt = start.elapsed();

    let start = Instant::now();
    let rsa_plaintext =
        RsaOaep::<Sha256>::decrypt(&rsa_private, OAEP_LABEL, &rsa_ciphertext).expect("OAEP");
    let rsa_decrypt = start.elapsed();
    assert_eq!(rsa_plaintext, MESSAGE);

    let start = Instant::now();
    let rsa_signature = RsaPss::<Sha256>::sign(&rsa_private, &MESSAGE, &PSS_SALT).expect("PSS");
    let rsa_sign = start.elapsed();

    let start = Instant::now();
    let rsa_verify =
        RsaPss::<Sha256>::verify(&rsa_public, &MESSAGE, &rsa_signature, PSS_SALT.len());
    let rsa_verify_time = start.elapsed();
    assert!(rsa_verify);

    Section {
        title: "RSA",
        rows: vec![
            ("keygen", rsa_keygen),
            ("oaep encrypt", rsa_encrypt),
            ("oaep decrypt", rsa_decrypt),
            ("pss sign", rsa_sign),
            ("pss verify", rsa_verify_time),
        ],
    }
}

/// The FIPS 186-4 §4.2 pair benchmarked at a finite-field size: `N = 160` for
/// `L = 1024`, `N = 256` for `L = 2048` and `L = 3072`, and none elsewhere.
fn fips186_4_size(bits: usize) -> Option<FfcParameterSize> {
    match bits {
        1024 => Some(FfcParameterSize::L1024N160),
        2048 => Some(FfcParameterSize::L2048N256),
        3072 => Some(FfcParameterSize::L3072N256),
        _ => None,
    }
}

/// A finite-field scheme's section: `None`, with the reason printed, when the
/// caller skipped it or FIPS 186-4 has no domain parameters of `bits` bits.
fn bench_ffc(
    name: &str,
    skip: bool,
    bits: usize,
    bench: impl FnOnce(FfcParameterSize) -> Section,
) -> Option<Section> {
    if skip {
        println!("Skipping {name} benchmark.");
    } else if let Some(size) = fips186_4_size(bits) {
        return Some(bench(size));
    } else {
        println!("Skipping {name} benchmark: FIPS 186-4 has no (L, N) pair with L = {bits}.");
    }
    println!();
    None
}

fn bench_elgamal(rng: &mut CtrDrbgAes256, size: FfcParameterSize) -> Section {
    announce("Generating ElGamal group and key");
    let start = Instant::now();
    let (elgamal_public, elgamal_private) =
        ElGamal::generate(rng, size, FfcHash::Sha256).expect("ElGamal key generation");
    let elgamal_keygen = start.elapsed();

    announce("Measuring ElGamal");
    let start = Instant::now();
    let elgamal_ciphertext = elgamal_public
        .encrypt(&MESSAGE, rng)
        .expect("ElGamal encrypt");
    let elgamal_encrypt = start.elapsed();

    let start = Instant::now();
    let elgamal_plaintext = elgamal_private.decrypt(&elgamal_ciphertext);
    let elgamal_decrypt = start.elapsed();
    assert_eq!(elgamal_plaintext.as_deref(), Some(&MESSAGE[..]));

    Section {
        title: "ElGamal",
        rows: vec![
            ("keygen", elgamal_keygen),
            ("encrypt", elgamal_encrypt),
            ("decrypt", elgamal_decrypt),
        ],
    }
}

fn bench_dsa(rng: &mut CtrDrbgAes256, size: FfcParameterSize) -> Section {
    announce("Generating DSA domain parameters and key");
    let start = Instant::now();
    let params = Dsa::generate_params(rng, size, FfcHash::Sha256).expect("DSA domain parameters");
    let (public, private) = Dsa::generate(&params, rng);
    let keygen = start.elapsed();

    announce("Measuring DSA");
    let start = Instant::now();
    // Use the message-level API so the benchmark follows the same hashing path
    // a normal caller would take.
    let signature = private
        .sign_message_bytes::<Sha256>(&MESSAGE)
        .expect("DSA sign");
    let sign = start.elapsed();

    let start = Instant::now();
    let verified = public.verify_message_bytes::<Sha256>(&MESSAGE, &signature);
    let verify = start.elapsed();
    assert!(verified);

    Section {
        title: "DSA",
        rows: vec![("keygen", keygen), ("sign", sign), ("verify", verify)],
    }
}

fn bench_paillier(rng: &mut CtrDrbgAes256, bits: usize) -> Section {
    announce("Generating Paillier key");
    let start = Instant::now();
    let (paillier_public, paillier_private) =
        Paillier::generate(rng, bits).expect("Paillier key generation");
    let paillier_keygen = start.elapsed();

    announce("Measuring Paillier");
    let start = Instant::now();
    let paillier_ciphertext = paillier_public
        .encrypt(&MESSAGE, rng)
        .expect("Paillier encrypt");
    let paillier_encrypt = start.elapsed();

    let start = Instant::now();
    let paillier_plaintext = paillier_private.decrypt(&paillier_ciphertext);
    let paillier_decrypt = start.elapsed();
    assert_eq!(paillier_plaintext.as_deref(), Some(&MESSAGE[..]));

    let start = Instant::now();
    let rerandomized = paillier_public
        .rerandomize(&paillier_ciphertext, rng)
        .expect("Paillier rerandomize");
    let paillier_rerandomize = start.elapsed();
    assert_eq!(
        paillier_private.decrypt(&rerandomized).as_deref(),
        Some(&MESSAGE[..])
    );

    let other_ciphertext = paillier_public
        .encrypt(&[0x01], rng)
        .expect("Paillier second encrypt");
    let start = Instant::now();
    let combined = paillier_public
        .add_ciphertexts(&paillier_ciphertext, &other_ciphertext)
        .expect("Paillier ciphertexts are in range");
    let paillier_add = start.elapsed();
    let combined_plaintext = paillier_private.decrypt(&combined);
    let expected = BigUint::from_be_bytes(&MESSAGE).add(&BigUint::from_u64(1));
    assert_eq!(combined_plaintext, Some(expected.to_be_bytes()));

    Section {
        title: "Paillier",
        rows: vec![
            ("keygen", paillier_keygen),
            ("encrypt", paillier_encrypt),
            ("decrypt", paillier_decrypt),
            ("rerandomize", paillier_rerandomize),
            ("add ciphertexts", paillier_add),
        ],
    }
}

/// Key generation, one encryption of `MESSAGE` and its decryption, for the
/// schemes whose encryption takes no randomness: Cocks, Rabin and
/// Schmidt-Samoa. The decryption must return `MESSAGE`.
fn bench_deterministic_encryption<Public, Private, Ciphertext>(
    title: &'static str,
    generate: impl FnOnce() -> (Public, Private),
    encrypt: impl FnOnce(&Public) -> Ciphertext,
    decrypt: impl FnOnce(&Private, &Ciphertext) -> Vec<u8>,
) -> Section {
    announce(&format!("Generating {title} key"));
    let start = Instant::now();
    let (public, private) = generate();
    let keygen = start.elapsed();

    announce(&format!("Measuring {title}"));
    let start = Instant::now();
    let ciphertext = encrypt(&public);
    let encrypt = start.elapsed();

    let start = Instant::now();
    let plaintext = decrypt(&private, &ciphertext);
    let decrypt = start.elapsed();
    assert_eq!(plaintext, MESSAGE);

    Section {
        title,
        rows: vec![
            ("keygen", keygen),
            ("encrypt", encrypt),
            ("decrypt", decrypt),
        ],
    }
}

fn bench_ecdh(rng: &mut CtrDrbgAes256) -> Section {
    announce("Generating ECDH key");
    let start = Instant::now();
    let (public_a, private_a) = Ecdh::generate(p256(), rng);
    let keygen = start.elapsed();

    announce("Measuring ECDH");
    let (public_b, private_b) = Ecdh::generate(p256(), rng);
    let start = Instant::now();
    let shared_a = private_a
        .agree_x_coordinate(&public_b)
        .expect("ECDH agree A");
    let agree = start.elapsed();
    let shared_b = private_b
        .agree_x_coordinate(&public_a)
        .expect("ECDH agree B");
    assert_eq!(shared_a, shared_b);
    assert_eq!(shared_a.len(), 32);

    let start = Instant::now();
    let blob = public_a.to_key_blob();
    let recovered = EcdhPublicKey::from_key_blob(&blob).expect("ECDH public roundtrip");
    let serialize = start.elapsed();
    assert_eq!(recovered.to_wire_bytes(), public_a.to_wire_bytes());

    Section {
        title: "ECDH (P-256)",
        rows: vec![
            ("keygen", keygen),
            ("agree", agree),
            ("serialize", serialize),
        ],
    }
}

fn bench_ecdsa(rng: &mut CtrDrbgAes256) -> Section {
    announce("Generating ECDSA key");
    let start = Instant::now();
    let (public, private) = Ecdsa::generate(p256(), rng);
    let keygen = start.elapsed();

    announce("Measuring ECDSA");
    let start = Instant::now();
    let signature = private
        .sign_message_bytes::<Sha256>(&MESSAGE)
        .expect("ECDSA sign");
    let sign = start.elapsed();

    let start = Instant::now();
    let verified = public.verify_message_bytes::<Sha256>(&MESSAGE, &signature);
    let verify = start.elapsed();
    assert!(verified);

    Section {
        title: "ECDSA (P-256)",
        rows: vec![("keygen", keygen), ("sign", sign), ("verify", verify)],
    }
}

fn bench_edwards_dh(rng: &mut CtrDrbgAes256) -> Section {
    announce("Generating Edwards DH key");
    let start = Instant::now();
    let (public_a, private_a) = EdwardsDh::generate(edwards25519_curve(), rng);
    let keygen = start.elapsed();

    announce("Measuring Edwards DH");
    let (public_b, private_b) = EdwardsDh::generate(edwards25519_curve(), rng);
    let start = Instant::now();
    let shared_a = private_a
        .agree_compressed_point(&public_b)
        .expect("Edwards DH agree A");
    let agree = start.elapsed();
    let shared_b = private_b
        .agree_compressed_point(&public_a)
        .expect("Edwards DH agree B");
    assert_eq!(shared_a, shared_b);
    assert_eq!(shared_a.len(), 32);

    let start = Instant::now();
    let blob = public_a.to_key_blob();
    let recovered = EdwardsDhPublicKey::from_key_blob(&blob).expect("Edwards DH public roundtrip");
    let serialize = start.elapsed();
    assert_eq!(recovered.to_wire_bytes(), public_a.to_wire_bytes());

    Section {
        title: "Edwards DH (Ed25519)",
        rows: vec![
            ("keygen", keygen),
            ("agree", agree),
            ("serialize", serialize),
        ],
    }
}

fn bench_ecies(rng: &mut CtrDrbgAes256) -> Section {
    announce("Generating ECIES key");
    let start = Instant::now();
    let (public, private) = Ecies::generate(p256(), rng);
    let keygen = start.elapsed();

    announce("Measuring ECIES");
    let start = Instant::now();
    let ciphertext = public
        .encrypt(EciesSetup::RECOMMENDED, &MESSAGE, &[], &[], rng)
        .expect("ECIES encrypt");
    let encrypt = start.elapsed();

    let start = Instant::now();
    let plaintext = private
        .decrypt(EciesSetup::RECOMMENDED, &ciphertext, &[], &[])
        .expect("ECIES decrypt");
    let decrypt = start.elapsed();
    assert_eq!(plaintext, MESSAGE);

    Section {
        title: "ECIES (P-256)",
        rows: vec![
            ("keygen", keygen),
            ("encrypt", encrypt),
            ("decrypt", decrypt),
        ],
    }
}

fn bench_edwards_elgamal(rng: &mut CtrDrbgAes256) -> Section {
    announce("Generating Edwards ElGamal key");
    let start = Instant::now();
    let (public, private) = EdwardsElGamal::generate(edwards25519_curve(), rng);
    let keygen = start.elapsed();

    announce("Measuring Edwards ElGamal");
    let start = Instant::now();
    let ciphertext = public.encrypt_int(7, rng);
    let encrypt = start.elapsed();

    let start = Instant::now();
    let message = private
        .decrypt_int(&ciphertext, 32)
        .expect("Edwards ElGamal decrypt");
    let decrypt = start.elapsed();
    assert_eq!(message, 7);

    Section {
        title: "Edwards ElGamal (Ed25519)",
        rows: vec![
            ("keygen", keygen),
            ("encrypt", encrypt),
            ("decrypt", decrypt),
        ],
    }
}

fn bench_ed25519(rng: &mut CtrDrbgAes256) -> Section {
    announce("Generating Ed25519 key");
    let start = Instant::now();
    let (public, private) = Ed25519::generate(rng);
    let keygen = start.elapsed();

    announce("Measuring Ed25519");
    let start = Instant::now();
    let signature = private.sign_message_bytes(&MESSAGE);
    let sign = start.elapsed();

    let start = Instant::now();
    let verified = public.verify_message_bytes(&MESSAGE, &signature);
    let verify = start.elapsed();
    assert!(verified);

    Section {
        title: "Ed25519",
        rows: vec![("keygen", keygen), ("sign", sign), ("verify", verify)],
    }
}

fn bench_ec_elgamal(rng: &mut CtrDrbgAes256) -> Section {
    announce("Generating EC ElGamal key");
    let start = Instant::now();
    let (public, private) = EcElGamal::generate(p256(), rng);
    let keygen = start.elapsed();

    announce("Measuring EC ElGamal");
    let start = Instant::now();
    let ciphertext = public
        .encrypt(&EC_MESSAGE, rng)
        .expect("EC ElGamal encrypt");
    let encrypt = start.elapsed();

    let start = Instant::now();
    let plaintext = private.decrypt(&ciphertext).expect("EC ElGamal decrypt");
    let decrypt = start.elapsed();
    assert_eq!(plaintext, EC_MESSAGE);

    Section {
        title: "EC ElGamal (P-256)",
        rows: vec![
            ("keygen", keygen),
            ("encrypt", encrypt),
            ("decrypt", decrypt),
        ],
    }
}

fn main() {
    let (bits, skip_elgamal, skip_dsa) = parse_args();
    if bits < MIN_MODULUS_BITS {
        eprintln!(
            "RSAES-OAEP with SHA-256 requires at least a {MIN_MODULUS_BITS}-bit modulus \
             for the {}-byte benchmark message.",
            MESSAGE.len()
        );
        std::process::exit(2);
    }
    if !bits.is_multiple_of(2) {
        eprintln!("The key size must be even: RSA draws two primes of half that length.");
        std::process::exit(2);
    }
    let mut rng = CtrDrbgAes256::new(&[0x5a; 48]);

    println!("Public-key latency (rump multiprecision backend, {bits}-bit keys)");
    println!();

    // Every scheme is measured before any table is printed. The tables come
    // out in the order of `sections` below, which is not the order measured.
    let rsa = bench_rsa(&mut rng, bits);
    let elgamal = bench_ffc("ElGamal", skip_elgamal, bits, |size| {
        bench_elgamal(&mut rng, size)
    });
    let dsa = bench_ffc("DSA", skip_dsa, bits, |size| bench_dsa(&mut rng, size));
    let paillier = bench_paillier(&mut rng, bits);
    let cocks = bench_deterministic_encryption(
        "Cocks",
        || Cocks::generate(&mut rng, bits).expect("Cocks key generation"),
        |public| public.encrypt(&MESSAGE).expect("Cocks encrypt"),
        |private, ciphertext| private.decrypt(ciphertext),
    );
    let rabin = bench_deterministic_encryption(
        "Rabin",
        || Rabin::generate(&mut rng, bits).expect("Rabin key generation"),
        |public| public.encrypt(&MESSAGE).expect("Rabin encrypt"),
        |private, ciphertext| private.decrypt(ciphertext).expect("Rabin decrypt"),
    );
    let schmidt_samoa = bench_deterministic_encryption(
        "Schmidt-Samoa",
        || SchmidtSamoa::generate(&mut rng, bits).expect("Schmidt-Samoa key generation"),
        |public| public.encrypt(&MESSAGE).expect("Schmidt-Samoa encrypt"),
        |private, ciphertext| private.decrypt(ciphertext),
    );
    let ecdh = bench_ecdh(&mut rng);
    let edwards_dh = bench_edwards_dh(&mut rng);
    let ecdsa = bench_ecdsa(&mut rng);
    let ed25519 = bench_ed25519(&mut rng);
    let ecies = bench_ecies(&mut rng);
    let ec_elgamal = bench_ec_elgamal(&mut rng);
    let edwards_elgamal = bench_edwards_elgamal(&mut rng);

    let sections = [
        Some(rsa),
        elgamal,
        dsa,
        Some(paillier),
        Some(cocks),
        Some(rabin),
        Some(schmidt_samoa),
        Some(ecdh),
        Some(ecdsa),
        Some(edwards_dh),
        Some(ed25519),
        Some(ecies),
        Some(ec_elgamal),
        Some(edwards_elgamal),
    ];
    for section in sections.iter().flatten() {
        print_section(section);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 8017 §7.1.1 step 1b at the boundary: a modulus of
    /// `MIN_MODULUS_BITS` bits takes `MESSAGE`, and the next shorter modulus
    /// that `Rsa::generate` accepts is one octet short and refuses it.
    #[test]
    fn minimum_modulus_is_the_shortest_that_takes_the_message() {
        assert_eq!(MIN_MODULUS_BITS.div_ceil(8), MIN_MODULUS_OCTETS);
        assert_eq!((MIN_MODULUS_BITS - 2).div_ceil(8), MIN_MODULUS_OCTETS - 1);

        let mut rng = CtrDrbgAes256::new(&[0x5a; 48]);
        let (public, private) =
            Rsa::generate(&mut rng, MIN_MODULUS_BITS).expect("RSA key generation");
        let ciphertext = RsaOaep::<Sha256>::encrypt(&public, OAEP_LABEL, &MESSAGE, &OAEP_SEED)
            .expect("the minimum modulus takes the message");
        assert_eq!(
            RsaOaep::<Sha256>::decrypt(&private, OAEP_LABEL, &ciphertext).as_deref(),
            Some(&MESSAGE[..])
        );

        let (short_public, _) =
            Rsa::generate(&mut rng, MIN_MODULUS_BITS - 2).expect("RSA key generation");
        assert!(
            RsaOaep::<Sha256>::encrypt(&short_public, OAEP_LABEL, &MESSAGE, &OAEP_SEED).is_none(),
            "a modulus one octet shorter must refuse the message"
        );
    }
}
