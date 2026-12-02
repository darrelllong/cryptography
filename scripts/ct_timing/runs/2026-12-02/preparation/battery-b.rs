// Reduced battery B of 2026-12-02. This text followed lines 73 to 301 of
// scripts/ct_timing/src/main.rs at 4724d82 (its imports, constants,
// statistics, coin and `experiment`, whose preparation is handed the class).

/// The experiment with both fixtures read on every iteration and one of them
/// selected under a mask: before the span the classes differ in data only,
/// never in an instruction or an address.
fn experiment_masked<const N: usize, T>(
    name: &str,
    classes: [&str; 2],
    coin: &mut Coin,
    fixtures: &[[u8; N]; 2],
    mut prepare: impl FnMut(&[u8; N]) -> T,
    run: impl FnMut(&mut T),
) -> bool {
    experiment(
        name,
        classes,
        coin,
        |class| {
            let mask = black_box((class as u8).wrapping_neg());
            let mut selected = [0u8; N];
            for ((out, &a), &b) in selected.iter_mut().zip(&fixtures[0]).zip(&fixtures[1]) {
                *out = a ^ (mask & (a ^ b));
            }
            prepare(&selected)
        },
        run,
    )
}

const SEALED_BYTES: usize = AEAD_MESSAGE_BYTES + 16 + 32;
const WIRE_BYTES: usize = 1088;

fn main() {
    println!("diagnostic battery 4: {MEASUREMENTS} measurements per experiment");
    let mut coin = Coin::new();

    let key = [0x2bu8; 32];
    let message = [0x5au8; 256];
    let reference: [u8; 32] = Hmac::<Sha256>::compute(&key, &message)
        .try_into()
        .expect("HMAC-SHA-256 is 32 bytes");
    let tag_first = { let mut t = reference; t[0] ^= 0xff; t };
    let tag_last = { let mut t = reference; t[31] ^= 0xff; t };
    experiment_masked(
        "control: early-exit compare",
        ["byte 0", "byte 31"],
        &mut coin,
        &[tag_first, tag_last],
        |tag| *tag,
        |tag| { black_box(early_exit_equal(black_box(&reference), tag)); },
    );

    let aead_nonce = [0x5au8; 12];
    let aead_aad = *b"ct_timing associated data";
    let mut aead_message = [0u8; AEAD_MESSAGE_BYTES];
    for (index, byte) in aead_message.iter_mut().enumerate() {
        *byte = (index % 251) as u8;
    }
    let seal = |key: [u8; 32]| {
        let mut body = aead_message;
        let tag = ChaCha20Poly1305::new(&key).encrypt_in_place(&aead_nonce, &aead_aad, &mut body);
        let mut sealed = [0u8; SEALED_BYTES];
        sealed[..AEAD_MESSAGE_BYTES].copy_from_slice(&body);
        sealed[AEAD_MESSAGE_BYTES..AEAD_MESSAGE_BYTES + 16].copy_from_slice(&tag);
        sealed[AEAD_MESSAGE_BYTES + 16..].copy_from_slice(&key);
        sealed
    };
    let open_input = |sealed: &[u8; SEALED_BYTES]| {
        let body: [u8; AEAD_MESSAGE_BYTES] = sealed[..AEAD_MESSAGE_BYTES].try_into().expect("body");
        let tag: [u8; 16] = sealed[AEAD_MESSAGE_BYTES..AEAD_MESSAGE_BYTES + 16].try_into().expect("tag");
        let key: [u8; 32] = sealed[AEAD_MESSAGE_BYTES + 16..].try_into().expect("key");
        (body, tag, ChaCha20Poly1305::new(&key))
    };
    let two_keys = [seal(FIXED_KEY), seal(OTHER_KEY)];
    let one_key = [seal(FIXED_KEY), seal(FIXED_KEY)];
    let other_key = [seal(OTHER_KEY), seal(OTHER_KEY)];

    experiment(
        "A8 AEAD two keys, indexed",
        ["fixed key", "other key"],
        &mut coin,
        |class| open_input(&two_keys[class]),
        |(body, tag, cipher)| { black_box(cipher.decrypt_in_place(&aead_nonce, &aead_aad, body, tag)); },
    );
    experiment(
        "A9 AEAD one key, indexed",
        ["fixed key", "fixed key"],
        &mut coin,
        |class| open_input(&one_key[class]),
        |(body, tag, cipher)| { black_box(cipher.decrypt_in_place(&aead_nonce, &aead_aad, body, tag)); },
    );
    experiment_masked(
        "M1 AEAD two keys, masked",
        ["fixed key", "other key"],
        &mut coin,
        &two_keys,
        open_input,
        |(body, tag, cipher)| { black_box(cipher.decrypt_in_place(&aead_nonce, &aead_aad, body, tag)); },
    );
    experiment_masked(
        "M2 AEAD one key, masked",
        ["fixed key", "fixed key"],
        &mut coin,
        &one_key,
        open_input,
        |(body, tag, cipher)| { black_box(cipher.decrypt_in_place(&aead_nonce, &aead_aad, body, tag)); },
    );
    experiment_masked(
        "M2' AEAD other key, masked",
        ["other key", "other key"],
        &mut coin,
        &other_key,
        open_input,
        |(body, tag, cipher)| { black_box(cipher.decrypt_in_place(&aead_nonce, &aead_aad, body, tag)); },
    );

    let mut drbg_seed = [0u8; 48];
    drbg_seed[..SEED.len()].copy_from_slice(&SEED);
    drbg_seed[SEED.len()..].copy_from_slice(&FIXED_BLOCK);
    let mut drbg = CtrDrbgAes256::new(&drbg_seed);
    let (public_key, private_key) =
        MlKem::keygen(MlKemParameterSet::MlKem768, &mut drbg).expect("key pair");
    let (ciphertext, _) = MlKem::encaps(&public_key, &mut drbg);
    let good: [u8; WIRE_BYTES] = ciphertext.to_wire_bytes().try_into().expect("ML-KEM-768 ciphertext");
    let mut tampered = good;
    tampered[0] ^= 1;
    let parse = |wire: &[u8; WIRE_BYTES]| {
        MlKemCiphertext::from_wire_bytes(MlKemParameterSet::MlKem768, wire).expect("right length")
    };
    let good_bad = [good, tampered];
    let good_good = [good, good];
    let bad_bad = [tampered, tampered];

    experiment(
        "K5 ML-KEM indexed",
        ["well-formed", "tampered"],
        &mut coin,
        |class| parse(&good_bad[class]),
        |ciphertext| { black_box(MlKem::decaps(&private_key, ciphertext)); },
    );
    experiment(
        "K6 ML-KEM indexed twins",
        ["well-formed", "well-formed"],
        &mut coin,
        |class| parse(&good_good[class]),
        |ciphertext| { black_box(MlKem::decaps(&private_key, ciphertext)); },
    );
    experiment_masked(
        "M3 ML-KEM masked",
        ["well-formed", "tampered"],
        &mut coin,
        &good_bad,
        parse,
        |ciphertext| { black_box(MlKem::decaps(&private_key, ciphertext)); },
    );
    experiment_masked(
        "M4 ML-KEM masked twins",
        ["well-formed", "well-formed"],
        &mut coin,
        &good_good,
        parse,
        |ciphertext| { black_box(MlKem::decaps(&private_key, ciphertext)); },
    );
    experiment_masked(
        "M4' ML-KEM masked tampered twins",
        ["tampered", "tampered"],
        &mut coin,
        &bad_bad,
        parse,
        |ciphertext| { black_box(MlKem::decaps(&private_key, ciphertext)); },
    );
}
