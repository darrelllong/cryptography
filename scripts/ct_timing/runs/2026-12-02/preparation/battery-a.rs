// Reduced battery A of 2026-12-02. This text followed lines 73 to 301 of
// scripts/ct_timing/src/main.rs at 4724d82 (its imports, constants,
// statistics, coin and `experiment`, whose preparation is handed the class).
// Round a1 ran A1 to A4 and K1 to K4; a2 added A6 and A7; a3 added A8, A9, K5
// and K6. Each round is its own binary.

/// One page, page-aligned: two of them in an array sit 4096 bytes apart, so
/// a fixture at the start of each has the same offset within its page.
#[repr(C, align(4096))]
struct Page([u8; 4096]);

fn pages() -> Box<[Page; 2]> {
    Box::new([Page([0; 4096]), Page([0; 4096])])
}

fn main() {
    println!("diagnostic battery: {MEASUREMENTS} measurements per experiment");
    let mut coin = Coin::new();

    let key = [0x2bu8; 32];
    let message = [0x5au8; 256];
    let reference: [u8; 32] = Hmac::<Sha256>::compute(&key, &message)
        .try_into()
        .expect("HMAC-SHA-256 is 32 bytes");
    let tag_first = { let mut t = reference; t[0] ^= 0xff; t };
    let tag_last = { let mut t = reference; t[31] ^= 0xff; t };
    experiment(
        "control: early-exit compare",
        ["byte 0", "byte 31"],
        &mut coin,
        |class| if class == 0 { tag_first } else { tag_last },
        |tag| { black_box(early_exit_equal(black_box(&reference), tag)); },
    );

    // AEAD fixtures.
    let aead_nonce = [0x5au8; 12];
    let aead_aad = *b"ct_timing associated data";
    let mut aead_message = vec![0u8; AEAD_MESSAGE_BYTES];
    for (index, byte) in aead_message.iter_mut().enumerate() {
        *byte = (index % 251) as u8;
    }
    let seal = |key: &[u8; 32]| {
        let mut buffer = aead_message.clone();
        let tag = ChaCha20Poly1305::new(key).encrypt_in_place(&aead_nonce, &aead_aad, &mut buffer);
        (buffer, tag)
    };
    let (sealed_body, good_tag) = seal(&FIXED_KEY);
    let (other_body, other_tag) = seal(&OTHER_KEY);
    let twin_body = sealed_body.clone();
    println!(
        "heap fixtures at {:p} {:p} {:p}",
        sealed_body.as_ptr(), other_body.as_ptr(), twin_body.as_ptr()
    );

    experiment(
        "A1 AEAD two keys, heap",
        ["fixed key", "other key"],
        &mut coin,
        |class| {
            let mut body = [0u8; AEAD_MESSAGE_BYTES];
            if class == 0 {
                body.copy_from_slice(&sealed_body);
                (body, good_tag, ChaCha20Poly1305::new(&FIXED_KEY))
            } else {
                body.copy_from_slice(&other_body);
                (body, other_tag, ChaCha20Poly1305::new(&OTHER_KEY))
            }
        },
        |(buffer, tag, cipher)| { black_box(cipher.decrypt_in_place(&aead_nonce, &aead_aad, buffer, tag)); },
    );
    experiment(
        "A2 AEAD one key, heap twins",
        ["fixed key", "fixed key"],
        &mut coin,
        |class| {
            let mut body = [0u8; AEAD_MESSAGE_BYTES];
            if class == 0 {
                body.copy_from_slice(&sealed_body);
                (body, good_tag, ChaCha20Poly1305::new(&FIXED_KEY))
            } else {
                body.copy_from_slice(&twin_body);
                (body, good_tag, ChaCha20Poly1305::new(&FIXED_KEY))
            }
        },
        |(buffer, tag, cipher)| { black_box(cipher.decrypt_in_place(&aead_nonce, &aead_aad, buffer, tag)); },
    );
    let mut two_keys = pages();
    two_keys[0].0[..AEAD_MESSAGE_BYTES].copy_from_slice(&sealed_body);
    two_keys[1].0[..AEAD_MESSAGE_BYTES].copy_from_slice(&other_body);
    let mut one_key = pages();
    one_key[0].0[..AEAD_MESSAGE_BYTES].copy_from_slice(&sealed_body);
    one_key[1].0[..AEAD_MESSAGE_BYTES].copy_from_slice(&sealed_body);
    experiment(
        "A3 AEAD two keys, page apart",
        ["fixed key", "other key"],
        &mut coin,
        |class| {
            let mut body = [0u8; AEAD_MESSAGE_BYTES];
            body.copy_from_slice(&two_keys[class].0[..AEAD_MESSAGE_BYTES]);
            if class == 0 {
                (body, good_tag, ChaCha20Poly1305::new(&FIXED_KEY))
            } else {
                (body, other_tag, ChaCha20Poly1305::new(&OTHER_KEY))
            }
        },
        |(buffer, tag, cipher)| { black_box(cipher.decrypt_in_place(&aead_nonce, &aead_aad, buffer, tag)); },
    );
    experiment(
        "A4 AEAD one key, page apart",
        ["fixed key", "fixed key"],
        &mut coin,
        |class| {
            let mut body = [0u8; AEAD_MESSAGE_BYTES];
            body.copy_from_slice(&one_key[class].0[..AEAD_MESSAGE_BYTES]);
            (body, good_tag, ChaCha20Poly1305::new(&FIXED_KEY))
        },
        |(buffer, tag, cipher)| { black_box(cipher.decrypt_in_place(&aead_nonce, &aead_aad, buffer, tag)); },
    );

    // The same two keys with no branch on the class before the span: body,
    // tag and key are each one of a pair, indexed by the class.
    let tags = [good_tag, other_tag];
    let keys = [FIXED_KEY, OTHER_KEY];
    experiment(
        "A6 AEAD two keys, indexed",
        ["fixed key", "other key"],
        &mut coin,
        |class| {
            let mut body = [0u8; AEAD_MESSAGE_BYTES];
            body.copy_from_slice(&two_keys[class].0[..AEAD_MESSAGE_BYTES]);
            (body, tags[class], ChaCha20Poly1305::new(&keys[class]))
        },
        |(buffer, tag, cipher)| { black_box(cipher.decrypt_in_place(&aead_nonce, &aead_aad, buffer, tag)); },
    );
    // And the reverse: one key, with a branch on the class before the span
    // whose arms build the same value.
    experiment(
        "A7 AEAD one key, branch",
        ["fixed key", "fixed key"],
        &mut coin,
        |class| {
            let mut body = [0u8; AEAD_MESSAGE_BYTES];
            body.copy_from_slice(&one_key[class].0[..AEAD_MESSAGE_BYTES]);
            if black_box(class) == 0 {
                (body, black_box(good_tag), ChaCha20Poly1305::new(black_box(&FIXED_KEY)))
            } else {
                (body, good_tag, ChaCha20Poly1305::new(&FIXED_KEY))
            }
        },
        |(buffer, tag, cipher)| { black_box(cipher.decrypt_in_place(&aead_nonce, &aead_aad, buffer, tag)); },
    );

    // The shape proposed for the harness: a pair of fixtures side by side
    // in one array, the class indexing it, the preparation never seeing the
    // class.
    #[derive(Clone)]
    struct Sealed {
        body: [u8; AEAD_MESSAGE_BYTES],
        tag: [u8; 16],
        key: [u8; 32],
    }
    let sealed = |body: &[u8], tag: [u8; 16], key: [u8; 32]| Sealed {
        body: body.try_into().expect("message length"),
        tag,
        key,
    };
    let pair = [
        sealed(&sealed_body, good_tag, FIXED_KEY),
        sealed(&other_body, other_tag, OTHER_KEY),
    ];
    let same = [pair[0].clone(), pair[0].clone()];
    let open = |fixtures: &[Sealed; 2], name: &str, coin: &mut Coin| {
        experiment(
            name,
            ["first of the pair", "second of the pair"],
            coin,
            |class| {
                let f = &fixtures[class];
                (f.body, f.tag, ChaCha20Poly1305::new(&f.key))
            },
            |(buffer, tag, cipher)| { black_box(cipher.decrypt_in_place(&aead_nonce, &aead_aad, buffer, tag)); },
        )
    };
    open(&pair, "A8 AEAD two keys, array pair", &mut coin);
    open(&same, "A9 AEAD one key, array pair", &mut coin);

    // ML-KEM fixtures.
    let mut drbg_seed = [0u8; 48];
    drbg_seed[..SEED.len()].copy_from_slice(&SEED);
    drbg_seed[SEED.len()..].copy_from_slice(&FIXED_BLOCK);
    let mut drbg = CtrDrbgAes256::new(&drbg_seed);
    let (public_key, private_key) =
        MlKem::keygen(MlKemParameterSet::MlKem768, &mut drbg).expect("key pair");
    let (ciphertext, _) = MlKem::encaps(&public_key, &mut drbg);
    let good_wire = ciphertext.to_wire_bytes();
    let wire_len = good_wire.len();
    let mut tampered_wire = good_wire.clone();
    tampered_wire[0] ^= 1;
    let parse = |wire: &[u8]| {
        MlKemCiphertext::from_wire_bytes(MlKemParameterSet::MlKem768, wire).expect("right length")
    };

    experiment(
        "K1 ML-KEM flip in the loop",
        ["well-formed", "tampered"],
        &mut coin,
        |class| {
            let mut wire = good_wire.clone();
            if class == 1 {
                wire[0] ^= 1;
            }
            parse(&wire)
        },
        |ciphertext| { black_box(MlKem::decaps(&private_key, ciphertext)); },
    );
    let mut good_bad = pages();
    good_bad[0].0[..wire_len].copy_from_slice(&good_wire);
    good_bad[1].0[..wire_len].copy_from_slice(&tampered_wire);
    let mut good_good = pages();
    good_good[0].0[..wire_len].copy_from_slice(&good_wire);
    good_good[1].0[..wire_len].copy_from_slice(&good_wire);
    let mut bad_bad = pages();
    bad_bad[0].0[..wire_len].copy_from_slice(&tampered_wire);
    bad_bad[1].0[..wire_len].copy_from_slice(&tampered_wire);
    experiment(
        "K2 ML-KEM fixtures, page apart",
        ["well-formed", "tampered"],
        &mut coin,
        |class| parse(&good_bad[class].0[..wire_len]),
        |ciphertext| { black_box(MlKem::decaps(&private_key, ciphertext)); },
    );
    let wires = [good_wire.clone(), tampered_wire.clone()];
    let twins = [good_wire.clone(), good_wire.clone()];
    experiment(
        "K5 ML-KEM array pair",
        ["well-formed", "tampered"],
        &mut coin,
        |class| parse(&wires[class]),
        |ciphertext| { black_box(MlKem::decaps(&private_key, ciphertext)); },
    );
    experiment(
        "K6 ML-KEM array twins",
        ["well-formed", "well-formed"],
        &mut coin,
        |class| parse(&twins[class]),
        |ciphertext| { black_box(MlKem::decaps(&private_key, ciphertext)); },
    );
    experiment(
        "K3 ML-KEM well-formed twice",
        ["well-formed", "well-formed"],
        &mut coin,
        |class| parse(&good_good[class].0[..wire_len]),
        |ciphertext| { black_box(MlKem::decaps(&private_key, ciphertext)); },
    );
    experiment(
        "K4 ML-KEM tampered twice",
        ["tampered", "tampered"],
        &mut coin,
        |class| parse(&bad_bad[class].0[..wire_len]),
        |ciphertext| { black_box(MlKem::decaps(&private_key, ciphertext)); },
    );
}
