//! The adapters one at a time: published vectors through rustls's own
//! traits, and the refusals of the key exchange groups.

use cryptography_rustls::{kx, provider, random};
use rustls::crypto::tls13::OkmBlock;
use rustls::crypto::ActiveKeyExchange;
use rustls::{
    CipherSuite, Error, NamedGroup, PeerMisbehaved, SupportedCipherSuite, Tls13CipherSuite,
};

fn hex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .map(|b| (b as char).to_digit(16).unwrap() as u8)
        .collect();
    digits
        .chunks(2)
        .map(|pair| pair[0] << 4 | pair[1])
        .collect()
}

fn suite(name: CipherSuite) -> &'static Tls13CipherSuite {
    provider()
        .cipher_suites
        .into_iter()
        .find_map(|suite| match suite {
            SupportedCipherSuite::Tls13(suite) if suite.common.suite == name => Some(suite),
            _ => None,
        })
        .unwrap()
}

/// FIPS 180-4 "abc", through the transcript-hash interface, with a fork.
#[test]
fn sha256_and_sha384() {
    let sha256 = suite(CipherSuite::TLS13_AES_128_GCM_SHA256)
        .common
        .hash_provider;
    let sha384 = suite(CipherSuite::TLS13_AES_256_GCM_SHA384)
        .common
        .hash_provider;
    let abc256 = hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    let abc384 = hex(
        "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed
         8086072ba1e7cc2358baeca134c825a7",
    );
    for (hash, expected, len) in [(sha256, &abc256, 32), (sha384, &abc384, 48)] {
        assert_eq!(hash.output_len(), len);
        assert_eq!(hash.hash(b"abc").as_ref(), &expected[..]);

        let mut context = hash.start();
        context.update(b"a");
        let mut fork = context.fork();
        context.update(b"bc");
        assert_eq!(context.fork_finish().as_ref(), &expected[..]);
        assert_eq!(context.finish().as_ref(), &expected[..]);
        // The fork kept the state at "a" and is independent of the original.
        fork.update(b"bc");
        assert_eq!(fork.finish().as_ref(), &expected[..]);
    }
}

/// RFC 5869 Appendix A.1, A.2 and A.3 (HKDF-SHA-256) through the suite's
/// key-schedule HKDF.
#[test]
fn hkdf_sha256_rfc5869() {
    let hkdf = suite(CipherSuite::TLS13_AES_128_GCM_SHA256).hkdf_provider;
    let cases = [
        (
            hex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b"),
            hex("000102030405060708090a0b0c"),
            hex("f0f1f2f3f4f5f6f7f8f9"),
            hex(
                "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf
                 34007208d5b887185865",
            ),
        ),
        (
            (0x00u8..=0x4f).collect(),
            (0x60u8..=0xaf).collect(),
            (0xb0u8..=0xff).collect(),
            hex(
                "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c
                 59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71
                 cc30c58179ec3e87c14c01d5c1f3434f1d87",
            ),
        ),
        (
            hex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b"),
            Vec::new(),
            Vec::new(),
            hex(
                "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d
                 9d201395faa4b61a96c8",
            ),
        ),
    ];
    for (ikm, salt, info, okm) in cases {
        let expander = hkdf.extract_from_secret(Some(&salt), &ikm);
        let mut out = vec![0u8; okm.len()];
        // The info is handed over in pieces, as the key schedule does.
        let (first, second) = info.split_at(info.len() / 2);
        expander.expand_slice(&[first, second], &mut out).unwrap();
        assert_eq!(out, okm);
    }
    // More than 255 blocks is refused.
    let expander = hkdf.extract_from_secret(None, b"");
    assert!(expander.expand_slice(&[], &mut [0u8; 255 * 32]).is_ok());
    assert!(expander
        .expand_slice(&[], &mut [0u8; 255 * 32 + 1])
        .is_err());
}

/// RFC 4231 test case 2 (HMAC-SHA-256 and HMAC-SHA-384), through the
/// Finished-message MAC.
#[test]
fn hmac_rfc4231() {
    for (name, expected) in [
        (
            CipherSuite::TLS13_AES_128_GCM_SHA256,
            hex("5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"),
        ),
        (
            CipherSuite::TLS13_AES_256_GCM_SHA384,
            hex(
                "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e
                 8e2240ca5e69e2c78b3239ecfab21649",
            ),
        ),
    ] {
        let hkdf = suite(name).hkdf_provider;
        let tag = hkdf.hmac_sign(&OkmBlock::new(b"Jefe"), b"what do ya want for nothing?");
        assert_eq!(tag.as_ref(), &expected[..], "{name:?}");
    }
}

/// The TLS 1.3 key schedule's first step, checked against RFC 8448 §3: the
/// early secret is HKDF-Extract of 32 zero bytes under a zero salt, and
/// "derived" is expanded from it.
#[test]
fn rfc8448_early_secret() {
    let hkdf = suite(CipherSuite::TLS13_AES_128_GCM_SHA256).hkdf_provider;
    let early = hkdf.extract_from_zero_ikm(None);
    // HkdfLabel for Derive-Secret(., "derived", ""): length 32, the label,
    // and the hash of the empty transcript.
    let empty_hash = hex("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    let mut info = vec![0x00, 0x20, 0x0d];
    info.extend_from_slice(b"tls13 derived");
    info.push(0x20);
    info.extend_from_slice(&empty_hash);
    let mut derived = [0u8; 32];
    early.expand_slice(&[&info], &mut derived).unwrap();
    assert_eq!(
        derived.to_vec(),
        hex("6f2615a108c702c5678f54fc9dbab69716c076189c48250cebeac3576c3611ba")
    );
}

#[test]
fn random_fills_every_length() {
    for len in [0usize, 1, 31, 32, 33, 4096, 100_000] {
        let mut a = vec![0u8; len];
        let mut b = vec![0u8; len];
        random::fill(&mut a).unwrap();
        random::fill(&mut b).unwrap();
        if len >= 16 {
            assert_ne!(a, b, "two draws of {len} bytes agree");
            assert!(a.iter().any(|&byte| byte != 0));
        }
    }
    let secure_random = provider().secure_random;
    let mut out = [0u8; 64];
    secure_random.fill(&mut out).unwrap();
    assert_ne!(out, [0u8; 64]);
}

const INVALID: Error = Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare);

fn complete(exchange: Box<dyn ActiveKeyExchange>, share: &[u8]) -> Result<Vec<u8>, Error> {
    exchange
        .complete(share)
        .map(|secret| secret.secret_bytes().to_vec())
}

/// Both sides of every group reach the same secret, of the right length.
#[test]
fn groups_agree_with_themselves() {
    let hqc = NamedGroup::Unknown(kx::X25519HQC1_CODEPOINT);
    for (group, name, client_len, server_len, secret_len) in [
        (kx::X25519, NamedGroup::X25519, 32, 32, 32),
        (
            kx::X25519MLKEM768,
            NamedGroup::X25519MLKEM768,
            1184 + 32,
            1088 + 32,
            64,
        ),
        (kx::X25519HQC1, hqc, 2241 + 32, 4433 + 32, 64),
    ] {
        assert_eq!(group.name(), name);
        let client = group.start().unwrap();
        assert_eq!(client.group(), name);
        assert_eq!(client.pub_key().len(), client_len, "{name:?}");
        let server = group.start_and_complete(client.pub_key()).unwrap();
        assert_eq!(server.group, name);
        assert_eq!(server.pub_key.len(), server_len, "{name:?}");
        let secret = complete(client, &server.pub_key).unwrap();
        assert_eq!(secret, server.secret.secret_bytes(), "{name:?}");
        assert_eq!(secret.len(), secret_len, "{name:?}");

        // Fresh keys every time.
        let again = group.start().unwrap();
        let other = group.start().unwrap();
        assert_ne!(again.pub_key(), other.pub_key(), "{name:?}");
    }
}

/// A hybrid's X25519 half works as a plain X25519 share.
#[test]
fn hybrid_component_is_x25519() {
    for group in [kx::X25519MLKEM768, kx::X25519HQC1] {
        let client = group.start().unwrap();
        let (name, share) = client.hybrid_component().unwrap();
        assert_eq!(name, NamedGroup::X25519);
        assert_eq!(share, &client.pub_key()[client.pub_key().len() - 32..]);
        let server = kx::X25519.start_and_complete(share).unwrap();
        let secret = client.complete_hybrid_component(&server.pub_key).unwrap();
        assert_eq!(secret.secret_bytes(), server.secret.secret_bytes());
    }
}

/// Shares of the wrong length are refused on both sides.
#[test]
fn wrong_length_shares_are_refused() {
    for (group, client_len, server_len) in [
        (kx::X25519, 32usize, 32usize),
        (kx::X25519MLKEM768, 1184 + 32, 1088 + 32),
        (kx::X25519HQC1, 2241 + 32, 4433 + 32),
    ] {
        for len in [0, 1, 31, 32, 33, client_len - 1, client_len + 1, server_len] {
            if len != client_len {
                let result = group.start_and_complete(&vec![9u8; len]);
                assert_eq!(result.err(), Some(INVALID), "client share of {len}");
            }
        }
        for len in [0, 1, 31, 32, 33, server_len - 1, server_len + 1, client_len] {
            if len != server_len {
                let result = complete(group.start().unwrap(), &vec![9u8; len]);
                assert_eq!(result.err(), Some(INVALID), "server share of {len}");
            }
        }
    }
}

/// RFC 8446 §7.4.2: an X25519 share that yields the all-zero secret is
/// refused. The u-coordinates 0 and 1 are points of small order.
#[test]
fn x25519_small_order_shares_are_refused() {
    let mut one = [0u8; 32];
    one[0] = 1;
    for point in [[0u8; 32], one] {
        assert_eq!(kx::X25519.start_and_complete(&point).err(), Some(INVALID));
        assert_eq!(
            complete(kx::X25519.start().unwrap(), &point).err(),
            Some(INVALID)
        );

        // And as the X25519 half of a hybrid, with a valid KEM half.
        let client = kx::X25519MLKEM768.start().unwrap();
        let mut share = client.pub_key().to_vec();
        share[1184..].copy_from_slice(&point);
        assert_eq!(
            kx::X25519MLKEM768.start_and_complete(&share).err(),
            Some(INVALID)
        );
    }
}

/// FIPS 203 §7.2: an ML-KEM encapsulation key with a coefficient that is not
/// reduced modulo q is refused. Twelve one bits encode 4095 > q = 3329.
#[test]
fn mlkem_unreduced_encapsulation_key_is_refused() {
    let client = kx::X25519MLKEM768.start().unwrap();
    let mut share = client.pub_key().to_vec();
    assert!(kx::X25519MLKEM768.start_and_complete(&share).is_ok());
    share[0] = 0xff;
    share[1] |= 0x0f;
    assert_eq!(
        kx::X25519MLKEM768.start_and_complete(&share).err(),
        Some(INVALID)
    );
}

/// A changed ML-KEM ciphertext does not fail: FIPS 203's implicit rejection
/// gives the client a different secret, and the handshake then fails at
/// Finished.
#[test]
fn mlkem_changed_ciphertext_gives_another_secret() {
    let client = kx::X25519MLKEM768.start().unwrap();
    let server = kx::X25519MLKEM768
        .start_and_complete(client.pub_key())
        .unwrap();
    let mut share = server.pub_key.clone();
    share[100] ^= 1;
    let secret = complete(client, &share).unwrap();
    assert_ne!(secret, server.secret.secret_bytes());
    // The X25519 half was untouched, so the second 32 bytes agree.
    assert_eq!(secret[32..], server.secret.secret_bytes()[32..]);
    assert_ne!(secret[..32], server.secret.secret_bytes()[..32]);
}
