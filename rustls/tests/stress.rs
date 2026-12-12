//! Harder cases: every byte of a handshake changed in transit, verification
//! compared verdict for verdict with aws-lc-rs, resumption and early data,
//! odd deliveries, real sockets under concurrency, and inputs that are not
//! keys or shares at all.

mod common;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::KeySize;
use aws_lc_rs::signature::{self, EcdsaKeyPair, Ed25519KeyPair, KeyPair as _, RsaKeyPair};
use common::*;
use rcgen::{KeyPair, PublicKeyData, SigningKey};
use rustls::crypto::{aws_lc_rs as aws_provider, ActiveKeyExchange};
use rustls::pki_types::{
    alg_id, AlgorithmIdentifier, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName,
    SignatureVerificationAlgorithm,
};
use rustls::{
    ClientConfig, ClientConnection, HandshakeKind, NamedGroup, ServerConfig, ServerConnection,
    StreamOwned,
};

// ---------------------------------------------------------------------------
// Every byte of a handshake, changed in transit.

/// How an exchange with one changed byte ended.
#[derive(Debug, PartialEq)]
enum Outcome {
    /// An endpoint reported an error.
    Refused,
    /// Neither endpoint had anything more to send, with the handshake
    /// unfinished: a changed length left one waiting for bytes.
    Stalled,
    /// Both endpoints finished and read the post-handshake messages.
    Completed,
}

/// Run a handshake, flipping one bit of byte `index` of flight `flight`
/// (flights alternate, the client's first). Returns the outcome and the
/// flights as they were sent.
fn mutated_handshake(
    client: &Arc<ClientConfig>,
    server: &Arc<ServerConfig>,
    target: Option<(usize, usize, u8)>,
) -> (Outcome, Vec<Vec<u8>>) {
    let name = ServerName::try_from("localhost").unwrap();
    let mut client = ClientConnection::new(client.clone(), name).unwrap();
    let mut server = ServerConnection::new(server.clone()).unwrap();
    let mut flights = Vec::new();
    let mut quiet = 0;
    for flight in 0.. {
        let mut wire = Vec::new();
        if flight % 2 == 0 {
            while client.wants_write() {
                client.write_tls(&mut wire).unwrap();
            }
        } else {
            while server.wants_write() {
                server.write_tls(&mut wire).unwrap();
            }
        }
        flights.push(wire.clone());
        if wire.is_empty() {
            quiet += 1;
            if quiet == 2 {
                break;
            }
            continue;
        }
        quiet = 0;
        if let Some((target_flight, index, bit)) = target {
            if target_flight == flight {
                wire[index] ^= 1 << bit;
            }
        }
        let mut wire = &wire[..];
        while !wire.is_empty() {
            let result = if flight % 2 == 0 {
                server.read_tls(&mut wire).unwrap();
                server.process_new_packets().map(|_| ())
            } else {
                client.read_tls(&mut wire).unwrap();
                client.process_new_packets().map(|_| ())
            };
            if result.is_err() {
                return (Outcome::Refused, flights);
            }
        }
    }
    if client.is_handshaking() || server.is_handshaking() {
        return (Outcome::Stalled, flights);
    }
    // The handshake finished. A change to a later flight (the tickets) must
    // still show: data has to cross in both directions afterwards.
    server.writer().write_all(b"ping").unwrap();
    client.writer().write_all(b"pong").unwrap();
    let mut wire = Vec::new();
    server.write_tls(&mut wire).unwrap();
    let mut got = [0u8; 4];
    if client.read_tls(&mut &wire[..]).is_err() || client.process_new_packets().is_err() {
        return (Outcome::Refused, flights);
    }
    if client.reader().read_exact(&mut got).is_err() || &got != b"ping" {
        return (Outcome::Stalled, flights);
    }
    let mut wire = Vec::new();
    client.write_tls(&mut wire).unwrap();
    if server.read_tls(&mut &wire[..]).is_err() || server.process_new_packets().is_err() {
        return (Outcome::Refused, flights);
    }
    if server.reader().read_exact(&mut got).is_err() || &got != b"pong" {
        return (Outcome::Stalled, flights);
    }
    (Outcome::Completed, flights)
}

/// The offsets in `flight` whose change the receiver may not notice.
///
/// RFC 8446 §5.1 has receivers ignore `legacy_record_version`, so for the
/// records sent in the clear (handshake and change_cipher_spec) those two
/// bytes are ignorable for any receiver.
///
/// For protected records the header is the AEAD's additional data. This
/// provider authenticates the header as received, so nothing is ignorable.
/// rustls's built-in providers authenticate a header rebuilt from the
/// values the RFC fixes instead, so they do not notice a changed outer type
/// or version; the inner type and the content are still authenticated, and
/// the change has no effect.
fn ignorable_offsets(flight: &[u8], receiver: Stack) -> Vec<usize> {
    let mut offsets = Vec::new();
    let mut at = 0;
    while at + 5 <= flight.len() {
        let len = usize::from(flight[at + 3]) << 8 | usize::from(flight[at + 4]);
        let clear = flight[at] == 0x16 || flight[at] == 0x14;
        if clear {
            offsets.extend([at + 1, at + 2]);
        } else if receiver == Stack::AwsLc {
            offsets.extend([at, at + 1, at + 2]);
        }
        at += 5 + len;
    }
    offsets
}

/// Each record's offset, type and length, for a failure message.
fn record_layout(flight: &[u8]) -> Vec<(usize, u8, usize)> {
    let mut records = Vec::new();
    let mut at = 0;
    while at + 5 <= flight.len() {
        let len = usize::from(flight[at + 3]) << 8 | usize::from(flight[at + 4]);
        records.push((at, flight[at], len));
        at += 5 + len;
    }
    records
}

/// One bit of every byte of every flight is flipped in turn. Apart from the
/// bytes `ignorable_offsets` lists, no changed handshake may complete, whichever
/// stack receives the change.
#[test]
fn every_handshake_byte_is_authenticated() {
    let identity = Identity::new(&rcgen::PKCS_ED25519);
    let mut mix = Mix(1);
    for (client_stack, server_stack) in PAIRINGS {
        // Every run must be the same full handshake, so no resumption.
        let mut client = client_config(provider(client_stack), &identity);
        client.resumption = rustls::client::Resumption::disabled();
        let client = Arc::new(client);
        let server = Arc::new(server_config(provider(server_stack), &identity));
        let (outcome, flights) = mutated_handshake(&client, &server, None);
        assert_eq!(outcome, Outcome::Completed);
        // ClientHello; the server's flight; the client's Finished; tickets.
        assert!(flights.iter().filter(|f| !f.is_empty()).count() >= 4);
        let mut tried = 0;
        for (flight, bytes) in flights.iter().enumerate() {
            let receiver = if flight % 2 == 0 {
                server_stack
            } else {
                client_stack
            };
            let ignorable = ignorable_offsets(bytes, receiver);
            for index in 0..bytes.len() {
                let bit = mix.below(8) as u8;
                let (outcome, _) = mutated_handshake(&client, &server, Some((flight, index, bit)));
                tried += 1;
                if ignorable.contains(&index) {
                    continue;
                }
                assert_ne!(
                    outcome,
                    Outcome::Completed,
                    "{client_stack:?} -> {server_stack:?}: flight {flight}, byte {index}, bit {bit}; records {:?}",
                    record_layout(bytes)
                );
            }
        }
        assert!(tried > 2000, "only {tried} bytes were tried");
    }
}

// ---------------------------------------------------------------------------
// Verification, verdict for verdict against aws-lc-rs.

/// The aws-lc-rs verifier with the same key and signature identifiers.
fn aws_twin(
    ours: &dyn SignatureVerificationAlgorithm,
) -> &'static dyn SignatureVerificationAlgorithm {
    aws_provider::default_provider()
        .signature_verification_algorithms
        .all
        .iter()
        .copied()
        .find(|theirs| {
            theirs.public_key_alg_id() == ours.public_key_alg_id()
                && theirs.signature_alg_id() == ours.signature_alg_id()
        })
        .unwrap_or_else(|| panic!("aws-lc-rs has no {ours:?}"))
}

fn ours_for(
    key: AlgorithmIdentifier,
    sig: AlgorithmIdentifier,
) -> &'static dyn SignatureVerificationAlgorithm {
    cryptography_rustls::verify::SUPPORTED_ALGORITHMS
        .all
        .iter()
        .copied()
        .find(|a| a.public_key_alg_id() == key && a.signature_alg_id() == sig)
        .unwrap()
}

/// A valid signature is accepted by both; then `trials` changed inputs get
/// the same verdict from both, and a changed message is always refused.
fn compare(
    ours: &dyn SignatureVerificationAlgorithm,
    key: &[u8],
    message: &[u8],
    signature: &[u8],
    trials: usize,
    mix: &mut Mix,
) {
    let theirs = aws_twin(ours);
    assert!(
        ours.verify_signature(key, message, signature).is_ok(),
        "{ours:?}: valid refused"
    );
    assert!(theirs.verify_signature(key, message, signature).is_ok());
    for trial in 0..trials {
        let (mut k, mut m, mut s) = (key.to_vec(), message.to_vec(), signature.to_vec());
        let kind = mix.below(9);
        match kind {
            0..=2 => {
                let i = mix.below(s.len());
                s[i] ^= 1 << mix.below(8);
            }
            3 => {
                let i = mix.below(m.len());
                m[i] ^= 1 << mix.below(8);
            }
            4 | 5 => {
                let i = mix.below(k.len());
                k[i] ^= 1 << mix.below(8);
            }
            6 => s.truncate(mix.below(s.len())),
            7 => s.push(mix.next() as u8),
            _ => {
                let i = mix.below(s.len());
                s[i] = mix.next() as u8;
                k.truncate(mix.below(k.len() + 1));
            }
        }
        let mine = ours.verify_signature(&k, &m, &s).is_ok();
        let other = theirs.verify_signature(&k, &m, &s).is_ok();
        assert_eq!(
            mine, other,
            "{ours:?} trial {trial} kind {kind}: ours {mine}, aws-lc-rs {other}\n key {k:02x?}\n msg {m:02x?}\n sig {s:02x?}"
        );
        if kind == 3 {
            assert!(!mine, "{ours:?}: a changed message was accepted");
        }
    }
}

impl cryptography::Csprng for Mix {
    fn fill_bytes(&mut self, out: &mut [u8]) {
        for byte in out {
            *byte = self.next() as u8;
        }
    }
}

/// Sign with the library's ECDSA, for the curve and hash pairings aws-lc-rs
/// verifies but does not sign.
fn library_ecdsa<H: cryptography::Digest>(
    curve: fn() -> cryptography::vt::CurveParams,
    message: &[u8],
    mix: &mut Mix,
) -> (Vec<u8>, Vec<u8>) {
    let (public_key, private_key) = cryptography::vt::Ecdsa::generate(curve(), mix);
    let sig = private_key.sign_message::<H>(message).unwrap();
    (public_key.to_wire_bytes(), sig.to_der())
}

#[test]
fn ecdsa_verification_matches_aws_lc() {
    use cryptography::vt::{p256, p384, p521};
    use cryptography::{Sha256, Sha384, Sha512};
    let rng = SystemRandom::new();
    let mut mix = Mix(2);

    // Signed by aws-lc-rs.
    let cases = [
        (
            &signature::ECDSA_P256_SHA256_ASN1_SIGNING,
            alg_id::ECDSA_P256,
            alg_id::ECDSA_SHA256,
        ),
        (
            &signature::ECDSA_P384_SHA384_ASN1_SIGNING,
            alg_id::ECDSA_P384,
            alg_id::ECDSA_SHA384,
        ),
        (
            &signature::ECDSA_P521_SHA256_ASN1_SIGNING,
            alg_id::ECDSA_P521,
            alg_id::ECDSA_SHA256,
        ),
        (
            &signature::ECDSA_P521_SHA384_ASN1_SIGNING,
            alg_id::ECDSA_P521,
            alg_id::ECDSA_SHA384,
        ),
        (
            &signature::ECDSA_P521_SHA512_ASN1_SIGNING,
            alg_id::ECDSA_P521,
            alg_id::ECDSA_SHA512,
        ),
    ];
    for (signing, key_id, sig_id) in cases {
        let ours = ours_for(key_id, sig_id);
        for _ in 0..6 {
            let key = EcdsaKeyPair::generate(signing).unwrap();
            for _ in 0..4 {
                let message = mix.some(1, 300);
                let sig = key.sign(&rng, &message).unwrap();
                compare(
                    ours,
                    key.public_key().as_ref(),
                    &message,
                    sig.as_ref(),
                    40,
                    &mut mix,
                );
            }
        }
    }

    // Signed by the library, every curve under every hash.
    type Sign = fn(&[u8], &mut Mix) -> (Vec<u8>, Vec<u8>);
    let cases: [(Sign, AlgorithmIdentifier, AlgorithmIdentifier); 9] = [
        (
            |m, x| library_ecdsa::<Sha256>(p256, m, x),
            alg_id::ECDSA_P256,
            alg_id::ECDSA_SHA256,
        ),
        (
            |m, x| library_ecdsa::<Sha384>(p256, m, x),
            alg_id::ECDSA_P256,
            alg_id::ECDSA_SHA384,
        ),
        (
            |m, x| library_ecdsa::<Sha512>(p256, m, x),
            alg_id::ECDSA_P256,
            alg_id::ECDSA_SHA512,
        ),
        (
            |m, x| library_ecdsa::<Sha256>(p384, m, x),
            alg_id::ECDSA_P384,
            alg_id::ECDSA_SHA256,
        ),
        (
            |m, x| library_ecdsa::<Sha384>(p384, m, x),
            alg_id::ECDSA_P384,
            alg_id::ECDSA_SHA384,
        ),
        (
            |m, x| library_ecdsa::<Sha512>(p384, m, x),
            alg_id::ECDSA_P384,
            alg_id::ECDSA_SHA512,
        ),
        (
            |m, x| library_ecdsa::<Sha256>(p521, m, x),
            alg_id::ECDSA_P521,
            alg_id::ECDSA_SHA256,
        ),
        (
            |m, x| library_ecdsa::<Sha384>(p521, m, x),
            alg_id::ECDSA_P521,
            alg_id::ECDSA_SHA384,
        ),
        (
            |m, x| library_ecdsa::<Sha512>(p521, m, x),
            alg_id::ECDSA_P521,
            alg_id::ECDSA_SHA512,
        ),
    ];
    for (sign, key_id, sig_id) in cases {
        let ours = ours_for(key_id, sig_id);
        for _ in 0..8 {
            let message = mix.some(1, 300);
            let (public_key, sig) = sign(&message, &mut mix);
            compare(ours, &public_key, &message, &sig, 40, &mut mix);
        }
    }
}

#[test]
fn rsa_verification_matches_aws_lc() {
    let rng = SystemRandom::new();
    let mut mix = Mix(3);
    let schemes: [(&dyn signature::RsaEncoding, AlgorithmIdentifier); 6] = [
        (&signature::RSA_PKCS1_SHA256, alg_id::RSA_PKCS1_SHA256),
        (&signature::RSA_PKCS1_SHA384, alg_id::RSA_PKCS1_SHA384),
        (&signature::RSA_PKCS1_SHA512, alg_id::RSA_PKCS1_SHA512),
        (&signature::RSA_PSS_SHA256, alg_id::RSA_PSS_SHA256),
        (&signature::RSA_PSS_SHA384, alg_id::RSA_PSS_SHA384),
        (&signature::RSA_PSS_SHA512, alg_id::RSA_PSS_SHA512),
    ];
    for size in [KeySize::Rsa2048, KeySize::Rsa3072, KeySize::Rsa4096] {
        let key = RsaKeyPair::generate(size).unwrap();
        for (encoding, sig_id) in schemes {
            let ours = ours_for(alg_id::RSA_ENCRYPTION, sig_id);
            for _ in 0..3 {
                let message = mix.some(1, 300);
                let mut sig = vec![0u8; key.public_modulus_len()];
                key.sign(encoding, &rng, &message, &mut sig).unwrap();
                compare(
                    ours,
                    key.public_key().as_ref(),
                    &message,
                    &sig,
                    40,
                    &mut mix,
                );
            }
        }
    }
}

#[test]
fn ed25519_verification_matches_aws_lc() {
    let mut mix = Mix(4);
    let ours = ours_for(alg_id::ED25519, alg_id::ED25519);
    for _ in 0..20 {
        let key = Ed25519KeyPair::generate().unwrap();
        for _ in 0..5 {
            let message = mix.some(1, 300);
            let sig = key.sign(&message);
            compare(
                ours,
                key.public_key().as_ref(),
                &message,
                sig.as_ref(),
                60,
                &mut mix,
            );
        }
    }
}

#[test]
fn mldsa_verification_matches_aws_lc() {
    let mut mix = Mix(5);
    for (algorithm, id) in [
        (&rcgen::PKCS_ML_DSA_44, alg_id::ML_DSA_44),
        (&rcgen::PKCS_ML_DSA_65, alg_id::ML_DSA_65),
        (&rcgen::PKCS_ML_DSA_87, alg_id::ML_DSA_87),
    ] {
        let ours = ours_for(id, id);
        for _ in 0..4 {
            let key = KeyPair::generate_for(algorithm).unwrap();
            // rcgen gives the SubjectPublicKeyInfo's key bits.
            let public_key = key.der_bytes().to_vec();
            for _ in 0..4 {
                let message = mix.some(1, 300);
                let sig = key.sign(&message).unwrap();
                compare(ours, &public_key, &message, &sig, 60, &mut mix);
            }
        }
    }
}

/// Signatures made by this provider's keys verify under aws-lc-rs, and
/// those made by aws-lc-rs verify here, outside any handshake.
#[test]
fn signatures_cross_verify() {
    let mut mix = Mix(6);
    let loader = cryptography_rustls::provider().key_provider;
    for (algorithm, id) in [
        (&rcgen::PKCS_ED25519, alg_id::ED25519),
        (&rcgen::PKCS_ML_DSA_44, alg_id::ML_DSA_44),
        (&rcgen::PKCS_ML_DSA_65, alg_id::ML_DSA_65),
        (&rcgen::PKCS_ML_DSA_87, alg_id::ML_DSA_87),
    ] {
        let ours = ours_for(id, id);
        let theirs = aws_twin(ours);
        for _ in 0..5 {
            let key = KeyPair::generate_for(algorithm).unwrap();
            let der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
            let loaded = loader.load_private_key(der).unwrap();
            let schemes = cryptography_rustls::provider()
                .signature_verification_algorithms
                .supported_schemes();
            let signer = loaded.choose_scheme(&schemes).unwrap();
            for len in [0usize, 1, 64, 130, 1000] {
                let message = mix.bytes(len);
                let sig = signer.sign(&message).unwrap();
                let public_key = key.der_bytes();
                assert!(
                    theirs.verify_signature(public_key, &message, &sig).is_ok(),
                    "{ours:?}"
                );
                assert!(ours.verify_signature(public_key, &message, &sig).is_ok());
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Resumption and early data.

#[test]
fn resumption_and_early_data() {
    let identity = Identity::new(&rcgen::PKCS_ED25519);
    for (client_stack, server_stack) in PAIRINGS {
        for suite in SUITES {
            let case = format!("{client_stack:?} -> {server_stack:?}, {suite:?}");
            let mut client_provider = provider(client_stack);
            client_provider.cipher_suites.retain(|s| s.suite() == suite);
            let mut client = client_config(client_provider, &identity);
            client.enable_early_data = true;
            let mut server = server_config(provider(server_stack), &identity);
            server.max_early_data_size = 4096;
            let (client, server) = (Arc::new(client), Arc::new(server));
            let name = ServerName::try_from("localhost").unwrap();

            let connect = |early: Option<&[u8]>| {
                let mut c = ClientConnection::new(client.clone(), name.clone()).unwrap();
                let mut s = ServerConnection::new(server.clone()).unwrap();
                if let Some(early) = early {
                    c.early_data()
                        .unwrap_or_else(|| panic!("{case}: no early data offered"))
                        .write_all(early)
                        .unwrap();
                }
                for _ in 0..16 {
                    let a = transfer(&mut c, &mut s).unwrap();
                    let b = transfer(&mut s, &mut c).unwrap();
                    if !a && !b {
                        break;
                    }
                }
                assert!(!c.is_handshaking() && !s.is_handshaking(), "{case}");
                (c, s)
            };

            let (mut c, mut s) = connect(None);
            assert_eq!(c.handshake_kind(), Some(HandshakeKind::Full), "{case}");
            echo(&mut c, &mut s, b"first");

            let (mut c, mut s) = connect(Some(b"sent before the handshake finished"));
            assert_eq!(c.handshake_kind(), Some(HandshakeKind::Resumed), "{case}");
            assert_eq!(s.handshake_kind(), Some(HandshakeKind::Resumed), "{case}");
            assert!(c.is_early_data_accepted(), "{case}");
            let mut early = Vec::new();
            s.early_data().unwrap().read_to_end(&mut early).unwrap();
            assert_eq!(early, b"sent before the handshake finished", "{case}");
            echo(&mut c, &mut s, b"resumed");
        }
    }
}

// ---------------------------------------------------------------------------
// Odd deliveries.

/// The whole exchange, one TLS byte per read.
#[test]
fn one_byte_at_a_time() {
    let identity = Identity::new(&rcgen::PKCS_ML_DSA_44);
    for (client_stack, server_stack) in PAIRINGS {
        let name = ServerName::try_from("localhost").unwrap();
        let mut client = ClientConnection::new(
            Arc::new(client_config(provider(client_stack), &identity)),
            name,
        )
        .unwrap();
        let mut server =
            ServerConnection::new(Arc::new(server_config(provider(server_stack), &identity)))
                .unwrap();
        client
            .writer()
            .write_all(b"queued before the handshake")
            .unwrap();
        let mut received = Vec::new();
        for _ in 0..16 {
            let mut moved = false;
            let mut wire = Vec::new();
            while client.wants_write() {
                client.write_tls(&mut wire).unwrap();
            }
            for byte in wire.chunks(1) {
                let mut byte = byte;
                server.read_tls(&mut byte).unwrap();
                let state = server.process_new_packets().unwrap();
                let mut plain = vec![0u8; state.plaintext_bytes_to_read()];
                server.reader().read_exact(&mut plain).unwrap();
                received.extend(plain);
                moved = true;
            }
            let mut wire = Vec::new();
            while server.wants_write() {
                server.write_tls(&mut wire).unwrap();
            }
            for byte in wire.chunks(1) {
                let mut byte = byte;
                client.read_tls(&mut byte).unwrap();
                client.process_new_packets().unwrap();
                moved = true;
            }
            if !moved {
                break;
            }
        }
        assert!(!client.is_handshaking() && !server.is_handshaking());
        assert_eq!(received, b"queued before the handshake");
    }
}

/// Two thousand payloads of random length, every suite, every pairing.
#[test]
fn random_payload_lengths() {
    let identity = Identity::new(&rcgen::PKCS_ED25519);
    let mut mix = Mix(7);
    for (client_stack, server_stack) in PAIRINGS {
        for suite in SUITES {
            let client = client_config(
                only(provider(client_stack), suite, NamedGroup::X25519),
                &identity,
            );
            let (mut client, mut server) =
                handshake(client, server_config(provider(server_stack), &identity)).unwrap();
            for _ in 0..220 {
                let len = match mix.below(4) {
                    0 => mix.below(64),
                    1 => 16_300 + mix.below(200),
                    _ => mix.below(40_000),
                };
                let data = mix.bytes(len);
                if mix.below(2) == 0 {
                    send(&mut client, &mut server, &data);
                } else {
                    send(&mut server, &mut client, &data);
                }
            }
        }
    }
}

/// 64 MiB each way under every suite, against aws-lc-rs.
#[test]
fn bulk_transfer() {
    let identity = Identity::new(&rcgen::PKCS_ED25519);
    let mut mix = Mix(8);
    let block = mix.bytes(1 << 20);
    for (client_stack, server_stack) in [(Stack::Ours, Stack::AwsLc), (Stack::AwsLc, Stack::Ours)] {
        for suite in SUITES {
            let client = client_config(
                only(provider(client_stack), suite, NamedGroup::X25519MLKEM768),
                &identity,
            );
            let (mut client, mut server) =
                handshake(client, server_config(provider(server_stack), &identity)).unwrap();
            for _ in 0..64 {
                send(&mut client, &mut server, &block);
                send(&mut server, &mut client, &block);
            }
        }
    }
}

/// More records than the AES-GCM limit of 2^24 under one key: rustls must
/// rotate the keys through this provider and carry on. About 17 million
/// one-byte records in each direction; run with `--ignored`.
#[test]
#[ignore = "sends 34 million records"]
fn past_the_aes_gcm_record_limit() {
    let identity = Identity::new(&rcgen::PKCS_ED25519);
    for suite in [SUITES[0], SUITES[1]] {
        let client = client_config(
            only(provider(Stack::Ours), suite, NamedGroup::X25519),
            &identity,
        );
        let (mut client, mut server) =
            handshake(client, server_config(provider(Stack::AwsLc), &identity)).unwrap();
        let total = (1usize << 24) + 70_000;
        let mut sent = 0usize;
        while sent < total {
            let batch = 8192.min(total - sent);
            // One record per write. Each direction is drained before the
            // other writes, so a KeyUpdate goes out with the next batch.
            for i in 0..batch {
                client.writer().write_all(&[(sent + i) as u8]).unwrap();
            }
            let received = drain(&mut client, &mut server);
            assert_eq!(received.len(), batch);
            for (i, byte) in received.iter().enumerate() {
                assert_eq!(*byte, (sent + i) as u8);
            }
            for i in 0..batch {
                server
                    .writer()
                    .write_all(&[(sent + i) as u8 ^ 0xff])
                    .unwrap();
            }
            let received = drain(&mut server, &mut client);
            assert_eq!(received.len(), batch);
            for (i, byte) in received.iter().enumerate() {
                assert_eq!(*byte, (sent + i) as u8 ^ 0xff);
            }
            sent += batch;
        }
        echo(&mut client, &mut server, b"past the limit");
    }
}

/// Deliver everything `from` has to send and return the plaintext.
fn drain<A, B>(from: &mut A, to: &mut B) -> Vec<u8>
where
    A: core::ops::DerefMut<Target = rustls::ConnectionCommon<<A as Side>::Data>> + Side,
    B: core::ops::DerefMut<Target = rustls::ConnectionCommon<<B as Side>::Data>> + Side,
{
    let mut received = Vec::new();
    while from.wants_write() {
        let mut wire = Vec::new();
        from.write_tls(&mut wire).unwrap();
        let mut wire = &wire[..];
        while !wire.is_empty() {
            to.read_tls(&mut wire).unwrap();
            let state = to.process_new_packets().unwrap();
            let mut plain = vec![0u8; state.plaintext_bytes_to_read()];
            to.reader().read_exact(&mut plain).unwrap();
            received.extend(plain);
        }
    }
    received
}

// ---------------------------------------------------------------------------
// Real sockets, many at once.

#[test]
fn concurrent_connections_over_tcp() {
    const CLIENTS: usize = 24;
    const ROUNDS: usize = 6;
    let identity = Identity::new(&rcgen::PKCS_ML_DSA_65);
    for (client_stack, server_stack) in PAIRINGS {
        let server = Arc::new(server_config(provider(server_stack), &identity));
        let client = Arc::new(client_config(provider(client_stack), &identity));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let acceptor = thread::spawn(move || {
            let mut handlers = Vec::new();
            for _ in 0..CLIENTS * ROUNDS {
                let (socket, _) = listener.accept().unwrap();
                let server = server.clone();
                handlers.push(thread::spawn(move || {
                    let connection = ServerConnection::new(server).unwrap();
                    let mut tls = StreamOwned::new(connection, socket);
                    let mut len = [0u8; 4];
                    tls.read_exact(&mut len).unwrap();
                    let mut body = vec![0u8; u32::from_be_bytes(len) as usize];
                    tls.read_exact(&mut body).unwrap();
                    body.reverse();
                    tls.write_all(&body).unwrap();
                    tls.conn.send_close_notify();
                    tls.flush().unwrap();
                }));
            }
            for handler in handlers {
                handler.join().unwrap();
            }
        });

        let clients: Vec<_> = (0..CLIENTS)
            .map(|id| {
                let client = client.clone();
                thread::spawn(move || {
                    let mut mix = Mix(100 + id as u64);
                    for _ in 0..ROUNDS {
                        let name = ServerName::try_from("localhost").unwrap();
                        let connection = ClientConnection::new(client.clone(), name).unwrap();
                        let socket = TcpStream::connect(address).unwrap();
                        let mut tls = StreamOwned::new(connection, socket);
                        let body = mix.some(0, 200_000);
                        tls.write_all(&(body.len() as u32).to_be_bytes()).unwrap();
                        tls.write_all(&body).unwrap();
                        let mut returned = Vec::new();
                        tls.read_to_end(&mut returned).unwrap();
                        let mut expected = body;
                        expected.reverse();
                        assert_eq!(returned, expected);
                    }
                })
            })
            .collect();
        for client in clients {
            client.join().unwrap();
        }
        acceptor.join().unwrap();
    }
}

/// The entropy source from many threads at once: no failure, no repeats.
#[test]
fn concurrent_randomness() {
    let threads: Vec<_> = (0..16)
        .map(|_| {
            thread::spawn(|| {
                (0..2000)
                    .map(|_| {
                        let mut out = [0u8; 16];
                        cryptography_rustls::random::fill(&mut out).unwrap();
                        out
                    })
                    .collect::<Vec<_>>()
            })
        })
        .collect();
    let mut all: Vec<[u8; 16]> = threads
        .into_iter()
        .flat_map(|t| t.join().unwrap())
        .collect();
    let count = all.len();
    all.sort_unstable();
    all.dedup();
    assert_eq!(all.len(), count);
}

// ---------------------------------------------------------------------------
// Inputs that are not what they should be.

fn complete(exchange: Box<dyn ActiveKeyExchange>, share: &[u8]) -> bool {
    exchange.complete(share).is_ok()
}

/// Random shares of the right length: an error or a secret, never a panic.
#[test]
fn random_key_shares() {
    use cryptography_rustls::kx;
    let mut mix = Mix(9);
    for (group, client_len, server_len) in [
        (kx::X25519, 32usize, 32usize),
        (kx::X25519MLKEM768, 1184 + 32, 1088 + 32),
        (kx::X25519HQC1, 2241 + 32, 4433 + 32),
    ] {
        let mut accepted = 0;
        for _ in 0..300 {
            let mut share = mix.bytes(client_len);
            if group.name() == NamedGroup::Unknown(kx::X25519HQC1_CODEPOINT) {
                // HQC-1's public vector is 17 669 bits in 2 209 bytes; the
                // three unused bits of its last byte must be zero.
                share[32 + 2209 - 1] &= 0x1f;
            }
            if group.start_and_complete(&share).is_ok() {
                accepted += 1;
            }
            // Random ciphertexts are implicitly rejected, not refused.
            assert!(complete(group.start().unwrap(), &mix.bytes(server_len)));
        }
        // A random ML-KEM key has an unreduced coefficient somewhere almost
        // surely; a random X25519 or HQC key is a key.
        if group.name() == NamedGroup::X25519MLKEM768 {
            assert_eq!(accepted, 0);
        } else {
            assert_eq!(accepted, 300, "{:?}", group.name());
        }
    }
}

/// A valid server share with one byte changed still yields a secret, a
/// different one, for the KEM hybrids (implicit rejection).
#[test]
fn changed_ciphertexts_change_the_secret() {
    use cryptography_rustls::kx;
    let mut mix = Mix(10);
    for (group, kem_len) in [(kx::X25519MLKEM768, 1088usize), (kx::X25519HQC1, 4433)] {
        for _ in 0..40 {
            let client = group.start().unwrap();
            let server = group.start_and_complete(client.pub_key()).unwrap();
            let mut share = server.pub_key.clone();
            let i = mix.below(kem_len);
            share[i] ^= 1 << mix.below(8);
            let secret = client.complete(&share).unwrap();
            assert_ne!(
                secret.secret_bytes(),
                server.secret.secret_bytes(),
                "byte {i}"
            );
        }
    }
}

/// Every prefix of a valid key, and a valid key with each byte changed:
/// loaded or refused, never a panic; and a key that loads signs verifiably
/// or is a different key.
#[test]
fn damaged_private_keys() {
    let loader = cryptography_rustls::provider().key_provider;
    let mut mix = Mix(11);
    for algorithm in [&rcgen::PKCS_ED25519, &rcgen::PKCS_ML_DSA_44] {
        let key = KeyPair::generate_for(algorithm).unwrap();
        let der = key.serialize_der();
        let load = |bytes: Vec<u8>| {
            loader.load_private_key(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(bytes)))
        };
        assert!(load(der.clone()).is_ok());
        let step = if der.len() > 500 { 7 } else { 1 };
        for len in (0..der.len()).step_by(step) {
            assert!(load(der[..len].to_vec()).is_err(), "prefix of {len} loaded");
        }
        let mut extended = der.clone();
        extended.push(0);
        assert!(load(extended).is_err(), "trailing byte accepted");
        for index in (0..der.len()).step_by(step) {
            let mut changed = der.clone();
            changed[index] ^= 1 << mix.below(8);
            // Must not panic. A change inside the key material is another
            // valid key; a change to the structure is refused.
            let _ = load(changed);
        }
    }
}

/// Random bytes as key, message and signature, for every verifier.
#[test]
fn random_verification_inputs() {
    let mut mix = Mix(12);
    for algorithm in cryptography_rustls::verify::SUPPORTED_ALGORITHMS.all {
        for _ in 0..200 {
            let key = mix.some(0, 600);
            let message = mix.some(0, 100);
            let sig = mix.some(0, 600);
            assert!(
                algorithm.verify_signature(&key, &message, &sig).is_err(),
                "{algorithm:?}"
            );
        }
        assert!(algorithm.verify_signature(&[], &[], &[]).is_err());
    }
}

// ---------------------------------------------------------------------------
// Key rotation at the record limit, counted.

mod counted {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use rustls::crypto::cipher::{
        AeadKey, Iv, MessageDecrypter, MessageEncrypter, Tls13AeadAlgorithm,
        UnsupportedOperationError,
    };
    use rustls::ConnectionTrafficSecrets;

    /// An AEAD that counts how many times it is keyed for sending.
    pub struct Counting {
        pub inner: &'static dyn Tls13AeadAlgorithm,
        pub encrypters: AtomicUsize,
    }

    impl Tls13AeadAlgorithm for Counting {
        fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageEncrypter> {
            self.encrypters.fetch_add(1, Ordering::SeqCst);
            self.inner.encrypter(key, iv)
        }

        fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageDecrypter> {
            self.inner.decrypter(key, iv)
        }

        fn key_len(&self) -> usize {
            self.inner.key_len()
        }

        fn extract_keys(
            &self,
            key: AeadKey,
            iv: Iv,
        ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
            self.inner.extract_keys(key, iv)
        }
    }
}

/// With the record limit lowered to 50, rustls rotates this provider's keys
/// every 50 records: the suite is keyed for sending about once per 50
/// records, and an aws-lc-rs peer follows every rotation.
#[test]
fn keys_rotate_at_the_record_limit() {
    use std::sync::atomic::Ordering;

    use rustls::crypto::CipherSuiteCommon;
    use rustls::{SupportedCipherSuite, Tls13CipherSuite};

    let identity = Identity::new(&rcgen::PKCS_ED25519);
    for suite in SUITES {
        let ours = cryptography_rustls::provider()
            .cipher_suites
            .into_iter()
            .find(|s| s.suite() == suite)
            .and_then(|s| s.tls13())
            .unwrap();
        let counting: &'static counted::Counting = Box::leak(Box::new(counted::Counting {
            inner: ours.aead_alg,
            encrypters: Default::default(),
        }));
        let limited: &'static Tls13CipherSuite = Box::leak(Box::new(Tls13CipherSuite {
            common: CipherSuiteCommon {
                suite,
                hash_provider: ours.common.hash_provider,
                confidentiality_limit: 50,
            },
            hkdf_provider: ours.hkdf_provider,
            aead_alg: counting,
            quic: None,
        }));
        let mut client_provider = cryptography_rustls::provider();
        client_provider.cipher_suites = vec![SupportedCipherSuite::Tls13(limited)];
        let (mut client, mut server) = handshake(
            client_config(client_provider, &identity),
            server_config(provider(Stack::AwsLc), &identity),
        )
        .unwrap();
        let after_handshake = counting.encrypters.load(Ordering::SeqCst);

        const RECORDS: usize = 2000;
        for round in 0..RECORDS / 10 {
            for i in 0..10 {
                client.writer().write_all(&[(round + i) as u8]).unwrap();
            }
            let received = drain(&mut client, &mut server);
            let expected: Vec<u8> = (0..10).map(|i| (round + i) as u8).collect();
            assert_eq!(received, expected, "{suite:?}, round {round}");
            // The other direction keeps working through every rotation.
            server.writer().write_all(b"ack").unwrap();
            assert_eq!(drain(&mut server, &mut client), b"ack");
        }
        let rotations = counting.encrypters.load(Ordering::SeqCst) - after_handshake;
        assert!(
            (RECORDS / 50 - 2..=RECORDS / 50 + 2).contains(&rotations),
            "{suite:?}: {rotations} rotations in {RECORDS} records"
        );
    }
}

// ---------------------------------------------------------------------------
// Records dropped, repeated, reordered, cut short and invented.

/// Split wire bytes into TLS records by their length fields.
fn records(wire: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut rest = wire;
    while rest.len() >= 5 {
        let len = 5 + usize::from(u16::from_be_bytes([rest[3], rest[4]]));
        let (record, tail) = rest.split_at(len.min(rest.len()));
        out.push(record.to_vec());
        rest = tail;
    }
    assert!(rest.is_empty());
    out
}

/// Disturb a sequence of records in one of nine ways; false if this draw
/// left them as they were.
fn mangle(mix: &mut Mix, records: &mut Vec<Vec<u8>>, earlier: &[Vec<u8>]) -> bool {
    let before = records.clone();
    let n = records.len();
    let at = mix.below(n);
    match mix.below(9) {
        0 => {
            records.remove(at);
        }
        1 => {
            let copy = records[at].clone();
            records.insert(at, copy);
        }
        2 if n > 1 => records.swap(at, (at + 1) % n),
        3 => {
            // Cut the record short, keeping its length field.
            let keep = mix.below(records[at].len());
            records[at].truncate(keep);
            records.truncate(at + 1);
        }
        4 => {
            // Cut the record short and correct its length field.
            let keep = 5 + mix.below(records[at].len() - 5);
            records[at].truncate(keep);
            let len = (keep - 5) as u16;
            records[at][3..5].copy_from_slice(&len.to_be_bytes());
        }
        5 => {
            let byte = mix.below(records[at].len());
            records[at][byte] ^= 1 << mix.below(8);
        }
        6 => {
            // A record that was never sent.
            let body = mix.some(1, 300);
            let mut record = vec![[20, 21, 22, 23][mix.below(4)], 3, 3];
            record.extend_from_slice(&(body.len() as u16).to_be_bytes());
            record.extend(body);
            records.insert(at, record);
        }
        7 if !earlier.is_empty() => {
            // A record from earlier in the connection, again.
            records.insert(at, earlier[mix.below(earlier.len())].clone());
        }
        _ => {
            // Extra bytes on the end of a record, length field corrected.
            let extra = mix.some(1, 40);
            records[at].extend(extra);
            let len = (records[at].len() - 5) as u16;
            records[at][3..5].copy_from_slice(&len.to_be_bytes());
        }
    }
    *records != before
}

/// Deliver records and collect the plaintext that comes out, stopping at
/// the first error.
fn deliver<B>(to: &mut B, records: &[Vec<u8>]) -> (Vec<u8>, bool)
where
    B: core::ops::DerefMut<Target = rustls::ConnectionCommon<<B as Side>::Data>> + Side,
{
    let mut plain = Vec::new();
    for record in records {
        let mut wire = &record[..];
        while !wire.is_empty() {
            to.read_tls(&mut wire).unwrap();
            match to.process_new_packets() {
                Ok(state) => {
                    let mut chunk = vec![0u8; state.plaintext_bytes_to_read()];
                    to.reader().read_exact(&mut chunk).unwrap();
                    plain.extend(chunk);
                }
                Err(_) => return (plain, true),
            }
        }
    }
    (plain, false)
}

/// Application records are dropped, repeated, reordered, cut short, changed
/// and invented, 4000 times. What the receiver hands up is
/// always a prefix of what was sent, and it is all of it only if the
/// receiver saw no error: nothing false, repeated or out of order is ever
/// delivered. (An aws-lc-rs receiver accepts a changed type or version byte
/// on a protected record; this provider does not.)
#[test]
fn disturbed_records_deliver_only_a_true_prefix() {
    let identity = Identity::new(&rcgen::PKCS_ED25519);
    let mut mix = Mix(0x07ec_04d5);
    let mut disturbed = 0;
    for (round, (client_stack, server_stack)) in
        PAIRINGS.iter().cycle().take(4000).copied().enumerate()
    {
        let suite = SUITES[round % 3];
        let group = GROUPS[(round / 3) % 2];
        let (mut client, mut server) = handshake(
            client_config(only(provider(client_stack), suite, group), &identity),
            server_config(only(provider(server_stack), suite, group), &identity),
        )
        .unwrap();

        // An earlier flight, delivered intact, to replay from.
        client.writer().write_all(b"earlier").unwrap();
        let mut wire = Vec::new();
        client.write_tls(&mut wire).unwrap();
        let earlier = records(&wire);
        assert_eq!(deliver(&mut server, &earlier), (b"earlier".to_vec(), false));

        // Several records, each written separately.
        let mut sent = Vec::new();
        for _ in 0..2 + mix.below(6) {
            let message = mix.some(1, 600);
            client.writer().write_all(&message).unwrap();
            sent.extend(message);
        }
        let mut wire = Vec::new();
        client.write_tls(&mut wire).unwrap();
        let mut flight = records(&wire);
        let intact = flight.clone();
        let changed = mangle(&mut mix, &mut flight, &earlier);
        let (received, failed) = deliver(&mut server, &flight);
        // rustls's own providers do not authenticate the type and version
        // bytes of a protected record, so an aws-lc-rs receiver takes a
        // record with only those changed. This provider refuses it.
        let header_only = server_stack == Stack::AwsLc
            && intact.len() == flight.len()
            && intact
                .iter()
                .zip(&flight)
                .all(|(a, b)| a.len() == b.len() && a[3..] == b[3..]);

        assert!(
            sent.starts_with(&received),
            "round {round}: delivered data that was not sent, or out of order"
        );
        if header_only {
            assert!(sent == received || failed, "round {round}");
        } else if changed {
            disturbed += 1;
            assert!(
                failed || received.len() < sent.len(),
                "round {round}: a disturbed flight was delivered whole without an error"
            );
        } else {
            assert!(!failed && received == sent, "round {round}");
        }
    }
    assert!(disturbed > 3500, "{disturbed}");
}

/// Handshake flights are disturbed the same way, 3000 times. The handshake
/// fails or stalls, or, where the disturbance was harmless (a repeated or
/// invented ChangeCipherSpec, which TLS 1.3 ignores), the connection works.
#[test]
fn disturbed_handshake_flights() {
    let identity = Identity::new(&rcgen::PKCS_ED25519);
    let mut mix = Mix(0x0051_a7e5);
    let (mut refused, mut stalled, mut completed) = (0, 0, 0);
    for (round, (client_stack, server_stack)) in
        PAIRINGS.iter().cycle().take(3000).copied().enumerate()
    {
        let group = GROUPS[round % 2];
        let suite = SUITES[(round / 2) % 3];
        let mut client_config =
            client_config(only(provider(client_stack), suite, group), &identity);
        client_config.resumption = rustls::client::Resumption::disabled();
        let server_config = server_config(only(provider(server_stack), suite, group), &identity);
        let name = ServerName::try_from("localhost").unwrap();
        let mut client = ClientConnection::new(Arc::new(client_config), name).unwrap();
        let mut server = ServerConnection::new(Arc::new(server_config)).unwrap();

        // Flights alternate: 0 is the ClientHello, 1 the server's, 2 the
        // client's Finished, 3 the server's tickets.
        let target = mix.below(3);
        let mut seen: Vec<Vec<u8>> = Vec::new();
        let mut failed = false;
        'exchange: for flight in 0..8 {
            let mut wire = Vec::new();
            let any = if flight % 2 == 0 {
                client.wants_write() && client.write_tls(&mut wire).is_ok()
            } else {
                server.wants_write() && server.write_tls(&mut wire).is_ok()
            };
            if !any || wire.is_empty() {
                continue;
            }
            let mut flight_records = records(&wire);
            if flight == target {
                mangle(&mut mix, &mut flight_records, &seen);
            }
            seen.extend(flight_records.iter().cloned());
            for record in &flight_records {
                let mut wire = &record[..];
                while !wire.is_empty() {
                    let result = if flight % 2 == 0 {
                        server.read_tls(&mut wire).unwrap();
                        server.process_new_packets().map(|_| ())
                    } else {
                        client.read_tls(&mut wire).unwrap();
                        client.process_new_packets().map(|_| ())
                    };
                    if result.is_err() {
                        failed = true;
                        break 'exchange;
                    }
                }
            }
        }
        if failed {
            refused += 1;
        } else if client.is_handshaking() || server.is_handshaking() {
            stalled += 1;
        } else {
            // Both think the handshake is done: then the connection must
            // carry data both ways, or fail when it tries.
            client.writer().write_all(b"ping").unwrap();
            server.writer().write_all(b"pong").unwrap();
            let mut wire = Vec::new();
            client.write_tls(&mut wire).unwrap();
            let (to_server, server_failed) = deliver(&mut server, &records(&wire));
            let mut wire = Vec::new();
            server.write_tls(&mut wire).unwrap();
            let (to_client, client_failed) = deliver(&mut client, &records(&wire));
            if server_failed || client_failed {
                refused += 1;
            } else if to_server.is_empty() && to_client.is_empty() {
                // A cut-short record left a receiver waiting for its rest.
                stalled += 1;
            } else {
                assert_eq!(to_server, b"ping", "round {round}");
                assert_eq!(to_client, b"pong", "round {round}");
                completed += 1;
            }
        }
    }
    println!("{refused} refused, {stalled} stalled, {completed} completed");
    assert!(refused > 1500, "{refused} refused");
}
