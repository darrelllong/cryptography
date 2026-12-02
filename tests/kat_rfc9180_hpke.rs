//! RFC 9180 (HPKE) through the public API.
//!
//! `tests/vectors/rfc9180_test_vectors.txt` holds the 128 vectors of the file
//! the RFC cites as [TestVectors]. Each is replayed on both sides: a sender
//! whose random source hands out the vector's `ikmE` must produce its `enc`
//! and its ciphertexts, a recipient given `enc` must open them, and both must
//! export its three values. The values below the public API (the scalar
//! `DeriveKeyPair` returns, the key schedule, the nonces) are checked in the
//! module's own tests.
//!
//! RFC 9180 publishes no vectors for DHKEM(P-384, HKDF-SHA384) or for
//! HKDF-SHA384, so their ciphersuites are checked here by round trips. The
//! rest of the file is the refusals, for every KEM.

mod common;

use common::{decode_hex, kat_records, KatRecord};
use cryptography::vt::{
    p256, p384, p521, BigUint, CurveParams, Hpke, HpkeAead, HpkeContext, HpkeKdf, HpkeKem,
    HpkeMode, HpkePrivateKey, HpkePublicKey,
};
use cryptography::Csprng;

const VECTORS: &str = include_str!("vectors/rfc9180_test_vectors.txt");

/// The sequence numbers of a vector's 257 encryptions, of which the vector
/// file keeps the six RFC 9180 Appendix A prints.
const SEQUENCE_NUMBERS: std::ops::RangeInclusive<u64> = 0..=256;

/// Tables 2, 3 and 5 of RFC 9180 §7.
const KEMS: [HpkeKem; 5] = [
    HpkeKem::P256HkdfSha256,
    HpkeKem::P384HkdfSha384,
    HpkeKem::P521HkdfSha512,
    HpkeKem::X25519HkdfSha256,
    HpkeKem::X448HkdfSha512,
];
const KDFS: [HpkeKdf; 3] = [
    HpkeKdf::HkdfSha256,
    HpkeKdf::HkdfSha384,
    HpkeKdf::HkdfSha512,
];
const AEADS: [HpkeAead; 4] = [
    HpkeAead::Aes128Gcm,
    HpkeAead::Aes256Gcm,
    HpkeAead::ChaCha20Poly1305,
    HpkeAead::ExportOnly,
];

const INFO: &[u8] = b"info";
const AAD: &[u8] = b"associated data";
const PSK: &[u8] = b"a pre-shared key of thirty-two octets";
const PSK_ID: &[u8] = b"the identifier of the pre-shared key";

type Vector = KatRecord<'static, Hpke>;

/// The vectors, each under the ciphersuite its `set` line names by `kem_id`,
/// `kdf_id` and `aead_id`.
fn vectors() -> Vec<Vector> {
    kat_records(VECTORS, |set| {
        let ids: Vec<u16> = set
            .split_whitespace()
            .map(|id| u16::from_str_radix(id.trim_start_matches("0x"), 16).expect("an id"))
            .collect();
        let [kem, kdf, aead] = ids[..] else {
            panic!("set {set:?} names three identifiers");
        };
        Hpke::new(
            HpkeKem::from_id(kem).expect("a KEM of Table 2"),
            HpkeKdf::from_id(kdf).expect("a KDF of Table 3"),
            HpkeAead::from_id(aead).expect("an AEAD of Table 5"),
        )
    })
}

fn field(vector: &Vector, name: &str) -> Vec<u8> {
    let hex = vector
        .fields
        .get(name)
        .unwrap_or_else(|| panic!("vector {}: no {name}", vector.count));
    decode_hex(hex)
}

/// A field only some modes have: the PSK inputs and the sender's key.
fn optional_field(vector: &Vector, name: &str) -> Option<Vec<u8>> {
    vector.fields.get(name).map(|hex| decode_hex(hex))
}

/// A source that hands out one fixed value. A sender's setup draws `Nsk`
/// octets, the `ikm` of its ephemeral key pair, and nothing else, so handing
/// out a vector's `ikmE` reproduces its encapsulation.
struct FixedSource(Vec<u8>);

impl Csprng for FixedSource {
    fn fill_bytes(&mut self, out: &mut [u8]) {
        assert_eq!(
            out.len(),
            self.0.len(),
            "an unexpected draw from the source"
        );
        out.copy_from_slice(&self.0);
    }
}

/// The mode numbered `id` in Table 1 over PSK inputs and the sender's key as
/// one side holds it. A mode takes what it uses of them.
fn mode<'a, K>(id: u8, psk: &'a [u8], psk_id: &'a [u8], sender: Option<&'a K>) -> HpkeMode<'a, K> {
    match (id, sender) {
        (0, _) => HpkeMode::Base,
        (1, _) => HpkeMode::Psk { psk, psk_id },
        (2, Some(sender)) => HpkeMode::Auth { sender },
        (3, Some(sender)) => HpkeMode::AuthPsk {
            psk,
            psk_id,
            sender,
        },
        _ => panic!("mode {id} of Table 1 and its sender key"),
    }
}

/// The key pair `DeriveKeyPair(ikm)` gives (§7.1.3).
fn key_pair(kem: HpkeKem, ikm: &[u8]) -> (HpkePrivateKey, HpkePublicKey) {
    kem.derive_key_pair(ikm).expect("a key pair")
}

/// The key pair of role `X` of a vector: `DeriveKeyPair(ikmX)`, checked
/// against its `pkXm` and `skXm`, with the public key deserialized from
/// `pkXm`.
///
/// The vectors give an X25519 or X448 `skXm` as `DeriveKeyPair` returns the
/// scalar, before the clamp of `SerializePrivateKey` (§7.1.2), so there the
/// serialized key is compared with what `skXm` deserializes and serializes
/// to. On a NIST curve it is compared with `skXm` itself.
fn vector_key_pair(vector: &Vector, role: &str) -> (HpkePrivateKey, HpkePublicKey) {
    let kem = vector.params.kem();
    let at = |what: &str| format!("vector {}: {what}{role}m", vector.count);
    let (private, public) = key_pair(kem, &field(vector, &format!("ikm{role}")));
    let pk_m = field(vector, &format!("pk{role}m"));
    let sk_m = field(vector, &format!("sk{role}m"));
    assert_eq!(public.serialize(), pk_m, "{}", at("pk"));
    assert_eq!(private.to_public_key().serialize(), pk_m, "{}", at("pk"));
    match kem {
        HpkeKem::X25519HkdfSha256 | HpkeKem::X448HkdfSha512 => {
            let clamped = HpkePrivateKey::deserialize(kem, &sk_m).expect("Nsk octets");
            assert_eq!(private.serialize(), clamped.serialize(), "{}", at("sk"));
            assert_eq!(clamped.to_public_key().serialize(), pk_m, "{}", at("pk"));
        }
        _ => assert_eq!(private.serialize(), sk_m, "{}", at("sk")),
    }
    let public = HpkePublicKey::deserialize(kem, &pk_m).unwrap_or_else(|| panic!("{}", at("pk")));
    assert_eq!(public.serialize(), pk_m, "{}", at("pk"));
    (private, public)
}

/// Replay every vector of one KEM.
fn replay(kem: HpkeKem) {
    let vectors = vectors();
    let vectors: Vec<&Vector> = vectors
        .iter()
        .filter(|vector| vector.params.kem() == kem)
        .collect();
    assert_eq!(
        vectors.len(),
        32,
        "{kem:?}: two KDFs, four AEADs, four modes"
    );

    for vector in vectors {
        let suite = vector.params;
        let count = vector.count;
        let mode_id: u8 = vector.fields["mode"].parse().expect("a mode");
        let info = field(vector, "info");
        let psk = optional_field(vector, "psk").unwrap_or_default();
        let psk_id = optional_field(vector, "psk_id").unwrap_or_default();
        let (recipient, recipient_public) = vector_key_pair(vector, "R");
        let sender = vector
            .fields
            .contains_key("ikmS")
            .then(|| vector_key_pair(vector, "S"));
        let sender_mode = mode(mode_id, &psk, &psk_id, sender.as_ref().map(|keys| &keys.0));
        let recipient_mode = mode(mode_id, &psk, &psk_id, sender.as_ref().map(|keys| &keys.1));
        let ephemeral = || FixedSource(field(vector, "ikmE"));
        let enc = field(vector, "enc");
        assert_eq!(enc, field(vector, "pkEm"), "vector {count}: pkEm");

        let (sender_enc, mut sender_context) = suite
            .setup_sender(&recipient_public, &info, sender_mode, &mut ephemeral())
            .unwrap_or_else(|| panic!("vector {count}: the sender's context"));
        assert_eq!(sender_enc, enc, "vector {count}: enc");
        let mut recipient_context = suite
            .setup_recipient(&enc, &recipient, &info, recipient_mode)
            .unwrap_or_else(|| panic!("vector {count}: the recipient's context"));

        // The sequence number is part of the nonce, so the encryptions are
        // sealed and opened in order. One the file does not keep is sealed
        // and opened all the same, which is what advances both contexts.
        let encryption = |sequence: u64, part: &str| {
            optional_field(vector, &format!("encryption_{sequence}_{part}"))
        };
        if suite.aead() == HpkeAead::ExportOnly {
            assert!(encryption(0, "ct").is_none(), "vector {count}");
            assert!(sender_context.seal(AAD, b"message").is_none());
            assert!(recipient_context.open(AAD, &[0; 32]).is_none());
        } else {
            for sequence in SEQUENCE_NUMBERS {
                assert_eq!(sender_context.sequence(), sequence, "vector {count}");
                assert_eq!(recipient_context.sequence(), sequence, "vector {count}");
                let aad = encryption(sequence, "aad").unwrap_or_default();
                let plaintext = encryption(sequence, "pt").unwrap_or_default();
                let sealed = sender_context
                    .seal(&aad, &plaintext)
                    .unwrap_or_else(|| panic!("vector {count}: sealing {sequence}"));
                if let Some(ciphertext) = encryption(sequence, "ct") {
                    assert_eq!(sealed, ciphertext, "vector {count}: ct {sequence}");
                }
                assert_eq!(
                    recipient_context.open(&aad, &sealed),
                    Some(plaintext),
                    "vector {count}: pt {sequence}"
                );
            }
            // The single-shot functions of §6.1 on the first encryption.
            let aad = field(vector, "encryption_0_aad");
            let plaintext = field(vector, "encryption_0_pt");
            let ciphertext = field(vector, "encryption_0_ct");
            assert_eq!(
                suite.seal(
                    &recipient_public,
                    &info,
                    &aad,
                    &plaintext,
                    sender_mode,
                    &mut ephemeral()
                ),
                Some((enc.clone(), ciphertext.clone())),
                "vector {count}: Seal"
            );
            assert_eq!(
                suite.open(&enc, &recipient, &info, &aad, &ciphertext, recipient_mode),
                Some(plaintext),
                "vector {count}: Open"
            );
        }

        // Exports do not depend on the sequence number, and both sides make
        // the same ones.
        for index in 0..3 {
            let exporter_context = field(vector, &format!("export_{index}_exporter_context"));
            let len: usize = vector.fields[format!("export_{index}_L").as_str()]
                .parse()
                .expect("an export length");
            let exported = Some(field(vector, &format!("export_{index}_exported_value")));
            assert_eq!(
                sender_context.export(&exporter_context, len),
                exported,
                "vector {count}: the sender's export {index}"
            );
            assert_eq!(
                recipient_context.export(&exporter_context, len),
                exported,
                "vector {count}: the recipient's export {index}"
            );
            // The single-shot functions of §6.2 on the first export, under
            // the export-only AEAD.
            if suite.aead() == HpkeAead::ExportOnly && index == 0 {
                assert_eq!(
                    suite.send_export(
                        &recipient_public,
                        &info,
                        &exporter_context,
                        len,
                        sender_mode,
                        &mut ephemeral()
                    ),
                    Some(enc.clone()).zip(exported.clone()),
                    "vector {count}: SendExport {index}"
                );
                assert_eq!(
                    suite.receive_export(
                        &enc,
                        &recipient,
                        &info,
                        &exporter_context,
                        len,
                        recipient_mode
                    ),
                    exported,
                    "vector {count}: ReceiveExport {index}"
                );
            }
        }
    }
}

#[test]
fn rfc9180_vectors_replay_for_dhkem_p256() {
    replay(HpkeKem::P256HkdfSha256);
}

#[test]
fn rfc9180_vectors_replay_for_dhkem_p521() {
    replay(HpkeKem::P521HkdfSha512);
}

#[test]
fn rfc9180_vectors_replay_for_dhkem_x25519() {
    replay(HpkeKem::X25519HkdfSha256);
}

#[test]
fn rfc9180_vectors_replay_for_dhkem_x448() {
    replay(HpkeKem::X448HkdfSha512);
}

/// A recipient, a sender and a third party of one KEM, with what the tests
/// below hold fixed: `INFO`, and `PSK` and `PSK_ID` in the modes that take
/// them.
struct Parties {
    kem: HpkeKem,
    recipient: HpkePrivateKey,
    recipient_public: HpkePublicKey,
    sender: HpkePrivateKey,
    sender_public: HpkePublicKey,
    other: HpkePrivateKey,
    other_public: HpkePublicKey,
}

impl Parties {
    fn of(kem: HpkeKem) -> Self {
        let (recipient, recipient_public) = key_pair(kem, b"the recipient's ikm");
        let (sender, sender_public) = key_pair(kem, b"the sender's ikm");
        let (other, other_public) = key_pair(kem, b"a third party's ikm");
        Self {
            kem,
            recipient,
            recipient_public,
            sender,
            sender_public,
            other,
            other_public,
        }
    }

    /// The source of a sender's ephemeral key pair: `Nsk` fixed octets.
    fn rng(&self) -> FixedSource {
        FixedSource(vec![0x5a; self.kem.private_key_len()])
    }

    fn sender_mode(&self, mode_id: u8) -> HpkeMode<'_, HpkePrivateKey> {
        mode(mode_id, PSK, PSK_ID, Some(&self.sender))
    }

    fn recipient_mode(&self, mode_id: u8) -> HpkeMode<'_, HpkePublicKey> {
        mode(mode_id, PSK, PSK_ID, Some(&self.sender_public))
    }

    /// The encapsulated key and the two contexts of `suite` in the mode
    /// numbered `mode_id`.
    fn contexts(&self, suite: Hpke, mode_id: u8) -> (Vec<u8>, HpkeContext, HpkeContext) {
        let (enc, sender) = suite
            .setup_sender(
                &self.recipient_public,
                INFO,
                self.sender_mode(mode_id),
                &mut self.rng(),
            )
            .unwrap_or_else(|| panic!("{suite:?} mode {mode_id}: the sender's context"));
        let recipient = suite
            .setup_recipient(&enc, &self.recipient, INFO, self.recipient_mode(mode_id))
            .unwrap_or_else(|| panic!("{suite:?} mode {mode_id}: the recipient's context"));
        (enc, sender, recipient)
    }
}

/// A ciphersuite of `kem` for the tests that do not turn on the KDF.
fn suite_of(kem: HpkeKem, aead: HpkeAead) -> Hpke {
    Hpke::new(kem, HpkeKdf::HkdfSha256, aead)
}

/// The vector file has nothing for DHKEM(P-384, HKDF-SHA384) or for
/// HKDF-SHA384, and RFC 9180's Appendix A prints nothing either. Every
/// ciphersuite with either of them (P-384 under each KDF, each KEM under
/// HKDF-SHA384, with each AEAD) is run in all four modes: two messages
/// sealed and opened in order, an export both sides agree on, and the
/// lengths of Tables 2 and 5. With the 32 ciphersuites of the vector file,
/// that is all 60.
#[test]
fn suites_without_published_vectors_round_trip_in_every_mode() {
    for kem in KEMS {
        let parties = Parties::of(kem);
        let kdfs = match kem {
            HpkeKem::P384HkdfSha384 => &KDFS[..],
            _ => &[HpkeKdf::HkdfSha384],
        };
        for &kdf in kdfs {
            for aead in AEADS {
                for mode_id in 0..4 {
                    round_trip(&parties, Hpke::new(kem, kdf, aead), mode_id);
                }
            }
        }
    }
}

/// One run of `suite` in the mode numbered `mode_id`, for the test above.
fn round_trip(parties: &Parties, suite: Hpke, mode_id: u8) {
    let (enc, mut sender, mut recipient) = parties.contexts(suite, mode_id);
    assert_eq!(enc.len(), suite.kem().enc_len(), "{suite:?}");

    let exported = sender.export(b"exporter context", 80);
    assert_eq!(exported.as_ref().map(Vec::len), Some(80), "{suite:?}");
    assert_eq!(recipient.export(b"exporter context", 80), exported);
    assert_ne!(recipient.export(b"another context", 80), exported);

    if suite.aead() == HpkeAead::ExportOnly {
        return;
    }
    for message in [&b"the first message"[..], b""] {
        let sealed = sender.seal(AAD, message).expect("a sealed message");
        assert_eq!(sealed.len(), message.len() + 16, "{suite:?}: Nt");
        assert_eq!(
            recipient.open(AAD, &sealed).as_deref(),
            Some(message),
            "{suite:?} mode {mode_id}"
        );
    }
    assert_eq!((sender.sequence(), recipient.sequence()), (2, 2));
}

/// A changed ciphertext, a changed tag, a ciphertext too short to hold a
/// tag, the message after the one awaited and other associated data are
/// each refused, and no refusal advances the sequence number: the message
/// the context was waiting for still opens, and so does the next.
#[test]
fn a_changed_ciphertext_or_aad_is_refused_and_does_not_advance_the_sequence() {
    for kem in KEMS {
        let parties = Parties::of(kem);
        for aead in [
            HpkeAead::Aes128Gcm,
            HpkeAead::Aes256Gcm,
            HpkeAead::ChaCha20Poly1305,
        ] {
            let (_, mut sender, mut recipient) = parties.contexts(suite_of(kem, aead), 0);
            let first = sender.seal(AAD, b"the first message").expect("sealed");
            let second = sender.seal(AAD, b"the second message").expect("sealed");

            let mut changed_body = first.clone();
            changed_body[0] ^= 0x01;
            let mut changed_tag = first.clone();
            *changed_tag.last_mut().expect("a tag") ^= 0x80;
            for (aad, refused) in [
                (AAD, &changed_body[..]),
                (AAD, &changed_tag),
                (AAD, &first[..15]),
                (AAD, &[]),
                (AAD, &second),
                (b"other associated data", &first),
            ] {
                assert!(recipient.open(aad, refused).is_none(), "{kem:?} {aead:?}");
                assert_eq!(recipient.sequence(), 0, "{kem:?} {aead:?}");
            }

            assert_eq!(
                recipient.open(AAD, &first).as_deref(),
                Some(&b"the first message"[..])
            );
            assert_eq!(
                recipient.open(AAD, &second).as_deref(),
                Some(&b"the second message"[..])
            );
            assert_eq!(recipient.sequence(), 2, "{kem:?} {aead:?}");
        }
    }
}

/// A recipient's setup with the wrong private key, another `info`, another
/// encapsulated key, another PSK or identifier, another mode or, in the auth
/// modes, another sender's public key succeeds: the KEM and the key schedule
/// cannot tell. The context it gives has another key, so the message does
/// not open.
#[test]
fn a_wrong_key_info_enc_psk_or_mode_cannot_open() {
    for kem in KEMS {
        let parties = Parties::of(kem);
        let suite = suite_of(kem, HpkeAead::ChaCha20Poly1305);
        let seal = |ephemeral: u8| {
            let mut rng = FixedSource(vec![ephemeral; kem.private_key_len()]);
            suite
                .seal(
                    &parties.recipient_public,
                    INFO,
                    AAD,
                    b"message",
                    parties.sender_mode(3),
                    &mut rng,
                )
                .expect("sealed")
        };
        let (enc, sealed) = seal(0x5a);
        let (other_enc, _) = seal(0xa5);
        let open = |enc: &[u8],
                    recipient: &HpkePrivateKey,
                    info: &[u8],
                    mode: HpkeMode<'_, HpkePublicKey>| {
            let mut context = suite
                .setup_recipient(enc, recipient, info, mode)
                .expect("a context, whatever the inputs");
            context.open(AAD, &sealed)
        };
        let recipient = &parties.recipient;
        let right = parties.recipient_mode(3);
        assert_eq!(
            open(&enc, recipient, INFO, right).as_deref(),
            Some(&b"message"[..]),
            "{kem:?}"
        );
        assert!(open(&enc, &parties.other, INFO, right).is_none());
        assert!(open(&enc, recipient, b"other info", right).is_none());
        assert!(open(&other_enc, recipient, INFO, right).is_none());
        let sender = Some(&parties.sender_public);
        for wrong in [
            mode(3, PSK, PSK_ID, Some(&parties.other_public)),
            mode(3, b"another pre-shared key", PSK_ID, sender),
            mode(3, PSK, b"another identifier", sender),
            parties.recipient_mode(0),
            parties.recipient_mode(1),
            parties.recipient_mode(2),
        ] {
            assert!(open(&enc, recipient, INFO, wrong).is_none(), "{kem:?}");
        }
    }
}

/// VerifyPSKInputs (§5.1), on both sides: a PSK mode refuses a key without
/// its identifier, an identifier without its key, and neither. The modes
/// without a PSK take none, so "PSK input provided when not needed" has no
/// call that could raise it.
#[test]
fn psk_modes_require_a_psk_and_its_identifier() {
    for kem in KEMS {
        let parties = Parties::of(kem);
        let suite = suite_of(kem, HpkeAead::Aes128Gcm);
        let (enc, _, _) = parties.contexts(suite, 0);
        for mode_id in [1, 3] {
            for (psk, psk_id, accepted) in [
                (PSK, PSK_ID, true),
                (PSK, &b""[..], false),
                (&b""[..], PSK_ID, false),
                (&b""[..], &b""[..], false),
            ] {
                let sender = suite.setup_sender(
                    &parties.recipient_public,
                    INFO,
                    mode(mode_id, psk, psk_id, Some(&parties.sender)),
                    &mut parties.rng(),
                );
                let recipient = suite.setup_recipient(
                    &enc,
                    &parties.recipient,
                    INFO,
                    mode(mode_id, psk, psk_id, Some(&parties.sender_public)),
                );
                assert_eq!(sender.is_some(), accepted, "{kem:?} mode {mode_id}");
                assert_eq!(recipient.is_some(), accepted, "{kem:?} mode {mode_id}");
            }
        }
    }
}

/// Under the export-only AEAD (§5.3) a context exports, the two sides agree,
/// and `seal` and `open` are refused. So are the single-shot `seal` and
/// `open`, which would have had to seal and open, while the single-shot
/// exports work.
#[test]
fn the_export_only_aead_exports_and_neither_seals_nor_opens() {
    for kem in KEMS {
        let parties = Parties::of(kem);
        let suite = suite_of(kem, HpkeAead::ExportOnly);
        let (enc, mut sender, mut recipient) = parties.contexts(suite, 0);
        assert!(sender.seal(AAD, b"message").is_none(), "{kem:?}");
        assert!(recipient.open(AAD, &[0; 32]).is_none(), "{kem:?}");
        assert_eq!((sender.sequence(), recipient.sequence()), (0, 0));
        let exported = sender.export(b"exporter context", 32);
        assert_eq!(exported.as_ref().map(Vec::len), Some(32), "{kem:?}");
        assert_eq!(recipient.export(b"exporter context", 32), exported);

        let (recipient, recipient_public) = (&parties.recipient, &parties.recipient_public);
        let base = HpkeMode::Base;
        assert!(suite
            .seal(
                recipient_public,
                INFO,
                AAD,
                b"message",
                base,
                &mut parties.rng()
            )
            .is_none());
        assert!(suite
            .open(&enc, recipient, INFO, AAD, &[0; 32], HpkeMode::Base)
            .is_none());
        assert_eq!(
            suite.send_export(
                recipient_public,
                INFO,
                b"exporter context",
                32,
                base,
                &mut parties.rng()
            ),
            Some(enc.clone()).zip(exported.clone()),
            "{kem:?}"
        );
        assert_eq!(
            suite.receive_export(
                &enc,
                recipient,
                INFO,
                b"exporter context",
                32,
                HpkeMode::Base
            ),
            exported,
            "{kem:?}"
        );
    }
}

/// §5.2: a sender's context does not decrypt and a recipient's does not
/// encrypt. The recipient's refusal keeps a nonce from being used on both
/// sides.
#[test]
fn a_context_seals_or_opens_according_to_its_role() {
    let parties = Parties::of(HpkeKem::X25519HkdfSha256);
    let suite = suite_of(parties.kem, HpkeAead::ChaCha20Poly1305);
    let (_, mut sender, mut recipient) = parties.contexts(suite, 0);
    assert!(recipient.seal(AAD, b"message").is_none());
    let sealed = sender.seal(AAD, b"message").expect("sealed");
    assert!(sender.open(AAD, &sealed).is_none());
    assert_eq!((sender.sequence(), recipient.sequence()), (1, 0));
    assert_eq!(
        recipient.open(AAD, &sealed).as_deref(),
        Some(&b"message"[..])
    );
}

/// `Export` (§5.3) gives up to `255·Nh` octets and refuses one more.
#[test]
fn export_gives_at_most_255_hash_lengths() {
    let parties = Parties::of(HpkeKem::X25519HkdfSha256);
    for kdf in KDFS {
        let suite = Hpke::new(parties.kem, kdf, HpkeAead::ExportOnly);
        let (_, sender, recipient) = parties.contexts(suite, 0);
        let most = 255 * suite.kdf().extract_len();
        let exported = sender.export(b"", most);
        assert_eq!(exported.as_ref().map(Vec::len), Some(most), "{kdf:?}");
        assert_eq!(recipient.export(b"", most), exported, "{kdf:?}");
        assert!(sender.export(b"", most + 1).is_none(), "{kdf:?}");
        assert_eq!(sender.export(b"", 0), Some(Vec::new()), "{kdf:?}");
    }
}

/// The NIST-curve KEMs with their curves.
fn nist_kems() -> [(HpkeKem, CurveParams); 3] {
    [
        (HpkeKem::P256HkdfSha256, p256()),
        (HpkeKem::P384HkdfSha384, p384()),
        (HpkeKem::P521HkdfSha512, p521()),
    ]
}

/// Encodings of what is not a public key of a NIST-curve KEM (§7.1.1,
/// §7.1.4), made from the valid key `public`: a point off the curve, the
/// point at infinity as SEC 1 writes it and as `Npk` zero octets, the affine
/// origin, the compressed and hybrid forms of the valid point, and the valid
/// encoding cut short and run long.
fn invalid_nist_public_keys(public: &HpkePublicKey) -> Vec<(&'static str, Vec<u8>)> {
    let valid = public.serialize();
    let coordinate = (valid.len() - 1) / 2;
    let y_is_odd = valid[valid.len() - 1] & 0x01;
    let mut off_curve = valid.clone();
    *off_curve.last_mut().expect("a coordinate") ^= 0x01;
    let mut origin = vec![0u8; valid.len()];
    origin[0] = 0x04;
    let mut compressed = valid[..=coordinate].to_vec();
    compressed[0] = 0x02 | y_is_odd;
    let mut hybrid = valid.clone();
    hybrid[0] = 0x06 | y_is_odd;
    let mut long = valid.clone();
    long.push(0x00);
    vec![
        ("a point off the curve", off_curve),
        ("the point at infinity", vec![0x00]),
        ("Npk zero octets", vec![0u8; valid.len()]),
        ("the affine origin", origin),
        ("the compressed form", compressed),
        ("the hybrid form", hybrid),
        ("a short encoding", valid[..valid.len() - 1].to_vec()),
        ("a long encoding", long),
        ("no octets", Vec::new()),
    ]
}

/// `DeserializePublicKey` and `DeserializePrivateKey` on the NIST curves
/// (§7.1.1, §7.1.2, §7.1.4): a public key is the uncompressed encoding of a
/// point on the curve and nothing else, and a private key is `Nsk` octets
/// holding an integer in `[1, order − 1]`.
#[test]
fn nist_key_deserialization_refuses_invalid_points_and_scalars() {
    for (kem, curve) in nist_kems() {
        let (private, public) = key_pair(kem, b"a key pair");
        let serialized = public.serialize();
        assert_eq!(serialized.len(), kem.public_key_len(), "{kem:?}");
        assert_eq!(serialized[0], 0x04, "{kem:?}: the uncompressed form");
        assert!(HpkePublicKey::deserialize(kem, &serialized).is_some());
        for (what, bytes) in invalid_nist_public_keys(&public) {
            assert!(
                HpkePublicKey::deserialize(kem, &bytes).is_none(),
                "{kem:?}: {what}"
            );
        }

        let nsk = kem.private_key_len();
        let scalar = |value: &BigUint| value.to_be_bytes_padded(nsk);
        let one = BigUint::one();
        assert_eq!(private.serialize().len(), nsk, "{kem:?}");
        for accepted in [
            scalar(&one),
            scalar(&curve.n.sub(&one)),
            private.serialize(),
        ] {
            let key = HpkePrivateKey::deserialize(kem, &accepted).expect("a scalar in range");
            assert_eq!(key.serialize(), accepted, "{kem:?}");
        }
        for (what, refused) in [
            ("zero", vec![0u8; nsk]),
            ("the order", scalar(&curve.n)),
            ("the order plus one", scalar(&curve.n.add(&one))),
            ("every bit set", vec![0xff; nsk]),
            ("a short scalar", vec![0x01; nsk - 1]),
            ("a long scalar", vec![0x01; nsk + 1]),
            ("no octets", Vec::new()),
        ] {
            assert!(
                HpkePrivateKey::deserialize(kem, &refused).is_none(),
                "{kem:?}: {what}"
            );
        }
    }
}

/// `Decap` and `AuthDecap` refuse an encapsulated key that is not a public
/// key of the KEM (§4.1, §7.1.4): no context is built, in any mode. P-384,
/// which has no vectors, is here with the two curves that have.
#[test]
fn nist_decapsulation_refuses_an_invalid_encapsulated_key() {
    for (kem, _) in nist_kems() {
        let parties = Parties::of(kem);
        let suite = suite_of(kem, HpkeAead::Aes128Gcm);
        let setup = |enc: &[u8], mode_id| {
            suite.setup_recipient(
                enc,
                &parties.recipient,
                INFO,
                parties.recipient_mode(mode_id),
            )
        };
        for mode_id in 0..4 {
            assert!(setup(&parties.other_public.serialize(), mode_id).is_some());
            for (what, enc) in invalid_nist_public_keys(&parties.other_public) {
                assert!(
                    setup(&enc, mode_id).is_none(),
                    "{kem:?} mode {mode_id}: {what}"
                );
            }
        }
    }
}

/// The X25519 and X448 KEMs with the u-coordinates 0, 1 and `p − 1` of their
/// curves, little-endian as RFC 7748 §5 encodes them: `p = 2^255 − 19` and
/// `p = 2^448 − 2^224 − 1`.
///
/// Each names a point of small order. `u = 0` is the point of order two, and
/// doubling on a Montgomery curve, `u(2P) = (u² − 1)² / (4u(u² + Au + 1))`,
/// takes `u = ±1` to it, so those have order four, on the curve or on its
/// twist. A clamped scalar is a multiple of the cofactor, 8 and 4, so the
/// function returns the all-zero value on all three.
fn montgomery_kems() -> [(HpkeKem, [Vec<u8>; 3]); 2] {
    let small = |len: usize, u: u8| {
        let mut encoded = vec![0u8; len];
        encoded[0] = u;
        encoded
    };
    let mut p25519_minus_one = vec![0xff; 32];
    p25519_minus_one[0] = 0xec;
    p25519_minus_one[31] = 0x7f;
    let mut p448_minus_one = vec![0xff; 56];
    p448_minus_one[0] = 0xfe;
    p448_minus_one[28] = 0xfe;
    [
        (
            HpkeKem::X25519HkdfSha256,
            [small(32, 0), small(32, 1), p25519_minus_one],
        ),
        (
            HpkeKem::X448HkdfSha512,
            [small(56, 0), small(56, 1), p448_minus_one],
        ),
    ]
}

/// §7.1.4 on X25519 and X448: an agreement that is the all-zero value is
/// refused, wherever the key of small order stands. As an encapsulated key
/// it stops the recipient's setup in every mode, as the recipient's public
/// key the sender's, and as the sender's public key the recipient's in the
/// auth modes. An encapsulated key of another length is no key at all.
#[test]
fn x25519_and_x448_refuse_keys_of_small_order() {
    for (kem, small_order) in montgomery_kems() {
        let parties = Parties::of(kem);
        let suite = suite_of(kem, HpkeAead::Aes128Gcm);
        let (enc, _, _) = parties.contexts(suite, 0);
        for u in &small_order {
            // `DeserializePublicKey` is the identity and takes every string.
            let key = HpkePublicKey::deserialize(kem, u).expect("Npk octets");
            for mode_id in 0..4 {
                let as_enc = suite.setup_recipient(
                    u,
                    &parties.recipient,
                    INFO,
                    parties.recipient_mode(mode_id),
                );
                assert!(as_enc.is_none(), "{kem:?} mode {mode_id}: enc {u:02x?}");
                let as_recipient = suite.setup_sender(
                    &key,
                    INFO,
                    parties.sender_mode(mode_id),
                    &mut parties.rng(),
                );
                assert!(
                    as_recipient.is_none(),
                    "{kem:?} mode {mode_id}: pkR {u:02x?}"
                );
            }
            for mode_id in [2, 3] {
                let as_sender = suite.setup_recipient(
                    &enc,
                    &parties.recipient,
                    INFO,
                    mode(mode_id, PSK, PSK_ID, Some(&key)),
                );
                assert!(as_sender.is_none(), "{kem:?} mode {mode_id}: pkS {u:02x?}");
            }
        }
        for len in [0, enc.len() - 1, enc.len() + 1] {
            let wrong_length = vec![0x09; len];
            assert!(HpkePublicKey::deserialize(kem, &wrong_length).is_none());
            assert!(suite
                .setup_recipient(&wrong_length, &parties.recipient, INFO, HpkeMode::Base)
                .is_none());
        }
    }
}

/// The byte forms of X25519 and X448 keys (§7.1.1, §7.1.2). A public key
/// serializes to the octets it was made from, a noncanonical u-coordinate
/// included, since both functions are the identity. A private key is clamped
/// on the way in and on the way out, as `decodeScalar25519` and
/// `decodeScalar448` of RFC 7748 §5 clamp. The first fixes the low three
/// bits of the first octet at zero and the top two of the last at 01; the
/// second the low two bits of the first octet at zero and the top bit of the
/// last at 1.
#[test]
fn x25519_and_x448_keys_have_the_byte_forms_of_section_7_1() {
    for (kem, low_fixed, high_fixed, high_value) in [
        (HpkeKem::X25519HkdfSha256, 0x07u8, 0xc0u8, 0x40u8),
        (HpkeKem::X448HkdfSha512, 0x03, 0x80, 0x80),
    ] {
        let len = kem.private_key_len();
        assert_eq!(kem.public_key_len(), len, "{kem:?}");

        let noncanonical = vec![0xff; len];
        let key = HpkePublicKey::deserialize(kem, &noncanonical).expect("Npk octets");
        assert_eq!(key.serialize(), noncanonical, "{kem:?}");

        for fill in [0x00u8, 0xff, 0xa5] {
            let mut clamped = vec![fill; len];
            clamped[0] &= !low_fixed;
            clamped[len - 1] = (fill & !high_fixed) | high_value;
            let key = HpkePrivateKey::deserialize(kem, &vec![fill; len]).expect("Nsk octets");
            assert_eq!(key.serialize(), clamped, "{kem:?}");
            let again = HpkePrivateKey::deserialize(kem, &clamped).expect("Nsk octets");
            assert_eq!(again.serialize(), clamped, "{kem:?}");
            assert_eq!(
                again.to_public_key().serialize(),
                key.to_public_key().serialize(),
                "{kem:?}"
            );
        }
        let (derived, _) = key_pair(kem, b"a key pair");
        let serialized = derived.serialize();
        assert_eq!(
            (serialized[0] & low_fixed, serialized[len - 1] & high_fixed),
            (0, high_value),
            "{kem:?}: a derived key serializes clamped"
        );
        for wrong_length in [len - 1, len + 1] {
            assert!(HpkePrivateKey::deserialize(kem, &vec![0x09; wrong_length]).is_none());
            assert!(HpkePublicKey::deserialize(kem, &vec![0x09; wrong_length]).is_none());
        }
    }
}

/// RFC 7748 §5 masks bit 255 of an X25519 u-coordinate, so a public key with
/// that bit set names the same point. §7.1.1 serializes a key as the octets
/// it was made from, so it is another `pkRm` in the KEM context of §4.1: a
/// sender's setup with it succeeds, and the recipient, whose `pkRm` is
/// `pk(skR)`, derives another shared secret and does not open the message.
#[test]
fn an_x25519_public_key_is_the_octets_given() {
    let parties = Parties::of(HpkeKem::X25519HkdfSha256);
    let suite = suite_of(parties.kem, HpkeAead::ChaCha20Poly1305);
    let mut alias = parties.recipient_public.serialize();
    alias[31] |= 0x80;
    let alias = HpkePublicKey::deserialize(parties.kem, &alias).expect("Npk octets");
    let seal = |recipient: &HpkePublicKey| {
        suite
            .seal(
                recipient,
                INFO,
                AAD,
                b"message",
                HpkeMode::Base,
                &mut parties.rng(),
            )
            .expect("sealed")
    };
    let (enc, sealed) = seal(&parties.recipient_public);
    let (alias_enc, alias_sealed) = seal(&alias);
    assert_eq!(alias_enc, enc, "the same ephemeral key");
    assert_ne!(alias_sealed, sealed);
    let open =
        |sealed: &[u8]| suite.open(&enc, &parties.recipient, INFO, AAD, sealed, HpkeMode::Base);
    assert_eq!(open(&sealed).as_deref(), Some(&b"message"[..]));
    assert!(open(&alias_sealed).is_none());
}

/// A key of one KEM is refused by a ciphersuite of another, as the
/// recipient's key on either side and as the sender's, and so is an
/// encapsulated key of another KEM.
#[test]
fn a_key_of_another_kem_is_refused() {
    let parties = KEMS.map(Parties::of);
    for (own, foreign) in parties.iter().zip(parties.iter().cycle().skip(1)) {
        let suite = suite_of(own.kem, HpkeAead::Aes128Gcm);
        let (enc, _, _) = own.contexts(suite, 0);
        let (foreign_enc, _, _) = foreign.contexts(suite_of(foreign.kem, HpkeAead::Aes128Gcm), 0);
        assert_eq!(own.recipient.kem(), own.kem);
        assert_eq!(foreign.recipient_public.kem(), foreign.kem);

        let sender_setup = |recipient, mode| {
            suite
                .setup_sender(recipient, INFO, mode, &mut own.rng())
                .is_some()
        };
        let auth = |sender| HpkeMode::Auth { sender };
        assert!(sender_setup(&own.recipient_public, auth(&own.sender)));
        assert!(!sender_setup(&foreign.recipient_public, HpkeMode::Base));
        assert!(!sender_setup(&own.recipient_public, auth(&foreign.sender)));

        let recipient_setup =
            |enc, recipient, mode| suite.setup_recipient(enc, recipient, INFO, mode).is_some();
        let auth = |sender| HpkeMode::Auth { sender };
        assert!(recipient_setup(
            &enc,
            &own.recipient,
            auth(&own.sender_public)
        ));
        assert!(!recipient_setup(&enc, &foreign.recipient, HpkeMode::Base));
        assert!(!recipient_setup(
            &enc,
            &own.recipient,
            auth(&foreign.sender_public)
        ));
        assert!(!recipient_setup(
            &foreign_enc,
            &own.recipient,
            HpkeMode::Base
        ));
    }
}

/// A private key and a context print nothing of what they hold.
#[test]
fn private_keys_and_contexts_redact_debug() {
    for kem in KEMS {
        let (private, _) = key_pair(kem, b"a key pair");
        assert_eq!(format!("{private:?}"), "HpkePrivateKey(<redacted>)");
    }
    let parties = Parties::of(HpkeKem::X25519HkdfSha256);
    let (_, sender, _) = parties.contexts(suite_of(parties.kem, HpkeAead::Aes128Gcm), 0);
    assert_eq!(format!("{sender:?}"), "HpkeContext(<redacted>)");
}
