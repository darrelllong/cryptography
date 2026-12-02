//! HPKE (RFC 9180) key handling, setup, sealing, opening and export on
//! arbitrary inputs, over every ciphersuite and mode.
//!
//! Layout: `[kem][kdf][aead][mode][ikmR][ikmS][psk][psk_id][info][aad]
//! [message][enc][ciphertext]`. The four selectors are one byte each, reduced
//! modulo the number of KEMs (5), KDFs (3), AEADs (4) and modes (4) and read
//! in the order of RFC 9180's Tables 2, 3, 5 and 1. Each field after them but
//! the last is taken from the remaining bytes by a length byte, and the
//! ciphertext is what is left.
//!
//! What must hold: a context opens what the matching context sealed, and
//! nothing else. So the round trip is checked, and then the fuzzer's own `enc`
//! and ciphertext are handed to a recipient, which must either refuse or, in
//! the vanishing case where the fuzzer found a valid pair, return a plaintext.
//! A refused `open` must not advance the sequence number, or the next
//! legitimate message would be opened under the wrong nonce. Under the
//! export-only AEAD nothing is sealed or opened, and the two sides export the
//! same secret under every AEAD.
#![no_main]

use cryptography::vt::{Hpke, HpkeAead, HpkeKdf, HpkeKem, HpkeMode, HpkePrivateKey, HpkePublicKey};
use cryptography::{Shake256, Xof};
use libfuzzer_sys::fuzz_target;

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

/// Take a length-prefixed slice, capped so one field cannot eat the input.
fn take<'a>(data: &mut &'a [u8], cap: usize) -> &'a [u8] {
    let Some((&len, rest)) = data.split_first() else {
        return &[];
    };
    let len = usize::from(len).min(cap).min(rest.len());
    let (field, tail) = rest.split_at(len);
    *data = tail;
    field
}

/// The mode a selector picks, over the PSK inputs and the sender's key as one
/// side holds it.
fn mode<'a, K>(selector: u8, psk: &'a [u8], psk_id: &'a [u8], sender: &'a K) -> HpkeMode<'a, K> {
    match selector % 4 {
        0 => HpkeMode::Base,
        1 => HpkeMode::Psk { psk, psk_id },
        2 => HpkeMode::Auth { sender },
        _ => HpkeMode::AuthPsk {
            psk,
            psk_id,
            sender,
        },
    }
}

fuzz_target!(|data: &[u8]| {
    let [kem, kdf, aead, mode_selector, fields @ ..] = data else {
        return;
    };
    let mut data = fields;
    let kem = KEMS[usize::from(*kem) % KEMS.len()];
    let kdf = KDFS[usize::from(*kdf) % KDFS.len()];
    let aead = AEADS[usize::from(*aead) % AEADS.len()];
    let suite = Hpke::new(kem, kdf, aead);

    let recipient_ikm = take(&mut data, 64);
    let sender_ikm = take(&mut data, 64);
    let psk = take(&mut data, 64);
    let psk_id = take(&mut data, 64);
    let info = take(&mut data, 64);
    let aad = take(&mut data, 64);
    let message = take(&mut data, 128);
    let offered_enc = take(&mut data, 160);
    let offered_ciphertext = data;

    // The key deserializers on the fuzzer's own bytes: each refuses or gives
    // a key that serializes to `Npk` or `Nsk` octets.
    if let Some(key) = HpkePublicKey::deserialize(kem, offered_enc) {
        assert_eq!(key.serialize().len(), kem.public_key_len());
    }
    if let Some(key) = HpkePrivateKey::deserialize(kem, offered_enc) {
        assert_eq!(key.serialize().len(), kem.private_key_len());
    }

    // DeriveKeyPair fails with negligible probability on a NIST curve and
    // never on X25519 or X448.
    let Some((recipient, recipient_public)) = kem.derive_key_pair(recipient_ikm) else {
        return;
    };
    let Some((sender, sender_public)) = kem.derive_key_pair(sender_ikm) else {
        return;
    };
    // DeriveKeyPair is a function, and both byte forms of a key round-trip.
    let again = kem.derive_key_pair(recipient_ikm).expect("the same key");
    assert_eq!(again.1.serialize(), recipient_public.serialize());
    let reread = HpkePublicKey::deserialize(kem, &recipient_public.serialize())
        .expect("a serialized public key deserializes");
    assert_eq!(reread.serialize(), recipient_public.serialize());
    let reread = HpkePrivateKey::deserialize(kem, &recipient.serialize())
        .expect("a serialized private key deserializes");
    assert_eq!(reread.serialize(), recipient.serialize());
    assert_eq!(
        reread.to_public_key().serialize(),
        recipient_public.serialize()
    );

    let sender_mode = mode(*mode_selector, psk, psk_id, &sender);
    let recipient_mode = mode(*mode_selector, psk, psk_id, &sender_public);
    // The sender's ephemeral key is drawn from a generator; expanding the
    // sender's own seed material keeps a given input reproducible.
    let mut ephemeral = Ephemeral::new(sender_ikm);
    let setup = suite.setup_sender(&recipient_public, info, sender_mode, &mut ephemeral);

    // VerifyPSKInputs: a PSK mode takes a key and an identifier, both
    // nonempty. A setup refuses nothing else about inputs made this way.
    let Some((enc, mut sender_context)) = setup else {
        let psk_mode = matches!(sender_mode, HpkeMode::Psk { .. } | HpkeMode::AuthPsk { .. });
        assert!(
            psk_mode && (psk.is_empty() || psk_id.is_empty()),
            "a sender's setup refused valid inputs"
        );
        return;
    };
    assert_eq!(enc.len(), kem.enc_len());

    let recipient_setup = |enc: &[u8]| suite.setup_recipient(enc, &recipient, info, recipient_mode);
    let Some(mut recipient_context) = recipient_setup(&enc) else {
        panic!("the recipient refused an encapsulation its own sender produced");
    };

    // Exports agree on both sides, and the length is honoured.
    let exported = sender_context.export(aad, 32).expect("export");
    assert_eq!(exported.len(), 32);
    assert_eq!(recipient_context.export(aad, 32), Some(exported));

    if aead == HpkeAead::ExportOnly {
        assert!(sender_context.seal(aad, message).is_none());
        assert!(recipient_context.open(aad, offered_ciphertext).is_none());
    } else {
        let sealed = sender_context.seal(aad, message).expect("seal");
        assert_eq!(
            sealed.len(),
            message.len() + 16,
            "the ciphertext carries the message and a 128-bit tag"
        );

        // A tampered tag must be refused without moving the sequence number,
        // so the message that follows still opens.
        let mut altered = sealed.clone();
        let last = altered.len() - 1;
        altered[last] ^= 0x80;
        assert!(
            recipient_context.open(aad, &altered).is_none(),
            "a tampered ciphertext opened"
        );
        assert_eq!(
            recipient_context.sequence(),
            0,
            "a refusal moved the sequence"
        );

        let opened = recipient_context.open(aad, &sealed).expect("open");
        assert_eq!(opened, message, "the round trip lost the message");
        assert_eq!(sender_context.sequence(), recipient_context.sequence());

        // A sender's context opens nothing and a recipient's seals nothing.
        assert!(sender_context.open(aad, &sealed).is_none());
        assert!(recipient_context.seal(aad, message).is_none());

        // The fuzzer's own encapsulation and ciphertext: whatever they are,
        // the library must either refuse or return without panicking, and a
        // recipient built from a different encapsulation must not open the
        // sealed message.
        if let Some(mut other) = recipient_setup(offered_enc) {
            if offered_enc != enc.as_slice() {
                assert!(
                    other.open(aad, &sealed).is_none(),
                    "a foreign encapsulation opened the message"
                );
            }
            let _ = other.open(aad, offered_ciphertext);
        }
    }
    let _ = suite.open(
        offered_enc,
        &recipient,
        info,
        aad,
        offered_ciphertext,
        recipient_mode,
    );
    let _ = suite.receive_export(offered_enc, &recipient, info, aad, 32, recipient_mode);
});

/// A generator that expands the input's own bytes with SHAKE256, so the
/// ephemeral key is a function of the fuzzer's input and a crash replays
/// exactly. The domain string keeps this expansion from colliding with any
/// other use of the same seed.
struct Ephemeral(Shake256);

impl Ephemeral {
    fn new(seed: &[u8]) -> Self {
        let mut xof = Shake256::new();
        xof.update(b"fuzz_hpke ephemeral");
        xof.update(seed);
        Self(xof)
    }
}

impl cryptography::Csprng for Ephemeral {
    fn fill_bytes(&mut self, out: &mut [u8]) {
        self.0.squeeze(out);
    }
}
