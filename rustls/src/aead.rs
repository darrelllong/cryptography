//! The three TLS 1.3 record protections (RFC 8446 §5.2, §B.4): AES-128-GCM,
//! AES-256-GCM and ChaCha20-Poly1305.
//!
//! AES is the library's `Ct` implementation ([`Aes128Ct`], [`Aes256Ct`]),
//! which has no table lookups indexed by secrets, under its masked GHASH
//! ([`Gcm`]). The table-driven AES would index tables by key and data on
//! every record.

use core::marker::PhantomData;

use cryptography::{Aes128Ct, Aes256Ct, ChaCha20Poly1305, Gcm};
use rustls::crypto::cipher::{
    make_tls13_aad, AeadKey, InboundOpaqueMessage, InboundPlainMessage, Iv, MessageDecrypter,
    MessageEncrypter, Nonce, OutboundOpaqueMessage, OutboundPlainMessage, PrefixedPayload,
    Tls13AeadAlgorithm, UnsupportedOperationError,
};
use rustls::{ConnectionTrafficSecrets, ContentType, Error, ProtocolVersion};

/// Every TLS 1.3 AEAD has a 16-byte tag.
const TAG_LEN: usize = 16;

/// One AEAD, keyed.
pub(crate) trait Cipher: Send + Sync + Sized + 'static {
    /// Key length in bytes.
    const KEY_LEN: usize;

    /// Key the cipher; `None` for a key of another length.
    fn new(key: &[u8]) -> Option<Self>;

    /// Encrypt `data` in place and return its tag.
    fn seal(&self, nonce: &[u8; 12], aad: &[u8], data: &mut [u8]) -> [u8; TAG_LEN];

    /// Check `tag` and, if it is right, decrypt `data` in place.
    fn open(&self, nonce: &[u8; 12], aad: &[u8], data: &mut [u8], tag: &[u8; TAG_LEN]) -> bool;

    /// The key and IV in the form rustls hands to kernel TLS.
    fn secrets(key: AeadKey, iv: Iv) -> ConnectionTrafficSecrets;
}

impl Cipher for Gcm<Aes128Ct> {
    const KEY_LEN: usize = 16;

    fn new(key: &[u8]) -> Option<Self> {
        Some(Gcm::new(Aes128Ct::new(key.try_into().ok()?)))
    }

    fn seal(&self, nonce: &[u8; 12], aad: &[u8], data: &mut [u8]) -> [u8; TAG_LEN] {
        self.encrypt(nonce, aad, data)
    }

    fn open(&self, nonce: &[u8; 12], aad: &[u8], data: &mut [u8], tag: &[u8; TAG_LEN]) -> bool {
        self.decrypt(nonce, aad, data, tag)
    }

    fn secrets(key: AeadKey, iv: Iv) -> ConnectionTrafficSecrets {
        ConnectionTrafficSecrets::Aes128Gcm { key, iv }
    }
}

impl Cipher for Gcm<Aes256Ct> {
    const KEY_LEN: usize = 32;

    fn new(key: &[u8]) -> Option<Self> {
        Some(Gcm::new(Aes256Ct::new(key.try_into().ok()?)))
    }

    fn seal(&self, nonce: &[u8; 12], aad: &[u8], data: &mut [u8]) -> [u8; TAG_LEN] {
        self.encrypt(nonce, aad, data)
    }

    fn open(&self, nonce: &[u8; 12], aad: &[u8], data: &mut [u8], tag: &[u8; TAG_LEN]) -> bool {
        self.decrypt(nonce, aad, data, tag)
    }

    fn secrets(key: AeadKey, iv: Iv) -> ConnectionTrafficSecrets {
        ConnectionTrafficSecrets::Aes256Gcm { key, iv }
    }
}

impl Cipher for ChaCha20Poly1305 {
    const KEY_LEN: usize = 32;

    fn new(key: &[u8]) -> Option<Self> {
        Some(ChaCha20Poly1305::new(key.try_into().ok()?))
    }

    fn seal(&self, nonce: &[u8; 12], aad: &[u8], data: &mut [u8]) -> [u8; TAG_LEN] {
        self.encrypt_in_place(nonce, aad, data)
    }

    fn open(&self, nonce: &[u8; 12], aad: &[u8], data: &mut [u8], tag: &[u8; TAG_LEN]) -> bool {
        self.decrypt_in_place(nonce, aad, data, tag)
    }

    fn secrets(key: AeadKey, iv: Iv) -> ConnectionTrafficSecrets {
        ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv }
    }
}

/// The cipher `C` as a rustls TLS 1.3 AEAD.
pub(crate) struct Tls13Aead<C>(PhantomData<fn() -> C>);

pub(crate) static AES_128_GCM: Tls13Aead<Gcm<Aes128Ct>> = Tls13Aead(PhantomData);
pub(crate) static AES_256_GCM: Tls13Aead<Gcm<Aes256Ct>> = Tls13Aead(PhantomData);
pub(crate) static CHACHA20_POLY1305: Tls13Aead<ChaCha20Poly1305> = Tls13Aead(PhantomData);

/// One direction of a connection: the keyed cipher and the per-direction IV
/// that the record sequence number is XORed into (RFC 8446 §5.3).
///
/// rustls derives a key of `key_len()` bytes, so `C::new` cannot fail on it.
/// Should that ever stop holding, `cipher` is `None` and every record fails,
/// rather than the thread panicking inside a connection.
struct Direction<C> {
    cipher: Option<C>,
    iv: Iv,
}

impl<C: Cipher> Direction<C> {
    fn new(key: &AeadKey, iv: Iv) -> Self {
        Self {
            cipher: C::new(key.as_ref()),
            iv,
        }
    }
}

impl<C: Cipher> Tls13AeadAlgorithm for Tls13Aead<C> {
    fn encrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageEncrypter> {
        Box::new(Direction::<C>::new(&key, iv))
    }

    fn decrypter(&self, key: AeadKey, iv: Iv) -> Box<dyn MessageDecrypter> {
        Box::new(Direction::<C>::new(&key, iv))
    }

    fn key_len(&self) -> usize {
        C::KEY_LEN
    }

    fn extract_keys(
        &self,
        key: AeadKey,
        iv: Iv,
    ) -> Result<ConnectionTrafficSecrets, UnsupportedOperationError> {
        Ok(C::secrets(key, iv))
    }
}

impl<C: Cipher> MessageEncrypter for Direction<C> {
    /// RFC 8446 §5.2: the plaintext is the content followed by its type, the
    /// additional data is the record header, and the record carries the
    /// ciphertext followed by the tag.
    fn encrypt(
        &mut self,
        msg: OutboundPlainMessage<'_>,
        seq: u64,
    ) -> Result<OutboundOpaqueMessage, Error> {
        let cipher = self.cipher.as_ref().ok_or(Error::EncryptError)?;
        let total_len = self.encrypted_payload_len(msg.payload.len());
        let mut payload = PrefixedPayload::with_capacity(total_len);
        payload.extend_from_chunks(&msg.payload);
        payload.extend_from_slice(&msg.typ.to_array());

        let nonce = Nonce::new(&self.iv, seq).0;
        let aad = make_tls13_aad(total_len);
        let tag = cipher.seal(&nonce, &aad, payload.as_mut());
        payload.extend_from_slice(&tag);

        Ok(OutboundOpaqueMessage::new(
            ContentType::ApplicationData,
            // Every TLS 1.3 record says 1.2 in its header (§5.1).
            ProtocolVersion::TLSv1_2,
            payload,
        ))
    }

    fn encrypted_payload_len(&self, payload_len: usize) -> usize {
        payload_len + 1 + TAG_LEN
    }
}

impl<C: Cipher> MessageDecrypter for Direction<C> {
    fn decrypt<'a>(
        &mut self,
        mut msg: InboundOpaqueMessage<'a>,
        seq: u64,
    ) -> Result<InboundPlainMessage<'a>, Error> {
        let cipher = self.cipher.as_ref().ok_or(Error::DecryptError)?;
        let payload = &mut msg.payload;
        let Some(plain_len) = payload.len().checked_sub(TAG_LEN) else {
            return Err(Error::DecryptError);
        };
        // A record's length field is 16 bits, and rustls refuses longer
        // records before they reach here.
        if payload.len() > usize::from(u16::MAX) {
            return Err(Error::DecryptError);
        }

        let nonce = Nonce::new(&self.iv, seq).0;
        // RFC 8446 §5.2: the additional data is the record header. It is
        // taken from the record as received, not rebuilt from the values a
        // conforming sender uses, so a header changed in transit fails the
        // tag like any other change.
        let [version_high, version_low] = msg.version.to_array();
        let [len_high, len_low] = (payload.len() as u16).to_be_bytes();
        let aad = [msg.typ.into(), version_high, version_low, len_high, len_low];
        let (data, tag) = payload.split_at_mut(plain_len);
        let tag: [u8; TAG_LEN] = (&*tag).try_into().map_err(|_| Error::DecryptError)?;
        if !cipher.open(&nonce, &aad, data, &tag) {
            return Err(Error::DecryptError);
        }

        payload.truncate(plain_len);
        msg.into_tls13_unpadded_message()
    }
}
