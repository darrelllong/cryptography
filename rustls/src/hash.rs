//! SHA-256 and SHA-384, and HMAC over each, behind rustls's hash traits.
//!
//! TLS 1.3 uses the hash three ways: for the handshake transcript, inside
//! HMAC for the Finished messages, and inside HKDF for the key schedule.
//! rustls builds HKDF from an HMAC with `HkdfUsingHmac`, so HMAC is all this
//! module has to supply for the last two.

use core::marker::PhantomData;

use cryptography::{zeroize_slice, Digest, Sha256, Sha384};
use rustls::crypto::hash::{Context, Hash, HashAlgorithm, Output};
use rustls::crypto::hmac::{Hmac, Key, Tag};

/// A hash function `H` as a rustls `Hash`.
pub(crate) struct HashOf<H> {
    algorithm: HashAlgorithm,
    // `fn() -> H`: the value holds no `H`, only names it.
    hash: PhantomData<fn() -> H>,
}

/// SHA-256 (FIPS 180-4).
pub(crate) static SHA256: HashOf<Sha256> = HashOf {
    algorithm: HashAlgorithm::SHA256,
    hash: PhantomData,
};

/// SHA-384 (FIPS 180-4).
pub(crate) static SHA384: HashOf<Sha384> = HashOf {
    algorithm: HashAlgorithm::SHA384,
    hash: PhantomData,
};

/// Finish `hash` into a rustls `Output`.
fn finish<H: Digest>(hash: H) -> Output {
    let mut out = [0u8; Output::MAX_LEN];
    hash.finalize_into(&mut out[..H::OUTPUT_LEN]);
    Output::new(&out[..H::OUTPUT_LEN])
}

impl<H: Digest + Send + Sync + 'static> Hash for HashOf<H> {
    fn start(&self) -> Box<dyn Context> {
        Box::new(Running(H::new()))
    }

    fn hash(&self, data: &[u8]) -> Output {
        let mut hash = H::new();
        hash.update(data);
        finish(hash)
    }

    fn output_len(&self) -> usize {
        H::OUTPUT_LEN
    }

    fn algorithm(&self) -> HashAlgorithm {
        self.algorithm
    }
}

/// A transcript hash in progress.
struct Running<H>(H);

impl<H: Digest + Send + Sync + 'static> Context for Running<H> {
    fn fork_finish(&self) -> Output {
        finish(self.0.clone())
    }

    fn fork(&self) -> Box<dyn Context> {
        Box::new(Self(self.0.clone()))
    }

    fn finish(self: Box<Self>) -> Output {
        finish(self.0)
    }

    fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }
}

/// HMAC over `H` (RFC 2104) as a rustls `Hmac`.
pub(crate) struct HmacOf<H>(PhantomData<fn() -> H>);

/// HMAC-SHA-256.
pub(crate) static HMAC_SHA256: HmacOf<Sha256> = HmacOf(PhantomData);

/// HMAC-SHA-384.
pub(crate) static HMAC_SHA384: HmacOf<Sha384> = HmacOf(PhantomData);

impl<H: Digest + Send + Sync + 'static> Hmac for HmacOf<H> {
    fn with_key(&self, key: &[u8]) -> Box<dyn Key> {
        Box::new(Keyed(cryptography::Hmac::<H>::new(key)))
    }

    fn hash_output_len(&self) -> usize {
        H::OUTPUT_LEN
    }
}

/// The keyed inner and outer states, which the library wipes on drop.
struct Keyed<H: Digest>(cryptography::Hmac<H>);

impl<H: Digest + Send + Sync + 'static> Key for Keyed<H> {
    fn sign_concat(&self, first: &[u8], middle: &[&[u8]], last: &[u8]) -> Tag {
        let mut mac = self.0.clone();
        mac.update(first);
        for part in middle {
            mac.update(part);
        }
        mac.update(last);
        // The tag is a secret in the key schedule: HKDF-Expand's output is
        // HMAC output.
        let mut out = [0u8; Tag::MAX_LEN];
        mac.finalize_into(&mut out[..H::OUTPUT_LEN]);
        let tag = Tag::new(&out[..H::OUTPUT_LEN]);
        zeroize_slice(&mut out);
        tag
    }

    fn tag_len(&self) -> usize {
        H::OUTPUT_LEN
    }
}
