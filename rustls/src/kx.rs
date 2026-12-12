//! Key exchange groups: X25519, the hybrid X25519MLKEM768, and an
//! experimental hybrid of X25519 with HQC-1.
//!
//! Every private value here is ephemeral: it is drawn from the operating
//! system for one handshake and wiped when the exchange completes or is
//! dropped.
//!
//! Timing is the library's, per operation. X25519 is a fixed-width ladder
//! with masked swaps. ML-KEM decapsulation uses masked arithmetic and
//! implicit rejection. HQC decapsulation is variable-time in the key: it
//! regenerates the private vectors by rejection sampling. Each HQC key here
//! is used for one decapsulation.

use core::fmt;
use core::marker::PhantomData;

use cryptography::vt::{
    Hqc, HqcCiphertext, HqcParameterSet, HqcPrivateKey, HqcPublicKey, MlKem, MlKemCiphertext,
    MlKemParameterSet, MlKemPrivateKey, MlKemPublicKey, X25519PrivateKey, X25519PublicKey,
};
use cryptography::zeroize_slice;
use rustls::crypto::{ActiveKeyExchange, CompletedKeyExchange, SharedSecret, SupportedKxGroup};
use rustls::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion};

use crate::random;

/// The codepoint this crate uses for [`X25519HQC1`]: `0xFE48`, in the range
/// RFC 8446 §4.2.7 reserves for private use (`0xFE00`–`0xFEFF`).
///
/// HQC has no assigned TLS group. Two endpoints agree on this number only
/// because both run this crate.
pub const X25519HQC1_CODEPOINT: u16 = 0xFE48;

/// A key share of the wrong length, or one the group refuses.
const INVALID_KEY_SHARE: Error = Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare);

const X25519_LEN: usize = 32;

/// X25519 (RFC 7748; RFC 8446 §4.2.8.2).
#[derive(Debug)]
pub struct X25519Group;

/// X25519, group `0x001D`.
pub static X25519: &dyn SupportedKxGroup = &X25519Group;

/// Our half of an X25519 exchange.
struct X25519Exchange {
    private_key: X25519PrivateKey,
    public_key: [u8; X25519_LEN],
}

impl X25519Exchange {
    fn start() -> Result<Self, Error> {
        let mut scalar = random::array::<X25519_LEN>()?;
        let private_key = X25519PrivateKey::from_raw_bytes_wiping(&mut scalar);
        let public_key = private_key.to_public_key().to_raw_bytes();
        Ok(Self {
            private_key,
            public_key,
        })
    }

    /// The shared u-coordinate. A peer value that gives the all-zero output
    /// is refused, as RFC 8446 §7.4.2 requires.
    fn agree(&self, peer: &[u8]) -> Result<[u8; X25519_LEN], Error> {
        let peer: &[u8; X25519_LEN] = peer.try_into().map_err(|_| INVALID_KEY_SHARE)?;
        self.private_key
            .agree(&X25519PublicKey::from_raw_bytes(peer))
            .ok_or(INVALID_KEY_SHARE)
    }
}

impl SupportedKxGroup for X25519Group {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        Ok(Box::new(X25519Exchange::start()?))
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519
    }
}

impl ActiveKeyExchange for X25519Exchange {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        let mut shared = self.agree(peer_pub_key)?;
        let secret = SharedSecret::from(&shared[..]);
        zeroize_slice(&mut shared);
        Ok(secret)
    }

    fn pub_key(&self) -> &[u8] {
        &self.public_key
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519
    }
}

/// A key-encapsulation mechanism with a 32-byte shared secret, as a hybrid's
/// post-quantum half.
pub(crate) trait Kem: Send + Sync + 'static {
    /// The decapsulation key, wiped by the library when dropped.
    type DecapsulationKey: Send + Sync;

    /// Length of the encapsulation key, which is the client's share.
    const ENCAPSULATION_KEY_LEN: usize;
    /// Length of the ciphertext, which is the server's share.
    const CIPHERTEXT_LEN: usize;

    /// A fresh key pair; the encapsulation key is in its wire encoding.
    fn generate() -> Result<(Vec<u8>, Self::DecapsulationKey), Error>;

    /// Encapsulate to the peer's key: the ciphertext and the shared secret.
    fn encapsulate(encapsulation_key: &[u8]) -> Result<(Vec<u8>, [u8; 32]), Error>;

    /// Decapsulate the peer's ciphertext.
    fn decapsulate(key: &Self::DecapsulationKey, ciphertext: &[u8]) -> Result<[u8; 32], Error>;
}

/// ML-KEM-768 (FIPS 203).
pub(crate) struct MlKem768;

impl Kem for MlKem768 {
    type DecapsulationKey = MlKemPrivateKey;

    const ENCAPSULATION_KEY_LEN: usize = 1184;
    const CIPHERTEXT_LEN: usize = 1088;

    fn generate() -> Result<(Vec<u8>, MlKemPrivateKey), Error> {
        // d ‖ z of ML-KEM.KeyGen (FIPS 203 Algorithm 19).
        let mut seed = random::array::<64>()?;
        let (public_key, private_key) = MlKem::keygen_from_seed(MlKemParameterSet::MlKem768, &seed);
        zeroize_slice(&mut seed);
        Ok((public_key.to_wire_bytes(), private_key))
    }

    fn encapsulate(encapsulation_key: &[u8]) -> Result<(Vec<u8>, [u8; 32]), Error> {
        // `from_wire_bytes` applies the encapsulation-key checks of FIPS 203
        // §7.2: the length and the modulus check.
        let public_key =
            MlKemPublicKey::from_wire_bytes(MlKemParameterSet::MlKem768, encapsulation_key)
                .ok_or(INVALID_KEY_SHARE)?;
        let mut m = random::array::<32>()?;
        let (ciphertext, shared) = MlKem::encaps_with_randomness(&public_key, &m);
        zeroize_slice(&mut m);
        Ok((ciphertext.to_wire_bytes(), shared.to_wire_bytes()))
    }

    fn decapsulate(key: &MlKemPrivateKey, ciphertext: &[u8]) -> Result<[u8; 32], Error> {
        let ciphertext = MlKemCiphertext::from_wire_bytes(MlKemParameterSet::MlKem768, ciphertext)
            .ok_or(INVALID_KEY_SHARE)?;
        MlKem::decaps(key, &ciphertext)
            .map(|shared| shared.to_wire_bytes())
            .ok_or(INVALID_KEY_SHARE)
    }
}

/// HQC-1 (HQC specification version 5.1, NIST security level 1).
pub(crate) struct Hqc1;

impl Kem for Hqc1 {
    type DecapsulationKey = HqcPrivateKey;

    const ENCAPSULATION_KEY_LEN: usize = 2241;
    const CIPHERTEXT_LEN: usize = 4433;

    fn generate() -> Result<(Vec<u8>, HqcPrivateKey), Error> {
        let mut seed = random::array::<32>()?;
        let (public_key, private_key) = Hqc::keygen_from_seed(HqcParameterSet::Hqc1, &seed);
        zeroize_slice(&mut seed);
        Ok((public_key.to_wire_bytes(), private_key))
    }

    fn encapsulate(encapsulation_key: &[u8]) -> Result<(Vec<u8>, [u8; 32]), Error> {
        let public_key = HqcPublicKey::from_wire_bytes(HqcParameterSet::Hqc1, encapsulation_key)
            .ok_or(INVALID_KEY_SHARE)?;
        // The random message m (16 bytes for HQC-1) and the 16-byte salt.
        let mut m = random::array::<16>()?;
        let salt = random::array::<16>()?;
        let result = Hqc::encaps_with_randomness(&public_key, &m, &salt);
        zeroize_slice(&mut m);
        let (ciphertext, shared) = result.ok_or(INVALID_KEY_SHARE)?;
        Ok((ciphertext.to_wire_bytes(), shared.to_wire_bytes()))
    }

    fn decapsulate(key: &HqcPrivateKey, ciphertext: &[u8]) -> Result<[u8; 32], Error> {
        let ciphertext = HqcCiphertext::from_wire_bytes(HqcParameterSet::Hqc1, ciphertext)
            .ok_or(INVALID_KEY_SHARE)?;
        Hqc::decaps(key, &ciphertext)
            .map(|shared| shared.to_wire_bytes())
            .ok_or(INVALID_KEY_SHARE)
    }
}

/// A hybrid of the KEM `K` with X25519, laid out as
/// draft-ietf-tls-ecdhe-mlkem lays out X25519MLKEM768: in the key shares and
/// in the shared secret the KEM's part comes first and X25519's second.
///
/// | | client share | server share | secret |
/// |---|---|---|---|
/// | first | encapsulation key | ciphertext | KEM secret |
/// | second | X25519 public key | X25519 public key | X25519 secret |
pub struct Hybrid<K> {
    name: NamedGroup,
    kem: PhantomData<fn() -> K>,
}

impl<K> fmt::Debug for Hybrid<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Hybrid").field("name", &self.name).finish()
    }
}

/// X25519MLKEM768, group `0x11EC`: ML-KEM-768 with X25519.
pub static X25519MLKEM768: &dyn SupportedKxGroup = &Hybrid::<MlKem768> {
    name: NamedGroup::X25519MLKEM768,
    kem: PhantomData,
};

/// HQC-1 with X25519, at the private-use codepoint
/// [`X25519HQC1_CODEPOINT`].
///
/// This is an experiment, not a standard: no other TLS stack knows the
/// codepoint, so it interoperates only with this crate. It is not in
/// [`crate::provider`]; [`crate::provider_with_hqc`] offers it in place of
/// X25519MLKEM768.
pub static X25519HQC1: &dyn SupportedKxGroup = &Hybrid::<Hqc1> {
    name: NamedGroup::Unknown(X25519HQC1_CODEPOINT),
    kem: PhantomData,
};

/// The KEM's secret followed by X25519's, with the two inputs wiped.
fn combine(mut kem: [u8; 32], mut x25519: [u8; X25519_LEN]) -> SharedSecret {
    let mut both = [0u8; 32 + X25519_LEN];
    both[..32].copy_from_slice(&kem);
    both[32..].copy_from_slice(&x25519);
    let secret = SharedSecret::from(&both[..]);
    zeroize_slice(&mut both);
    zeroize_slice(&mut kem);
    zeroize_slice(&mut x25519);
    secret
}

/// Split a share into its KEM part of `kem_len` bytes and its X25519 part.
fn split(share: &[u8], kem_len: usize) -> Result<(&[u8], &[u8]), Error> {
    if share.len() != kem_len + X25519_LEN {
        return Err(INVALID_KEY_SHARE);
    }
    Ok(share.split_at(kem_len))
}

impl<K: Kem> SupportedKxGroup for Hybrid<K> {
    /// The client's side: a KEM key pair and an X25519 key pair.
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let x25519 = X25519Exchange::start()?;
        let (encapsulation_key, decapsulation_key) = K::generate()?;
        let mut share = encapsulation_key;
        share.extend_from_slice(&x25519.public_key);
        Ok(Box::new(HybridExchange::<K> {
            name: self.name,
            decapsulation_key,
            x25519,
            share,
        }))
    }

    /// The server's side, which needs no state: encapsulate to the client's
    /// key and run X25519 against the client's public key.
    fn start_and_complete(&self, peer_pub_key: &[u8]) -> Result<CompletedKeyExchange, Error> {
        let (encapsulation_key, peer_x25519) = split(peer_pub_key, K::ENCAPSULATION_KEY_LEN)?;
        let x25519 = X25519Exchange::start()?;
        let x25519_secret = x25519.agree(peer_x25519)?;
        let (ciphertext, kem_secret) = K::encapsulate(encapsulation_key)?;
        let mut share = ciphertext;
        share.extend_from_slice(&x25519.public_key);
        Ok(CompletedKeyExchange {
            group: self.name,
            pub_key: share,
            secret: combine(kem_secret, x25519_secret),
        })
    }

    fn name(&self) -> NamedGroup {
        self.name
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

/// The client's half of a hybrid exchange.
struct HybridExchange<K: Kem> {
    name: NamedGroup,
    decapsulation_key: K::DecapsulationKey,
    x25519: X25519Exchange,
    share: Vec<u8>,
}

impl<K: Kem> ActiveKeyExchange for HybridExchange<K> {
    fn complete(self: Box<Self>, peer_pub_key: &[u8]) -> Result<SharedSecret, Error> {
        let (ciphertext, peer_x25519) = split(peer_pub_key, K::CIPHERTEXT_LEN)?;
        let x25519_secret = self.x25519.agree(peer_x25519)?;
        let kem_secret = K::decapsulate(&self.decapsulation_key, ciphertext)?;
        Ok(combine(kem_secret, x25519_secret))
    }

    /// The X25519 key pair doubles as a plain X25519 share, so a client can
    /// offer both groups in one flight without a second key generation
    /// (draft-ietf-tls-hybrid-design).
    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        Some((NamedGroup::X25519, &self.x25519.public_key))
    }

    fn complete_hybrid_component(
        self: Box<Self>,
        peer_pub_key: &[u8],
    ) -> Result<SharedSecret, Error> {
        let mut shared = self.x25519.agree(peer_pub_key)?;
        let secret = SharedSecret::from(&shared[..]);
        zeroize_slice(&mut shared);
        Ok(secret)
    }

    fn pub_key(&self) -> &[u8] {
        &self.share
    }

    fn group(&self) -> NamedGroup {
        self.name
    }
}
