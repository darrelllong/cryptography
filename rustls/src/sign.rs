//! Private keys for the handshake's CertificateVerify: Ed25519 and ML-DSA.
//!
//! These are the two signature schemes whose signing the library writes to
//! be independent of the private key: Ed25519 over fixed-width field and
//! scalar arithmetic, and ML-DSA, where what varies is the number of attempts
//! FIPS 204's rejection loop takes (`POSTQUANTUM.md` in the library lists
//! what is and is not claimed). The library's RSA and ECDSA signing run on
//! variable-time big integers, and a TLS server signs with its long-term key
//! for anyone who connects, so this provider does not load those keys. It
//! still verifies their signatures; see [`crate::verify`].

use core::fmt;
use std::sync::Arc;

use cryptography::vt::{Ed25519PrivateKey, MlDsa, MlDsaParameterSet, MlDsaPrivateKey};
use cryptography::zeroize_slice;
use rustls::crypto::KeyProvider;
use rustls::pki_types::{PrivateKeyDer, SubjectPublicKeyInfoDer};
use rustls::sign::{Signer, SigningKey};
use rustls::{Error, SignatureAlgorithm, SignatureScheme};

use crate::random;

/// Loads PKCS #8 private keys: Ed25519 (RFC 8410) and ML-DSA (RFC 9881, in
/// any of its three forms: the seed, the expanded key, or both).
#[derive(Debug)]
pub struct KeyLoader;

impl KeyProvider for KeyLoader {
    fn load_private_key(
        &self,
        key_der: PrivateKeyDer<'static>,
    ) -> Result<Arc<dyn SigningKey>, Error> {
        let PrivateKeyDer::Pkcs8(pkcs8) = &key_der else {
            return Err(Error::General(
                "only PKCS #8 Ed25519 and ML-DSA private keys are supported".into(),
            ));
        };
        let der = pkcs8.secret_pkcs8_der();
        if let Some(key) = Ed25519PrivateKey::from_pkcs8_der(der) {
            return Ok(Arc::new(Ed25519Key::new(key)));
        }
        if let Some(key) = MlDsaPrivateKey::from_pkcs8_der(der) {
            return Ok(Arc::new(MlDsaKey::new(key)?));
        }
        Err(Error::General(
            "the private key is not a PKCS #8 Ed25519 or ML-DSA key".into(),
        ))
    }
}

/// An Ed25519 key and its `SubjectPublicKeyInfo`.
struct Ed25519Key {
    key: Arc<Ed25519PrivateKey>,
    spki: Vec<u8>,
}

impl Ed25519Key {
    fn new(key: Ed25519PrivateKey) -> Self {
        let spki = key.to_public_key().to_spki_der();
        Self {
            key: Arc::new(key),
            spki,
        }
    }
}

impl fmt::Debug for Ed25519Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ed25519Key").finish_non_exhaustive()
    }
}

impl SigningKey for Ed25519Key {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered
            .contains(&SignatureScheme::ED25519)
            .then(|| Box::new(Ed25519Signer(self.key.clone())) as Box<dyn Signer>)
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(SubjectPublicKeyInfoDer::from(&self.spki[..]))
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ED25519
    }
}

struct Ed25519Signer(Arc<Ed25519PrivateKey>);

impl fmt::Debug for Ed25519Signer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ed25519Signer").finish_non_exhaustive()
    }
}

impl Signer for Ed25519Signer {
    /// RFC 8032 §5.1.6: deterministic, so no randomness is drawn.
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(self.0.sign_message_bytes(message))
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ED25519
    }
}

/// The TLS signature scheme of an ML-DSA parameter set
/// (draft-ietf-tls-mldsa).
fn mldsa_scheme(parameter_set: MlDsaParameterSet) -> SignatureScheme {
    match parameter_set {
        MlDsaParameterSet::MlDsa44 => SignatureScheme::ML_DSA_44,
        MlDsaParameterSet::MlDsa65 => SignatureScheme::ML_DSA_65,
        MlDsaParameterSet::MlDsa87 => SignatureScheme::ML_DSA_87,
    }
}

/// An ML-DSA key and its `SubjectPublicKeyInfo`.
struct MlDsaKey {
    key: Arc<MlDsaPrivateKey>,
    scheme: SignatureScheme,
    spki: Vec<u8>,
}

impl MlDsaKey {
    fn new(key: MlDsaPrivateKey) -> Result<Self, Error> {
        let public_key = key
            .to_public_key()
            .ok_or_else(|| Error::General("the ML-DSA private key is inconsistent".into()))?;
        Ok(Self {
            scheme: mldsa_scheme(key.parameter_set()),
            spki: public_key.to_spki_der(),
            key: Arc::new(key),
        })
    }
}

impl fmt::Debug for MlDsaKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsaKey")
            .field("scheme", &self.scheme)
            .finish_non_exhaustive()
    }
}

impl SigningKey for MlDsaKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered.contains(&self.scheme).then(|| {
            Box::new(MlDsaSigner {
                key: self.key.clone(),
                scheme: self.scheme,
            }) as Box<dyn Signer>
        })
    }

    fn public_key(&self) -> Option<SubjectPublicKeyInfoDer<'_>> {
        Some(SubjectPublicKeyInfoDer::from(&self.spki[..]))
    }

    /// rustls has no `SignatureAlgorithm` for ML-DSA: the enumeration is the
    /// TLS 1.2 one, which ends before it. The aws-lc-rs provider reports its
    /// ML-DSA keys the same way.
    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::Unknown(0)
    }
}

struct MlDsaSigner {
    key: Arc<MlDsaPrivateKey>,
    scheme: SignatureScheme,
}

impl fmt::Debug for MlDsaSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsaSigner")
            .field("scheme", &self.scheme)
            .finish_non_exhaustive()
    }
}

impl Signer for MlDsaSigner {
    /// The hedged variant of FIPS 204 Algorithm 2, with 32 fresh bytes from
    /// the operating system as `rnd` and the empty context.
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        let mut rnd = random::array::<32>()?;
        let signature = MlDsa::sign_with_randomness(&self.key, message, &rnd);
        zeroize_slice(&mut rnd);
        signature
            .map(|signature| signature.to_wire_bytes())
            .ok_or_else(|| Error::General("ML-DSA signing failed".into()))
    }

    fn scheme(&self) -> SignatureScheme {
        self.scheme
    }
}
