//! Signature verification for certificates and for the handshake's
//! CertificateVerify.
//!
//! Verification handles only public values (a public key, a message and a
//! signature), so the library's variable-time big-integer paths for RSA and
//! ECDSA are sound here. Signing with those keys is another matter; see
//! [`crate::sign`].

use core::fmt;
use core::marker::PhantomData;

use cryptography::vt::{
    p256, p384, p521, CurveParams, EcdsaPublicKey, EcdsaSignature, Ed25519PublicKey, MlDsa,
    MlDsaParameterSet, MlDsaPublicKey, MlDsaSignature, Pkcs1v15Digest, RsaPkcs1v15Sign, RsaPss,
    RsaPublicKey,
};
use cryptography::{Digest, Sha256, Sha384, Sha512};
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::{
    alg_id, AlgorithmIdentifier, InvalidSignature, SignatureVerificationAlgorithm,
};
use rustls::SignatureScheme;

/// Turn the library's yes or no into the trait's result.
fn accept(valid: bool) -> Result<(), InvalidSignature> {
    if valid {
        Ok(())
    } else {
        Err(InvalidSignature)
    }
}

/// Ed25519 (RFC 8032; RFC 8410 for the certificate encoding).
#[derive(Debug)]
struct Ed25519Verify;

impl SignatureVerificationAlgorithm for Ed25519Verify {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        let key = Ed25519PublicKey::from_raw_bytes(public_key).ok_or(InvalidSignature)?;
        accept(key.verify_message_bytes(message, signature))
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ED25519
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ED25519
    }
}

/// ML-DSA (FIPS 204) with the empty context, as RFC 9881 specifies for
/// certificates and draft-ietf-tls-mldsa for the handshake.
struct MlDsaVerify {
    parameter_set: MlDsaParameterSet,
    id: AlgorithmIdentifier,
}

impl fmt::Debug for MlDsaVerify {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MlDsaVerify({:?})", self.parameter_set)
    }
}

impl SignatureVerificationAlgorithm for MlDsaVerify {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        let key = MlDsaPublicKey::from_wire_bytes(self.parameter_set, public_key)
            .ok_or(InvalidSignature)?;
        let signature = MlDsaSignature::from_wire_bytes(self.parameter_set, signature)
            .ok_or(InvalidSignature)?;
        accept(MlDsa::verify(&key, message, &signature))
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        self.id
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        self.id
    }
}

/// ECDSA (FIPS 186-5) over one curve with the hash `H`, the signature a DER
/// `ECDSA-Sig-Value`.
struct EcdsaVerify<H> {
    curve: fn() -> CurveParams,
    key_id: AlgorithmIdentifier,
    signature_id: AlgorithmIdentifier,
    name: &'static str,
    hash: PhantomData<fn() -> H>,
}

impl<H> fmt::Debug for EcdsaVerify<H> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name)
    }
}

impl<H: Digest + 'static> SignatureVerificationAlgorithm for EcdsaVerify<H> {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        // An uncompressed or compressed SEC 1 point, checked to be on the
        // curve and not the point at infinity.
        let key =
            EcdsaPublicKey::from_wire_bytes((self.curve)(), public_key).ok_or(InvalidSignature)?;
        let signature = EcdsaSignature::from_der(signature).ok_or(InvalidSignature)?;
        accept(key.verify_message::<H>(message, &signature))
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        self.key_id
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        self.signature_id
    }
}

/// The RSA modulus sizes accepted, in bits: the range the other rustls
/// providers accept.
const RSA_BITS: core::ops::RangeInclusive<usize> = 2048..=8192;

/// Decode a PKCS #1 `RSAPublicKey` and check the modulus size.
fn rsa_key(public_key: &[u8]) -> Result<RsaPublicKey, InvalidSignature> {
    let key = RsaPublicKey::from_pkcs1_der(public_key).ok_or(InvalidSignature)?;
    if RSA_BITS.contains(&key.modulus().bits()) {
        Ok(key)
    } else {
        Err(InvalidSignature)
    }
}

/// RSASSA-PKCS1-v1_5 (RFC 8017 §8.2) with the hash `H`.
struct RsaPkcs1Verify<H> {
    signature_id: AlgorithmIdentifier,
    name: &'static str,
    hash: PhantomData<fn() -> H>,
}

impl<H> fmt::Debug for RsaPkcs1Verify<H> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name)
    }
}

impl<H: Pkcs1v15Digest + 'static> SignatureVerificationAlgorithm for RsaPkcs1Verify<H> {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        accept(RsaPkcs1v15Sign::<H>::verify(
            &rsa_key(public_key)?,
            message,
            signature,
        ))
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::RSA_ENCRYPTION
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        self.signature_id
    }
}

/// RSASSA-PSS (RFC 8017 §8.1) with the hash `H`, MGF1 over `H`, and a salt
/// as long as the hash output: the only form TLS 1.3 uses (RFC 8446
/// §4.2.3).
struct RsaPssVerify<H> {
    signature_id: AlgorithmIdentifier,
    name: &'static str,
    hash: PhantomData<fn() -> H>,
}

impl<H> fmt::Debug for RsaPssVerify<H> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name)
    }
}

impl<H: Digest + 'static> SignatureVerificationAlgorithm for RsaPssVerify<H> {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        accept(RsaPss::<H>::verify(
            &rsa_key(public_key)?,
            message,
            signature,
            H::OUTPUT_LEN,
        ))
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::RSA_ENCRYPTION
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        self.signature_id
    }
}

/// Ed25519.
pub static ED25519: &dyn SignatureVerificationAlgorithm = &Ed25519Verify;

/// ML-DSA-44.
pub static ML_DSA_44: &dyn SignatureVerificationAlgorithm = &MlDsaVerify {
    parameter_set: MlDsaParameterSet::MlDsa44,
    id: alg_id::ML_DSA_44,
};

/// ML-DSA-65.
pub static ML_DSA_65: &dyn SignatureVerificationAlgorithm = &MlDsaVerify {
    parameter_set: MlDsaParameterSet::MlDsa65,
    id: alg_id::ML_DSA_65,
};

/// ML-DSA-87.
pub static ML_DSA_87: &dyn SignatureVerificationAlgorithm = &MlDsaVerify {
    parameter_set: MlDsaParameterSet::MlDsa87,
    id: alg_id::ML_DSA_87,
};

/// One ECDSA verifier: a curve's key under one hash.
macro_rules! ecdsa {
    ($name:ident, $curve:ident, $key_id:ident, $hash:ty, $signature_id:ident, $doc:literal) => {
        #[doc = $doc]
        pub static $name: &dyn SignatureVerificationAlgorithm = &EcdsaVerify::<$hash> {
            curve: $curve,
            key_id: alg_id::$key_id,
            signature_id: alg_id::$signature_id,
            name: stringify!($name),
            hash: PhantomData,
        };
    };
}

ecdsa!(
    ECDSA_P256_SHA256,
    p256,
    ECDSA_P256,
    Sha256,
    ECDSA_SHA256,
    "ECDSA, P-256 key, SHA-256."
);
ecdsa!(
    ECDSA_P256_SHA384,
    p256,
    ECDSA_P256,
    Sha384,
    ECDSA_SHA384,
    "ECDSA, P-256 key, SHA-384."
);
ecdsa!(
    ECDSA_P256_SHA512,
    p256,
    ECDSA_P256,
    Sha512,
    ECDSA_SHA512,
    "ECDSA, P-256 key, SHA-512."
);
ecdsa!(
    ECDSA_P384_SHA256,
    p384,
    ECDSA_P384,
    Sha256,
    ECDSA_SHA256,
    "ECDSA, P-384 key, SHA-256."
);
ecdsa!(
    ECDSA_P384_SHA384,
    p384,
    ECDSA_P384,
    Sha384,
    ECDSA_SHA384,
    "ECDSA, P-384 key, SHA-384."
);
ecdsa!(
    ECDSA_P384_SHA512,
    p384,
    ECDSA_P384,
    Sha512,
    ECDSA_SHA512,
    "ECDSA, P-384 key, SHA-512."
);
ecdsa!(
    ECDSA_P521_SHA256,
    p521,
    ECDSA_P521,
    Sha256,
    ECDSA_SHA256,
    "ECDSA, P-521 key, SHA-256."
);
ecdsa!(
    ECDSA_P521_SHA384,
    p521,
    ECDSA_P521,
    Sha384,
    ECDSA_SHA384,
    "ECDSA, P-521 key, SHA-384."
);
ecdsa!(
    ECDSA_P521_SHA512,
    p521,
    ECDSA_P521,
    Sha512,
    ECDSA_SHA512,
    "ECDSA, P-521 key, SHA-512."
);

/// One RSA verifier.
macro_rules! rsa {
    ($name:ident, $kind:ident, $hash:ty, $signature_id:expr, $doc:literal) => {
        #[doc = $doc]
        pub static $name: &dyn SignatureVerificationAlgorithm = &$kind::<$hash> {
            signature_id: $signature_id,
            name: stringify!($name),
            hash: PhantomData,
        };
    };
}

// RFC 4055 §5 says the parameters of the `sha*WithRSAEncryption` identifiers
// MUST be NULL but that implementations MUST also accept them absent. The
// three below are the identifiers without the NULL: the OID alone.
const RSA_PKCS1_SHA256_ABSENT: AlgorithmIdentifier = AlgorithmIdentifier::from_slice(&[
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b,
]);
const RSA_PKCS1_SHA384_ABSENT: AlgorithmIdentifier = AlgorithmIdentifier::from_slice(&[
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0c,
]);
const RSA_PKCS1_SHA512_ABSENT: AlgorithmIdentifier = AlgorithmIdentifier::from_slice(&[
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0d,
]);

rsa!(
    RSA_PKCS1_SHA256,
    RsaPkcs1Verify,
    Sha256,
    alg_id::RSA_PKCS1_SHA256,
    "RSA PKCS #1 v1.5, SHA-256."
);
rsa!(
    RSA_PKCS1_SHA384,
    RsaPkcs1Verify,
    Sha384,
    alg_id::RSA_PKCS1_SHA384,
    "RSA PKCS #1 v1.5, SHA-384."
);
rsa!(
    RSA_PKCS1_SHA512,
    RsaPkcs1Verify,
    Sha512,
    alg_id::RSA_PKCS1_SHA512,
    "RSA PKCS #1 v1.5, SHA-512."
);
rsa!(
    RSA_PKCS1_SHA256_ABSENT_PARAMS,
    RsaPkcs1Verify,
    Sha256,
    RSA_PKCS1_SHA256_ABSENT,
    "RSA PKCS #1 v1.5, SHA-256, identifier without parameters."
);
rsa!(
    RSA_PKCS1_SHA384_ABSENT_PARAMS,
    RsaPkcs1Verify,
    Sha384,
    RSA_PKCS1_SHA384_ABSENT,
    "RSA PKCS #1 v1.5, SHA-384, identifier without parameters."
);
rsa!(
    RSA_PKCS1_SHA512_ABSENT_PARAMS,
    RsaPkcs1Verify,
    Sha512,
    RSA_PKCS1_SHA512_ABSENT,
    "RSA PKCS #1 v1.5, SHA-512, identifier without parameters."
);
rsa!(
    RSA_PSS_SHA256,
    RsaPssVerify,
    Sha256,
    alg_id::RSA_PSS_SHA256,
    "RSA-PSS, SHA-256, with an `rsaEncryption` key."
);
rsa!(
    RSA_PSS_SHA384,
    RsaPssVerify,
    Sha384,
    alg_id::RSA_PSS_SHA384,
    "RSA-PSS, SHA-384, with an `rsaEncryption` key."
);
rsa!(
    RSA_PSS_SHA512,
    RsaPssVerify,
    Sha512,
    alg_id::RSA_PSS_SHA512,
    "RSA-PSS, SHA-512, with an `rsaEncryption` key."
);

/// Every verifier, and which of them serve each TLS signature scheme.
///
/// `all` is what certificate chains may be signed with. `mapping` is what the
/// peer's CertificateVerify may be signed with, in the order this endpoint
/// prefers: the post-quantum and Edwards schemes first.
pub static SUPPORTED_ALGORITHMS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[
        ML_DSA_44,
        ML_DSA_65,
        ML_DSA_87,
        ED25519,
        ECDSA_P256_SHA256,
        ECDSA_P256_SHA384,
        ECDSA_P256_SHA512,
        ECDSA_P384_SHA256,
        ECDSA_P384_SHA384,
        ECDSA_P384_SHA512,
        ECDSA_P521_SHA256,
        ECDSA_P521_SHA384,
        ECDSA_P521_SHA512,
        RSA_PSS_SHA256,
        RSA_PSS_SHA384,
        RSA_PSS_SHA512,
        RSA_PKCS1_SHA256,
        RSA_PKCS1_SHA384,
        RSA_PKCS1_SHA512,
        RSA_PKCS1_SHA256_ABSENT_PARAMS,
        RSA_PKCS1_SHA384_ABSENT_PARAMS,
        RSA_PKCS1_SHA512_ABSENT_PARAMS,
    ],
    mapping: &[
        (SignatureScheme::ML_DSA_65, &[ML_DSA_65]),
        (SignatureScheme::ML_DSA_87, &[ML_DSA_87]),
        (SignatureScheme::ML_DSA_44, &[ML_DSA_44]),
        (SignatureScheme::ED25519, &[ED25519]),
        // TLS 1.3 fixes the curve with the scheme (RFC 8446 §4.2.3).
        (SignatureScheme::ECDSA_NISTP384_SHA384, &[ECDSA_P384_SHA384]),
        (SignatureScheme::ECDSA_NISTP256_SHA256, &[ECDSA_P256_SHA256]),
        (SignatureScheme::ECDSA_NISTP521_SHA512, &[ECDSA_P521_SHA512]),
        (SignatureScheme::RSA_PSS_SHA512, &[RSA_PSS_SHA512]),
        (SignatureScheme::RSA_PSS_SHA384, &[RSA_PSS_SHA384]),
        (SignatureScheme::RSA_PSS_SHA256, &[RSA_PSS_SHA256]),
        (SignatureScheme::RSA_PKCS1_SHA512, &[RSA_PKCS1_SHA512]),
        (SignatureScheme::RSA_PKCS1_SHA384, &[RSA_PKCS1_SHA384]),
        (SignatureScheme::RSA_PKCS1_SHA256, &[RSA_PKCS1_SHA256]),
    ],
};
