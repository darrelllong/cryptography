//! A [rustls](https://docs.rs/rustls) `CryptoProvider` built on
//! `cryptography-rs`, with the operating system's entropy from the sibling
//! `entropy` crate.
//!
//! The provider speaks TLS 1.3 only.
//!
//! | Part | What it offers |
//! |---|---|
//! | Cipher suites | `TLS_AES_256_GCM_SHA384`, `TLS_AES_128_GCM_SHA256`, `TLS_CHACHA20_POLY1305_SHA256` |
//! | Key exchange | X25519MLKEM768, X25519 |
//! | Signing keys | Ed25519, ML-DSA-44, ML-DSA-65, ML-DSA-87 (PKCS #8) |
//! | Signatures verified | the above, and ECDSA on P-256, P-384 and P-521, RSA PKCS #1 v1.5 and RSA-PSS |
//! | Randomness | `/dev/urandom` (`ProcessPrng` on Windows) through `entropy::rng::OsRng` |
//!
//! ```no_run
//! use std::sync::Arc;
//!
//! let roots = rustls::RootCertStore::empty();
//! let config = rustls::ClientConfig::builder_with_provider(Arc::new(
//!     cryptography_rustls::provider(),
//! ))
//! .with_safe_default_protocol_versions()
//! .unwrap()
//! .with_root_certificates(roots)
//! .with_no_client_auth();
//! ```
//!
//! # What is left out, and why
//!
//! - **RSA and ECDSA private keys.** The library signs with them on
//!   variable-time big integers. A server would do that with its long-term
//!   key for every client that connects. Their signatures are still
//!   verified, since verification touches only public values, so a client
//!   using this provider can talk to servers with RSA and ECDSA
//!   certificates.
//! - **ECDH on the NIST curves**, for the same reason: the scalar
//!   multiplication is variable-time.
//! - **TLS 1.2**, QUIC, HPKE (Encrypted Client Hello) and stateless session
//!   tickets.
//!
//! # HQC
//!
//! [`kx::X25519HQC1`] is a hybrid of HQC-1 and X25519 at a private-use
//! codepoint. HQC has no assigned TLS group, so it interoperates only with
//! another endpoint running this crate. [`provider_with_hqc`] offers it in
//! place of X25519MLKEM768.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod aead;
mod hash;
pub mod kx;
pub mod random;
pub mod sign;
pub mod verify;

use rustls::crypto::tls13::HkdfUsingHmac;
use rustls::crypto::{CipherSuiteCommon, CryptoProvider, SupportedKxGroup};
use rustls::{CipherSuite, SupportedCipherSuite, Tls13CipherSuite};

/// The limit on records under one AES-GCM key, after which rustls updates
/// the key: 2^24, the bound of RFC 8446 §5.5 (about 2^24.5 full-size
/// records).
const AES_GCM_RECORD_LIMIT: u64 = 1 << 24;

/// `TLS_AES_256_GCM_SHA384` (RFC 8446 §B.4).
pub static TLS13_AES_256_GCM_SHA384: SupportedCipherSuite =
    SupportedCipherSuite::Tls13(&Tls13CipherSuite {
        common: CipherSuiteCommon {
            suite: CipherSuite::TLS13_AES_256_GCM_SHA384,
            hash_provider: &hash::SHA384,
            confidentiality_limit: AES_GCM_RECORD_LIMIT,
        },
        hkdf_provider: &HkdfUsingHmac(&hash::HMAC_SHA384),
        aead_alg: &aead::AES_256_GCM,
        quic: None,
    });

/// `TLS_AES_128_GCM_SHA256` (RFC 8446 §B.4).
pub static TLS13_AES_128_GCM_SHA256: SupportedCipherSuite =
    SupportedCipherSuite::Tls13(&Tls13CipherSuite {
        common: CipherSuiteCommon {
            suite: CipherSuite::TLS13_AES_128_GCM_SHA256,
            hash_provider: &hash::SHA256,
            confidentiality_limit: AES_GCM_RECORD_LIMIT,
        },
        hkdf_provider: &HkdfUsingHmac(&hash::HMAC_SHA256),
        aead_alg: &aead::AES_128_GCM,
        quic: None,
    });

/// `TLS_CHACHA20_POLY1305_SHA256` (RFC 8446 §B.4). RFC 8446 §5.5 gives
/// ChaCha20-Poly1305 no record limit short of the sequence number's.
pub static TLS13_CHACHA20_POLY1305_SHA256: SupportedCipherSuite =
    SupportedCipherSuite::Tls13(&Tls13CipherSuite {
        common: CipherSuiteCommon {
            suite: CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
            hash_provider: &hash::SHA256,
            confidentiality_limit: u64::MAX,
        },
        hkdf_provider: &HkdfUsingHmac(&hash::HMAC_SHA256),
        aead_alg: &aead::CHACHA20_POLY1305,
        quic: None,
    });

/// The cipher suites, in the order this provider prefers them.
pub static ALL_CIPHER_SUITES: &[SupportedCipherSuite] = &[
    TLS13_AES_256_GCM_SHA384,
    TLS13_AES_128_GCM_SHA256,
    TLS13_CHACHA20_POLY1305_SHA256,
];

/// The standard key exchange groups, the hybrid first.
pub static DEFAULT_KX_GROUPS: &[&dyn SupportedKxGroup] = &[kx::X25519MLKEM768, kx::X25519];

/// The provider: TLS 1.3 with X25519MLKEM768 and X25519, Ed25519 and ML-DSA
/// keys, and the operating system's randomness.
///
/// Pass it to `ClientConfig::builder_with_provider` or
/// `ServerConfig::builder_with_provider`, or install it for the process with
/// `CryptoProvider::install_default`.
#[must_use]
pub fn provider() -> CryptoProvider {
    CryptoProvider {
        cipher_suites: ALL_CIPHER_SUITES.to_vec(),
        kx_groups: DEFAULT_KX_GROUPS.to_vec(),
        signature_verification_algorithms: verify::SUPPORTED_ALGORITHMS,
        secure_random: &random::OsRandom,
        key_provider: &sign::KeyLoader,
    }
}

/// [`provider`] with the experimental [`kx::X25519HQC1`] in place of
/// X25519MLKEM768: the groups are the HQC hybrid, then X25519.
///
/// The ML-KEM hybrid has to go for the HQC one to be used. A rustls server
/// ranks the groups both sides support, and ranks every codepoint it does not
/// recognise below the ML-KEM hybrids, whatever order the provider lists
/// them in; so HQC is chosen only when one side does not offer ML-KEM.
///
/// Two endpoints built on this provider negotiate the HQC hybrid. A standard
/// peer does not know the codepoint and negotiates plain X25519 with it,
/// which is not post-quantum. Use it to experiment, not to deploy.
#[must_use]
pub fn provider_with_hqc() -> CryptoProvider {
    let mut provider = provider();
    provider.kx_groups = vec![kx::X25519HQC1, kx::X25519];
    provider
}
