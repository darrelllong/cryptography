//! Classical and modern block ciphers, stream ciphers, modes of operation,
//! hash functions, DRBGs and public-key schemes implemented in Rust from
//! their published specifications. Default production paths are portable;
//! volatile wiping and optional ARM SHA-3 use narrowly scoped unsafe code.
//!
//! Timing policy:
//! - Public-key types live under [`crate::vt`], with operation-specific timing
//!   documented there and in their modules. Big-integer operations are
//!   variable-time; X25519/X448 and Ed25519 signing use fixed-width arithmetic.
//!   PQ schemes have separate guarantees and sampling exceptions.
//! - Root-level symmetric types with bare names (`Aes128/192/256`, `Des`,
//!   `TripleDes`, `Camellia128/192/256` and the other table-driven ciphers)
//!   are the fast software paths and are variable-time: their table indices
//!   are secret key and data. Each has a `*Ct` sibling (`Aes128Ct`, `DesCt`,
//!   `TripleDesCt`, `Camellia128Ct`, …) with no secret-dependent memory access
//!   or branch; the two agree bit for bit, and the `Ct` type is the choice
//!   whenever timing matters. The same holds for [`CtrDrbgAes256`] (T-table
//!   AES) versus [`CtrDrbgAes256Ct`].
//!
//! Entropy warning:
//! - This crate does not provide an operating-system entropy source.
//! - [`CtrDrbgAes256`], [`CtrDrbgAes256Ct`], [`HashDrbg`], [`HmacDrbg`] and
//!   [`FastKeyErasure`] are deterministic generators, not seed generators.
//! - Callers must provide high-entropy external seed material for all
//!   randomness-dependent operations.
//!
//! Safety and memory policy:
//! - This crate scrubs its own secrets in every build: expanded key schedules
//!   and DRBG state on drop, caller key buffers in the `*_wiping`
//!   constructors, and secret temporaries (speculative AEAD plaintext, KDF
//!   inputs, nonce material) before they are freed, all through
//!   [`zeroize_slice`].
//! - `BigUint` values come from the sibling `rump` crate. rump is
//!   general-purpose and keeps its limb wiping off by default because wiping
//!   costs speed; this crate turns it on, so every `BigUint` wipes its limbs on
//!   drop and rump's arithmetic workspaces wipe on exit. Cargo features are
//!   additive, so any build that includes this crate wipes every rump value.
//! - Wiping is best effort: copies, reallocations, registers and swap are not
//!   all covered. It does not change the variable-time public-key algorithms.
//! - `#![deny(unsafe_code)]` holds crate-wide. The exceptions in a default
//!   build are two audited sites in `ct`, neither of which safe Rust can
//!   express: the volatile-write helper [`zeroize_slice`], and the guard that
//!   sets `PSTATE.DIT` around the X25519 and X448 ladders on aarch64
//!   processors with FEAT_DIT. The opt-in `arm-sha3` feature adds the
//!   runtime-detected aarch64 FEAT_SHA3 Keccak path.

#![deny(unsafe_code)]
#![deny(missing_docs)]

mod ct;
#[cfg(test)]
mod test_utils;

pub use ct::{zeroize_slice, Zeroable};

#[cfg(feature = "ct_profile")]
pub use ct::{
    ct_profile_measure_helper_costs, ct_profile_reset, ct_profile_snapshot, CtAnfHelperCostsNs,
    CtAnfProfile,
};

pub mod ciphers;
pub mod cprng;
pub mod hash;
pub mod modes;
pub mod public_key;

pub use ciphers::{
    aes, camellia, cast128, chacha20, des, grasshopper, magma, present, rabbit, salsa20, seed,
    serpent, simon, sm4, snow3g, speck, twofish, zuc,
};

/// Common interface for block ciphers.
///
/// Every cipher exposes in-place `encrypt` / `decrypt` operating on a byte
/// slice whose length must equal `Self::BLOCK_LEN`.
pub trait BlockCipher {
    /// Block length in bytes.
    const BLOCK_LEN: usize;
    /// Encrypt one block in-place. Panics if `block.len() != BLOCK_LEN`.
    fn encrypt(&self, block: &mut [u8]);
    /// Decrypt one block in-place. Panics if `block.len() != BLOCK_LEN`.
    fn decrypt(&self, block: &mut [u8]);
}

/// Common interface for stream ciphers.
///
/// Stream ciphers encrypt and decrypt by XORing keystream bytes into a mutable
/// buffer. The same operation is used in both directions.
pub trait StreamCipher {
    /// XOR keystream bytes into `buf` in place.
    fn fill(&mut self, buf: &mut [u8]);

    /// Alias for [`Self::fill`] for callers that prefer this terminology.
    fn apply_keystream(&mut self, buf: &mut [u8]) {
        self.fill(buf);
    }
}

/// Common interface for AEAD constructions with detached tags.
pub trait Aead {
    /// Detached authentication tag type.
    type Tag;

    /// Encrypt `data` in place and return its authentication tag.
    fn encrypt_in_place(&self, nonce: &[u8], aad: &[u8], data: &mut [u8]) -> Self::Tag;

    /// Decrypt `data` in place after authenticating `tag`.
    fn decrypt_in_place(&self, nonce: &[u8], aad: &[u8], data: &mut [u8], tag: &Self::Tag) -> bool;

    /// Encrypt `plaintext` and return `(ciphertext, tag)`.
    fn encrypt(&self, nonce: &[u8], aad: &[u8], plaintext: &[u8]) -> (Vec<u8>, Self::Tag) {
        let mut out = plaintext.to_vec();
        let tag = self.encrypt_in_place(nonce, aad, &mut out);
        (out, tag)
    }

    /// Decrypt `ciphertext` and return plaintext on successful authentication.
    fn decrypt(
        &self,
        nonce: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
        tag: &Self::Tag,
    ) -> Option<Vec<u8>> {
        let mut out = ciphertext.to_vec();
        if !self.decrypt_in_place(nonce, aad, &mut out, tag) {
            return None;
        }
        Some(out)
    }
}

/// Common interface for byte-oriented CSPRNG/DRBG outputs.
pub trait Csprng {
    /// Fill `out` with pseudorandom bytes.
    fn fill_bytes(&mut self, out: &mut [u8]);

    /// Convenience helper for consumers that want one machine word at a time.
    fn next_u64(&mut self) -> u64 {
        let mut out = [0u8; 8];
        self.fill_bytes(&mut out);
        u64::from_be_bytes(out)
    }
}

pub use ciphers::aes::{Aes128, Aes128Ct, Aes192, Aes192Ct, Aes256, Aes256Ct};
pub use ciphers::camellia::{
    Camellia, Camellia128, Camellia128Ct, Camellia192, Camellia192Ct, Camellia256, Camellia256Ct,
    CamelliaCt,
};
pub use ciphers::cast128::{Cast128, Cast128Ct, Cast5, Cast5Ct};
pub use ciphers::chacha20::{ChaCha20, XChaCha20};
pub use ciphers::des::{Des, DesCt, DesKeyError, TDesMode, TripleDes, TripleDesCt};
pub use ciphers::grasshopper::{Grasshopper, GrasshopperCt};
pub use ciphers::magma::{Magma, MagmaCt};
pub use ciphers::present::{Present, Present128, Present128Ct, Present80, Present80Ct, PresentCt};
pub use ciphers::rabbit::Rabbit;
pub use ciphers::salsa20::Salsa20;
pub use ciphers::seed::{Seed, SeedCt};
pub use ciphers::serpent::{
    Serpent, Serpent128, Serpent128Ct, Serpent192, Serpent192Ct, Serpent256, Serpent256Ct,
    SerpentCt,
};
pub use ciphers::simon::{
    Simon128_128, Simon128_192, Simon128_256, Simon32_64, Simon48_72, Simon48_96, Simon64_128,
    Simon64_96, Simon96_144, Simon96_96,
};
pub use ciphers::sm4::{Sm4, Sm4Ct, Sms4, Sms4Ct};
pub use ciphers::snow3g::{Snow3g, Snow3gCt};
pub use ciphers::speck::{
    Speck128_128, Speck128_192, Speck128_256, Speck32_64, Speck48_72, Speck48_96, Speck64_128,
    Speck64_96, Speck96_144, Speck96_96,
};
pub use ciphers::twofish::{
    Twofish, Twofish128, Twofish128Ct, Twofish192, Twofish192Ct, Twofish256, Twofish256Ct,
    TwofishCt,
};
pub use ciphers::zuc::{Zuc128, Zuc128Ct};

pub use cprng::ctr_drbg::{CtrDrbg, CtrDrbgAes256, CtrDrbgAes256Ct, CtrDrbgCipher};
pub use cprng::fast_key_erasure::FastKeyErasure;
pub use cprng::hash_drbg::HashDrbg;
pub use cprng::hmac_drbg::HmacDrbg;
pub use cprng::DrbgError;
pub use hash::hkdf::Hkdf;
pub use hash::hmac::Hmac;
pub use hash::md5::Md5;
pub use hash::ripemd160::Ripemd160;
pub use hash::sha1::Sha1;
pub use hash::sha2::{Sha224, Sha256, Sha384, Sha512, Sha512_224, Sha512_256};
pub use hash::sha3::{Sha3_224, Sha3_256, Sha3_384, Sha3_512, Shake128, Shake256};
pub use hash::{Digest, Xof};
pub use modes::{
    Aes128GcmSiv, Aes128GcmSivCt, Aes256GcmSiv, Aes256GcmSivCt, AesGcmSiv, AesKeyWrap, Cbc, Ccm,
    Cfb, Cfb8, ChaCha20Poly1305, Cmac, Ctr, Eax, Ecb, Gcm, GcmSivBlockCipher, GcmVt, Gmac, GmacVt,
    Ocb, Ofb, Poly1305, Siv, Xts,
};

/// Implements [`StreamCipher`] for a cipher by its inherent `fill`, which an
/// inherent method call resolves to ahead of the trait's.
macro_rules! impl_stream_cipher {
    ($($cipher:ty),+ $(,)?) => {$(
        impl StreamCipher for $cipher {
            fn fill(&mut self, buf: &mut [u8]) {
                self.fill(buf);
            }
        }
    )+};
}
impl_stream_cipher!(ChaCha20, XChaCha20, Salsa20, Rabbit, Snow3g, Snow3gCt, Zuc128, Zuc128Ct);

impl<C: BlockCipher> Aead for Gcm<C> {
    type Tag = [u8; 16];

    fn encrypt_in_place(&self, nonce: &[u8], aad: &[u8], data: &mut [u8]) -> Self::Tag {
        self.encrypt(nonce, aad, data)
    }

    fn decrypt_in_place(&self, nonce: &[u8], aad: &[u8], data: &mut [u8], tag: &Self::Tag) -> bool {
        self.decrypt(nonce, aad, data, tag)
    }
}

/// The variable-time GHASH path: running time depends on the hash subkey `H`
/// and on the data (see [`GcmVt`]); not for data an adversary can time.
impl<C: BlockCipher> Aead for GcmVt<C> {
    type Tag = [u8; 16];

    fn encrypt_in_place(&self, nonce: &[u8], aad: &[u8], data: &mut [u8]) -> Self::Tag {
        self.encrypt(nonce, aad, data)
    }

    fn decrypt_in_place(&self, nonce: &[u8], aad: &[u8], data: &mut [u8], tag: &Self::Tag) -> bool {
        self.decrypt(nonce, aad, data, tag)
    }
}

impl<C: BlockCipher, const TAG_LEN: usize> Aead for Ccm<C, TAG_LEN> {
    type Tag = [u8; TAG_LEN];

    fn encrypt_in_place(&self, nonce: &[u8], aad: &[u8], data: &mut [u8]) -> Self::Tag {
        self.encrypt(nonce, aad, data)
    }

    fn decrypt_in_place(&self, nonce: &[u8], aad: &[u8], data: &mut [u8], tag: &Self::Tag) -> bool {
        self.decrypt(nonce, aad, data, tag)
    }
}

impl Aead for ChaCha20Poly1305 {
    type Tag = [u8; 16];

    /// Panics if `nonce.len() != 12`.
    fn encrypt_in_place(&self, nonce: &[u8], aad: &[u8], data: &mut [u8]) -> Self::Tag {
        let nonce: &[u8; 12] = nonce
            .try_into()
            .expect("ChaCha20-Poly1305 nonce must be 12 bytes");
        self.encrypt_in_place(nonce, aad, data)
    }

    /// Panics if `nonce.len() != 12`.
    fn decrypt_in_place(&self, nonce: &[u8], aad: &[u8], data: &mut [u8], tag: &Self::Tag) -> bool {
        let nonce: &[u8; 12] = nonce
            .try_into()
            .expect("ChaCha20-Poly1305 nonce must be 12 bytes");
        self.decrypt_in_place(nonce, aad, data, tag)
    }
}

impl<C: BlockCipher> Aead for Siv<C> {
    type Tag = [u8; 16];

    fn encrypt_in_place(&self, nonce: &[u8], aad: &[u8], data: &mut [u8]) -> Self::Tag {
        let (ciphertext, tag) = self.encrypt(nonce, aad, data);
        data.copy_from_slice(&ciphertext);
        tag
    }

    fn decrypt_in_place(&self, nonce: &[u8], aad: &[u8], data: &mut [u8], tag: &Self::Tag) -> bool {
        self.decrypt(nonce, aad, data, tag)
    }
}

impl<C: BlockCipher> Aead for Eax<C> {
    type Tag = [u8; 16];

    fn encrypt_in_place(&self, nonce: &[u8], aad: &[u8], data: &mut [u8]) -> Self::Tag {
        self.encrypt(nonce, aad, data)
    }

    fn decrypt_in_place(&self, nonce: &[u8], aad: &[u8], data: &mut [u8], tag: &Self::Tag) -> bool {
        self.decrypt(nonce, aad, data, tag)
    }
}

impl<C: BlockCipher, const TAG_LEN: usize> Aead for Ocb<C, TAG_LEN> {
    type Tag = [u8; TAG_LEN];

    fn encrypt_in_place(&self, nonce: &[u8], aad: &[u8], data: &mut [u8]) -> Self::Tag {
        self.encrypt(nonce, aad, data)
    }

    fn decrypt_in_place(&self, nonce: &[u8], aad: &[u8], data: &mut [u8], tag: &Self::Tag) -> bool {
        self.decrypt(nonce, aad, data, tag)
    }
}

impl<C: GcmSivBlockCipher> Aead for AesGcmSiv<C> {
    type Tag = [u8; 16];

    /// Panics if `nonce.len() != 12`.
    fn encrypt_in_place(&self, nonce: &[u8], aad: &[u8], data: &mut [u8]) -> Self::Tag {
        let nonce: &[u8; 12] = nonce
            .try_into()
            .expect("AES-GCM-SIV nonce must be 12 bytes");
        self.encrypt(nonce, aad, data)
    }

    /// Panics if `nonce.len() != 12`.
    fn decrypt_in_place(&self, nonce: &[u8], aad: &[u8], data: &mut [u8], tag: &Self::Tag) -> bool {
        let nonce: &[u8; 12] = nonce
            .try_into()
            .expect("AES-GCM-SIV nonce must be 12 bytes");
        self.decrypt(nonce, aad, data, tag)
    }
}

/// Public-key exports with operation-specific timing policies.
///
/// RSA, DSA, finite-field DH and the generic Weierstrass and Edwards schemes
/// use variable-time big-integer arithmetic. The namespace does not select an
/// implementation or change its timing.
///
/// [`x25519`](crate::public_key::x25519) and [`x448`](crate::public_key::x448)
/// use fixed-width ladders. [`ed25519`](crate::public_key::ed25519) key generation
/// and signing use fixed-width comb and scalar arithmetic; verification is
/// variable-time. [`ml_kem`](crate::public_key::ml_kem) and round-3 NTRU KEMs
/// use masked secret arithmetic and implicit rejection.
///
/// [`uov`](crate::public_key::uov) signing uses masked field arithmetic and
/// elimination, with retries for singular systems. [`hqc`](crate::public_key::hqc)
/// decapsulation uses masked decoding and key selection but regenerates private
/// vectors with key-dependent rejection sampling. [`ml_dsa`](crate::public_key::ml_dsa)
/// signing also retains the specification's rejection loops. Read each module's
/// timing scope before using an operation in a side-channel-exposed setting.
pub mod vt {
    pub use crate::public_key::cocks::{Cocks, CocksPrivateKey, CocksPublicKey};
    pub use crate::public_key::dh::{Dh, DhParams, DhPrivateKey, DhPublicKey};
    pub use crate::public_key::dsa::{Dsa, DsaParams, DsaPrivateKey, DsaPublicKey, DsaSignature};
    pub use crate::public_key::ec::{
        b163, b233, b283, b409, b571, k163, k233, k283, k409, k571, p192, p224, p256, p384, p521,
        secp256k1, AffinePoint, CurveParams, ExplicitField,
    };
    pub use crate::public_key::ec_elgamal::{
        EcElGamal, EcElGamalCiphertext, EcElGamalPrivateKey, EcElGamalPublicKey,
    };
    pub use crate::public_key::ecdh::{Ecdh, EcdhPrivateKey, EcdhPublicKey};
    pub use crate::public_key::ecdsa::{Ecdsa, EcdsaPrivateKey, EcdsaPublicKey, EcdsaSignature};
    pub use crate::public_key::ecies::{
        Ecies, EciesDhPrimitive, EciesEncryption, EciesError, EciesHash, EciesKdf, EciesMac,
        EciesPointFormat, EciesPrivateKey, EciesPublicKey, EciesSetup,
    };
    pub use crate::public_key::ed25519::{
        Ed25519, Ed25519PrivateKey, Ed25519PublicKey, Ed25519Signature,
    };
    pub use crate::public_key::eddsa::{EdDsa, EdDsaPrivateKey, EdDsaPublicKey, EdDsaSignature};
    pub use crate::public_key::edwards_dh::{EdwardsDh, EdwardsDhPrivateKey, EdwardsDhPublicKey};
    pub use crate::public_key::edwards_elgamal::{
        EdwardsElGamal, EdwardsElGamalCiphertext, EdwardsElGamalPrivateKey, EdwardsElGamalPublicKey,
    };
    pub use crate::public_key::elgamal::{
        ElGamal, ElGamalCiphertext, ElGamalPrivateKey, ElGamalPublicKey,
    };
    pub use crate::public_key::hpke::{
        Hpke, HpkeAead, HpkeContext, HpkeKdf, HpkeKem, HpkeMode, HpkePrivateKey, HpkePublicKey,
    };
    pub use crate::public_key::hqc::{
        Hqc, HqcCiphertext, HqcParameterSet, HqcPrivateKey, HqcPublicKey, HqcSharedSecret,
    };
    pub use crate::public_key::ml_dsa::{
        MlDsa, MlDsaParameterSet, MlDsaPrivateKey, MlDsaPublicKey, MlDsaSignature,
    };
    pub use crate::public_key::ml_kem::{
        MlKem, MlKemCiphertext, MlKemParameterSet, MlKemPrivateKey, MlKemPublicKey,
        MlKemSharedSecret,
    };
    pub use crate::public_key::ntru_ees1087ep1::{
        NtruEes1087Ep1, NtruEes1087Ep1Ciphertext, NtruEes1087Ep1PrivateKey, NtruEes1087Ep1PublicKey,
    };
    pub use crate::public_key::ntru_ees1087ep2::{
        NtruEes1087Ep2, NtruEes1087Ep2Ciphertext, NtruEes1087Ep2PrivateKey, NtruEes1087Ep2PublicKey,
    };
    pub use crate::public_key::ntru_ees1171ep1::{
        NtruEes1171Ep1, NtruEes1171Ep1Ciphertext, NtruEes1171Ep1PrivateKey, NtruEes1171Ep1PublicKey,
    };
    pub use crate::public_key::ntru_ees1499ep1::{
        NtruEes1499Ep1, NtruEes1499Ep1Ciphertext, NtruEes1499Ep1PrivateKey, NtruEes1499Ep1PublicKey,
    };
    pub use crate::public_key::ntru_ees401ep1::{
        NtruEes401Ep1, NtruEes401Ep1Ciphertext, NtruEes401Ep1PrivateKey, NtruEes401Ep1PublicKey,
    };
    pub use crate::public_key::ntru_ees443ep1::{
        NtruEes443Ep1, NtruEes443Ep1Ciphertext, NtruEes443Ep1PrivateKey, NtruEes443Ep1PublicKey,
    };
    pub use crate::public_key::ntru_ees449ep1::{
        NtruEes449Ep1, NtruEes449Ep1Ciphertext, NtruEes449Ep1PrivateKey, NtruEes449Ep1PublicKey,
    };
    pub use crate::public_key::ntru_ees541ep1::{
        NtruEes541Ep1, NtruEes541Ep1Ciphertext, NtruEes541Ep1PrivateKey, NtruEes541Ep1PublicKey,
    };
    pub use crate::public_key::ntru_ees677ep1::{
        NtruEes677Ep1, NtruEes677Ep1Ciphertext, NtruEes677Ep1PrivateKey, NtruEes677Ep1PublicKey,
    };
    pub use crate::public_key::ntru_ees_core::NtruEesError;
    pub use crate::public_key::ntru_hps509::{
        NtruHps509, NtruHps509Ciphertext, NtruHps509PrivateKey, NtruHps509PublicKey,
        NtruHps509SharedSecret,
    };
    pub use crate::public_key::ntru_hps677::{
        NtruHps677, NtruHps677Ciphertext, NtruHps677PrivateKey, NtruHps677PublicKey,
        NtruHps677SharedSecret,
    };
    pub use crate::public_key::ntru_hps821::{
        NtruHps821, NtruHps821Ciphertext, NtruHps821PrivateKey, NtruHps821PublicKey,
        NtruHps821SharedSecret,
    };
    pub use crate::public_key::ntru_hrss701::{
        NtruHrss701, NtruHrss701Ciphertext, NtruHrss701PrivateKey, NtruHrss701PublicKey,
        NtruHrss701SharedSecret,
    };
    pub use crate::public_key::paillier::{Paillier, PaillierPrivateKey, PaillierPublicKey};
    pub use crate::public_key::primes::{FfcHash, FfcParameterSize, FfcSeed};
    pub use crate::public_key::rabin::{Rabin, RabinPrivateKey, RabinPublicKey};
    pub use crate::public_key::rsa::{Rsa, RsaPrivateKey, RsaPublicKey};
    pub use crate::public_key::rsa_pkcs1::{
        Pkcs1v15Digest, RsaOaep, RsaPkcs1v15Encrypt, RsaPkcs1v15Sign, RsaPss,
    };
    pub use crate::public_key::schmidt_samoa::{
        SchmidtSamoa, SchmidtSamoaPrivateKey, SchmidtSamoaPublicKey,
    };
    pub use crate::public_key::uov::{
        Uov, UovParameterSet, UovPrivateKey, UovPublicKey, UovSignature, UovVariant,
    };
    pub use crate::public_key::x25519::{X25519PrivateKey, X25519PublicKey, X25519};
    pub use crate::public_key::x448::{X448PrivateKey, X448PublicKey, X448};
    pub use rump::modular::{MontgomeryContext, MontgomeryResidue, MontgomeryScratch};
    pub use rump::{BigInt, BigUint, Sign};
}

#[cfg(test)]
mod scrub;

/// Every Rust code block in the manual is a doctest.
#[cfg(doctest)]
#[doc = include_str!("../MANUAL.md")]
pub struct ManualDoctests;

/// Every Rust code block in the README is a doctest.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
pub struct ReadmeDoctests;

/// Executable examples from `../SYMMETRIC.md`.
#[cfg(doctest)]
#[doc = include_str!("../SYMMETRIC.md")]
pub struct SymmetricDoctests;

/// Executable examples from `../ASYMMETRIC.md`.
#[cfg(doctest)]
#[doc = include_str!("../ASYMMETRIC.md")]
pub struct AsymmetricDoctests;

/// Executable examples from `../POSTQUANTUM.md`.
#[cfg(doctest)]
#[doc = include_str!("../POSTQUANTUM.md")]
pub struct PostquantumDoctests;

/// Executable examples from `ciphers/README.md`.
#[cfg(doctest)]
#[doc = include_str!("ciphers/README.md")]
pub struct CipherGuideDoctests;

/// Executable examples from `modes/README.md`.
#[cfg(doctest)]
#[doc = include_str!("modes/README.md")]
pub struct ModeGuideDoctests;

/// Executable examples from `hash/README.md`.
#[cfg(doctest)]
#[doc = include_str!("hash/README.md")]
pub struct HashGuideDoctests;

/// Executable examples from `cprng/README.md`.
#[cfg(doctest)]
#[doc = include_str!("cprng/README.md")]
pub struct GeneratorGuideDoctests;

/// Executable examples from `public_key/README.md`.
#[cfg(doctest)]
#[doc = include_str!("public_key/README.md")]
pub struct PublicKeyGuideDoctests;
