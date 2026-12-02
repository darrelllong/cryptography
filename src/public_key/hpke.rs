//! Hybrid Public Key Encryption (RFC 9180, `pubs/rfc9180.txt`).
//!
//! HPKE encrypts messages to a recipient's public key, with associated data.
//! A key encapsulation mechanism (KEM) gives the two sides a shared secret
//! and the sender an encapsulation `enc` of it, a key derivation function
//! (KDF) runs the key schedule that binds the mode, the PSK identifier and
//! the `info` string, and an AEAD seals each message under a nonce taken from
//! a sequence number.
//!
//! # What is implemented
//!
//! Every identifier RFC 9180 §7 registers, in every combination:
//!
//! | Table | Identifier | Algorithm |
//! |---|---|---|
//! | 2, KEM | 0x0010 | DHKEM(P-256, HKDF-SHA256) |
//! | | 0x0011 | DHKEM(P-384, HKDF-SHA384) |
//! | | 0x0012 | DHKEM(P-521, HKDF-SHA512) |
//! | | 0x0020 | DHKEM(X25519, HKDF-SHA256) |
//! | | 0x0021 | DHKEM(X448, HKDF-SHA512) |
//! | 3, KDF | 0x0001 | HKDF-SHA256 |
//! | | 0x0002 | HKDF-SHA384 |
//! | | 0x0003 | HKDF-SHA512 |
//! | 5, AEAD | 0x0001 | AES-128-GCM |
//! | | 0x0002 | AES-256-GCM |
//! | | 0x0003 | ChaCha20Poly1305 |
//! | | 0xFFFF | Export-only |
//!
//! A [`Hpke`] is a ciphersuite: one [`HpkeKem`], one [`HpkeKdf`] and one
//! [`HpkeAead`]. Its functions are the setup functions of §5.1, in the four
//! modes of Table 1 ([`HpkeMode`]), and the single-shot functions of §6.
//! [`HpkeContext`] is the context of §5.2 and §5.3. [`HpkePublicKey`] and
//! [`HpkePrivateKey`] are the keys of a KEM, in the byte forms of §7.1.1 and
//! §7.1.2.
//!
//! # What it promises
//!
//! A ciphertext is an encapsulated key `enc` and an AEAD ciphertext. Opening
//! it requires the recipient's private key, and returns `None` if the
//! encapsulation, the associated data, the info string or the ciphertext was
//! altered: the AEAD tag covers the message and the associated data, and the
//! key schedule binds the mode, the PSK identifier and the info string, so a
//! context built from different ones derives a different key.
//!
//! Auth mode additionally requires the sender's private key and binds the
//! sender's public key into the shared secret, so opening proves the message
//! came from the holder of that key or of the recipient's (§9.1.1). PSK mode
//! mixes a pre-shared key into the schedule. Neither hides the sender's or
//! recipient's identity, and none of the modes hides the message length.
//!
//! # Validation of keys
//!
//! §7.1.4 is applied where a key enters and where an agreement leaves. A
//! P-256, P-384 or P-521 public key, an encapsulated key included, is the
//! uncompressed SEC 1 point of exactly `Npk` octets and passes the crate's
//! public-key validation (SEC 1 §3.2.2.1): the partial validation of SP
//! 800-56A Rev. 3 §5.6.2.3.4 that §7.1.4 names (not the point at infinity,
//! coordinates in range, on the curve) and the check `n·Q = ∞`, which on
//! these curves of cofactor 1 refuses nothing more. An agreement that is the
//! point at infinity is refused. An X25519 or X448 public key is any `Npk`
//! octets, as RFC 7748 §5 defines the functions, and an agreement that is the
//! all-zero value (RFC 7748 §6.1, §6.2) is refused, which refuses every key
//! of small order.
//!
//! # Timing
//!
//! The X25519 and X448 KEMs compute every public key and every agreement on
//! the Montgomery ladders of [`x25519`] and [`x448`], the code
//! `scripts/ct_codegen.sh` reads. The P-256, P-384 and P-521 KEMs compute
//! theirs with the scalar multiplication of [`ec`](crate::public_key::ec),
//! which is variable-time: its running time and memory access depend on the
//! scalar, here a private key or the ephemeral key of an encapsulation.
//!
//! # Tests
//!
//! `tests/vectors/rfc9180_test_vectors.txt` holds the 128 vectors of the file
//! RFC 9180 cites as \[TestVectors\]: KEMs 0x0010, 0x0012, 0x0020 and 0x0021,
//! KDFs 0x0001 and 0x0003, the four AEAD identifiers and the four modes. The
//! module's tests replay the values below the public API: `DeriveKeyPair`,
//! `Encap` and `Decap`, the key schedule, and the nonce and ciphertext at
//! each sequence number the file keeps. `tests/kat_rfc9180_hpke.rs` replays
//! every vector through the public API and holds the refusals.
//!
//! RFC 9180 publishes no known answers for DHKEM(P-384, HKDF-SHA384)
//! (0x0011) or for HKDF-SHA384 (0x0002): its vector file has none and its
//! Appendix A prints none. Those two are checked by round trips in all four
//! modes with every AEAD, by the sizes of Tables 2 and 3, and by
//! decapsulation refusing an encapsulated key that is malformed or off the
//! curve. What they are built from has known answers of its own: P-384
//! agreement in `tests/kat_rfc5903_ecdh.rs` and HMAC-SHA-384 in
//! `tests/kat_hmac_cmac.rs`.

use crate::ct::zeroize_slice;
use crate::hash::hkdf::Hkdf;
use crate::public_key::ec::{p256, p384, p521, CurveParams};
use crate::public_key::ecdh::{Ecdh, EcdhPrivateKey, EcdhPublicKey};
use crate::public_key::x25519::{self, X25519PrivateKey, X25519PublicKey, X25519_LEN};
use crate::public_key::x448::{self, X448PrivateKey, X448PublicKey, X448_LEN};
use crate::{Aead, Aes128Ct, Aes256Ct, ChaCha20Poly1305, Csprng, Gcm, Sha256, Sha384, Sha512};
use rump::BigUint;

/// The version label every labeled derivation carries (§4).
const VERSION: &[u8] = b"HPKE-v1";

/// `Nsk` of Table 2 for the NIST curves: the octet length of the group
/// order, which on each of these curves is also that of a field element, the
/// width of a coordinate in `SerializePublicKey` (SEC 1 §2.3.3, §2.3.5).
const P256_SCALAR_BYTES: usize = 32;
const P384_SCALAR_BYTES: usize = 48;
const P521_SCALAR_BYTES: usize = 66;

/// `Nk` of Table 5.
const AES_128_GCM_KEY_BYTES: usize = 16;
const AES_256_GCM_KEY_BYTES: usize = 32;
const CHACHA20_POLY1305_KEY_BYTES: usize = 32;

/// `Nn` of Table 5, the same for its three AEADs.
const NONCE_BYTES: usize = 12;

/// `Nt` (§5.2): "Nt = 16 for AEAD algorithms defined in this document".
const TAG_BYTES: usize = 16;

/// The KDFs of RFC 9180 §7.2, Table 3.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HpkeKdf {
    /// `kdf_id` 0x0001: HKDF-SHA256.
    HkdfSha256,
    /// `kdf_id` 0x0002: HKDF-SHA384.
    HkdfSha384,
    /// `kdf_id` 0x0003: HKDF-SHA512.
    HkdfSha512,
}

impl HpkeKdf {
    const ALL: [Self; 3] = [Self::HkdfSha256, Self::HkdfSha384, Self::HkdfSha512];

    /// The `kdf_id` of Table 3.
    #[must_use]
    pub const fn id(self) -> u16 {
        match self {
            Self::HkdfSha256 => 0x0001,
            Self::HkdfSha384 => 0x0002,
            Self::HkdfSha512 => 0x0003,
        }
    }

    /// The KDF Table 3 registers under `id`, or `None` for any other value.
    #[must_use]
    pub fn from_id(id: u16) -> Option<Self> {
        Self::ALL.into_iter().find(|kdf| kdf.id() == id)
    }

    /// `Nh` of Table 3: the length of `Extract`'s output, the digest length
    /// of the KDF's hash.
    #[must_use]
    pub const fn extract_len(self) -> usize {
        match self {
            Self::HkdfSha256 => Sha256::OUTPUT_LEN,
            Self::HkdfSha384 => Sha384::OUTPUT_LEN,
            Self::HkdfSha512 => Sha512::OUTPUT_LEN,
        }
    }

    /// `Extract(salt, ikm)` (§4): HKDF-Extract (RFC 5869 §2.2).
    fn extract(self, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
        match self {
            Self::HkdfSha256 => Hkdf::<Sha256>::extract(Some(salt), ikm).prk().to_vec(),
            Self::HkdfSha384 => Hkdf::<Sha384>::extract(Some(salt), ikm).prk().to_vec(),
            Self::HkdfSha512 => Hkdf::<Sha512>::extract(Some(salt), ikm).prk().to_vec(),
        }
    }

    /// `Expand(prk, info, L)` (§4): HKDF-Expand (RFC 5869 §2.3) filling `out`,
    /// whose length is `L`. Returns `false`, with `out` untouched, when `L`
    /// exceeds `255·Nh` or `prk` is not `Nh` octets.
    fn expand(self, prk: &[u8], info: &[u8], out: &mut [u8]) -> bool {
        match self {
            Self::HkdfSha256 => {
                Hkdf::<Sha256>::from_prk(prk).is_some_and(|hkdf| hkdf.expand(info, out))
            }
            Self::HkdfSha384 => {
                Hkdf::<Sha384>::from_prk(prk).is_some_and(|hkdf| hkdf.expand(info, out))
            }
            Self::HkdfSha512 => {
                Hkdf::<Sha512>::from_prk(prk).is_some_and(|hkdf| hkdf.expand(info, out))
            }
        }
    }
}

/// `LabeledExtract(salt, label, ikm)` (§4):
/// `Extract(salt, concat("HPKE-v1", suite_id, label, ikm))`.
fn labeled_extract(
    kdf: HpkeKdf,
    suite_id: &[u8],
    salt: &[u8],
    label: &[u8],
    ikm: &[u8],
) -> Vec<u8> {
    let mut labeled_ikm = [VERSION, suite_id, label, ikm].concat();
    let prk = kdf.extract(salt, &labeled_ikm);
    zeroize_slice(&mut labeled_ikm);
    prk
}

/// `LabeledExpand(prk, label, info, L)` (§4):
/// `Expand(prk, concat(I2OSP(L, 2), "HPKE-v1", suite_id, label, info), L)`.
///
/// Returns `None` when `L` exceeds `255·Nh`, the most HKDF-Expand produces
/// (RFC 5869 §2.3); every `L` within that bound fits `I2OSP(L, 2)`.
fn labeled_expand(
    kdf: HpkeKdf,
    suite_id: &[u8],
    prk: &[u8],
    label: &[u8],
    info: &[u8],
    len: usize,
) -> Option<Vec<u8>> {
    let length = u16::try_from(len).ok()?;
    let labeled_info = [&length.to_be_bytes()[..], VERSION, suite_id, label, info].concat();
    let mut out = vec![0u8; len];
    kdf.expand(prk, &labeled_info, &mut out).then_some(out)
}

/// The KEMs of RFC 9180 §7.1, Table 2. Each is the `DHKEM(Group, KDF)` of
/// §4.1 and has `AuthEncap` and `AuthDecap`, so each serves all four modes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HpkeKem {
    /// `kem_id` 0x0010: DHKEM(P-256, HKDF-SHA256).
    P256HkdfSha256,
    /// `kem_id` 0x0011: DHKEM(P-384, HKDF-SHA384).
    P384HkdfSha384,
    /// `kem_id` 0x0012: DHKEM(P-521, HKDF-SHA512).
    P521HkdfSha512,
    /// `kem_id` 0x0020: DHKEM(X25519, HKDF-SHA256).
    X25519HkdfSha256,
    /// `kem_id` 0x0021: DHKEM(X448, HKDF-SHA512).
    X448HkdfSha512,
}

/// The Diffie-Hellman group of a KEM (§4.1).
enum Group {
    /// P-256, P-384 or P-521: the curve's constructor, and the `bitmask`
    /// `DeriveKeyPair` applies to the first octet of a candidate (§7.1.3).
    Nist {
        curve: fn() -> CurveParams,
        bitmask: u8,
    },
    X25519,
    X448,
}

impl HpkeKem {
    const ALL: [Self; 5] = [
        Self::P256HkdfSha256,
        Self::P384HkdfSha384,
        Self::P521HkdfSha512,
        Self::X25519HkdfSha256,
        Self::X448HkdfSha512,
    ];

    /// The `kem_id` of Table 2.
    #[must_use]
    pub const fn id(self) -> u16 {
        match self {
            Self::P256HkdfSha256 => 0x0010,
            Self::P384HkdfSha384 => 0x0011,
            Self::P521HkdfSha512 => 0x0012,
            Self::X25519HkdfSha256 => 0x0020,
            Self::X448HkdfSha512 => 0x0021,
        }
    }

    /// The KEM Table 2 registers under `id`, or `None` for any other value.
    #[must_use]
    pub fn from_id(id: u16) -> Option<Self> {
        Self::ALL.into_iter().find(|kem| kem.id() == id)
    }

    /// The KDF of `DHKEM(Group, KDF)`, which the KEM's own derivations use
    /// whatever the KDF of the ciphersuite (§4.1).
    const fn kdf(self) -> HpkeKdf {
        match self {
            Self::P256HkdfSha256 | Self::X25519HkdfSha256 => HpkeKdf::HkdfSha256,
            Self::P384HkdfSha384 => HpkeKdf::HkdfSha384,
            Self::P521HkdfSha512 | Self::X448HkdfSha512 => HpkeKdf::HkdfSha512,
        }
    }

    /// The group, with what §7.1.3 fixes for it: `bitmask` is 0xFF for P-256
    /// and P-384 and 0x01 for P-521.
    fn group(self) -> Group {
        match self {
            Self::P256HkdfSha256 => Group::Nist {
                curve: p256,
                bitmask: 0xff,
            },
            Self::P384HkdfSha384 => Group::Nist {
                curve: p384,
                bitmask: 0xff,
            },
            Self::P521HkdfSha512 => Group::Nist {
                curve: p521,
                bitmask: 0x01,
            },
            Self::X25519HkdfSha256 => Group::X25519,
            Self::X448HkdfSha512 => Group::X448,
        }
    }

    /// `Nsecret` of Table 2, the length of the KEM shared secret: `Nh` of the
    /// KEM's KDF (§4.1).
    #[must_use]
    pub const fn shared_secret_len(self) -> usize {
        self.kdf().extract_len()
    }

    /// `Nenc` of Table 2, the length of an encapsulated key: a serialized
    /// public key, so `Npk` (§4.1).
    #[must_use]
    pub const fn enc_len(self) -> usize {
        self.public_key_len()
    }

    /// `Npk` of Table 2, the length of a serialized public key (§7.1.1): the
    /// octet 04 and two coordinates on a NIST curve (SEC 1 §2.3.3), the
    /// u-coordinate on X25519 and X448.
    #[must_use]
    pub const fn public_key_len(self) -> usize {
        match self {
            Self::P256HkdfSha256 | Self::P384HkdfSha384 | Self::P521HkdfSha512 => {
                1 + 2 * self.private_key_len()
            }
            Self::X25519HkdfSha256 | Self::X448HkdfSha512 => self.private_key_len(),
        }
    }

    /// `Nsk` of Table 2, the length of a serialized private key (§7.1.2).
    #[must_use]
    pub const fn private_key_len(self) -> usize {
        match self {
            Self::P256HkdfSha256 => P256_SCALAR_BYTES,
            Self::P384HkdfSha384 => P384_SCALAR_BYTES,
            Self::P521HkdfSha512 => P521_SCALAR_BYTES,
            Self::X25519HkdfSha256 => X25519_LEN,
            Self::X448HkdfSha512 => X448_LEN,
        }
    }

    /// `suite_id = concat("KEM", I2OSP(kem_id, 2))` (§4.1), which the KEM's
    /// own derivations use in place of the ciphersuite's.
    fn suite_id(self) -> [u8; 5] {
        let mut suite_id = [0u8; 5];
        suite_id[..3].copy_from_slice(b"KEM");
        suite_id[3..].copy_from_slice(&self.id().to_be_bytes());
        suite_id
    }

    /// `GenerateKeyPair()` (§4), computed as `DeriveKeyPair(random(Nsk))`,
    /// the implementation §4 names. Returns `(skX, pkX)`.
    ///
    /// # Panics
    ///
    /// Panics on the `DeriveKeyPairError` of §7.1.3, which takes 256
    /// candidates in a row outside `[1, order − 1]`: a P-256 candidate is
    /// outside it with probability below 2⁻³¹, a P-384 or P-521 candidate
    /// with less, and X25519 and X448 have no such error.
    #[must_use]
    pub fn generate_key_pair<R: Csprng>(self, rng: &mut R) -> (HpkePrivateKey, HpkePublicKey) {
        let mut ikm = vec![0u8; self.private_key_len()];
        rng.fill_bytes(&mut ikm);
        let pair = self.derive_key_pair(&ikm);
        zeroize_slice(&mut ikm);
        pair.expect("DeriveKeyPair rejects 256 candidates in a row with negligible probability")
    }

    /// `DeriveKeyPair(ikm)` (§7.1.3): the key pair `ikm` determines, as
    /// `(skX, pkX)`. The key has the entropy of `ikm`, which §7.1.3 says
    /// should be at least `Nsk` octets.
    ///
    /// Returns `None` on the `DeriveKeyPairError` of §7.1.3; see
    /// [`Self::generate_key_pair`] for how rare that is.
    #[must_use]
    pub fn derive_key_pair(self, ikm: &[u8]) -> Option<(HpkePrivateKey, HpkePublicKey)> {
        let mut dkp_prk = labeled_extract(self.kdf(), &self.suite_id(), &[], b"dkp_prk", ikm);
        let key = self.private_key_from(&dkp_prk);
        zeroize_slice(&mut dkp_prk);
        let private = HpkePrivateKey::new(self, key?);
        let public = private.to_public_key();
        Some((private, public))
    }

    /// `DeriveKeyPair` (§7.1.3) from `dkp_prk` on: rejection sampling over
    /// the scalars of a NIST curve, one expansion for X25519 and X448.
    fn private_key_from(self, dkp_prk: &[u8]) -> Option<PrivateKey> {
        let expand = |label: &[u8], info: &[u8]| {
            labeled_expand(
                self.kdf(),
                &self.suite_id(),
                dkp_prk,
                label,
                info,
                self.private_key_len(),
            )
        };
        match self.group() {
            Group::Nist { curve, bitmask } => {
                // `counter` runs to 255, the last value `I2OSP(counter, 1)`
                // encodes; past it §7.1.3 raises DeriveKeyPairError.
                for counter in 0..=u8::MAX {
                    let mut bytes = expand(b"candidate", &[counter])?;
                    bytes[0] &= bitmask;
                    let sk = BigUint::from_be_bytes(&bytes);
                    zeroize_slice(&mut bytes);
                    // The loop of §7.1.3 goes round again while `sk == 0 or
                    // sk >= order`, which is what `from_secret_scalar` refuses.
                    if let Some((_, private)) = Ecdh::from_secret_scalar(curve(), &sk) {
                        return Some(PrivateKey::Nist(Box::new(private)));
                    }
                }
                None
            }
            Group::X25519 => {
                let mut sk = expand(b"sk", &[])?;
                let sk = sk.as_mut_slice().try_into().ok()?;
                let key = X25519PrivateKey::from_raw_bytes_wiping(sk);
                Some(PrivateKey::X25519(key))
            }
            Group::X448 => {
                let mut sk = expand(b"sk", &[])?;
                let sk = sk.as_mut_slice().try_into().ok()?;
                let key = X448PrivateKey::from_raw_bytes_wiping(sk);
                Some(PrivateKey::X448(key))
            }
        }
    }

    /// `Encap(pkR)` or, given the sender's key, `AuthEncap(pkR, skS)` (§4.1),
    /// with `ephemeral` the key pair `GenerateKeyPair()` returned for this
    /// KEM. Returns `(shared_secret, enc)`.
    fn encap(
        self,
        ephemeral: &HpkePrivateKey,
        recipient: &HpkePublicKey,
        sender: Option<&HpkePrivateKey>,
    ) -> Option<(Vec<u8>, Vec<u8>)> {
        let dh = match sender {
            None => ephemeral.dh(recipient)?,
            Some(sender) => concatenated_dh((ephemeral, recipient), (sender, recipient))?,
        };
        let enc = ephemeral.public.serialize();
        let sender = sender.map(|sender| &sender.public);
        let shared_secret = self.extract_and_expand(dh, &enc, recipient, sender)?;
        Some((shared_secret, enc))
    }

    /// `Decap(enc, skR)` or, given the sender's key, `AuthDecap(enc, skR,
    /// pkS)` (§4.1). Returns `shared_secret`.
    fn decap(
        self,
        enc: &[u8],
        recipient: &HpkePrivateKey,
        sender: Option<&HpkePublicKey>,
    ) -> Option<Vec<u8>> {
        let ephemeral = HpkePublicKey::deserialize(self, enc)?;
        let dh = match sender {
            None => recipient.dh(&ephemeral)?,
            Some(sender) => concatenated_dh((recipient, &ephemeral), (recipient, sender))?,
        };
        self.extract_and_expand(dh, enc, &recipient.public, sender)
    }

    /// `ExtractAndExpand(dh, kem_context)` (§4.1) over
    /// `kem_context = concat(enc, pkRm)`, or `concat(enc, pkRm, pkSm)` in the
    /// auth forms. `dh` is wiped.
    fn extract_and_expand(
        self,
        mut dh: Vec<u8>,
        enc: &[u8],
        recipient: &HpkePublicKey,
        sender: Option<&HpkePublicKey>,
    ) -> Option<Vec<u8>> {
        let mut kem_context = [enc, recipient.serialize().as_slice()].concat();
        if let Some(sender) = sender {
            kem_context.extend_from_slice(&sender.serialize());
        }
        let (kdf, suite_id) = (self.kdf(), self.suite_id());
        let mut eae_prk = labeled_extract(kdf, &suite_id, &[], b"eae_prk", &dh);
        zeroize_slice(&mut dh);
        let shared_secret = labeled_expand(
            kdf,
            &suite_id,
            &eae_prk,
            b"shared_secret",
            &kem_context,
            self.shared_secret_len(),
        );
        zeroize_slice(&mut eae_prk);
        shared_secret
    }
}

/// `concat(DH(sk1, pk1), DH(sk2, pk2))`, the `dh` of `AuthEncap` and
/// `AuthDecap` (§4.1). Each agreement is wiped once copied.
fn concatenated_dh(
    first: (&HpkePrivateKey, &HpkePublicKey),
    second: (&HpkePrivateKey, &HpkePublicKey),
) -> Option<Vec<u8>> {
    let mut first_dh = first.0.dh(first.1)?;
    let mut second_dh = second.0.dh(second.1);
    let dh = second_dh
        .as_ref()
        .map(|second_dh| [first_dh.as_slice(), second_dh.as_slice()].concat());
    zeroize_slice(&mut first_dh);
    if let Some(second_dh) = &mut second_dh {
        zeroize_slice(second_dh);
    }
    dh
}

/// A public key in the form its group computes on.
#[derive(Clone, Debug)]
enum PublicKey {
    /// A validated point of P-256, P-384 or P-521.
    Nist(Box<EcdhPublicKey>),
    /// The `Npk` octets as given: for X25519 and X448, `SerializePublicKey`
    /// and `DeserializePublicKey` are the identity (§7.1.1).
    X25519([u8; X25519_LEN]),
    X448([u8; X448_LEN]),
}

/// A private key in the form its group computes on. Each form wipes its
/// scalar when dropped: the X25519 and X448 keys in their own `Drop`, the
/// NIST scalar as a `BigUint`.
enum PrivateKey {
    Nist(Box<EcdhPrivateKey>),
    X25519(X25519PrivateKey),
    X448(X448PrivateKey),
}

/// A KEM public key (RFC 9180 §4): `pkR`, `pkS` or `pkE`.
#[derive(Clone, Debug)]
pub struct HpkePublicKey {
    kem: HpkeKem,
    key: PublicKey,
}

impl HpkePublicKey {
    /// `DeserializePublicKey(pkXm)` (§7.1.1) with the validation of §7.1.4.
    ///
    /// Returns `None`, the `DeserializeError` and `ValidationError` of §8.2,
    /// unless `bytes` is `Npk` octets. On a NIST curve they must also be the
    /// uncompressed form of a point that is on the curve with coordinates in
    /// range, which excludes the point at infinity and the compressed form,
    /// neither of which has `Npk` octets. On X25519 and X448 every `Npk`
    /// octets are a key (RFC 7748 §5); one of small order is refused when an
    /// agreement with it gives the all-zero value. The octets are kept as
    /// given, so two encodings of one u-coordinate are two keys: each is its
    /// own `pkXm` in the `kem_context` of §4.1.
    #[must_use]
    pub fn deserialize(kem: HpkeKem, bytes: &[u8]) -> Option<Self> {
        if bytes.len() != kem.public_key_len() {
            return None;
        }
        let key = match kem.group() {
            Group::Nist { curve, .. } => {
                PublicKey::Nist(Box::new(EcdhPublicKey::from_wire_bytes(curve(), bytes)?))
            }
            Group::X25519 => PublicKey::X25519(bytes.try_into().ok()?),
            Group::X448 => PublicKey::X448(bytes.try_into().ok()?),
        };
        Some(Self { kem, key })
    }

    /// `SerializePublicKey(pkX)` (§7.1.1): `Npk` octets, the uncompressed
    /// SEC 1 point on a NIST curve and the octets the key was made from on
    /// X25519 and X448.
    #[must_use]
    pub fn serialize(&self) -> Vec<u8> {
        match &self.key {
            PublicKey::Nist(key) => key.to_wire_bytes(),
            PublicKey::X25519(u) => u.to_vec(),
            PublicKey::X448(u) => u.to_vec(),
        }
    }

    /// The KEM this key belongs to.
    #[must_use]
    pub fn kem(&self) -> HpkeKem {
        self.kem
    }
}

/// A KEM private key (RFC 9180 §4): `skR` or `skS`, held with its public key.
///
/// The scalar is wiped when the key is dropped.
pub struct HpkePrivateKey {
    key: PrivateKey,
    public: HpkePublicKey,
}

impl core::fmt::Debug for HpkePrivateKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("HpkePrivateKey(<redacted>)")
    }
}

impl HpkePrivateKey {
    /// The key around a group's private key, with `pk(skX)` computed once.
    fn new(kem: HpkeKem, key: PrivateKey) -> Self {
        let public = match &key {
            PrivateKey::Nist(key) => PublicKey::Nist(Box::new(key.to_public_key())),
            PrivateKey::X25519(key) => PublicKey::X25519(key.to_public_key().to_raw_bytes()),
            PrivateKey::X448(key) => PublicKey::X448(key.to_public_key().to_raw_bytes()),
        };
        let public = HpkePublicKey { kem, key: public };
        Self { key, public }
    }

    /// `DeserializePrivateKey(skXm)` (§7.1.2).
    ///
    /// Returns `None`, the `DeserializeError` of §8.2, unless `bytes` is
    /// `Nsk` octets. On a NIST curve they are a big-endian integer, which
    /// must be in `[1, order − 1]`: a field element of the scalar field (SEC
    /// 1 §2.3.6) that is not zero. On X25519 and X448 the octets are clamped
    /// as RFC 7748 §5 decodes a scalar, so every `Nsk` octets are a key.
    #[must_use]
    pub fn deserialize(kem: HpkeKem, bytes: &[u8]) -> Option<Self> {
        if bytes.len() != kem.private_key_len() {
            return None;
        }
        let key = match kem.group() {
            Group::Nist { curve, .. } => {
                let sk = BigUint::from_be_bytes(bytes);
                PrivateKey::Nist(Box::new(Ecdh::from_secret_scalar(curve(), &sk)?.1))
            }
            Group::X25519 => {
                let mut sk: [u8; X25519_LEN] = bytes.try_into().ok()?;
                x25519::clamp_scalar(&mut sk);
                PrivateKey::X25519(X25519PrivateKey::from_raw_bytes_wiping(&mut sk))
            }
            Group::X448 => {
                let mut sk: [u8; X448_LEN] = bytes.try_into().ok()?;
                x448::clamp_scalar(&mut sk);
                PrivateKey::X448(X448PrivateKey::from_raw_bytes_wiping(&mut sk))
            }
        };
        Some(Self::new(kem, key))
    }

    /// `SerializePrivateKey(skX)` (§7.1.2): `Nsk` octets, the big-endian
    /// scalar on a NIST curve and the clamped scalar on X25519 and X448.
    #[must_use]
    pub fn serialize(&self) -> Vec<u8> {
        match &self.key {
            PrivateKey::Nist(key) => key
                .private_scalar()
                .to_be_bytes_padded(self.public.kem.private_key_len()),
            PrivateKey::X25519(key) => {
                let mut sk = key.to_raw_bytes();
                x25519::clamp_scalar(&mut sk);
                let serialized = sk.to_vec();
                zeroize_slice(&mut sk);
                serialized
            }
            PrivateKey::X448(key) => {
                let mut sk = key.to_raw_bytes();
                x448::clamp_scalar(&mut sk);
                let serialized = sk.to_vec();
                zeroize_slice(&mut sk);
                serialized
            }
        }
    }

    /// `pk(skX)` (§3): the public key of this private key.
    #[must_use]
    pub fn to_public_key(&self) -> HpkePublicKey {
        self.public.clone()
    }

    /// The KEM this key belongs to.
    #[must_use]
    pub fn kem(&self) -> HpkeKem {
        self.public.kem
    }

    /// `DH(skX, pkY)` (§4.1), `Ndh` octets: the x-coordinate of the shared
    /// point on a NIST curve, the output of X25519 or X448 otherwise.
    ///
    /// Returns `None`, the `ValidationError` of §7.1.4, when the shared point
    /// is the point at infinity or the output is the all-zero value, and
    /// when the two keys belong to different KEMs.
    fn dh(&self, public: &HpkePublicKey) -> Option<Vec<u8>> {
        match (&self.key, &public.key) {
            (PrivateKey::Nist(private), PublicKey::Nist(public)) => {
                private.agree_x_coordinate(public)
            }
            (PrivateKey::X25519(private), PublicKey::X25519(u)) => {
                let mut dh = private.agree(&X25519PublicKey::from_raw_bytes(u))?;
                let copied = dh.to_vec();
                zeroize_slice(&mut dh);
                Some(copied)
            }
            (PrivateKey::X448(private), PublicKey::X448(u)) => {
                let mut dh = private.agree(&X448PublicKey::from_raw_bytes(u))?;
                let copied = dh.to_vec();
                zeroize_slice(&mut dh);
                Some(copied)
            }
            _ => None,
        }
    }
}

/// The AEADs of RFC 9180 §7.3, Table 5.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HpkeAead {
    /// `aead_id` 0x0001: AES-128-GCM.
    Aes128Gcm,
    /// `aead_id` 0x0002: AES-256-GCM.
    Aes256Gcm,
    /// `aead_id` 0x0003: ChaCha20Poly1305.
    ChaCha20Poly1305,
    /// `aead_id` 0xFFFF: export-only. A context under it exports secrets
    /// (§5.3) and neither seals nor opens.
    ExportOnly,
}

impl HpkeAead {
    const ALL: [Self; 4] = [
        Self::Aes128Gcm,
        Self::Aes256Gcm,
        Self::ChaCha20Poly1305,
        Self::ExportOnly,
    ];

    /// The `aead_id` of Table 5.
    #[must_use]
    pub const fn id(self) -> u16 {
        match self {
            Self::Aes128Gcm => 0x0001,
            Self::Aes256Gcm => 0x0002,
            Self::ChaCha20Poly1305 => 0x0003,
            Self::ExportOnly => 0xffff,
        }
    }

    /// The AEAD Table 5 registers under `id`, or `None` for any other value.
    #[must_use]
    pub fn from_id(id: u16) -> Option<Self> {
        Self::ALL.into_iter().find(|aead| aead.id() == id)
    }

    /// `Nk` of Table 5, or `None` for the export-only identifier, which has
    /// no key.
    const fn key_len(self) -> Option<usize> {
        match self {
            Self::Aes128Gcm => Some(AES_128_GCM_KEY_BYTES),
            Self::Aes256Gcm => Some(AES_256_GCM_KEY_BYTES),
            Self::ChaCha20Poly1305 => Some(CHACHA20_POLY1305_KEY_BYTES),
            Self::ExportOnly => None,
        }
    }

    /// The AEAD under `key`, whose length is `Nk`, or `None` for the
    /// export-only identifier, which has no `Seal` or `Open`. The key is
    /// copied into an array filled in place, which the cipher's constructor
    /// wipes.
    fn keyed(self, key: &[u8]) -> Option<Box<dyn Aead<Tag = [u8; TAG_BYTES]>>> {
        match self {
            Self::Aes128Gcm => {
                let mut k = [0u8; AES_128_GCM_KEY_BYTES];
                k.copy_from_slice(key);
                Some(Box::new(Gcm::new(Aes128Ct::new_wiping(&mut k))))
            }
            Self::Aes256Gcm => {
                let mut k = [0u8; AES_256_GCM_KEY_BYTES];
                k.copy_from_slice(key);
                Some(Box::new(Gcm::new(Aes256Ct::new_wiping(&mut k))))
            }
            Self::ChaCha20Poly1305 => {
                let mut k = [0u8; CHACHA20_POLY1305_KEY_BYTES];
                k.copy_from_slice(key);
                Some(Box::new(ChaCha20Poly1305::new_wiping(&mut k)))
            }
            Self::ExportOnly => None,
        }
    }
}

/// A mode of RFC 9180 §5.1, Table 1, with the inputs it adds to the
/// recipient's key.
///
/// `K` is the sender's KEM key as the caller holds it: an [`HpkePrivateKey`],
/// `skS`, when setting up a sender, and an [`HpkePublicKey`], `pkS`, when
/// setting up a recipient.
pub enum HpkeMode<'a, K> {
    /// `mode_base`, 0x00: the recipient's key alone.
    Base,
    /// `mode_psk`, 0x01: a pre-shared key beside it.
    Psk {
        /// The pre-shared key, which must not be empty. §5.1.2 requires at
        /// least 32 octets of entropy.
        psk: &'a [u8],
        /// The identifier of the pre-shared key, which must not be empty.
        psk_id: &'a [u8],
    },
    /// `mode_auth`, 0x02: the sender's key beside it.
    Auth {
        /// The sender's key.
        sender: &'a K,
    },
    /// `mode_auth_psk`, 0x03: both.
    AuthPsk {
        /// The pre-shared key, as in [`Self::Psk`].
        psk: &'a [u8],
        /// The identifier of the pre-shared key, as in [`Self::Psk`].
        psk_id: &'a [u8],
        /// The sender's key.
        sender: &'a K,
    },
}

impl<K> Clone for HpkeMode<'_, K> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<K> Copy for HpkeMode<'_, K> {}

impl<'a, K> HpkeMode<'a, K> {
    /// The mode's value in Table 1.
    const fn id(self) -> u8 {
        match self {
            Self::Base => 0x00,
            Self::Psk { .. } => 0x01,
            Self::Auth { .. } => 0x02,
            Self::AuthPsk { .. } => 0x03,
        }
    }

    /// `psk` and `psk_id`: the mode's own, or `default_psk` and
    /// `default_psk_id`, the empty string (§5.1).
    const fn psk_inputs(self) -> (&'a [u8], &'a [u8]) {
        match self {
            Self::Psk { psk, psk_id } | Self::AuthPsk { psk, psk_id, .. } => (psk, psk_id),
            Self::Base | Self::Auth { .. } => (&[], &[]),
        }
    }

    /// `skS` or `pkS`, in the modes that authenticate the sender's key.
    const fn sender(self) -> Option<&'a K> {
        match self {
            Self::Auth { sender } | Self::AuthPsk { sender, .. } => Some(sender),
            Self::Base | Self::Psk { .. } => None,
        }
    }
}

/// The `ROLE` of a context (§5.1): `S` seals and `R` opens (§5.2).
#[derive(Clone, Copy, Eq, PartialEq)]
enum Role {
    Sender,
    Recipient,
}

/// An HPKE ciphersuite (RFC 9180 §4): a KEM, a KDF and an AEAD.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Hpke {
    kem: HpkeKem,
    kdf: HpkeKdf,
    aead: HpkeAead,
}

impl Hpke {
    /// The ciphersuite of `kem`, `kdf` and `aead`. Every combination is one.
    #[must_use]
    pub const fn new(kem: HpkeKem, kdf: HpkeKdf, aead: HpkeAead) -> Self {
        Self { kem, kdf, aead }
    }

    /// The KEM of the ciphersuite.
    #[must_use]
    pub const fn kem(self) -> HpkeKem {
        self.kem
    }

    /// The KDF of the ciphersuite.
    #[must_use]
    pub const fn kdf(self) -> HpkeKdf {
        self.kdf
    }

    /// The AEAD of the ciphersuite.
    #[must_use]
    pub const fn aead(self) -> HpkeAead {
        self.aead
    }

    /// `suite_id = concat("HPKE", I2OSP(kem_id, 2), I2OSP(kdf_id, 2),
    /// I2OSP(aead_id, 2))` (§5.1).
    fn suite_id(self) -> [u8; 10] {
        let mut suite_id = [0u8; 10];
        suite_id[..4].copy_from_slice(b"HPKE");
        suite_id[4..6].copy_from_slice(&self.kem.id().to_be_bytes());
        suite_id[6..8].copy_from_slice(&self.kdf.id().to_be_bytes());
        suite_id[8..].copy_from_slice(&self.aead.id().to_be_bytes());
        suite_id
    }

    /// `KeySchedule<ROLE>(mode, shared_secret, info, psk, psk_id)` (§5.1).
    fn key_schedule<K>(
        self,
        role: Role,
        mode: HpkeMode<'_, K>,
        shared_secret: &[u8],
        info: &[u8],
    ) -> Option<HpkeContext> {
        // VerifyPSKInputs (§5.1). A mode without a PSK passes the default,
        // empty `psk` and `psk_id`, so what is left to refuse is a PSK mode
        // in which either is empty: "Inconsistent PSK inputs" when one is,
        // "Missing required PSK input" when both are.
        let (psk, psk_id) = mode.psk_inputs();
        let takes_psk = matches!(mode, HpkeMode::Psk { .. } | HpkeMode::AuthPsk { .. });
        if takes_psk && (psk.is_empty() || psk_id.is_empty()) {
            return None;
        }

        let (kdf, suite_id) = (self.kdf, self.suite_id());
        let psk_id_hash = labeled_extract(kdf, &suite_id, &[], b"psk_id_hash", psk_id);
        let info_hash = labeled_extract(kdf, &suite_id, &[], b"info_hash", info);
        let key_schedule_context = [&[mode.id()], psk_id_hash.as_slice(), &info_hash].concat();

        let mut secret = labeled_extract(kdf, &suite_id, shared_secret, b"secret", psk);
        let expand = |label: &[u8], len: usize| {
            labeled_expand(kdf, &suite_id, &secret, label, &key_schedule_context, len)
        };
        // Under the export-only AEAD there is no key and no base nonce to
        // compute (§5.3).
        let (key, base_nonce) = match self.aead.key_len() {
            Some(key_len) => (expand(b"key", key_len), expand(b"base_nonce", NONCE_BYTES)),
            None => (Some(Vec::new()), Some(Vec::new())),
        };
        let exporter_secret = expand(b"exp", kdf.extract_len());
        zeroize_slice(&mut secret);

        Some(HpkeContext {
            suite: self,
            role,
            key: key?,
            base_nonce: base_nonce?,
            exporter_secret: exporter_secret?,
            sequence: 0,
        })
    }

    /// `SetupBaseS(pkR, info)`, `SetupPSKS(pkR, info, psk, psk_id)`,
    /// `SetupAuthS(pkR, info, skS)` or `SetupAuthPSKS(pkR, info, psk, psk_id,
    /// skS)` (§5.1.1 to §5.1.4), as `mode` says: the encapsulated key `enc`
    /// and a sender's context. The ephemeral key pair is
    /// `DeriveKeyPair(random(Nsk))` over `Nsk` octets drawn from `rng`.
    ///
    /// Returns `None` when the recipient's key or the sender's belongs to
    /// another KEM than the ciphersuite's, when an agreement fails the
    /// validation of §7.1.4, and when a PSK mode is given an empty `psk` or
    /// `psk_id`.
    ///
    /// # Panics
    ///
    /// Panics as [`HpkeKem::generate_key_pair`] does.
    #[must_use]
    pub fn setup_sender<R: Csprng>(
        self,
        recipient: &HpkePublicKey,
        info: &[u8],
        mode: HpkeMode<'_, HpkePrivateKey>,
        rng: &mut R,
    ) -> Option<(Vec<u8>, HpkeContext)> {
        let (ephemeral, _) = self.kem.generate_key_pair(rng);
        let (mut shared_secret, enc) = self.kem.encap(&ephemeral, recipient, mode.sender())?;
        let context = self.key_schedule(Role::Sender, mode, &shared_secret, info);
        zeroize_slice(&mut shared_secret);
        Some((enc, context?))
    }

    /// `SetupBaseR(enc, skR, info)`, `SetupPSKR(enc, skR, info, psk,
    /// psk_id)`, `SetupAuthR(enc, skR, info, pkS)` or `SetupAuthPSKR(enc,
    /// skR, info, psk, psk_id, pkS)` (§5.1.1 to §5.1.4), as `mode` says: a
    /// recipient's context.
    ///
    /// Returns `None` when `enc` is not a public key of the ciphersuite's KEM
    /// ([`HpkePublicKey::deserialize`]), and in the cases
    /// [`Self::setup_sender`] lists. A wrong key, `info`, PSK or sender key
    /// is not among them: it gives a context with another key, whose `open`
    /// returns `None`.
    #[must_use]
    pub fn setup_recipient(
        self,
        enc: &[u8],
        recipient: &HpkePrivateKey,
        info: &[u8],
        mode: HpkeMode<'_, HpkePublicKey>,
    ) -> Option<HpkeContext> {
        let mut shared_secret = self.kem.decap(enc, recipient, mode.sender())?;
        let context = self.key_schedule(Role::Recipient, mode, &shared_secret, info);
        zeroize_slice(&mut shared_secret);
        context
    }

    /// `Seal<MODE>(pkR, info, aad, pt, ...)` (§6.1): sets up a sender's
    /// context, seals one message and returns `(enc, ct)`.
    ///
    /// Returns `None` as [`Self::setup_sender`] and [`HpkeContext::seal`] do.
    ///
    /// # Panics
    ///
    /// Panics as [`HpkeKem::generate_key_pair`] does.
    #[must_use]
    pub fn seal<R: Csprng>(
        self,
        recipient: &HpkePublicKey,
        info: &[u8],
        aad: &[u8],
        plaintext: &[u8],
        mode: HpkeMode<'_, HpkePrivateKey>,
        rng: &mut R,
    ) -> Option<(Vec<u8>, Vec<u8>)> {
        let (enc, mut context) = self.setup_sender(recipient, info, mode, rng)?;
        Some((enc, context.seal(aad, plaintext)?))
    }

    /// `Open<MODE>(enc, skR, info, aad, ct, ...)` (§6.1): sets up a
    /// recipient's context and opens one message.
    ///
    /// Returns `None` as [`Self::setup_recipient`] and [`HpkeContext::open`]
    /// do.
    #[must_use]
    pub fn open(
        self,
        enc: &[u8],
        recipient: &HpkePrivateKey,
        info: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
        mode: HpkeMode<'_, HpkePublicKey>,
    ) -> Option<Vec<u8>> {
        self.setup_recipient(enc, recipient, info, mode)?
            .open(aad, ciphertext)
    }

    /// `SendExport<MODE>(pkR, info, exporter_context, L, ...)` (§6.2): sets
    /// up a sender's context and returns `(enc, exported)`, a secret of
    /// `len` octets.
    ///
    /// Returns `None` as [`Self::setup_sender`] and [`HpkeContext::export`]
    /// do.
    ///
    /// # Panics
    ///
    /// Panics as [`HpkeKem::generate_key_pair`] does.
    #[must_use]
    pub fn send_export<R: Csprng>(
        self,
        recipient: &HpkePublicKey,
        info: &[u8],
        exporter_context: &[u8],
        len: usize,
        mode: HpkeMode<'_, HpkePrivateKey>,
        rng: &mut R,
    ) -> Option<(Vec<u8>, Vec<u8>)> {
        let (enc, context) = self.setup_sender(recipient, info, mode, rng)?;
        Some((enc, context.export(exporter_context, len)?))
    }

    /// `ReceiveExport<MODE>(enc, skR, info, exporter_context, L, ...)`
    /// (§6.2): sets up a recipient's context and returns the secret of `len`
    /// octets the sender exported.
    ///
    /// Returns `None` as [`Self::setup_recipient`] and
    /// [`HpkeContext::export`] do.
    #[must_use]
    pub fn receive_export(
        self,
        enc: &[u8],
        recipient: &HpkePrivateKey,
        info: &[u8],
        exporter_context: &[u8],
        len: usize,
        mode: HpkeMode<'_, HpkePublicKey>,
    ) -> Option<Vec<u8>> {
        self.setup_recipient(enc, recipient, info, mode)?
            .export(exporter_context, len)
    }
}

/// One side's context (RFC 9180 §5.2): the ciphersuite, the role, the AEAD
/// key, the base nonce the sequence number is XORed into, the exporter
/// secret, and the sequence number.
///
/// Sealing and opening advance the sequence number, so the two sides must
/// process messages in the same order. The key, the base nonce and the
/// exporter secret are wiped when the context is dropped.
pub struct HpkeContext {
    suite: Hpke,
    role: Role,
    key: Vec<u8>,
    base_nonce: Vec<u8>,
    exporter_secret: Vec<u8>,
    sequence: u64,
}

impl Drop for HpkeContext {
    fn drop(&mut self) {
        zeroize_slice(&mut self.key);
        zeroize_slice(&mut self.base_nonce);
        zeroize_slice(&mut self.exporter_secret);
    }
}

impl core::fmt::Debug for HpkeContext {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("HpkeContext(<redacted>)")
    }
}

impl HpkeContext {
    /// `ComputeNonce(seq)` (§5.2): `xor(base_nonce, I2OSP(seq, Nn))`. The
    /// sequence number is 64 bits wide, shorter than the nonce, as §5.2
    /// allows, so the octets of `I2OSP(seq, Nn)` above its last eight are
    /// zero.
    fn nonce(&self) -> Vec<u8> {
        let mut nonce = self.base_nonce.clone();
        let seq = self.sequence.to_be_bytes();
        for (byte, seq_byte) in nonce.iter_mut().rev().zip(seq.iter().rev()) {
            *byte ^= seq_byte;
        }
        nonce
    }

    /// `ContextS.Seal(aad, pt)` (§5.2): the ciphertext of `plaintext` with
    /// its tag appended, `Nt` = 16 octets longer, as the next message of
    /// this context.
    ///
    /// Returns `None` from a recipient's context, which §5.2 forbids to
    /// encrypt, and under the export-only AEAD. Returns `None` from a spent
    /// context, one that has sealed `2^64 − 1` messages: `IncrementSeq()`
    /// refuses to overflow. The limit of §5.2 is `2^(8·Nn) − 1`, one message
    /// per nonce; a 64-bit sequence number reaches its own limit first and
    /// so never repeats a nonce.
    #[must_use]
    pub fn seal(&mut self, aad: &[u8], plaintext: &[u8]) -> Option<Vec<u8>> {
        if self.role != Role::Sender {
            return None;
        }
        let next = self.sequence.checked_add(1)?;
        let aead = self.suite.aead.keyed(&self.key)?;
        let mut ciphertext = Vec::with_capacity(plaintext.len() + TAG_BYTES);
        ciphertext.extend_from_slice(plaintext);
        let mut nonce = self.nonce();
        let tag = aead.encrypt_in_place(&nonce, aad, &mut ciphertext);
        zeroize_slice(&mut nonce);
        ciphertext.extend_from_slice(&tag);
        self.sequence = next;
        Some(ciphertext)
    }

    /// `ContextR.Open(aad, ct)` (§5.2): the plaintext of the next message of
    /// this context.
    ///
    /// Returns `None` from a sender's context, which §5.2 forbids to
    /// decrypt, under the export-only AEAD, and from a spent context, before
    /// anything is decrypted. Returns `None` when `ciphertext` is shorter
    /// than a tag or the tag does not verify; the sequence number then does
    /// not advance and the plaintext is wiped, so a caller that retries must
    /// supply the message this context is waiting for.
    #[must_use]
    pub fn open(&mut self, aad: &[u8], ciphertext: &[u8]) -> Option<Vec<u8>> {
        if self.role != Role::Recipient {
            return None;
        }
        let next = self.sequence.checked_add(1)?;
        let aead = self.suite.aead.keyed(&self.key)?;
        let (body, tag) = ciphertext.split_last_chunk::<TAG_BYTES>()?;
        let mut plaintext = body.to_vec();
        let mut nonce = self.nonce();
        let verified = aead.decrypt_in_place(&nonce, aad, &mut plaintext, tag);
        zeroize_slice(&mut nonce);
        if !verified {
            zeroize_slice(&mut plaintext);
            return None;
        }
        self.sequence = next;
        Some(plaintext)
    }

    /// `Context.Export(exporter_context, L)` (§5.3): a secret of `len` octets
    /// bound to this context and to `exporter_context`. Both sides export the
    /// same secret, under every AEAD.
    ///
    /// Returns `None` when `len` exceeds `255·Nh`.
    #[must_use]
    pub fn export(&self, exporter_context: &[u8], len: usize) -> Option<Vec<u8>> {
        labeled_expand(
            self.suite.kdf,
            &self.suite.suite_id(),
            &self.exporter_secret,
            b"sec",
            exporter_context,
            len,
        )
    }

    /// The sequence number: how many messages this context has sealed or
    /// opened.
    #[must_use]
    pub fn sequence(&self) -> u64 {
        self.sequence
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::{decode_hex, kat_records, KatRecord};

    const VECTORS: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/vectors/rfc9180_test_vectors.txt"
    ));

    /// The sequence numbers whose encryptions the vector file keeps.
    const SEQUENCE_NUMBERS: [u64; 6] = [0, 1, 2, 4, 255, 256];

    type Vector = KatRecord<'static, Hpke>;

    /// The vectors, each under the ciphersuite its `set` line names by
    /// `kem_id`, `kdf_id` and `aead_id`.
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

    /// A field only the PSK modes have; `default_psk` and `default_psk_id`
    /// are the empty string (§5.1).
    fn psk_field(vector: &Vector, name: &str) -> Vec<u8> {
        vector
            .fields
            .get(name)
            .map(|hex| decode_hex(hex))
            .unwrap_or_default()
    }

    /// `KeySchedule<ROLE>` over a vector's `shared_secret`, `info` and mode.
    /// The key schedule reads a mode's identifier and PSK inputs and not the
    /// sender's key, for which `()` stands here.
    fn scheduled(vector: &Vector, role: Role) -> HpkeContext {
        let (psk, psk_id) = (psk_field(vector, "psk"), psk_field(vector, "psk_id"));
        let mode = match vector.fields["mode"] {
            "0" => HpkeMode::Base,
            "1" => HpkeMode::Psk {
                psk: &psk,
                psk_id: &psk_id,
            },
            "2" => HpkeMode::Auth { sender: &() },
            "3" => HpkeMode::AuthPsk {
                psk: &psk,
                psk_id: &psk_id,
                sender: &(),
            },
            mode => panic!("vector {}: mode {mode}", vector.count),
        };
        vector
            .params
            .key_schedule(
                role,
                mode,
                &field(vector, "shared_secret"),
                &field(vector, "info"),
            )
            .unwrap_or_else(|| panic!("vector {}: the key schedule", vector.count))
    }

    /// Tables 2, 3 and 5 of §7, row by row, and `from_id` as the inverse of
    /// `id`: every value the tables do not register is refused, the reserved
    /// 0x0000 among them.
    #[test]
    fn identifiers_and_sizes_are_those_of_tables_2_3_and_5() {
        // Table 2: kem_id, Nsecret, Nenc, Npk, Nsk.
        let table_2 = [
            (0x0010, 32, 65, 65, 32),
            (0x0011, 48, 97, 97, 48),
            (0x0012, 64, 133, 133, 66),
            (0x0020, 32, 32, 32, 32),
            (0x0021, 64, 56, 56, 56),
        ];
        assert_eq!(
            HpkeKem::ALL.map(|kem| (
                kem.id(),
                kem.shared_secret_len(),
                kem.enc_len(),
                kem.public_key_len(),
                kem.private_key_len()
            )),
            table_2
        );
        // Table 3: kdf_id, Nh.
        let table_3 = [(0x0001, 32), (0x0002, 48), (0x0003, 64)];
        assert_eq!(
            HpkeKdf::ALL.map(|kdf| (kdf.id(), kdf.extract_len())),
            table_3
        );
        // Table 5: aead_id, Nk; Nn is 12 and Nt 16 in each row that has them.
        let table_5 = [
            (0x0001, Some(16)),
            (0x0002, Some(32)),
            (0x0003, Some(32)),
            (0xffff, None),
        ];
        assert_eq!(
            HpkeAead::ALL.map(|aead| (aead.id(), aead.key_len())),
            table_5
        );
        assert_eq!((NONCE_BYTES, TAG_BYTES), (12, 16));

        for id in 0..=u16::MAX {
            assert_eq!(
                HpkeKem::from_id(id).map(HpkeKem::id),
                table_2.iter().map(|row| row.0).find(|kem_id| *kem_id == id)
            );
            assert_eq!(
                HpkeKdf::from_id(id).map(HpkeKdf::id),
                table_3.iter().map(|row| row.0).find(|kdf_id| *kdf_id == id)
            );
            assert_eq!(
                HpkeAead::from_id(id).map(HpkeAead::id),
                table_5
                    .iter()
                    .map(|row| row.0)
                    .find(|aead_id| *aead_id == id)
            );
        }
    }

    /// What this module fixes for a NIST curve agrees with the curve: the
    /// order is the one §7.1.3 lists, `Nsk` is its octet length and that of
    /// a coordinate, and `bitmask` keeps the bits of its leading octet.
    #[test]
    fn nist_curve_constants_are_those_of_section_7_1_3() {
        let orders = [
            (
                HpkeKem::P256HkdfSha256,
                "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551",
            ),
            (
                HpkeKem::P384HkdfSha384,
                "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf\
                 581a0db248b0a77aecec196accc52973",
            ),
            (
                HpkeKem::P521HkdfSha512,
                "01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff\
                 fa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409",
            ),
        ];
        for (kem, order) in orders {
            let Group::Nist { curve, bitmask } = kem.group() else {
                panic!("{kem:?} is a NIST-curve KEM");
            };
            let curve = curve();
            let nsk = kem.private_key_len();
            assert_eq!(curve.n, BigUint::from_be_bytes(&decode_hex(order)));
            assert_eq!(curve.n.bits().div_ceil(8), nsk);
            assert_eq!(curve.coord_len, nsk);
            assert_eq!(bitmask, u8::MAX >> (8 * nsk - curve.n.bits()));
        }
    }

    /// `DeriveKeyPair(ikmX)` (§7.1.3) for role `X` of a vector, with `pkXm`
    /// and `skXm` checked against it.
    ///
    /// For X25519 and X448 the vectors give `skXm` as `DeriveKeyPair` returns
    /// the scalar, before the clamp of `SerializePrivateKey` (§7.1.2): vector
    /// 0's `skEm` begins 0x52, and a clamped X25519 scalar has the low three
    /// bits of its first octet clear. The scalar the key holds is therefore
    /// what is compared.
    fn derived(vector: &Vector, role: &str) -> HpkePrivateKey {
        let (private, public) = vector
            .params
            .kem
            .derive_key_pair(&field(vector, &format!("ikm{role}")))
            .expect("a key pair");
        assert_eq!(
            public.serialize(),
            field(vector, &format!("pk{role}m")),
            "vector {}: pk{role}m",
            vector.count
        );
        let scalar = match &private.key {
            PrivateKey::Nist(_) => private.serialize(),
            PrivateKey::X25519(key) => key.to_raw_bytes().to_vec(),
            PrivateKey::X448(key) => key.to_raw_bytes().to_vec(),
        };
        assert_eq!(
            scalar,
            field(vector, &format!("sk{role}m")),
            "vector {}: sk{role}m",
            vector.count
        );
        private
    }

    /// The KEM of every vector: `DeriveKeyPair` gives its ephemeral and
    /// recipient key pairs and, in the auth modes, its sender's; `Encap` or
    /// `AuthEncap` with that ephemeral key gives its `enc` and
    /// `shared_secret`; and `Decap` or `AuthDecap` recovers the
    /// `shared_secret` from `enc` (§4.1).
    #[test]
    fn derive_key_pair_encap_and_decap_match_the_vectors() {
        for vector in &vectors() {
            let kem = vector.params.kem;
            let ephemeral = derived(vector, "E");
            let recipient = derived(vector, "R");
            let sender = vector
                .fields
                .contains_key("ikmS")
                .then(|| derived(vector, "S"));
            let shared_secret = field(vector, "shared_secret");

            let (encapsulated, enc) = kem
                .encap(&ephemeral, &recipient.public, sender.as_ref())
                .expect("encapsulation");
            assert_eq!(enc, field(vector, "enc"), "vector {}: enc", vector.count);
            assert_eq!(
                encapsulated, shared_secret,
                "vector {}: the encapsulated shared_secret",
                vector.count
            );
            let sender = sender.as_ref().map(|sender| &sender.public);
            assert_eq!(
                kem.decap(&enc, &recipient, sender),
                Some(shared_secret),
                "vector {}: the decapsulated shared_secret",
                vector.count
            );
        }
    }

    /// The key schedule of §5.1, value by value: the `key_schedule_context`
    /// it builds, the `secret` it extracts, and the `key`, `base_nonce` and
    /// `exporter_secret` it expands, the first two empty under the
    /// export-only AEAD. The context string and the secret are recomputed
    /// here, so a mislabelled extract shows up as itself and not as a wrong
    /// key.
    #[test]
    fn key_schedule_matches_the_vectors() {
        for vector in &vectors() {
            let suite = vector.params;
            let (kdf, suite_id) = (suite.kdf, suite.suite_id());
            let mode_id: u8 = vector.fields["mode"].parse().expect("a mode");
            let psk_id_hash = labeled_extract(
                kdf,
                &suite_id,
                &[],
                b"psk_id_hash",
                &psk_field(vector, "psk_id"),
            );
            let info_hash =
                labeled_extract(kdf, &suite_id, &[], b"info_hash", &field(vector, "info"));
            assert_eq!(
                [&[mode_id], psk_id_hash.as_slice(), &info_hash].concat(),
                field(vector, "key_schedule_context"),
                "vector {}: key_schedule_context",
                vector.count
            );
            assert_eq!(
                labeled_extract(
                    kdf,
                    &suite_id,
                    &field(vector, "shared_secret"),
                    b"secret",
                    &psk_field(vector, "psk")
                ),
                field(vector, "secret"),
                "vector {}: secret",
                vector.count
            );

            let context = scheduled(vector, Role::Sender);
            for (name, value) in [
                ("key", &context.key),
                ("base_nonce", &context.base_nonce),
                ("exporter_secret", &context.exporter_secret),
            ] {
                assert_eq!(
                    *value,
                    field(vector, name),
                    "vector {}: {name}",
                    vector.count
                );
            }
        }
    }

    /// `ComputeNonce(seq)`, `ContextS.Seal` and `ContextR.Open` (§5.2) at
    /// each sequence number the vector file keeps, the context placed there
    /// directly. An export-only vector has no encryptions.
    #[test]
    fn nonces_and_ciphertexts_match_the_vectors() {
        for vector in &vectors() {
            if vector.params.aead == HpkeAead::ExportOnly {
                assert!(!vector.fields.contains_key("encryption_0_ct"));
                continue;
            }
            for sequence in SEQUENCE_NUMBERS {
                let part = |name: &str| field(vector, &format!("encryption_{sequence}_{name}"));
                let at = |role| {
                    let mut context = scheduled(vector, role);
                    context.sequence = sequence;
                    context
                };
                let (mut sender, mut recipient) = (at(Role::Sender), at(Role::Recipient));
                assert_eq!(
                    sender.nonce(),
                    part("nonce"),
                    "vector {}: nonce {sequence}",
                    vector.count
                );
                assert_eq!(
                    sender.seal(&part("aad"), &part("pt")),
                    Some(part("ct")),
                    "vector {}: ct {sequence}",
                    vector.count
                );
                assert_eq!(
                    recipient.open(&part("aad"), &part("ct")),
                    Some(part("pt")),
                    "vector {}: pt {sequence}",
                    vector.count
                );
            }
        }
    }

    /// A context whose sequence number has reached its last value seals and
    /// opens nothing more, so no nonce is used twice.
    #[test]
    fn a_spent_context_seals_and_opens_nothing_further() {
        let suite = Hpke::new(
            HpkeKem::X25519HkdfSha256,
            HpkeKdf::HkdfSha256,
            HpkeAead::Aes128Gcm,
        );
        let context = |role| {
            let mode = HpkeMode::<HpkePublicKey>::Base;
            let mut context = suite
                .key_schedule(role, mode, &[0x01; 32], b"info")
                .expect("the key schedule");
            context.sequence = u64::MAX - 1;
            context
        };
        let (mut sender, mut recipient) = (context(Role::Sender), context(Role::Recipient));
        let last = sender
            .seal(b"aad", b"the last message")
            .expect("the last message");
        assert!(sender.seal(b"aad", b"one too many").is_none());
        assert_eq!(sender.sequence(), u64::MAX);

        assert_eq!(
            recipient.open(b"aad", &last).as_deref(),
            Some(&b"the last message"[..])
        );
        // The message a spent context would be waiting for, sealed under the
        // nonce of that sequence number, is refused like any other.
        let mut beyond = b"one too many".to_vec();
        let tag = suite
            .aead
            .keyed(&recipient.key)
            .expect("an AEAD")
            .encrypt_in_place(&recipient.nonce(), b"aad", &mut beyond);
        beyond.extend_from_slice(&tag);
        assert!(recipient.open(b"aad", &beyond).is_none());
        assert_eq!(recipient.sequence(), u64::MAX);
    }
}
