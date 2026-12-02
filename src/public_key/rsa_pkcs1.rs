//! PKCS #1 v2.2 wrappers for the raw RSA primitive.
//!
//! The raw [`Rsa`](crate::vt::Rsa) type intentionally exposes only the trapdoor
//! permutation. This module layers the standards-based encodings on top:
//!
//! - `RSAES-OAEP` for encryption/decryption
//! - `RSASSA-PSS` for signing/verification
//! - `RSAES-PKCS1-v1_5` for encryption/decryption
//! - `RSASSA-PKCS1-v1_5` for signing/verification
//!
//! The underlying math stays the same, but these wrappers add the encoding,
//! masking, and message hashing steps from RFC 8017 so callers can actually
//! use the primitive safely.

use core::marker::PhantomData;

use crate::ct::{eq_mask_u8, xor_in_place};
use crate::hash::Digest;
use crate::public_key::io::i2osp;
use crate::public_key::rsa::{RsaPrivateKey, RsaPublicKey};
use crate::zeroize_slice;
use crate::Csprng;
use crate::{Md5, Sha1, Sha224, Sha256, Sha384, Sha512, Sha512_224, Sha512_256};
use rump::BigUint;

/// The octet that ends the zero padding `PS` of a data block:
/// `DB = lHash ‖ PS ‖ 0x01 ‖ M` in EME-OAEP (RFC 8017 §7.1.1 step 2c) and
/// `DB = PS ‖ 0x01 ‖ salt` in EMSA-PSS (§9.1.1 step 8).
const DB_SEPARATOR: u8 = 0x01;

/// RFC 8017 §9.1.1 step 5: `M′` opens with eight zero octets.
const PSS_M_PRIME_PADDING: [u8; 8] = [0; 8];

/// RFC 8017 §9.1.1 step 12: the trailer field, the last octet of an EMSA-PSS
/// encoded message.
const PSS_TRAILER: u8 = 0xbc;

/// Where the padding string `PS` starts in both v1.5 encoded messages,
/// `EM = 0x00 ‖ 0x02 ‖ PS ‖ 0x00 ‖ M` (RFC 8017 §7.2.1 step 2b) and
/// `EM = 0x00 ‖ 0x01 ‖ PS ‖ 0x00 ‖ T` (§9.2 step 5): after the leading
/// `0x00` and the second octet.
const V15_PS_START: usize = 2;

/// The octets of a v1.5 encoded message that are neither `PS` nor what it
/// carries, the two before `PS` and the `0x00` after it: the `3` of
/// `k − mLen − 3` (RFC 8017 §7.2.1 step 2a) and of `emLen − tLen − 3`
/// (§9.2 step 4).
const V15_FRAME_LEN: usize = V15_PS_START + 1;

/// The fewest octets `PS` may have in a v1.5 encoded message (RFC 8017
/// §7.2.1 step 2a, §7.2.2 step 3, §9.2 step 4).
const V15_MIN_PS_LEN: usize = 8;

/// The `11` of `mLen ≤ k − 11` (RFC 8017 §7.2.1 step 1), of `k < 11`
/// (§7.2.2 step 1) and of `emLen ≥ tLen + 11` (§9.2 step 3): the frame and
/// the shortest `PS`.
const V15_MIN_OVERHEAD: usize = V15_FRAME_LEN + V15_MIN_PS_LEN;

/// The second octet of an EME-PKCS1-v1_5 encoded message (RFC 8017 §7.2.1
/// step 2b).
const EME_V15_SECOND_OCTET: u8 = 0x02;

/// The second octet of an EMSA-PKCS1-v1_5 encoded message (RFC 8017 §9.2
/// step 5).
const EMSA_V15_SECOND_OCTET: u8 = 0x01;

/// RFC 8017 §9.2 step 4: every octet of the EMSA-PKCS1-v1_5 padding string.
const EMSA_V15_PS_OCTET: u8 = 0xff;

/// How many times in a row one octet of an EME-PKCS1-v1_5 padding string may
/// be drawn as zero before the random source is reported as stalled. A
/// working source draws a zero octet with probability `2^-8`, so one octet
/// is drawn as zero thirty-two times in a row with probability `2^-256`,
/// and a padding string of `psLen` octets reports a working source as
/// stalled with probability at most `psLen · 2^-256`.
const MAX_ZERO_PADDING_DRAWS: usize = 32;

/// RFC 8017's `k`: the length in octets of the RSA modulus `n`.
fn modulus_len_bytes(modulus: &BigUint) -> usize {
    modulus.bits().div_ceil(8)
}

/// RFC 8017 B.2.1 MGF1: `T = Hash(mgfSeed ‖ C₀) ‖ Hash(mgfSeed ‖ C₁) ‖ …`
/// with `C` the four-octet big-endian counter, truncated to `maskLen`
/// octets. Step 1 puts a ceiling on the mask, `maskLen ≤ 2^32 · hLen`, so
/// that the counter never exceeds four octets; a longer request is the
/// "mask too long" error and returns `None`.
fn mgf1<H: Digest>(seed: &[u8], out_len: usize) -> Option<Vec<u8>> {
    let h_len = H::OUTPUT_LEN;
    // Step 3 runs the counter from 0 to ⌈maskLen / hLen⌉ − 1; step 1's bound
    // is exactly the condition that the last counter value fits in u32.
    let blocks = out_len.div_ceil(h_len);
    if let Some(last) = blocks.checked_sub(1) {
        u32::try_from(last).ok()?;
    }
    let mut out = Vec::with_capacity(out_len);
    let mut block = vec![0u8; h_len];
    for counter in (0..=u32::MAX).take(blocks) {
        // The seed is OAEP's secret randomness (or a PSS hash). It is
        // absorbed where it lies: the hash state wipes itself, and the
        // surplus mask octets left in `block` are wiped below.
        let mut hash = H::new();
        hash.update(seed);
        hash.update(&counter.to_be_bytes());
        hash.finalize_into(&mut block);
        let take = (out_len - out.len()).min(h_len);
        out.extend_from_slice(&block[..take]);
    }
    zeroize_slice(block.as_mut_slice());
    Some(out)
}

/// RFC 8017 §4.2 OS2IP: the non-negative integer a big-endian octet string
/// encodes.
fn os2ip(bytes: &[u8]) -> BigUint {
    BigUint::from_be_bytes(bytes)
}

/// `0xff` when `x != 0`, `0x00` otherwise.
#[inline]
fn ct_nonzero_u8_mask(x: u8) -> u8 {
    !eq_mask_u8(x, 0)
}

/// The octet mask `0xff` or `0x00` widened to a `usize` of all ones or zero.
#[inline]
fn ct_mask_to_usize(mask: u8) -> usize {
    0usize.wrapping_sub(usize::from(mask >> 7))
}

/// RFC 8017 `RSAES-OAEP`.
pub struct RsaOaep<H: Digest>(PhantomData<H>);

impl<H: Digest> RsaOaep<H> {
    /// Encrypt one message using `RSAES-OAEP`.
    ///
    /// The caller supplies the OAEP seed explicitly so the standard encoding
    /// can be tested deterministically without coupling this layer to a
    /// particular RNG.
    #[must_use]
    pub fn encrypt(
        public: &RsaPublicKey,
        label: &[u8],
        message: &[u8],
        seed: &[u8],
    ) -> Option<Vec<u8>> {
        let h_len = H::OUTPUT_LEN;
        let k = modulus_len_bytes(public.modulus());
        if seed.len() != h_len || k < 2 * h_len + 2 || message.len() > k - 2 * h_len - 2 {
            return None;
        }

        let l_hash = H::digest(label);
        let mut db = Vec::with_capacity(k - h_len - 1);
        // §7.1.1 step 2c: DB = lHash ‖ PS ‖ 0x01 ‖ M, with PS sized so the
        // full encoded message fits into `k` octets.
        db.extend_from_slice(&l_hash);
        db.resize(k - h_len - message.len() - 2, 0);
        db.push(DB_SEPARATOR);
        db.extend_from_slice(message);

        // OAEP cross-masks the two halves so neither the seed nor the data
        // block can be recovered independently.
        let mut db_mask = mgf1::<H>(seed, k - h_len - 1)?;
        let mut masked_db = db;
        xor_in_place(&mut masked_db, &db_mask);

        let mut seed_mask = mgf1::<H>(&masked_db, h_len)?;
        let mut masked_seed = seed.to_vec();
        xor_in_place(&mut masked_seed, &seed_mask);

        let mut encoded = Vec::with_capacity(k);
        // RFC 8017 requires a leading zero octet so the encoded message is
        // interpreted as an integer strictly below the modulus-width bound.
        encoded.push(0x00);
        encoded.extend_from_slice(&masked_seed);
        encoded.extend_from_slice(&masked_db);

        let encoded_int = os2ip(&encoded);
        // The encoded message EM and its halves are as secret as the
        // plaintext (each half unmasks the other); wipe them before they
        // are freed. `encoded_int` is a BigUint, which rump wipes.
        for buffer in [
            &mut encoded,
            &mut masked_seed,
            &mut masked_db,
            &mut seed_mask,
            &mut db_mask,
        ] {
            zeroize_slice(buffer.as_mut_slice());
        }
        let ciphertext = public.encrypt_raw(&encoded_int);
        i2osp(&ciphertext, k)
    }

    /// Encrypt one message using `RSAES-OAEP` with a seed drawn from `rng`.
    ///
    /// [`Self::encrypt`] takes the seed from the caller, for known-answer and
    /// differential tests; this is the entry point for ordinary use.
    #[must_use]
    pub fn encrypt_rng<R: Csprng>(
        public: &RsaPublicKey,
        label: &[u8],
        message: &[u8],
        rng: &mut R,
    ) -> Option<Vec<u8>> {
        let mut seed = vec![0u8; H::OUTPUT_LEN];
        rng.fill_bytes(&mut seed);
        let ciphertext = Self::encrypt(public, label, message, &seed);
        zeroize_slice(seed.as_mut_slice());
        ciphertext
    }

    /// Decrypt one `RSAES-OAEP` ciphertext.
    ///
    /// The RSA private operation here is **unblinded**. Prefer
    /// [`Self::decrypt_rng`] when a CSPRNG is available so the variable-time
    /// bigint stack never sees the raw attacker-chosen ciphertext.
    #[must_use]
    pub fn decrypt(private: &RsaPrivateKey, label: &[u8], ciphertext: &[u8]) -> Option<Vec<u8>> {
        let k = modulus_len_bytes(private.modulus());
        let ciphertext_int = Self::oaep_ciphertext_representative(private, k, ciphertext)?;
        let encoded_int = private.decrypt_raw(&ciphertext_int);
        Self::oaep_decode(label, k, &encoded_int)
    }

    /// RFC 8017 §7.1.2 steps 1 and 2a: the ciphertext must be exactly `k`
    /// octets, the key large enough for the hash, and the representative
    /// `c = OS2IP(C)` must satisfy `0 ≤ c < n` (RSADP, §5.1.2 step 1) before
    /// the private operation runs.
    fn oaep_ciphertext_representative(
        private: &RsaPrivateKey,
        k: usize,
        ciphertext: &[u8],
    ) -> Option<BigUint> {
        if ciphertext.len() != k || k < 2 * H::OUTPUT_LEN + 2 {
            return None;
        }
        let ciphertext_int = os2ip(ciphertext);
        if &ciphertext_int >= private.modulus() {
            return None;
        }
        Some(ciphertext_int)
    }

    /// Decrypt one `RSAES-OAEP` ciphertext with CSPRNG-driven ciphertext
    /// blinding on the RSA private operation (Brumley–Boneh timing-attack
    /// countermeasure). Functionally identical to [`Self::decrypt`].
    #[must_use]
    pub fn decrypt_rng<R: crate::Csprng>(
        private: &RsaPrivateKey,
        label: &[u8],
        ciphertext: &[u8],
        rng: &mut R,
    ) -> Option<Vec<u8>> {
        let k = modulus_len_bytes(private.modulus());
        let ciphertext_int = Self::oaep_ciphertext_representative(private, k, ciphertext)?;
        let encoded_int = private.decrypt_raw_blinded(&ciphertext_int, rng);
        Self::oaep_decode(label, k, &encoded_int)
    }

    /// RFC 8017 §7.1.2 step 3, EME-OAEP decoding of the recovered integer,
    /// shared by the blinded and unblinded decrypt paths. Step 3g's three
    /// conditions (no `0x01` separator, `lHash′ ≠ lHash`, `Y ≠ 0`) are
    /// folded into one mask over a full scan of `DB`, written without a
    /// branch or an index on an octet of `EM`, for the note under step 3g
    /// (Manger's attack). The conversion of step 2c before the scan is not
    /// independent of `EM`: the integer is held without leading zero limbs,
    /// so it handles one 64-bit limb fewer for each leading limb of `EM`
    /// that is zero, and for `k ≡ 1 (mod 8)` that limb is `Y` alone.
    fn oaep_decode(label: &[u8], k: usize, encoded_int: &BigUint) -> Option<Vec<u8>> {
        let h_len = H::OUTPUT_LEN;
        // Always `Some`: raw RSA decryption returns a value in `[0, n)`, and
        // the modulus occupies exactly `k` bytes.
        let mut encoded = i2osp(encoded_int, k)?;

        // Step 3b: EM = Y ‖ maskedSeed ‖ maskedDB. Y is read here, before the
        // encoded message is wiped, and folded into the mask below.
        let y_nonzero = ct_nonzero_u8_mask(encoded[0]);
        let (masked_seed, masked_db) = encoded[1..].split_at(h_len);
        // Steps 3c–3d.
        let mut seed_mask = mgf1::<H>(masked_db, h_len)?;
        let mut seed = masked_seed.to_vec();
        xor_in_place(&mut seed, &seed_mask);

        // Steps 3e–3f.
        let mut db_mask = mgf1::<H>(&seed, k - h_len - 1)?;
        let mut db = masked_db.to_vec();
        xor_in_place(&mut db, &db_mask);
        // Only the recovered message leaves this function; the encoded
        // message, seed, masks and data block are wiped on every path.
        zeroize_slice(encoded.as_mut_slice());
        zeroize_slice(seed.as_mut_slice());
        zeroize_slice(seed_mask.as_mut_slice());
        zeroize_slice(db_mask.as_mut_slice());

        // Step 3g: DB = lHash′ ‖ PS ‖ 0x01 ‖ M.
        let l_hash = H::digest(label);
        let mut saw_separator = 0u8;
        let mut bad_padding = y_nonzero;
        bad_padding |= crate::ct::constant_time_eq_mask(&db[..h_len], &l_hash) ^ u8::MAX;
        let mut msg_idx = 0usize;
        for (idx, &byte) in db[h_len..].iter().enumerate() {
            let is_zero = eq_mask_u8(byte, 0);
            let is_one = eq_mask_u8(byte, DB_SEPARATOR);
            let before_separator = saw_separator ^ u8::MAX;
            bad_padding |= before_separator & (is_zero ^ u8::MAX) & (is_one ^ u8::MAX);

            let take_separator = before_separator & is_one;
            let mask = ct_mask_to_usize(take_separator);
            let candidate_idx = h_len + idx + 1;
            msg_idx = crate::ct::select_usize(mask, candidate_idx, msg_idx);
            saw_separator |= take_separator;
        }

        let message = if saw_separator == u8::MAX && bad_padding == 0 {
            Some(db[msg_idx..].to_vec())
        } else {
            None
        };
        zeroize_slice(db.as_mut_slice());
        message
    }
}

/// RFC 8017 `RSASSA-PSS`.
///
/// The salt length `sLen` is a parameter of the scheme (RFC 8017 §8.1, §9.1:
/// an option of EMSA-PSS, fixed for a given key by its `RSASSA-PSS-params`).
/// The signer states it through the salt it supplies, or through `salt_len`
/// on the random-salt path, and the verifier states it through `salt_len`:
/// EMSA-PSS-VERIFY step 10 checks that the encoded message carries exactly
/// that many salt octets, so a signature made with another salt length does
/// not verify.
pub struct RsaPss<H: Digest>(PhantomData<H>);

impl<H: Digest> RsaPss<H> {
    /// Build the RFC 8017 §9.1.1 PSS-encoded integer representative, shared by
    /// the blinded and unblinded signing paths.
    fn pss_encode(private: &RsaPrivateKey, message: &[u8], salt: &[u8]) -> Option<BigUint> {
        // RFC 8017 uses `emBits = modBits - 1` so the encoded representative
        // is guaranteed to stay below the modulus.
        let em_bits = private.modulus().bits().saturating_sub(1);
        let em_len = em_bits.div_ceil(8);
        let h_len = H::OUTPUT_LEN;
        // §9.1.1 step 3.
        if em_len < h_len + salt.len() + 2 {
            return None;
        }

        let h = Self::salted_hash(&H::digest(message), salt);

        // Steps 7–8: DB = PS ‖ 0x01 ‖ salt.
        let mut db = vec![0u8; em_len - salt.len() - h_len - 2];
        db.push(DB_SEPARATOR);
        db.extend_from_slice(salt);

        let db_mask = mgf1::<H>(&h, em_len - h_len - 1)?;
        xor_in_place(&mut db, &db_mask);

        let unused_bits = (8 * em_len) - em_bits;
        if unused_bits != 0 {
            db[0] &= 0xff_u8 >> unused_bits;
        }

        let mut encoded = db;
        encoded.extend_from_slice(&h);
        encoded.push(PSS_TRAILER);

        Some(os2ip(&encoded))
    }

    /// RFC 8017 §9.1.1 steps 5–6 and §9.1.2 steps 12–13: `H = Hash(M′)` with
    /// `M′ = (0x)00 00 00 00 00 00 00 00 ‖ mHash ‖ salt`.
    fn salted_hash(m_hash: &[u8], salt: &[u8]) -> Vec<u8> {
        let mut hash = H::new();
        hash.update(&PSS_M_PRIME_PADDING);
        hash.update(m_hash);
        hash.update(salt);
        let mut h = vec![0u8; H::OUTPUT_LEN];
        hash.finalize_into(&mut h);
        h
    }

    /// Sign one message using `RSASSA-PSS` with the given salt; its length
    /// is the scheme's `sLen`, which the verifier must be given.
    ///
    /// The caller supplies the salt explicitly so the encoding is fully
    /// deterministic under test. The RSA private operation is **unblinded**;
    /// prefer [`Self::sign_rng`] for production signing.
    #[must_use]
    pub fn sign(private: &RsaPrivateKey, message: &[u8], salt: &[u8]) -> Option<Vec<u8>> {
        let k = modulus_len_bytes(private.modulus());
        let encoded_int = Self::pss_encode(private, message, salt)?;
        let signature_int = private.decrypt_raw(&encoded_int);
        i2osp(&signature_int, k)
    }

    /// Sign one message using `RSASSA-PSS` with a fresh random salt of
    /// `salt_len` octets and CSPRNG-driven ciphertext blinding on the RSA
    /// private operation.
    ///
    /// `salt_len` is the scheme's `sLen`; `H::OUTPUT_LEN` is the usual
    /// choice (RFC 8017 §8.1 and RFC 4055 §3.1 recommend `sLen = hLen`), and
    /// the verifier must be given the same value. [`Self::sign`] takes the
    /// salt from the caller, for fixed vectors; this is the production
    /// signing path, with a fresh salt and a blinded private operation.
    #[must_use]
    pub fn sign_rng<R: Csprng>(
        private: &RsaPrivateKey,
        message: &[u8],
        salt_len: usize,
        rng: &mut R,
    ) -> Option<Vec<u8>> {
        let k = modulus_len_bytes(private.modulus());
        let mut salt = vec![0u8; salt_len];
        rng.fill_bytes(&mut salt);
        let encoded_int = Self::pss_encode(private, message, &salt);
        zeroize_slice(salt.as_mut_slice());
        let signature_int = private.decrypt_raw_blinded(&encoded_int?, rng);
        i2osp(&signature_int, k)
    }

    /// Verify one `RSASSA-PSS` signature made with a salt of `salt_len`
    /// octets (RFC 8017 §8.1.2, with EMSA-PSS-VERIFY of §9.1.2).
    ///
    /// Every check of §9.1.2 is applied: the `0xbc` trailer (step 4), the
    /// zero high bits of `maskedDB` (step 6), the `emLen − hLen − sLen − 2`
    /// zero octets and the `0x01` separator (step 10), and `H = H′`
    /// (step 14). They are accumulated into one mask over the whole encoded
    /// message rather than reported one at a time.
    #[must_use]
    pub fn verify(
        public: &RsaPublicKey,
        message: &[u8],
        signature: &[u8],
        salt_len: usize,
    ) -> bool {
        let k = modulus_len_bytes(public.modulus());
        let em_bits = public.modulus().bits().saturating_sub(1);
        let em_len = em_bits.div_ceil(8);
        let h_len = H::OUTPUT_LEN;
        // §8.1.2 step 1 and §9.1.2 step 3.
        if signature.len() != k || em_len < h_len + salt_len + 2 {
            return false;
        }

        let signature_int = os2ip(signature);
        // RFC 8017 §8.1.2 step 2a / RSAVP1 (§5.2.2 step 1): the signature
        // representative must satisfy 0 ≤ s < n.
        if &signature_int >= public.modulus() {
            return false;
        }
        let encoded_int = public.encrypt_raw(&signature_int);
        // §8.1.2 step 2c: "If I2OSP outputs 'integer too large', output
        // 'invalid signature'". That can happen only when `modBits − 1` is a
        // multiple of eight, where `emLen = k − 1` and a representative below
        // `n` may still need `k` octets.
        let Some(mut encoded) = i2osp(&encoded_int, em_len) else {
            return false;
        };
        // Step 4. `emLen ≥ hLen + sLen + 2`, so the last octet exists.
        let mut bad_padding = eq_mask_u8(encoded[em_len - 1], PSS_TRAILER) ^ u8::MAX;

        // Step 5.
        let h_index = em_len - h_len - 1;
        let h = encoded[h_index..h_index + h_len].to_vec();
        let masked_db = &mut encoded[..h_index];
        let unused_bits = (8 * em_len) - em_bits;
        // Step 6 checks the unused top bits in `maskedDB` before the MGF1
        // mask is removed.
        if unused_bits != 0 {
            bad_padding |= ct_nonzero_u8_mask(masked_db[0] >> (8 - unused_bits));
        }

        // Steps 7–9.
        let Some(db_mask) = mgf1::<H>(&h, h_index) else {
            return false;
        };
        xor_in_place(masked_db, &db_mask);
        if unused_bits != 0 {
            masked_db[0] &= 0xff_u8 >> unused_bits;
        }
        let db = masked_db;

        // Step 10: DB = PS ‖ 0x01 ‖ salt with PS the leftmost
        // emLen − hLen − sLen − 2 octets, all zero. The separator's position
        // follows from `sLen`; it is not searched for. Every octet of PS is
        // examined, so a malformed encoding takes the same path as a good one.
        let separator = em_len - h_len - salt_len - 2;
        for &byte in &db[..separator] {
            bad_padding |= ct_nonzero_u8_mask(byte);
        }
        bad_padding |= eq_mask_u8(db[separator], DB_SEPARATOR) ^ u8::MAX;
        // Step 11.
        let salt = &db[separator + 1..];

        // Steps 12–14.
        let expected_h = Self::salted_hash(&H::digest(message), salt);
        bad_padding |= crate::ct::constant_time_eq_mask(&h, &expected_h) ^ u8::MAX;
        bad_padding == 0
    }
}

mod sealed {
    /// A supertrait that code outside `rsa_pkcs1` cannot name, so the set of
    /// [`super::Pkcs1v15Digest`] types is fixed in `rsa_pkcs1`.
    pub trait Sealed {}
}

/// A hash function that EMSA-PKCS1-v1_5 can name in its `DigestInfo`.
///
/// RFC 8017 A.2.4 restricts the `digestAlgorithm` of a `DigestInfo` to the
/// set `PKCS1-v1-5DigestAlgorithms`, and §9.2 Note 1 gives the DER encoding
/// `T` of the `DigestInfo` for each member: fixed octets followed by the
/// hash value `H`. The trait is sealed. It is implemented for [`Md5`],
/// [`Sha1`], [`Sha224`], [`Sha256`], [`Sha384`], [`Sha512`], [`Sha512_224`]
/// and [`Sha512_256`], the members of that set this crate has; the ninth,
/// MD2, is not implemented.
pub trait Pkcs1v15Digest: Digest + sealed::Sealed {
    /// The octets of `T` that precede the hash value:
    /// `T = DIGEST_INFO_PREFIX ‖ H`.
    const DIGEST_INFO_PREFIX: &'static [u8];
}

impl sealed::Sealed for Md5 {}
impl Pkcs1v15Digest for Md5 {
    /// RFC 8017 §9.2 Note 1, MD5:
    /// `(0x)30 20 30 0c 06 08 2a 86 48 86 f7 0d 02 05 05 00 04 10 ‖ H`.
    const DIGEST_INFO_PREFIX: &'static [u8] = &[
        0x30, 0x20, 0x30, 0x0c, 0x06, 0x08, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x05, 0x05,
        0x00, 0x04, 0x10,
    ];
}

impl sealed::Sealed for Sha1 {}
impl Pkcs1v15Digest for Sha1 {
    /// RFC 8017 §9.2 Note 1, SHA-1:
    /// `(0x)30 21 30 09 06 05 2b 0e 03 02 1a 05 00 04 14 ‖ H`.
    const DIGEST_INFO_PREFIX: &'static [u8] = &[
        0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14,
    ];
}

impl sealed::Sealed for Sha224 {}
impl Pkcs1v15Digest for Sha224 {
    /// RFC 8017 §9.2 Note 1, SHA-224:
    /// `(0x)30 2d 30 0d 06 09 60 86 48 01 65 03 04 02 04 05 00 04 1c ‖ H`.
    const DIGEST_INFO_PREFIX: &'static [u8] = &[
        0x30, 0x2d, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x04,
        0x05, 0x00, 0x04, 0x1c,
    ];
}

impl sealed::Sealed for Sha256 {}
impl Pkcs1v15Digest for Sha256 {
    /// RFC 8017 §9.2 Note 1, SHA-256:
    /// `(0x)30 31 30 0d 06 09 60 86 48 01 65 03 04 02 01 05 00 04 20 ‖ H`.
    const DIGEST_INFO_PREFIX: &'static [u8] = &[
        0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
        0x05, 0x00, 0x04, 0x20,
    ];
}

impl sealed::Sealed for Sha384 {}
impl Pkcs1v15Digest for Sha384 {
    /// RFC 8017 §9.2 Note 1, SHA-384:
    /// `(0x)30 41 30 0d 06 09 60 86 48 01 65 03 04 02 02 05 00 04 30 ‖ H`.
    const DIGEST_INFO_PREFIX: &'static [u8] = &[
        0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02,
        0x05, 0x00, 0x04, 0x30,
    ];
}

impl sealed::Sealed for Sha512 {}
impl Pkcs1v15Digest for Sha512 {
    /// RFC 8017 §9.2 Note 1, SHA-512:
    /// `(0x)30 51 30 0d 06 09 60 86 48 01 65 03 04 02 03 05 00 04 40 ‖ H`.
    const DIGEST_INFO_PREFIX: &'static [u8] = &[
        0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03,
        0x05, 0x00, 0x04, 0x40,
    ];
}

impl sealed::Sealed for Sha512_224 {}
impl Pkcs1v15Digest for Sha512_224 {
    /// RFC 8017 §9.2 Note 1, SHA-512/224:
    /// `(0x)30 2d 30 0d 06 09 60 86 48 01 65 03 04 02 05 05 00 04 1c ‖ H`.
    const DIGEST_INFO_PREFIX: &'static [u8] = &[
        0x30, 0x2d, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x05,
        0x05, 0x00, 0x04, 0x1c,
    ];
}

impl sealed::Sealed for Sha512_256 {}
impl Pkcs1v15Digest for Sha512_256 {
    /// RFC 8017 §9.2 Note 1, SHA-512/256:
    /// `(0x)30 31 30 0d 06 09 60 86 48 01 65 03 04 02 06 05 00 04 20 ‖ H`.
    const DIGEST_INFO_PREFIX: &'static [u8] = &[
        0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x06,
        0x05, 0x00, 0x04, 0x20,
    ];
}

/// RFC 8017 `RSASSA-PKCS1-v1_5`.
///
/// `H` is the hash function of the EMSA-PKCS1-v1_5 encoding (§9.2). The
/// encoding has no random part, so a key and a message have one signature.
pub struct RsaPkcs1v15Sign<H: Pkcs1v15Digest>(PhantomData<H>);

impl<H: Pkcs1v15Digest> RsaPkcs1v15Sign<H> {
    /// RFC 8017 §9.2 EMSA-PKCS1-v1_5-ENCODE: the encoded message
    /// `EM = 0x00 ‖ 0x01 ‖ PS ‖ 0x00 ‖ T` of `em_len` octets, where
    /// `T = DIGEST_INFO_PREFIX ‖ Hash(M)` has `tLen` octets and `PS` is
    /// `em_len − tLen − 3` octets `0xff`. `None` is "intended encoded
    /// message length too short". Step 1's "message too long" is the input
    /// limit of the hash function, which the [`Digest`] types do not report.
    fn emsa_encode(message: &[u8], em_len: usize) -> Option<Vec<u8>> {
        let prefix = H::DIGEST_INFO_PREFIX;
        let t_len = prefix.len() + H::OUTPUT_LEN;
        // Step 3.
        if em_len < t_len + V15_MIN_OVERHEAD {
            return None;
        }
        // Steps 4 and 5, with the `T` of steps 1 and 2 written in place.
        let ps_len = em_len - t_len - V15_FRAME_LEN;
        let mut encoded = Vec::with_capacity(em_len);
        encoded.extend_from_slice(&[0x00, EMSA_V15_SECOND_OCTET]);
        encoded.resize(V15_PS_START + ps_len, EMSA_V15_PS_OCTET);
        encoded.push(0x00);
        encoded.extend_from_slice(prefix);
        encoded.extend_from_slice(&H::digest(message));
        Some(encoded)
    }

    /// Sign one message using `RSASSA-PKCS1-v1_5` (RFC 8017 §8.2.1).
    ///
    /// Returns `None` for "RSA modulus too short": `k < tLen + 11`, where
    /// `tLen = H::DIGEST_INFO_PREFIX.len() + H::OUTPUT_LEN`. The RSA private
    /// operation is **unblinded**; prefer [`Self::sign_rng`] when a CSPRNG
    /// is available.
    #[must_use]
    pub fn sign(private: &RsaPrivateKey, message: &[u8]) -> Option<Vec<u8>> {
        let k = modulus_len_bytes(private.modulus());
        // Steps 1 and 2a. `EM` opens with 0x00, so `m = OS2IP(EM)` is below
        // `n` and the range check of RSASP1 (§5.2.1 step 1) holds.
        let encoded_int = os2ip(&Self::emsa_encode(message, k)?);
        // Steps 2b and 2c.
        i2osp(&private.decrypt_raw(&encoded_int), k)
    }

    /// Sign one message using `RSASSA-PKCS1-v1_5` with CSPRNG-driven
    /// blinding on the RSA private operation. The signature is the one
    /// [`Self::sign`] returns.
    #[must_use]
    pub fn sign_rng<R: Csprng>(
        private: &RsaPrivateKey,
        message: &[u8],
        rng: &mut R,
    ) -> Option<Vec<u8>> {
        let k = modulus_len_bytes(private.modulus());
        let encoded_int = os2ip(&Self::emsa_encode(message, k)?);
        i2osp(&private.decrypt_raw_blinded(&encoded_int, rng), k)
    }

    /// Verify one `RSASSA-PKCS1-v1_5` signature (RFC 8017 §8.2.2).
    ///
    /// The encoded message recovered from the signature is compared whole
    /// with `EMSA-PKCS1-v1_5-ENCODE(M, k)` (steps 3 and 4); nothing in it is
    /// parsed. A signature verifies only when its encoded message is the one
    /// §9.2 defines: `PS` is `k − tLen − 3` octets `0xff` and the
    /// `DigestInfo` is the DER of Note 1. A `DigestInfo` in another BER
    /// form, which PKCS #1 v1.5 allowed, does not verify (§9.2 Note 2).
    /// Neither does one without the `NULL` parameters: B.1 has
    /// implementations accept the SHA identifiers with and without
    /// parameters where an `AlgorithmIdentifier` is read, step 4 reads
    /// none, and B.1's exception fixes `NULL` in the `DigestInfo` that is
    /// compared. A modulus with `k < tLen + 11` ("RSA modulus too short")
    /// verifies nothing.
    #[must_use]
    pub fn verify(public: &RsaPublicKey, message: &[u8], signature: &[u8]) -> bool {
        let k = modulus_len_bytes(public.modulus());
        // Step 1.
        if signature.len() != k {
            return false;
        }
        // Steps 2a and 2b: RSAVP1 (§5.2.2 step 1) requires `0 ≤ s < n`.
        let signature_int = os2ip(signature);
        if &signature_int >= public.modulus() {
            return false;
        }
        // Step 2c: `EM = I2OSP(m, k)`, where "integer too large" is an
        // invalid signature.
        let encoded = i2osp(&public.encrypt_raw(&signature_int), k);
        // Steps 3 and 4. No encoded message is "RSA modulus too short".
        Self::emsa_encode(message, k).is_some_and(|expected| encoded == Some(expected))
    }
}

/// RFC 8017 `RSAES-PKCS1-v1_5`.
///
/// The decoding scan of §7.2.2 step 3 is written to be independent of the
/// padding: it reads all `k` octets of the encoded message and gathers the
/// four conditions (the first octet, the second octet, a `PS` shorter than
/// eight octets, no `0x00` after `PS`) in masks, with no branch and no index
/// on an octet of the encoded message before the one test of the gathered
/// result.
///
/// Nothing else here is written to be independent of the padding. The RSA
/// private operation is rump's variable-time arithmetic, blinded or not.
/// Its result is an integer held in 64-bit limbs without leading zero
/// limbs, and the conversion of step 2c handles one limb fewer for each
/// leading limb of the encoded message that is zero. The leading limb holds
/// the first `k mod 8` octets, eight when `k` is a multiple of eight. For
/// `k ≡ 1 (mod 8)` it is the first octet alone, so the conversion sets the
/// first condition of step 3 apart from the other three, which the note to
/// §7.2.2 asks an implementation to prevent. Success and failure are
/// different return values, and a success copies `M`, whose length is
/// `k − 3` less the length of `PS`.
pub struct RsaPkcs1v15Encrypt;

impl RsaPkcs1v15Encrypt {
    /// RFC 8017 §7.2.1 step 1 and the length of step 2a: the `k − mLen − 3`
    /// octets of `PS`, or `None` for "message too long" (`mLen > k − 11`).
    fn padding_len(k: usize, message_len: usize) -> Option<usize> {
        (message_len + V15_MIN_OVERHEAD <= k).then(|| k - message_len - V15_FRAME_LEN)
    }

    /// Encrypt one message using `RSAES-PKCS1-v1_5` (RFC 8017 §7.2.1) with
    /// the padding string `PS` given by the caller.
    ///
    /// Step 2a has `PS` generated pseudo-randomly, and the notes to §7.2
    /// recommend generating it independently for each encryption.
    /// [`Self::encrypt_rng`] does that and is the entry point for ordinary
    /// use; this one takes `PS` from the caller, for known-answer and
    /// differential tests. `padding` must be exactly `k − mLen − 3` nonzero
    /// octets. Returns `None` for a message longer than `k − 11` octets and
    /// for a padding string of another length or with a zero octet.
    #[must_use]
    pub fn encrypt(public: &RsaPublicKey, message: &[u8], padding: &[u8]) -> Option<Vec<u8>> {
        let k = modulus_len_bytes(public.modulus());
        if padding.len() != Self::padding_len(k, message.len())? || padding.contains(&0) {
            return None;
        }
        // Step 2b: EM = 0x00 ‖ 0x02 ‖ PS ‖ 0x00 ‖ M.
        let mut encoded = Vec::with_capacity(k);
        encoded.extend_from_slice(&[0x00, EME_V15_SECOND_OCTET]);
        encoded.extend_from_slice(padding);
        encoded.push(0x00);
        encoded.extend_from_slice(message);

        // Step 3. `EM` opens with 0x00, so `m = OS2IP(EM)` is below `n` and
        // the range check of RSAEP (§5.1.1 step 1) holds. The encoded
        // message holds the plaintext and is wiped; `encoded_int` is a
        // BigUint, which rump wipes.
        let encoded_int = os2ip(&encoded);
        zeroize_slice(encoded.as_mut_slice());
        i2osp(&public.encrypt_raw(&encoded_int), k)
    }

    /// Encrypt one message using `RSAES-PKCS1-v1_5` with a padding string
    /// drawn from `rng`: each octet is uniform on `1..=255`, a zero octet
    /// being drawn again.
    ///
    /// # Panics
    ///
    /// Panics when one octet is drawn as zero thirty-two times in a row,
    /// which reports a stalled source. A working source does that to one
    /// octet with probability `2^-256`, and so to a padding string of
    /// `k − mLen − 3` octets with probability at most
    /// `(k − mLen − 3) · 2^-256`.
    #[must_use]
    pub fn encrypt_rng<R: Csprng>(
        public: &RsaPublicKey,
        message: &[u8],
        rng: &mut R,
    ) -> Option<Vec<u8>> {
        let k = modulus_len_bytes(public.modulus());
        let mut padding = vec![0u8; Self::padding_len(k, message.len())?];
        rng.fill_bytes(&mut padding);
        for octet in &mut padding {
            let mut draws = 1;
            while *octet == 0 {
                assert!(
                    draws < MAX_ZERO_PADDING_DRAWS,
                    "RSAES-PKCS1-v1_5 padding: {MAX_ZERO_PADDING_DRAWS} zero octets in a row \
                     from the random source"
                );
                rng.fill_bytes(core::slice::from_mut(octet));
                draws += 1;
            }
        }
        let ciphertext = Self::encrypt(public, message, &padding);
        zeroize_slice(padding.as_mut_slice());
        ciphertext
    }

    /// Decrypt one `RSAES-PKCS1-v1_5` ciphertext (RFC 8017 §7.2.2).
    ///
    /// `None` is "decryption error", whichever step raised it. The RSA
    /// private operation here is **unblinded**; prefer [`Self::decrypt_rng`]
    /// when a CSPRNG is available.
    #[must_use]
    pub fn decrypt(private: &RsaPrivateKey, ciphertext: &[u8]) -> Option<Vec<u8>> {
        let k = modulus_len_bytes(private.modulus());
        let ciphertext_int = Self::ciphertext_representative(private, k, ciphertext)?;
        let encoded_int = private.decrypt_raw(&ciphertext_int);
        Self::eme_decode(k, &encoded_int)
    }

    /// Decrypt one `RSAES-PKCS1-v1_5` ciphertext with CSPRNG-driven
    /// ciphertext blinding on the RSA private operation. Functionally
    /// identical to [`Self::decrypt`].
    #[must_use]
    pub fn decrypt_rng<R: Csprng>(
        private: &RsaPrivateKey,
        ciphertext: &[u8],
        rng: &mut R,
    ) -> Option<Vec<u8>> {
        let k = modulus_len_bytes(private.modulus());
        let ciphertext_int = Self::ciphertext_representative(private, k, ciphertext)?;
        let encoded_int = private.decrypt_raw_blinded(&ciphertext_int, rng);
        Self::eme_decode(k, &encoded_int)
    }

    /// RFC 8017 §7.2.2 steps 1, 2a and 2b: the ciphertext must be exactly
    /// `k` octets with `k ≥ 11`, and the representative `c = OS2IP(C)` must
    /// satisfy `0 ≤ c < n` (RSADP, §5.1.2 step 1) before the private
    /// operation runs.
    fn ciphertext_representative(
        private: &RsaPrivateKey,
        k: usize,
        ciphertext: &[u8],
    ) -> Option<BigUint> {
        if ciphertext.len() != k || k < V15_MIN_OVERHEAD {
            return None;
        }
        let ciphertext_int = os2ip(ciphertext);
        (&ciphertext_int < private.modulus()).then_some(ciphertext_int)
    }

    /// RFC 8017 §7.2.2 steps 2c and 3, EME-PKCS1-v1_5 decoding of the
    /// recovered integer into `EM = 0x00 ‖ 0x02 ‖ PS ‖ 0x00 ‖ M`, shared by
    /// the blinded and unblinded decrypt paths. `k ≥ 11`, as step 1 has
    /// checked. The four conditions of step 3 are folded into one mask over
    /// a full scan of `EM`, written without a branch or an index on an octet
    /// of `EM`. The conversion of step 2c before the scan is not independent
    /// of `EM`, as the documentation of [`RsaPkcs1v15Encrypt`] states.
    fn eme_decode(k: usize, encoded_int: &BigUint) -> Option<Vec<u8>> {
        // Always `Some`: raw RSA decryption returns a value in `[0, n)`, and
        // the modulus occupies exactly `k` octets.
        let mut encoded = i2osp(encoded_int, k)?;

        let mut bad_padding = ct_nonzero_u8_mask(encoded[0]);
        bad_padding |= eq_mask_u8(encoded[1], EME_V15_SECOND_OCTET) ^ u8::MAX;
        // `PS` is at least eight nonzero octets, so a zero among the eight
        // octets after the second is a `PS` that is too short.
        let shortest_ps_end = V15_PS_START + V15_MIN_PS_LEN;
        for &byte in &encoded[V15_PS_START..shortest_ps_end] {
            bad_padding |= eq_mask_u8(byte, 0);
        }
        // The first zero octet from there on ends `PS`, and `M` follows it.
        let mut saw_separator = 0u8;
        let mut msg_idx = 0usize;
        for (idx, &byte) in encoded.iter().enumerate().skip(shortest_ps_end) {
            let take_separator = (saw_separator ^ u8::MAX) & eq_mask_u8(byte, 0);
            let mask = ct_mask_to_usize(take_separator);
            msg_idx = crate::ct::select_usize(mask, idx + 1, msg_idx);
            saw_separator |= take_separator;
        }
        bad_padding |= saw_separator ^ u8::MAX;

        let message = if bad_padding == 0 {
            Some(encoded[msg_idx..].to_vec())
        } else {
            None
        };
        zeroize_slice(encoded.as_mut_slice());
        message
    }
}

#[cfg(test)]
mod tests {
    use super::{i2osp, mgf1, os2ip};
    use super::{Pkcs1v15Digest, RsaOaep, RsaPkcs1v15Encrypt, RsaPkcs1v15Sign, RsaPss};
    use crate::public_key::rsa::{Rsa, RsaPrivateKey, RsaPublicKey};
    use crate::test_utils::{decode_hex, openssl, openssl3, OpenSslOutcome, ScratchFile, StuckRng};
    use crate::{CtrDrbgAes256, Md5, Sha1, Sha224, Sha256, Sha384, Sha512, Sha512_224, Sha512_256};
    use rump::BigUint;

    /// Not a published vector. p = 2^184 + 27 is the smallest prime above
    /// 2^184 and q = 2^184 + 277 is another prime just above it, chosen so the
    /// modulus is wide enough for OAEP and PSS encodings. `n` is just above
    /// 2^368, so `modBits = 369`, `k = 47` and `emLen = 46`: the case RFC 8017
    /// §8.1.2 step 2c notes, where `emLen` is one less than `k`. The tests
    /// that use this key check round trips and the RFC 8017 encoding rules,
    /// not known answers.
    fn large_reference_key() -> (RsaPublicKey, RsaPrivateKey) {
        let p = BigUint::from_be_bytes(&[
            0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1b,
        ]);
        let q = BigUint::from_be_bytes(&[
            0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x15,
        ]);
        Rsa::from_primes(&p, &q).expect("valid larger RSA key")
    }

    /// RFC 8017 §4.1: I2OSP writes exactly `xLen` octets, most significant
    /// first, and reports "integer too large" for `x ≥ 256^xLen`.
    #[test]
    fn i2osp_pads_to_the_requested_length_and_refuses_an_integer_too_large() {
        let x = BigUint::from_u64(0x0102);
        assert_eq!(i2osp(&x, 2), Some(vec![0x01, 0x02]));
        assert_eq!(i2osp(&x, 4), Some(vec![0x00, 0x00, 0x01, 0x02]));
        assert_eq!(i2osp(&x, 1), None);
        assert_eq!(i2osp(&BigUint::from_u64(255), 1), Some(vec![0xff]));
        assert_eq!(i2osp(&BigUint::from_u64(256), 1), None);
        assert_eq!(i2osp(&BigUint::zero(), 3), Some(vec![0x00; 3]));
        assert_eq!(os2ip(&[0x00, 0x00, 0x01, 0x02]), x);
    }

    #[test]
    fn oaep_roundtrip() {
        let (public, private) = large_reference_key();
        let seed = [0x42u8; 20];
        let ciphertext =
            RsaOaep::<Sha1>::encrypt(&public, b"label", b"hello", &seed).expect("message fits");
        let plaintext =
            RsaOaep::<Sha1>::decrypt(&private, b"label", &ciphertext).expect("valid OAEP");
        assert_eq!(plaintext, b"hello");
    }

    #[test]
    fn oaep_rejects_wrong_label() {
        let (public, private) = large_reference_key();
        let seed = [0x11u8; 20];
        let ciphertext =
            RsaOaep::<Sha1>::encrypt(&public, b"label", b"hello", &seed).expect("message fits");
        assert!(RsaOaep::<Sha1>::decrypt(&private, b"other", &ciphertext).is_none());
    }

    #[test]
    fn oaep_rejects_wrong_length_inputs() {
        let (public, private) = large_reference_key();
        assert!(RsaOaep::<Sha1>::encrypt(&public, b"", b"hello", &[0x55; 19]).is_none());
        assert!(RsaOaep::<Sha1>::decrypt(&private, b"", &[0u8; 3]).is_none());
    }

    /// RFC 8017 §5.1.2 / §5.2.2: a representative at or above `n` is "out of
    /// range" and must be rejected before any RSA operation, even when its
    /// octet string has the right length `k`.
    #[test]
    fn oaep_and_pss_reject_representatives_at_or_above_modulus() {
        let (public, private) = large_reference_key();
        let k = public.modulus().bits().div_ceil(8);
        let n_bytes = public.modulus().to_be_bytes_padded(k);
        let mut above = public.modulus().add(&BigUint::one()).to_be_bytes_padded(k);
        assert_eq!(n_bytes.len(), k);
        assert!(RsaOaep::<Sha1>::decrypt(&private, b"", &n_bytes).is_none());
        assert!(RsaOaep::<Sha1>::decrypt(&private, b"", &above).is_none());
        let mut drbg = CtrDrbgAes256::new(&[0x23; 48]);
        assert!(RsaOaep::<Sha1>::decrypt_rng(&private, b"", &n_bytes, &mut drbg).is_none());
        assert!(!RsaPss::<Sha1>::verify(&public, b"abc", &n_bytes, 20));
        assert!(!RsaPss::<Sha1>::verify(&public, b"abc", &above, 20));
        // An all-ones string of the right length is the largest such value.
        above.fill(0xff);
        assert!(RsaOaep::<Sha1>::decrypt(&private, b"", &above).is_none());
        assert!(!RsaPss::<Sha1>::verify(&public, b"abc", &above, 20));
    }

    /// RFC 8017 §9.1.2 takes `sLen` as an input: the signature verifies with
    /// the salt length it was made with and with no other, because step 10
    /// fixes where the `0x01` separator must sit.
    #[test]
    fn pss_sign_and_verify() {
        let (public, private) = large_reference_key();
        let salt = [0x33u8; 8];
        let signature = RsaPss::<Sha1>::sign(&private, b"abc", &salt).expect("message fits");
        assert!(RsaPss::<Sha1>::verify(&public, b"abc", &signature, 8));
        assert!(!RsaPss::<Sha1>::verify(&public, b"abd", &signature, 8));
        for other_len in [0usize, 7, 9, 20, 24] {
            assert!(
                !RsaPss::<Sha1>::verify(&public, b"abc", &signature, other_len),
                "sLen = {other_len}"
            );
        }
    }

    /// §9.1.1 step 3 and §9.1.2 step 3: `emLen ≥ hLen + sLen + 2`. The
    /// 369-bit key has `emLen = 46` and SHA-1 `hLen = 20`, so `sLen ≤ 24`.
    #[test]
    fn pss_rejects_bad_lengths() {
        let (public, private) = large_reference_key();
        assert!(RsaPss::<Sha1>::sign(&private, b"abc", &[0x44; 25]).is_none());
        let signature = RsaPss::<Sha1>::sign(&private, b"abc", &[0x44; 24]).expect("sLen = 24");
        assert!(RsaPss::<Sha1>::verify(&public, b"abc", &signature, 24));
        assert!(!RsaPss::<Sha1>::verify(&public, b"abc", &signature, 25));
        assert!(!RsaPss::<Sha1>::verify(&public, b"abc", &[0u8; 3], 20));
    }

    /// RFC 8017 §8.1.2 step 2c: the message representative is converted
    /// with `I2OSP(m, emLen)`, and "integer too large" there is an invalid
    /// signature. Under the 369-bit key `emLen = k − 1 = 46`, so the
    /// representative `m = 2^368 + 0xbc`, which is below `n` and ends in the
    /// trailer octet, needs 47 octets; its signature `m^d mod n` passes the
    /// range check of step 2b and is refused at step 2c.
    #[test]
    fn pss_verify_rejects_a_representative_too_large_for_em_len() {
        let (public, private) = large_reference_key();
        assert_eq!(public.modulus().bits(), 369);
        let k = 47;
        let em_len = 46;
        let mut representative = BigUint::from_u64(0xbc);
        representative.set_bit(8 * em_len);
        assert!(&representative < public.modulus());
        assert_eq!(i2osp(&representative, em_len), None);

        let signature = i2osp(&private.decrypt_raw(&representative), k).expect("fits in k octets");
        assert_eq!(public.encrypt_raw(&os2ip(&signature)), representative);
        for salt_len in [0, 20, 24] {
            assert!(
                !RsaPss::<Sha1>::verify(&public, b"abc", &signature, salt_len),
                "sLen = {salt_len}"
            );
        }
    }

    /// RFC 8017 B.2.1 step 1: `maskLen > 2^32 · hLen` is "mask too long".
    /// SHA-1 has `hLen = 20`; the bound itself is accepted, one more octet
    /// is refused before anything is allocated.
    #[cfg(target_pointer_width = "64")]
    #[test]
    fn mgf1_refuses_a_mask_longer_than_the_counter_allows() {
        let bound = (1usize << 32) * 20;
        assert!(mgf1::<Sha1>(b"seed", bound + 1).is_none());
        // At `maskLen = bound` the last counter value is 2^32 − 1, which
        // fits; the mask itself is 80 GiB, so only the length arithmetic
        // is exercised here, through a mask one block long.
        assert_eq!(mgf1::<Sha1>(b"seed", 20).map(|m| m.len()), Some(20));
    }

    #[test]
    fn oaep_encrypt_rng_roundtrip() {
        let (public, private) = large_reference_key();
        let mut drbg = CtrDrbgAes256::new(&[0x21; 48]);
        let ciphertext =
            RsaOaep::<Sha1>::encrypt_rng(&public, b"label", b"hello", &mut drbg).expect("OAEP");
        let plaintext =
            RsaOaep::<Sha1>::decrypt(&private, b"label", &ciphertext).expect("valid OAEP");
        assert_eq!(plaintext, b"hello");
    }

    #[test]
    fn pss_sign_rng_and_verify() {
        let (public, private) = large_reference_key();
        let mut drbg = CtrDrbgAes256::new(&[0x22; 48]);
        let signature = RsaPss::<Sha1>::sign_rng(&private, b"abc", 20, &mut drbg).expect("PSS");
        assert!(RsaPss::<Sha1>::verify(&public, b"abc", &signature, 20));
        assert!(!RsaPss::<Sha1>::verify(&public, b"abc", &signature, 19));
        assert!(!RsaPss::<Sha1>::verify(&public, b"abc", &signature, 21));
    }

    /// The blinded decrypt path (`decrypt_raw_blinded` under OAEP) recovers
    /// the plaintext from ciphertexts made both ways, and refuses a
    /// representative at or above `n` (RFC 8017 §7.1.2 step 2b).
    #[test]
    fn oaep_decrypt_rng_roundtrip() {
        let (public, private) = large_reference_key();
        let mut drbg = CtrDrbgAes256::new(&[0x24; 48]);
        let fixed = RsaOaep::<Sha1>::encrypt(&public, b"label", b"hello", &[0x42u8; 20])
            .expect("message fits");
        let random = RsaOaep::<Sha1>::encrypt_rng(&public, b"label", b"hello", &mut drbg)
            .expect("message fits");
        assert_eq!(
            RsaOaep::<Sha1>::decrypt_rng(&private, b"label", &fixed, &mut drbg).as_deref(),
            Some(&b"hello"[..])
        );
        assert_eq!(
            RsaOaep::<Sha1>::decrypt_rng(&private, b"label", &random, &mut drbg).as_deref(),
            Some(&b"hello"[..])
        );
        assert!(RsaOaep::<Sha1>::decrypt_rng(&private, b"other", &fixed, &mut drbg).is_none());
        let k = public.modulus().bits().div_ceil(8);
        let n_bytes = public.modulus().to_be_bytes_padded(k);
        assert!(RsaOaep::<Sha1>::decrypt_rng(&private, b"label", &n_bytes, &mut drbg).is_none());
    }

    /// An edit to the unmasked OAEP parts `(Y, DB)` before masking.
    type Tamper = Box<dyn FnOnce(&mut u8, &mut Vec<u8>)>;

    /// RFC 8017 §7.1.1 encoding with the unmasked parts exposed to `tamper`
    /// before masking, then the raw public operation of §7.1.1 step 3. With
    /// no tampering this is exactly `RsaOaep::encrypt`.
    fn oaep_ciphertext_with(
        public: &RsaPublicKey,
        label: &[u8],
        message: &[u8],
        seed: &[u8; 20],
        tamper: impl FnOnce(&mut u8, &mut Vec<u8>),
    ) -> Vec<u8> {
        let h_len = 20;
        let k = public.modulus().bits().div_ceil(8);
        let mut db = Sha1::digest(label).to_vec();
        db.resize(k - h_len - message.len() - 2, 0);
        db.push(0x01);
        db.extend_from_slice(message);
        let mut y = 0u8;
        tamper(&mut y, &mut db);

        let db_mask = mgf1::<Sha1>(seed, k - h_len - 1).expect("mask length");
        let masked_db: Vec<u8> = db.iter().zip(&db_mask).map(|(b, m)| b ^ m).collect();
        let seed_mask = mgf1::<Sha1>(&masked_db, h_len).expect("mask length");
        let masked_seed: Vec<u8> = seed.iter().zip(&seed_mask).map(|(b, m)| b ^ m).collect();
        let mut encoded = vec![y];
        encoded.extend_from_slice(&masked_seed);
        encoded.extend_from_slice(&masked_db);
        i2osp(&public.encrypt_raw(&os2ip(&encoded)), k).expect("fits in k octets")
    }

    /// RFC 8017 §7.1.2 step 3g, through the public API on a key whose
    /// modulus is a whole number of octets (384 bits, so `k = 48` and a
    /// nonzero `Y` still leaves `EM < n`): each of the three conditions
    /// (`Y ≠ 0`, `lHash′ ≠ lHash`, no `0x01` separator, for which a nonzero
    /// octet in PS counts) is a decryption error on both the unblinded and
    /// the blinded path, and the untampered control decrypts.
    #[test]
    fn oaep_decrypt_rejects_each_step_3g_condition() {
        let (public, private) = full_width_key();
        assert_eq!(public.modulus().bits() % 8, 0);
        let seed = [0x5eu8; 20];
        let h_len = 20;
        let message = b"hi";

        let control = oaep_ciphertext_with(&public, b"label", message, &seed, |_, _| {});
        assert_eq!(
            control,
            RsaOaep::<Sha1>::encrypt(&public, b"label", message, &seed).expect("fits")
        );
        assert_eq!(
            RsaOaep::<Sha1>::decrypt(&private, b"label", &control).as_deref(),
            Some(&message[..])
        );

        // The first 0x01 after lHash is the separator, so a 0x01 written
        // into PS is not tampering: it is the valid encoding of a longer
        // message whose first octets are the rest of PS.
        let longer = oaep_ciphertext_with(&public, b"label", message, &seed, |_, db| {
            db[h_len] = 0x01;
        });
        assert_eq!(
            RsaOaep::<Sha1>::decrypt(&private, b"label", &longer).as_deref(),
            Some(&[0x00, 0x00, 0x00, 0x01, b'h', b'i'][..])
        );

        let tampered: [(&str, Tamper); 4] = [
            ("nonzero Y", Box::new(|y, _| *y = 0x01)),
            ("flipped lHash octet", Box::new(|_, db| db[0] ^= 0x80)),
            ("nonzero PS octet", Box::new(move |_, db| db[h_len] = 0x02)),
            (
                "separator cleared",
                Box::new(move |_, db| {
                    let separator = db.len() - message.len() - 1;
                    assert_eq!(db[separator], 0x01);
                    db[separator] = 0x00;
                }),
            ),
        ];
        for (what, tamper) in tampered {
            let ciphertext = oaep_ciphertext_with(&public, b"label", message, &seed, tamper);
            assert_ne!(ciphertext, control, "{what}");
            assert!(
                RsaOaep::<Sha1>::decrypt(&private, b"label", &ciphertext).is_none(),
                "{what}"
            );
            let mut drbg = CtrDrbgAes256::new(&[0x25; 48]);
            assert!(
                RsaOaep::<Sha1>::decrypt_rng(&private, b"label", &ciphertext, &mut drbg).is_none(),
                "{what}"
            );
        }
    }

    /// Not a published vector. p = 2^192 − 237 and q = 2^192 − 333 are the
    /// two largest primes below 2^192, so `n` is 384 bits with its top 192
    /// bits all set but the last ten: an encoded message with its top bit
    /// set is still below `n`, which lets the §9.1.2 step 6 check be
    /// exercised on its own.
    fn full_width_key() -> (RsaPublicKey, RsaPrivateKey) {
        let mut top = BigUint::one();
        top.shl_bits(192);
        let p = top.sub(&BigUint::from_u64(237));
        let q = top.sub(&BigUint::from_u64(333));
        Rsa::from_primes(&p, &q).expect("valid full-width RSA key")
    }

    /// RFC 8017 §9.1.1 EMSA-PSS-ENCODE as an octet string of `emLen`.
    fn pss_encoded_message(private: &RsaPrivateKey, message: &[u8], salt: &[u8]) -> Vec<u8> {
        let em_len = (private.modulus().bits() - 1).div_ceil(8);
        let em = RsaPss::<Sha1>::pss_encode(private, message, salt).expect("message fits");
        i2osp(&em, em_len).expect("fits in emLen octets")
    }

    /// The private map on an octet string, `I2OSP(OS2IP(X)^d mod n, k)`:
    /// RSASP1 on an already encoded message (RFC 8017 §8.1.1 step 2, §8.2.1
    /// step 2) and RSADP on a ciphertext (§7.2.2 step 2).
    fn private_map(private: &RsaPrivateKey, octets: &[u8]) -> Vec<u8> {
        let k = private.modulus().bits().div_ceil(8);
        i2osp(&private.decrypt_raw(&os2ip(octets)), k).expect("fits in k octets")
    }

    /// The public map on an octet string, `I2OSP(OS2IP(X)^e mod n, k)`:
    /// RSAVP1 on a signature (RFC 8017 §8.2.2 step 2) and RSAEP on an
    /// already encoded message (§7.2.1 step 3).
    fn public_map(public: &RsaPublicKey, octets: &[u8]) -> Vec<u8> {
        let k = public.modulus().bits().div_ceil(8);
        i2osp(&public.encrypt_raw(&os2ip(octets)), k).expect("fits in k octets")
    }

    /// RFC 8017 §9.1.2 steps 4, 6 and 10 each refuse a tampered encoding:
    /// the trailer, the unused high bits of `maskedDB`, a nonzero octet in
    /// PS, and a separator that is not `0x01`. The control verifies.
    #[test]
    fn pss_verify_rejects_trailer_top_bits_and_separator_tampering() {
        let (public, private) = full_width_key();
        assert_eq!(public.modulus().bits(), 384);
        let salt = [0x6au8; 20];
        let h_len = 20;
        let em_len = 48;
        let encoded = pss_encoded_message(&private, b"abc", &salt);
        assert_eq!(encoded.len(), em_len);
        assert!(RsaPss::<Sha1>::verify(
            &public,
            b"abc",
            &private_map(&private, &encoded),
            20
        ));

        // Step 4: trailer.
        let mut trailer = encoded.clone();
        trailer[em_len - 1] = 0xbd;
        assert!(!RsaPss::<Sha1>::verify(
            &public,
            b"abc",
            &private_map(&private, &trailer),
            20
        ));

        // Step 6: emBits = 383, so one unused high bit in maskedDB[0].
        let mut top_bit = encoded.clone();
        assert_eq!(top_bit[0] & 0x80, 0);
        top_bit[0] |= 0x80;
        assert!(os2ip(&top_bit) < *public.modulus());
        assert!(!RsaPss::<Sha1>::verify(
            &public,
            b"abc",
            &private_map(&private, &top_bit),
            20
        ));

        // Step 10: unmask DB, corrupt it, mask it again so the hash H and
        // therefore dbMask are unchanged.
        let h_index = em_len - h_len - 1;
        let db_mask = mgf1::<Sha1>(&encoded[h_index..h_index + h_len], h_index).expect("mask");
        let mut db: Vec<u8> = encoded[..h_index]
            .iter()
            .zip(&db_mask)
            .map(|(b, m)| b ^ m)
            .collect();
        db[0] &= 0x7f;
        let separator = em_len - h_len - 20 - 2;
        assert_eq!(db[separator], 0x01);
        assert!(db[..separator].iter().all(|&b| b == 0));
        let remask = |db: &[u8]| -> Vec<u8> {
            let mut em: Vec<u8> = db.iter().zip(&db_mask).map(|(b, m)| b ^ m).collect();
            em[0] &= 0x7f;
            em.extend_from_slice(&encoded[h_index..]);
            em
        };
        assert_eq!(remask(&db), encoded);
        for (what, index, value) in [
            ("separator cleared", separator, 0x00u8),
            ("separator replaced", separator, 0x02),
            ("nonzero PS octet", 1, 0x01),
            ("nonzero first PS octet", 0, 0x40),
        ] {
            let mut bad = db.clone();
            bad[index] = value;
            let signature = private_map(&private, &remask(&bad));
            assert!(
                !RsaPss::<Sha1>::verify(&public, b"abc", &signature, 20),
                "{what}"
            );
        }
    }

    #[test]
    fn nist_cavp_pss_sigver_sha1_vector_passes() {
        // NIST CAVP, SigVerPSS_186-3.rsp:
        //   [mod = 1024], SHAAlg = SHA1, Result = P
        let n = BigUint::from_be_bytes(&decode_hex(
            "ec996bc93e81094436fd5fc2eef511782eb40fe60cc6f27f24bc8728d686537f\
             1caa82cfcfa5c323604b6918d7cd0318d98395c855c7c7ada6fc447f192283cdc\
             81e7291e232336019d4dac12356b93a349883cd2c0a7d2eae9715f1cc6dd657ce\
             a5cb2c46ce6468794b326b33f1bff61a00fa72931345ca6768365e1eb906dd",
        ));
        let e = BigUint::from_be_bytes(&decode_hex("90c6d3"));
        let msg = decode_hex(
            "a4daf4621676917e28493a585d9baffca3755e77e1f18e3ccfb3dec60ab8ee7e\
             684f5cde8864f2d7ae041d70ce1ea1b1e7878cbf93416848dbfdb5214fde972e\
             5780cb83c439dfc8aa9fa3e2724adbd02bdb36d2213c84d1b12a23fb5bf1baae\
             19772a97ef7cc21bc420b3f570a6c321167745f9b46a489ff8420f9a5679c1c4",
        );
        let signature = decode_hex(
            "319c62984acd52423e59a17d27d4eca7722703b054a71a1ee5f7a218b6f4a274\
             632eaf8ef2a577a7e8a7f654b8deb1ec9b1e529cf93459cc8af4c6df6fffabc3\
             edded0c421604ea2aae35836b05fd9de7abd78540d45fd6d0ea714733a3427b0\
             0d9d6404db8ede4a27932b47d88243eefcbffe1e55841823def30c57de7562cf",
        );

        let public = RsaPublicKey::from_components(e, n);
        // The vector's SaltVal is 20 octets: sLen = hLen.
        assert!(RsaPss::<Sha1>::verify(&public, &msg, &signature, 20));
        assert!(!RsaPss::<Sha1>::verify(&public, &msg, &signature, 19));
        assert!(!RsaPss::<Sha1>::verify(&public, &msg, &signature, 21));
        assert!(!RsaPss::<Sha1>::verify(&public, &msg, &signature, 0));
    }

    /// The 2048-bit key of the NIST ACVP sample vector that
    /// `nist_acvp_kts_oaep_sha512_decrypt_vector_matches_plaintext` reads:
    /// KTS-IFC (SP800-56Br2), scheme KTS-OAEP-Party_V-confirmation, noKdfKc,
    /// tgId=1, tcId=1. `k = 256`.
    fn nist_acvp_2048_key() -> (RsaPublicKey, RsaPrivateKey) {
        let p = BigUint::from_be_bytes(&decode_hex(
            "FFC4F61CF26222F2174A525AE0ED01A1E075215D4111F1AF0153EFC595FE4DD1\
             0CB795A2CEB5C84AC44D62CA50BD170503924B27ED4EB09467C4D1BBADE73F79\
             14A318F7F304342C9D0FACF1A55974D20E9DACD578627425AE88A702E2655A71\
             3E0823C59025A3AF67C48962745E1C0FC7B32007597E813868A91C96B49BF127",
        ));
        let q = BigUint::from_be_bytes(&decode_hex(
            "EB385875212FF27BF89C38ACC52B86DA0AF8EA779DA30D153F40A375BE116791\
             4DCA207C241653B030671FF700C0714A6CCFDDC0C25F430CB47C8C74DF22E318\
             93396C3676F3A9E7B9ACD6E0AFC292CBB48298A22AFBCABA01966FCDFE0C5D06\
             48CFB9938C26CD047107BC8C1945A2244A8B813C292CE74CCCF95D43F71BEF75",
        ));
        let e = BigUint::from_be_bytes(&decode_hex("03DA3A5B37"));
        Rsa::from_primes_with_exponent(&p, &q, &e).expect("vector RSA key must be valid")
    }

    #[test]
    fn nist_acvp_kts_oaep_sha512_decrypt_vector_matches_plaintext() {
        // NIST ACVP sample vectors:
        //   KTS-IFC (SP800-56Br2), scheme KTS-OAEP-Party_V-confirmation,
        //   noKdfKc, tgId=1, tcId=1.
        //
        // In this profile, ktsParameter is empty and kasMode=noKdfKc, so
        // decrypted OAEP plaintext equals iutK directly (126 bytes).
        let expected_n = BigUint::from_be_bytes(&decode_hex(
            "EB021963239BD53F5A6F292232E0A91F342350CC3266C9DECB773E2D5CF27E82\
             6A95DB350FC2EA88CCA3326E5723DCDA9460C5E2A16F7DF3BB12DBB4C2479D4F\
             7FEBA15B48AC09510E0838F08AD7C37235B10A0DE1A405E578E6213B00341E26\
             F7FE13D4164AACC5FD14DFAA805C7D49FCC39CFBC8F1D2C37EB172B14EE50E5E\
             213E2DF280C4FB5816E84956F4E14DE26EFAF29338CA7DCD532FC85CDF460D30\
             79099EC42D0E71175A2FCDC0CCF084492D6D39A0D99CFDD11FD509BB656A9A6C\
             E142FC09768C109CA67241208217B25CFEE41A8A7BCBDDD6F0EF325B073DDE20\
             E508F680170EA9D4F3F2DBE1424510ECD3488842D023E063B17C8DD231859FD3",
        ));
        let ciphertext = decode_hex(
            "D735FC3D4D1C557AE8F0454CF14474F3CD9A54EA8F746DBA6EFAE490B47674F7\
             D4EFBFC9E0EEA80A14F6DD584AFC2AAE28BAA625AAFDBC29D79802BC6838E953\
             FBC1B70DEBAF654B6B65E8157A666DF83DEC0638AD48101416EFD919065357FA\
             CE7B59D543D60B1FB814D532045729D6E10EC3B3277C9F351224EAA565D870B1\
             73428929F38D2A33CEA0439BB7204409E5808EB7E6261FF6B6D1260CEB402848\
             C2015D326F492322D21DF114776AC2802A2B552A9A714FB4C96A1CEDAF0CE033\
             73CCFC45ABA877A83CD16AED12CC0B52D1201FD95866B4781DAB9603A1E08993\
             DC2CD3A5DFA37F3EEB1468FBDB104555805C0BE35F03F20C6559C2C8571E7A60",
        );
        let expected_plaintext = decode_hex(
            "AB7243906E58D5322155945B9AB764941648FCF37F355FD78FB8636768FE6A1A\
             C020DFE4C041C98BE155087347D56F94F2C3C07E685E328A5604D237E4B78729\
             C8DB31094B5758D7C66452B2C0B6DC61EF471EF02833F6F12A2B3B18198FEF34\
             07C92923375FDB10B3E8B15E505CB6921CEBC7D3EB8FF3F2FE686827680B",
        );

        let (public, private) = nist_acvp_2048_key();
        assert_eq!(
            public.modulus(),
            &expected_n,
            "vector transcription mismatch"
        );

        let plaintext =
            RsaOaep::<Sha512>::decrypt(&private, b"", &ciphertext).expect("valid OAEP vector");
        assert_eq!(plaintext, expected_plaintext);
    }

    /// Not a published vector. p = 2^512 − 569 and q = 2^512 − 629 are the
    /// two largest primes below 2^512, so `n` is 1024 bits and `k = 128`.
    fn key_1024() -> (RsaPublicKey, RsaPrivateKey) {
        let mut top = BigUint::one();
        top.shl_bits(512);
        let p = top.sub(&BigUint::from_u64(569));
        let q = top.sub(&BigUint::from_u64(629));
        Rsa::from_primes(&p, &q).expect("valid 1024-bit RSA key")
    }

    /// RFC 8017 A.2.4 `DigestInfo` in DER, built with the crate's encoders:
    /// `SEQUENCE { SEQUENCE { OBJECT IDENTIFIER, NULL }, OCTET STRING }`.
    fn digest_info_der(oid_arcs: &[u64], digest: &[u8]) -> Vec<u8> {
        use crate::public_key::io::{der_octet_string, der_sequence_of};
        use crate::public_key::pkix::{AlgorithmIdentifier, ObjectIdentifier, NULL_PARAMETERS};
        let oid = ObjectIdentifier::from_arcs(oid_arcs);
        der_sequence_of(vec![
            AlgorithmIdentifier::new(&oid, Some(NULL_PARAMETERS)).to_der(),
            der_octet_string(digest),
        ])
    }

    /// `H::DIGEST_INFO_PREFIX` is the octet string `note_1`, and with a hash
    /// value after it it is the DER `DigestInfo` under `oid_arcs`.
    fn prefix_is_note_1_and_the_der_digest_info<H: Pkcs1v15Digest>(note_1: &str, oid_arcs: &[u64]) {
        assert_eq!(H::DIGEST_INFO_PREFIX, decode_hex(note_1), "{note_1}");
        let digest = H::digest(b"abc");
        let t = [H::DIGEST_INFO_PREFIX, &digest].concat();
        assert_eq!(t, digest_info_der(oid_arcs, &digest), "{note_1}");
    }

    /// RFC 8017 §9.2 Note 1 prints the DER encoding `T` of the `DigestInfo`
    /// for each hash function, and Appendix B.1 gives each one's object
    /// identifier. Every prefix constant equals the octets of the note, and
    /// equals the DER of A.2.4's `DigestInfo` built from the identifier with
    /// `NULL` parameters.
    #[test]
    fn pkcs1v15_digest_info_prefixes_are_note_1_and_the_der_of_appendix_a_2_4() {
        prefix_is_note_1_and_the_der_digest_info::<Md5>(
            "30 20 30 0c 06 08 2a 86 48 86 f7 0d 02 05 05 00 04 10",
            &[1, 2, 840, 113_549, 2, 5],
        );
        prefix_is_note_1_and_the_der_digest_info::<Sha1>(
            "30 21 30 09 06 05 2b 0e 03 02 1a 05 00 04 14",
            &[1, 3, 14, 3, 2, 26],
        );
        prefix_is_note_1_and_the_der_digest_info::<Sha224>(
            "30 2d 30 0d 06 09 60 86 48 01 65 03 04 02 04 05 00 04 1c",
            &[2, 16, 840, 1, 101, 3, 4, 2, 4],
        );
        prefix_is_note_1_and_the_der_digest_info::<Sha256>(
            "30 31 30 0d 06 09 60 86 48 01 65 03 04 02 01 05 00 04 20",
            &[2, 16, 840, 1, 101, 3, 4, 2, 1],
        );
        prefix_is_note_1_and_the_der_digest_info::<Sha384>(
            "30 41 30 0d 06 09 60 86 48 01 65 03 04 02 02 05 00 04 30",
            &[2, 16, 840, 1, 101, 3, 4, 2, 2],
        );
        prefix_is_note_1_and_the_der_digest_info::<Sha512>(
            "30 51 30 0d 06 09 60 86 48 01 65 03 04 02 03 05 00 04 40",
            &[2, 16, 840, 1, 101, 3, 4, 2, 3],
        );
        prefix_is_note_1_and_the_der_digest_info::<Sha512_224>(
            "30 2d 30 0d 06 09 60 86 48 01 65 03 04 02 05 05 00 04 1c",
            &[2, 16, 840, 1, 101, 3, 4, 2, 5],
        );
        prefix_is_note_1_and_the_der_digest_info::<Sha512_256>(
            "30 31 30 0d 06 09 60 86 48 01 65 03 04 02 06 05 00 04 20",
            &[2, 16, 840, 1, 101, 3, 4, 2, 6],
        );
    }

    /// RFC 8017 §9.2 steps 4 and 5 for the message "abc" under SHA-256 and
    /// the 1024-bit key: `EM = 00 ‖ 01 ‖ PS ‖ 00 ‖ T`, where `T` is Note 1's
    /// nineteen SHA-256 octets followed by SHA-256("abc") as FIPS 180-2
    /// Appendix B.1 prints it, and `PS` is `128 − 51 − 3 = 74` octets 0xff.
    /// The encoder returns that block, and RSAVP1 on the signature gives it
    /// back.
    #[test]
    fn pkcs1v15_signature_carries_the_section_9_2_block_built_by_hand() {
        let (public, private) = key_1024();
        let k = 128;
        let t = decode_hex(
            "30 31 30 0d 06 09 60 86 48 01 65 03 04 02 01 05 00 04 20 \
             ba7816bf 8f01cfea 414140de 5dae2223 b00361a3 96177a9c b410ff61 f20015ad",
        );
        assert_eq!(t.len(), 51);
        let expected = [&[0x00, 0x01][..], &[0xff; 74], &[0x00], &t].concat();
        assert_eq!(expected.len(), k);
        assert_eq!(
            RsaPkcs1v15Sign::<Sha256>::emsa_encode(b"abc", k).as_ref(),
            Some(&expected)
        );

        let signature = RsaPkcs1v15Sign::<Sha256>::sign(&private, b"abc").expect("k ≥ tLen + 11");
        assert_eq!(signature.len(), k);
        assert_eq!(public_map(&public, &signature), expected);
        assert_eq!(signature, private_map(&private, &expected));
        assert!(RsaPkcs1v15Sign::<Sha256>::verify(
            &public, b"abc", &signature
        ));
    }

    /// RFC 8017 §9.2 step 3: `emLen < tLen + 11` is "intended encoded
    /// message length too short", which §8.2.1 step 1 and §8.2.2 step 3
    /// report as "RSA modulus too short". SHA-1 has `tLen = 15 + 20 = 35`,
    /// so 46 octets are the least, with a `PS` of exactly eight. A 368-bit
    /// key (`k = 46`) signs and verifies. Under a 360-bit key (`k = 45`)
    /// both signers refuse, and the block the encoding would give with a
    /// `PS` of seven, signed with the private map, does not verify. Under
    /// the 369-bit key (`k = 47`) SHA-256, whose `T` of 51 octets is longer
    /// than the block, is refused the same way.
    #[test]
    fn pkcs1v15_refuses_a_modulus_too_short_for_the_hash() {
        let shortest = RsaPkcs1v15Sign::<Sha1>::emsa_encode(b"abc", 46).expect("emLen = tLen + 11");
        let t = [
            <Sha1 as Pkcs1v15Digest>::DIGEST_INFO_PREFIX,
            &Sha1::digest(b"abc"),
        ]
        .concat();
        assert_eq!(t.len(), 35);
        assert_eq!(
            shortest,
            [&[0x00, 0x01][..], &[0xff; 8], &[0x00], &t].concat()
        );
        assert!(RsaPkcs1v15Sign::<Sha1>::emsa_encode(b"abc", 45).is_none());

        let mut drbg = CtrDrbgAes256::new(&[0x30; 48]);
        let (public, private) = Rsa::generate(&mut drbg, 368).expect("368-bit RSA key");
        let signature = RsaPkcs1v15Sign::<Sha1>::sign(&private, b"abc").expect("k = 46");
        assert_eq!(public_map(&public, &signature), shortest);
        assert!(RsaPkcs1v15Sign::<Sha1>::verify(&public, b"abc", &signature));

        let (public, private) = Rsa::generate(&mut drbg, 360).expect("360-bit RSA key");
        assert!(RsaPkcs1v15Sign::<Sha1>::sign(&private, b"abc").is_none());
        assert!(RsaPkcs1v15Sign::<Sha1>::sign_rng(&private, b"abc", &mut drbg).is_none());
        let seven = [&[0x00, 0x01][..], &[0xff; 7], &[0x00], &t].concat();
        assert_eq!(seven.len(), 45);
        let signature = private_map(&private, &seven);
        assert_eq!(public_map(&public, &signature), seven);
        assert!(!RsaPkcs1v15Sign::<Sha1>::verify(
            &public, b"abc", &signature
        ));

        let (public, private) = large_reference_key();
        assert!(RsaPkcs1v15Sign::<Sha256>::sign(&private, b"abc").is_none());
        assert!(RsaPkcs1v15Sign::<Sha256>::sign_rng(&private, b"abc", &mut drbg).is_none());
        assert!(!RsaPkcs1v15Sign::<Sha256>::verify(
            &public,
            b"abc",
            &[0x00; 47]
        ));
    }

    /// One message signed and verified with `H`: the signature is `k`
    /// octets, the blinded signer returns the same one, and another message
    /// does not verify under it.
    fn signs_and_verifies<H: Pkcs1v15Digest>(public: &RsaPublicKey, private: &RsaPrivateKey) {
        let message = b"RSASSA-PKCS1-v1_5 round trip";
        let signature = RsaPkcs1v15Sign::<H>::sign(private, message).expect("k ≥ tLen + 11");
        assert_eq!(signature.len(), public.modulus().bits().div_ceil(8));
        let mut drbg = CtrDrbgAes256::new(&[0x31; 48]);
        assert_eq!(
            RsaPkcs1v15Sign::<H>::sign_rng(private, message, &mut drbg).as_ref(),
            Some(&signature)
        );
        assert!(RsaPkcs1v15Sign::<H>::verify(public, message, &signature));
        assert!(!RsaPkcs1v15Sign::<H>::verify(
            public,
            b"another message",
            &signature
        ));
    }

    #[test]
    fn pkcs1v15_sign_and_verify_round_trip_at_1024_and_2048_bits() {
        for (public, private) in [key_1024(), nist_acvp_2048_key()] {
            signs_and_verifies::<Md5>(&public, &private);
            signs_and_verifies::<Sha1>(&public, &private);
            signs_and_verifies::<Sha224>(&public, &private);
            signs_and_verifies::<Sha256>(&public, &private);
            signs_and_verifies::<Sha384>(&public, &private);
            signs_and_verifies::<Sha512>(&public, &private);
            signs_and_verifies::<Sha512_224>(&public, &private);
            signs_and_verifies::<Sha512_256>(&public, &private);
        }
    }

    /// The `DigestInfo` names the hash function (RFC 8017 §8.2), so a
    /// signature made with one does not verify with another. SHA-224 and
    /// SHA-512/224, like SHA-256 and SHA-512/256, have hash values of one
    /// length and encodings that differ in the identifier alone.
    #[test]
    fn pkcs1v15_verify_rejects_a_signature_made_with_another_hash() {
        let (public, private) = key_1024();
        let message = b"abc";
        let signature = RsaPkcs1v15Sign::<Sha256>::sign(&private, message).expect("fits");
        assert!(RsaPkcs1v15Sign::<Sha256>::verify(
            &public, message, &signature
        ));
        assert!(!RsaPkcs1v15Sign::<Md5>::verify(
            &public, message, &signature
        ));
        assert!(!RsaPkcs1v15Sign::<Sha1>::verify(
            &public, message, &signature
        ));
        assert!(!RsaPkcs1v15Sign::<Sha224>::verify(
            &public, message, &signature
        ));
        assert!(!RsaPkcs1v15Sign::<Sha384>::verify(
            &public, message, &signature
        ));
        assert!(!RsaPkcs1v15Sign::<Sha512>::verify(
            &public, message, &signature
        ));
        assert!(!RsaPkcs1v15Sign::<Sha512_224>::verify(
            &public, message, &signature
        ));
        assert!(!RsaPkcs1v15Sign::<Sha512_256>::verify(
            &public, message, &signature
        ));

        let signature = RsaPkcs1v15Sign::<Sha512_224>::sign(&private, message).expect("fits");
        assert!(RsaPkcs1v15Sign::<Sha512_224>::verify(
            &public, message, &signature
        ));
        assert!(!RsaPkcs1v15Sign::<Sha224>::verify(
            &public, message, &signature
        ));
    }

    /// RFC 8017 §8.2.2 step 1: a signature that is not `k` octets is
    /// invalid. Under the 369-bit key `n` is just above 2^368, so a
    /// signature opens with a zero octet; without it, and with one more,
    /// the string encodes the same integer and is refused for its length.
    #[test]
    fn pkcs1v15_verify_rejects_a_signature_that_is_not_k_octets() {
        let (public, private) = large_reference_key();
        let signature = RsaPkcs1v15Sign::<Sha1>::sign(&private, b"abc").expect("fits");
        assert_eq!(signature.len(), 47);
        assert_eq!(signature[0], 0x00);
        assert!(RsaPkcs1v15Sign::<Sha1>::verify(&public, b"abc", &signature));
        let longer = [&[0x00][..], &signature].concat();
        assert_eq!(os2ip(&longer), os2ip(&signature));
        assert_eq!(os2ip(&signature[1..]), os2ip(&signature));
        assert!(!RsaPkcs1v15Sign::<Sha1>::verify(&public, b"abc", &longer));
        assert!(!RsaPkcs1v15Sign::<Sha1>::verify(
            &public,
            b"abc",
            &signature[1..]
        ));
        assert!(!RsaPkcs1v15Sign::<Sha1>::verify(&public, b"abc", &[]));
    }

    /// RFC 8017 §8.2.2 step 2b: `s ≥ n` is "signature representative out of
    /// range" (RSAVP1, §5.2.2 step 1). `s + n` is congruent to `s`, so the
    /// public map sends it to the same encoded message, and under the
    /// 369-bit key it still fits in `k = 47` octets: only the range check
    /// refuses it.
    #[test]
    fn pkcs1v15_verify_rejects_a_representative_at_or_above_the_modulus() {
        let (public, private) = large_reference_key();
        let k = 47;
        let signature = RsaPkcs1v15Sign::<Sha1>::sign(&private, b"abc").expect("fits");
        assert!(RsaPkcs1v15Sign::<Sha1>::verify(&public, b"abc", &signature));
        let shifted = i2osp(&os2ip(&signature).add(public.modulus()), k).expect("s + n < 256^k");
        assert_eq!(
            public.encrypt_raw(&os2ip(&shifted)),
            public.encrypt_raw(&os2ip(&signature))
        );
        assert!(!RsaPkcs1v15Sign::<Sha1>::verify(&public, b"abc", &shifted));
        let n_bytes = public.modulus().to_be_bytes_padded(k);
        assert!(!RsaPkcs1v15Sign::<Sha1>::verify(&public, b"abc", &n_bytes));
        assert!(!RsaPkcs1v15Sign::<Sha1>::verify(
            &public,
            b"abc",
            &[0xff; 47]
        ));
    }

    /// RFC 8017 §8.2.2 step 4 compares the whole encoded message. Under the
    /// 384-bit key (`k = 48`; `n` opens with 0xff, so a block with a changed
    /// first octet is still below `n`) each octet of
    /// `EM = 00 ‖ 01 ‖ PS ‖ 00 ‖ T` is changed in turn, by each of three
    /// masks, the changed block is signed with the private map, and the
    /// signature is refused. With SHA-1 the block is 2 + 10 + 1 + 15 + 20
    /// octets, so the indices cover the 0x00, the 0x01, every octet of
    /// `PS`, the 0x00 after it, the `DigestInfo` octets and the hash value.
    #[test]
    fn pkcs1v15_verify_rejects_every_changed_octet_of_the_encoded_message() {
        let (public, private) = full_width_key();
        let k = 48;
        let encoded = RsaPkcs1v15Sign::<Sha1>::emsa_encode(b"abc", k).expect("k ≥ 46");
        assert_eq!(
            encoded[..13],
            [0x00, 0x01, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00]
        );
        assert!(RsaPkcs1v15Sign::<Sha1>::verify(
            &public,
            b"abc",
            &private_map(&private, &encoded)
        ));
        for index in 0..k {
            for mask in [0x01u8, 0x80, 0xff] {
                let mut changed = encoded.clone();
                changed[index] ^= mask;
                assert!(os2ip(&changed) < *public.modulus());
                let signature = private_map(&private, &changed);
                assert_eq!(public_map(&public, &signature), changed);
                assert!(
                    !RsaPkcs1v15Sign::<Sha1>::verify(&public, b"abc", &signature),
                    "octet {index} changed by {mask:#04x}"
                );
            }
        }
    }

    /// Blocks that carry the right hash value in a form other than the one
    /// RFC 8017 §9.2 defines, each signed with the private map under the
    /// 384-bit key (`k = 48`) and each refused by the comparison of §8.2.2
    /// step 4: a `DigestInfo` without the `NULL` parameters (B.1 requires
    /// them in EMSA-PKCS1-v1_5), a `DigestInfo` whose length is in the long
    /// form (BER, not DER: Note 2), a `PS` cut to eight octets with two
    /// octets after the hash value, the hash value with no `DigestInfo`,
    /// and the block of §9.2 under the second octet of an encryption block.
    #[test]
    fn pkcs1v15_verify_rejects_other_encodings_of_the_same_hash() {
        let (public, private) = full_width_key();
        let k = 48;
        let digest = Sha1::digest(b"abc");
        let t = [<Sha1 as Pkcs1v15Digest>::DIGEST_INFO_PREFIX, &digest].concat();
        let block = |second: u8, ps_len: usize, rest: &[&[u8]]| -> Vec<u8> {
            let mut block = vec![0x00, second];
            block.resize(2 + ps_len, 0xff);
            block.push(0x00);
            for part in rest {
                block.extend_from_slice(part);
            }
            block
        };

        let standard = block(0x01, 10, &[&t]);
        assert_eq!(
            RsaPkcs1v15Sign::<Sha1>::emsa_encode(b"abc", k).as_ref(),
            Some(&standard)
        );
        let without_null = decode_hex("30 1f 30 07 06 05 2b 0e 03 02 1a 04 14");
        let long_form_length = decode_hex("30 81 21 30 09 06 05 2b 0e 03 02 1a 05 00 04 14");
        let others = [
            (
                "NULL parameters absent",
                block(0x01, 12, &[&without_null, &digest]),
            ),
            (
                "long-form length",
                block(0x01, 9, &[&long_form_length, &digest]),
            ),
            (
                "octets after the hash value",
                block(0x01, 8, &[&t, &[0x00, 0x00]]),
            ),
            ("no DigestInfo", block(0x01, 25, &[&digest])),
            ("second octet 0x02", block(0x02, 10, &[&t])),
        ];
        for (what, other) in others {
            assert_eq!(other.len(), k, "{what}");
            assert!(os2ip(&other) < *public.modulus(), "{what}");
            let signature = private_map(&private, &other);
            assert_eq!(public_map(&public, &signature), other, "{what}");
            assert!(
                !RsaPkcs1v15Sign::<Sha1>::verify(&public, b"abc", &signature),
                "{what}"
            );
        }
    }

    /// The installed `openssl` as the oracle for RSASSA-PKCS1-v1_5 with `H`,
    /// under the 1024-bit and the 2048-bit key. The signature is a function
    /// of the key and the message, so ours equals the one
    /// `openssl dgst <flag> -sign` writes, octet for octet, and
    /// `openssl dgst <flag> -verify` accepts ours. `run` is `openssl`, or
    /// `openssl3` for a digest LibreSSL lacks. The tool and its digest are
    /// established first, without a key: the loud skip when no tool, or no
    /// tool with the digest, is installed comes from that call's `or_skip`,
    /// and a refusal after it, of our key files or of our signature, fails
    /// the test.
    fn signature_matches_openssl<H: Pkcs1v15Digest>(
        flag: &str,
        test: &str,
        run: fn(&[&str], &[u8]) -> OpenSslOutcome,
    ) {
        let message = b"RSASSA-PKCS1-v1_5 against openssl dgst";
        let Some(digest) = run(&["dgst", flag, "-binary"], message).or_skip(test) else {
            return;
        };
        assert_eq!(digest, H::digest(message), "{test}");
        for (bits, (public, private)) in [(1024, key_1024()), (2048, nist_acvp_2048_key())] {
            // `dgst -sign` and `-verify` take the key as a file. The private
            // key goes to a file only its owner can read.
            let key_file = ScratchFile::new(
                test,
                &format!("{bits}-key.pem"),
                private.to_pkcs8_pem().as_bytes(),
            );
            let pub_file = ScratchFile::new(
                test,
                &format!("{bits}-pub.pem"),
                public.to_spki_pem().as_bytes(),
            );
            let theirs = run(&["dgst", flag, "-sign", key_file.arg()], message)
                .or_skip(test)
                .expect("dgst -sign reads our private key once dgst has the digest");
            let ours = RsaPkcs1v15Sign::<H>::sign(&private, message).expect("k ≥ tLen + 11");
            assert_eq!(ours, theirs, "{test}: {bits}-bit key");

            let sig_file = ScratchFile::new(test, &format!("{bits}-sig.bin"), &ours);
            let verdict = run(
                &[
                    "dgst",
                    flag,
                    "-verify",
                    pub_file.arg(),
                    "-signature",
                    sig_file.arg(),
                ],
                message,
            )
            .or_skip(test)
            .expect("dgst -verify reads our public key and signature once dgst has the digest");
            assert!(
                String::from_utf8_lossy(&verdict).contains("Verified OK"),
                "{test}: openssl rejected our signature under the {bits}-bit key"
            );
        }
    }

    #[test]
    fn pkcs1v15_md5_signature_matches_openssl() {
        signature_matches_openssl::<Md5>("-md5", "pkcs1v15_md5_signature_matches_openssl", openssl);
    }

    #[test]
    fn pkcs1v15_sha1_signature_matches_openssl() {
        signature_matches_openssl::<Sha1>(
            "-sha1",
            "pkcs1v15_sha1_signature_matches_openssl",
            openssl,
        );
    }

    #[test]
    fn pkcs1v15_sha224_signature_matches_openssl() {
        signature_matches_openssl::<Sha224>(
            "-sha224",
            "pkcs1v15_sha224_signature_matches_openssl",
            openssl,
        );
    }

    #[test]
    fn pkcs1v15_sha256_signature_matches_openssl() {
        signature_matches_openssl::<Sha256>(
            "-sha256",
            "pkcs1v15_sha256_signature_matches_openssl",
            openssl,
        );
    }

    #[test]
    fn pkcs1v15_sha384_signature_matches_openssl() {
        signature_matches_openssl::<Sha384>(
            "-sha384",
            "pkcs1v15_sha384_signature_matches_openssl",
            openssl,
        );
    }

    #[test]
    fn pkcs1v15_sha512_signature_matches_openssl() {
        signature_matches_openssl::<Sha512>(
            "-sha512",
            "pkcs1v15_sha512_signature_matches_openssl",
            openssl,
        );
    }

    #[test]
    fn pkcs1v15_sha512_224_signature_matches_openssl() {
        signature_matches_openssl::<Sha512_224>(
            "-sha512-224",
            "pkcs1v15_sha512_224_signature_matches_openssl",
            openssl3,
        );
    }

    #[test]
    fn pkcs1v15_sha512_256_signature_matches_openssl() {
        signature_matches_openssl::<Sha512_256>(
            "-sha512-256",
            "pkcs1v15_sha512_256_signature_matches_openssl",
            openssl3,
        );
    }

    /// RFC 8017 §7.2.1 step 2b: `EM = 0x00 ‖ 0x02 ‖ PS ‖ 0x00 ‖ M`. Under
    /// the 369-bit key (`k = 47`) a five-octet message takes a `PS` of
    /// `47 − 5 − 3 = 39` octets, and the private map on the ciphertext gives
    /// back the block written out here.
    #[test]
    fn pkcs1v15_ciphertext_carries_the_section_7_2_1_block_built_by_hand() {
        let (public, private) = large_reference_key();
        let k = 47;
        let padding: Vec<u8> = (1..=39).collect();
        let ciphertext =
            RsaPkcs1v15Encrypt::encrypt(&public, b"hello", &padding).expect("mLen ≤ k − 11");
        assert_eq!(ciphertext.len(), k);
        let expected = [&[0x00, 0x02][..], &padding, &[0x00], b"hello"].concat();
        assert_eq!(expected.len(), k);
        assert_eq!(private_map(&private, &ciphertext), expected);
        assert_eq!(ciphertext, public_map(&public, &expected));
        assert_eq!(
            RsaPkcs1v15Encrypt::decrypt(&private, &ciphertext).as_deref(),
            Some(&b"hello"[..])
        );
    }

    /// RFC 8017 §7.2.1 step 1: `mLen > k − 11` is "message too long". At
    /// each key size a message of exactly `k − 11` octets is encrypted, with
    /// a `PS` of eight, and decrypts; one octet more is refused by both
    /// encryptors, also with the seven padding octets step 2a would then
    /// call for. The empty message takes the longest `PS`, `k − 3` octets.
    #[test]
    fn pkcs1v15_encrypt_accepts_k_minus_11_octets_and_refuses_one_more() {
        let mut drbg = CtrDrbgAes256::new(&[0x32; 48]);
        for (public, private) in [large_reference_key(), key_1024(), nist_acvp_2048_key()] {
            let k = public.modulus().bits().div_ceil(8);
            let longest = vec![0xa5u8; k - 11];
            let fixed = RsaPkcs1v15Encrypt::encrypt(&public, &longest, &[0x77; 8]);
            let drawn = RsaPkcs1v15Encrypt::encrypt_rng(&public, &longest, &mut drbg);
            for ciphertext in [fixed, drawn] {
                let ciphertext = ciphertext.expect("mLen = k − 11");
                assert_eq!(ciphertext.len(), k);
                assert_eq!(
                    RsaPkcs1v15Encrypt::decrypt(&private, &ciphertext).as_deref(),
                    Some(&longest[..])
                );
            }

            let too_long = vec![0xa5u8; k - 10];
            assert!(RsaPkcs1v15Encrypt::encrypt(&public, &too_long, &[0x77; 7]).is_none());
            assert!(RsaPkcs1v15Encrypt::encrypt(&public, &too_long, &[0x77; 8]).is_none());
            assert!(RsaPkcs1v15Encrypt::encrypt_rng(&public, &too_long, &mut drbg).is_none());

            let empty =
                RsaPkcs1v15Encrypt::encrypt(&public, b"", &vec![0x77; k - 3]).expect("mLen = 0");
            assert_eq!(
                RsaPkcs1v15Encrypt::decrypt(&private, &empty).as_deref(),
                Some(&b""[..])
            );
        }
    }

    /// RFC 8017 §7.2.1 step 2a: `PS` is `k − mLen − 3` nonzero octets, 39
    /// for five message octets under the 369-bit key. `encrypt` refuses a
    /// padding string one octet short or long, and one with a zero octet at
    /// its start, in its middle or at its end.
    #[test]
    fn pkcs1v15_encrypt_refuses_padding_of_another_length_or_with_a_zero_octet() {
        let (public, _) = large_reference_key();
        assert!(RsaPkcs1v15Encrypt::encrypt(&public, b"hello", &[0x77; 39]).is_some());
        assert!(RsaPkcs1v15Encrypt::encrypt(&public, b"hello", &[0x77; 38]).is_none());
        assert!(RsaPkcs1v15Encrypt::encrypt(&public, b"hello", &[0x77; 40]).is_none());
        assert!(RsaPkcs1v15Encrypt::encrypt(&public, b"hello", &[]).is_none());
        for zero_at in [0, 20, 38] {
            let mut padding = [0x77u8; 39];
            padding[zero_at] = 0x00;
            assert!(
                RsaPkcs1v15Encrypt::encrypt(&public, b"hello", &padding).is_none(),
                "zero octet at {zero_at}"
            );
        }
    }

    /// A random source whose first requests, as many as the count it holds,
    /// are filled with zero octets, and whose later ones are filled with
    /// 0x01.
    struct ZeroDraws(usize);

    impl crate::Csprng for ZeroDraws {
        fn fill_bytes(&mut self, out: &mut [u8]) {
            out.fill(u8::from(self.0 == 0));
            self.0 = self.0.saturating_sub(1);
        }
    }

    /// RFC 8017 §7.2.1 step 2a asks for nonzero octets, and `encrypt_rng`
    /// draws a zero octet again. A source stuck on `05 00 00 07` first
    /// fills `PS` with that pattern and then answers each redraw with its
    /// first octet, so `PS` is `05 05 05 07` repeated. A source that gives
    /// zero for the first octet thirty-one times and 0x01 from then on is
    /// one draw inside the bound and gives a `PS` of 0x01 throughout. A
    /// CTR_DRBG gives sixty-four different ciphertexts for one message, each
    /// with a `PS` free of zero octets.
    #[test]
    fn pkcs1v15_encrypt_rng_draws_a_zero_padding_octet_again() {
        let (public, private) = large_reference_key();
        let pattern = [0x05u8, 0x00, 0x00, 0x07];
        let ciphertext =
            RsaPkcs1v15Encrypt::encrypt_rng(&public, b"hello", &mut StuckRng::new(&pattern))
                .expect("mLen ≤ k − 11");
        let redrawn: Vec<u8> = [0x05u8, 0x05, 0x05, 0x07]
            .into_iter()
            .cycle()
            .take(39)
            .collect();
        assert_eq!(
            private_map(&private, &ciphertext),
            [&[0x00, 0x02][..], &redrawn, &[0x00], b"hello"].concat()
        );

        let ciphertext = RsaPkcs1v15Encrypt::encrypt_rng(&public, b"hello", &mut ZeroDraws(31))
            .expect("mLen ≤ k − 11");
        assert_eq!(
            private_map(&private, &ciphertext),
            [&[0x00, 0x02][..], &[0x01; 39], &[0x00], b"hello"].concat()
        );

        let mut drbg = CtrDrbgAes256::new(&[0x33; 48]);
        let mut seen = Vec::new();
        for _ in 0..64 {
            let ciphertext = RsaPkcs1v15Encrypt::encrypt_rng(&public, b"hello", &mut drbg)
                .expect("mLen ≤ k − 11");
            let encoded = private_map(&private, &ciphertext);
            assert_eq!(encoded[..2], [0x00, 0x02]);
            assert!(encoded[2..41].iter().all(|&octet| octet != 0x00));
            assert_eq!(encoded[41..], [0x00, b'h', b'e', b'l', b'l', b'o']);
            assert!(!seen.contains(&ciphertext));
            seen.push(ciphertext);
        }
    }

    /// Thirty-two zero draws of one padding octet report a stalled source.
    #[test]
    #[should_panic(expected = "32 zero octets in a row")]
    fn pkcs1v15_encrypt_rng_reports_a_source_stuck_at_zero() {
        let (public, _) = large_reference_key();
        let _ = RsaPkcs1v15Encrypt::encrypt_rng(&public, b"hello", &mut ZeroDraws(32));
    }

    #[test]
    fn pkcs1v15_encrypt_and_decrypt_round_trip_at_1024_and_2048_bits() {
        let mut drbg = CtrDrbgAes256::new(&[0x34; 48]);
        for (public, private) in [key_1024(), nist_acvp_2048_key()] {
            let k = public.modulus().bits().div_ceil(8);
            for len in [0, 1, 32, k - 11] {
                // The message holds zero octets: `M` is any octet string.
                let message: Vec<u8> = (0..len).map(|i| i as u8).collect();
                let ciphertext = RsaPkcs1v15Encrypt::encrypt_rng(&public, &message, &mut drbg)
                    .expect("mLen ≤ k − 11");
                assert_eq!(ciphertext.len(), k);
                assert_eq!(
                    RsaPkcs1v15Encrypt::decrypt(&private, &ciphertext).as_deref(),
                    Some(&message[..]),
                    "{len} octets"
                );
                assert_eq!(
                    RsaPkcs1v15Encrypt::decrypt_rng(&private, &ciphertext, &mut drbg).as_deref(),
                    Some(&message[..]),
                    "{len} octets, blinded"
                );
            }
        }
    }

    /// RFC 8017 §7.2.2 step 3, through the public API on the 384-bit key
    /// (`k = 48`; `n` opens with 0xff, so a block with a nonzero first octet
    /// is still below `n`). Each block is written out and encrypted with
    /// the public map. The four conditions (first octet not 0x00, second
    /// not 0x02, no 0x00 after `PS`, `PS` shorter than eight octets) are
    /// each the same `None` on the unblinded and on the blinded path. A
    /// `PS` of exactly eight octets decrypts, and so does a message that
    /// itself holds zero octets.
    #[test]
    fn pkcs1v15_decrypt_rejects_each_step_3_condition_with_the_same_none() {
        let (public, private) = full_width_key();
        let k = 48;
        let mut drbg = CtrDrbgAes256::new(&[0x35; 48]);
        let mut decrypt = |block: &[u8]| -> Option<Vec<u8>> {
            assert_eq!(block.len(), k);
            assert!(os2ip(block) < *public.modulus());
            let ciphertext = public_map(&public, block);
            assert_eq!(private_map(&private, &ciphertext), block);
            let unblinded = RsaPkcs1v15Encrypt::decrypt(&private, &ciphertext);
            assert_eq!(
                RsaPkcs1v15Encrypt::decrypt_rng(&private, &ciphertext, &mut drbg),
                unblinded
            );
            unblinded
        };
        // first ‖ second ‖ PS ‖ 0x00 ‖ M, with `PS` of 0x77 and `M` of 0xa5
        // filling the block.
        let block = |first: u8, second: u8, ps_len: usize| -> Vec<u8> {
            let mut block = vec![first, second];
            block.resize(2 + ps_len, 0x77);
            block.push(0x00);
            block.resize(k, 0xa5);
            block
        };

        assert_eq!(
            decrypt(&block(0x00, 0x02, 40)).as_deref(),
            Some(&[0xa5; 5][..])
        );
        assert_eq!(
            decrypt(&block(0x00, 0x02, 8)).as_deref(),
            Some(&[0xa5; 37][..])
        );
        assert_eq!(decrypt(&block(0x00, 0x02, 45)).as_deref(), Some(&[][..]));
        // The first 0x00 after `PS`, at index 42, ends it; the one that
        // follows it and the one that closes the block belong to `M`.
        let mut zeros_in_message = block(0x00, 0x02, 40);
        zeros_in_message[43] = 0x00;
        zeros_in_message[47] = 0x00;
        assert_eq!(
            decrypt(&zeros_in_message).as_deref(),
            Some(&[0x00, 0xa5, 0xa5, 0xa5, 0x00][..])
        );

        for first in [0x01, 0x02, 0x80, 0xff] {
            assert_eq!(decrypt(&block(first, 0x02, 40)), None, "first {first:#04x}");
        }
        for second in [0x00, 0x01, 0x03, 0x82, 0xff] {
            assert_eq!(
                decrypt(&block(0x00, second, 40)),
                None,
                "second {second:#04x}"
            );
        }
        let mut no_separator = vec![0x00, 0x02];
        no_separator.resize(k, 0x77);
        assert_eq!(decrypt(&no_separator), None);
        for ps_len in 0..8 {
            assert_eq!(
                decrypt(&block(0x00, 0x02, ps_len)),
                None,
                "PS of {ps_len} octets"
            );
        }
        // A 0x00 among the first eight octets of `PS` ends it there, though
        // another follows at an index a valid block could have it.
        let mut early_separator = block(0x00, 0x02, 40);
        early_separator[5] = 0x00;
        assert_eq!(decrypt(&early_separator), None);
    }

    /// RFC 8017 §7.2.2 steps 1 and 2b: a ciphertext that is not `k` octets
    /// and a representative `c ≥ n` are decryption errors. Under the 369-bit
    /// key a ciphertext opens with a zero octet, so the strings one octet
    /// shorter and longer encode the same integer, and `c + n`, congruent
    /// to a valid ciphertext, still fits in `k = 47` octets.
    #[test]
    fn pkcs1v15_decrypt_rejects_a_ciphertext_of_the_wrong_length_or_out_of_range() {
        let (public, private) = large_reference_key();
        let k = 47;
        let mut drbg = CtrDrbgAes256::new(&[0x36; 48]);
        let ciphertext =
            RsaPkcs1v15Encrypt::encrypt(&public, b"hello", &[0x77; 39]).expect("mLen ≤ k − 11");
        assert_eq!(ciphertext[0], 0x00);
        assert_eq!(
            RsaPkcs1v15Encrypt::decrypt(&private, &ciphertext).as_deref(),
            Some(&b"hello"[..])
        );

        let longer = [&[0x00][..], &ciphertext].concat();
        let shifted = i2osp(&os2ip(&ciphertext).add(public.modulus()), k).expect("c + n < 256^k");
        assert_eq!(
            private.decrypt_raw(&os2ip(&shifted)),
            private.decrypt_raw(&os2ip(&ciphertext))
        );
        let n_bytes = public.modulus().to_be_bytes_padded(k);
        let refused: [(&str, &[u8]); 6] = [
            ("k − 1 octets", &ciphertext[1..]),
            ("k + 1 octets", &longer),
            ("empty", &[]),
            ("c + n", &shifted),
            ("n", &n_bytes),
            ("all ones", &[0xff; 47]),
        ];
        for (what, bad) in refused {
            assert!(
                RsaPkcs1v15Encrypt::decrypt(&private, bad).is_none(),
                "{what}"
            );
            assert!(
                RsaPkcs1v15Encrypt::decrypt_rng(&private, bad, &mut drbg).is_none(),
                "{what}, blinded"
            );
        }
    }

    /// RFC 8017 §7.2.1 step 1 and §7.2.2 step 1 at the smallest modulus. An
    /// 88-bit key has `k = 11`: the empty message is the only one that fits,
    /// with a `PS` of eight. An 80-bit key (`k = 10`) and a 64-bit key
    /// (`k = 8`) have `k < 11`: no message is short enough to encrypt, and
    /// decryption returns `None` without reading a block that is too short
    /// to hold the eight octets of `PS` the decoder examines. The result
    /// alone does not tell step 1 from step 3, since a block of fewer than
    /// eleven octets has a `PS` of at most seven.
    #[test]
    fn pkcs1v15_modulus_of_eleven_octets_is_the_smallest_that_encrypts() {
        let mut drbg = CtrDrbgAes256::new(&[0x38; 48]);
        let (public, private) = Rsa::generate(&mut drbg, 88).expect("88-bit RSA key");
        assert_eq!(public.modulus().bits(), 88);
        let ciphertext =
            RsaPkcs1v15Encrypt::encrypt(&public, b"", &[0x77; 8]).expect("mLen = k − 11");
        assert_eq!(ciphertext.len(), 11);
        assert_eq!(
            RsaPkcs1v15Encrypt::decrypt(&private, &ciphertext).as_deref(),
            Some(&b""[..])
        );
        assert!(RsaPkcs1v15Encrypt::encrypt(&public, b"a", &[0x77; 7]).is_none());

        for bits in [80, 64] {
            let (public, private) = Rsa::generate(&mut drbg, bits).expect("RSA key");
            assert_eq!(public.modulus().bits(), bits);
            let k = bits / 8;
            assert!(RsaPkcs1v15Encrypt::encrypt(&public, b"", &vec![0x77; k - 3]).is_none());
            assert!(RsaPkcs1v15Encrypt::encrypt_rng(&public, b"", &mut drbg).is_none());
            let mut block = vec![0x00, 0x02];
            block.resize(k - 1, 0x77);
            block.push(0x00);
            let ciphertext = public_map(&public, &block);
            assert_eq!(private_map(&private, &ciphertext), block);
            assert!(RsaPkcs1v15Encrypt::decrypt(&private, &ciphertext).is_none());
            assert!(RsaPkcs1v15Encrypt::decrypt_rng(&private, &ciphertext, &mut drbg).is_none());
        }
    }

    /// The installed `openssl` as the oracle for RSAES-PKCS1-v1_5, under the
    /// 1024-bit and the 2048-bit key, for messages of one octet, of forty,
    /// and of `k − 11`: this crate decrypts what
    /// `openssl pkeyutl -encrypt -pkeyopt rsa_padding_mode:pkcs1` wrote, on
    /// the unblinded and on the blinded path, and
    /// `openssl pkeyutl -decrypt` recovers the message from a ciphertext
    /// made here. The tool is established first, without a key: the loud
    /// skip when no `openssl` is installed comes from that call's `or_skip`,
    /// and a refusal after it, of our key files or of our ciphertext, fails
    /// the test.
    #[test]
    fn pkcs1v15_encryption_interoperates_with_openssl_pkeyutl() {
        const TEST: &str = "pkcs1v15_encryption_interoperates_with_openssl_pkeyutl";
        const PADDING_MODE: &str = "rsa_padding_mode:pkcs1";
        let mut drbg = CtrDrbgAes256::new(&[0x37; 48]);
        if openssl(&["version"], b"").or_skip(TEST).is_none() {
            return;
        }
        for (bits, (public, private)) in [(1024, key_1024()), (2048, nist_acvp_2048_key())] {
            let k = bits / 8;
            // `pkeyutl -inkey` takes the key as a file. The private key goes
            // to a file only its owner can read.
            let key_file = ScratchFile::new(
                TEST,
                &format!("{bits}-key.pem"),
                private.to_pkcs8_pem().as_bytes(),
            );
            let pub_file = ScratchFile::new(
                TEST,
                &format!("{bits}-pub.pem"),
                public.to_spki_pem().as_bytes(),
            );
            for len in [1, 40, k - 11] {
                let message: Vec<u8> = (0..len).map(|i| i as u8).collect();
                let theirs = openssl(
                    &[
                        "pkeyutl",
                        "-encrypt",
                        "-pubin",
                        "-inkey",
                        pub_file.arg(),
                        "-pkeyopt",
                        PADDING_MODE,
                    ],
                    &message,
                )
                .or_skip(TEST)
                .expect("pkeyutl -encrypt reads our public key");
                assert_eq!(
                    RsaPkcs1v15Encrypt::decrypt(&private, &theirs).as_deref(),
                    Some(&message[..]),
                    "{bits}-bit key, {len} octets"
                );
                assert_eq!(
                    RsaPkcs1v15Encrypt::decrypt_rng(&private, &theirs, &mut drbg).as_deref(),
                    Some(&message[..]),
                    "{bits}-bit key, {len} octets, blinded"
                );

                let ours = RsaPkcs1v15Encrypt::encrypt_rng(&public, &message, &mut drbg)
                    .expect("mLen ≤ k − 11");
                let opened = openssl(
                    &[
                        "pkeyutl",
                        "-decrypt",
                        "-inkey",
                        key_file.arg(),
                        "-pkeyopt",
                        PADDING_MODE,
                    ],
                    &ours,
                )
                .or_skip(TEST)
                .expect("pkeyutl -decrypt reads our private key and ciphertext");
                assert_eq!(opened, message, "{bits}-bit key, {len} octets");
            }
        }
    }
}
