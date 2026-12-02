//! HKDF (RFC 5869) over the crate's digest/HMAC traits.
//!
//! This module exposes the two standard stages:
//! - extract: `PRK = HMAC(salt, IKM)`
//! - expand: `OKM = T(1) || T(2) || ...`
//!
//! The implementation is generic over any fixed-output digest `H` that
//! implements [`crate::hash::Digest`].

use core::marker::PhantomData;

use super::hmac::Hmac;
use super::Digest;

/// RFC 5869 §2.3 counts the expansion blocks in one octet starting at 1, so
/// the output is at most 255 hash lengths.
const MAX_EXPAND_BLOCKS: usize = 255;

/// HKDF key schedule state holding one pseudorandom key (PRK).
pub struct Hkdf<H: Digest> {
    prk: Vec<u8>,
    marker: PhantomData<H>,
}

impl<H: Digest> Hkdf<H> {
    /// Extract one pseudorandom key from input keying material.
    ///
    /// If `salt` is `None`, RFC 5869 uses a digest-length all-zero salt.
    #[must_use]
    pub fn extract(salt: Option<&[u8]>, ikm: &[u8]) -> Self {
        let zero_salt;
        let salt = match salt {
            Some(salt) => salt,
            None => {
                zero_salt = vec![0u8; H::OUTPUT_LEN];
                &zero_salt
            }
        };
        let prk = Hmac::<H>::compute(salt, ikm);
        Self {
            prk,
            marker: PhantomData,
        }
    }

    /// Build an HKDF state from a previously extracted PRK.
    ///
    /// RFC 5869 defines PRK as one digest-width string.
    #[must_use]
    pub fn from_prk(prk: &[u8]) -> Option<Self> {
        if prk.len() != H::OUTPUT_LEN {
            return None;
        }
        Some(Self {
            prk: prk.to_vec(),
            marker: PhantomData,
        })
    }

    /// Return the extracted pseudorandom key.
    #[must_use]
    pub fn prk(&self) -> &[u8] {
        &self.prk
    }

    /// Expand into `out` with caller-supplied context `info`.
    ///
    /// Returns `false` if `out` exceeds `255 * H::OUTPUT_LEN`, as required by
    /// RFC 5869.
    #[must_use]
    pub fn expand(&self, info: &[u8], out: &mut [u8]) -> bool {
        let max = MAX_EXPAND_BLOCKS
            .checked_mul(H::OUTPUT_LEN)
            .expect("digest output length should keep HKDF max bounded");
        if out.len() > max {
            return false;
        }

        // Derive the keyed HMAC state (ipad/opad absorbed) once, then clone it
        // per block. This avoids re-running the two-block key schedule and its
        // allocations for every T(i). T(i) streams into one reused buffer.
        let base = Hmac::<H>::new(&self.prk);
        let mut t = vec![0u8; H::OUTPUT_LEN];
        let mut generated = 0usize;
        let mut counter = 1u8;

        while generated < out.len() {
            let mut mac = base.clone();
            if counter > 1 {
                mac.update(&t);
            }
            mac.update(info);
            mac.update(&[counter]);
            mac.finalize_into(&mut t);

            let take = core::cmp::min(out.len() - generated, t.len());
            out[generated..generated + take].copy_from_slice(&t[..take]);
            generated += take;
            counter = counter.wrapping_add(1);
        }

        crate::ct::zeroize_slice(t.as_mut_slice());
        true
    }

    /// Convenience one-shot HKDF (extract + expand).
    #[must_use]
    pub fn derive(salt: Option<&[u8]>, ikm: &[u8], info: &[u8], len: usize) -> Option<Vec<u8>> {
        let hkdf = Self::extract(salt, ikm);
        let mut out = vec![0u8; len];
        if !hkdf.expand(info, &mut out) {
            return None;
        }
        Some(out)
    }
}

impl<H: Digest> Drop for Hkdf<H> {
    fn drop(&mut self) {
        crate::ct::zeroize_slice(self.prk.as_mut_slice());
    }
}

#[cfg(test)]
mod tests {
    use super::Hkdf;
    use crate::test_utils::{decode_hex, encode_hex};
    use crate::{Sha1, Sha256};

    #[test]
    fn rfc5869_case_1_sha256() {
        let ikm = vec![0x0b; 22];
        let salt = decode_hex("000102030405060708090a0b0c");
        let info = decode_hex("f0f1f2f3f4f5f6f7f8f9");

        let hkdf = Hkdf::<Sha256>::extract(Some(&salt), &ikm);
        assert_eq!(
            encode_hex(hkdf.prk()),
            concat!(
                "077709362c2e32df0ddc3f0dc47bba63",
                "90b6c73bb50f9c3122ec844ad7c2b3e5"
            )
        );

        let mut okm = vec![0u8; 42];
        assert!(hkdf.expand(&info, &mut okm));
        assert_eq!(
            encode_hex(&okm),
            concat!(
                "3cb25f25faacd57a90434f64d0362f2a",
                "2d2d0a90cf1a5a4c5db02d56ecc4c5bf",
                "34007208d5b887185865"
            )
        );
    }

    #[test]
    fn rfc5869_case_2_sha256_long_inputs() {
        let ikm = decode_hex(
            "000102030405060708090a0b0c0d0e0f\
             101112131415161718191a1b1c1d1e1f\
             202122232425262728292a2b2c2d2e2f\
             303132333435363738393a3b3c3d3e3f\
             404142434445464748494a4b4c4d4e4f",
        );
        let salt = decode_hex(
            "606162636465666768696a6b6c6d6e6f\
             707172737475767778797a7b7c7d7e7f\
             808182838485868788898a8b8c8d8e8f\
             909192939495969798999a9b9c9d9e9f\
             a0a1a2a3a4a5a6a7a8a9aaabacadaeaf",
        );
        let info = decode_hex(
            "b0b1b2b3b4b5b6b7b8b9babbbcbdbebf\
             c0c1c2c3c4c5c6c7c8c9cacbcccdcecf\
             d0d1d2d3d4d5d6d7d8d9dadbdcdddedf\
             e0e1e2e3e4e5e6e7e8e9eaebecedeeef\
             f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
        );

        let hkdf = Hkdf::<Sha256>::extract(Some(&salt), &ikm);
        assert_eq!(
            encode_hex(hkdf.prk()),
            concat!(
                "06a6b88c5853361a06104c9ceb35b45c",
                "ef760014904671014a193f40c15fc244"
            )
        );

        let mut okm = vec![0u8; 82];
        assert!(hkdf.expand(&info, &mut okm));
        assert_eq!(
            encode_hex(&okm),
            concat!(
                "b11e398dc80327a1c8e7f78c596a4934",
                "4f012eda2d4efad8a050cc4c19afa97c",
                "59045a99cac7827271cb41c65e590e09",
                "da3275600c2f09b8367793a9aca3db71",
                "cc30c58179ec3e87c14c01d5c1f3434f",
                "1d87"
            )
        );
    }

    #[test]
    fn rfc5869_case_3_sha256_zero_salt() {
        let ikm = vec![0x0b; 22];
        let info = [];
        let mut okm = vec![0u8; 42];
        let hkdf = Hkdf::<Sha256>::extract(None, &ikm);
        assert!(hkdf.expand(&info, &mut okm));
        assert_eq!(
            encode_hex(&okm),
            concat!(
                "8da4e775a563c18f715f802a063c5a31",
                "b8a11f5c5ee1879ec3454e5f3c738d2d",
                "9d201395faa4b61a96c8"
            )
        );
    }

    #[test]
    fn rfc5869_case_4_sha1() {
        let ikm = decode_hex("0b0b0b0b0b0b0b0b0b0b0b");
        let salt = decode_hex("000102030405060708090a0b0c");
        let info = decode_hex("f0f1f2f3f4f5f6f7f8f9");

        let hkdf = Hkdf::<Sha1>::extract(Some(&salt), &ikm);
        assert_eq!(
            encode_hex(hkdf.prk()),
            "9b6c18c432a7bf8f0e71c8eb88f4b30baa2ba243"
        );

        let mut okm = vec![0u8; 42];
        assert!(hkdf.expand(&info, &mut okm));
        assert_eq!(
            encode_hex(&okm),
            concat!(
                "085a01ea1b10f36933068b56efa5ad81",
                "a4f14b822f5b091568a9cdd4f155fda2",
                "c22e422478d305f3f896"
            )
        );
    }

    #[test]
    fn rfc5869_case_5_sha1_long_inputs() {
        let ikm = decode_hex(
            "000102030405060708090a0b0c0d0e0f\
             101112131415161718191a1b1c1d1e1f\
             202122232425262728292a2b2c2d2e2f\
             303132333435363738393a3b3c3d3e3f\
             404142434445464748494a4b4c4d4e4f",
        );
        let salt = decode_hex(
            "606162636465666768696a6b6c6d6e6f\
             707172737475767778797a7b7c7d7e7f\
             808182838485868788898a8b8c8d8e8f\
             909192939495969798999a9b9c9d9e9f\
             a0a1a2a3a4a5a6a7a8a9aaabacadaeaf",
        );
        let info = decode_hex(
            "b0b1b2b3b4b5b6b7b8b9babbbcbdbebf\
             c0c1c2c3c4c5c6c7c8c9cacbcccdcecf\
             d0d1d2d3d4d5d6d7d8d9dadbdcdddedf\
             e0e1e2e3e4e5e6e7e8e9eaebecedeeef\
             f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff",
        );

        let hkdf = Hkdf::<Sha1>::extract(Some(&salt), &ikm);
        assert_eq!(
            encode_hex(hkdf.prk()),
            "8adae09a2a307059478d309b26c4115a224cfaf6"
        );

        let mut okm = vec![0u8; 82];
        assert!(hkdf.expand(&info, &mut okm));
        assert_eq!(
            encode_hex(&okm),
            concat!(
                "0bd770a74d1160f7c9f12cd5912a06eb",
                "ff6adcae899d92191fe4305673ba2ffe",
                "8fa3f1a4e5ad79f3f334b3b202b2173c",
                "486ea37ce3d397ed034c7f9dfeb15c5e",
                "927336d0441f4c4300e2cff0d0900b52",
                "d3b4"
            )
        );
    }

    #[test]
    fn rfc5869_case_6_sha1_zero_salt_info() {
        let ikm = vec![0x0b; 22];
        let info = [];

        let hkdf = Hkdf::<Sha1>::extract(Some(&[]), &ikm);
        assert_eq!(
            encode_hex(hkdf.prk()),
            "da8c8a73c7fa77288ec6f5e7c297786aa0d32d01"
        );

        let mut okm = vec![0u8; 42];
        assert!(hkdf.expand(&info, &mut okm));
        assert_eq!(
            encode_hex(&okm),
            concat!(
                "0ac1af7002b3d761d1e55298da9d0506",
                "b9ae52057220a306e07b6b87e8df21d0",
                "ea00033de03984d34918"
            )
        );
    }

    #[test]
    fn rfc5869_case_7_sha1_no_salt() {
        let ikm = vec![0x0c; 22];
        let info = [];

        let hkdf = Hkdf::<Sha1>::extract(None, &ikm);
        assert_eq!(
            encode_hex(hkdf.prk()),
            "2adccada18779e7c2077ad2eb19d3f3e731385dd"
        );

        let mut okm = vec![0u8; 42];
        assert!(hkdf.expand(&info, &mut okm));
        assert_eq!(
            encode_hex(&okm),
            concat!(
                "2c91117204d745f3500d636a62f64f0a",
                "b3bae548aa53d423b0d1f27ebba6f5e5",
                "673a081d70cce7acfc48"
            )
        );
    }

    /// RFC 5869 §2.3: L ≤ 255·HashLen. One byte over is refused, for both
    /// digest widths.
    #[test]
    fn expand_rejects_overlong_output() {
        let hkdf = Hkdf::<Sha256>::extract(Some(&[0x01, 0x02]), b"ikm");
        let mut out = vec![0u8; 255 * 32 + 1];
        assert!(!hkdf.expand(b"info", &mut out));
        let hkdf = Hkdf::<Sha1>::extract(Some(&[0x01, 0x02]), b"ikm");
        let mut out = vec![0u8; 255 * 20 + 1];
        assert!(!hkdf.expand(b"info", &mut out));
    }

    /// RFC 5869 §2.3 at the bound, L = 255·HashLen, with Test Case 1's
    /// inputs: the expansion succeeds, its first 42 bytes are Test Case 1's
    /// OKM (T(1) and T(2) do not depend on L), and every byte through T(255)
    /// matches `openssl kdf ... HKDF` (loud skip without an OpenSSL 3 tool).
    #[test]
    fn expand_at_the_maximum_length() {
        let ikm = vec![0x0b; 22];
        let salt = decode_hex("000102030405060708090a0b0c");
        let info = decode_hex("f0f1f2f3f4f5f6f7f8f9");
        let hkdf = Hkdf::<Sha256>::extract(Some(&salt), &ikm);
        let mut okm = vec![0u8; 255 * 32];
        assert!(hkdf.expand(&info, &mut okm));
        assert_eq!(
            encode_hex(&okm[..42]),
            concat!(
                "3cb25f25faacd57a90434f64d0362f2a",
                "2d2d0a90cf1a5a4c5db02d56ecc4c5bf",
                "34007208d5b887185865"
            )
        );
        assert_eq!(
            Hkdf::<Sha256>::derive(Some(&salt), &ikm, &info, 255 * 32).as_deref(),
            Some(okm.as_slice())
        );

        let Some(expected) = crate::test_utils::openssl(
            &[
                "kdf",
                "-keylen",
                "8160",
                "-kdfopt",
                "digest:SHA256",
                "-kdfopt",
                &format!("hexkey:{}", encode_hex(&ikm)),
                "-kdfopt",
                &format!("hexsalt:{}", encode_hex(&salt)),
                "-kdfopt",
                &format!("hexinfo:{}", encode_hex(&info)),
                "-binary",
                "HKDF",
            ],
            &[],
        )
        .or_skip("expand_at_the_maximum_length") else {
            return;
        };
        assert_eq!(okm, expected);
    }

    /// L = 0 is a valid length: `expand` succeeds and writes nothing, and
    /// `derive` returns an empty key.
    #[test]
    fn expand_zero_length_output() {
        let hkdf = Hkdf::<Sha256>::extract(Some(b"salt"), b"ikm");
        let mut out = [];
        assert!(hkdf.expand(b"info", &mut out));
        assert_eq!(
            Hkdf::<Sha256>::derive(Some(b"salt"), b"ikm", b"info", 0),
            Some(Vec::new())
        );
    }

    /// `from_prk` accepts exactly a HashLen-byte PRK (RFC 5869 §2.2 and
    /// §2.3) and rejects every other length; an accepted PRK expands exactly
    /// as the `extract` that produced it does.
    #[test]
    fn from_prk_accepts_only_a_digest_width_prk() {
        for wrong in [0usize, 1, 31, 33, 64] {
            assert!(
                Hkdf::<Sha256>::from_prk(&vec![0x5a; wrong]).is_none(),
                "{wrong}-byte PRK"
            );
        }
        assert!(Hkdf::<Sha1>::from_prk(&[0x5a; 32]).is_none());
        assert!(Hkdf::<Sha1>::from_prk(&[0x5a; 20]).is_some());

        let ikm = vec![0x0b; 22];
        let salt = decode_hex("000102030405060708090a0b0c");
        let info = decode_hex("f0f1f2f3f4f5f6f7f8f9");
        let extracted = Hkdf::<Sha256>::extract(Some(&salt), &ikm);
        let imported = Hkdf::<Sha256>::from_prk(extracted.prk()).expect("a 32-byte PRK");
        assert_eq!(imported.prk(), extracted.prk());
        let mut from_extracted = vec![0u8; 42];
        let mut from_imported = vec![0u8; 42];
        assert!(extracted.expand(&info, &mut from_extracted));
        assert!(imported.expand(&info, &mut from_imported));
        assert_eq!(from_imported, from_extracted);
        assert_eq!(
            encode_hex(&from_imported),
            concat!(
                "3cb25f25faacd57a90434f64d0362f2a",
                "2d2d0a90cf1a5a4c5db02d56ecc4c5bf",
                "34007208d5b887185865"
            )
        );
    }

    #[test]
    fn derive_matches_extract_expand() {
        let salt = b"salt";
        let ikm = b"ikm";
        let info = b"context";
        let direct = Hkdf::<Sha256>::derive(Some(salt), ikm, info, 48).expect("derive");

        let hkdf = Hkdf::<Sha256>::extract(Some(salt), ikm);
        let mut manual = vec![0u8; 48];
        assert!(hkdf.expand(info, &mut manual));
        assert_eq!(direct, manual);
    }
}
