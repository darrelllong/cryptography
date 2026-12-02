//! A DER encoder for the one structure the tests build by hand:
//! `SEQUENCE { r INTEGER, s INTEGER }`, the signature value of DSA
//! (`Dss-Sig-Value`, RFC 3279 §2.2.2) and of ECDSA (`ECDSA-Sig-Value`,
//! §2.2.3). A signature type is built only by its `from_der`, so this is how
//! a published `(r, s)` reaches a verifier, and it reaches it through the
//! same decoder a wire signature would. The encoder is written here, apart
//! from the crate's own, so the two are not checked against themselves.

use cryptography::vt::BigUint;

/// Tag of a universal, primitive INTEGER (X.690 §8.3).
const TAG_INTEGER: u8 = 0x02;
/// Tag of a universal, constructed SEQUENCE (X.690 §8.9).
const TAG_SEQUENCE: u8 = 0x30;
/// The largest length the short form holds; above it the first length octet
/// is `0x80 | n` and `n` big-endian length octets follow (X.690 §8.1.3).
const SHORT_FORM_MAX: usize = 0x7f;

fn push_length(out: &mut Vec<u8>, len: usize) {
    if len <= SHORT_FORM_MAX {
        out.push(u8::try_from(len).expect("short-form length"));
    } else {
        let bytes: Vec<u8> = len
            .to_be_bytes()
            .into_iter()
            .skip_while(|&b| b == 0)
            .collect();
        out.push(0x80 | u8::try_from(bytes.len()).expect("length of length"));
        out.extend_from_slice(&bytes);
    }
}

/// A non-negative INTEGER: the minimal big-endian magnitude, with a leading
/// zero octet when its top bit would otherwise read as a sign (X.690 §8.3).
fn integer(value: &BigUint) -> Vec<u8> {
    let mut content = value.to_be_bytes();
    if content.first().is_none_or(|&b| b & 0x80 != 0) {
        content.insert(0, 0);
    }
    let mut out = vec![TAG_INTEGER];
    push_length(&mut out, content.len());
    out.extend_from_slice(&content);
    out
}

/// `SEQUENCE { r INTEGER, s INTEGER }`.
pub(crate) fn signature(r: &BigUint, s: &BigUint) -> Vec<u8> {
    let mut body = integer(r);
    body.extend_from_slice(&integer(s));
    let mut out = vec![TAG_SEQUENCE];
    push_length(&mut out, body.len());
    out.extend_from_slice(&body);
    out
}
