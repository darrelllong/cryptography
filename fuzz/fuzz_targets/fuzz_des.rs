//! DES and Triple-DES under fuzzer-chosen keys: the T-table and constant-time
//! implementations accept the same keys, agree block for block, and each
//! round-trips. A key both refuse (bad parity, weak or semi-weak) ends the
//! input; the refusal rules themselves are unit-tested in `ciphers/des.rs`.
//!
//! Layout: `[option][key][8-byte block]` with an 8-, 24- or 16-byte key for
//! single DES, keying option 1 and keying option 2.
#![no_main]

mod common;

use cryptography::{BlockCipher, Des, DesCt, TripleDes, TripleDesCt};
use libfuzzer_sys::fuzz_target;

/// One keying option on `[K-byte key][block]`: the two constructors accept
/// or refuse the key together, and the ciphers they build agree.
fn option<const K: usize, A: BlockCipher, B: BlockCipher, E>(
    name: &str,
    data: &[u8],
    fast: impl FnOnce(&[u8; K]) -> Result<A, E>,
    ct: impl FnOnce(&[u8; K]) -> Result<B, E>,
) {
    let Some((key, block)) = common::key_and_block::<K>(data, A::BLOCK_LEN) else {
        return;
    };
    let (fast, ct) = (fast(&key), ct(&key));
    assert_eq!(
        fast.is_ok(),
        ct.is_ok(),
        "{name}: the implementations disagree on the key"
    );
    if let (Ok(fast), Ok(ct)) = (fast, ct) {
        common::fast_and_ct_agree(name, &fast, &ct, block);
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&selector, rest)) = data.split_first() else {
        return;
    };
    match selector % 3 {
        0 => option("DES", rest, Des::new, DesCt::new),
        1 => option(
            "TDEA option 1",
            rest,
            TripleDes::new_3key,
            TripleDesCt::new_3key,
        ),
        _ => option(
            "TDEA option 2",
            rest,
            TripleDes::new_2key,
            TripleDesCt::new_2key,
        ),
    }
});
