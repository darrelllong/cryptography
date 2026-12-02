//! Deterministic inputs for the parity tests and the comparison binaries of
//! both architecture crates. Not a cryptographic generator: it only has to
//! give every run the same varied keys, blocks and messages.

/// One step of Marsaglia's xorshift generator with the shift triple
/// (13, 7, 17) ("Xorshift RNGs", Journal of Statistical Software 8(14),
/// 2003). `state` must not be zero.
pub fn xorshift64(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    x
}

/// Fill `out` from successive outputs, eight little-endian bytes at a time.
pub fn fill_bytes(state: &mut u64, out: &mut [u8]) {
    for chunk in out.chunks_mut(8) {
        let bytes = xorshift64(state).to_le_bytes();
        let n = chunk.len();
        chunk.copy_from_slice(&bytes[..n]);
    }
}

/// Two successive outputs as one 128-bit value, the first in the high half.
pub fn next_u128(state: &mut u64) -> u128 {
    let high = u128::from(xorshift64(state));
    (high << 64) | u128::from(xorshift64(state))
}
