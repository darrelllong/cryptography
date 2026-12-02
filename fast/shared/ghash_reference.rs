//! Portable GHASH arithmetic: the two reference multipliers the hardware
//! kernels are checked against, and the reduction the kernels finish with.
//! Both architecture crates compile this file.

/// The SP 800-38D field polynomial x^128 + x^7 + x^2 + x + 1 with its top
/// term dropped. GHASH's reflected bit order puts x^7 + x^2 + x + 1 in the
/// most significant byte, as 0xe1.
const R: u128 = 0xe100_0000_0000_0000_0000_0000_0000_0000;

/// The product in GF(2^128) by SP 800-38D Algorithm 1, bit by bit, with a
/// mask in place of each of the algorithm's two tests.
#[inline]
pub fn mul_ct(x: u128, y: u128) -> u128 {
    let mut z = 0u128;
    let mut v = y;
    for i in 0..128 {
        // Branch-free conditional xor via all-ones/all-zero mask.
        let bit = (x >> (127 - i)) & 1;
        let bit_mask = 0u128.wrapping_sub(bit);
        z ^= v & bit_mask;

        let lsb = v & 1;
        let lsb_mask = 0u128.wrapping_sub(lsb);
        v = (v >> 1) ^ (R & lsb_mask);
    }
    z
}

/// The same product with the algorithm's two tests as branches.
pub fn mul_vt(x: u128, y: u128) -> u128 {
    let mut z = 0u128;
    let mut v = y;
    for i in 0..128 {
        if ((x >> (127 - i)) & 1) != 0 {
            z ^= v;
        }
        if (v & 1) == 0 {
            v >>= 1;
        } else {
            v = (v >> 1) ^ R;
        }
    }
    z
}

/// Reduce the 256-bit carry-less product `hi * x^128 + lo` modulo the field
/// polynomial, in the natural (unreflected) bit order.
#[inline]
pub fn reduce_mod_gcm(hi: u128, lo: u128) -> u128 {
    // Any high term x^(128+k) is congruent to x^(k+7) + x^(k+2) + x^(k+1) + x^k.
    // Folding `hi` into `lo` with shifts {0,1,2,7} applies that relation to all
    // upper terms at once; the small second fold handles overflow from bit 127.
    let x = hi;
    let mut z = lo ^ x ^ (x << 1) ^ (x << 2) ^ (x << 7);
    let x_hi = (x >> 127) ^ (x >> 126) ^ (x >> 121);
    z ^= x_hi ^ (x_hi << 1) ^ (x_hi << 2) ^ (x_hi << 7);
    z
}
