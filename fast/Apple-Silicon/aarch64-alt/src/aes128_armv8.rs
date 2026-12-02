//! AES-128 backend for Apple Silicon (`aarch64` + FEAT_AES).
//!
//! Exposes single-block encrypt/decrypt using AESE/AESMC and caches both
//! forward and inverse round keys so the hot path is straight-line code.
//! Semantics are kept bit-identical with the baseline `cryptography::Aes128`.
//! Unlike the x86 backend, this module does not expose a separate
//! `encrypt_buffer` API: ARM AESE/AESMC already processes one block per round
//! without a comparable round-key preload win for batch calls.

#[cfg(target_arch = "aarch64")]
use core::arch::aarch64::{
    uint8x16_t, vaesdq_u8, vaeseq_u8, vaesimcq_u8, vaesmcq_u8, veorq_u8, vld1q_u8, vst1q_u8,
};

use crate::aes_key_schedule::expand_key_128;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Aes128Armv8Error {
    MissingAesFeature,
}

pub struct Aes128Armv8 {
    // Keep both forward and inverse schedules so encrypt/decrypt stay branch-free.
    round_keys: [[u8; 16]; 11],
    inv_round_keys: [[u8; 16]; 11],
}

impl Drop for Aes128Armv8 {
    fn drop(&mut self) {
        // Zeroize both schedules so key material does not linger after drop.
        for b in self.round_keys.iter_mut().flatten()
            .chain(self.inv_round_keys.iter_mut().flatten())
        {
            unsafe { std::ptr::write_volatile(b, 0u8) };
        }
        std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
    }
}

impl Aes128Armv8 {
    #[must_use]
    pub fn is_supported() -> bool {
        #[cfg(target_arch = "aarch64")]
        {
            return std::arch::is_aarch64_feature_detected!("aes");
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            false
        }
    }

    pub fn new(key: &[u8; 16]) -> Result<Self, Aes128Armv8Error> {
        if !Self::is_supported() {
            return Err(Aes128Armv8Error::MissingAesFeature);
        }
        let round_keys = expand_key_128(key);
        // Precompute inverse round keys once to avoid per-block AESIMC overhead.
        #[cfg(target_arch = "aarch64")]
        let inv_round_keys = unsafe { build_inverse_round_keys(&round_keys) };
        #[cfg(not(target_arch = "aarch64"))]
        let inv_round_keys = round_keys;
        Ok(Self {
            round_keys,
            inv_round_keys,
        })
    }

    pub fn encrypt_block(&self, block: &mut [u8; 16]) -> Result<(), Aes128Armv8Error> {
        if !Self::is_supported() {
            return Err(Aes128Armv8Error::MissingAesFeature);
        }
        // Feature check stays at API boundary; the inner kernel is straight-line.
        #[cfg(target_arch = "aarch64")]
        unsafe {
            encrypt_block_hw(block, &self.round_keys);
        }
        Ok(())
    }

    pub fn decrypt_block(&self, block: &mut [u8; 16]) -> Result<(), Aes128Armv8Error> {
        if !Self::is_supported() {
            return Err(Aes128Armv8Error::MissingAesFeature);
        }
        // Same policy as encrypt_block: no dynamic branching in the hot loop.
        #[cfg(target_arch = "aarch64")]
        unsafe {
            decrypt_block_hw(block, &self.inv_round_keys);
        }
        Ok(())
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "aes")]
unsafe fn build_inverse_round_keys(forward: &[[u8; 16]; 11]) -> [[u8; 16]; 11] {
    // AESD expects decryption subkeys transformed by AESIMC.
    let mut inv = [[0u8; 16]; 11];
    inv[0] = forward[10];
    inv[10] = forward[0];
    for i in 1..10 {
        let f = vld1q_u8(forward[10 - i].as_ptr());
        let mixed = vaesimcq_u8(f);
        vst1q_u8(inv[i].as_mut_ptr(), mixed);
    }
    inv
}

#[cfg(target_arch = "aarch64")]
#[inline]
unsafe fn load(ptr: *const u8) -> uint8x16_t {
    vld1q_u8(ptr)
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "aes")]
unsafe fn encrypt_block_hw(block: &mut [u8; 16], round_keys: &[[u8; 16]; 11]) {
    // ARM maps one AES round to AESE + AESMC. Final round omits MixColumns.
    let mut state = load(block.as_ptr());
    for rk in round_keys.iter().take(9) {
        let k = load(rk.as_ptr());
        state = vaeseq_u8(state, k);
        state = vaesmcq_u8(state);
    }
    state = vaeseq_u8(state, load(round_keys[9].as_ptr()));
    state = veorq_u8(state, load(round_keys[10].as_ptr()));
    vst1q_u8(block.as_mut_ptr(), state);
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "aes")]
unsafe fn decrypt_block_hw(block: &mut [u8; 16], inv_round_keys: &[[u8; 16]; 11]) {
    // Decryption mirrors encryption with AESD + AESIMC.
    let mut state = load(block.as_ptr());
    for rk in inv_round_keys.iter().take(9) {
        let k = load(rk.as_ptr());
        state = vaesdq_u8(state, k);
        state = vaesimcq_u8(state);
    }
    state = vaesdq_u8(state, load(inv_round_keys[9].as_ptr()));
    state = veorq_u8(state, load(inv_round_keys[10].as_ptr()));
    vst1q_u8(block.as_mut_ptr(), state);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_inputs::fill_bytes;
    use cryptography::{Aes128, BlockCipher};

    #[test]
    fn nist_aes128_encrypt_kat() {
        if !Aes128Armv8::is_supported() {
            return;
        }

        let key = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D,
            0x0E, 0x0F,
        ];
        let mut block = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD,
            0xEE, 0xFF,
        ];
        let expected = [
            0x69, 0xC4, 0xE0, 0xD8, 0x6A, 0x7B, 0x04, 0x30, 0xD8, 0xCD, 0xB7, 0x80, 0x70, 0xB4,
            0xC5, 0x5A,
        ];

        let aes = Aes128Armv8::new(&key).expect("ARM AES support required");
        aes.encrypt_block(&mut block).expect("encrypt");
        assert_eq!(block, expected);

        aes.decrypt_block(&mut block).expect("decrypt");
        assert_eq!(
            block,
            [
                0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD,
                0xEE, 0xFF
            ]
        );
    }

    #[test]
    fn matches_baseline_aes128_for_random_vectors() {
        if !Aes128Armv8::is_supported() {
            return;
        }

        let mut seed = 0x243f_6a88_85a3_08d3u64;
        for _ in 0..2000 {
            let mut key = [0u8; 16];
            let mut block = [0u8; 16];
            fill_bytes(&mut seed, &mut key);
            fill_bytes(&mut seed, &mut block);

            let mut arm_block = block;
            let mut baseline_block = block;

            let arm = Aes128Armv8::new(&key).expect("arm");
            let baseline = Aes128::new(&key);

            arm.encrypt_block(&mut arm_block).expect("enc");
            baseline.encrypt(&mut baseline_block);
            assert_eq!(arm_block, baseline_block, "encrypt mismatch");

            arm.decrypt_block(&mut arm_block).expect("dec");
            baseline.decrypt(&mut baseline_block);
            assert_eq!(arm_block, baseline_block, "decrypt mismatch");
            assert_eq!(arm_block, block, "round-trip mismatch");
        }
    }
}
