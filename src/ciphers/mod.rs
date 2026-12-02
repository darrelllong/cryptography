//! Block and stream ciphers.
//!
//! The crate keeps primitive implementations grouped here and layers higher
//! level composition (`modes`, `hash`, `cprng`) on top. This separation keeps
//! the cipher modules focused on the algorithm cores and their direct key
//! schedules rather than mixing protocol or framing concerns into each file.
//!
//! Ct policy:
//! - new table-based cipher implementations must ship a corresponding `Ct`
//!   variant in the same module.
//! - table-free designs (for example pure ARX/bitwise constructions) may be
//!   exempt, but the exemption must be explicitly recorded in `src/scrub.rs`.

/// Implements [`crate::BlockCipher`] for cipher types whose `encrypt_block`
/// and `decrypt_block` take and return a `[u8; $block_len]`. The trait's
/// in-place methods take a slice, so they check its length and forward.
macro_rules! impl_block_cipher {
    ($block_len:expr; $($cipher:ty),+ $(,)?) => {
        $(
            impl crate::BlockCipher for $cipher {
                const BLOCK_LEN: usize = $block_len;
                fn encrypt(&self, block: &mut [u8]) {
                    let arr: &[u8; $block_len] =
                        (&*block).try_into().expect("wrong block length");
                    block.copy_from_slice(&self.encrypt_block(arr));
                }
                fn decrypt(&self, block: &mut [u8]) {
                    let arr: &[u8; $block_len] =
                        (&*block).try_into().expect("wrong block length");
                    block.copy_from_slice(&self.decrypt_block(arr));
                }
            }
        )+
    };
}
use impl_block_cipher;

mod simon_speck_util;
mod word_stream;

pub mod aes;
pub mod camellia;
pub mod cast128;
pub mod chacha20;
pub mod des;
pub mod grasshopper;
pub mod magma;
pub mod present;
pub mod rabbit;
pub mod salsa20;
pub mod seed;
pub mod serpent;
pub mod simon;
pub mod sm4;
pub mod snow3g;
pub mod speck;
pub mod twofish;
pub mod zuc;
