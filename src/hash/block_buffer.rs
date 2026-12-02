//! Block buffering shared by every hash here, and the Merkle-Damgard streaming
//! core shared by MD5, RIPEMD-160, SHA-1 and SHA-2.
//!
//! [`update`] fills a block buffer and hands each full block to the caller's
//! compression; the Keccak sponge absorbs through it too. [`pad`] is the
//! Merkle-Damgard padding those four families have in common: a 1 bit, zeros,
//! and the message length in bits at the end of the last block (RFC 1321 §3.1
//! and §3.2, FIPS 180-4 §5.1).
//!
//! [`merkle_damgard_core`] builds the streaming state on those two: chaining
//! value, block buffer, position and message length, with one definition of
//! absorbing, finishing and wiping. What differs between the algorithms stays
//! with each of them and is named where the core is declared: the word type,
//! the compression function, the width of the length field and the byte
//! order.

pub(super) fn update<const N: usize>(
    block: &mut [u8; N],
    pos: &mut usize,
    mut data: &[u8],
    mut compress: impl FnMut(&[u8; N]),
) {
    while !data.is_empty() {
        let take = (N - *pos).min(data.len());
        block[*pos..*pos + take].copy_from_slice(&data[..take]);
        *pos += take;
        data = &data[take..];
        if *pos == N {
            compress(block);
            *block = [0; N];
            *pos = 0;
        }
    }
}

/// The byte that opens the padding: the single 1 bit appended to the message,
/// followed by seven of the zeros (FIPS 180-4 §5.1; RFC 1321 §3.1).
const PAD_ONE_BIT: u8 = 0x80;

pub(super) fn pad<const N: usize>(
    block: &mut [u8; N],
    pos: &mut usize,
    length: &[u8],
    mut compress: impl FnMut(&[u8; N]),
) {
    let offset = N - length.len();
    block[*pos] = PAD_ONE_BIT;
    *pos += 1;
    if *pos > offset {
        block[*pos..].fill(0);
        compress(block);
        *block = [0; N];
        *pos = 0;
    }
    block[*pos..offset].fill(0);
    block[offset..].copy_from_slice(length);
    compress(block);
}

pub(super) fn zeroize<T: crate::ct::Zeroable, L: crate::ct::Zeroable>(
    state: &mut [T],
    block: &mut [u8],
    pos: &mut usize,
    bit_len: &mut L,
) {
    crate::ct::zeroize_slice(state);
    crate::ct::zeroize_slice(block);
    *pos = 0;
    *bit_len = L::ZERO;
}

/// Define `$Core`, the streaming state of one Merkle-Damgard hash.
///
/// The caller names what its specification fixes: the word type and how many
/// words the chaining value holds, the block size, the integer type of the
/// message-length field (its width is the field's width), the conversion that
/// serializes both the length and the digest words (`to_be_bytes` or
/// `to_le_bytes`), and the compression function, called as
/// `compress(&mut state, &block)`.
///
/// The core wipes itself on drop, so a hasher that holds one need not.
macro_rules! merkle_damgard_core {
    (
        $(#[$attribute:meta])*
        struct $Core:ident {
            word: $Word:ty,
            state_words: $state_words:expr,
            block_bytes: $block_bytes:expr,
            length: $Length:ty,
            to_bytes: $to_bytes:ident,
            compress: $compress:path,
        }
    ) => {
        $(#[$attribute])*
        #[derive(Clone)]
        struct $Core {
            state: [$Word; $state_words],
            block: [u8; $block_bytes],
            pos: usize,
            bit_len: $Length,
        }

        impl $Core {
            /// An empty message whose chaining value starts at `iv`.
            fn new(iv: [$Word; $state_words]) -> Self {
                Self {
                    state: iv,
                    block: [0u8; $block_bytes],
                    pos: 0,
                    bit_len: 0,
                }
            }

            /// Absorb `data`, compressing each block as it fills. The length
            /// is counted modulo the width of its field, as the padding
            /// encodes it.
            fn update(&mut self, data: &[u8]) {
                $crate::hash::block_buffer::update(
                    &mut self.block,
                    &mut self.pos,
                    data,
                    |block| {
                        $compress(&mut self.state, block);
                        self.bit_len = self.bit_len.wrapping_add(8 * $block_bytes as $Length);
                    },
                );
            }

            /// Pad, compress, and return the leading `OUT` bytes of the
            /// serialized chaining value.
            fn finalize<const OUT: usize>(mut self) -> [u8; OUT] {
                let mut out = [0u8; OUT];
                self.finalize_in_place(&mut out);
                // `self` drops here, and `Drop` wipes the final chaining state.
                out
            }

            /// [`finalize`](Self::finalize) into `out`. The state is left
            /// holding the final chaining value; the callers decide whether
            /// it is dropped (`finalize`) or replaced (`finalize_reset`).
            fn finalize_in_place<const OUT: usize>(&mut self, out: &mut [u8; OUT]) {
                self.bit_len = self.bit_len.wrapping_add((self.pos as $Length) * 8);
                $crate::hash::block_buffer::pad(
                    &mut self.block,
                    &mut self.pos,
                    &self.bit_len.$to_bytes(),
                    |block| $compress(&mut self.state, block),
                );

                let mut full = [0u8; $state_words * size_of::<$Word>()];
                for (chunk, word) in full
                    .chunks_exact_mut(size_of::<$Word>())
                    .zip(self.state.iter())
                {
                    chunk.copy_from_slice(&word.$to_bytes());
                }
                out.copy_from_slice(&full[..OUT]);
                // A truncated digest leaves the rest of the chaining value
                // untransmitted, and it stays secret.
                $crate::ct::zeroize_slice(full.as_mut_slice());
            }

            fn zeroize(&mut self) {
                $crate::hash::block_buffer::zeroize(
                    &mut self.state,
                    &mut self.block,
                    &mut self.pos,
                    &mut self.bit_len,
                );
            }
        }

        impl Drop for $Core {
            fn drop(&mut self) {
                // Under HMAC the chaining state and buffered block are key material.
                self.zeroize();
            }
        }
    };
}
pub(super) use merkle_damgard_core;

/// Implement [`Digest`](crate::hash::Digest) and `Default` for `$Hash`, a
/// hasher whose one field `inner` is the [`merkle_damgard_core`] `$Core`
/// started from `$iv`.
///
/// `Digest::new` and `Digest::update` hold the bodies. A hasher's inherent
/// `new` and `update` delegate to them through the trait path, so neither
/// pair can turn into silent recursion if one half is removed.
macro_rules! impl_digest_over_core {
    ($Hash:ident, $Core:ident, block_len: $block_len:expr, output_len: $output_len:expr, iv: $iv:expr) => {
        impl $crate::hash::Digest for $Hash {
            const BLOCK_LEN: usize = $block_len;
            const OUTPUT_LEN: usize = $output_len;

            fn new() -> Self {
                Self {
                    inner: $Core::new($iv),
                }
            }

            fn update(&mut self, data: &[u8]) {
                self.inner.update(data);
            }

            fn finalize_into(mut self, out: &mut [u8]) {
                let out: &mut [u8; $output_len] = out.try_into().expect("wrong digest length");
                self.inner.finalize_in_place(out);
            }

            fn finalize_reset(&mut self, out: &mut [u8]) {
                let out: &mut [u8; $output_len] = out.try_into().expect("wrong digest length");
                self.inner.finalize_in_place(out);
                // Assigning a fresh core drops the consumed one, and `Drop`
                // wipes its chaining state and block buffer.
                self.inner = $Core::new($iv);
            }

            fn zeroize(&mut self) {
                self.inner.zeroize();
            }
        }

        impl Default for $Hash {
            fn default() -> Self {
                <Self as $crate::hash::Digest>::new()
            }
        }
    };
}
pub(super) use impl_digest_over_core;

/// The test every hasher over a [`merkle_damgard_core`] passes: `finalize_reset`
/// leaves a fresh instance whose chaining value is `$iv`, `zeroize` scrubs the
/// whole state, and the type wipes itself on drop.
#[cfg(test)]
macro_rules! finalize_reset_and_zeroize_test {
    ($Hash:ident, $iv:expr) => {
        #[test]
        fn finalize_reset_and_zeroize_scrub_the_state() {
            let msg = b"HMAC feeds key material through this state";
            let mut h = $Hash::new();
            h.update(msg);
            let mut out = [0u8; $Hash::OUTPUT_LEN];
            $crate::hash::Digest::finalize_reset(&mut h, &mut out);
            assert_eq!(out, $Hash::digest(msg));
            assert_eq!(
                h.inner.state, $iv,
                "finalize_reset leaves the initial value"
            );
            assert!(h.inner.block.iter().all(|&byte| byte == 0));
            assert_eq!((h.inner.pos, h.inner.bit_len), (0, 0));

            let mut h = $Hash::new();
            h.update(b"a partial block");
            $crate::hash::Digest::zeroize(&mut h);
            assert!(h.inner.state.iter().all(|&word| word == 0));
            assert!(h.inner.block.iter().all(|&byte| byte == 0));
            assert_eq!((h.inner.pos, h.inner.bit_len), (0, 0));
            assert!(core::mem::needs_drop::<$Hash>());
        }
    };
}
#[cfg(test)]
pub(super) use finalize_reset_and_zeroize_test;
