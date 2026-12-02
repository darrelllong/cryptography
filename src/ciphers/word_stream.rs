//! Byte output for the word-based SNOW 3G and ZUC cores.
//!
//! Both generators emit 32-bit keystream words, which the byte interface
//! writes big-endian, and both keep the unused bytes of the last word so that
//! the next call continues the stream. [`define_byte_stream`] expands that
//! bookkeeping for a core with the fields `ks` and `ks_len`. It is a macro
//! and not a generic function, so each core keeps its own statically
//! dispatched word function and its constant-time specialization.

macro_rules! define_byte_stream {
    ($fill:ident, $core:ty, $next_word:ident) => {
        impl $core {
            /// Forget the unused bytes of a partially consumed word. Unused
            /// keystream is as secret as the state that made it, so it is
            /// wiped, not just forgotten.
            fn discard_pending(&mut self) {
                crate::ct::zeroize_slice(self.ks.as_mut_slice());
                self.ks_len = 0;
            }
        }

        fn $fill<const CT: bool>(core: &mut $core, mut buf: &mut [u8]) {
            // Drain the unused bytes of the last partial word first, so a sequence
            // of `fill` calls sees one continuous keystream regardless of how the
            // caller chunks its buffers.
            let pending = usize::from(core.ks_len);
            if pending > 0 {
                let take = pending.min(buf.len());
                let start = 4 - pending;
                for (b, k) in buf[..take].iter_mut().zip(&core.ks[start..start + take]) {
                    *b ^= k;
                }
                core.ks_len = u8::try_from(pending - take).expect("at most 3");
                buf = &mut buf[take..];
            }
            let mut chunks = buf.chunks_exact_mut(4);
            for chunk in &mut chunks {
                let ks = $next_word::<CT>(core).to_be_bytes();
                for (b, k) in chunk.iter_mut().zip(ks.iter()) {
                    *b ^= k;
                }
            }
            let rem = chunks.into_remainder();
            if !rem.is_empty() {
                let ks = $next_word::<CT>(core).to_be_bytes();
                for (b, k) in rem.iter_mut().zip(ks.iter()) {
                    *b ^= k;
                }
                core.ks = ks;
                core.ks_len = u8::try_from(4 - rem.len()).expect("at most 3");
            }
        }
    };
}
pub(super) use define_byte_stream;

/// The tests of the byte interface, expanded in the test module of each
/// cipher for its table-driven type and its constant-time twin. Both types
/// take a 16-byte key and a 16-byte IV, offer `fill`, `next_word` and
/// `new_wiping`, and wrap a core served by [`define_byte_stream`].
#[cfg(test)]
macro_rules! byte_stream_tests {
    ($Fast:ident, $Ct:ident) => {
        /// An arbitrary key and IV for the tests of the byte interface.
        const STREAM_KEY: [u8; 16] = [0xAB; 16];
        const STREAM_IV: [u8; 16] = [0xCD; 16];

        /// `buf` XORed with the first keystream bytes of both paths, which
        /// must agree.
        fn both_paths_fill(buf: &mut [u8]) {
            let mut ct_buf = buf.to_vec();
            $Fast::new(&STREAM_KEY, &STREAM_IV).fill(buf);
            $Ct::new(&STREAM_KEY, &STREAM_IV).fill(&mut ct_buf);
            assert_eq!(ct_buf, buf, "constant-time path");
        }

        /// `total` keystream bytes of each path, drawn by `fill` calls of the
        /// lengths in `lens`.
        fn chunked_fills(lens: &[usize], total: usize) -> (Vec<u8>, Vec<u8>) {
            assert_eq!(lens.iter().sum::<usize>(), total);
            let mut fast_out = vec![0u8; total];
            let mut ct_out = vec![0u8; total];
            let mut fast = $Fast::new(&STREAM_KEY, &STREAM_IV);
            let mut ct = $Ct::new(&STREAM_KEY, &STREAM_IV);
            let mut off = 0;
            for &len in lens {
                fast.fill(&mut fast_out[off..off + len]);
                ct.fill(&mut ct_out[off..off + len]);
                off += len;
            }
            (fast_out, ct_out)
        }

        /// Filling twice with the same key and IV restores the buffer: the
        /// same operation encrypts and decrypts.
        #[test]
        fn fill_xor_roundtrip() {
            let plaintext = *b"sixteen byte msg";
            let mut buf = plaintext;
            both_paths_fill(&mut buf);
            assert_ne!(buf, plaintext);
            both_paths_fill(&mut buf);
            assert_eq!(buf, plaintext);
        }

        /// A fill that ends inside a word yields the leading bytes of the
        /// fill that ends on the next word boundary.
        #[test]
        fn fill_partial_word() {
            let mut buf7 = [0u8; 7];
            let mut buf8 = [0u8; 8];
            both_paths_fill(&mut buf7);
            both_paths_fill(&mut buf8);
            assert_eq!(buf7[..], buf8[..7]);
        }

        /// The keystream is one continuous byte stream: chunked fills must
        /// agree with a single fill regardless of where the chunk boundaries
        /// fall relative to the 32-bit word boundaries.
        #[test]
        fn chunked_fill_matches_one_shot() {
            let mut one_shot = [0u8; 29];
            both_paths_fill(&mut one_shot);
            let (fast, ct) = chunked_fills(&[1, 3, 7, 4, 9, 5], 29);
            assert_eq!(fast, one_shot);
            assert_eq!(ct, one_shot);
        }

        /// Fills shorter than the pending remainder of a word: one word is
        /// consumed a byte (or three, then one) at a time, so a partial word
        /// is carried across several calls and drained from successive
        /// offsets.
        #[test]
        fn sub_word_fills_drain_one_pending_word_across_calls() {
            let mut one_shot = [0u8; 12];
            both_paths_fill(&mut one_shot);
            for lens in [
                [1usize; 12].as_slice(),
                &[3, 1, 1, 1, 2, 1, 1, 2],
                &[2, 1, 1, 3, 3, 2],
            ] {
                let (fast, ct) = chunked_fills(lens, 12);
                assert_eq!(fast, one_shot, "chunking {lens:?}");
                assert_eq!(ct, one_shot, "chunking {lens:?} (ct)");
            }
        }

        /// `next_word` after a partial-word `fill` starts a fresh word and
        /// leaves no pending keystream bytes behind.
        #[test]
        fn next_word_discards_and_wipes_pending_bytes() {
            let mut reference = $Fast::new(&STREAM_KEY, &STREAM_IV);
            let _ = reference.next_word();
            let second = reference.next_word();

            let mut fast = $Fast::new(&STREAM_KEY, &STREAM_IV);
            fast.fill(&mut [0u8; 1]);
            assert_eq!(fast.core.ks_len, 3);
            assert_eq!(fast.next_word(), second);
            assert_eq!(fast.core.ks_len, 0);
            assert_eq!(fast.core.ks, [0u8; 4]);

            let mut ct = $Ct::new(&STREAM_KEY, &STREAM_IV);
            ct.fill(&mut [0u8; 1]);
            assert_eq!(ct.core.ks_len, 3);
            assert_eq!(ct.next_word(), second);
            assert_eq!(ct.core.ks_len, 0);
            assert_eq!(ct.core.ks, [0u8; 4]);
        }

        /// `new_wiping` zeroes the caller's key and IV and yields the same
        /// stream as `new`, on both paths.
        #[test]
        fn new_wiping_zeroes_inputs_and_matches_new() {
            let key: [u8; 16] = core::array::from_fn(|i| u8::try_from(i * 9).expect("< 144"));
            let iv: [u8; 16] = core::array::from_fn(|i| u8::try_from(i * 13).expect("< 208"));
            let mut expected = [0u8; 40];
            $Fast::new(&key, &iv).fill(&mut expected);

            let (mut key_buf, mut iv_buf) = (key, iv);
            let mut fast = $Fast::new_wiping(&mut key_buf, &mut iv_buf);
            assert_eq!((key_buf, iv_buf), ([0u8; 16], [0u8; 16]));
            let mut out = [0u8; 40];
            fast.fill(&mut out);
            assert_eq!(out, expected);

            let mut expected_ct = [0u8; 40];
            $Ct::new(&key, &iv).fill(&mut expected_ct);
            assert_eq!(expected_ct, expected);
            let (mut key_buf, mut iv_buf) = (key, iv);
            let mut ct = $Ct::new_wiping(&mut key_buf, &mut iv_buf);
            assert_eq!((key_buf, iv_buf), ([0u8; 16], [0u8; 16]));
            let mut out = [0u8; 40];
            ct.fill(&mut out);
            assert_eq!(out, expected_ct);
        }

        /// The two paths give the same keystream words.
        #[test]
        fn fast_and_ct_match() {
            let mut fast = $Fast::new(&STREAM_KEY, &STREAM_IV);
            let mut ct = $Ct::new(&STREAM_KEY, &STREAM_IV);
            for _ in 0..4 {
                assert_eq!(fast.next_word(), ct.next_word());
            }
        }

        /// The two paths give the same bytes over buffers of arbitrary
        /// length under arbitrary keys and IVs.
        #[test]
        fn fast_and_ct_match_random_streams() {
            let mut rng = crate::test_utils::Xorshift64Star::new(0x1234_5678_dead_beef);
            for _ in 0..128 {
                let mut key = [0u8; 16];
                let mut iv = [0u8; 16];
                rng.fill(&mut key);
                rng.fill(&mut iv);
                let len = usize::try_from(rng.below(2048)).expect("below 2048") + 1;

                let mut fast_buf = vec![0u8; len];
                rng.fill(&mut fast_buf);
                let mut ct_buf = fast_buf.clone();
                $Fast::new(&key, &iv).fill(&mut fast_buf);
                $Ct::new(&key, &iv).fill(&mut ct_buf);
                assert_eq!(fast_buf, ct_buf);
            }
        }

        /// Dropping a cipher reaches its core: most of the core's bytes are
        /// nonzero while it is live, and at most the padding afterwards.
        /// Each core's own test reads its fields one by one.
        #[test]
        fn state_is_zero_after_drop() {
            /// `ks` and `ks_len` are five bytes among 32-bit words, so the
            /// core's layout pads three bytes. Padding is not a field and
            /// may hold anything.
            const PADDING_BYTES: usize = 3;

            fn check<T>(name: &str, cipher: T) {
                let (before, after) =
                    crate::test_utils::nonzero_bytes_before_and_after_drop(cipher);
                assert!(
                    before > core::mem::size_of::<T>() / 2,
                    "{name}: {before} nonzero bytes while live"
                );
                assert!(
                    after <= PADDING_BYTES,
                    "{name}: {after} nonzero bytes after drop"
                );
            }
            let mut fast = $Fast::new(&STREAM_KEY, &STREAM_IV);
            let mut ct = $Ct::new(&STREAM_KEY, &STREAM_IV);
            // Leave three bytes of a word pending.
            fast.fill(&mut [0u8; 5]);
            ct.fill(&mut [0u8; 5]);
            check(stringify!($Fast), fast);
            check(stringify!($Ct), ct);
        }
    };
}
#[cfg(test)]
pub(super) use byte_stream_tests;
