//! Continuous big-endian byte output for the word-based SNOW 3G and ZUC cores.
//! Static expansion preserves each core and its constant-time specialization.

macro_rules! define_fill {
    ($name:ident, $core:ty, $next_word:ident) => {
        fn $name<const CT: bool>(core: &mut $core, mut buf: &mut [u8]) {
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
pub(super) use define_fill;
