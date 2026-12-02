//! A deterministic source of test inputs, and a failed random source.
//!
//! Differential tests (a fast path against its constant-time twin, a kernel
//! against its schoolbook reference) need many arbitrary inputs, the same on
//! every run so that a failure reproduces from the seed in the test. They do
//! not need unpredictability, and must not depend on the generators under
//! test, so they draw from [`Xorshift64Star`].
//!
//! A sampler that rejects candidates bounds its draws so that a generator
//! that has stopped producing fresh output cannot hold it forever.
//! [`StuckRng`] is that generator.

/// The output multiplier of xorshift64*, 2685821657736338717, as Vigna gives
/// it for the shift triple below.
const MULTIPLIER: u64 = 0x2545_f491_4f6c_dd1d;

/// xorshift64*: Marsaglia's 64-bit xorshift with the shift triple
/// (12, 25, 27), each output multiplied by [`MULTIPLIER`] (S. Vigna, "An
/// experimental exploration of Marsaglia's xorshift generators, scrambled",
/// ACM Transactions on Mathematical Software 42(4), 2016).
///
/// The state visits every nonzero 64-bit value before repeating. The
/// multiplication spreads a sparse state over the whole output word, so a
/// small seed such as 2 gives usable values from the first draw.
pub(crate) struct Xorshift64Star(u64);

impl Xorshift64Star {
    /// A generator starting from `seed`.
    ///
    /// # Panics
    ///
    /// Panics on a zero seed: zero is the map's fixed point, so the stream
    /// would be all zeros.
    pub(crate) fn new(seed: u64) -> Self {
        assert_ne!(seed, 0, "xorshift64* never leaves the zero state");
        Self(seed)
    }

    /// The next 64 bits.
    pub(crate) fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(MULTIPLIER)
    }

    /// A value below `bound`, by reduction. The bias of the reduction is
    /// below `bound / 2^64`, which no test here can observe.
    ///
    /// # Panics
    ///
    /// Panics if `bound` is zero.
    pub(crate) fn below(&mut self, bound: u64) -> u64 {
        self.next_u64() % bound
    }

    /// Fill `out`, eight little-endian bytes per word drawn; a final partial
    /// chunk takes the low bytes of its word.
    pub(crate) fn fill(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(8) {
            let word = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&word[..chunk.len()]);
        }
    }
}

/// A random source stuck on one byte string: it fills every request with
/// that string from its start, repeated as often as the request needs.
pub(crate) struct StuckRng(Vec<u8>);

impl StuckRng {
    /// A source stuck on `bytes`.
    ///
    /// # Panics
    ///
    /// Panics on an empty string, which could fill nothing.
    pub(crate) fn new(bytes: &[u8]) -> Self {
        assert!(
            !bytes.is_empty(),
            "a stuck source repeats at least one byte"
        );
        Self(bytes.to_vec())
    }
}

impl crate::Csprng for StuckRng {
    fn fill_bytes(&mut self, out: &mut [u8]) {
        for (o, &b) in out.iter_mut().zip(self.0.iter().cycle()) {
            *o = b;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{StuckRng, Xorshift64Star, MULTIPLIER};
    use crate::Csprng;

    /// An arbitrary nonzero seed.
    const SEED: u64 = 0x0123_4567_89ab_cdef;

    /// The first output from seed 1, by hand from the definition: the right
    /// shifts by 12 and by 27 leave so small a state unchanged, and
    /// `x ^= x << 25` makes it 2^25 + 1, which the multiplier then scales.
    /// The product is 5180492295206395165.
    #[test]
    fn first_output_follows_the_definition() {
        let first = Xorshift64Star::new(1).next_u64();
        assert_eq!(first, ((1 << 25) + 1u64).wrapping_mul(MULTIPLIER));
        assert_eq!(first, 5_180_492_295_206_395_165);
    }

    #[test]
    fn fill_writes_little_endian_words_and_truncates_the_last() {
        let mut words = Xorshift64Star::new(SEED);
        let first = words.next_u64().to_le_bytes();
        let second = words.next_u64().to_le_bytes();

        let mut bytes = [0u8; 11];
        Xorshift64Star::new(SEED).fill(&mut bytes);
        assert_eq!(bytes[..8], first);
        assert_eq!(bytes[8..], second[..3]);
    }

    #[test]
    fn below_stays_under_its_bound() {
        let mut rng = Xorshift64Star::new(SEED);
        assert!((0..1000).all(|_| rng.below(3) < 3));
    }

    #[test]
    #[should_panic(expected = "zero state")]
    fn zero_seed_is_refused() {
        let _ = Xorshift64Star::new(0);
    }

    #[test]
    fn stuck_source_restarts_its_string_on_every_request() {
        let mut rng = StuckRng::new(&[1, 2, 3]);
        let mut first = [0u8; 7];
        rng.fill_bytes(&mut first);
        assert_eq!(first, [1, 2, 3, 1, 2, 3, 1]);
        let mut second = [0u8; 2];
        rng.fill_bytes(&mut second);
        assert_eq!(second, [1, 2]);
    }
}
