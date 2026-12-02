//! Constant-time building blocks and secret-handling utilities.
//!
//! Everything in this module is written to avoid secret-dependent branching or
//! memory-access patterns that could leak information through timing or cache
//! side-channels.  The key primitives are:
//!
//! - **Equality masks** (`eq_mask_u8`, `eq_mask_u32`, `eq_mask_u64`): a
//!   branch-free equality test that returns an all-ones word on match and
//!   all-zeros otherwise.
//! - **Order and zero masks** (`nonzero_mask_u64`, `lt_mask_u64`): the same
//!   all-ones or all-zeros answer for `x ≠ 0` and `a < b`.
//! - **Counter increment** (`increment_be`): add one to a big-endian counter,
//!   visiting every byte whatever the carry does.
//! - **Small binary fields** (`gf2_mul_x_ct`, `gf2_mul_x4_ct`, `gf2_mul_ct`,
//!   `gf2_inverse_ct`, `gf2_mul_by_public_ct`): multiplication and inversion in GF(2^k) for
//!   k ≤ 8 with barriers on secret masks. Const variants share the arithmetic
//!   for table generation, the table-driven cipher types and products of
//!   public values.
//! - **Full-table scans** (`ct_lookup_u32`, `ct_lookup_u8_16`): index into a
//!   table by scanning every entry and masking, so the memory-access pattern
//!   never reveals the index.
//! - **Slice comparison** (`constant_time_eq_mask`): accumulate differences
//!   without short-circuiting; `black_box` and a compiler fence discourage the
//!   optimizer from reintroducing an early exit, and the emitted code is what
//!   settles the question (see the function's documentation).
//! - **Mask-driven selection** (`select_u8`, `select_u32`, `select_u64`,
//!   `select_usize`): choose between two values under an all-ones or
//!   all-zeros mask, with a barrier that keeps the optimizer from turning the
//!   arithmetic back into a branch or a choice of address.
//! - **Data-independent timing** (`DataIndependentTiming`): sets the
//!   processor's `PSTATE.DIT` for the life of a guard, on aarch64 processors
//!   that have it.
//! - **Zeroization** (`zeroize_slice`, `zeroize_value`): volatile zero writes
//!   over primitive integers, active in every build of this crate, and the
//!   containers built on them (`SecretVec`, `boxed_secret`).
//! - **ANF S-box evaluation**: an S-box is converted to Algebraic Normal Form
//!   at compile time and evaluated through subset-sum inner products, so that
//!   every input produces exactly the same sequence of operations (no
//!   branches, no secret-dependent loads).

use core::hint::black_box;
use core::ptr;
use core::sync::atomic::{compiler_fence, Ordering};

#[cfg(feature = "ct_profile")]
use std::time::Instant;

#[cfg(feature = "ct_profile")]
mod profile {
    use core::sync::atomic::{AtomicU64, Ordering};

    static SUBSET_MASK8_CALLS: AtomicU64 = AtomicU64::new(0);
    static PARITY128_CALLS: AtomicU64 = AtomicU64::new(0);
    static EVAL_BYTE_SBOX_CALLS: AtomicU64 = AtomicU64::new(0);

    #[inline(always)]
    pub(super) fn bump_subset_mask8() {
        SUBSET_MASK8_CALLS.fetch_add(1, Ordering::Relaxed);
    }

    #[inline(always)]
    pub(super) fn bump_parity128() {
        PARITY128_CALLS.fetch_add(1, Ordering::Relaxed);
    }

    #[inline(always)]
    pub(super) fn bump_eval_byte_sbox() {
        EVAL_BYTE_SBOX_CALLS.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn reset() {
        SUBSET_MASK8_CALLS.store(0, Ordering::Relaxed);
        PARITY128_CALLS.store(0, Ordering::Relaxed);
        EVAL_BYTE_SBOX_CALLS.store(0, Ordering::Relaxed);
    }

    pub(super) fn snapshot() -> super::CtAnfProfile {
        super::CtAnfProfile {
            subset_mask8_calls: SUBSET_MASK8_CALLS.load(Ordering::Relaxed),
            parity128_calls: PARITY128_CALLS.load(Ordering::Relaxed),
            eval_byte_sbox_calls: EVAL_BYTE_SBOX_CALLS.load(Ordering::Relaxed),
        }
    }
}

#[cfg(not(feature = "ct_profile"))]
mod profile {
    #[inline(always)]
    pub(super) fn bump_subset_mask8() {}

    #[inline(always)]
    pub(super) fn bump_parity128() {}

    #[inline(always)]
    pub(super) fn bump_eval_byte_sbox() {}
}

/// Call counts for the constant-time ANF helpers since the last
/// [`ct_profile_reset`]. Only available with the `ct_profile` feature.
#[cfg(feature = "ct_profile")]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CtAnfProfile {
    /// Calls to the 8-bit monomial-mask expander.
    pub subset_mask8_calls: u64,
    /// Calls to the 128-bit parity fold.
    pub parity128_calls: u64,
    /// Calls to the byte S-box ANF evaluator.
    pub eval_byte_sbox_calls: u64,
}

/// Measured per-call cost of each constant-time ANF helper, in nanoseconds.
/// Only available with the `ct_profile` feature.
#[cfg(feature = "ct_profile")]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct CtAnfHelperCostsNs {
    /// Nanoseconds per `subset_mask8` call.
    pub subset_mask8_ns: f64,
    /// Nanoseconds per `parity128` call.
    pub parity128_ns: f64,
    /// Nanoseconds per `eval_byte_sbox` call.
    pub eval_byte_sbox_ns: f64,
}

/// Zero the ANF helper call counters.
#[cfg(feature = "ct_profile")]
pub fn ct_profile_reset() {
    profile::reset();
}

/// Read the ANF helper call counters accumulated since the last reset.
#[cfg(feature = "ct_profile")]
#[must_use]
pub fn ct_profile_snapshot() -> CtAnfProfile {
    profile::snapshot()
}

/// Time each ANF helper over `iterations` calls and report the mean cost.
///
/// Each loop feeds its result through [`black_box`] so the call cannot be
/// hoisted or folded away. The measured cost includes the helper's own
/// `ct_profile` call counter (one relaxed atomic increment per call), which
/// this feature compiles in; the counters are part of what is being timed.
/// With `iterations == 0` there is nothing to average and every cost is
/// reported as zero.
#[cfg(feature = "ct_profile")]
#[must_use]
pub fn ct_profile_measure_helper_costs(iterations: u64) -> CtAnfHelperCostsNs {
    if iterations == 0 {
        return CtAnfHelperCostsNs::default();
    }
    let per_call = |elapsed: std::time::Duration| elapsed.as_secs_f64() * 1e9 / iterations as f64;

    // Each loop steps its input so that successive calls differ; the starting
    // values, the rotation and the increments are arbitrary.
    let mut input = 0u8;
    let t_subset = Instant::now();
    for _ in 0..iterations {
        let (lo, hi) = subset_mask8(black_box(input));
        black_box((lo, hi));
        input = input.wrapping_add(1);
    }
    let subset_ns = per_call(t_subset.elapsed());

    let mut x = 0x0123_4567_89ab_cdef_0011_2233_4455_6677u128;
    let t_parity = Instant::now();
    for _ in 0..iterations {
        black_box(parity128(black_box(x)));
        x = x.rotate_left(13) ^ 0x9e37_79b9_7f4a_7c15_6a09_e667_f3bc_c909u128;
    }
    let parity_ns = per_call(t_parity.elapsed());

    let mut table = [0u8; 256];
    let mut i = 0usize;
    while i < 256 {
        table[i] = i as u8;
        i += 1;
    }
    let coeffs = build_byte_sbox_anf(&table);
    let mut y = 0u8;
    let t_eval = Instant::now();
    for _ in 0..iterations {
        y = y.wrapping_add(17);
        black_box(eval_byte_sbox(black_box(&coeffs), black_box(y)));
    }
    let eval_ns = per_call(t_eval.elapsed());

    CtAnfHelperCostsNs {
        subset_mask8_ns: subset_ns,
        parity128_ns: parity_ns,
        eval_byte_sbox_ns: eval_ns,
    }
}

// ---------------------------------------------------------------------------
// Equality masks
// ---------------------------------------------------------------------------

/// Returns `0xFFFF_FFFF` if `a == b` and `0x0000_0000` otherwise, without a
/// branch.
///
/// With `x = a ^ b` widened to `u16`, `x − 1` borrows into the high byte
/// exactly when `x == 0`, so bit 8 of `x − 1` is the equality bit, and
/// negating it spreads it over all 32 positions.
#[inline]
fn eq_mask_u32(a: u8, b: u8) -> u32 {
    let x = u16::from(a ^ b);
    let is_zero = u32::from((x.wrapping_sub(1) >> 8) & 1);
    0u32.wrapping_sub(is_zero)
}

/// Returns `0xFF` if `a == b` and `0x00` otherwise, by the arithmetic of
/// [`eq_mask_u32`].
#[inline]
pub(crate) fn eq_mask_u8(a: u8, b: u8) -> u8 {
    let x = u16::from(a ^ b);
    let is_zero = ((x.wrapping_sub(1) >> 8) & 1) as u8;
    0u8.wrapping_sub(is_zero)
}

/// Returns `u64::MAX` if `a == b` and `0` otherwise, by the arithmetic of
/// [`eq_mask_u32`].
#[inline]
pub(crate) fn eq_mask_u64(a: u8, b: u8) -> u64 {
    let x = u16::from(a ^ b);
    let is_zero = u64::from((x.wrapping_sub(1) >> 8) & 1);
    0u64.wrapping_sub(is_zero)
}

/// Returns `u64::MAX` if `x != 0` and `0` otherwise, without a branch: the
/// top bit of `x | −x` is set exactly when `x` is nonzero. The mask passes
/// through `black_box`, so that a select it drives stays a select.
#[inline]
pub(crate) fn nonzero_mask_u64(x: u64) -> u64 {
    black_box(((x | x.wrapping_neg()) >> (u64::BITS - 1)).wrapping_neg())
}

/// Returns `u64::MAX` if `a < b` and `0` otherwise, without a branch: the
/// borrow out of `a − b`, widened. Through `black_box`, as
/// [`nonzero_mask_u64`] is.
#[inline]
pub(crate) fn lt_mask_u64(a: u64, b: u64) -> u64 {
    let (_, borrow) = a.overflowing_sub(b);
    black_box(u64::from(borrow).wrapping_neg())
}

// ---------------------------------------------------------------------------
// Counter increment
// ---------------------------------------------------------------------------

/// Bytes of the words [`increment_be`] adds in.
const INCREMENT_WORD_BYTES: usize = 8;

/// `counter = (counter + 1) mod 2^(8·len)` for a big-endian counter of any
/// length.
///
/// Every byte is read and written whatever the carry does, so the time this
/// takes says nothing about the counter: a `CTR_DRBG`'s `V` and a
/// `Hash_DRBG`'s Hashgen input are secret state, and so is a GCM pre-counter
/// block that came from GHASH. The carry runs through 64-bit words from the
/// low end, two additions for a 128-bit counter block, and through single
/// bytes over what is left at the high end.
#[inline]
pub(crate) fn increment_be(counter: &mut [u8]) {
    let mut carry = true;
    let mut words = counter.rchunks_exact_mut(INCREMENT_WORD_BYTES);
    for word in &mut words {
        let value = u64::from_be_bytes((&*word).try_into().expect("an 8-byte chunk"));
        let (sum, overflow) = value.overflowing_add(u64::from(carry));
        word.copy_from_slice(&sum.to_be_bytes());
        carry = overflow;
    }
    for byte in words.into_remainder().iter_mut().rev() {
        let (sum, overflow) = byte.overflowing_add(u8::from(carry));
        *byte = sum;
        carry = overflow;
    }
}

/// `dst ⊕ src`, octet by octet, in place, over the shorter of the two.
#[inline]
pub(crate) fn xor_in_place(dst: &mut [u8], src: &[u8]) {
    for (d, s) in dst.iter_mut().zip(src) {
        *d ^= *s;
    }
}

// ---------------------------------------------------------------------------
// Small binary fields
// ---------------------------------------------------------------------------

macro_rules! binary_field_mask {
    (const, $value:expr) => {
        $value
    };
    (runtime, $value:expr) => {
        black_box($value)
    };
}

macro_rules! define_binary_field_mul {
    ($times_x:ident, $times_x4:ident, $multiply:ident, ($($qualifier:tt)*), $mode:ident) => {
        /// `a·x` in GF(2^bits) modulo x^bits + reduction, for `bits` ≤ 8.
        #[inline]
        pub(crate) $($qualifier)* fn $times_x(a: u8, bits: u32, reduction: u8) -> u8 {
            let carry = binary_field_mask!($mode, 0u8.wrapping_sub((a >> (bits - 1)) & 1));
            ((a << 1) & (u8::MAX >> (u8::BITS - bits))) ^ (carry & reduction)
        }

        /// `a·x` for each of the four bytes of `a`, elements of GF(2^8)
        /// modulo x^8 + reduction: every byte's top bit is gathered into one
        /// word, which is the only value the reduction depends on.
        #[inline]
        pub(crate) $($qualifier)* fn $times_x4(a: u32, reduction: u8) -> u32 {
            let carries = binary_field_mask!($mode, (a >> (u8::BITS - 1)) & (u32::MAX / 0xff));
            ((a & (u32::MAX / 0xff * 0x7f)) << 1) ^ (carries * reduction as u32)
        }

        /// Shift-and-add multiplication in the field of the matching times-x operation.
        #[inline]
        pub(crate) $($qualifier)* fn $multiply(mut a: u8, b: u8, bits: u32, reduction: u8) -> u8 {
            let mut product = 0;
            let mut i = 0;
            while i < bits {
                product ^= a & binary_field_mask!($mode, 0u8.wrapping_sub((b >> i) & 1));
                a = $times_x(a, bits, reduction);
                i += 1;
            }
            product
        }
    };
}

// The const form serves compile-time table generation, the run-time
// arithmetic of the table-driven cipher types and products of public values.
// Every run-time product that involves a secret in HQC, in UOV and in a `Ct`
// cipher type, its key schedule included, takes a barrier form, these or
// `gf2_mul_by_public_ct` below: without the barrier LLVM turned the mask into
// a branch on b's bits in UOV back-substitution on aarch64-unknown-linux-gnu.
// scripts/ct_codegen.sh reads the emitted code of the callers its claims
// table names.
define_binary_field_mul!(gf2_mul_x, gf2_mul_x4, gf2_mul, (const), const);
define_binary_field_mul!(gf2_mul_x_ct, gf2_mul_x4_ct, gf2_mul_ct, (), runtime);

/// The value 1 in each byte of a word.
const EACH_BYTE: u64 = u64::MAX / 0xff;
/// Bit `i` of byte `i`, for `i` in 0..8.
const BIT_OF_BYTE: u64 = 0x8040_2010_0804_0201;

/// The multiples `c·x^i`, `i` in 0..8, of an element of the field of
/// [`gf2_mul`], one to a byte with `c` in the lowest.
pub(crate) const fn gf2_multiples(mut c: u8, bits: u32, reduction: u8) -> u64 {
    let mut multiples = 0u64;
    let mut i = 0;
    while i < u8::BITS {
        multiples |= (c as u64) << (u8::BITS * i);
        c = gf2_mul_x(c, bits, reduction);
        i += 1;
    }
    multiples
}

/// `c·b` for a public `c`, given as [`gf2_multiples`], and a secret `b`: the
/// sum of the multiples `c·x^i` at the set bits of `b`.
///
/// The eight selecting masks are one word, computed from `b` by arithmetic
/// on all its bits at once and passed through the barrier once, where
/// [`gf2_mul_ct`] passes a mask for each bit and for each doubling. The
/// doublings are of the public operand and are done when the multiples are
/// built.
#[inline]
pub(crate) fn gf2_mul_by_public_ct(multiples: u64, b: u8) -> u8 {
    // Byte i holds bit i of `b`, in place: `b` copied to every byte, and one
    // bit kept of each copy.
    let spread = (u64::from(b) * EACH_BYTE) & BIT_OF_BYTE;
    // A byte of `spread` is 0 or 2^i. Adding 0x7f sets its top bit exactly
    // when it is not 0 and carries nothing out of it, since 0x80 + 0x7f is
    // 0xff; the top bits, moved down, are a 1 in each byte whose bit is set.
    let set = ((spread + EACH_BYTE * 0x7f) & (EACH_BYTE * 0x80)) >> 7;
    let selected = multiples & black_box(set * 0xff);
    let folded = selected ^ (selected >> 32);
    let folded = folded ^ (folded >> 16);
    (folded ^ (folded >> 8)) as u8
}

/// a^(2^bits − 2) in the field of [`gf2_mul_ct`]: the inverse of a nonzero
/// `a`, and 0 for 0, with no test on `a`. The exponent chain e ← 2e + 2 from
/// e = 2 reaches 2^bits − 2 after bits − 2 steps.
///
/// Inlined at every call, where `bits` is a constant, so every loop here
/// runs a constant number of times: out of line, with callers of two field
/// sizes, LLVM keeps `bits` a runtime bound that every step tests.
#[inline(always)]
pub(crate) fn gf2_inverse_ct(a: u8, bits: u32, reduction: u8) -> u8 {
    let square = gf2_mul_ct(a, a, bits, reduction);
    let mut power = square;
    for _ in 2..bits {
        power = gf2_mul_ct(
            gf2_mul_ct(power, power, bits, reduction),
            square,
            bits,
            reduction,
        );
    }
    power
}

// ---------------------------------------------------------------------------
// Zeroization
// ---------------------------------------------------------------------------

/// Types [`zeroize_slice`] can scrub: the primitive integers, `bool`, and
/// arrays of those, for which the all-zero bit pattern is the value zero.
///
/// The trait is sealed. Scrubbing writes `ZERO` through a volatile pointer,
/// so it must be a plain value with no destructor and no invariant; keeping
/// the set closed keeps that true by construction.
pub trait Zeroable: sealed::Sealed + Copy {
    /// The value every element is overwritten with.
    const ZERO: Self;
}

/// Data-independent timing for the life of the guard, on the processors
/// that have the mode.
///
/// Armv8.4 `FEAT_DIT` adds the bit `PSTATE.DIT`. With it clear the
/// architecture leaves the time of an instruction free to depend on its
/// operands; with it set, the instructions it lists, the integer arithmetic,
/// logic, shifts, multiplications and conditional selects among them, take
/// time independent of their operands (Arm Architecture Reference Manual for
/// A-profile, "Data Independent Timing"). An Apple M4 Pro with the bit clear
/// separates two X25519 scalars by how often the ladder's swap fires, and
/// with it set does not (`scripts/ct_timing/RESULTS.md`).
///
/// [`Self::enable`] sets the bit when the processor reports the feature and
/// the bit is clear, and dropping the guard clears it again; a bit the caller
/// had set stays set. The bit belongs to the thread. On a processor without
/// the feature, on another architecture and under Miri, which does not
/// execute inline assembly, the guard does nothing.
#[cfg(all(target_arch = "aarch64", not(miri)))]
pub(crate) struct DataIndependentTiming {
    /// Whether this guard set the bit, and so clears it when dropped.
    set_here: bool,
}

#[cfg(all(target_arch = "aarch64", not(miri)))]
impl DataIndependentTiming {
    /// `PSTATE.DIT` in the `DIT` system register, which holds that bit and
    /// no other (Arm ARM, "DIT, Data Independent Timing").
    const PSTATE_DIT: u64 = 1 << 24;

    /// Set `PSTATE.DIT` until the guard is dropped.
    #[must_use]
    #[allow(unsafe_code)] // audited exception: reads and sets PSTATE.DIT
    pub(crate) fn enable() -> Self {
        if !std::arch::is_aarch64_feature_detected!("dit") {
            return Self { set_here: false };
        }
        let found: u64;
        // SAFETY: the processor has FEAT_DIT, under which the DIT register,
        // `S3_3_C4_C2_5`, is readable and writable at EL0. The two
        // instructions touch no memory, no stack and no flag other than
        // `PSTATE.DIT`, which changes how long instructions take and nothing
        // they compute.
        unsafe {
            core::arch::asm!(
                "mrs {found}, S3_3_C4_C2_5",
                "msr S3_3_C4_C2_5, {set}",
                found = out(reg) found,
                set = in(reg) Self::PSTATE_DIT,
                options(nomem, nostack, preserves_flags),
            );
        }
        Self {
            set_here: found & Self::PSTATE_DIT == 0,
        }
    }
}

#[cfg(all(target_arch = "aarch64", not(miri)))]
impl Drop for DataIndependentTiming {
    #[allow(unsafe_code)] // audited exception: clears PSTATE.DIT
    fn drop(&mut self) {
        if self.set_here {
            // SAFETY: `enable` found FEAT_DIT and set the bit; this writes
            // the register back to the zero it read, under the same
            // conditions.
            unsafe {
                core::arch::asm!(
                    "msr S3_3_C4_C2_5, {clear}",
                    clear = in(reg) 0u64,
                    options(nomem, nostack, preserves_flags),
                );
            }
        }
    }
}

/// The guard where there is no `PSTATE.DIT` to set: see the aarch64
/// definition.
#[cfg(not(all(target_arch = "aarch64", not(miri))))]
pub(crate) struct DataIndependentTiming;

#[cfg(not(all(target_arch = "aarch64", not(miri))))]
impl DataIndependentTiming {
    /// Nothing to set on this target.
    #[must_use]
    pub(crate) fn enable() -> Self {
        Self
    }
}

mod sealed {
    /// Supertrait no code outside `ct` can name, so the set of
    /// [`super::Zeroable`] types is fixed here.
    pub trait Sealed {}
}

macro_rules! zeroable_integers {
    ($($int:ty),* $(,)?) => {
        $(
            impl sealed::Sealed for $int {}
            impl Zeroable for $int {
                const ZERO: Self = 0;
            }
        )*
    };
}

zeroable_integers!(u8, u16, u32, u64, u128, usize, i8, i16, i32, i64, i128, isize);

impl sealed::Sealed for bool {}
impl Zeroable for bool {
    const ZERO: Self = false;
}

impl<T: Zeroable, const N: usize> sealed::Sealed for [T; N] {}
impl<T: Zeroable, const N: usize> Zeroable for [T; N] {
    const ZERO: Self = [T::ZERO; N];
}

/// Overwrite every element with zero.
///
/// Active in every build: this crate always scrubs its own key schedules,
/// DRBG state, and secret temporaries. rump's `BigUint` limb wiping is a
/// separate switch that this crate turns on in its manifest, because rump is
/// general-purpose and keeps it off by default.
///
/// What the language guarantees, and what it does not. Each element is
/// written with [`ptr::write_volatile`], which the compiler must perform and
/// must not merge with or reorder against other volatile operations, even
/// though the memory is never read again; an ordinary assignment to memory
/// that is about to go out of scope may be removed under the as-if rule. The
/// trailing [`compiler_fence`] keeps the compiler from moving later
/// non-volatile memory operations, such as the deallocation or reuse of the
/// backing store, ahead of the volatile stores; it emits no CPU instruction
/// and orders nothing across threads. Neither construct reaches copies the
/// value made before this call: register spills, moved temporaries, and
/// values the caller cloned are the caller's to scrub.
///
/// Called by `Drop` implementations and `new_wiping` constructors to ensure
/// expanded round keys do not linger in memory.
#[allow(unsafe_code)] // audited exception to the crate-wide deny: volatile scrub
pub fn zeroize_slice<T: Zeroable>(slice: &mut [T]) {
    for item in slice.iter_mut() {
        // SAFETY: `item` is a valid, aligned, exclusively borrowed `T`, and
        // `T::ZERO` is a value of `T` (the sealed trait admits only integers,
        // `bool`, and arrays of them), so a volatile store of it is a
        // well-formed write to initialised memory we own.
        unsafe { ptr::write_volatile(ptr::from_mut::<T>(item), T::ZERO) };
    }
    compiler_fence(Ordering::SeqCst);
}

/// Overwrite one value with zero: [`zeroize_slice`] for a scalar or an array
/// that is not part of a slice.
#[inline]
pub(crate) fn zeroize_value<T: Zeroable>(value: &mut T) {
    zeroize_slice(core::slice::from_mut(value));
}

/// A heap buffer of secret values, scrubbed by [`zeroize_slice`] when
/// dropped and, past the kept length, when truncated.
#[derive(Clone)]
pub(crate) struct SecretVec<T: Zeroable>(Vec<T>);

impl<T: Zeroable> SecretVec<T> {
    pub(crate) fn zeroed(len: usize) -> Self {
        Self(vec![T::ZERO; len])
    }

    /// Take ownership of `values`, which are scrubbed from then on.
    pub(crate) fn from_vec(values: Vec<T>) -> Self {
        Self(values)
    }

    /// Keep the first `len` values, scrubbing the rest before letting go.
    pub(crate) fn truncate(&mut self, len: usize) {
        if let Some(tail) = self.0.get_mut(len..) {
            zeroize_slice(tail);
        }
        self.0.truncate(len);
    }
}

impl<T: Zeroable> core::ops::Deref for SecretVec<T> {
    type Target = [T];
    fn deref(&self) -> &[T] {
        &self.0
    }
}

impl<T: Zeroable> core::ops::DerefMut for SecretVec<T> {
    fn deref_mut(&mut self) -> &mut [T] {
        &mut self.0
    }
}

impl<T: Zeroable> Drop for SecretVec<T> {
    fn drop(&mut self) {
        zeroize_slice(&mut self.0);
    }
}

/// A heap copy of a secret array, allocated zeroed and filled in place, so
/// that no by-value copy of the secret is made on the way.
pub(crate) fn boxed_secret<const N: usize>(secret: &[u8; N]) -> Box<[u8; N]> {
    let mut boxed = Box::new([0; N]);
    boxed.copy_from_slice(secret);
    boxed
}

// ---------------------------------------------------------------------------
// Full-table-scan lookups (cache-timing safe)
// ---------------------------------------------------------------------------

/// Reads `table[idx]` by scanning every entry of a 256-entry table.
///
/// A direct index leaks `idx` through the data cache: the cache-line touched
/// is determined by `idx`, and timing reveals it.  Scanning all 256 entries
/// unconditionally and masking keeps the access pattern independent of `idx`.
pub(crate) fn ct_lookup_u32(table: &[u32; 256], idx: u8) -> u32 {
    let mut out = 0u32;
    let mut i = 0usize;
    while i < 256 {
        let table_index = i as u8;
        out |= table[i] & eq_mask_u32(table_index, idx);
        i += 1;
    }
    out
}

/// Reads `table[idx]` by scanning all 16 entries of a nibble table.
///
/// Same principle as [`ct_lookup_u32`] but for 16-entry nibble tables; the
/// Twofish constant-time q-box evaluation is its caller.
///
/// `idx` must be in `0..16`: a debug build asserts it, and a release build
/// returns 0 for any larger index because no entry's mask matches. Callers
/// split bytes into nibbles before calling, so the range holds by
/// construction.
pub(crate) fn ct_lookup_u8_16(table: &[u8; 16], idx: u8) -> u8 {
    debug_assert!(idx < 16, "ct_lookup_u8_16 index {idx} is not a nibble");
    let mut out = 0u8;
    let mut i = 0usize;
    while i < 16 {
        let table_index = i as u8;
        out |= table[i] & eq_mask_u8(table_index, idx);
        i += 1;
    }
    out
}

// ---------------------------------------------------------------------------
// Mask-driven selection
// ---------------------------------------------------------------------------

/// Selection under an all-ones or all-zeros mask, one function per width.
///
/// Each takes the mask through `black_box` first. Written plainly, a selection
/// whose mask comes from a borrow or a comparison is a pattern LLVM
/// recognises and may rewrite: in the X25519 field canonicalisation it became
/// a conditional branch on the value being encoded, and in ML-KEM's implicit
/// rejection it became a `csel` between two addresses followed by a load, so
/// the address read depended on whether the ciphertext was well formed.
/// `scripts/ct_codegen.sh` is what catches such a rewrite; the barrier is what
/// keeps it from happening.
macro_rules! define_select {
    ($name:ident, $type:ty) => {
        #[inline]
        pub(crate) fn $name(mask: $type, chosen: $type, other: $type) -> $type {
            let mask = black_box(mask);
            (chosen & mask) | (other & !mask)
        }
    };
}

define_select!(select_u8, u8);
define_select!(select_u32, u32);
define_select!(select_u64, u64);
define_select!(select_usize, usize);

// ---------------------------------------------------------------------------
// Slice equality
// ---------------------------------------------------------------------------

/// Returns `0xFF` if `a == b` (byte-by-byte), `0x00` otherwise.
///
/// Standard `==` can short-circuit on the first differing byte, leaking the
/// mismatch position through timing, which a MAC verification must not. Here
/// every byte pair is OR-accumulated and the single reduction happens after
/// the loop, so the only data-dependent control flow is on the lengths, which
/// are public.
///
/// What holds this in place. `black_box` is documented by std as a hint the
/// optimizer is asked to treat as opaque, with no guarantee attached, and
/// `compiler_fence` only orders memory operations as seen by the compiler;
/// neither is a promise that no early exit can be synthesised. The guarantee
/// rests on the emitted code, which `scripts/ct_codegen.sh` extracts for a
/// target: it classifies every conditional branch in the release assembly of
/// `Hmac::<Sha256>::verify`, the shortest public path here. The comparison of
/// two 32-byte tags is straight-line vector code (`eor`/`orr`, `pxor`/`por`),
/// and the function holds seven branches: five guard an allocation, one
/// compares the key length against the 64-byte block and one the tag length
/// against the 32-byte digest. All public. That is the reading under rustc
/// 1.93.1 on `aarch64-apple-darwin` and rustc 1.95.0 on
/// `x86_64-unknown-linux-gnu`; other targets and compilers are not inspected
/// until that script is run on them.
/// `constant_time_eq_mask_has_no_gross_early_exit` (an ignored, release-only
/// experiment in this module's tests) checks one consequence on the running
/// machine, and `scripts/ct_timing` runs the interleaved two-class experiment
/// with a positive control, whose runs its `RESULTS.md` records.
#[inline]
pub(crate) fn constant_time_eq_mask(a: &[u8], b: &[u8]) -> u8 {
    if a.len() != b.len() {
        return 0;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= *x ^ *y;
    }
    // Keep `diff` live until the end of the loop body and prevent late-stage
    // cleverness from reintroducing control-flow shortcuts.
    let diff = black_box(diff);
    compiler_fence(Ordering::SeqCst);
    // eq_mask_u8(diff, 0): 0xFF if no byte differed, 0x00 otherwise.
    eq_mask_u8(diff, 0)
}

// ---------------------------------------------------------------------------
// ANF S-box construction (compile-time)
// ---------------------------------------------------------------------------
//
// ANF (Algebraic Normal Form): every Boolean function has a unique
// representation as a multilinear polynomial over GF(2).  Evaluating it
// requires only AND and XOR over fixed coefficients: no table lookup and no
// secret-dependent memory access.  Coefficients are computed from the truth
// table via the Möbius transform.

/// Compute packed ANF coefficients for an 8-bit → 8-bit S-box at compile time.
///
/// Returns `[[u128; 2]; 8]`: one pair of 128-bit words per output bit, with
/// the 256 GF(2) coefficients packed LSB-first into `(lo, hi)`.
/// Applies the Möbius transform in-place: for each variable, XOR entries
/// whose index has that variable's bit set with the entry that has it clear.
pub(crate) const fn build_byte_sbox_anf(table: &[u8; 256]) -> [[u128; 2]; 8] {
    let mut out = [[0u128; 2]; 8];
    let mut bit_idx = 0usize;
    while bit_idx < 8 {
        let mut coeffs = [0u8; 256];
        let mut x = 0usize;
        while x < 256 {
            coeffs[x] = (table[x] >> bit_idx) & 1;
            x += 1;
        }

        // In-place Möbius transform over F2: convert truth table values into
        // ANF coefficients indexed by monomial bitmasks.
        let mut var = 0usize;
        while var < 8 {
            let stride = 1usize << var;
            let mut mask = 0usize;
            while mask < 256 {
                if mask & stride != 0 {
                    coeffs[mask] ^= coeffs[mask ^ stride];
                }
                mask += 1;
            }
            var += 1;
        }

        // Pack coefficients into (lo, hi): coefficient for monomial i → bit i.
        let mut lo = 0u128;
        let mut hi = 0u128;
        let mut monomial = 0usize;
        while monomial < 128 {
            lo |= (coeffs[monomial] as u128) << monomial;
            monomial += 1;
        }
        while monomial < 256 {
            hi |= (coeffs[monomial] as u128) << (monomial - 128);
            monomial += 1;
        }

        out[bit_idx][0] = lo;
        out[bit_idx][1] = hi;
        bit_idx += 1;
    }
    out
}

/// Compute packed ANF coefficients for a 4-bit → 4-bit S-box at compile time.
///
/// Returns `[u16; 4]`: one 16-bit word per output bit, with coefficient for
/// monomial `i` packed into bit `i`.  Same Möbius transform as
/// [`build_byte_sbox_anf`] but over a 16-entry domain.
pub(crate) const fn build_nibble_sbox_anf(table: &[u8; 16]) -> [u16; 4] {
    let mut out = [0u16; 4];
    let mut bit_idx = 0usize;
    while bit_idx < 4 {
        let mut coeffs = [0u8; 16];
        let mut x = 0usize;
        while x < 16 {
            coeffs[x] = (table[x] >> bit_idx) & 1;
            x += 1;
        }

        // Möbius transform over GF(2)^4.
        let mut var = 0usize;
        while var < 4 {
            let stride = 1usize << var;
            let mut mask = 0usize;
            while mask < 16 {
                if mask & stride != 0 {
                    coeffs[mask] ^= coeffs[mask ^ stride];
                }
                mask += 1;
            }
            var += 1;
        }

        let mut packed = 0u16;
        let mut monomial = 0usize;
        while monomial < 16 {
            packed |= (coeffs[monomial] as u16) << monomial;
            monomial += 1;
        }
        out[bit_idx] = packed;
        bit_idx += 1;
    }
    out
}

// ---------------------------------------------------------------------------
// ANF S-box evaluation (runtime)
// ---------------------------------------------------------------------------

/// Build the 256-bit subset-indicator mask for an 8-bit input `x`.
///
/// Bit `i` of the result is `1` iff `(i & x) == i`, that is, iff `i` is a
/// subset of `x`'s bits. Index `i` stands for the monomial that multiplies
/// the input bits `x_j` for which bit `j` of `i` is set, and that monomial is
/// 1 exactly on those inputs, so ANF evaluation sums coefficients over
/// exactly those indices and `parity(mask & coefficients)` gives each output
/// bit.
///
/// Built by iterative doubling without branches: start with bit 0 set (empty
/// subset).  For each bit `k` of `x`, OR the mask with itself shifted by `2^k`,
/// gated by an arithmetic all-ones/all-zeros mask derived from bit `k`. The
/// sequence of operations is the same for every input.
#[inline]
pub(crate) fn subset_mask8(x: u8) -> (u128, u128) {
    profile::bump_subset_mask8();
    let mut lo = 1u128;
    let mut hi = 0u128;

    // Bit 0 of x: subsets gain the {0} element → shift by 2^0 = 1.
    let mask0 = 0u128.wrapping_sub(u128::from(x & 1));
    let add_lo = lo << 1;
    let add_hi = (hi << 1) | (lo >> 127);
    lo |= add_lo & mask0;
    hi |= add_hi & mask0;

    // Bit 1 of x: shift by 2^1 = 2.
    let mask1 = 0u128.wrapping_sub(u128::from((x >> 1) & 1));
    let add_lo = lo << 2;
    let add_hi = (hi << 2) | (lo >> 126);
    lo |= add_lo & mask1;
    hi |= add_hi & mask1;

    // Bit 2 of x: shift by 2^2 = 4.
    let mask2 = 0u128.wrapping_sub(u128::from((x >> 2) & 1));
    let add_lo = lo << 4;
    let add_hi = (hi << 4) | (lo >> 124);
    lo |= add_lo & mask2;
    hi |= add_hi & mask2;

    // Bit 3 of x: shift by 2^3 = 8.
    let mask3 = 0u128.wrapping_sub(u128::from((x >> 3) & 1));
    let add_lo = lo << 8;
    let add_hi = (hi << 8) | (lo >> 120);
    lo |= add_lo & mask3;
    hi |= add_hi & mask3;

    // Bit 4 of x: shift by 2^4 = 16.
    let mask4 = 0u128.wrapping_sub(u128::from((x >> 4) & 1));
    let add_lo = lo << 16;
    let add_hi = (hi << 16) | (lo >> 112);
    lo |= add_lo & mask4;
    hi |= add_hi & mask4;

    // Bit 5 of x: shift by 2^5 = 32.
    let mask5 = 0u128.wrapping_sub(u128::from((x >> 5) & 1));
    let add_lo = lo << 32;
    let add_hi = (hi << 32) | (lo >> 96);
    lo |= add_lo & mask5;
    hi |= add_hi & mask5;

    // Bit 6 of x: shift by 2^6 = 64.
    let mask6 = 0u128.wrapping_sub(u128::from((x >> 6) & 1));
    let add_lo = lo << 64;
    let add_hi = (hi << 64) | (lo >> 64);
    lo |= add_lo & mask6;
    hi |= add_hi & mask6;

    // Bit 7 of x: shift by 2^7 = 128, which moves all of lo into hi.
    let mask7 = 0u128.wrapping_sub(u128::from((x >> 7) & 1));
    hi |= lo & mask7;

    (lo, hi)
}

/// XOR-parity of all 128 bits of `x` (i.e., `popcount(x) mod 2`).
///
/// Takes `count_ones` of each 64-bit half and XORs the two parities.
/// `count_ones` lowers to a hardware popcount or to a fixed, branch-free
/// bit-twiddling sequence, so no data-dependent branch or table is involved.
///
/// Used by [`eval_byte_sbox`] to compute the inner product over GF(2).
#[inline]
pub(crate) fn parity128(x: u128) -> u8 {
    profile::bump_parity128();
    let lo = x as u64;
    let hi = (x >> 64) as u64;
    ((lo.count_ones() ^ hi.count_ones()) & 1) as u8
}

/// Evaluate an 8-bit S-box from its ANF coefficients, in constant time.
///
/// Each of the 8 output bits is computed as:
///
/// ```text
/// out_bit = parity( subset_indicator(input) & anf_coefficients[bit] )
/// ```
///
/// which is the inner product of the subset mask with the packed coefficient
/// vector over GF(2).  Every input produces exactly the same sequence of AND
/// and XOR operations; there are no branches and no secret-dependent loads.
#[inline]
pub(crate) fn eval_byte_sbox(coeffs: &[[u128; 2]; 8], input: u8) -> u8 {
    profile::bump_eval_byte_sbox();
    let (active_lo, active_hi) = subset_mask8(input);
    let mut out = 0u8;
    let mut bit_idx = 0usize;
    while bit_idx < 8 {
        let coeff_lo = coeffs[bit_idx][0];
        let coeff_hi = coeffs[bit_idx][1];
        // Parity is linear: parity(a) ^ parity(b) == parity(a ^ b).
        let bit = parity128((active_lo & coeff_lo) ^ (active_hi & coeff_hi));
        out |= bit << bit_idx;
        bit_idx += 1;
    }
    out
}

/// Build the 16-bit subset-indicator mask for a 4-bit input `x` (low nibble).
///
/// Analogous to [`subset_mask8`] but over 16 monomials: bit `i` of the result
/// is `1` iff `(i & x) == i`.  Used to evaluate 4-bit → 4-bit S-boxes in ANF.
#[inline]
pub(crate) fn subset_mask4(x: u8) -> u16 {
    let mut mask = 1u16;

    // Bit 0: subsets gain {0} → shift by 1.
    let b0 = 0u16.wrapping_sub(u16::from(x & 1));
    mask |= (mask << 1) & b0;

    // Bit 1: shift by 2.
    let b1 = 0u16.wrapping_sub(u16::from((x >> 1) & 1));
    mask |= (mask << 2) & b1;

    // Bit 2: shift by 4.
    let b2 = 0u16.wrapping_sub(u16::from((x >> 2) & 1));
    mask |= (mask << 4) & b2;

    // Bit 3: shift by 8.
    let b3 = 0u16.wrapping_sub(u16::from((x >> 3) & 1));
    mask |= (mask << 8) & b3;

    mask
}

/// The parities of the sixteen nibbles as a truth table: bit `n` of
/// `0110_1001_1001_0110` is the parity of `n`.
const NIBBLE_PARITY: u16 = 0x6996;

/// XOR-parity of all 16 bits of `x` (`popcount(x) mod 2`).
///
/// Folds the word down to one nibble and reads that nibble's parity from
/// [`NIBBLE_PARITY`].
#[inline]
pub(crate) fn parity16(mut x: u16) -> u8 {
    x ^= x >> 8;
    x ^= x >> 4;
    x &= 0x0f;
    ((NIBBLE_PARITY >> x) & 1) as u8
}

/// Evaluate a 4-bit S-box from its ANF coefficients, in constant time.
///
/// Each output bit is `parity(subset_indicator(input) & coeffs[bit])` over
/// GF(2).  Same principle as [`eval_byte_sbox`] but with 16-bit words.
///
/// `input` must be in `0..16`: a debug build asserts it, and a release build
/// reads only the low nibble because [`subset_mask4`] tests bits 0 to 3 and
/// no other. Callers split bytes into nibbles before calling.
#[inline]
pub(crate) fn eval_nibble_sbox(coeffs: [u16; 4], input: u8) -> u8 {
    debug_assert!(input < 16, "eval_nibble_sbox input {input} is not a nibble");
    let active = subset_mask4(input);
    let mut out = 0u8;
    let mut bit = 0usize;
    while bit < 4 {
        out |= parity16(active & coeffs[bit]) << bit;
        bit += 1;
    }
    out
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// The packed doubling is the bytewise one on each of a word's four
    /// bytes, in both forms, for every byte value in every position.
    #[test]
    fn packed_doubling_matches_the_bytewise_one() {
        for reduction in [0x1b, 0xc3] {
            for byte in 0..=u8::MAX {
                let others = byte.wrapping_mul(0x9d).wrapping_add(0x4f);
                for position in 0..4 {
                    let mut bytes = [others; 4];
                    bytes[position] = byte;
                    let expected = bytes.map(|b| gf2_mul_x(b, u8::BITS, reduction));
                    let word = u32::from_be_bytes(bytes);
                    assert_eq!(gf2_mul_x4(word, reduction).to_be_bytes(), expected);
                    assert_eq!(gf2_mul_x4_ct(word, reduction).to_be_bytes(), expected);
                }
            }
        }
    }

    /// Every product of two bytes in the AES field and in the Kuznyechik
    /// field: the multiples of one operand, selected by the other, give what
    /// shift-and-add gives.
    #[test]
    fn product_by_a_public_operand_matches_shift_and_add_for_every_pair() {
        for reduction in [0x1b, 0xc3] {
            for c in 0..=u8::MAX {
                let multiples = gf2_multiples(c, u8::BITS, reduction);
                for b in 0..=u8::MAX {
                    assert_eq!(
                        gf2_mul_by_public_ct(multiples, b),
                        gf2_mul(c, b, u8::BITS, reduction),
                        "{c:#04x}·{b:#04x} modulo {reduction:#04x}"
                    );
                }
            }
        }
    }

    #[test]
    fn subset_mask8_zero_and_all_ones() {
        // x=0: only the empty subset (index 0) is active.
        let (lo0, hi0) = subset_mask8(0);
        assert_eq!(lo0, 1);
        assert_eq!(hi0, 0);

        // x=0xFF: every index i satisfies (i & 0xFF)==i, so all 256 bits are set.
        let (lof, hif) = subset_mask8(0xff);
        assert_eq!(lof, u128::MAX);
        assert_eq!(hif, u128::MAX);
    }

    #[test]
    fn subset_mask8_single_bit() {
        // x=0x01: subsets of {bit0} are {} and {bit0} → indices 0 and 1.
        let (lo, hi) = subset_mask8(0x01);
        assert_eq!(lo, 0b11);
        assert_eq!(hi, 0);

        // x=0x80: subsets of {bit7} are {} and {bit7} → indices 0 and 128.
        let (lo, hi) = subset_mask8(0x80);
        assert_eq!(lo, 1); // bit 0
        assert_eq!(hi, 1); // bit 128 (= bit 0 of hi)
    }

    #[test]
    fn parity_helpers_known_values() {
        assert_eq!(parity128(0), 0);
        assert_eq!(parity128(1), 1);
        assert_eq!(parity128(0b1011), 1);
        assert_eq!(parity128(u128::MAX), 0); // 128 ones → even

        assert_eq!(parity16(0), 0);
        assert_eq!(parity16(1), 1);
        assert_eq!(parity16(0b1011), 1);
        assert_eq!(parity16(0xffff), 0); // 16 ones → even
    }

    #[test]
    fn ct_lookup_u8_16_picks_exact_entry() {
        let table = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
        for i in 0u8..16 {
            assert_eq!(ct_lookup_u8_16(&table, i), i);
        }
    }

    /// Verify that ANF evaluation is functionally identical to direct table
    /// lookup for every possible input.  Uses a non-trivial S-box (the AES
    /// SubBytes table) so that neither all-zeros nor identity degeneracies
    /// can mask a bug in the Möbius transform or subset-mask logic.
    #[test]
    fn byte_sbox_anf_matches_direct_lookup_all_inputs() {
        // The AES SubBytes S-box (FIPS 197 §5.1.1), a non-linear bijection.
        #[rustfmt::skip]
        const AES_SBOX: [u8; 256] = [
            0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
            0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
            0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
            0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
            0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
            0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
            0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
            0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
            0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
            0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
            0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
            0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
            0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
            0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
            0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
            0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
        ];
        let coeffs = build_byte_sbox_anf(&AES_SBOX);
        for x in 0u8..=255 {
            assert_eq!(
                eval_byte_sbox(&coeffs, x),
                AES_SBOX[x as usize],
                "ANF mismatch at input {x:#04x}"
            );
        }
    }

    /// Timing experiment for one regression, a gross early exit: comparing
    /// equal-length slices that differ only at byte 0 must not be markedly
    /// faster than comparing ones that differ only at the last byte. An
    /// early-exit compare would finish the first case in one step and the
    /// second in `n`. The two cases are sampled alternately, `SAMPLES` times
    /// each, and the ratio of their fastest samples must stay within
    /// `TOLERANCE`. Other load on the host only lengthens a sample, so the
    /// fastest is the one closest to the work itself; an early exit shortens
    /// every sample of the first case, including its fastest.
    ///
    /// The tolerance covers cache and frequency noise, not a real early exit:
    /// with `LEN = 4096` an early exit at byte 0 would be hundreds of times
    /// faster, far outside a 25 % band. A pass does not rule out smaller
    /// differences in the timing distribution, dependence on other secret
    /// classes, another compiler's or target's code, or leakage in the
    /// operations that call this helper; it certifies no API as constant
    /// time. Run in release only (`cargo test --release --lib -- --ignored
    /// constant_time_eq_mask_has_no_gross_early_exit`); a debug build's
    /// overflow checks and unoptimised loop measure the compiler, not the
    /// algorithm.
    #[test]
    #[ignore = "release-only timing experiment"]
    fn constant_time_eq_mask_has_no_gross_early_exit() {
        use std::time::Instant;
        const LEN: usize = 4096;
        // Compares per sample: at the measured 45 ns per 4096-byte compare
        // (Apple M4 Pro, release) a sample lasts about 0.1 ms, far above
        // `Instant`'s nanosecond resolution and far below a scheduler time
        // slice of milliseconds, so most samples run uninterrupted.
        const ROUNDS: usize = 2_000;
        // Samples per case: the fastest of 101 alternating samples stayed
        // within 1.6 % of equal over ten runs at load 84 on ten cores, and 101
        // samples of both cases keep the test near 0.02 s.
        const SAMPLES: usize = 101;
        // Allowed departure of the ratio from 1: an early exit at byte 0 of a
        // 4096-byte compare would make the ratio about 1/4096, and the load
        // runs above stayed within 0.016 of 1.
        const TOLERANCE: f64 = 0.25;

        let reference = vec![0x5au8; LEN];
        let mut differs_first = reference.clone();
        differs_first[0] ^= 1;
        let mut differs_last = reference.clone();
        differs_last[LEN - 1] ^= 1;

        let time = |other: &[u8]| {
            let mut acc = 0u32;
            let start = Instant::now();
            for _ in 0..ROUNDS {
                acc = acc.wrapping_add(u32::from(constant_time_eq_mask(
                    black_box(&reference),
                    black_box(other),
                )));
            }
            let elapsed = start.elapsed().as_secs_f64();
            assert_eq!(
                acc, 0,
                "the operands differ, so every compare is a mismatch"
            );
            elapsed / ROUNDS as f64
        };

        // Warm both paths, then interleave the samples so a frequency change
        // during the run lands on both sides.
        time(&differs_first);
        time(&differs_last);
        let mut first_fastest = f64::INFINITY;
        let mut last_fastest = f64::INFINITY;
        for _ in 0..SAMPLES {
            first_fastest = first_fastest.min(time(&differs_first));
            last_fastest = last_fastest.min(time(&differs_last));
        }
        let ratio = first_fastest / last_fastest;
        eprintln!(
            "constant_time_eq_mask over {LEN} bytes, fastest of {SAMPLES} samples: \
             differs at byte 0 {:.1} ns, differs at byte {} {:.1} ns, ratio {ratio:.3}",
            first_fastest * 1e9,
            LEN - 1,
            last_fastest * 1e9
        );
        assert!(
            (ratio - 1.0).abs() <= TOLERANCE,
            "mismatch position changed the compare time: ratio {ratio:.3}"
        );
    }

    #[test]
    fn zeroize_slice_zeros_integers_and_arrays() {
        let mut bytes = [0xffu8; 7];
        let mut words = [u128::MAX; 3];
        let mut signed = [-1i32; 4];
        let mut blocks = [[0xa5u8; 16]; 3];
        zeroize_slice(&mut bytes);
        zeroize_slice(&mut words);
        zeroize_slice(&mut signed);
        zeroize_slice(&mut blocks);
        assert_eq!(bytes, [0; 7]);
        assert_eq!(words, [0; 3]);
        assert_eq!(signed, [0; 4]);
        assert_eq!(blocks, [[0; 16]; 3]);

        let mut word = u128::MAX;
        let mut block = [0xa5u8; 16];
        zeroize_value(&mut word);
        zeroize_value(&mut block);
        assert_eq!((word, block), (0, [0; 16]));
    }

    /// `increment_be` is addition of one modulo 2^(8·len): against integer
    /// arithmetic on every two-byte counter, and at the carries that run the
    /// length of a 16-byte block and off its end.
    #[test]
    fn increment_be_adds_one_modulo_the_counter_width() {
        for value in 0..=u16::MAX {
            let mut counter = value.to_be_bytes();
            increment_be(&mut counter);
            assert_eq!(u16::from_be_bytes(counter), value.wrapping_add(1));
        }
        for value in [0, 0xff, u128::from(u64::MAX), u128::MAX - 1, u128::MAX] {
            let mut counter = value.to_be_bytes();
            increment_be(&mut counter);
            assert_eq!(u128::from_be_bytes(counter), value.wrapping_add(1));
        }
        increment_be(&mut []);
    }

    /// The same against a byte-at-a-time addition, at every length up to
    /// three words and with every number of trailing `0xff` bytes, so the
    /// carry stops at each position in turn: inside a word, at a word
    /// boundary, in the bytes left at the high end, and off the end.
    #[test]
    fn increment_be_carries_to_every_position_at_every_length() {
        for len in 0..=24 {
            for ones in 0..=len {
                let mut counter = vec![0x5a_u8; len];
                counter[len - ones..].fill(0xff);

                let mut expected = counter.clone();
                let mut carry = 1u16;
                for byte in expected.iter_mut().rev() {
                    let sum = u16::from(*byte) + carry;
                    *byte = sum.to_le_bytes()[0];
                    carry = sum >> 8;
                }

                increment_be(&mut counter);
                assert_eq!(counter, expected, "length {len}, {ones} trailing 0xff");
            }
        }
    }

    /// The exhaustive check of `byte_sbox_anf_matches_direct_lookup_all_inputs`
    /// for the 4-bit ANF path, on the PRESENT S-box.
    #[test]
    fn nibble_sbox_anf_matches_direct_lookup_all_inputs() {
        const PRESENT_SBOX: [u8; 16] = [
            0xC, 0x5, 0x6, 0xB, 0x9, 0x0, 0xA, 0xD, 0x3, 0xE, 0xF, 0x8, 0x4, 0x7, 0x1, 0x2,
        ];
        let coeffs = build_nibble_sbox_anf(&PRESENT_SBOX);
        for x in 0u8..16 {
            assert_eq!(
                eval_nibble_sbox(coeffs, x),
                PRESENT_SBOX[x as usize],
                "ANF mismatch at input {x:#x}"
            );
        }
    }
}
