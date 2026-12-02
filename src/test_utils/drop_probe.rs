//! Observe selected initialized bytes before and after destruction.
//!
//! A typed move may leave padding uninitialized. The probe never reads it:
//! callers either establish that a type has no padding or name the ranges
//! of individual primitive fields. No reference to a dropped value is made.
#![allow(unsafe_code)]

use core::mem::{size_of, MaybeUninit};
use core::ops::Range;
use core::ptr;

/// Concatenate the bytes in `ranges`, before and after dropping `value`.
///
/// # Safety
///
/// Every selected byte must be initialized both before and after `T`'s
/// destructor runs, and must be readable as a `u8` (no pointer representations).
/// Ranges must exclude padding, inactive enum storage and freed allocations.
/// Bounds are checked here; initialization is the caller's responsibility.
pub(crate) unsafe fn bytes_in_ranges_before_and_after_drop<T>(
    value: T,
    ranges: &[Range<usize>],
) -> (Vec<u8>, Vec<u8>) {
    for range in ranges {
        assert!(range.start <= range.end && range.end <= size_of::<T>());
    }
    let mut slot = MaybeUninit::new(value);
    // SAFETY: bounds were checked above; the caller guarantees initialized bytes.
    let before = unsafe { read_ranges(slot.as_ptr().cast::<u8>(), ranges) };
    // SAFETY: slot holds a valid T; it is dropped exactly once. The storage
    // remains allocated, and subsequent reads use only the caller's ranges.
    unsafe { ptr::drop_in_place(slot.as_mut_ptr()) };
    // SAFETY: the caller guarantees that the selected bytes remain initialized.
    // A fresh pointer is formed after the mutable borrow for destruction.
    let after = unsafe { read_ranges(slot.as_ptr().cast::<u8>(), ranges) };
    (before, after)
}

/// Read only in-bounds, initialized, non-pointer bytes selected by the caller.
unsafe fn read_ranges(base: *const u8, ranges: &[Range<usize>]) -> Vec<u8> {
    ranges
        .iter()
        .flat_map(|range| range.clone())
        .map(|offset| {
            // SAFETY: the caller establishes the range and initialization invariants.
            unsafe { ptr::read_volatile(base.add(offset)) }
        })
        .collect()
}

/// Observe an entire value with no padding or pointer representations.
///
/// # Safety
///
/// Every byte of T must satisfy the initialization and representation
/// requirements of [`bytes_in_ranges_before_and_after_drop`].
pub(crate) unsafe fn bytes_before_and_after_drop<T>(value: T) -> (Vec<u8>, Vec<u8>) {
    // SAFETY: the caller guarantees the contract for the entire value.
    unsafe {
        bytes_in_ranges_before_and_after_drop(value, core::slice::from_ref(&(0..size_of::<T>())))
    }
}

/// Count nonzero bytes in a value whose complete storage may be observed.
///
/// # Safety
///
/// The requirements of [`bytes_before_and_after_drop`] apply.
pub(crate) unsafe fn nonzero_bytes_before_and_after_drop<T>(value: T) -> (usize, usize) {
    // SAFETY: forwarded from the caller.
    let (before, after) = unsafe { bytes_before_and_after_drop(value) };
    let nonzero = |bytes: &[u8]| bytes.iter().filter(|&&byte| byte != 0).count();
    (nonzero(&before), nonzero(&after))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[repr(C)]
    struct Padded {
        byte: u8,
        word: u32,
    }

    impl Drop for Padded {
        fn drop(&mut self) {
            // SAFETY: both pointers address live, aligned primitive fields.
            unsafe {
                ptr::write_volatile(&mut self.byte, 0);
                ptr::write_volatile(&mut self.word, 0);
            }
        }
    }

    #[test]
    fn selected_fields_exclude_uninitialized_padding() {
        let word = core::mem::offset_of!(Padded, word);
        assert!(word > 1, "this regression exercises padding");
        // SAFETY: only the u8 and u32 fields are read; Drop writes both.
        let (before, after) = unsafe {
            bytes_in_ranges_before_and_after_drop(
                Padded {
                    byte: 0xa5,
                    word: 0xa5a5_a5a5,
                },
                &[0..1, word..word + 4],
            )
        };
        assert_eq!(before, [0xa5; 5]);
        assert_eq!(after, [0; 5]);
    }

    #[test]
    fn unwiped_control_retains_its_bytes() {
        // SAFETY: a byte array has no padding or destructor.
        let (before, after) = unsafe { bytes_before_and_after_drop([0xa5u8; 7]) };
        assert_eq!(before, after);
        assert_eq!(after, [0xa5; 7]);
    }
}
