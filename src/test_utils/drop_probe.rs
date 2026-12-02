//! Drop-time wiping, observed.
//!
//! A secret-bearing value is written into storage the test owns, dropped in
//! place, and the storage is read back: before the drop it holds the secret,
//! after it every byte must be zero. Reading a dropped value's storage is
//! something only raw pointers can express, so this file is the one place
//! test code does it. The unit tests reach it through `crate::test_utils`,
//! which lets them observe types private to the crate; the integration tests
//! compile this same file through `tests/common/mod.rs`.
#![allow(unsafe_code)]

use core::mem::{size_of, MaybeUninit};
use core::ptr;

/// The bytes of a `T`'s storage before and after `drop_in_place`.
///
/// The storage is zero-filled before the value is moved in, so every byte of
/// it holds an initialised value that the read-back may observe. The typed
/// write need not copy padding, so a caller that inspects every byte asserts
/// that `size_of::<T>()` is the sum of `T`'s fields, or inspects only the
/// fields' range.
pub(crate) fn bytes_before_and_after_drop<T>(value: T) -> (Vec<u8>, Vec<u8>) {
    let mut slot = MaybeUninit::<T>::uninit();
    // SAFETY: `slot` is `size_of::<T>()` bytes of storage this function owns;
    // filling it with zero bytes and then writing a `T` into it are both
    // in-bounds writes to memory `MaybeUninit` allows to hold anything.
    unsafe {
        ptr::write_bytes(slot.as_mut_ptr().cast::<u8>(), 0, size_of::<T>());
        slot.as_mut_ptr().write(value);
    }
    let before = read_back(&slot);
    // SAFETY: `slot` holds a valid `T` written just above, and nothing reads
    // it as a `T` again; the storage stays allocated until `slot` goes out
    // of scope, so the byte reads below stay in bounds.
    unsafe { ptr::drop_in_place(slot.as_mut_ptr()) };
    let after = read_back(&slot);
    (before, after)
}

/// Every byte of the storage, read one volatile byte at a time so the reads
/// happen as written and are not reasoned about from the value's history.
fn read_back<T>(slot: &MaybeUninit<T>) -> Vec<u8> {
    let base = slot.as_ptr().cast::<u8>();
    (0..size_of::<T>())
        .map(|offset| {
            // SAFETY: `offset` is below `size_of::<T>()`, so the read is
            // inside `slot`, and every byte of `slot` was initialised by the
            // zero fill in `bytes_before_and_after_drop`.
            unsafe { ptr::read_volatile(base.add(offset)) }
        })
        .collect()
}

/// How many bytes of `T`'s storage are nonzero before and after the drop.
pub(crate) fn nonzero_bytes_before_and_after_drop<T>(value: T) -> (usize, usize) {
    let nonzero = |bytes: &[u8]| bytes.iter().filter(|&&byte| byte != 0).count();
    let (before, after) = bytes_before_and_after_drop(value);
    (nonzero(&before), nonzero(&after))
}
