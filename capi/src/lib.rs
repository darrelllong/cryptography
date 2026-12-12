//! C interface to the post-quantum schemes of `cryptography-rs`: ML-KEM
//! (FIPS 203), ML-DSA (FIPS 204), HQC (specification v5.1) and UOV (round-3
//! specification v3.0).
//!
//! `include/cryptography.h` declares these functions for C and
//! `include/cryptography.hpp` wraps them for C++. The README beside this
//! crate is the guide; this file holds the rules the functions share.
//!
//! - Keys are opaque handles. A key is checked once, when it is built, and
//!   keeps what the library caches for it. Each `*_free` drops the handle,
//!   and a private key wipes itself as it does in Rust.
//! - Ciphertexts, signatures, shared secrets and encoded keys are caller
//!   buffers. An output buffer's length must equal the length the scheme
//!   defines, and nothing is written unless the call returns `CRY_OK`.
//! - The library has no entropy source, and neither has this interface.
//!   Every random input is a parameter, and the caller draws it from the
//!   operating system.
//! - Every function returns a status. A panic inside the library is caught
//!   and returned as `CRY_ERR_INTERNAL`.
//!
//! The parent crate denies unsafe code. A C boundary cannot: every raw
//! pointer is read or written in the few helpers at the top of this file.

use core::ffi::{c_char, c_int};
use std::panic::{catch_unwind, AssertUnwindSafe};

use cryptography::public_key::hqc::{Hqc, HqcCiphertext, HqcParameterSet};
use cryptography::public_key::ml_dsa::{MlDsa, MlDsaParameterSet, MlDsaSignature};
use cryptography::public_key::ml_kem::{MlKem, MlKemCiphertext, MlKemParameterSet};
use cryptography::public_key::uov::{Uov, UovParameterSet, UovSignature, UovVariant};
use cryptography::{zeroize_slice, Csprng};

pub use cryptography::public_key::hqc::{HqcPrivateKey, HqcPublicKey};
pub use cryptography::public_key::ml_dsa::{MlDsaPrivateKey, MlDsaPublicKey};
pub use cryptography::public_key::ml_kem::{MlKemPrivateKey, MlKemPublicKey};
pub use cryptography::public_key::uov::{UovPrivateKey, UovPublicKey};

// ===========================================================================
// Status codes
// ===========================================================================

/// Success.
pub const CRY_OK: c_int = 0;
/// A required pointer was null.
pub const CRY_ERR_NULL: c_int = 1;
/// Unknown parameter set or variant.
pub const CRY_ERR_PARAMETER_SET: c_int = 2;
/// A buffer's length is not the one the scheme defines.
pub const CRY_ERR_LENGTH: c_int = 3;
/// A key of the right length was refused by the scheme's checks.
pub const CRY_ERR_ENCODING: c_int = 4;
/// The signature does not verify.
pub const CRY_ERR_VERIFY: c_int = 5;
/// Signing gave up, as the specification allows; no signature was made.
pub const CRY_ERR_SIGN: c_int = 6;
/// An ML-DSA context longer than 255 bytes.
pub const CRY_ERR_CONTEXT: c_int = 7;
/// A panic inside the library, caught at the boundary.
pub const CRY_ERR_INTERNAL: c_int = 8;

type Status = Result<(), c_int>;

// ===========================================================================
// The pointer helpers: the only code that touches caller memory
// ===========================================================================

/// Runs `body`, turning its refusal or a panic into a status code.
fn guard(body: impl FnOnce() -> Status) -> c_int {
    match catch_unwind(AssertUnwindSafe(body)) {
        Ok(Ok(())) => CRY_OK,
        Ok(Err(code)) => code,
        Err(_) => CRY_ERR_INTERNAL,
    }
}

/// A caller's input of `len` bytes. A null pointer is allowed when `len` is 0.
///
/// # Safety
/// `ptr` must point to `len` readable bytes that outlive the call.
unsafe fn input<'a>(ptr: *const u8, len: usize) -> Result<&'a [u8], c_int> {
    if len == 0 {
        Ok(&[])
    } else if ptr.is_null() {
        Err(CRY_ERR_NULL)
    } else {
        // SAFETY: non-null, and the caller vouches for `len` readable bytes.
        Ok(unsafe { core::slice::from_raw_parts(ptr, len) })
    }
}

/// A caller's fixed-length input, such as a seed.
///
/// # Safety
/// `ptr` must be null or point to `N` readable bytes that outlive the call.
unsafe fn fixed<'a, const N: usize>(ptr: *const u8) -> Result<&'a [u8; N], c_int> {
    // SAFETY: `[u8; N]` has alignment 1, and the caller vouches for N bytes.
    unsafe { ptr.cast::<[u8; N]>().as_ref() }.ok_or(CRY_ERR_NULL)
}

/// A handle the caller passes back.
///
/// # Safety
/// `ptr` must be null or a live handle of type `T` from this library.
unsafe fn handle<'a, T>(ptr: *const T) -> Result<&'a T, c_int> {
    // SAFETY: the caller vouches that a non-null `ptr` is a live handle.
    unsafe { ptr.as_ref() }.ok_or(CRY_ERR_NULL)
}

/// Checks an output buffer before any work is done for it.
fn check_output(ptr: *mut u8, len: usize, expected: usize) -> Status {
    if len != expected {
        Err(CRY_ERR_LENGTH)
    } else if ptr.is_null() && len != 0 {
        Err(CRY_ERR_NULL)
    } else {
        Ok(())
    }
}

/// Copies `bytes` into a caller buffer that [`check_output`] accepted.
///
/// # Safety
/// `ptr` must point to `bytes.len()` writable bytes that `bytes` does not
/// overlap.
unsafe fn write(ptr: *mut u8, bytes: &[u8]) {
    if !bytes.is_empty() {
        // SAFETY: the caller vouches for the destination; the source is ours.
        unsafe { core::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr, bytes.len()) };
    }
}

/// Checks the place a new handle will be stored.
fn check_slot<T>(out: *mut *mut T) -> Status {
    if out.is_null() {
        Err(CRY_ERR_NULL)
    } else {
        Ok(())
    }
}

/// Moves `value` to the heap and stores its handle in `*out`.
///
/// # Safety
/// `out` must point to a writable pointer.
unsafe fn store<T>(out: *mut *mut T, value: T) {
    // SAFETY: the caller vouches for `out`.
    unsafe { out.write(Box::into_raw(Box::new(value))) };
}

/// Drops a handle. Null is ignored.
///
/// # Safety
/// `ptr` must be null or a live handle of type `T`, not used again.
unsafe fn release<T>(ptr: *mut T) {
    if !ptr.is_null() {
        // SAFETY: the handle came from `Box::into_raw` in `store`.
        drop(unsafe { Box::from_raw(ptr) });
    }
}

/// The caller's random bytes, handed to a library routine that draws from a
/// generator. Asking for more than the caller gave is a fault of this crate,
/// and the panic becomes `CRY_ERR_INTERNAL`.
struct CallerBytes<'a>(&'a [u8]);

impl Csprng for CallerBytes<'_> {
    fn fill_bytes(&mut self, out: &mut [u8]) {
        assert!(
            out.len() <= self.0.len(),
            "more random bytes drawn than the caller supplied"
        );
        let (head, rest) = self.0.split_at(out.len());
        out.copy_from_slice(head);
        self.0 = rest;
    }
}

/// The functions every key handle has: its parameter set, the length of its
/// encoding, the encoding, and its release. `secret` wipes the temporary
/// copy of the encoding.
macro_rules! key_handle {
    ($ty:ty, $name:literal, $id:expr, $len:expr, secret = $secret:literal,
     $set_fn:ident, $len_fn:ident, $to_fn:ident, $free_fn:ident) => {
        #[doc = concat!("The parameter set of ", $name, ", or 0 for a null handle.")]
        ///
        /// # Safety
        /// `key` must be null or a live handle.
        #[no_mangle]
        pub unsafe extern "C" fn $set_fn(key: *const $ty) -> c_int {
            // SAFETY: the caller's contract is `handle`'s.
            match unsafe { handle(key) } {
                Ok(key) => $id(key),
                Err(_) => 0,
            }
        }

        #[doc = concat!("The length in bytes of the encoding of ", $name, ", or 0 for a null handle.")]
        ///
        /// # Safety
        /// `key` must be null or a live handle.
        #[no_mangle]
        pub unsafe extern "C" fn $len_fn(key: *const $ty) -> usize {
            // SAFETY: the caller's contract is `handle`'s.
            match unsafe { handle(key) } {
                Ok(key) => $len(key),
                Err(_) => 0,
            }
        }

        #[doc = concat!("Writes the scheme's encoding of ", $name, " to `out`.")]
        ///
        /// # Safety
        /// `key` must be null or a live handle, and `out` must point to
        /// `out_len` writable bytes.
        #[no_mangle]
        pub unsafe extern "C" fn $to_fn(key: *const $ty, out: *mut u8, out_len: usize) -> c_int {
            guard(|| {
                // SAFETY: the caller's contract is `handle`'s.
                let key = unsafe { handle(key) }?;
                check_output(out, out_len, $len(key))?;
                let mut bytes = key.to_wire_bytes();
                // SAFETY: `check_output` matched the length to the encoding.
                unsafe { write(out, &bytes) };
                if $secret {
                    zeroize_slice(&mut bytes);
                }
                Ok(())
            })
        }

        #[doc = concat!("Releases ", $name, ". Null is ignored.")]
        ///
        /// # Safety
        /// `key` must be null or a live handle, and is not used again.
        #[no_mangle]
        pub unsafe extern "C" fn $free_fn(key: *mut $ty) {
            // SAFETY: the caller's contract is `release`'s.
            let _ = catch_unwind(AssertUnwindSafe(|| unsafe { release(key) }));
        }
    };
}

/// The version of this interface, a NUL-terminated string with static
/// lifetime. It is the version of `cryptography-rs` it was built from.
#[no_mangle]
pub extern "C" fn cry_version() -> *const c_char {
    concat!(env!("CARGO_PKG_VERSION"), "\0").as_ptr().cast()
}

// ===========================================================================
// ML-KEM
// ===========================================================================

fn mlkem_set(id: c_int) -> Result<MlKemParameterSet, c_int> {
    match id {
        512 => Ok(MlKemParameterSet::MlKem512),
        768 => Ok(MlKemParameterSet::MlKem768),
        1024 => Ok(MlKemParameterSet::MlKem1024),
        _ => Err(CRY_ERR_PARAMETER_SET),
    }
}

fn mlkem_id(set: MlKemParameterSet) -> c_int {
    match set {
        MlKemParameterSet::MlKem512 => 512,
        MlKemParameterSet::MlKem768 => 768,
        MlKemParameterSet::MlKem1024 => 1024,
    }
}

/// Length of an ML-KEM encapsulation key, or 0 for an unknown set.
#[no_mangle]
pub extern "C" fn cry_mlkem_public_key_len(set: c_int) -> usize {
    mlkem_set(set).map_or(0, MlKemParameterSet::public_key_len)
}

/// Length of an ML-KEM decapsulation key, or 0 for an unknown set.
#[no_mangle]
pub extern "C" fn cry_mlkem_private_key_len(set: c_int) -> usize {
    mlkem_set(set).map_or(0, MlKemParameterSet::private_key_len)
}

/// Length of an ML-KEM ciphertext, or 0 for an unknown set.
#[no_mangle]
pub extern "C" fn cry_mlkem_ciphertext_len(set: c_int) -> usize {
    mlkem_set(set).map_or(0, MlKemParameterSet::ciphertext_len)
}

/// ML-KEM.KeyGen_internal (FIPS 203 Algorithm 16) on the 64-byte seed d ‖ z.
///
/// # Safety
/// `seed` must point to 64 bytes; `public_key` and `private_key` must point
/// to writable pointers.
#[no_mangle]
pub unsafe extern "C" fn cry_mlkem_keygen(
    set: c_int,
    seed: *const u8,
    public_key: *mut *mut MlKemPublicKey,
    private_key: *mut *mut MlKemPrivateKey,
) -> c_int {
    guard(|| {
        let set = mlkem_set(set)?;
        // SAFETY: the caller vouches for 64 bytes.
        let seed = unsafe { fixed::<64>(seed) }?;
        check_slot(public_key)?;
        check_slot(private_key)?;
        let (pk, sk) = MlKem::keygen_from_seed(set, seed);
        // SAFETY: both slots were checked.
        unsafe {
            store(public_key, pk);
            store(private_key, sk);
        }
        Ok(())
    })
}

/// Reads an encapsulation key, with the type and modulus checks of FIPS 203
/// §7.2.
///
/// # Safety
/// `bytes` must point to `len` bytes; `out` must point to a writable pointer.
#[no_mangle]
pub unsafe extern "C" fn cry_mlkem_public_key_from_bytes(
    set: c_int,
    bytes: *const u8,
    len: usize,
    out: *mut *mut MlKemPublicKey,
) -> c_int {
    guard(|| {
        let set = mlkem_set(set)?;
        // SAFETY: the caller vouches for `len` bytes.
        let bytes = unsafe { input(bytes, len) }?;
        check_slot(out)?;
        if len != set.public_key_len() {
            return Err(CRY_ERR_LENGTH);
        }
        let key = MlKemPublicKey::from_wire_bytes(set, bytes).ok_or(CRY_ERR_ENCODING)?;
        // SAFETY: the slot was checked.
        unsafe { store(out, key) };
        Ok(())
    })
}

/// Reads a decapsulation key, with the checks of FIPS 203 §7.3 and the
/// pair-wise consistency test of §7.1. `check_randomness` is 32 fresh random
/// bytes: the message that test encapsulates.
///
/// # Safety
/// `bytes` must point to `len` bytes and `check_randomness` to 32; `out`
/// must point to a writable pointer.
#[no_mangle]
pub unsafe extern "C" fn cry_mlkem_private_key_from_bytes(
    set: c_int,
    bytes: *const u8,
    len: usize,
    check_randomness: *const u8,
    out: *mut *mut MlKemPrivateKey,
) -> c_int {
    guard(|| {
        let set = mlkem_set(set)?;
        // SAFETY: the caller vouches for both inputs.
        let bytes = unsafe { input(bytes, len) }?;
        let randomness = unsafe { fixed::<32>(check_randomness) }?;
        check_slot(out)?;
        if len != set.private_key_len() {
            return Err(CRY_ERR_LENGTH);
        }
        let mut rng = CallerBytes(randomness);
        let key = MlKemPrivateKey::from_wire_bytes(set, bytes, &mut rng).ok_or(CRY_ERR_ENCODING)?;
        // SAFETY: the slot was checked.
        unsafe { store(out, key) };
        Ok(())
    })
}

key_handle!(
    MlKemPublicKey,
    "an ML-KEM encapsulation key",
    |k: &MlKemPublicKey| mlkem_id(k.parameter_set()),
    |k: &MlKemPublicKey| k.parameter_set().public_key_len(),
    secret = false,
    cry_mlkem_public_key_set,
    cry_mlkem_public_key_encoded_len,
    cry_mlkem_public_key_to_bytes,
    cry_mlkem_public_key_free
);

key_handle!(
    MlKemPrivateKey,
    "an ML-KEM decapsulation key",
    |k: &MlKemPrivateKey| mlkem_id(k.parameter_set()),
    |k: &MlKemPrivateKey| k.parameter_set().private_key_len(),
    secret = true,
    cry_mlkem_private_key_set,
    cry_mlkem_private_key_encoded_len,
    cry_mlkem_private_key_to_bytes,
    cry_mlkem_private_key_free
);

/// ML-KEM.Encaps_internal (FIPS 203 Algorithm 17) with m = `randomness`, 32
/// fresh random bytes. Writes the ciphertext and the 32-byte shared secret.
///
/// # Safety
/// `public_key` must be null or a live handle; `randomness` must point to 32
/// bytes, `ciphertext` to `ciphertext_len` writable bytes and
/// `shared_secret` to 32 writable bytes.
#[no_mangle]
pub unsafe extern "C" fn cry_mlkem_encaps(
    public_key: *const MlKemPublicKey,
    randomness: *const u8,
    ciphertext: *mut u8,
    ciphertext_len: usize,
    shared_secret: *mut u8,
) -> c_int {
    guard(|| {
        // SAFETY: the caller's contract covers each pointer.
        let pk = unsafe { handle(public_key) }?;
        let randomness = unsafe { fixed::<32>(randomness) }?;
        check_output(
            ciphertext,
            ciphertext_len,
            pk.parameter_set().ciphertext_len(),
        )?;
        check_output(shared_secret, 32, 32)?;
        let (ct, ss) = MlKem::encaps_with_randomness(pk, randomness);
        let mut ss = ss.to_wire_bytes();
        // SAFETY: both buffers were checked against these lengths.
        unsafe {
            write(ciphertext, &ct.to_wire_bytes());
            write(shared_secret, &ss);
        }
        zeroize_slice(&mut ss);
        Ok(())
    })
}

/// ML-KEM.Decaps (FIPS 203 Algorithm 21). A ciphertext of the right length
/// always yields a shared secret: the implicit-rejection value when it is not
/// a valid encapsulation.
///
/// # Safety
/// `private_key` must be null or a live handle; `ciphertext` must point to
/// `ciphertext_len` bytes and `shared_secret` to 32 writable bytes.
#[no_mangle]
pub unsafe extern "C" fn cry_mlkem_decaps(
    private_key: *const MlKemPrivateKey,
    ciphertext: *const u8,
    ciphertext_len: usize,
    shared_secret: *mut u8,
) -> c_int {
    guard(|| {
        // SAFETY: the caller's contract covers each pointer.
        let sk = unsafe { handle(private_key) }?;
        let bytes = unsafe { input(ciphertext, ciphertext_len) }?;
        check_output(shared_secret, 32, 32)?;
        let ct =
            MlKemCiphertext::from_wire_bytes(sk.parameter_set(), bytes).ok_or(CRY_ERR_LENGTH)?;
        let ss = MlKem::decaps(sk, &ct).ok_or(CRY_ERR_INTERNAL)?;
        let mut ss = ss.to_wire_bytes();
        // SAFETY: the buffer was checked for 32 bytes.
        unsafe { write(shared_secret, &ss) };
        zeroize_slice(&mut ss);
        Ok(())
    })
}

// ===========================================================================
// HQC
// ===========================================================================

fn hqc_set(id: c_int) -> Result<HqcParameterSet, c_int> {
    match id {
        1 => Ok(HqcParameterSet::Hqc1),
        3 => Ok(HqcParameterSet::Hqc3),
        5 => Ok(HqcParameterSet::Hqc5),
        _ => Err(CRY_ERR_PARAMETER_SET),
    }
}

fn hqc_id(set: HqcParameterSet) -> c_int {
    match set {
        HqcParameterSet::Hqc1 => 1,
        HqcParameterSet::Hqc3 => 3,
        HqcParameterSet::Hqc5 => 5,
    }
}

/// Length of an HQC encapsulation key, or 0 for an unknown set.
#[no_mangle]
pub extern "C" fn cry_hqc_public_key_len(set: c_int) -> usize {
    hqc_set(set).map_or(0, HqcParameterSet::public_key_len)
}

/// Length of an HQC decapsulation key (the 32-byte seed), or 0 for an
/// unknown set.
#[no_mangle]
pub extern "C" fn cry_hqc_private_key_len(set: c_int) -> usize {
    hqc_set(set).map_or(0, HqcParameterSet::private_key_len)
}

/// Length of an HQC ciphertext, or 0 for an unknown set.
#[no_mangle]
pub extern "C" fn cry_hqc_ciphertext_len(set: c_int) -> usize {
    hqc_set(set).map_or(0, HqcParameterSet::ciphertext_len)
}

/// Length of the random message m that encapsulation takes (16, 24 or 32),
/// or 0 for an unknown set.
#[no_mangle]
pub extern "C" fn cry_hqc_message_len(set: c_int) -> usize {
    hqc_set(set).map_or(0, HqcParameterSet::message_len)
}

/// HQC-KEM.Keygen from the 32-byte seed, which is also the decapsulation key.
///
/// # Safety
/// `seed` must point to 32 bytes; `public_key` and `private_key` must point
/// to writable pointers.
#[no_mangle]
pub unsafe extern "C" fn cry_hqc_keygen(
    set: c_int,
    seed: *const u8,
    public_key: *mut *mut HqcPublicKey,
    private_key: *mut *mut HqcPrivateKey,
) -> c_int {
    guard(|| {
        let set = hqc_set(set)?;
        // SAFETY: the caller vouches for 32 bytes.
        let seed = unsafe { fixed::<32>(seed) }?;
        check_slot(public_key)?;
        check_slot(private_key)?;
        let (pk, sk) = Hqc::keygen_from_seed(set, seed);
        // SAFETY: both slots were checked.
        unsafe {
            store(public_key, pk);
            store(private_key, sk);
        }
        Ok(())
    })
}

/// Reads an encapsulation key. A key with a bit of s set at position n or
/// above is refused.
///
/// # Safety
/// `bytes` must point to `len` bytes; `out` must point to a writable pointer.
#[no_mangle]
pub unsafe extern "C" fn cry_hqc_public_key_from_bytes(
    set: c_int,
    bytes: *const u8,
    len: usize,
    out: *mut *mut HqcPublicKey,
) -> c_int {
    guard(|| {
        let set = hqc_set(set)?;
        // SAFETY: the caller vouches for `len` bytes.
        let bytes = unsafe { input(bytes, len) }?;
        check_slot(out)?;
        if len != set.public_key_len() {
            return Err(CRY_ERR_LENGTH);
        }
        let key = HqcPublicKey::from_wire_bytes(set, bytes).ok_or(CRY_ERR_ENCODING)?;
        // SAFETY: the slot was checked.
        unsafe { store(out, key) };
        Ok(())
    })
}

/// Reads a decapsulation key: any 32 bytes.
///
/// # Safety
/// `bytes` must point to `len` bytes; `out` must point to a writable pointer.
#[no_mangle]
pub unsafe extern "C" fn cry_hqc_private_key_from_bytes(
    set: c_int,
    bytes: *const u8,
    len: usize,
    out: *mut *mut HqcPrivateKey,
) -> c_int {
    guard(|| {
        let set = hqc_set(set)?;
        // SAFETY: the caller vouches for `len` bytes.
        let bytes = unsafe { input(bytes, len) }?;
        check_slot(out)?;
        let key = HqcPrivateKey::from_wire_bytes(set, bytes).ok_or(CRY_ERR_LENGTH)?;
        // SAFETY: the slot was checked.
        unsafe { store(out, key) };
        Ok(())
    })
}

/// Derives the encapsulation key of a decapsulation key.
///
/// # Safety
/// `private_key` must be null or a live handle; `out` must point to a
/// writable pointer.
#[no_mangle]
pub unsafe extern "C" fn cry_hqc_private_key_public_key(
    private_key: *const HqcPrivateKey,
    out: *mut *mut HqcPublicKey,
) -> c_int {
    guard(|| {
        // SAFETY: the caller's contract is `handle`'s.
        let sk = unsafe { handle(private_key) }?;
        check_slot(out)?;
        // SAFETY: the slot was checked.
        unsafe { store(out, sk.public_key()) };
        Ok(())
    })
}

key_handle!(
    HqcPublicKey,
    "an HQC encapsulation key",
    |k: &HqcPublicKey| hqc_id(k.parameter_set()),
    |k: &HqcPublicKey| k.parameter_set().public_key_len(),
    secret = false,
    cry_hqc_public_key_set,
    cry_hqc_public_key_encoded_len,
    cry_hqc_public_key_to_bytes,
    cry_hqc_public_key_free
);

key_handle!(
    HqcPrivateKey,
    "an HQC decapsulation key",
    |k: &HqcPrivateKey| hqc_id(k.parameter_set()),
    |k: &HqcPrivateKey| k.parameter_set().private_key_len(),
    secret = true,
    cry_hqc_private_key_set,
    cry_hqc_private_key_encoded_len,
    cry_hqc_private_key_to_bytes,
    cry_hqc_private_key_free
);

/// HQC-KEM.Encaps with the caller's randomness. `message` is the secret
/// random value m of `cry_hqc_message_len` bytes, not application data, and
/// `salt` is 16 bytes; both must be fresh and uniformly random for every
/// call. Writes the ciphertext and the 32-byte shared secret.
///
/// # Safety
/// `public_key` must be null or a live handle; `message` must point to
/// `message_len` bytes, `salt` to 16, `ciphertext` to `ciphertext_len`
/// writable bytes and `shared_secret` to 32 writable bytes.
#[no_mangle]
pub unsafe extern "C" fn cry_hqc_encaps(
    public_key: *const HqcPublicKey,
    message: *const u8,
    message_len: usize,
    salt: *const u8,
    ciphertext: *mut u8,
    ciphertext_len: usize,
    shared_secret: *mut u8,
) -> c_int {
    guard(|| {
        // SAFETY: the caller's contract covers each pointer.
        let pk = unsafe { handle(public_key) }?;
        let message = unsafe { input(message, message_len) }?;
        let salt = unsafe { fixed::<16>(salt) }?;
        check_output(
            ciphertext,
            ciphertext_len,
            pk.parameter_set().ciphertext_len(),
        )?;
        check_output(shared_secret, 32, 32)?;
        let (ct, ss) = Hqc::encaps_with_randomness(pk, message, salt).ok_or(CRY_ERR_LENGTH)?;
        let mut ss = ss.to_wire_bytes();
        // SAFETY: both buffers were checked against these lengths.
        unsafe {
            write(ciphertext, &ct.to_wire_bytes());
            write(shared_secret, &ss);
        }
        zeroize_slice(&mut ss);
        Ok(())
    })
}

/// HQC-KEM.Decaps. A ciphertext of the right length always yields a shared
/// secret: the implicit-rejection key when re-encryption does not reproduce
/// it.
///
/// # Safety
/// `private_key` must be null or a live handle; `ciphertext` must point to
/// `ciphertext_len` bytes and `shared_secret` to 32 writable bytes.
#[no_mangle]
pub unsafe extern "C" fn cry_hqc_decaps(
    private_key: *const HqcPrivateKey,
    ciphertext: *const u8,
    ciphertext_len: usize,
    shared_secret: *mut u8,
) -> c_int {
    guard(|| {
        // SAFETY: the caller's contract covers each pointer.
        let sk = unsafe { handle(private_key) }?;
        let bytes = unsafe { input(ciphertext, ciphertext_len) }?;
        check_output(shared_secret, 32, 32)?;
        let ct = HqcCiphertext::from_wire_bytes(sk.parameter_set(), bytes).ok_or(CRY_ERR_LENGTH)?;
        let ss = Hqc::decaps(sk, &ct).ok_or(CRY_ERR_INTERNAL)?;
        let mut ss = ss.to_wire_bytes();
        // SAFETY: the buffer was checked for 32 bytes.
        unsafe { write(shared_secret, &ss) };
        zeroize_slice(&mut ss);
        Ok(())
    })
}

// ===========================================================================
// ML-DSA
// ===========================================================================

fn mldsa_set(id: c_int) -> Result<MlDsaParameterSet, c_int> {
    match id {
        44 => Ok(MlDsaParameterSet::MlDsa44),
        65 => Ok(MlDsaParameterSet::MlDsa65),
        87 => Ok(MlDsaParameterSet::MlDsa87),
        _ => Err(CRY_ERR_PARAMETER_SET),
    }
}

fn mldsa_id(set: MlDsaParameterSet) -> c_int {
    match set {
        MlDsaParameterSet::MlDsa44 => 44,
        MlDsaParameterSet::MlDsa65 => 65,
        MlDsaParameterSet::MlDsa87 => 87,
    }
}

/// Length of an ML-DSA public key, or 0 for an unknown set.
#[no_mangle]
pub extern "C" fn cry_mldsa_public_key_len(set: c_int) -> usize {
    mldsa_set(set).map_or(0, MlDsaParameterSet::public_key_len)
}

/// Length of an ML-DSA private key, or 0 for an unknown set.
#[no_mangle]
pub extern "C" fn cry_mldsa_private_key_len(set: c_int) -> usize {
    mldsa_set(set).map_or(0, MlDsaParameterSet::private_key_len)
}

/// Length of an ML-DSA signature, or 0 for an unknown set.
#[no_mangle]
pub extern "C" fn cry_mldsa_signature_len(set: c_int) -> usize {
    mldsa_set(set).map_or(0, MlDsaParameterSet::signature_len)
}

/// ML-DSA.KeyGen_internal (FIPS 204 Algorithm 6) on the 32-byte seed ξ.
///
/// # Safety
/// `seed` must point to 32 bytes; `public_key` and `private_key` must point
/// to writable pointers.
#[no_mangle]
pub unsafe extern "C" fn cry_mldsa_keygen(
    set: c_int,
    seed: *const u8,
    public_key: *mut *mut MlDsaPublicKey,
    private_key: *mut *mut MlDsaPrivateKey,
) -> c_int {
    guard(|| {
        let set = mldsa_set(set)?;
        // SAFETY: the caller vouches for 32 bytes.
        let seed = unsafe { fixed::<32>(seed) }?;
        check_slot(public_key)?;
        check_slot(private_key)?;
        let (pk, sk) = MlDsa::keygen_from_seed(set, seed);
        // SAFETY: both slots were checked.
        unsafe {
            store(public_key, pk);
            store(private_key, sk);
        }
        Ok(())
    })
}

/// Reads a public key. Every byte string of the right length is one.
///
/// # Safety
/// `bytes` must point to `len` bytes; `out` must point to a writable pointer.
#[no_mangle]
pub unsafe extern "C" fn cry_mldsa_public_key_from_bytes(
    set: c_int,
    bytes: *const u8,
    len: usize,
    out: *mut *mut MlDsaPublicKey,
) -> c_int {
    guard(|| {
        let set = mldsa_set(set)?;
        // SAFETY: the caller vouches for `len` bytes.
        let bytes = unsafe { input(bytes, len) }?;
        check_slot(out)?;
        let key = MlDsaPublicKey::from_wire_bytes(set, bytes).ok_or(CRY_ERR_LENGTH)?;
        // SAFETY: the slot was checked.
        unsafe { store(out, key) };
        Ok(())
    })
}

/// Reads a private key. A key whose s1 or s2 is out of range, or whose t0 or
/// tr is not the one its other fields produce, is refused.
///
/// # Safety
/// `bytes` must point to `len` bytes; `out` must point to a writable pointer.
#[no_mangle]
pub unsafe extern "C" fn cry_mldsa_private_key_from_bytes(
    set: c_int,
    bytes: *const u8,
    len: usize,
    out: *mut *mut MlDsaPrivateKey,
) -> c_int {
    guard(|| {
        let set = mldsa_set(set)?;
        // SAFETY: the caller vouches for `len` bytes.
        let bytes = unsafe { input(bytes, len) }?;
        check_slot(out)?;
        if len != set.private_key_len() {
            return Err(CRY_ERR_LENGTH);
        }
        let key = MlDsaPrivateKey::from_wire_bytes(set, bytes).ok_or(CRY_ERR_ENCODING)?;
        // SAFETY: the slot was checked.
        unsafe { store(out, key) };
        Ok(())
    })
}

key_handle!(
    MlDsaPublicKey,
    "an ML-DSA public key",
    |k: &MlDsaPublicKey| mldsa_id(k.parameter_set()),
    |k: &MlDsaPublicKey| k.parameter_set().public_key_len(),
    secret = false,
    cry_mldsa_public_key_set,
    cry_mldsa_public_key_encoded_len,
    cry_mldsa_public_key_to_bytes,
    cry_mldsa_public_key_free
);

key_handle!(
    MlDsaPrivateKey,
    "an ML-DSA private key",
    |k: &MlDsaPrivateKey| mldsa_id(k.parameter_set()),
    |k: &MlDsaPrivateKey| k.parameter_set().private_key_len(),
    secret = true,
    cry_mldsa_private_key_set,
    cry_mldsa_private_key_encoded_len,
    cry_mldsa_private_key_to_bytes,
    cry_mldsa_private_key_free
);

/// ML-DSA.Sign (FIPS 204 Algorithm 2) with the caller's context and `rnd`.
/// `randomness` is 32 bytes: fresh random bytes give the hedged variant and
/// 32 zero bytes give the deterministic one. The context is at most 255
/// bytes and may be empty.
///
/// # Safety
/// `private_key` must be null or a live handle; `message` must point to
/// `message_len` bytes, `context` to `context_len`, `randomness` to 32 and
/// `signature` to `signature_len` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn cry_mldsa_sign(
    private_key: *const MlDsaPrivateKey,
    message: *const u8,
    message_len: usize,
    context: *const u8,
    context_len: usize,
    randomness: *const u8,
    signature: *mut u8,
    signature_len: usize,
) -> c_int {
    guard(|| {
        // SAFETY: the caller's contract covers each pointer.
        let sk = unsafe { handle(private_key) }?;
        let message = unsafe { input(message, message_len) }?;
        let context = unsafe { input(context, context_len) }?;
        let randomness = unsafe { fixed::<32>(randomness) }?;
        check_output(signature, signature_len, sk.parameter_set().signature_len())?;
        if context.len() > 255 {
            return Err(CRY_ERR_CONTEXT);
        }
        let sig = MlDsa::sign_with_randomness_and_context(sk, message, randomness, context)
            .ok_or(CRY_ERR_SIGN)?;
        // SAFETY: the buffer was checked against the signature length.
        unsafe { write(signature, &sig.to_wire_bytes()) };
        Ok(())
    })
}

/// ML-DSA.Verify (FIPS 204 Algorithm 3). Returns `CRY_OK` for a valid
/// signature and `CRY_ERR_VERIFY` for anything else that has the form of a
/// signature check: a wrong length, a malformed hint, or a signature that
/// does not verify.
///
/// # Safety
/// `public_key` must be null or a live handle; `message` must point to
/// `message_len` bytes, `context` to `context_len` and `signature` to
/// `signature_len`.
#[no_mangle]
pub unsafe extern "C" fn cry_mldsa_verify(
    public_key: *const MlDsaPublicKey,
    message: *const u8,
    message_len: usize,
    context: *const u8,
    context_len: usize,
    signature: *const u8,
    signature_len: usize,
) -> c_int {
    guard(|| {
        // SAFETY: the caller's contract covers each pointer.
        let pk = unsafe { handle(public_key) }?;
        let message = unsafe { input(message, message_len) }?;
        let context = unsafe { input(context, context_len) }?;
        let signature = unsafe { input(signature, signature_len) }?;
        if context.len() > 255 {
            return Err(CRY_ERR_CONTEXT);
        }
        let sig =
            MlDsaSignature::from_wire_bytes(pk.parameter_set(), signature).ok_or(CRY_ERR_VERIFY)?;
        match MlDsa::verify_with_context(pk, message, &sig, context) {
            Some(true) => Ok(()),
            _ => Err(CRY_ERR_VERIFY),
        }
    })
}

// ===========================================================================
// UOV
// ===========================================================================

fn uov_set(id: c_int) -> Result<UovParameterSet, c_int> {
    match id {
        1 => Ok(UovParameterSet::UovIp),
        2 => Ok(UovParameterSet::UovIs),
        3 => Ok(UovParameterSet::UovIII),
        5 => Ok(UovParameterSet::UovV),
        _ => Err(CRY_ERR_PARAMETER_SET),
    }
}

fn uov_id(set: UovParameterSet) -> c_int {
    match set {
        UovParameterSet::UovIp => 1,
        UovParameterSet::UovIs => 2,
        UovParameterSet::UovIII => 3,
        UovParameterSet::UovV => 5,
    }
}

fn uov_variant(id: c_int) -> Result<UovVariant, c_int> {
    match id {
        0 => Ok(UovVariant::Classic),
        1 => Ok(UovVariant::Pkc),
        2 => Ok(UovVariant::PkcSkc),
        _ => Err(CRY_ERR_PARAMETER_SET),
    }
}

fn uov_public_len(key: &UovPublicKey) -> usize {
    let variant = if key.is_compressed() {
        UovVariant::Pkc
    } else {
        UovVariant::Classic
    };
    key.parameter_set().public_key_len(variant)
}

fn uov_private_len(key: &UovPrivateKey) -> usize {
    let variant = if key.is_compact() {
        UovVariant::PkcSkc
    } else {
        UovVariant::Classic
    };
    key.parameter_set().private_key_len(variant)
}

/// Length of a UOV public key in the form `variant` stores, or 0 for an
/// unknown set or variant.
#[no_mangle]
pub extern "C" fn cry_uov_public_key_len(set: c_int, variant: c_int) -> usize {
    match (uov_set(set), uov_variant(variant)) {
        (Ok(set), Ok(variant)) => set.public_key_len(variant),
        _ => 0,
    }
}

/// Length of a UOV secret key in the form `variant` stores, or 0 for an
/// unknown set or variant.
#[no_mangle]
pub extern "C" fn cry_uov_private_key_len(set: c_int, variant: c_int) -> usize {
    match (uov_set(set), uov_variant(variant)) {
        (Ok(set), Ok(variant)) => set.private_key_len(variant),
        _ => 0,
    }
}

/// Length of a UOV signature, or 0 for an unknown set.
#[no_mangle]
pub extern "C" fn cry_uov_signature_len(set: c_int) -> usize {
    uov_set(set).map_or(0, UovParameterSet::signature_len)
}

/// UOV.KeyGen from the 32-byte seed_sk, with the keys in the forms `variant`
/// stores.
///
/// # Safety
/// `seed` must point to 32 bytes; `public_key` and `private_key` must point
/// to writable pointers.
#[no_mangle]
pub unsafe extern "C" fn cry_uov_keygen(
    set: c_int,
    variant: c_int,
    seed: *const u8,
    public_key: *mut *mut UovPublicKey,
    private_key: *mut *mut UovPrivateKey,
) -> c_int {
    guard(|| {
        let set = uov_set(set)?;
        let variant = uov_variant(variant)?;
        // SAFETY: the caller vouches for 32 bytes.
        let seed = unsafe { fixed::<32>(seed) }?;
        check_slot(public_key)?;
        check_slot(private_key)?;
        let (pk, sk) = Uov::keygen_from_seed(set, variant, seed);
        // SAFETY: both slots were checked.
        unsafe {
            store(public_key, pk);
            store(private_key, sk);
        }
        Ok(())
    })
}

/// Reads a public key, expanded or compressed; the length says which.
///
/// # Safety
/// `bytes` must point to `len` bytes; `out` must point to a writable pointer.
#[no_mangle]
pub unsafe extern "C" fn cry_uov_public_key_from_bytes(
    set: c_int,
    bytes: *const u8,
    len: usize,
    out: *mut *mut UovPublicKey,
) -> c_int {
    guard(|| {
        let set = uov_set(set)?;
        // SAFETY: the caller vouches for `len` bytes.
        let bytes = unsafe { input(bytes, len) }?;
        check_slot(out)?;
        let key = UovPublicKey::from_wire_bytes(set, bytes).ok_or(CRY_ERR_LENGTH)?;
        // SAFETY: the slot was checked.
        unsafe { store(out, key) };
        Ok(())
    })
}

/// Reads a secret key, expanded or compact; the length says which. An
/// expanded key that is not UOV.ExpandSK of the seed it begins with is
/// refused.
///
/// # Safety
/// `bytes` must point to `len` bytes; `out` must point to a writable pointer.
#[no_mangle]
pub unsafe extern "C" fn cry_uov_private_key_from_bytes(
    set: c_int,
    bytes: *const u8,
    len: usize,
    out: *mut *mut UovPrivateKey,
) -> c_int {
    guard(|| {
        let set = uov_set(set)?;
        // SAFETY: the caller vouches for `len` bytes.
        let bytes = unsafe { input(bytes, len) }?;
        check_slot(out)?;
        if len != set.private_key_len(UovVariant::Classic)
            && len != set.private_key_len(UovVariant::PkcSkc)
        {
            return Err(CRY_ERR_LENGTH);
        }
        let key = UovPrivateKey::from_wire_bytes(set, bytes).ok_or(CRY_ERR_ENCODING)?;
        // SAFETY: the slot was checked.
        unsafe { store(out, key) };
        Ok(())
    })
}

/// UOV.ExpandPK: a new handle holding the expanded form of `public_key`.
///
/// # Safety
/// `public_key` must be null or a live handle; `out` must point to a
/// writable pointer.
#[no_mangle]
pub unsafe extern "C" fn cry_uov_public_key_expand(
    public_key: *const UovPublicKey,
    out: *mut *mut UovPublicKey,
) -> c_int {
    guard(|| {
        // SAFETY: the caller's contract is `handle`'s.
        let pk = unsafe { handle(public_key) }?;
        check_slot(out)?;
        // SAFETY: the slot was checked.
        unsafe { store(out, pk.expand()) };
        Ok(())
    })
}

/// UOV.ExpandSK: a new handle holding the expanded form of `private_key`.
///
/// # Safety
/// `private_key` must be null or a live handle; `out` must point to a
/// writable pointer.
#[no_mangle]
pub unsafe extern "C" fn cry_uov_private_key_expand(
    private_key: *const UovPrivateKey,
    out: *mut *mut UovPrivateKey,
) -> c_int {
    guard(|| {
        // SAFETY: the caller's contract is `handle`'s.
        let sk = unsafe { handle(private_key) }?;
        check_slot(out)?;
        // SAFETY: the slot was checked.
        unsafe { store(out, sk.expand()) };
        Ok(())
    })
}

/// A new handle holding the compact form (the seed) of `private_key`.
///
/// # Safety
/// `private_key` must be null or a live handle; `out` must point to a
/// writable pointer.
#[no_mangle]
pub unsafe extern "C" fn cry_uov_private_key_compact(
    private_key: *const UovPrivateKey,
    out: *mut *mut UovPrivateKey,
) -> c_int {
    guard(|| {
        // SAFETY: the caller's contract is `handle`'s.
        let sk = unsafe { handle(private_key) }?;
        check_slot(out)?;
        // SAFETY: the slot was checked.
        unsafe { store(out, sk.compact()) };
        Ok(())
    })
}

key_handle!(
    UovPublicKey,
    "a UOV public key",
    |k: &UovPublicKey| uov_id(k.parameter_set()),
    uov_public_len,
    secret = false,
    cry_uov_public_key_set,
    cry_uov_public_key_encoded_len,
    cry_uov_public_key_to_bytes,
    cry_uov_public_key_free
);

key_handle!(
    UovPrivateKey,
    "a UOV secret key",
    |k: &UovPrivateKey| uov_id(k.parameter_set()),
    uov_private_len,
    secret = true,
    cry_uov_private_key_set,
    cry_uov_private_key_encoded_len,
    cry_uov_private_key_to_bytes,
    cry_uov_private_key_free
);

/// UOV.Sign with the caller's 16-byte salt, which must be fresh and
/// uniformly random for every signature.
///
/// # Safety
/// `private_key` must be null or a live handle; `message` must point to
/// `message_len` bytes, `salt` to 16 and `signature` to `signature_len`
/// writable bytes.
#[no_mangle]
pub unsafe extern "C" fn cry_uov_sign(
    private_key: *const UovPrivateKey,
    message: *const u8,
    message_len: usize,
    salt: *const u8,
    signature: *mut u8,
    signature_len: usize,
) -> c_int {
    guard(|| {
        // SAFETY: the caller's contract covers each pointer.
        let sk = unsafe { handle(private_key) }?;
        let message = unsafe { input(message, message_len) }?;
        let salt = unsafe { fixed::<16>(salt) }?;
        check_output(signature, signature_len, sk.parameter_set().signature_len())?;
        let sig = Uov::sign_with_salt(sk, message, salt).ok_or(CRY_ERR_SIGN)?;
        // SAFETY: the buffer was checked against the signature length.
        unsafe { write(signature, &sig.to_wire_bytes()) };
        Ok(())
    })
}

/// UOV.Verify. Returns `CRY_OK` for a valid signature and `CRY_ERR_VERIFY`
/// for a wrong length or a signature that does not verify.
///
/// # Safety
/// `public_key` must be null or a live handle; `message` must point to
/// `message_len` bytes and `signature` to `signature_len`.
#[no_mangle]
pub unsafe extern "C" fn cry_uov_verify(
    public_key: *const UovPublicKey,
    message: *const u8,
    message_len: usize,
    signature: *const u8,
    signature_len: usize,
) -> c_int {
    guard(|| {
        // SAFETY: the caller's contract covers each pointer.
        let pk = unsafe { handle(public_key) }?;
        let message = unsafe { input(message, message_len) }?;
        let signature = unsafe { input(signature, signature_len) }?;
        let sig =
            UovSignature::from_wire_bytes(pk.parameter_set(), signature).ok_or(CRY_ERR_VERIFY)?;
        if Uov::verify(pk, message, &sig) {
            Ok(())
        } else {
            Err(CRY_ERR_VERIFY)
        }
    })
}
