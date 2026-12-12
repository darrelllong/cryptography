//! The operating system's entropy source, as rustls's `SecureRandom`.
//!
//! `cryptography` has no entropy source: every operation that needs
//! randomness takes it as a parameter. A TLS endpoint needs fresh randomness
//! for every handshake, so this crate takes it from the sibling `entropy`
//! crate's [`entropy::rng::OsRng`]: `/dev/urandom` once the kernel's pool is
//! initialized, or `ProcessPrng` on Windows.

use std::sync::Mutex;

use entropy::rng::OsRng;
use rustls::crypto::{GetRandomFailed, SecureRandom};

/// The one open descriptor on the entropy source, shared by every connection.
///
/// It is opened on first use and kept. A failure to open is not remembered,
/// so the next call tries again; a failed read drops the descriptor for the
/// same reason.
static SOURCE: Mutex<Option<OsRng>> = Mutex::new(None);

/// Fill `out` from the operating system's entropy source.
///
/// Nothing is buffered: the bytes go from the kernel to `out`.
///
/// # Errors
/// [`GetRandomFailed`] if the source cannot be opened or read. `out` must
/// then be treated as unfilled.
pub fn fill(out: &mut [u8]) -> Result<(), GetRandomFailed> {
    // A panic while the lock is held leaves no partial state: the slot is
    // either an open source or `None`.
    let mut slot = SOURCE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if slot.is_none() {
        *slot = Some(OsRng::try_new().map_err(|_| GetRandomFailed)?);
    }
    let read = match slot.as_mut() {
        Some(source) => source.try_fill(out),
        None => return Err(GetRandomFailed),
    };
    if read.is_err() {
        *slot = None;
        return Err(GetRandomFailed);
    }
    Ok(())
}

/// `N` fresh bytes from the operating system.
pub(crate) fn array<const N: usize>() -> Result<[u8; N], GetRandomFailed> {
    let mut out = [0u8; N];
    fill(&mut out)?;
    Ok(out)
}

/// rustls's view of [`fill`].
#[derive(Debug)]
pub struct OsRandom;

impl SecureRandom for OsRandom {
    fn fill(&self, buf: &mut [u8]) -> Result<(), GetRandomFailed> {
        fill(buf)
    }
}
