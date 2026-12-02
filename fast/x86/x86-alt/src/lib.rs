//! x86/x86_64 acceleration crate.
//!
//! This crate currently ships the x86 backends with clear wins on our target
//! machines (AES-NI and PCLMUL-backed GHASH). It is narrower than the ARM
//! crate by design today; the public API remains stable and additional kernels
//! can be added as they clear correctness and performance gates.

// Portable code both architecture crates share, under `fast/shared/`.
#[path = "../../../shared/aes_key_schedule.rs"]
mod aes_key_schedule;
#[path = "../../../shared/compare.rs"]
pub mod compare;
#[path = "../../../shared/ghash_reference.rs"]
pub mod ghash_reference;
#[path = "../../../shared/test_inputs.rs"]
pub mod test_inputs;

pub mod aes128_x86;
pub mod aes256_x86;
pub mod ghash_x86;
