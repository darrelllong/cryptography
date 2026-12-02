//! Apple-Silicon acceleration crate.
//!
//! This crate contains architecture-specific alternatives for selected
//! primitives (AES, GHASH, SHA-256) on `aarch64`.
//! It is strictly opt-in and must remain bit-compatible with the baseline
//! pure-Rust implementations in the main `cryptography` crate.

// Portable code both architecture crates share, under `fast/shared/`.
#[path = "../../../shared/aes_key_schedule.rs"]
mod aes_key_schedule;
#[path = "../../../shared/compare.rs"]
pub mod compare;
#[path = "../../../shared/ghash_reference.rs"]
pub mod ghash_reference;
#[path = "../../../shared/test_inputs.rs"]
pub mod test_inputs;

pub mod aes128_armv8;
pub mod aes256_armv8;
pub mod ghash_armv8;
pub mod sha256_armv8;
pub mod sha3_armv8;
