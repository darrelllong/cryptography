# Deterministic cryptographic generators

This module turns caller-supplied secret seed material into pseudorandom bytes.
It does not obtain entropy, run entropy-source health tests, or automatically
recover after its state is compromised. The sibling
[rng-entropy](https://github.com/darrelllong/entropy) package (library `entropy`)
owns OS seeding, per-thread adapters, sampling and statistical batteries.

## Mechanisms and input contracts

| Implementation | Construction | Instantiate / reseed input | Generate contract |
|---|---|---|---|
| [CtrDrbg](ctr_drbg.rs) | SP 800-90A Rev. 1 §10.2.1, AES-256, **no derivation function** | 48-byte conditioned entropy/seed material; personalization and additional input at most 48 bytes | At most 65,536 bytes per `generate`; panics on excessive request, additional input or reseed counter |
| [HashDrbg](hash_drbg.rs) | §10.1.1, SHA-256; V and C each 440 bits, plus a reseed counter | At least 32 entropy bytes and 16 nonce bytes at instantiate; at least 32 entropy bytes at reseed | `Result<(), DrbgError>`; maximum 65,536 bytes per `generate` |
| [HmacDrbg](hmac_drbg.rs) | §10.1.2, HMAC-SHA-256 | Same minimum lengths as HashDrbg | Same error contract as HashDrbg |
| [FastKeyErasure](fast_key_erasure.rs) | Bernstein's ChaCha20 fast-key-erasure construction | `new([u8; 32])`; `reseed(&[u8; 32])` | Continuous byte stream; each refill reserves 32 of 512 bytes as the next key |

CTR_DRBG's no-DF input is the conditioned seed material specified by the
standard. Personalization and additional input have separate parameters.

`CtrDrbgAes256` uses table-driven AES; `CtrDrbgAes256Ct` uses the software
constant-time AES. They are aliases of `CtrDrbg<C>`, whose sealed
`CtrDrbgCipher` bound admits `Aes256` and `Aes256Ct`. They produce identical
bytes from identical calls and use encrypt-only key schedules. HashDrbg and
HmacDrbg return `InputTooShort` for
undersized entropy/nonce input, `RequestTooLarge` for oversized requests, and
`ReseedRequired` after the 2^48-request reseed interval. Rejected calls leave
state and output unchanged. CTR_DRBG enforces the same request interval with
assertions instead of `DrbgError`.

`MAX_REQUEST_BYTES` and `RESEED_INTERVAL` name those bounds.
`hash_drbg::SEEDLEN` is 55 bytes; FastKeyErasure's `REFILL` and `KEY` are
512 and 32 bytes.

## A request boundary is part of the input

Every SP 800-90A `generate` updates the state after producing output, including
an empty request. Thus `generate(64 bytes)` and two `generate(32 bytes)` calls
are different experiments. The `Csprng::fill_bytes` adapters split buffers into
requests of at most 65,536 bytes; an empty `fill_bytes` makes no request. The
adapters cannot return errors and panic when a reseed is required. Call the
fallible HashDrbg/HmacDrbg `generate` APIs when the application needs to handle
that condition directly.

```rust
use cryptography::{HashDrbg, DrbgError};

// Fixed fixtures, not production entropy.
let mut rng = HashDrbg::instantiate(&[0x71; 32], &[0x23; 16], b"example/v1")
    .expect("input lengths");
let mut key = [0u8; 32];
rng.generate(&mut key, b"record key").unwrap();
let mut oversized = vec![0xa5; 65_537];
assert_eq!(rng.generate(&mut oversized, b""), Err(DrbgError::RequestTooLarge));
assert!(oversized.iter().all(|&b| b == 0xa5));
```

`Csprng::fill_bytes` and FastKeyErasure's `fill` **overwrite** the destination.
This differs from `StreamCipher::fill`, which XORs with its existing contents.

## Fast key erasure and ownership

FastKeyErasure replaces its key before returning refill output. Of a 512-byte
ChaCha20 block batch, 32 bytes become the next key and 480 become output.
Served bytes are erased from its buffer; arbitrary request splitting preserves
its output stream. `next_u32` and `next_u64` interpret bytes in little endian
order, including its `Csprng::next_u64` implementation. The three DRBGs inherit
the trait's **big endian** `next_u64` default. Reseeding XORs fresh material
into the key and discards unserved bytes,
so subsequent output no longer continues the previous stream.

Erasing old state limits recovery of earlier output from a later state snapshot.
The snapshot still exposes the current key and unserved buffered output, and
therefore future output until sufficient fresh secret entropy is incorporated.

```rust
use cryptography::FastKeyErasure;

let mut whole = FastKeyErasure::new([0x42; 32]);
let mut split = FastKeyErasure::new([0x42; 32]);
let mut a = [0u8; 600];
let mut b = [0u8; 600];
whole.fill(&mut a);
split.fill(&mut b[..13]);
split.fill(&mut b[13..]);
assert_eq!(a, b);
```

All four mechanisms wipe owned state on drop. CTR_DRBG's `new_wiping` and
`reseed_wiping` also clear the supplied mutable 48-byte array; ordinary borrowed
inputs and application output buffers remain the caller's responsibility.
Use [HKDF](../hash/README.md#hkdf-is-a-key-derivation-interface) when the task is
deriving context-separated keys from existing key material, rather than driving
a stateful generator.

## Evidence and changes

The DRBGVS replay lives in [kat_ctr_drbg.rs](../../tests/kat_ctr_drbg.rs);
HashDrbg and HmacDrbg replay CAVP vectors in
[kat_hash_hmac_drbg.rs](../../tests/kat_hash_hmac_drbg.rs), with refusal tests
beside their implementations.
FastKeyErasure tests cover request splitting, served-byte erasure, reseeding
and deterministic agreement across processes. Process/fork detection belongs
to rng-entropy's adapters; this core does not reseed itself after a fork.
A refactor must preserve both the bytes and the sequence of
state updates: a matching first block alone is insufficient. See
[VALIDATION.md](../../VALIDATION.md) for the memory and timing checks.
