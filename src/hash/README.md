# Hashes, XOFs, MACs and key derivation

The fixed-output `Digest` trait and the absorbing/squeezing `Xof` trait live in
[mod.rs](mod.rs). HMAC and HKDF share these interfaces; they do not duplicate
each hash's compression function. All sizes below are **bytes**.

| Source | Types | Output | Input block / sponge rate |
|---|---|---|---|
| [md5.rs](md5.rs) | `Md5` | 16 | 64 |
| [ripemd160.rs](ripemd160.rs) | `Ripemd160` | 20 | 64 |
| [sha1.rs](sha1.rs) | `Sha1` | 20 | 64 |
| [sha2.rs](sha2.rs) | `Sha224`, `Sha256` | 28, 32 | 64 |
| [sha2.rs](sha2.rs) | `Sha384`, `Sha512`, `Sha512_224`, `Sha512_256` | 48, 64, 28, 32 | 128 |
| [sha3.rs](sha3.rs) | `Sha3_224`, `Sha3_256`, `Sha3_384`, `Sha3_512` | 28, 32, 48, 64 | 144, 136, 104, 72 |
| [sha3.rs](sha3.rs) | `Shake128`, `Shake256` | Caller chooses | 168, 136 |

These names identify distinct algorithms. SHA-512/256 uses its specified IV;
it is not a truncation of ordinary SHA-512. MD5 and SHA-1 remain for legacy
compatibility and vector reproduction, not collision-resistant signatures.

## Hash state lifecycle

`update` absorbs bytes and may be split at any boundary. Concrete hash types'
`finalize(self)` returns a fixed-size array and consumes the state. The trait's
`finalize_into(self, out)` instead writes into an exactly `OUTPUT_LEN`-byte
slice, panicking for a different size. `Digest::finalize_reset(&mut self, out)`
wipes the consumed state and reinitializes it for a new message. Concrete
inherent `finalize_reset()` methods return arrays instead.

```rust
use cryptography::{Digest, Sha256};

let mut hash = Sha256::new();
hash.update(b"first");
let mut out = [0u8; 32];
Digest::finalize_reset(&mut hash, &mut out);
assert_eq!(out, Sha256::digest(b"first"));
hash.update(b"second");
assert_eq!(hash.finalize(), Sha256::digest(b"second"));
```

[block_buffer.rs](block_buffer.rs) shares full-block dispatch across the hash
families. The Merkle–Damgård core also shares padding and length accounting;
each family still supplies its IV, compression, word order and length-field
width. Keccak shares buffering but retains sponge padding and squeezing. The
`arm-sha3` feature adds runtime-detected FEAT_SHA3 permutation code with a
portable fallback; it does not change digest bytes or this state machine.

Hash states can contain application secrets, particularly when cloned inside
HMAC. Owned states are wiped on drop. `zeroize` erases state; use `new` or
`finalize_reset` to start a valid new hash rather than treating zeroization as
initialization.

## SHAKE has an irreversible phase transition

The first `squeeze`, even with an empty output buffer, ends absorption. Further
`squeeze` calls continue the same output stream. `update` after that transition
panics. Output length is not encoded in the input: a short output is a prefix
of a longer output from the same input.

```rust
use cryptography::{Shake256, Xof};

let mut xof = Shake256::new();
xof.update(b"example/v1");
let mut split = [0u8; 64];
xof.squeeze(&mut split[..17]);
xof.squeeze(&mut split[17..]);
let mut whole = [0u8; 64];
Shake256::digest(b"example/v1", &mut whole);
assert_eq!(split, whole);
```

## Authentication is a separate construction

[Hmac](hmac.rs) implements RFC 2104 with any in-tree `Digest`. Keys longer
than the hash's block size are hashed before constructing the inner and outer
pads. `compute` returns a full-length tag; `verify` accepts exactly that length
and compares tag bytes through the masked equality helper. Length rejection
does not promise to hide the public tag length.

```rust
use cryptography::{Hmac, Sha256};

let key = [0x5a; 32]; // fixture
let tag = Hmac::<Sha256>::compute(&key, b"record");
assert!(Hmac::<Sha256>::verify(&key, b"record", &tag));
assert!(!Hmac::<Sha256>::verify(&key, b"changed", &tag));
assert!(!Hmac::<Sha256>::verify(&key, b"record", &tag[..16]));
```

Raw `H(secret || message)` is not this API's MAC. MD5, RIPEMD-160, SHA-1 and
full-output SHA-2 variants expose the Merkle–Damgård length-extension problem;
truncating a digest changes that attack's cost, not the need for a defined MAC.
SHA-3 and SHAKE avoid that structural extension, but swapping in a sponge does
not by itself specify a keyed authentication protocol. Use HMAC or the keyed
construction required by the protocol.

## HKDF is a key-derivation interface

[Hkdf](hkdf.rs) follows RFC 5869. `extract(salt, ikm)` produces a PRK;
`None` salt means a hash-output-sized zero salt. `from_prk` imports **exactly**
`H::OUTPUT_LEN` bytes in this implementation and returns `None` otherwise.
`expand(info, out)` refuses output beyond `255 * H::OUTPUT_LEN` bytes before
changing the buffer. For SHA-256 the limit is 8,160 bytes. Expansion starts
from block one each call: it is not a stream cursor. `derive` combines extract
and expand, returning `Option<Vec<u8>>`; validate an untrusted requested
length before using that allocating convenience method.

```rust
use cryptography::{Hkdf, Sha256};

let hkdf = Hkdf::<Sha256>::extract(Some(b"protocol salt"), &[0x42; 32]);
let mut send = [0u8; 32];
let mut receive = [0u8; 32];
assert!(hkdf.expand(b"example/v1/client-to-server", &mut send));
assert!(hkdf.expand(b"example/v1/server-to-client", &mut receive));
assert_ne!(send, receive);
let mut excessive = vec![0xa5; 8_161];
assert!(!hkdf.expand(b"", &mut excessive));
assert!(excessive.iter().all(|&b| b == 0xa5));
```

Agree the labels, transcript encoding and roles at the protocol level; neither
HKDF nor concatenation invents unambiguous field boundaries. HKDF is not a
password-hardening function and cannot manufacture entropy from a guessable
input. The PRK and internal HMAC state are wiped on drop; returned derived keys
belong to the caller.

The [specification map](../../SPECIFICATIONS.md) identifies published KATs and
OpenSSL cross-checks. Besides those vectors, buffering changes need tests at
both sides of block and padding boundaries, and reset/clone tests for keyed
state. SHAKE needs split-output checks across rate boundaries.
