# Modes and authenticated encryption

This directory composes block ciphers and authenticators. `BlockCipher` is a
mechanical interface, not a statement that every mode accepts every block size.
For example, `Gcm<Des>` can be named in Rust but its operations reject DES's
64-bit block size. This implementation of EAX also requires 128-bit blocks.

## Compatibility and input shapes

Sizes below are bytes. A fixed nonce length is a shape requirement; nonce
uniqueness across encryptions is a separate caller responsibility.

| Construction | Cipher block | Nonce / IV | Tag and payload contract |
|---|---|---|---|
| ECB | Cipher's block size | None | Whole blocks; no padding or authentication |
| CBC, full-block CFB | Cipher's block size | One block | Whole blocks; no padding or authentication |
| CFB8, OFB, CTR | Cipher's block size | One block | Arbitrary byte length; no authentication |
| CMAC | 8 or 16 | None | Full-block tag |
| CCM | 16 | 7–13 | Configured tag 4, 6, 8, 10, 12, 14 or 16; message length less than 2^(8L), L = 15 − nonce length |
| GCM / GMAC | 16 | Nonempty; 12 is the direct J0 construction | Full 16-byte tag; GCM payload at most (2^32 − 2) × 16 bytes; AAD and IV bit lengths must fit u64 |
| [EAX](eax.rs) | 16 | Arbitrary byte string | Full 16-byte tag |
| [OCB3](ocb.rs) | 16 | 0–15 | Const-generic tag 16, 12 or 8; other tag sizes fail to compile |
| [SIV](siv.rs) | 16; two independent keys | Optional, represented as an AD component | 16-byte tag; at most 2^36 − 16 payload bytes and 126 AD components |
| [AES-GCM-SIV](gcm_siv.rs) | AES-128 or AES-256 only | 12 | 16-byte tag; plaintext and AAD at most 2^36 bytes |
| [ChaCha20-Poly1305](chacha20_poly1305.rs) | Standalone; 32-byte key | 12 | 16-byte tag; payload at most 2^38 − 64 bytes |
| XTS | 16; two independent keys | 16-byte data-unit tweak | 16 through 2^20 × 16 bytes; final partial block uses ciphertext stealing; no authentication |
| AES Key Wrap | 16; use AES for RFC 3394 | Default integrity IV, or explicit 8-byte IV | Plaintext at least 16 bytes, multiple of 8; wrapped output is 8 bytes longer; no RFC 5649 padding |

[mod.rs](mod.rs) holds the basic modes, CMAC, CCM, GCM/GMAC, XTS and key wrap.
[ghash.rs](ghash.rs) holds the GF(2^128) multipliers and POLYVAL; GHASH chaining
and its length block are in `mod.rs`. [poly1305.rs](poly1305.rs) exposes the
incremental `Poly1305` and one-shot `poly1305_mac`. The one-time Poly1305 key
must not authenticate two messages. ChaCha20-Poly1305 derives it from its
per-message nonce.

`AesGcmSiv<C>` accepts the four AES types implementing the sealed
`GcmSivBlockCipher` trait. `Gcm::compute_tag` authenticates ciphertext;
`Ccm::compute_tag` takes plaintext. The named size limits are
`XTS_MAX_DATA_UNIT_BLOCKS`, `siv::MAX_PLAINTEXT_BYTES` and
`siv::MAX_AD_COMPONENTS`.

## What a rejected decryption means

The detached-tag `Aead` interface takes a nonce, AAD, mutable ciphertext, and a
tag. A successful call changes the ciphertext to plaintext; an authentication
failure returns `false` and preserves the ciphertext. The trait's allocating
`Aead::decrypt` returns `Option<Vec<u8>>` for every implementor; `Aead::encrypt`
returns `(Vec<u8>, Tag)`. SIV also has allocating inherent methods. Decryption
either authenticates before decrypting or holds tentative plaintext separately
and wipes it on failure.

Invalid caller preconditions can panic: GCM rejects an empty nonce with an
assertion; CCM accepts 7–13 bytes and OCB accepts 0–15. The generic `Aead`
adapters for ChaCha20-Poly1305 and AES-GCM-SIV require 12 bytes.
Using an incompatible block cipher also panics. Wrong tags, including wrong
lengths at slice-based interfaces, are authentication failures. GCM, CCM, SIV,
GCM-SIV and ChaCha20-Poly1305 decryption refuse their specified excessive
payload lengths without replacing the input; encryption asserts those bounds.

```rust
use cryptography::{Aes256Ct, Gcm};

let aead = Gcm::new(Aes256Ct::new(&[0x42; 32]));
let nonce = [0x23; 12]; // fixture; unique for each real encryption under the key
let mut data = b"payload".to_vec();
let tag = aead.encrypt(&nonce, b"header", &mut data);
let ciphertext = data.clone();
assert!(!aead.decrypt(&nonce, b"wrong header", &mut data, &tag));
assert_eq!(data, ciphertext);
assert!(!aead.decrypt(&nonce, b"header", &mut data, &tag[..8]));
assert_eq!(data, ciphertext);
assert!(aead.decrypt(&nonce, b"header", &mut data, &tag));
assert_eq!(data, b"payload");
```

Authenticate version, routing and other public metadata as AAD when the protocol
requires them to be bound to a ciphertext. AAD is not encrypted. An authentic
record can still be replayed: sequence tracking and replay policy belong to the
application protocol. SIV/GCM-SIV limit damage from repeated nonces but still
reveal repeated-message relationships and do not supply replay protection.

## Call boundaries and counters

The basic mode wrappers store a cipher, not a running message cursor. Each
`Ctr::apply_keystream(counter, data)` starts at the supplied counter, increments
the **whole block in big endian order**, and discards any unused final keystream
bytes. Calling it twice with the same counter repeats keystream. The caller must
keep all counter ranges under a key disjoint, including wraparound; CTR does not
track prior invocations or enforce a protocol's shorter counter field.

OFB likewise restarts from the supplied IV on each invocation. CBC/CFB methods
also take each call's starting IV explicitly. For arbitrary chunking of a
continuous stream, use a stateful stream-cipher object or implement the mode's
continuation state as specified by your protocol. See the
[stream example](../../MANUAL.md#stream-ciphers).

ECB/CBC/CFB `*_nopad` methods require a block multiple; padding belongs to the
caller. CBC needs an unpredictable IV. CTR and OFB need nonrepeating keystream
inputs. None of these modes detects ciphertext modification. XTS is for data
units such as disk sectors and also supplies no authenticity. Key Wrap has its
specified integrity check and returns `None` on malformed lengths or failed
unwrap; it is not a general message AEAD.

## Timing and state ownership

`Gcm` and `Gmac` use masked GHASH. Their `Vt` alternatives branch on GHASH
operands and serve comparison and profiling. Every construction
also inherits its chosen cipher's timing: `Gcm<Aes256>` has secret-indexed AES
table accesses, while `Gcm<Aes256Ct>` uses the software constant-time AES.
AES-GCM-SIV exposes the same choice through four named aliases. Tag comparisons
use the shared masked equality helper; public lengths and success/failure remain
observable.

Schedules, CMAC subkeys, GHASH tables, offsets and per-nonce secrets are wiped on
drop or after use. Caller plaintext and keys are not automatically erased by a
borrowed-input API. Tests cover known answers, full-tag rejection and failed-open
buffer preservation; consult
[SPECIFICATIONS.md](../../SPECIFICATIONS.md) and
[VALIDATION.md](../../VALIDATION.md) for their provenance and execution.
