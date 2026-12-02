# User manual

This guide covers the 0.8.2 API through worked examples. The Rust blocks are
compiled and run as doctests. For exact method signatures, run
`cargo doc --no-deps --open`; for algorithm internals and wire formats, use the
family guides linked from the [README](README.md#documentation).

[Entropy](#entropy-requirements) · [Generators](#csprng) ·
[Hashes and MACs](#hash-xof-and-mac) · [Symmetric](#symmetric) ·
[Public-key](#public-key) · [Post-quantum](#post-quantum)

## Imports and Safety Model

The crate has two distinct surfaces:

- root-level exports for symmetric primitives, hashes, XOFs, MACs, modes, and
  deterministic cryptographic generators
- `cryptography::vt` for public-key primitives

`cryptography::vt` groups public-key exports; it does not change their timing.
Big-integer RSA, DSA, DH and generic curve operations are variable-time.
X25519/X448 use fixed-width ladders, and Ed25519 key generation and signing
use fixed-width comb and scalar arithmetic. Verification follows a separate,
variable-time path. PQ operations have their own boundaries: ML-DSA signing
and UOV signing have specified retries, and HQC decapsulation regenerates
private vectors with key-dependent rejection sampling. Read the
[operation-level timing table](README.md#timing-and-secret-handling) before
choosing an implementation for a side-channel-exposed use.

For symmetric operations, choose the `Ct` cipher where the protocol needs
constant-time software. A generic mode inherits the timing of its cipher;
`Gcm<Aes256>` still uses table-driven AES.

Typical imports look like:

```rust
use cryptography::{
    Aes256, BlockCipher, CtrDrbgAes256, Gcm, Hmac, Sha256, Sha512, Xof,
    ChaCha20,
};
use cryptography::public_key::ec_edwards::ed25519;
use cryptography::vt::{
    p256, Dh, Dsa, Ecdh, Ecdsa, Ecies, Ed25519, EdDsa, EdwardsDh,
    ElGamal, MlKem, MlKemParameterSet, Paillier, Rsa, RsaOaep, RsaPss,
    X25519, X448,
};
```

## Entropy Requirements

Callers seed the deterministic generators with external entropy, such as the
operating system's `getentropy`, `SecRandomCopyBytes` or `getrandom` API.
`CtrDrbgAes256` takes a 48-byte seed. Key generation, randomized signatures,
padding, salts and nonces inherit the generator's quality.

The examples use fixed seeds so their results are reproducible in doctests.

For concrete failure modes caused by low-entropy randomness in deployed TLS
implementations, see James P. Hughes, *BADRANDOM: The Effect and Mitigations
for Low Entropy Random Numbers in TLS* (PhD thesis, 2022). Local copy:
`pubs/hughes-2022-badrandom-the-effect-and-mitigations-for-low-entropy-random-numbers-in-tls.pdf`.

`zeroize_slice` accepts the sealed `Zeroable` types: primitive integers,
`bool` and arrays of them. The generator
[guide](src/cprng/README.md) describes `CtrDrbg<C>` and its sealed
`CtrDrbgCipher` bound.

## API Conventions

The public surface follows these naming rules:

- `to_wire_bytes` / `from_wire_bytes` are compact scheme encodings that do
  not carry full algorithm parameters; use the documented standard or crate
  profile for that scheme
- `to_key_blob` / `from_key_blob` are the crate-defined schema-shaped binary
  encodings; the PEM label or XML root element names the type
- `to_raw_bytes` / `from_raw_bytes` are used where the standard representation
  is already a fixed-width raw byte string, notably `Ed25519`
- explicit caller-supplied randomness uses scheme-specific names such as
  `*_with_nonce`, `*_with_randomness`, `*_from_seed` or `sign_with_salt`
- Diffie-Hellman style APIs name the returned form explicitly:
  `agree_element`, `agree_x_coordinate`, `agree_compressed_point`

### Return values and mutation

| Operation | Normal result | Failure interpretation |
|---|---|---|
| Fixed-size primitive or mode precondition | In-place result | Wrong block/IV size can panic; validate sender-provided shapes first |
| AEAD in-place decryption | `true`, ciphertext replaced by plaintext | `false` preserves ciphertext; does not suppress all precondition panics |
| Typed key or signature parser | `Some(value)` | `None` for rejected encoding/parameters; successful parsing is not proof of a peer's identity |
| Signature verification | Boolean, or context-aware result | Validity for the supplied key, message and context only |
| KEM decapsulation | Shared secret | Implicit rejection can return a fallback secret for invalid ciphertext; `Some` is not an authentication result |
| Hash/HMAC DRBG Generate | `Ok(())`, output overwritten | `DrbgError`; rejected direct calls preserve state and output |
| HKDF expansion | `true`, output overwritten | `false` for excessive length, output unchanged |

The API has no universal serialization or error type. Consult the concrete
method's contract rather than interpreting every `Option` as the same failure.
Untrusted lengths need resource limits before allocation, even where a parser
ultimately returns `None`. A private-key export makes another owned copy of
secret material; serializing it does not transfer the key object's drop policy
to the returned byte buffer.

## Memory wiping

This crate scrubs its own secrets in every build: key schedules and DRBG state
on drop, caller key buffers in the `*_wiping` constructors, and secret
temporaries such as speculative AEAD plaintext, KDF inputs, nonce material, and
internal serialization scratch, all through `zeroize_slice`.

Big integers come from the sibling `rump` crate, which is general-purpose and
keeps its limb wiping off by default because wiping costs speed. This crate
turns it on, so every `BigUint` wipes its limbs on drop. Cargo feature
unification enables rump wiping throughout that dependency graph. Serialized
private-key copies and caller-owned seeds still belong to the caller.
[VALIDATION.md](VALIDATION.md#drop-tests-under-miri) explains how the drop tests
observe initialized fields without reading padding or freed allocations.

## CSPRNG

### Root-level practical DRBG

The practical generator is `CtrDrbg<C>`, SP 800-90A Rev. 1 CTR_DRBG over
AES-256, exported at the crate root under two aliases: `CtrDrbgAes256`
(`CtrDrbg<Aes256>`, the T-table AES, variable-time) and `CtrDrbgAes256Ct`
(`CtrDrbg<Aes256Ct>`, the constant-time AES). They produce identical output
from identical inputs; choose the `Ct` alias wherever the DRBG key must not
leak through the cache. Either is a DRBG, not an entropy source.

Key methods:

- `CtrDrbgAes256::new(&[u8; 48])`
- `CtrDrbgAes256::new_wiping(&mut [u8; 48])`
- `CtrDrbgAes256::instantiate(&[u8; 48], personalization_string)` (SP 800-90A
  §10.2.1.3.1 steps 1-3: the string, at most 48 bytes, is zero-padded and XORed
  into the entropy input)
- `reseed_with_additional_input(&[u8; 48], additional_input)` (§10.2.1.4.1
  steps 1-3, the same shape)
- `reseed(&[u8; 48])`
- `reseed_wiping(&mut [u8; 48])`
- `generate(&mut [u8], Option<&[u8]>)`: additional input of up to 48 bytes,
  zero-padded to the seed length as SP 800-90A §10.2.1.5.1 step 2 requires;
  `None` and an empty slice are the no-input case
- `fill_bytes(&mut [u8])` via the `Csprng` trait
- `next_u64()` via the `Csprng` trait

The other SP 800-90A mechanisms take entropy input and nonce as slices and
report the standard's refusals as `DrbgError` instead of panicking:

- `HashDrbg` (Hash_DRBG, SHA-256, §10.1.1) and `HmacDrbg` (HMAC_DRBG,
  HMAC-SHA-256, §10.1.2): `instantiate(entropy_input, nonce,
  personalization_string)` (at least 32 and 16 bytes), `reseed(entropy_input,
  additional_input)`, and `generate(&mut [u8], additional_input)`, one
  standard Generate request per call, refused above 2^16 bytes
  (`RequestTooLarge`) or past 2^48 requests without a reseed
  (`ReseedRequired`); `fill_bytes` splits into such requests.
- `FastKeyErasure`: ChaCha20 with fast key erasure (Bernstein, 2017), from a
  32-byte key: `fill`, `next_u32`, `next_u64` (little-endian), and
  `reseed(&[u8; 32])`, which XORs fresh key material in and discards unserved
  output. Each refill is `REFILL` = 512 keystream bytes, of which the first
  `KEY` = 32 replace the key.

Operating-system seeding, per-thread generators and sampling are the
`rng-entropy` crate's, which adapts these types.

Example:

```rust
use cryptography::{Csprng, CtrDrbgAes256};

// Fixed seed for a reproducible example only.
// Production code must replace this with high-entropy external seed material.
let mut seed = [0x42u8; 48];
let mut rng = CtrDrbgAes256::new_wiping(&mut seed);

let mut key = [0u8; 32];
rng.fill_bytes(&mut key);

let counter = rng.next_u64();
assert_ne!(counter, 0);
```

### Generate boundaries and reseeding

All three SP 800-90A mechanisms limit a direct Generate request to 65,536 bytes
and the reseed interval to 2^48 requests. CTR_DRBG reports violations by panic;
HashDrbg/HmacDrbg use `DrbgError`. Additional CTR_DRBG input is at most 48 bytes.
Their `Csprng::fill_bytes` adapters split a larger buffer into Generate requests;
these adapters cannot return a reseed error and panic if it occurs.

Generate updates state after each call, even for zero output bytes. Consequently
two 32-byte requests differ from one 64-byte request. An empty `fill_bytes`
makes no Generate call. FastKeyErasure instead exposes a continuous stream,
so arbitrary request splitting preserves its output. This distinction matters
when reproducing vectors, restoring state or changing batching for performance.

```rust
use cryptography::{HashDrbg, DrbgError};

let mut rng = HashDrbg::instantiate(&[0x42; 32], &[0x24; 16], b"manual/v1")
    .expect("seed and nonce length");
let mut out = [0u8; 32];
rng.generate(&mut out, b"key generation").unwrap();
let mut oversized = vec![0x55; 65_537];
assert_eq!(rng.generate(&mut oversized, b""), Err(DrbgError::RequestTooLarge));
assert!(oversized.iter().all(|&b| b == 0x55));
rng.reseed(&[0x73; 32], b"reseed context").unwrap(); // fresh entropy in real use
```

The [generator guide](src/cprng/README.md) explains state erasure and compromise
boundaries. For deterministic context-separated key derivation use HKDF;
advancing a generator by an informal number of bytes is not a domain-labeling
scheme.

### Entropy checklist

Before using `CtrDrbgAes256` or any public-key `generate(...)` API, make sure:

- the seed came from a real external entropy source
- the seed is not reused across machines, users, or runs
- test/example literals never survive into deployment code
- any reseed path is held to the same entropy standard as the initial seed

## Hash, XOF, and MAC

### Fixed-output hashes

The crate exports:

- `Md5`
- `Ripemd160`
- `Sha1`
- `Sha224`, `Sha256`, `Sha384`, `Sha512`, `Sha512_224`, `Sha512_256`
- `Sha3_224`, `Sha3_256`, `Sha3_384`, `Sha3_512`

All fixed-output hashes support:

- `new()`
- `update(&[u8])`
- `finalize()` and `finalize_into(&mut [u8])`
- `Digest::finalize_reset(&mut self, out)`: writes the digest to `out`, then
  scrubs the hasher and resets it to a fresh instance
- `digest(&[u8])`
- `zeroize()`

One-shot example:

```rust
use cryptography::Sha256;

let digest = Sha256::digest(b"hello");
assert_eq!(digest.len(), 32);
```

Incremental example:

```rust
use cryptography::Sha512;

let mut h = Sha512::new();
h.update(b"hello ");
h.update(b"world");
let digest = h.finalize();
assert_eq!(digest.len(), 64);
```

### XOFs

The XOF exports are:

- `Shake128`
- `Shake256`

They implement the `Xof` trait:

- `update(&[u8])`
- `squeeze(&mut [u8])`

Example:

```rust
use cryptography::{Shake256, Xof};

let mut xof = Shake256::new();
xof.update(b"context");
xof.update(b"message");

let mut out = [0u8; 64];
xof.squeeze(&mut out);
assert!(out.iter().any(|&b| b != 0));
```

### HMAC

`Hmac<H>` is exported at the crate root and works with any in-tree `Digest`.

Key methods:

- `Hmac::<H>::new(key)`
- `update(data)`
- `finalize()`
- `compute(key, data)`
- `verify(key, data, tag)`

Example:

```rust
use cryptography::{Hmac, Sha256};

let tag = Hmac::<Sha256>::compute(b"secret", b"message");
assert!(Hmac::<Sha256>::verify(b"secret", b"message", &tag));
```

### HKDF

`Hkdf<H>` implements RFC 5869 extract+expand over any in-tree `Digest`.

Key methods:

- `Hkdf::<H>::extract(salt, ikm)`
- `Hkdf::<H>::from_prk(prk)`
- `expand(info, out)`
- `derive(salt, ikm, info, len)`

Example:

```rust
use cryptography::{Hkdf, Sha256};

let hkdf = Hkdf::<Sha256>::extract(Some(b"salt"), b"input keying material");
let mut okm = [0u8; 32];
assert!(hkdf.expand(b"context", &mut okm));
```

`Hkdf::from_prk` requires exactly one digest output's bytes in this crate.
`expand` is limited to 255 digest blocks (8,160 bytes for SHA-256) and leaves
`out` unchanged when refusing that limit. Each call restarts expansion: it does
not resume from the previous call. Assign distinct, unambiguous `info` labels
to distinct key roles, and bind protocol versions and context as required by
the protocol. HKDF does not harden a password or create missing input entropy.

For HMAC, `verify` requires a full-length tag; a truncated prefix is rejected.
For SHAKE, the first `squeeze` ends absorption, including an empty squeeze;
calling `update` afterward panics. Further squeezes continue the output stream.
The [hash guide](src/hash/README.md) gives reset, split-output and rejection
examples and explains the difference between hashing and authentication.

### Block-cipher MACs

The mode layer also exports:

- `Cmac<C>`
- `Gmac<C>`
- `GmacVt<C>`

Example:

```rust
use cryptography::{Aes256, Gmac};

let gmac = Gmac::new(Aes256::new(&[0u8; 32]));
let tag = gmac.compute(&[0u8; 12], b"aad");
assert!(gmac.verify(&[0u8; 12], b"aad", &tag));
```

## Symmetric

### Block ciphers

All block ciphers implement:

```text
pub trait BlockCipher {
    const BLOCK_LEN: usize;
    fn encrypt(&self, block: &mut [u8]);
    fn decrypt(&self, block: &mut [u8]);
}
```

Most concrete block ciphers also expose:

- `new(&[u8; N])`
- `encrypt_block(&[u8; BLOCK]) -> [u8; BLOCK]`
- `decrypt_block(&[u8; BLOCK]) -> [u8; BLOCK]`

`Des::new` and `DesCt::new` return `Result<Self, DesKeyError>`. TDEA uses
fallible `new_2key` / `new_3key` constructors and exposes `TDesMode`. The
[cipher guide](src/ciphers/README.md#naming-conventions) lists the default aliases.

Families exported at the crate root:

- AES: `Aes128`, `Aes192`, `Aes256`, `Aes128Ct`, `Aes192Ct`, `Aes256Ct`
- Camellia: `Camellia128`, `Camellia192`, `Camellia256`, plus `Ct` variants
- CAST: `Cast128`, `Cast128Ct`, `Cast5`, `Cast5Ct`
- DES: `Des`, `DesCt`, `TripleDes`, `TripleDesCt`
- Grasshopper: `Grasshopper`, `GrasshopperCt`
- Magma: `Magma`, `MagmaCt`
- PRESENT: `Present80`, `Present128`, and `Ct` variants
- SEED: `Seed`, `SeedCt`
- Serpent: `Serpent128`, `Serpent192`, `Serpent256` (the `Ct` names are
  aliases: the bitsliced round function is constant-time by construction);
  keys and blocks in the little-endian word order of the Serpent paper, the
  order the NESSIE vectors and deployed libraries use
- SIMON and SPECK parameter sets
- SM4: `Sm4`, `Sm4Ct`
- Twofish: `Twofish128`, `Twofish192`, `Twofish256`, plus `Ct` variants

Simple block example:

```rust
use cryptography::Aes256;

let cipher = Aes256::new(&[0u8; 32]);
let block = cipher.encrypt_block(&[0u8; 16]);
let roundtrip = cipher.decrypt_block(&block);
assert_eq!(roundtrip, [0u8; 16]);
```

### Modes

The mode layer exports:

- `Ecb<C>`
- `Cbc<C>`
- `Cfb<C>`
- `Cfb8<C>`
- `Ofb<C>`
- `Ctr<C>`
- `Xts<C>`
- `Cmac<C>`
- `Ccm<C>`
- `Gcm<C>`
- `GcmVt<C>`
- `Gmac<C>`
- `GmacVt<C>`
- `AesKeyWrap<C>`
- `Eax<C>`
- `Ocb<C, TAG_LEN>`
- `Siv<C>` (RFC 5297: at most `MAX_PLAINTEXT_BYTES` = 2^36 − 16 bytes per
  message and `MAX_AD_COMPONENTS` = 126 associated-data components;
  `encrypt(nonce, aad, p)` forms the S2V vector `[aad, nonce]`, or `[aad]`
  when the nonce is empty; `decrypt` returns `false` beyond either bound)
- `AesGcmSiv<C>` (`C: GcmSivBlockCipher`), as `Aes128GcmSiv`, `Aes256GcmSiv`
  on the T-table AES and `Aes128GcmSivCt`, `Aes256GcmSivCt` on the
  constant-time AES
- `Poly1305`
- `ChaCha20Poly1305`

Mode generics retain mathematical restrictions. CMAC accepts 8- or 16-byte
blocks; CCM, GCM, EAX, OCB, SIV, XTS and Key Wrap require 16-byte blocks.
AES-GCM-SIV additionally restricts the cipher to its supported AES types.
`Ccm<C, TAG_LEN>` accepts even tag lengths 4 through 16 and nonces 7 through
13 bytes; OCB accepts tag lengths 8, 12 or 16 and nonces 0 through 15 bytes.
The [mode contract table](src/modes/README.md#compatibility-and-input-shapes)
records every construction's sizes and message bounds. XTS has no tag and
provides no authenticity; its two cipher keys have distinct data/tweak roles.

Most mode constructors take one cipher: `Mode::new(cipher)`. XTS takes
`Xts::new(data_cipher, tweak_cipher)`, SIV takes `Siv::new(mac_cipher, ctr_cipher)`,
and `ChaCha20Poly1305::new` takes a 32-byte key.

Representative methods:

- `encrypt_nopad` / `decrypt_nopad` for `Ecb`, `Cbc`, `Cfb`
- `encrypt` / `decrypt` for `Cfb8`
- `apply_keystream` for `Ofb`, `Ctr`
- `encrypt_sector` / `decrypt_sector` for `Xts`
- `encrypt` / `decrypt` / `compute_tag` for `Ccm`
- `encrypt`, `decrypt`, `compute_tag` for `Gcm` and `GcmVt`
- `wrap_key` / `unwrap_key` for `AesKeyWrap` (RFC 3394, no padding)
- `encrypt` / `decrypt` for `Eax`, `Ocb`, and `Siv`
- `encrypt` / `decrypt` for `AesGcmSiv<C>` and its four aliases
- `compute` / `verify` for `Poly1305`
- `encrypt`, `decrypt`, `encrypt_in_place`, `decrypt_in_place` for
  `ChaCha20Poly1305`

`Ocb<C, TAG_LEN>` takes the RFC 7253 tag length in bytes as a const generic:
16 (the default, TAGLEN 128), 12 (TAGLEN 96), or 8 (TAGLEN 64), the
`AEAD_AES_*_OCB_TAGLEN128/96/64` parameter sets of RFC 7253 section 3.1. Any
other length fails to compile. TAGLEN is folded into OCB's nonce block, so a
96-bit tag is not a truncated 128-bit tag. `Ocb<C>` names the 128-bit mode;
when nothing else fixes the tag type, give the length at construction:

```rust
use cryptography::{Aes128, Ocb};

let ocb = Ocb::<_, 12>::new(Aes128::new(&[0u8; 16])); // AEAD_AES_128_OCB_TAGLEN96
let nonce = [1u8; 12];
let mut data = b"ocb payload".to_vec();
let tag: [u8; 12] = ocb.encrypt(&nonce, b"header", &mut data);
assert!(ocb.decrypt(&nonce, b"header", &mut data, &tag));
assert_eq!(data, b"ocb payload");
```

`Gcm` and `Gmac` use the masked GHASH implementation. Their cipher parameter
still determines the timing of block encryption; use a `Ct` cipher when that
property is required.
`GcmVt` and `GmacVt` are the explicit variable-time reference/performance
variants.
`Aead` is the shared detached-tag trait implemented by `Gcm`, `GcmVt`, `Ccm`,
`Eax`, `Ocb`, `Siv`, `AesGcmSiv<C>`, and `ChaCha20Poly1305`.
`Gcm` and `GcmVt` enforce the SP 800-38D per-call payload bound of
$(2^{32}-2)$ counter blocks (`68_719_476_704` bytes). Encryption and
`compute_tag` panic beyond that bound; decryption returns `false` with the
ciphertext unchanged. Empty nonces and incompatible block ciphers remain
caller-precondition panics. Prefer a 12-byte nonce, and validate its shape
before calling from a byte-oriented parser.

Example: AES-256-GCM

```rust
use cryptography::{Aes256, Gcm};

let gcm = Gcm::new(Aes256::new(&[0u8; 32]));
let nonce = [0u8; 12];
let aad = b"header";
let mut data = b"secret message".to_vec();

let tag = gcm.encrypt(&nonce, aad, &mut data);
assert!(gcm.decrypt(&nonce, aad, &mut data, &tag));
assert_eq!(data, b"secret message");
```

Example: CTR mode over AES

```rust
use cryptography::{Aes128, Ctr};

let ctr = Ctr::new(Aes128::new(&[0u8; 16]));
let counter = [0u8; 16];
let mut buf = b"plaintext".to_vec();
ctr.apply_keystream(&counter, &mut buf);
ctr.apply_keystream(&counter, &mut buf);
assert_eq!(buf, b"plaintext");
```

Example: ChaCha20-Poly1305 AEAD

```rust
use cryptography::ChaCha20Poly1305;

let aead = ChaCha20Poly1305::new(&[0u8; 32]);
let nonce = [0u8; 12];
let aad = b"header";
let (ct, tag) = aead.encrypt(&nonce, aad, b"secret message");
assert_eq!(
    aead.decrypt(&nonce, aad, &ct, &tag),
    Some(b"secret message".to_vec())
);
```

### Worked example: a bounded authenticated record

A detached tag and nonce need a defined transport representation. This example
uses a deliberately small application format: four version bytes, a 12-byte
nonce, ciphertext, then the 16-byte GCM tag. The header is authenticated as AAD.
The parser rejects short, oversized and unknown-version records before slicing
or allocating plaintext, and releases data only after authentication succeeds.
The 1 MiB cap is this example's resource policy, well below GCM's cipher limit.

The application supplies the secret key and allocates unique nonces across
restarts, writers and retries. A file adapter writes the result of `open_record`
after it returns `Some`.

```rust
use cryptography::{Aes256Ct, Gcm};

const MAX_PAYLOAD: usize = 1 << 20;
const HEADER: usize = 4 + 12;
const TAG: usize = 16;

fn seal_record(key: &[u8; 32], nonce: &[u8; 12], plaintext: &[u8]) -> Option<Vec<u8>> {
    if plaintext.len() > MAX_PAYLOAD { return None; }
    let mut record = Vec::with_capacity(HEADER + plaintext.len() + TAG);
    record.extend_from_slice(b"EX01");
    record.extend_from_slice(nonce);
    record.extend_from_slice(plaintext);
    let (header, body) = record.split_at_mut(HEADER);
    let tag = Gcm::new(Aes256Ct::new(key)).encrypt(nonce, header, body);
    record.extend_from_slice(&tag);
    Some(record)
}

fn open_record(key: &[u8; 32], record: &[u8]) -> Option<Vec<u8>> {
    if !(HEADER + TAG..=HEADER + MAX_PAYLOAD + TAG).contains(&record.len()) {
        return None;
    }
    if &record[..4] != b"EX01" { return None; }
    let nonce: &[u8; 12] = record[4..HEADER].try_into().ok()?;
    let tag_start = record.len() - TAG;
    let mut data = record[HEADER..tag_start].to_vec();
    if !Gcm::new(Aes256Ct::new(key)).decrypt(
        nonce, &record[..HEADER], &mut data, &record[tag_start..],
    ) {
        return None;
    }
    Some(data)
}

let key = [0x42; 32]; // fixtures only
let nonce = [0x17; 12];
let record = seal_record(&key, &nonce, b"authenticated payload").unwrap();
assert_eq!(open_record(&key, &record).unwrap(), b"authenticated payload");
assert!(open_record(&key, &record[..HEADER]).is_none());
let mut altered = record.clone();
altered[HEADER] ^= 1;
assert!(open_record(&key, &altered).is_none());
altered = record.clone();
altered[4] ^= 1; // even the public nonce is bound to this record
assert!(open_record(&key, &altered).is_none());
```

### Stream ciphers

The stream ciphers are byte-oriented inherent APIs rather than `BlockCipher`
implementations.

Shared trait:

- `StreamCipher` with `fill(&mut [u8])` and `apply_keystream(&mut [u8])`

Root-level exports:

- `ChaCha20`
- `XChaCha20`
- `Salsa20`
- `Rabbit`
- `Snow3g`, `Snow3gCt`
- `Zuc128`, `Zuc128Ct`

`Snow3g` and `Zuc128` index their S-box and multiplier tables with secret
bytes; use `Snow3gCt` and `Zuc128Ct` wherever timing or cache behaviour is
observable.

Common method pattern:

- `new(key, nonce_or_iv)`
- `apply_keystream(&mut [u8])`
- `fill(&mut [u8])`

Some stream ciphers also expose:

- `with_counter(...)` and `set_counter(...)` for ChaCha20, XChaCha20 and
  Salsa20
- `with_key_bytes(...)` for Salsa20 (16- or 32-byte keys)
- `without_iv(...)` for Rabbit (RFC 4503 §3.2: never reset under the same key)
- `keystream_block()` for ChaCha20, XChaCha20, Salsa20 and Rabbit
- `keystream_remaining()` for ChaCha20 and XChaCha20, whose 32-bit block
  counter addresses 256 GiB under one `(key, nonce)`: the keystream calls
  panic at that bound rather than wrap and repeat, so a caller that cannot
  afford the panic sizes its next request by this or rekeys

Despite its name, `StreamCipher::fill` **XORs** into the existing bytes. Start
with zeros only when requesting raw keystream. `Csprng::fill_bytes`, in
contrast, overwrites its output. Stateful byte APIs retain unused keystream
across calls, so chunk sizes do not change the result:

```rust
use cryptography::ChaCha20;

let key = [0x42; 32];
let nonce = [0x24; 12];
let mut whole = ChaCha20::new(&key, &nonce);
let mut chunks = ChaCha20::new(&key, &nonce);
let mut a = [0xa5; 137];
let mut b = a;
whole.fill(&mut a);
chunks.fill(&mut b[..7]);
chunks.fill(&mut b[7..65]);
chunks.fill(&mut b[65..]);
assert_eq!(a, b);
```

By comparison, `Ctr::apply_keystream` starts at the supplied counter on every
call and discards unused bytes of its last block. Splitting a message and
reusing that counter repeats keystream. It increments the whole block in big
endian order; the caller must enforce disjoint counter ranges and any shorter
counter field imposed by a protocol. OFB similarly restarts from each supplied
IV. These wrappers are not stateful streaming objects.

`set_counter` on ChaCha20/XChaCha20 discards buffered output and repositions the
stream, including after exhaustion. It can therefore repeat keystream if called
with an already-used position. `keystream_remaining` accounts for the chosen
starting counter; counter 1 leaves 64 fewer bytes than counter 0. SNOW 3G and
ZUC's word API discards pending byte leftovers, so mixing byte and word calls
also needs an explicit position policy.

Example: ChaCha20

```rust
use cryptography::ChaCha20;

let mut cipher = ChaCha20::new(&[0u8; 32], &[0u8; 12]);
let mut buf = b"stream data".to_vec();
let original = buf.clone();

cipher.apply_keystream(&mut buf);

let mut cipher = ChaCha20::new(&[0u8; 32], &[0u8; 12]);
cipher.apply_keystream(&mut buf);
assert_eq!(buf, original);
```

Example: SNOW 3G

```rust
use cryptography::Snow3gCt;

let mut snow = Snow3gCt::new(&[0u8; 16], &[0u8; 16]);
let mut stream = [0u8; 64];
snow.fill(&mut stream);
assert!(stream.iter().any(|&b| b != 0));
```

## Public-Key

Scheme types are re-exported through `cryptography::vt`; the full public
modules are under `cryptography::public_key`. Edwards arithmetic types and
`ed25519()` are in `public_key::ec_edwards`.

```rust
use cryptography::public_key::ec_edwards::ed25519;
use cryptography::vt::{p256, Ecdsa, Ed25519, Rsa};
```

The public-key surface naturally splits into:

- finite-field / integer schemes
- short-Weierstrass EC schemes
- Edwards-curve schemes

### Serialization rules

Public-key serialization is not uniform across all families:

- RSA uses standard PKCS/SPKI methods such as `to_pkcs8_der()` and
  `to_spki_pem()`
- most non-RSA key types use `to_key_blob()` / `from_key_blob()` for the
  crate-defined binary format
- EC and Edwards public keys that have compact standard point encodings expose
  `to_wire_bytes()` / `from_wire_bytes(...)`
- `Ed25519` uses `to_raw_bytes()` / `from_raw_bytes()` for its standard 32-byte
  forms

PEM and XML wrappers are available on most key types:

- `to_pem()` / `from_pem(...)`
- `to_xml()` / `from_xml(...)`

### Standard key encodings

The crate-defined formats above stay the defaults: `to_key_blob`, `to_pem`
and `to_xml` keep their exact behaviour. The supported PKIX families below
also have explicitly named methods for DER and RFC 7468 PEM, each with a
matching `from_*` decoder:

| Family | Public key | Private key | Domain parameters |
|---|---|---|---|
| RSA | `to_spki_der` / `to_spki_pem` (RFC 3279 §2.3.1); `to_pkcs1_der` / `to_pkcs1_pem` | `to_pkcs8_der` / `to_pkcs8_pem` (RFC 5958); `to_pkcs1_der` / `to_pkcs1_pem` | — |
| ECDSA, ECDH, ECIES | `to_spki_der` / `to_spki_pem` (RFC 5480) | `to_pkcs8_der` / `to_pkcs8_pem` (RFC 5958 holding RFC 5915); `to_sec1_der` / `to_sec1_pem` (RFC 5915 `EC PRIVATE KEY`) | — |
| DSA | `to_spki_der` / `to_spki_pem` (RFC 3279 §2.3.2) | `to_pkcs8_der` / `to_pkcs8_pem` (RFC 5958 §2) | `DsaParams::to_der` (`Dss-Parms`) |
| DH | `to_spki_der` / `to_spki_pem` (RFC 3279 §2.3.3) | `to_pkcs8_der` / `to_pkcs8_pem` (no standard; OpenSSL's convention) | `DhParams::to_der` (X9.42 `DomainParameters`) |
| X25519, X448, Ed25519 | `to_spki_der` / `to_spki_pem` (RFC 8410 §4) | `to_pkcs8_der` / `to_pkcs8_pem` (RFC 8410 §7) | — |
| ML-KEM | `to_spki_der` / `to_spki_pem` (RFC 9935) | `to_pkcs8_der` / `to_pkcs8_pem` (RFC 9935: seed, expanded key, or both) | — |
| ML-DSA | `to_spki_der` / `to_spki_pem` (RFC 9881) | `to_pkcs8_der` / `to_pkcs8_pem` (RFC 9881: seed, expanded key, or both) | — |

- An elliptic-curve key has a standard encoding only on a curve with an object
  identifier (RFC 5480 §2.1.1.1 for the NIST curves, SEC 2 §A.2.1 for
  secp256k1): `p192`, `p224`, `p256`, `p384`, `p521`, `secp256k1` and the ten
  binary curves. On any other curve the EC `to_*` methods return `None`, and
  the decoders reject a curve identifier they do not know. Points are written
  uncompressed and accepted in either form; the ECDH decoders also accept
  RFC 5480's `id-ecDH`.
- No published standard defines a Diffie-Hellman private key inside PKCS #8.
  `DhPrivateKey::to_pkcs8_der` follows the convention OpenSSL writes and reads
  (`dhpublicnumber`, the `DomainParameters`, and `x` as an `INTEGER`), and its
  documentation says so.
- `DhParams::to_der` writes a FIPS 186-4 seed and counter as
  `ValidationParms`. That structure has no room for the hash function and
  index a FIPS 186-4 validator needs, so `DhParams::from_der` checks its shape
  and returns parameters without a seed record.
- An ML-KEM or ML-DSA private key is written as its seed when it was generated
  from or read with one, the form RFC 9935 and RFC 9881 recommend, and as the
  FIPS expanded key otherwise. All three forms are read, with the RFCs'
  consistency checks. The crate has no Ed448 signatures, so RFC 8410's Ed448
  identifier is not used.
- Every `_der` decoder accepts strict X.690 DER with no trailing bytes. Where
  an RFC asks receivers to accept BER, any X.690 BER encoding is accepted:
  `from_pkcs8_ber` on every private-key type (RFC 5958 §2), `from_sec1_ber` on
  EC private keys (RFC 5915 §4), and the `PRIVATE KEY` and `PUBLIC KEY` PEM
  decoders of every key type (RFC 7468 §10 and §13). Contents an algorithm's
  RFC requires in DER, such as an RSA or DSA public key or an ML-KEM or ML-DSA
  private-key `CHOICE`, stay DER inside a BER container. PEM is read by RFC
  7468 §2's parser rules: text before the boundary is ignored, CRLF, CR and LF
  all end lines, whitespace and other non-base64 characters between the
  boundaries are ignored, and the base64 must be canonical.
- A decoded key is validated as the crate-defined parsers validate it: private
  keys completely and public keys structurally. EC points must be on the
  curve, in the prime-order subgroup and not the identity (SEC 1 §3.2.2.1).
  Ed25519 points are decoded exactly as RFC 8032 §5.1.3 allows, so small-order
  Ed25519 keys are accepted.

Example:

```rust
use cryptography::CtrDrbgAes256;
use cryptography::vt::{p256, Ecdsa, EcdsaPrivateKey, EcdsaPublicKey};

// Fixed seed for a deterministic example only.
let mut rng = CtrDrbgAes256::new(&[0x31; 48]);
let (public, private) = Ecdsa::generate(p256(), &mut rng);

// `None` only for a curve without an object identifier.
let spki_pem = public.to_spki_pem().expect("P-256 is a named curve");
let pkcs8_pem = private.to_pkcs8_pem().expect("P-256 is a named curve");

let public_again = EcdsaPublicKey::from_spki_pem(&spki_pem).expect("SPKI");
let private_again = EcdsaPrivateKey::from_pkcs8_pem(&pkcs8_pem).expect("PKCS #8");
assert_eq!(public_again.public_point(), public.public_point());
assert_eq!(private_again.private_scalar(), private.private_scalar());
```

### Finite-field and integer schemes

Primary root types:

- `Rsa`
- `RsaOaep<H>`
- `RsaPss<H>`
- `RsaPkcs1v15Encrypt`
- `RsaPkcs1v15Sign<H>`
- `Dh`
- `Dsa`
- `ElGamal`
- `Paillier`
- `Rabin`
- `SchmidtSamoa`
- `Cocks`

#### RSA

Key-generation methods:

- `Rsa::generate(rng, bits)` — FIPS 186-4 B.3.3 random probable primes with
  `e = 65537`; `bits` even and at least 32; the modulus is exactly `bits` long
- `Rsa::generate_with_exponent(rng, bits, e)`
- `Rsa::from_primes(...)`
- `Rsa::from_primes_with_exponent(...)`

Raw operations:

- `RsaPublicKey::encrypt_raw(&BigUint) -> BigUint`
- `RsaPrivateKey::decrypt_raw(&BigUint) -> BigUint`
- `RsaPrivateKey::decrypt_raw_blinded(&BigUint, rng) -> BigUint`

Standards-based wrappers:

- `RsaOaep::<H>::encrypt(public, label, message, seed)`
- `RsaOaep::<H>::encrypt_rng(public, label, message, rng)`
- `RsaOaep::<H>::decrypt(private, label, ciphertext)`
- `RsaOaep::<H>::decrypt_rng(private, label, ciphertext, rng)` — the blinded
  private operation; prefer it when a CSPRNG is available
- `RsaPss::<H>::sign(private, message, salt)`
- `RsaPss::<H>::sign_rng(private, message, salt_len, rng)`
- `RsaPss::<H>::verify(public, message, signature, salt_len)` — `salt_len` is
  RFC 8017's `sLen`; a signature made with another salt length does not verify
- `RsaPkcs1v15Encrypt::encrypt(public, message, padding)` — for fixed
  vectors: the caller supplies the `k - mLen - 3` nonzero padding bytes that
  RFC 8017 §7.2.1 step 2a has generated pseudo-randomly
- `RsaPkcs1v15Encrypt::encrypt_rng(public, message, rng)` — draws the padding
- `RsaPkcs1v15Encrypt::decrypt(private, ciphertext)`
- `RsaPkcs1v15Encrypt::decrypt_rng(private, ciphertext, rng)` — the blinded
  private operation
- `RsaPkcs1v15Sign::<H>::sign(private, message)`
- `RsaPkcs1v15Sign::<H>::sign_rng(private, message, rng)` — the blinded
  private operation; the signature is the one `sign` returns
- `RsaPkcs1v15Sign::<H>::verify(public, message, signature)`

RSA serialization:

- public: `to_pkcs1_der`, `to_spki_der`, `to_pkcs1_pem`, `to_spki_pem`
- private: `to_pkcs1_der`, `to_pkcs8_der`, `to_pkcs1_pem`, `to_pkcs8_pem`

OAEP returns a modulus-width ciphertext of `k = ceil(modulus_bits / 8)`
bytes. Its maximum plaintext is `k - 2 * H::OUTPUT_LEN - 2` bytes, provided
that value is nonnegative. The explicit seed is exactly `H::OUTPUT_LEN` fresh
random bytes; `encrypt_rng` draws it for you. The label is authenticated by
its hash inside the encoding, so decryption with a different label fails.
PSS requires `emLen >= H::OUTPUT_LEN + salt_len + 2`, where
`emLen = ceil((modulus_bits - 1) / 8)`. The verifier must use the agreed salt
length. Blinding the private operation does not make the underlying
big-integer implementation constant-time.

`RsaPkcs1v15Encrypt` is RSAES-PKCS1-v1_5 (RFC 8017 §7.2). Its maximum
plaintext is `k - 11` bytes, and decryption returns the same `None` for every
error. `RsaPkcs1v15Sign<H>` is RSASSA-PKCS1-v1_5 (§8.2). `H` is `Md5`, `Sha1`,
`Sha224`, `Sha256`, `Sha384`, `Sha512`, `Sha512_224` or `Sha512_256`, and the
modulus must satisfy `k >= tLen + 11`, where `tLen` is the length of the DER
`DigestInfo`: 51 bytes with SHA-256, 83 with SHA-512. The verifier accepts
only the encoding of §9.2. RFC 8017 includes both schemes only for
compatibility with existing applications: §7 requires new applications to
support OAEP, and §8 requires PSS in them.

Example: RSA OAEP, PSS and PKCS #1 v1.5. The 1024-bit modulus here keeps the
executable example small; it is an interoperability fixture, not a
deployment-size recommendation. Use the size and hash profile specified by
the application protocol. Raw RSA methods compute modular exponentiation
(including reducing out-of-range integer inputs); they do not enforce the RFC
byte-message shape or supply an encoding. Use the encoded wrappers for their
length and representative checks.

```rust
use cryptography::{CtrDrbgAes256, Sha256, Sha512};
use cryptography::vt::{Rsa, RsaOaep, RsaPkcs1v15Encrypt, RsaPkcs1v15Sign, RsaPss};

// Fixed seed for a deterministic example only.
let mut rng = CtrDrbgAes256::new(&[7u8; 48]);
let (public, private) = Rsa::generate(&mut rng, 1024).expect("rsa");

let ciphertext = RsaOaep::<Sha256>::encrypt_rng(&public, b"label", b"hello", &mut rng)
    .expect("oaep encrypt");
let plaintext = RsaOaep::<Sha256>::decrypt_rng(&private, b"label", &ciphertext, &mut rng)
    .expect("oaep decrypt");
assert_eq!(plaintext, b"hello");
assert!(RsaOaep::<Sha256>::decrypt_rng(&private, b"wrong label", &ciphertext, &mut rng).is_none());

// RFC 8017 §9.1.1 step 3 needs emLen ≥ hLen + sLen + 2: with a 1024-bit
// modulus (emLen = 128) and SHA-512 (hLen = 64), the salt is at most 62 bytes.
let signature = RsaPss::<Sha512>::sign_rng(&private, b"hello", 32, &mut rng)
    .expect("pss sign");
assert!(RsaPss::<Sha512>::verify(&public, b"hello", &signature, 32));

// PKCS #1 v1.5: at most k - 11 = 117 message bytes.
let ciphertext = RsaPkcs1v15Encrypt::encrypt_rng(&public, b"hello", &mut rng)
    .expect("v1.5 encrypt");
let plaintext = RsaPkcs1v15Encrypt::decrypt_rng(&private, &ciphertext, &mut rng)
    .expect("v1.5 decrypt");
assert_eq!(plaintext, b"hello");

// A key and a message have one v1.5 signature, and it names its hash function.
let signature = RsaPkcs1v15Sign::<Sha256>::sign_rng(&private, b"hello", &mut rng)
    .expect("v1.5 sign");
assert!(RsaPkcs1v15Sign::<Sha256>::verify(&public, b"hello", &signature));
assert!(!RsaPkcs1v15Sign::<Sha512>::verify(&public, b"hello", &signature));
```

#### Diffie-Hellman over finite fields

Key types:

- `DhParams`
- `DhPublicKey`
- `DhPrivateKey`

Generation:

- `Dh::generate_params(rng, size, hash)`: FIPS 186-4 domain parameters, with
  their seed record, at SP 800-56A's sizes FB `(2048, 224)` and FC
  `(2048, 256)`; `None` for other sizes or a hash shorter than `N`
- `Dh::generate_toy_params(rng, bits)`: groups below 1024 bits for tests,
  following no standard
- `Dh::generate(&params, rng)`
- `Dh::from_secret_exponent(p, q, g, secret)` validates explicit parameters
- `Dh::with_secret_exponent(&params, secret)` imports into validated parameters;
  both return `None` unless `1 <= secret < q`

Third-party parameters:

- `DhParams::new(p, q, g)`: hardened primality and subgroup structure
- `DhParams::with_seed(p, q, g, FfcSeed::new(hash, seed, counter, index))`:
  FIPS 186-4 A.1.1.3 and A.2.4

Agreement:

- `DhPrivateKey::agree_element(&peer) -> Option<BigUint>`

Example:

```rust
use cryptography::CtrDrbgAes256;
use cryptography::public_key::primes::{FfcHash, FfcParameterSize};
use cryptography::vt::Dh;

// Fixed seed for a deterministic example only.
let mut rng = CtrDrbgAes256::new(&[9u8; 48]);
let params = Dh::generate_params(&mut rng, FfcParameterSize::L2048N224, FfcHash::Sha224)
    .expect("params");
let (pub_a, priv_a) = Dh::generate(&params, &mut rng);
let (pub_b, priv_b) = Dh::generate(&params, &mut rng);

let shared_a = priv_a.agree_element(&pub_b).expect("agree a");
let shared_b = priv_b.agree_element(&pub_a).expect("agree b");
assert_eq!(shared_a, shared_b);
```

#### DSA

Generation:

- `Dsa::generate_params(rng, size, hash)`: FIPS 186-4 A.1.1.2 and A.2.3 at a
  §4.2 `(L, N)` pair, keeping the seed record; `None` for a hash shorter than
  `N`
- `Dsa::generate_toy_params(rng, bits)`: groups below 1024 bits for tests,
  following no standard
- `Dsa::generate(&params, rng)`
- `Dsa::from_secret_exponent(p, q, g, secret)` validates explicit parameters
- `Dsa::with_secret_exponent(&params, secret)` imports into validated parameters;
  both return `None` unless `1 <= secret < q`
- `DsaParams::new(p, q, g)` and `DsaParams::with_seed(p, q, g, seed)` for
  third-party parameters (the latter by FIPS 186-4 A.1.1.3 and A.2.4)

Signing and verification:

- `sign_message::<H>(message)`
- `sign_message_with_rng::<H, R>(message, rng)`
- `sign_digest::<H>(digest)`
- `sign_digest_with_rng(digest, rng)`
- `sign_digest_with_nonce(digest, nonce)`
- `verify_message::<H>(message, signature)`
- `verify_message_bytes::<H>(message, signature_bytes)`
- `verify(digest, signature)`
- `verify_digest_scalar(&BigUint, signature)`

`sign_digest` and `sign_message` derive the nonce by RFC 6979, which FIPS
186-4 does not approve; the `_with_rng` forms draw it at random as FIPS 186-4
Appendix B.2 does.

Example:

```rust
use cryptography::{CtrDrbgAes256, Sha256};
use cryptography::public_key::primes::{FfcHash, FfcParameterSize};
use cryptography::vt::Dsa;

// Fixed seed for a deterministic example only.
let mut rng = CtrDrbgAes256::new(&[3u8; 48]);
let params = Dsa::generate_params(&mut rng, FfcParameterSize::L2048N256, FfcHash::Sha256)
    .expect("params");
let (public, private) = Dsa::generate(&params, &mut rng);

let sig = private.sign_message::<Sha256>(b"message").expect("sign");
assert!(public.verify_message::<Sha256>(b"message", &sig));
```

#### ElGamal, Paillier, and the educational schemes

These are raw arithmetic schemes, not message-encryption schemes: raw ElGamal
ciphertexts are malleable and publish the message's quadratic character or
subgroup coset (see `ASYMMETRIC.md`), and none of them carries a KDF or AEAD.

`ElGamal::generate` builds a FIPS 186-4 prime-order subgroup; `generate_toy`
builds small test groups. `from_secret_exponent` imports a safe-prime full
group with a primitive generator. The [family guide](ASYMMETRIC.md#elgamal)
gives the parameter and exponent checks for both forms.

Normal APIs:

- `ElGamalPublicKey::encrypt(...)`
- `ElGamalPublicKey::encrypt_with_nonce(...)`
- `ElGamalPrivateKey::decrypt(...)` (`Option`: the ciphertext components are
  validated against the group before any exponentiation)
- `PaillierPublicKey::encrypt(...)`
- `PaillierPublicKey::encrypt_with_nonce(...)`
- `PaillierPrivateKey::decrypt(...)`
- `PaillierPublicKey::add_ciphertexts(...)`
- `PaillierPublicKey::rerandomize(&ciphertext, rng) -> Option<BigUint>`
- `Rabin`, `SchmidtSamoa`, `Cocks` expose `encrypt_raw` plus byte wrappers

Example: Paillier homomorphic addition

```rust
use cryptography::CtrDrbgAes256;
use cryptography::vt::{BigUint, Paillier};

// Fixed seed for a deterministic example only.
let mut rng = CtrDrbgAes256::new(&[5u8; 48]);
let (public, private) = Paillier::generate(&mut rng, 256).expect("paillier");

let c1 = public.encrypt_with_nonce(&BigUint::from_u64(10), &BigUint::from_u64(3))
    .expect("enc1");
let c2 = public.encrypt_with_nonce(&BigUint::from_u64(20), &BigUint::from_u64(5))
    .expect("enc2");
let sum_ct = public.add_ciphertexts(&c1, &c2).expect("add");
let sum = private.decrypt_raw(&sum_ct).expect("ciphertext below n²");
assert_eq!(sum, BigUint::from_u64(30));
```

### Short-Weierstrass EC

Every elliptic-curve public-key import (wire bytes, key blob, PEM, XML and
SPKI) applies SEC 1 v2.0 §3.2.2.1 public-key validation: coordinates in
range, the point on the curve and in the prime-order subgroup, and never the
identity. Private-key imports require 1 ≤ d < n and a valid public point d·G,
and ECDSA verification refuses the identity as well.

Curve constructors exported from `cryptography::vt`:

- prime-field curves: `p192`, `p224`, `p256`, `p384`, `p521`, `secp256k1`
- binary curves: `b163`, `k163`, `b233`, `k233`, `b283`, `k283`, `b409`,
  `k409`, `b571`, `k571`

Typed schemes:

- `Ecdh`
- `Ecdsa`
- `Ecies`
- `EcElGamal`

Low-level arithmetic is available through:

- `CurveParams`
- `AffinePoint`

#### ECDH

Generation, import, and agreement:

- `Ecdh::generate(curve, rng)`
- `Ecdh::from_secret_scalar(curve, d) -> Option<(EcdhPublicKey, EcdhPrivateKey)>`
- `EcdhPrivateKey::agree_x_coordinate(&peer) -> Option<Vec<u8>>`

Public-key encoding:

- `EcdhPublicKey::to_wire_bytes()`
- `EcdhPublicKey::from_wire_bytes(curve, bytes)`

Example:

```rust
use cryptography::CtrDrbgAes256;
use cryptography::vt::{p256, Ecdh};

// Fixed seed for a deterministic example only.
let mut rng = CtrDrbgAes256::new(&[1u8; 48]);
let (pub_a, priv_a) = Ecdh::generate(p256(), &mut rng);
let (pub_b, priv_b) = Ecdh::generate(p256(), &mut rng);

let shared_a = priv_a.agree_x_coordinate(&pub_b).expect("a");
let shared_b = priv_b.agree_x_coordinate(&pub_a).expect("b");
assert_eq!(shared_a, shared_b);
```

`Ecdh::from_secret_scalar` imports a private scalar fixed outside the crate,
such as a published test vector or another implementation's key. It returns
`None` unless `1 <= d < n`, the contract of `Ecdsa::from_secret_scalar`:

```rust
use cryptography::vt::{p256, BigUint, Ecdh};

let curve = p256();
let d = BigUint::from_u64(7);
let (public, private) = Ecdh::from_secret_scalar(curve.clone(), &d).expect("1 <= d < n");
assert_eq!(private.private_scalar(), &d);
assert_eq!(public.public_point(), &curve.scalar_mul(&curve.base_point(), &d));
assert!(Ecdh::from_secret_scalar(curve, &BigUint::zero()).is_none());
```

#### ECDSA

Generation:

- `Ecdsa::generate(curve, rng)`
- `Ecdsa::from_secret_scalar(curve, d)`

Signing and verification:

- `sign_message::<H>(message)`
- `sign_message_with_rng::<H, R>(message, rng)`
- `sign_digest::<H>(digest)`
- `sign_digest_with_rng(digest, rng)`
- `sign_digest_with_nonce(digest, nonce)`
- `verify_message::<H>(message, signature)`
- `verify(digest, signature)`
- `verify_digest_scalar(&BigUint, signature)`

Signing emits `s` as FIPS 186-5 §6.4.1 computes it;
`EcdsaSignature::to_low_s(curve)` gives the `s ≤ n/2` form protocols that
forbid malleability require. Verification accepts any `1 ≤ s < n`, so
signatures from OpenSSL and other implementations verify whether or not they
are canonical. Empty digests are refused by signing and verification.

Wire encoding for public keys and signatures:

- `EcdsaPublicKey::to_wire_bytes()`
- `EcdsaPublicKey::from_wire_bytes(curve, bytes)`
- `EcdsaSignature::to_der()` / `EcdsaSignature::from_der(bytes)` — the
  X9.62 / RFC 3279 §2.2.3 `ECDSA-Sig-Value`

Example:

```rust
use cryptography::{CtrDrbgAes256, Sha256};
use cryptography::vt::{p256, Ecdsa};

// Fixed seed for a deterministic example only.
let mut rng = CtrDrbgAes256::new(&[2u8; 48]);
let (public, private) = Ecdsa::generate(p256(), &mut rng);

let sig = private.sign_message::<Sha256>(b"ecdsa message").expect("sign");
assert!(public.verify_message::<Sha256>(b"ecdsa message", &sig));
```

#### ECIES

SEC 1 v2.0 §5.1 ECIES. SEC 1 makes it a family of schemes: the recipient picks
a key derivation function, a MAC scheme, a symmetric encryption scheme,
standard or cofactor Diffie–Hellman, and point compression, and the sender
must use the same choices. `EciesSetup` carries all five and both operations
take it; nothing is defaulted.

Generation:

- `Ecies::generate(curve, rng)`

Scheme setup (`cryptography::public_key::ecies`):

- `EciesSetup::RECOMMENDED`: ANSI-X9.63-KDF with SHA-256, AES-128-CTR,
  HMAC-SHA-256-256, cofactor Diffie–Hellman, uncompressed `R`
- `EciesSetup::new(kdf, encryption, mac, dh_primitive, point_format)`
- `EciesKdf::AnsiX963(EciesHash::{Sha1, Sha224, Sha256, Sha384, Sha512})`
- `EciesEncryption::{Xor, XorBackwardsCompatible, TdesCbc, Aes128Cbc,
  Aes192Cbc, Aes256Cbc, Aes128Ctr, Aes192Ctr, Aes256Ctr}`
- `EciesMac::{HmacSha1_160, HmacSha1_80, HmacSha224_112, HmacSha224_224,
  HmacSha256_128, HmacSha256_256, HmacSha384_192, HmacSha384_384,
  HmacSha512_256, HmacSha512_512, CmacAes128, CmacAes192, CmacAes256}`
- `EciesDhPrimitive::{Standard, Cofactor}`,
  `EciesPointFormat::{Uncompressed, Compressed}`

Hybrid encryption (SharedInfo₁ feeds the KDF and SharedInfo₂ the MAC; pass
`&[]` when absent):

- `EciesPublicKey::encrypt(setup, message, shared_info1, shared_info2, rng) -> Result<Vec<u8>, EciesError>`
- `EciesPrivateKey::decrypt(setup, ciphertext, shared_info1, shared_info2) -> Option<Vec<u8>>`

The ciphertext is `R ‖ EM ‖ D`: the SEC 1 encoding of the ephemeral point, the
symmetric ciphertext (as long as the message), and the tag. The CBC schemes
take whole blocks only, because SEC 1 defines no padding. SharedInfo₂ needs a
suffix-free format, since the MAC covers `EM ‖ SharedInfo₂` with no separator.

Public-key compact form:

- `EciesPublicKey::to_wire_bytes()`
- `EciesPublicKey::from_wire_bytes(curve, bytes)`

Example:

```rust
use cryptography::CtrDrbgAes256;
use cryptography::public_key::ecies::EciesSetup;
use cryptography::vt::{p256, Ecies};

// Fixed seed for a deterministic example only.
let mut rng = CtrDrbgAes256::new(&[4u8; 48]);
let (public, private) = Ecies::generate(p256(), &mut rng);

let setup = EciesSetup::RECOMMENDED;
let ciphertext = public
    .encrypt(setup, b"ecies payload", &[], &[], &mut rng)
    .expect("encrypt");
let plaintext = private
    .decrypt(setup, &ciphertext, &[], &[])
    .expect("decrypt");
assert_eq!(plaintext, b"ecies payload");
```

#### EC-ElGamal

Generation:

- `EcElGamal::generate(curve, rng)`

Operations:

- `encrypt_point(...) -> Option<EcElGamalCiphertext>` (`None` for a
  plaintext outside the subgroup of order `n`)
- `encrypt_point_with_nonce(...) -> Option<EcElGamalCiphertext>` (also `None`
  for a nonce outside `[1, n)`)
- `encrypt(...)`
- `encrypt_int(...)`
- `decrypt_point(...)`
- `decrypt(...)`
- `decrypt_int(ciphertext, bound)`
- `add_ciphertexts(...)`

Public-key compact form:

- `EcElGamalPublicKey::to_wire_bytes()`
- `EcElGamalPublicKey::from_wire_bytes(curve, bytes)`

This is the additive-homomorphic EC ElGamal layer, not ECIES.

`decrypt_int(ciphertext, bound)` recovers an integer in `0..bound`. The bound
is exclusive, as in a Rust range: `bound - 1` is recovered and `bound` is not,
so pick a bound above the largest value a (summed) ciphertext can hold.
Recovery is a baby-step giant-step search costing `O(sqrt(bound))` time and
memory. `EdwardsElGamalPrivateKey::decrypt_int` uses the same convention. Both refuse a `bound` above `MAX_DECRYPT_INT_BOUND` (`2^40`) with `None`
before doing any work.

```rust
use cryptography::CtrDrbgAes256;
use cryptography::vt::{p256, EcElGamal};

// Fixed seed for a deterministic example only.
let mut rng = CtrDrbgAes256::new(&[2u8; 48]);
let (public, private) = EcElGamal::generate(p256(), &mut rng);
let sum = public.add_ciphertexts(
    &public.encrypt_int(9, &mut rng),
    &public.encrypt_int(6, &mut rng),
);
assert_eq!(private.decrypt_int(&sum, 16), Some(15));
assert_eq!(private.decrypt_int(&sum, 15), None); // the bound is exclusive
```

### Edwards curves

Built-in curve constructor:

- `cryptography::public_key::ec_edwards::ed25519() -> TwistedEdwardsCurve`

Typed schemes:

- `Ed25519`
- `EdDsa`
- `EdwardsDh`
- `EdwardsElGamal`

Low-level arithmetic:

- `TwistedEdwardsCurve`
- `EdwardsPoint`

#### Ed25519

Key generation and signing use a fixed-base comb that reads every table entry
under a mask, with fixed-width arithmetic modulo `L`. The assembly checks
cover `sign_message` on three targets; `scripts/ct_timing` records its measured
timing. Key generation shares the comb but has no separate assembly claim.
Verification reads public data and uses variable-time arithmetic.

Public keys and a signature's R are decoded exactly as RFC 8032 §5.1.3
specifies, and verification checks §5.1.7's cofactored equation
[8][S]B = [8]R + [8][k]A'. Small-order and mixed-order public keys are
accepted, as RFC 8032 accepts them. Such a key binds no secret: under a
small-order key, a signature with the neutral R and S = 0 verifies for every
message. A caller that needs a key tied to a secret should check
`is_valid_public_point` on its point.

Generation and import:

- `Ed25519::generate(rng)`
- `Ed25519::from_seed([u8; 32])`

Encodings:

- `Ed25519PublicKey::to_raw_bytes()`
- `Ed25519PublicKey::from_raw_bytes(bytes)`
- `Ed25519PrivateKey::to_raw_bytes()`
- `Ed25519PrivateKey::from_raw_bytes(bytes)`
- `Ed25519Signature::to_key_blob()`
- `Ed25519Signature::from_key_blob(bytes)`

Signing and verification:

- `Ed25519PrivateKey::sign_message(message) -> Ed25519Signature`
- `Ed25519PrivateKey::sign_message_bytes(message) -> Vec<u8>`
- `Ed25519PublicKey::verify_message(message, signature)`
- `Ed25519PublicKey::verify_message_bytes(message, signature_bytes)`

Example:

```rust
use cryptography::CtrDrbgAes256;
use cryptography::vt::Ed25519;

// Fixed seed for a deterministic example only.
let mut rng = CtrDrbgAes256::new(&[6u8; 48]);
let (public, private) = Ed25519::generate(&mut rng);

let sig = private.sign_message(b"ed25519");
assert!(public.verify_message(b"ed25519", &sig));
```

#### Generic EdDSA over Edwards curves

Generation:

- `EdDsa::generate(curve, rng)`
- `EdDsa::from_secret_scalar(curve, d)`

Signing and verification:

- `sign_message::<H, R>(message, rng)`
- `sign_message_with_nonce::<H>(message, nonce)`
- `sign_message_bytes::<H, R>(message, rng)`
- `verify_message::<H>(message, signature)`
- `verify_message_bytes::<H>(message, signature_bytes)`

Public-key compact form:

- `EdDsaPublicKey::to_wire_bytes()`
- `EdDsaPublicKey::from_wire_bytes(curve, bytes)`

Example:

```rust
use cryptography::{CtrDrbgAes256, Sha512};
use cryptography::public_key::ec_edwards::ed25519;
use cryptography::vt::EdDsa;

// Fixed seed for a deterministic example only.
let mut rng = CtrDrbgAes256::new(&[8u8; 48]);
let (public, private) = EdDsa::generate(ed25519(), &mut rng);

let sig = private.sign_message::<Sha512, _>(b"eddsa", &mut rng).expect("sign");
assert!(public.verify_message::<Sha512>(b"eddsa", &sig));
```

#### Curve25519 / Curve448 Diffie-Hellman (RFC 7748)

`X25519` and `X448` are the Montgomery-ladder ECDH primitives from RFC 7748.
Their secret-scalar paths use fixed-width arithmetic: the field arithmetic uses fixed-radix limbs (5×51 for X25519, 8×56 for
X448), conditional swaps are mask-driven, and there is no data-dependent
branching or table indexing.

Functional API:

- `X25519::scalar_mult(&[u8; 32], &[u8; 32]) -> [u8; 32]`
- `X25519::scalar_mult_base(&[u8; 32]) -> [u8; 32]`
- `X25519::generate(rng) -> (X25519PublicKey, X25519PrivateKey)`
- `X448::scalar_mult(&[u8; 56], &[u8; 56]) -> [u8; 56]`
- `X448::scalar_mult_base(&[u8; 56]) -> [u8; 56]`
- `X448::generate(rng) -> (X448PublicKey, X448PrivateKey)`

Key types:

- `X25519PrivateKey` / `X25519PublicKey` (32-byte raw)
- `X448PrivateKey` / `X448PublicKey` (56-byte raw)

Both private-key types zeroise on drop and expose `from_raw_bytes` /
`to_raw_bytes` / `from_raw_bytes_wiping` / `to_public_key` / `agree`. `agree`
returns `Option<[u8; N]>` and rejects the all-zero output (low-order point)
per the conservative recommendation in RFC 7748 §6.

Example (X25519):

```rust
use cryptography::CtrDrbgAes256;
use cryptography::vt::X25519;

let mut rng = CtrDrbgAes256::new(&[0x11u8; 48]);
let (pub_a, priv_a) = X25519::generate(&mut rng);
let (pub_b, priv_b) = X25519::generate(&mut rng);
let shared_a = priv_a.agree(&pub_b).expect("non-low-order");
let shared_b = priv_b.agree(&pub_a).expect("non-low-order");
assert_eq!(shared_a, shared_b);
```

`cargo test` runs the RFC 7748 §5.2 vectors and the 1- and 1000-iteration
cases. The million-iteration tests are ignored by default; run them with
`cargo test --release -- --ignored rfc7748_section5_2_iter_1m`.

#### HPKE: message encryption (RFC 9180)

`Hpke` provides RFC 9180 message encryption, reusable authenticated
encryption contexts and secret export. An `Hpke` value is a ciphersuite, built
at run time from any KEM, KDF and AEAD that RFC 9180 §7 registers, and it runs
in any of the RFC's four modes.

Choices:

- `HpkeKem::{P256HkdfSha256, P384HkdfSha384, P521HkdfSha512, X25519HkdfSha256,
  X448HkdfSha512}`
- `HpkeKdf::{HkdfSha256, HkdfSha384, HkdfSha512}`
- `HpkeAead::{Aes128Gcm, Aes256Gcm, ChaCha20Poly1305, ExportOnly}` — under
  `ExportOnly` a context exports secrets and neither seals nor opens.
- `HpkeMode::{Base, Psk { psk, psk_id }, Auth { sender }, AuthPsk { psk,
  psk_id, sender }}` — base needs the recipient's public key alone, PSK adds a
  pre-shared key and its identifier, auth adds the sender's key, auth-PSK
  both. The sender's key is the private key in a sender's setup and the public
  key in a recipient's. A PSK mode with an empty key or identifier returns
  `None`.

Keys, each tied to one KEM:

- `HpkeKem::generate_key_pair(rng) -> (HpkePrivateKey, HpkePublicKey)`
- `HpkeKem::derive_key_pair(ikm) -> Option<(HpkePrivateKey, HpkePublicKey)>`
- `HpkePublicKey::serialize()` / `HpkePublicKey::deserialize(kem, bytes)` and
  the same pair on `HpkePrivateKey` — the byte forms of RFC 9180 §7.1.1 and
  §7.1.2. Deserializing validates: a P-256, P-384 or P-521 public key must be
  the uncompressed encoding of a point on the curve, and a private scalar must
  be in `[1, n - 1]`.

Single-shot, in the mode given:

- `suite.seal(&recipient_public, info, aad, plaintext, mode, rng) -> Option<(Vec<u8>, Vec<u8>)>`
- `suite.open(enc, &recipient_private, info, aad, ciphertext, mode) -> Option<Vec<u8>>`
- `suite.send_export(&recipient_public, info, exporter_context, len, mode, rng) -> Option<(Vec<u8>, Vec<u8>)>`
- `suite.receive_export(enc, &recipient_private, info, exporter_context, len, mode) -> Option<Vec<u8>>`

Multi-message contexts:

- `suite.setup_sender(&recipient_public, info, mode, rng) -> Option<(Vec<u8>, HpkeContext)>`
- `suite.setup_recipient(enc, &recipient_private, info, mode) -> Option<HpkeContext>`
- `HpkeContext::seal(aad, plaintext)` on a sender's context,
  `HpkeContext::open(aad, ciphertext)` on a recipient's
- `HpkeContext::export(exporter_context, len)` — secrets for a protocol
  outside the AEAD, from the same handshake
- `HpkeContext::sequence()`

A context is directional and ordered: the sequence number is XORed into the
base nonce, so the two sides must seal and open in the same order, and a
refused `open` does not advance it. A context that has sealed `2^64 - 1`
messages seals no more. `info` binds the application's context into the key
schedule, so sender and recipient must pass the same value; `aad` is per
message. Opening returns `None` if any of them, or the encapsulation, was
altered.

The X25519 and X448 KEMs run on the Montgomery ladders that
`scripts/ct_codegen.sh` reads. The P-256, P-384 and P-521 KEMs run on the
variable-time Weierstrass scalar multiplication.

Example:

```rust
use cryptography::CtrDrbgAes256;
use cryptography::vt::{Hpke, HpkeAead, HpkeKdf, HpkeKem, HpkeMode, HpkePublicKey};

let mut rng = CtrDrbgAes256::new(&[0x33u8; 48]);
let kem = HpkeKem::X25519HkdfSha256;
let suite = Hpke::new(kem, HpkeKdf::HkdfSha256, HpkeAead::ChaCha20Poly1305);
let (recipient_private, recipient_public) = kem.generate_key_pair(&mut rng);
let info = b"example app v1";

// The recipient publishes its key; the sender reads it back.
let published = recipient_public.serialize();
let recipient_public = HpkePublicKey::deserialize(kem, &published).expect("a public key");

let (enc, mut sender) = suite
    .setup_sender(&recipient_public, info, HpkeMode::Base, &mut rng)
    .expect("sender context");
let first = sender.seal(b"header", b"the first message").expect("seal");
let second = sender.seal(b"header", b"the second").expect("seal");

let mut recipient = suite
    .setup_recipient(&enc, &recipient_private, info, HpkeMode::Base)
    .expect("recipient context");
assert_eq!(recipient.open(b"header", &first).unwrap(), b"the first message");
assert_eq!(recipient.open(b"header", &second).unwrap(), b"the second");
assert_eq!(sender.export(b"label", 32), recipient.export(b"label", 32));
```

Validation: the 128 vectors of the file RFC 9180 cites as its test vectors, in
`tests/vectors/rfc9180_test_vectors.txt` — four KEMs, two KDFs, the four AEAD
identifiers and all four modes, each with `DeriveKeyPair`, the encapsulated
shared secret, the key schedule's intermediate values, six encryptions and the
three exported values. RFC 9180 publishes no vectors for DHKEM(P-384,
HKDF-SHA384) or HKDF-SHA384; they are checked by round trips in every mode
with every AEAD, by their sizes, and by decapsulation refusing an invalid
encapsulated key.

#### Edwards Diffie-Hellman

Generation and agreement:

- `EdwardsDh::generate(curve, rng)`
- `EdwardsDhPrivateKey::agree_compressed_point(&peer) -> Option<Vec<u8>>`

Public-key compact form:

- `EdwardsDhPublicKey::to_wire_bytes()`
- `EdwardsDhPublicKey::from_wire_bytes(curve, bytes)`

Example:

```rust
use cryptography::CtrDrbgAes256;
use cryptography::public_key::ec_edwards::ed25519;
use cryptography::vt::EdwardsDh;

// Fixed seed for a deterministic example only.
let mut rng = CtrDrbgAes256::new(&[10u8; 48]);
let (pub_a, priv_a) = EdwardsDh::generate(ed25519(), &mut rng);
let (pub_b, priv_b) = EdwardsDh::generate(ed25519(), &mut rng);

let shared_a = priv_a.agree_compressed_point(&pub_b).expect("a");
let shared_b = priv_b.agree_compressed_point(&pub_a).expect("b");
assert_eq!(shared_a, shared_b);
```

#### Edwards ElGamal

Generation:

- `EdwardsElGamal::generate(curve, rng)`

Operations:

- `encrypt_point(...) -> Option<EdwardsElGamalCiphertext>` (`None` for a
  plaintext that is neither the neutral element nor in the subgroup of order
  `n`)
- `encrypt_point_with_nonce(...) -> Option<EdwardsElGamalCiphertext>` (also
  `None` for a nonce outside `[1, n)`)
- `encrypt_int(...)`
- `decrypt_point(...) -> Option<EdwardsPoint>` (`None` unless both points are
  valid for the key's curve)
- `decrypt_int(ciphertext, bound)`
- `add_ciphertexts(...)`

Public-key compact form:

- `EdwardsElGamalPublicKey::to_wire_bytes()`
- `EdwardsElGamalPublicKey::from_wire_bytes(curve, bytes)`

`decrypt_int(ciphertext, bound)` follows the EC-ElGamal convention: `bound` is
exclusive, so the result is `Some(m)` only for `m < bound`.

## Post-quantum

KEMs establish shared secrets. They do not encrypt application plaintext, and
implicit rejection means that a returned secret is not proof of a valid peer
ciphertext. Use the KEM inside the protocol's authenticated construction.

| Family | Entry points | Encoding and timing notes |
|---|---|---|
| ML-KEM | `MlKem::keygen`, `encaps`, `decaps` | FIPS 203; wire and key-blob forms, plus standard PKIX containers; masked decapsulation and implicit rejection |
| ML-DSA | `MlDsa::keygen`, `sign`, `verify` | FIPS 204; contexts and deterministic randomness entry points; signing includes rejection sampling |
| NTRU KEM | Parameter-specific exports under `vt` | Four round-3 parameter sets; compact wire encodings and implicit rejection |
| NTRUEncrypt | Parameter-specific EES exports under `vt` | Nine SVES-3 parameter sets; encryption with bounded message sizes |
| UOV | `Uov::keygen`, `sign`, `verify` | Four parameter sets, three key forms; signing retries singular systems |
| HQC | `Hqc::keygen`, `encaps`, `decaps` | Three v5.1 parameter sets; 32-byte private seed; key-dependent sampling during decapsulation |

Raw wire formats need the parameter set supplied separately. Key blobs carry
crate-defined metadata; they are not interchangeable with SPKI or PKCS #8.
UOV and HQC expose wire and key-blob forms, without a standard PKIX wrapper.

### ML-KEM: parse a peer ciphertext and derive role-specific keys

A wire encoding does not carry its parameter set. The receiving protocol must
agree that set before parsing; do not infer it from a successful decapsulation.
This example transfers the public key and ciphertext through their byte forms,
then derives a directional key from the established secret. Fixed seeds and
encapsulation randomness below are test fixtures, never deployment values.

```rust
use cryptography::{Hkdf, Sha256};
use cryptography::vt::{MlKem, MlKemParameterSet, MlKemPublicKey, MlKemCiphertext};

let params = MlKemParameterSet::MlKem768;
let (public, private) = MlKem::keygen_from_seed(params, &[0x42; 64]);
let public_bytes = public.to_wire_bytes();
let peer_key = MlKemPublicKey::from_wire_bytes(params, &public_bytes).unwrap();
let (ciphertext, sender) = MlKem::encaps_with_randomness(&peer_key, &[0x24; 32]);
let bytes = ciphertext.to_wire_bytes();
let parsed = MlKemCiphertext::from_wire_bytes(params, &bytes).unwrap();
let receiver = MlKem::decaps(&private, &parsed).unwrap();
assert_eq!(sender, receiver);
assert!(MlKemCiphertext::from_wire_bytes(params, &bytes[..bytes.len()-1]).is_none());

let mut key = [0u8; 32];
let hkdf = Hkdf::<Sha256>::extract(None, &receiver.to_wire_bytes());
assert!(hkdf.expand(b"example/v1/client-to-server", &mut key));
```

A well-shaped modified ciphertext may parse and yield a different fallback
secret. A protocol's authenticated next step detects the resulting key mismatch;
the KEM return value does not. The example's label is illustrative: a real
protocol must define transcript binding, party authentication and key confirmation.

### ML-DSA: contexts are signed inputs

FIPS 204 contexts contain at most 255 bytes. A signature verified under another
context is invalid even when the message is unchanged. `verify_with_context`
returns `None` for an oversized context, `Some(false)` for an invalid signature,
and `Some(true)` for a valid one. Signing may return `None` on the implementation's
814-attempt rejection cap as well as an oversized context. The empty-context
`verify` convenience method is not interchangeable with nonempty contexts.

```rust
use cryptography::vt::{MlDsa, MlDsaParameterSet, MlDsaSignature};

let params = MlDsaParameterSet::MlDsa44;
let (public, private) = MlDsa::keygen_from_seed(params, &[0x35; 32]);
let signature = MlDsa::sign_with_randomness_and_context(
    &private, b"message", &[0x53; 32], b"example/v1",
).expect("bounded signing attempts");
let wire = signature.to_wire_bytes();
let signature = MlDsaSignature::from_wire_bytes(params, &wire).unwrap();
assert_eq!(MlDsa::verify_with_context(&public, b"message", &signature, b"example/v1"), Some(true));
assert_eq!(MlDsa::verify_with_context(&public, b"message", &signature, b"other"), Some(false));
assert_eq!(MlDsa::verify_with_context(&public, b"message", &signature, &[0; 256]), None);
```

### HQC key encapsulation

A KEM establishes a shared secret; it does not encrypt application plaintext.
HQC's decapsulation uses implicit rejection: `Some` is not an authentication
result. A protocol must use the derived key in its authenticated construction.

```rust
use cryptography::vt::{Hqc, HqcParameterSet};
use cryptography::CtrDrbgAes256Ct;

let mut rng = CtrDrbgAes256Ct::new(&[0x42; 48]); // test seed only
let (public, private) = Hqc::keygen(HqcParameterSet::Hqc1, &mut rng);
let (ciphertext, sender_secret) = Hqc::encaps(&public, &mut rng);
let receiver_secret = Hqc::decaps(&private, &ciphertext).expect("same parameter set");
assert_eq!(sender_secret, receiver_secret);
```

### UOV signatures

All three key forms represent the same scheme; the compact forms trade stored
key material for expansion work. Compressed-key verification streams public
coefficients instead of constructing the whole expanded public key.

```rust
use cryptography::vt::{Uov, UovParameterSet, UovVariant};
use cryptography::CtrDrbgAes256Ct;

let mut rng = CtrDrbgAes256Ct::new(&[0x43; 48]); // test seed only
let (public, private) = Uov::keygen(UovParameterSet::UovIs, UovVariant::PkcSkc, &mut rng);
let signature = Uov::sign(&private, b"message", &mut rng).expect("invertible system");
assert!(Uov::verify(&public, b"message", &signature));
```

[POSTQUANTUM.md](POSTQUANTUM.md#working-examples) supplies full wire/blob
round trips, parameter sizes, and ML-KEM, ML-DSA and NTRU examples.


## Matching the API to an existing protocol

The table maps protocol requirements to this crate's operations, parameters
and wire profiles.

| Protocol requirement | API | Boundary to preserve |
|---|---|---|
| Authenticated symmetric records | `Gcm<Aes256Ct>`, `ChaCha20Poly1305`, or the specified AEAD | Unique nonces, exact tag/profile and authenticated metadata; replay tracking is separate |
| Keyed integrity / key derivation | `Hmac<H>` / `Hkdf<H>` | A MAC and a KDF have different roles; frame inputs and use agreed labels |
| Deterministic random generation | `CtrDrbgAes256Ct`, `HashDrbg`, `HmacDrbg`, `FastKeyErasure` | External entropy, reseed policy and Generate-versus-stream semantics |
| Standard RSA encryption / signature | `RsaOaep` / `RsaPss`; `RsaPkcs1v15Encrypt` / `RsaPkcs1v15Sign` where a protocol fixes PKCS #1 v1.5 | Hash, label, seed/salt sizes, blinding and variable-time arithmetic |
| Curve signatures | `Ecdsa`, `Ed25519`, or generic `EdDsa` as specified | Curve, encoding, nonce derivation and verification policy differ |
| Classical agreement / hybrid encryption | `X25519`, `X448`, `Ecdh`, `Hpke`, `Ecies` | Agreement output needs the specified KDF; authentication and transcript binding are protocol work |
| Post-quantum shared secret | `MlKem`, round-3 NTRU, `Hqc` | Parameter set and implicit rejection; complete-operation timing differs |
| Post-quantum signature | `MlDsa`, `Uov` | Context/framing, key variant, retry behavior and wire profile |
| Homomorphic arithmetic | `EcElGamal`, `EdwardsElGamal`, `Paillier` | Restricted mathematical message spaces and intentional malleability |

The NTRUEncrypt types report `NtruEesError`, re-exported by `cryptography::vt`;
its variants and refusal conditions are in the
[family guide](POSTQUANTUM.md#ntruencrypt-failures).

## Low-Level Arithmetic Surfaces

`cryptography::vt` re-exports these arithmetic building blocks:

- `BigUint`, `BigInt`, `Sign`
- `MontgomeryContext`, `MontgomeryResidue`, `MontgomeryScratch`
- `CurveParams`, `AffinePoint`, `ExplicitField`

`TwistedEdwardsCurve` and `EdwardsPoint` are in
`cryptography::public_key::ec_edwards`.

The multiprecision layer itself — those bigint types plus the number
theory, GF(2^m) fields, and sampling — lives in the sibling
[rump](https://github.com/darrelllong/rump) crate, whose own
[MANUAL](https://github.com/darrelllong/rump/blob/main/MANUAL.md) documents
every one of its public APIs with worked, test-pinned examples. This crate
re-exports the bigint types through `cryptography::vt` only; everything else
in rump is reached as `rump::...` directly. `public_key::primes` keeps the
cryptographic policy that rump does not own (the hash-hardened primality test
for untrusted candidates, discrete-log group construction, and the CSPRNG
bridge).

Those are the right tools when you are testing formulas, reconstructing known
vectors, or experimenting with the math directly. They are not the normal
application-level entry points.

## Surface API Reference

Generate the method reference from the checked-out source:

```text
cargo doc --no-deps --open
```

The root `cryptography` module documents symmetric types and shared traits;
`cryptography::vt` lists the public-key exports. Follow a type to its methods
for input sizes, errors, wire formats and timing scope. The published package's
reference is also on [docs.rs](https://docs.rs/cryptography-rs); it can lag work
that has not yet been published.

| Source area | Guide |
|---|---|
| Ciphers, modes, hashes and generators | [SYMMETRIC.md](SYMMETRIC.md) |
| Classical public-key operations and serialization | [ASYMMETRIC.md](ASYMMETRIC.md) |
| Post-quantum operations, encodings and parameter sizes | [POSTQUANTUM.md](POSTQUANTUM.md) |
| Specification and vector provenance | [SPECIFICATIONS.md](SPECIFICATIONS.md) |
| Build and release validation | [VALIDATION.md](VALIDATION.md) |
