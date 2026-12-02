# Symmetric cryptography

This guide explains the implemented cipher, mode, hash and generator families,
the choices visible in the API, and how to interpret their measurements. The
[manual](MANUAL.md) gives complete application examples; the source-directory
guides provide detailed [cipher](src/ciphers/README.md),
[mode](src/modes/README.md), [hash](src/hash/README.md) and
[generator](src/cprng/README.md) contracts. All sizes are bytes unless marked
as bits. Benchmark tables at the end retain their recorded build and host.

## Common Block-Cipher API

A block cipher is a keyed permutation on a fixed-width block. It does not
choose an IV, pad a message, authenticate ciphertext or manage a stream cursor.
Every block cipher implements this interface:

```text
trait BlockCipher {
    const BLOCK_LEN: usize;
    fn encrypt(&self, block: &mut [u8]);
    fn decrypt(&self, block: &mut [u8]);
}
```

The slice must have exactly `BLOCK_LEN` bytes; other lengths panic. Concrete
types also offer fixed-array block methods. Key schedules are reusable; their
owned secret storage is wiped on drop. A borrowed key passed to `new` remains
owned by the caller. See each constructor's `*_wiping` alternative when the
caller wants its input array erased after expansion.

### Fast and Ct paths have the same wire behavior

For table-driven families, bare names such as `Aes256` select the software
throughput path; secret-indexed tables make that path variable-time. The `Ct`
siblings implement the same permutation with masked operations, circuits or
fixed table scans. Serpent's `Ct` aliases name its existing bitsliced core.
SIMON and SPECK have no separate `Ct` types: their specified bitwise/ARX rounds
already avoid S-box lookups. These distinctions are about the implementation,
not a different key, ciphertext format or number of rounds.

```rust
use cryptography::{Aes256, Aes256Ct, BlockCipher};

let key = [0x42; 32]; // test fixture
let mut fast = [0x24; 16];
let mut masked = fast;
Aes256::new(&key).encrypt(&mut fast);
Aes256Ct::new(&key).encrypt(&mut masked);
assert_eq!(fast, masked);
Aes256Ct::new(&key).decrypt(&mut masked);
assert_eq!(masked, [0x24; 16]);
```

A generic mode inherits the cipher's timing. `Gcm<Aes256>` combines masked
GHASH with variable-time AES. The portable library uses software AES; the
separate `fast/` crates are experiments. The root `arm-sha3` feature accelerates
Keccak after runtime detection and falls back to the portable permutation.

## Cipher Families

### Block Ciphers

The table names the actual structure that a reader will find in the source.
Key sizes are encoded key bytes; DES's parity bits do not add key entropy.

| Family and source | Key / block bytes | Round structure and implementation distinction |
|---|---|---|
| [AES](src/ciphers/aes.rs), FIPS 197 | 16/24/32; block 16 | 10/12/14 substitution-permutation rounds; table path versus Boyar–Peralta Boolean S-box circuit |
| [DES / Triple-DES](src/ciphers/des.rs), FIPS 46-3 / SP 800-67 | DES 8; TDEA 16/24; block 8 | DES's 16-round Feistel permutation, composed as EDE for TDEA; weak/degenerate-key rejection ignores the parity bits |
| [CAST-128](src/ciphers/cast128.rs), RFC 2144 | 5–16; block 8 | 12 rounds for keys up to 10 bytes, otherwise 16; fixed S-boxes with key-dependent masking/rotation subkeys; Ct scans tables |
| [Camellia](src/ciphers/camellia.rs), RFC 3713 | 16/24/32; block 16 | Feistel rounds with FL/FLINV layers inserted between groups of rounds; 18 rounds for 128-bit keys, 24 for longer keys |
| [Serpent](src/ciphers/serpent.rs) | 16/24/32; block 16 | 32 bitsliced substitution/linear rounds; plain and Ct names share one core |
| [Twofish](src/ciphers/twofish.rs) | 16/24/32; block 16 | 16 Feistel rounds with whitening, q permutations, keyed S-box composition and MDS/RS arithmetic; Ct uses fixed table scans |
| [SEED](src/ciphers/seed.rs), RFC 4269 | 16; block 16 | 16-round Feistel construction; G transforms and subkey schedule remain explicit |
| [PRESENT](src/ciphers/present.rs) | 10/16; block 8 | 31 rounds of 4-bit substitution and bit permutation, followed by final key addition |
| [Magma](src/ciphers/magma.rs), RFC 8891 | 32; block 8 | 32-round Feistel structure; nibble substitution and rotate after key addition |
| [Grasshopper](src/ciphers/grasshopper.rs), RFC 7801 | 32; block 16 | Key addition/substitution and a byte-field linear transform; ten round keys, with final key addition |
| [SM4](src/ciphers/sm4.rs) | 16; block 16 | 32 rounds using `T = L(tau(x))`; key scheduling uses its distinct linear map |
| [SIMON](src/ciphers/simon.rs) | Ten parameter sets; blocks 4–16 | Feistel rounds with AND, XOR and rotations; word width, key words and round count follow the named variant |
| [SPECK](src/ciphers/speck.rs) | Ten parameter sets; blocks 4–16 | Addition/rotation/XOR rounds; word width and round count follow the named variant |

DES, MD5 and other historical primitives are retained for compatibility,
reproduction and comparison. Per-key data-volume limits depend on the cipher's
block size and the mode.

The shared byte-field helpers retain each algorithm's reduction polynomial.
AES uses `0x1b`, Grasshopper `0xc3`; byte widths alone do not make their field
multiplications interchangeable. See [ANALYSIS.md](ANALYSIS.md#small-binary-fields-share-the-operation-retain-its-parameters)
for the shared helpers, their const forms for tables and table-driven types,
and the barrier forms that the `Ct` types, HQC and UOV use on secrets.

### Stream Ciphers

A stream cipher evolves a keyed state and XORs generated bytes into data.
`StreamCipher::fill` also **XORs**: it is not the overwriting `Csprng::fill_bytes`
interface. Partial keystream blocks survive byte-call boundaries, so processing
one buffer or arbitrary chunks gives the same ciphertext.

| Family | Key / nonce bytes | Implementation and position contract |
|---|---|---|
| [ChaCha20](src/ciphers/chacha20.rs), RFC 8439 | 32 / 12 | 20 ARX rounds, 64-byte blocks, bounded 32-bit block counter |
| [XChaCha20](src/ciphers/chacha20.rs) | 32 / 24 | HChaCha20 subkey derivation followed by the ChaCha20 stream; same counter bound |
| [Salsa20](src/ciphers/salsa20.rs) | 16 or 32 / 8 | 20 ARX rounds with Salsa's state layout and a 64-bit block counter |
| [Rabbit](src/ciphers/rabbit.rs), RFC 4503 | 16 / 8 | Coupled counters and nonlinear g functions; explicit no-IV construction is also available |
| [SNOW 3G](src/ciphers/snow3g.rs) | 16 / 16 | LFSR/FSM state and byte substitutions; table and Ct variants share byte buffering |
| [ZUC-128](src/ciphers/zuc.rs) | 16 / 16 | 31-bit LFSR words, bit reorganization and nonlinear filter; table and Ct variants |

```rust
use cryptography::XChaCha20;

let key = [0x42; 32];
let nonce = [0x24; 24];
let mut a = [0xa5; 145];
let mut b = a;
XChaCha20::new(&key, &nonce).fill(&mut a);
let mut stream = XChaCha20::new(&key, &nonce);
stream.fill(&mut b[..5]);
stream.fill(&mut b[5..67]);
stream.fill(&mut b[67..]);
assert_eq!(a, b);
```

Recreating a stream with the same key/nonce repeats its output. ChaCha20 and
XChaCha20 panic when a request exceeds `keystream_remaining`; their counter
cannot silently wrap. Repositioning with `set_counter` clears the buffer but
can repeat an already-used range. The explicit SNOW/ZUC word API discards
pending bytes before producing another word. These are position controls, not
nonce allocation or authentication mechanisms. Telecom bearer/direction framing
is not supplied by the raw SNOW/ZUC constructors.

## Modes, Hashes, and MACs

### Modes

| Purpose | Types | Shape restrictions |
|---|---|---|
| Unauthenticated block/feedback modes | `Ecb`, `Cbc`, `Cfb`, `Cfb8`, `Ofb`, `Ctr` | ECB/CBC/full-block CFB require whole blocks; other byte modes allow a tail; IV/counter is one cipher block |
| Block-cipher authentication | `Cmac`, `Gmac`, `GmacVt` | CMAC supports 8/16-byte blocks; GMAC requires 16; only full tags are accepted |
| Authenticated encryption | `Ccm`, `Gcm`, `GcmVt`, `Eax`, `Ocb`, `Siv` | This implementation requires 16-byte cipher blocks; each construction has its own nonce/tag limits |
| AES-GCM-SIV | `Aes128GcmSiv`, `Aes256GcmSiv`, and their Ct aliases | Sealed AES-128/256 implementations, 12-byte nonce, 16-byte tag |
| ChaCha20-Poly1305 | `ChaCha20Poly1305` | 32-byte key, 12-byte nonce, 16-byte tag |
| Storage data units | `Xts` | Two independent 16-byte-block cipher keys; at least one block, up to 2^20 blocks; **no authentication** |
| Key wrapping | `AesKeyWrap` | RFC 3394; plaintext at least 16 bytes and multiple of 8; no padded RFC 5649 form |

The [complete shape table](src/modes/README.md#compatibility-and-input-shapes)
records nonce ranges, tag choices and payload bounds. For example, CCM's nonce
length determines its length-field width and therefore its maximum message.
OCB's tag length is part of the algorithm parameterization, not truncation of a
16-byte OCB result. SIV takes separate MAC/CTR keys and bounds its S2V associated
data vector. These differences are part of a protocol's wire profile.

For GCM, the maximum payload is `(2^32 - 2) * 16` bytes. Encryption asserts
this bound; decryption returns `false` with the ciphertext unchanged. A bad tag
also preserves the ciphertext. Invalid API preconditions can still panic,
including an empty GCM nonce or an incompatible cipher block size. A parser
must validate those shapes before calling. Do not expose plaintext before the
returned authentication result succeeds.

```rust
use cryptography::{Aes128Ct, Gcm};

let aead = Gcm::new(Aes128Ct::new(&[0x42; 16]));
let nonce = [0x24; 12]; // fixture; unique under the key in a protocol
let mut data = b"record body".to_vec();
let tag = aead.encrypt(&nonce, b"version and header", &mut data);
let ciphertext = data.clone();
assert!(!aead.decrypt(&nonce, b"different header", &mut data, &tag));
assert_eq!(data, ciphertext);
assert!(aead.decrypt(&nonce, b"version and header", &mut data, &tag));
assert_eq!(data, b"record body");
```

CTR/OFB wrappers restart from each supplied counter/IV; they do not retain
stream position between calls. Reusing the starting counter for successive
chunks repeats keystream. CBC needs an unpredictable IV; none of these basic
modes supplies authenticity. SIV and GCM-SIV have specified nonce-misuse
resistance, but still reveal repeated-message relationships and do not prevent
replay. The [bounded record example](MANUAL.md#worked-example-a-bounded-authenticated-record)
shows framing and rejection, while leaving nonce allocation to the caller.

### Hashes and XOFs

Fixed-output hashes include MD5, RIPEMD-160, SHA-1, SHA-224/256/384/512,
SHA-512/224, SHA-512/256, and SHA3-224/256/384/512. Their `Digest` interface
supports arbitrary update chunking, consuming finalization, and a reset that
wipes the previous state. The [hash table](src/hash/README.md) lists exact
output and block/rate sizes. SHA-512/256 is a specified IV/algorithm variant,
not simply the first 32 bytes of ordinary SHA-512.

SHAKE128/256 implement `Xof`: absorb with `update`, then read as much output as
needed with `squeeze`. The first squeeze ends absorption, even if its output is
empty; updating afterward panics. Further squeezes continue the same stream.
A shorter SHAKE output is a prefix of a longer one for the same input.

### MACs and key derivation

`Hmac<H>` is the keyed authentication construction for fixed-output hashes.
`verify` requires a full-length tag; it does not accept an arbitrary truncated
prefix. Raw prefix hashing is not a substitute. SHA-3's resistance to the
Merkle–Damgård length-extension attack does not itself define a MAC protocol.
CMAC/GMAC live in the mode layer; Poly1305 is a one-time authenticator whose
one-time key must not be reused.

`Hkdf<H>` separates extract from expand. Importing a PRK requires exactly one
hash output's bytes here. Expansion refuses beyond 255 hash-output blocks and
leaves the output unchanged on that refusal. Each expansion starts from block
one; distinct key roles need distinct agreed `info` labels.

```rust
use cryptography::{Hmac, Hkdf, Sha256};

let hkdf = Hkdf::<Sha256>::extract(Some(b"example salt"), &[0x42; 32]);
let mut key = [0u8; 32];
assert!(hkdf.expand(b"example/v1/authentication", &mut key));
let tag = Hmac::<Sha256>::compute(&key, b"record");
assert!(Hmac::<Sha256>::verify(&key, b"record", &tag));
assert!(!Hmac::<Sha256>::verify(&key, b"changed", &tag));
assert!(!Hmac::<Sha256>::verify(&key, b"record", &tag[..16]));
```

## CSPRNGs

All generators are deterministic and require external secret seed material.
They do not obtain OS entropy, validate its entropy content, or automatically
heal state compromise. The entropy repository supplies OS and lifecycle policy.

| Mechanism | Public type | Seeding and state contract |
|---|---|---|
| SP 800-90A CTR_DRBG, no DF | `CtrDrbgAes256`, `CtrDrbgAes256Ct` | 48-byte conditioned seed; AES-256 encrypt-only schedule; table/Ct aliases agree byte for byte |
| SP 800-90A Hash_DRBG | `HashDrbg` | SHA-256; V and C each 440 bits, plus a reseed counter; at least 32 entropy bytes plus 16 nonce bytes at instantiate |
| SP 800-90A HMAC_DRBG | `HmacDrbg` | HMAC-SHA-256; same minimum seed/nonce lengths |
| ChaCha20 fast key erasure | `FastKeyErasure` | 32-byte key; each 512-byte refill reserves 32 bytes as next key and erases output as it is served |

A direct SP 800-90A Generate request is at most 65,536 bytes; reseeding is required
past 2^48 requests. CTR_DRBG uses assertions for these violations; HashDrbg and
HmacDrbg return `DrbgError`. The `Csprng::fill_bytes` adapters split large
buffers into requests and cannot return reseed errors. Generate-call boundaries
change output because each request updates state. FastKeyErasure instead
preserves stream continuity across arbitrary request splitting. None of these
`fill_bytes` methods XORs; they overwrite the destination.

See the [generator guide](src/cprng/README.md) for refusal examples, entropy versus
length checks, compromise boundaries, and the exact meaning of reseeding.
HKDF is the separate interface for deriving labeled keys from existing key
material. Expanding a password through a DRBG does not make it a strong seed.

## Symmetric Performance

Every number in this section was measured on December 1–2, 2026 at cryptography
`4faab92` (0.8.2). The cipher and hash tables are one sweep on three hosts;
[bench/sweep-2026-12-01](bench/sweep-2026-12-01/README.md) has the per-host
tables, the host records, the procedure and the merge commands. It also
compares 0.8.1 with 0.8.2 case by case and records how far single cases moved
between builds of nearly the same source.

`pilot_cipher` encrypts a 262,144-byte buffer per round, a block at a time for
a block cipher and in one `fill` for a stream cipher, and prints MB/s.
[pilot-bench](https://github.com/darrelllong/pilot-bench) repeats the round
until the interval reaches its target, correcting for autocorrelation and
startup transients. The sweep used `PILOT_PRESET=normal`, a 90% confidence
level and a 300-second session limit (interval width at most 10% of the mean,
autocorrelation tolerance 0.2, at least 50 rounds), one case at a time, pinned
to one core, on:

- Arm Cortex-A76: `darby`, a Raspberry Pi 5, Debian 13, rustc 1.100.0
- Arm Cortex-X925: `hathor`, an NVIDIA GB10, Ubuntu 24.04, rustc 1.100.0
- AMD Ryzen AI Max+ 395: `singerie`, Linux 7.2, rustc 1.100.0

Columns: **Block** and **Key** in bits; **MB/s** the harmonic mean of the
rounds, which is the total work over the total time, with a megabyte of 10^6
bytes; **CI width** the full width of the 90% confidence interval, found from
the reciprocals of the readings and so not symmetric about the mean; **Runs**
the rounds Pilot ran.

### AES

| Cipher | Block | Key | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 MB/s | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|---|---|
| aes128 | 128 | 128 | 201.6 | 1.169 | 67 | 500.9 | 6.211 | 50 | 534.8 | 3.539 | 50 |
| aes128ct | 128 | 128 | 25.93 | 0.03915 | 50 | 66.09 | 0.07733 | 200 | 56.11 | 0.1083 | 50 |
| aes192 | 128 | 192 | 171.1 | 1.475 | 50 | 418.4 | 4.552 | 62 | 450.7 | 4.559 | 50 |
| aes192ct | 128 | 192 | 21.53 | 0.01909 | 59 | 54.8 | 0.05276 | 153 | 46.56 | 0.07474 | 50 |
| aes256 | 128 | 256 | 149.4 | 1.412 | 50 | 364.6 | 3.441 | 50 | 394.6 | 2.119 | 50 |
| aes256ct | 128 | 256 | 18.49 | 0.0163 | 50 | 46.68 | 0.06851 | 58 | 39.86 | 0.03678 | 50 |

### Camellia

| Cipher | Block | Key | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 MB/s | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|---|---|
| camellia128 | 128 | 128 | 71.31 | 0.1233 | 106 | 139.8 | 0.5909 | 50 | 169.6 | 0.6202 | 50 |
| camellia128ct | 128 | 128 | 3.949 | 0.03636 | 50 | 11.92 | 0.01176 | 50 | 10.03 | 0.004731 | 50 |
| camellia192 | 128 | 192 | 53.66 | 0.05426 | 100 | 104 | 0.2387 | 50 | 127 | 0.5564 | 50 |
| camellia192ct | 128 | 192 | 2.959 | 0.02895 | 50 | 8.938 | 0.008966 | 50 | 7.517 | 0.002553 | 50 |
| camellia256 | 128 | 256 | 53.63 | 0.06062 | 100 | 103.9 | 0.4383 | 50 | 127.1 | 0.3727 | 50 |
| camellia256ct | 128 | 256 | 2.965 | 0.02749 | 50 | 8.937 | 0.008985 | 50 | 7.516 | 0.003284 | 50 |

### CAST-128

| Cipher | Block | Key | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 MB/s | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|---|---|
| cast128 | 64 | 128 | 86.68 | 0.3499 | 50 | 182.5 | 0.8476 | 50 | 215.8 | 0.9822 | 50 |
| cast128ct | 64 | 128 | 1.287 | 6.711e-05 | 50 | 5.089 | 0.00202 | 50 | 3.626 | 0.001025 | 50 |

### DES / 3DES

| Cipher | Block | Key | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 MB/s | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|---|---|
| des | 64 | 56 | 40.42 | 0.07375 | 58 | 80.2 | 0.1932 | 100 | 72.62 | 0.1452 | 50 |
| desct | 64 | 56 | 3.591 | 0.0004419 | 50 | 9.806 | 0.007364 | 50 | 6.899 | 0.001295 | 50 |
| 3des | 64 | 168 | 13.62 | 0.008621 | 50 | 25.64 | 0.07936 | 50 | 22.02 | 0.02122 | 50 |
| 3desct | 64 | 168 | 1.199 | 0.0001558 | 50 | 3.262 | 0.0004727 | 83 | 2.299 | 0.0002669 | 50 |

### Grasshopper (GOST R 34.12-2015)

| Cipher | Block | Key | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 MB/s | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|---|---|
| grasshopper | 128 | 256 | 87.48 | 1.245 | 50 | 231.9 | 0.8935 | 100 | 181.5 | 0.6897 | 50 |
| grasshopperct | 128 | 256 | 2.552 | 0.01619 | 51 | 6.518 | 0.004846 | 50 | 5.363 | 0.002359 | 50 |

### Magma (GOST R 34.12-2015)

| Cipher | Block | Key | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 MB/s | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|---|---|
| magma | 64 | 256 | 37.04 | 0.02124 | 100 | 67.9 | 0.09569 | 50 | 77.15 | 0.4079 | 50 |
| magmact | 64 | 256 | 4.417 | 0.0007027 | 50 | 15.25 | 0.007069 | 50 | 12.62 | 0.002957 | 50 |

### PRESENT

| Cipher | Block | Key | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 MB/s | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|---|---|
| present80 | 64 | 80 | 5.924 | 0.001417 | 50 | 15.24 | 0.009291 | 50 | 5.776 | 0.00234 | 54 |
| present80ct | 64 | 80 | 1.473 | 9.58e-05 | 50 | 4.697 | 0.0009873 | 50 | 2.63 | 0.0003326 | 203 |
| present128 | 64 | 128 | 5.922 | 0.002 | 50 | 15.23 | 0.008509 | 50 | 5.777 | 0.002227 | 50 |
| present128ct | 64 | 128 | 1.473 | 0.0003773 | 50 | 4.694 | 0.001127 | 50 | 2.63 | 0.0002416 | 50 |

### SEED

| Cipher | Block | Key | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 MB/s | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|---|---|
| seed | 128 | 128 | 39.48 | 0.04162 | 64 | 81.04 | 0.1812 | 50 | 85.13 | 0.1445 | 52 |
| seedct | 128 | 128 | 2.952 | 0.02065 | 50 | 8.231 | 0.006638 | 50 | 6.93 | 0.0009713 | 50 |

### Serpent

| Cipher | Block | Key | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 MB/s | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|---|---|
| serpent128 | 128 | 128 | 14.93 | 0.02448 | 50 | 33.31 | 0.05125 | 50 | 32.62 | 0.0791 | 50 |
| serpent192 | 128 | 192 | 15.17 | 0.04118 | 50 | 33.41 | 0.02307 | 91 | 32.55 | 0.09222 | 50 |
| serpent256 | 128 | 256 | 14.93 | 0.02515 | 50 | 33.3 | 0.05249 | 50 | 32.56 | 0.09296 | 50 |

### SM4

| Cipher | Block | Key | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 MB/s | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|---|---|
| sm4 | 128 | 128 | 98.57 | 0.3605 | 50 | 178.9 | 0.6742 | 53 | 233.6 | 0.9098 | 50 |
| sm4ct | 128 | 128 | 4.339 | 0.04183 | 50 | 12.15 | 0.01122 | 50 | 10.35 | 0.008509 | 61 |

### Twofish

| Cipher | Block | Key | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 MB/s | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|---|---|
| twofish128 | 128 | 128 | 155.7 | 1.097 | 50 | 315.4 | 3.023 | 50 | 366.1 | 2.45 | 50 |
| twofish128ct | 128 | 128 | 0.7222 | 0.0002074 | 50 | 2.142 | 0.0003887 | 50 | 1.924 | 0.0007628 | 50 |
| twofish192 | 128 | 192 | 155.8 | 1.085 | 50 | 315.8 | 2.807 | 50 | 366.6 | 2.054 | 50 |
| twofish192ct | 128 | 192 | 0.55 | 6.718e-05 | 50 | 1.591 | 0.0003044 | 50 | 1.412 | 0.002208 | 50 |
| twofish256 | 128 | 256 | 155.7 | 1.035 | 50 | 316.1 | 2.892 | 50 | 366.6 | 3.393 | 50 |
| twofish256ct | 128 | 256 | 0.447 | 5.399e-05 | 62 | 1.262 | 0.0003447 | 79 | 1.127 | 0.001253 | 50 |

### Simon

| Cipher | Block | Key | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 MB/s | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|---|---|
| simon32_64 | 32 | 64 | 45.08 | 0.09329 | 50 | 87.9 | 0.1429 | 73 | 99.82 | 0.2049 | 50 |
| simon48_72 | 48 | 72 | 59.05 | 0.1251 | 75 | 114.4 | 0.1747 | 100 | 130.8 | 0.3369 | 50 |
| simon48_96 | 48 | 96 | 59.04 | 0.1562 | 50 | 114.3 | 0.3364 | 50 | 130.7 | 0.141 | 198 |
| simon64_96 | 64 | 96 | 76.34 | 0.5265 | 50 | 154 | 0.4133 | 100 | 175 | 0.5627 | 50 |
| simon64_128 | 64 | 128 | 75.17 | 1.063 | 50 | 148.3 | 0.2816 | 150 | 166.4 | 0.2973 | 122 |
| simon96_96 | 96 | 96 | 78.4 | 0.3469 | 50 | 152.8 | 0.2833 | 150 | 173.2 | 0.7228 | 50 |
| simon96_144 | 96 | 144 | 75.88 | 0.1025 | 150 | 146.9 | 0.2719 | 100 | 166.5 | 0.6084 | 50 |
| simon128_128 | 128 | 128 | 163.3 | 1.239 | 50 | 323.2 | 4.043 | 50 | 285.6 | 1.028 | 104 |
| simon128_192 | 128 | 192 | 160.3 | 0.9868 | 50 | 315.5 | 4.039 | 50 | 283.3 | 1.681 | 66 |
| simon128_256 | 128 | 256 | 154.4 | 1.03 | 50 | 304.5 | 2.312 | 56 | 267.5 | 1.454 | 50 |

### Speck

| Cipher | Block | Key | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 MB/s | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|---|---|
| speck32_64 | 32 | 64 | 71.34 | 0.2303 | 50 | 156.1 | 0.3318 | 100 | 222.3 | 0.229 | 50 |
| speck48_72 | 48 | 72 | 105.3 | 0.2726 | 280 | 231.8 | 0.8118 | 100 | 320 | 2.436 | 50 |
| speck48_96 | 48 | 96 | 111.5 | 0.5246 | 50 | 243.1 | 1.588 | 58 | 297.2 | 2.485 | 50 |
| speck64_96 | 64 | 96 | 119.5 | 0.7074 | 50 | 252 | 0.9299 | 100 | 455.8 | 4.705 | 50 |
| speck64_128 | 64 | 128 | 114.8 | 0.6449 | 50 | 239.5 | 0.8678 | 100 | 459.7 | 3.661 | 50 |
| speck96_96 | 96 | 96 | 167 | 1.36 | 50 | 361.3 | 2.426 | 106 | 426 | 4.679 | 50 |
| speck96_144 | 96 | 144 | 162 | 1.211 | 50 | 346.9 | 3.76 | 63 | 415.1 | 3.504 | 50 |
| speck128_128 | 128 | 128 | 393.9 | 5.385 | 50 | 970.1 | 34.7 | 50 | 1112 | 1.904 | 50 |
| speck128_192 | 128 | 192 | 378.7 | 4.419 | 50 | 945.6 | 17.89 | 50 | 1059 | 16.54 | 50 |
| speck128_256 | 128 | 256 | 371.5 | 3.751 | 50 | 902.9 | 24.4 | 50 | 1014 | 26.57 | 50 |

### Stream ciphers

| Cipher | Block | Key | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 MB/s | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|---|---|
| chacha20 | stream | 256 | 376.9 | 4.795 | 50 | 915.2 | 25.83 | 50 | 1029 | 1.966 | 50 |
| xchacha20 | stream | 256 | 378 | 3.333 | 50 | 901.3 | 32.43 | 50 | 1026 | 8.081 | 50 |
| salsa20 | stream | 256 | 568.3 | 8.959 | 50 | 1453 | 32.03 | 50 | 1120 | 18.28 | 50 |
| rabbit | stream | 128 | 590.8 | 12.97 | 50 | 1920 | 73.16 | 50 | 1668 | 44.82 | 52 |
| snow3g | stream | 128 | 244.1 | 6.698 | 50 | 555.8 | 12.95 | 50 | 679.4 | 14.49 | 50 |
| snow3gct | stream | 128 | 16.69 | 0.1119 | 50 | 50.88 | 0.06624 | 50 | 42.21 | 0.05105 | 50 |
| zuc128 | stream | 128 | 318 | 3.714 | 50 | 504.9 | 7.95 | 50 | 660.8 | 34.83 | 50 |
| zuc128ct | stream | 128 | 17.36 | 0.1908 | 50 | 52.82 | 0.09991 | 64 | 44.22 | 0.06726 | 50 |

### What a keystream costs below a megabyte

The stream-cipher table times 262,144 bytes in one call: whole blocks, with one
construction spread over four thousand of them. A caller often asks for a
record or a word. `benchmarks/benches/keystream_sizes.rs` measures those shapes
for ChaCha20; these are criterion's estimates on the Cortex-X925 (`hathor`,
pinned to one core), recorded in
[keystream_sizes.txt](bench/sweep-2026-12-01/hathor/keystream_sizes.txt).

| Request | One call | A word at a time | Offset by one byte |
|---|---:|---:|---:|
| 4 B | 89.0 ns | 89.6 ns | 90.0 ns |
| 16 B | 88.8 ns | 96.5 ns | 90.4 ns |
| 64 B | 91.3 ns | 134.7 ns | 93.5 ns |
| 480 B | 571 ns | 920 ns | 568 ns |
| 512 B | 576 ns | 944 ns | 572 ns |
| 4 KiB | 4.40 µs | 7.36 µs | 4.38 µs |
| 1 MiB | 1.116 ms | — | 1.115 ms |

Construction alone is 17.7 ns, and a construction plus one block is 92.3 ns.
Three things follow:

- **Below one block, the cost is one construction and one block.** A four-byte
  request costs the same as a sixty-four-byte one (89.0 ns against 91.3 ns),
  and 20% of it is the constructor. A caller that needs a word at a time should
  hold one cipher, not build one per call.
- **One call for the whole buffer is worth 1.7×.** A page asked for a word at a
  time costs 7.36 µs against 4.40 µs in one call, because each call re-enters
  and re-checks, not because the keystream costs more. The ratio is 1.09× at
  sixteen bytes, where one block is the whole cost, and 1.67× by a page.
- **Alignment does not matter here.** A buffer starting one byte into its
  allocation measures within 2.4% of an aligned one at every size. The XOR is
  byte-wise and the block generation does not touch the caller's buffer.

The marginal cost of a whole block, from the 64-to-512-byte span, is 69.2 ns,
which is 931 MB/s at a page and 939 MB/s at a mebibyte: the keystream reaches
its asymptote well before the workload the table above uses.

### Hash and XOF throughput

`pilot_hash` reports the same MB/s shape as `pilot_cipher`, absorbing a
fixed input per round and finalizing into a hash digest or squeezing a
fixed-size XOF output. SHAKE128 / SHAKE256 squeeze 32 bytes per round so the
per-byte input cost dominates.

### MD5 / SHA-1 / RIPEMD-160 (legacy)

| Hash | Out | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 MB/s | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|---|
| md5 | 128 | 462.8 | 1.932 | 50 | 797 | 7.335 | 64 | 797.4 | 7.539 | 50 |
| sha1 | 160 | 169.3 | 0.8303 | 107 | 425.5 | 6.711 | 50 | 470.5 | 6.251 | 50 |
| ripemd160 | 160 | 114 | 0.6618 | 50 | 424.6 | 6.958 | 50 | 452.4 | 7.494 | 50 |

### SHA-2 (FIPS 180-4)

| Hash | Out | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 MB/s | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|---|
| sha224 | 224 | 161.1 | 1.036 | 50 | 343.1 | 2.446 | 100 | 386.9 | 2.705 | 71 |
| sha256 | 256 | 160.7 | 1.199 | 66 | 343.1 | 2.397 | 100 | 386.5 | 3.724 | 50 |
| sha384 | 384 | 243 | 1.551 | 100 | 509.4 | 7.308 | 50 | 599.1 | 9.288 | 50 |
| sha512 | 512 | 242.9 | 2.214 | 84 | 508.3 | 9.693 | 50 | 602.4 | 4.205 | 50 |
| sha512_224 | 224 | 243.5 | 2.229 | 50 | 507.6 | 8.497 | 50 | 602.8 | 4.7 | 50 |
| sha512_256 | 256 | 243.6 | 2.429 | 50 | 507.9 | 10.07 | 50 | 598.5 | 9.699 | 50 |

### SHA-3 (FIPS 202)

| Hash | Out | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 MB/s | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|---|
| sha3_224 | 224 | 281.9 | 4.2 | 50 | 965.7 | 26.12 | 50 | 644.2 | 10.28 | 50 |
| sha3_256 | 256 | 265.8 | 3.751 | 50 | 914.3 | 23.63 | 50 | 617.1 | 5.981 | 50 |
| sha3_384 | 384 | 205.9 | 1.636 | 50 | 706.9 | 18.15 | 50 | 470.4 | 4.865 | 50 |
| sha3_512 | 512 | 143.4 | 0.7908 | 50 | 489.8 | 7.661 | 50 | 327.1 | 1.798 | 50 |

### SHAKE XOFs (FIPS 202; 32-byte squeeze)

| Hash | Out | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 MB/s | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|---|
| shake128 | xof | 323.9 | 4.666 | 50 | 1126 | 31.31 | 50 | 762.2 | 8.547 | 50 |
| shake256 | xof | 267.1 | 2.163 | 54 | 921.5 | 27.34 | 50 | 611.4 | 24.33 | 50 |

The radar charts plot representative cases of the tables above on a logarithmic
radial axis; the outer ring is faster.

![Symmetric throughput radar (Cortex-A76 / Cortex-X925 / Ryzen AI Max+ 395)](assets/sweep-2026-12-01-symmetric-radar.svg)

![Hash throughput radar (Cortex-A76 / Cortex-X925 / Ryzen AI Max+ 395)](assets/sweep-2026-12-01-hash-radar.svg)

The next chart sets the table-driven path of fourteen ciphers beside its `Ct`
sibling, from the Ryzen AI Max+ 395 column. Simon and Speck are absent because
they have no separate `Ct` type.

![Fast and Ct throughput radar (Ryzen AI Max+ 395)](assets/fast-vs-ct-radar.svg)

### Hardware kernels in `fast/`

The crates under `fast/` are separate from the library and use architecture
intrinsics. Each has comparator binaries that check a kernel against a portable
reference on random inputs and then time both: AES against the library's
table-driven `Aes128` and `Aes256` over one mebibyte, SHA-256 against the
library's `Sha256` over sixteen, and the GHASH multiplication against the
masked bit-by-bit multiplier of SP 800-38D Algorithm 1 in
`fast/shared/ghash_reference.rs`, which is not the library's GHASH. Each
comparator was run five times at `4faab92`; the tables give the median reading
of each column and the ratio of the two medians. A kernel is listed when that
ratio is at least five.

Apple M4 Pro (`dyson`, macOS, rustc 1.100.1;
[run log](fast/Apple-Silicon/results/alt_suite_20261201.md)):

| Primitive | Comparator | Unit | Kernel | Reference | Ratio |
|---|---|---|---:|---:|---:|
| AES-128 encrypt | `compare_aes128` | MiB/s | 11735.99 | 546.04 | 21.49x |
| AES-256 encrypt | `compare_aes256` | MiB/s | 8730.42 | 379.15 | 23.03x |
| SHA-256 digest | `compare_sha256` | MiB/s | 2664.87 | 364.65 | 7.31x |
| GHASH multiply | `compare_ghash` | Mops/s | 367.08 | 10.01 | 36.67x |

![Apple M4 Pro kernels against their references](assets/apple-go-fast-radar.svg)

AMD Ryzen AI Max+ 395 (`singerie`, pinned to one core, rustc 1.100.0;
[run log](fast/x86/results/alt_suite_20261201.md)):

| Primitive | Comparator | Unit | Kernel | Reference | Ratio |
|---|---|---|---:|---:|---:|
| AES-128 encrypt | `compare_aes128` | MiB/s | 14736.87 | 514.05 | 28.67x |
| AES-256 encrypt | `compare_aes256` | MiB/s | 9450.28 | 379.15 | 24.92x |
| GHASH multiply | `compare_ghash` | Mops/s | 100.64 | 7.67 | 13.12x |

![Ryzen AI Max+ 395 kernels against their references](assets/x86-go-fast-radar.svg)

## References

The [bibliography](BIBLIOGRAPHY.md) contains the BibTeX entries and the complete
local source inventory. [SPECIFICATIONS.md](SPECIFICATIONS.md) connects each
implemented construction to its specification and known-answer tests.
