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
reproduction and comparison. The library inventory is not a recommendation to
substitute one family for another in a protocol. Small-block ciphers also have
different per-key data-volume limits from 128-bit block ciphers; accepting a
mode trait does not remove those limits.

The shared byte-field helpers retain each algorithm's reduction polynomial.
AES uses `0x1b`, Grasshopper `0xc3`; byte widths alone do not make their field
multiplications interchangeable. See [ANALYSIS.md](ANALYSIS.md#small-binary-fields-share-the-operation-retain-its-parameters)
for the shared/helper boundary and the difference between compile-time tables
and runtime masked arithmetic.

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
| SP 800-90A Hash_DRBG | `HashDrbg` | SHA-256, 440-bit state; at least 32 entropy bytes plus 16 nonce bytes at instantiate |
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

Every number in this section was measured on 2026-12-01 at cryptography
`dc10608` (0.8.2). The cipher and hash tables are one sweep on three hosts;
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
| aes128 | 128 | 128 | 200.3 | 0.8556 | 100 | 501 | 7.856 | 50 | 535.5 | 5.553 | 50 |
| aes128ct | 128 | 128 | 25.94 | 0.03903 | 50 | 66.3 | 0.05724 | 162 | 56.04 | 0.1293 | 50 |
| aes192 | 128 | 192 | 171.5 | 0.972 | 74 | 418.3 | 6.463 | 50 | 453.1 | 4.013 | 50 |
| aes192ct | 128 | 192 | 21.52 | 0.02163 | 50 | 54.96 | 0.07274 | 88 | 46.63 | 0.05557 | 69 |
| aes256 | 128 | 256 | 149.4 | 1.166 | 50 | 362.2 | 4.301 | 50 | 395.7 | 3.062 | 50 |
| aes256ct | 128 | 256 | 18.49 | 0.01442 | 77 | 46.92 | 0.04052 | 150 | 39.85 | 0.03809 | 50 |

### Camellia

| Cipher | Block | Key | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 MB/s | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|---|---|
| camellia128 | 128 | 128 | 71.44 | 0.2002 | 50 | 140.2 | 0.2439 | 100 | 169.4 | 0.6489 | 86 |
| camellia128ct | 128 | 128 | 3.942 | 0.03745 | 50 | 11.93 | 0.009353 | 50 | 10.03 | 0.003807 | 80 |
| camellia192 | 128 | 192 | 53.69 | 0.11 | 50 | 104 | 0.2715 | 50 | 127 | 0.3618 | 64 |
| camellia192ct | 128 | 192 | 2.972 | 0.02439 | 50 | 8.939 | 0.006052 | 66 | 7.515 | 0.005308 | 50 |
| camellia256 | 128 | 256 | 53.41 | 0.3425 | 50 | 104 | 0.1603 | 100 | 127 | 0.3752 | 50 |
| camellia256ct | 128 | 256 | 2.966 | 0.02691 | 50 | 8.941 | 0.008261 | 50 | 7.515 | 0.004042 | 50 |

### CAST-128

| Cipher | Block | Key | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 MB/s | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|---|---|
| cast128 | 64 | 128 | 86.47 | 0.2959 | 50 | 182.5 | 0.5023 | 100 | 217.1 | 0.8882 | 50 |
| cast128ct | 64 | 128 | 1.287 | 6.711e-05 | 50 | 5.09 | 0.001307 | 50 | 3.626 | 0.0003882 | 50 |

### DES / 3DES

| Cipher | Block | Key | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 MB/s | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|---|---|
| des | 64 | 56 | 40.42 | 0.04762 | 100 | 80.19 | 0.1573 | 50 | 72.42 | 0.2852 | 50 |
| desct | 64 | 56 | 3.591 | 0.0008111 | 50 | 9.8 | 0.004028 | 50 | 6.9 | 0.001435 | 50 |
| 3des | 64 | 168 | 13.62 | 0.008169 | 50 | 25.64 | 0.03586 | 78 | 21.98 | 0.01778 | 50 |
| 3desct | 64 | 168 | 1.198 | 0.000271 | 50 | 3.258 | 0.0005251 | 50 | 2.298 | 0.0002395 | 50 |

### Grasshopper (GOST R 34.12-2015)

| Cipher | Block | Key | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 MB/s | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|---|---|
| grasshopper | 128 | 256 | 87.92 | 1.02 | 50 | 230.3 | 0.6951 | 100 | 181.4 | 0.7234 | 52 |
| grasshopperct | 128 | 256 | 2.543 | 0.01771 | 50 | 6.5 | 0.003411 | 50 | 5.366 | 0.002257 | 50 |

### Magma (GOST R 34.12-2015)

| Cipher | Block | Key | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 MB/s | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|---|---|
| magma | 64 | 256 | 37.05 | 0.04196 | 50 | 67.96 | 0.08803 | 50 | 77.11 | 0.348 | 56 |
| magmact | 64 | 256 | 4.417 | 0.0008016 | 50 | 15.23 | 0.008202 | 50 | 12.62 | 0.001726 | 50 |

### PRESENT

| Cipher | Block | Key | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 MB/s | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|---|---|
| present80 | 64 | 80 | 5.931 | 0.001543 | 50 | 15.2 | 0.007458 | 50 | 5.769 | 0.0007899 | 50 |
| present80ct | 64 | 80 | 1.473 | 0.0003067 | 50 | 4.689 | 0.001171 | 50 | 2.631 | 0.0003354 | 50 |
| present128 | 64 | 128 | 5.931 | 0.001523 | 50 | 15.16 | 0.05533 | 93 | 5.766 | 0.001097 | 50 |
| present128ct | 64 | 128 | 1.473 | 0.0001828 | 50 | 4.69 | 0.00124 | 50 | 2.631 | 0.0001562 | 126 |

### SEED

| Cipher | Block | Key | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 MB/s | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|---|---|
| seed | 128 | 128 | 39.55 | 0.04697 | 54 | 81.06 | 0.1107 | 51 | 85.13 | 0.114 | 54 |
| seedct | 128 | 128 | 2.952 | 0.02107 | 50 | 8.227 | 0.008233 | 50 | 6.929 | 0.001556 | 50 |

### Serpent

| Cipher | Block | Key | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 MB/s | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|---|---|
| serpent128 | 128 | 128 | 15.03 | 0.05095 | 50 | 32.97 | 0.04289 | 100 | 32.62 | 0.08018 | 50 |
| serpent192 | 128 | 192 | 15.09 | 0.03948 | 62 | 32.97 | 0.04087 | 150 | 32.58 | 0.08821 | 50 |
| serpent256 | 128 | 256 | 15.12 | 0.04101 | 50 | 33.1 | 0.03295 | 150 | 32.62 | 0.07161 | 50 |

### SM4

| Cipher | Block | Key | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 MB/s | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|---|---|
| sm4 | 128 | 128 | 98.88 | 0.3481 | 50 | 178.6 | 0.9594 | 50 | 233.3 | 1.268 | 50 |
| sm4ct | 128 | 128 | 4.367 | 0.02669 | 73 | 12.18 | 0.01452 | 50 | 10.35 | 0.008286 | 50 |

### Twofish

| Cipher | Block | Key | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 MB/s | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|---|---|
| twofish128 | 128 | 128 | 156.1 | 0.8097 | 50 | 316.2 | 1.438 | 100 | 366 | 2.572 | 50 |
| twofish128ct | 128 | 128 | 0.7227 | 0.0001508 | 98 | 2.138 | 0.0003025 | 50 | 1.919 | 0.0007766 | 50 |
| twofish192 | 128 | 192 | 155.9 | 0.9476 | 50 | 315.3 | 2.413 | 68 | 366.9 | 2.565 | 50 |
| twofish192ct | 128 | 192 | 0.5509 | 0.0001302 | 50 | 1.591 | 0.00021 | 100 | 1.415 | 0.002248 | 50 |
| twofish256 | 128 | 256 | 156.3 | 0.9064 | 50 | 315.6 | 2.187 | 72 | 368 | 0.947 | 50 |
| twofish256ct | 128 | 256 | 0.447 | 9.406e-05 | 50 | 1.262 | 0.0001985 | 50 | 1.126 | 0.001439 | 50 |

### Simon

| Cipher | Block | Key | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 MB/s | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|---|---|
| simon32_64 | 32 | 64 | 45.13 | 0.0854 | 50 | 87.99 | 0.1339 | 150 | 99.79 | 0.2072 | 50 |
| simon48_72 | 48 | 72 | 59 | 0.1329 | 50 | 114.2 | 0.2688 | 50 | 130.7 | 0.3702 | 50 |
| simon48_96 | 48 | 96 | 59.04 | 0.08512 | 100 | 114.5 | 0.3369 | 50 | 130.8 | 0.1854 | 100 |
| simon64_96 | 64 | 96 | 77.07 | 0.8038 | 50 | 154.1 | 0.9675 | 50 | 176 | 0.3728 | 100 |
| simon64_128 | 64 | 128 | 75.17 | 0.8576 | 50 | 147.5 | 0.7015 | 50 | 166.6 | 0.256 | 132 |
| simon96_96 | 96 | 96 | 78.36 | 0.3481 | 50 | 152.8 | 0.3165 | 100 | 167.8 | 0.4888 | 50 |
| simon96_144 | 96 | 144 | 75.71 | 0.2677 | 50 | 146.8 | 0.2617 | 100 | 166.4 | 0.5144 | 70 |
| simon128_128 | 128 | 128 | 162.3 | 1.286 | 50 | 322.9 | 3.413 | 50 | 284.4 | 1.914 | 50 |
| simon128_192 | 128 | 192 | 160.5 | 1.071 | 50 | 317.6 | 3.169 | 52 | 283.3 | 2.279 | 50 |
| simon128_256 | 128 | 256 | 154.8 | 0.733 | 50 | 304.1 | 1.73 | 100 | 267.6 | 1.46 | 50 |

### Speck

| Cipher | Block | Key | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 MB/s | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|---|---|
| speck32_64 | 32 | 64 | 71.62 | 0.2409 | 50 | 156 | 0.3855 | 100 | 221.4 | 1.07 | 63 |
| speck48_72 | 48 | 72 | 105 | 0.5786 | 50 | 231.5 | 0.7471 | 100 | 321.2 | 1.71 | 50 |
| speck48_96 | 48 | 96 | 111.6 | 0.4864 | 50 | 243.5 | 0.8437 | 100 | 297.8 | 2.09 | 50 |
| speck64_96 | 64 | 96 | 119.7 | 0.6322 | 50 | 251.4 | 1.006 | 100 | 455 | 4.999 | 50 |
| speck64_128 | 64 | 128 | 115 | 0.6098 | 50 | 239.5 | 0.8465 | 100 | 459.1 | 4.141 | 50 |
| speck96_96 | 96 | 96 | 167 | 1.209 | 50 | 362.1 | 2.046 | 100 | 430 | 4.038 | 50 |
| speck96_144 | 96 | 144 | 162 | 1.43 | 50 | 347.8 | 4.104 | 50 | 416 | 3.158 | 50 |
| speck128_128 | 128 | 128 | 390.4 | 8.347 | 50 | 970.3 | 30.2 | 50 | 1105 | 22.48 | 50 |
| speck128_192 | 128 | 192 | 379.1 | 3.34 | 50 | 944 | 18.13 | 50 | 1064 | 1.66 | 52 |
| speck128_256 | 128 | 256 | 370.2 | 5.707 | 50 | 910.2 | 18.38 | 50 | 1006 | 2.958 | 50 |

### Stream ciphers

| Cipher | Block | Key | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 MB/s | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|---|---|
| chacha20 | stream | 256 | 374.6 | 6.384 | 50 | 913 | 23.38 | 50 | 1025 | 8.699 | 50 |
| xchacha20 | stream | 256 | 374.5 | 5.469 | 50 | 920.1 | 23.4 | 50 | 1029 | 1.367 | 50 |
| salsa20 | stream | 256 | 569.9 | 9.514 | 50 | 1439 | 47.96 | 50 | 1112 | 36.1 | 50 |
| rabbit | stream | 128 | 592.9 | 7.89 | 50 | 1909 | 73.63 | 50 | 1665 | 140.7 | 50 |
| snow3g | stream | 128 | 246.3 | 6.857 | 50 | 562.5 | 11.98 | 50 | 671 | 23.99 | 50 |
| snow3gct | stream | 128 | 16.61 | 0.1193 | 59 | 50.8 | 0.03273 | 111 | 42.23 | 0.04489 | 72 |
| zuc128 | stream | 128 | 314.1 | 4.344 | 50 | 504.8 | 8.497 | 50 | 664.9 | 21.4 | 50 |
| zuc128ct | stream | 128 | 17.37 | 0.187 | 50 | 52.92 | 0.1334 | 50 | 44.23 | 0.04594 | 100 |

### What a keystream costs below a megabyte

The stream-cipher table times 262,144 bytes in one call: whole blocks, with one
construction spread over four thousand of them. A caller often asks for a
record or a word. `benchmarks/benches/keystream_sizes.rs` measures those shapes
for ChaCha20; these are criterion's estimates on the Cortex-X925 (`hathor`,
pinned to one core), recorded in
[keystream_sizes.txt](bench/sweep-2026-12-01/hathor/keystream_sizes.txt).

| Request | One call | A word at a time | Offset by one byte |
|---|---:|---:|---:|
| 4 B | 89.2 ns | 90.6 ns | 89.7 ns |
| 16 B | 89.0 ns | 96.2 ns | 89.9 ns |
| 64 B | 91.3 ns | 135.5 ns | 91.9 ns |
| 480 B | 573 ns | 919 ns | 568 ns |
| 512 B | 576 ns | 943 ns | 570 ns |
| 4 KiB | 4.40 µs | 7.37 µs | 4.38 µs |
| 1 MiB | 1.115 ms | — | 1.117 ms |

Construction alone is 17.7 ns, and a construction plus one block is 92.7 ns.
Three things follow:

- **Below one block, the cost is one construction and one block.** A four-byte
  request costs the same as a sixty-four-byte one (89.2 ns against 91.3 ns),
  and 20% of it is the constructor. A caller that needs a word at a time should
  hold one cipher, not build one per call.
- **One call for the whole buffer is worth 1.7×.** A page asked for a word at a
  time costs 7.37 µs against 4.40 µs in one call, because each call re-enters
  and re-checks, not because the keystream costs more. The ratio is 1.08× at
  sixteen bytes, where one block is the whole cost, and 1.67× by a page.
- **Alignment does not matter here.** A buffer starting one byte into its
  allocation measures within 1.1% of an aligned one at every size. The XOR is
  byte-wise and the block generation does not touch the caller's buffer.

The marginal cost of a whole block, from the 64-to-512-byte span, is 69.2 ns,
which is 931 MB/s at a page and 941 MB/s at a mebibyte: the keystream reaches
its asymptote well before the workload the table above uses.

### Hash and XOF throughput

`pilot_hash` reports the same MB/s shape as `pilot_cipher`, absorbing a
fixed input per round and finalizing into a hash digest or squeezing a
fixed-size XOF output. SHAKE128 / SHAKE256 squeeze 32 bytes per round so the
per-byte input cost dominates.

### MD5 / SHA-1 / RIPEMD-160 (legacy)

| Hash | Out | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 MB/s | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|---|
| md5 | 128 | 460 | 7.264 | 50 | 800.4 | 1.541 | 50 | 799.1 | 4.94 | 50 |
| sha1 | 160 | 168.6 | 0.926 | 90 | 425.1 | 6.475 | 50 | 471.1 | 4.189 | 50 |
| ripemd160 | 160 | 114.6 | 0.6127 | 50 | 426.2 | 5.488 | 50 | 397 | 6.526 | 50 |

### SHA-2 (FIPS 180-4)

| Hash | Out | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 MB/s | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|---|
| sha224 | 224 | 160.5 | 1.181 | 50 | 342.5 | 4.272 | 50 | 388.2 | 2.204 | 50 |
| sha256 | 256 | 160.9 | 1.061 | 50 | 343.4 | 3.04 | 50 | 386.6 | 3.714 | 50 |
| sha384 | 384 | 243.7 | 1.271 | 189 | 508.8 | 8.589 | 50 | 611.9 | 6.946 | 50 |
| sha512 | 512 | 244.3 | 1.913 | 53 | 506.6 | 10.34 | 50 | 615.1 | 1.527 | 50 |
| sha512_224 | 224 | 244.1 | 1.387 | 115 | 508.6 | 8.229 | 50 | 611.2 | 9.003 | 50 |
| sha512_256 | 256 | 243.9 | 1.311 | 100 | 512.1 | 6.471 | 50 | 610.1 | 11.06 | 50 |

### SHA-3 (FIPS 202)

| Hash | Out | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 MB/s | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|---|
| sha3_224 | 224 | 281.9 | 3.478 | 50 | 960 | 30.53 | 50 | 646.9 | 5.613 | 50 |
| sha3_256 | 256 | 267.1 | 2.314 | 50 | 919.1 | 17.97 | 53 | 618.1 | 5.337 | 50 |
| sha3_384 | 384 | 205.5 | 1.91 | 50 | 694.7 | 18.63 | 50 | 470.7 | 3.428 | 50 |
| sha3_512 | 512 | 143.4 | 0.787 | 50 | 492 | 5.802 | 50 | 325.9 | 2.854 | 50 |

### SHAKE XOFs (FIPS 202; 32-byte squeeze)

| Hash | Out | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 MB/s | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|---|
| shake128 | xof | 325.1 | 3.71 | 50 | 1143 | 7.363 | 50 | 760.7 | 13.17 | 50 |
| shake256 | xof | 266.3 | 3.063 | 50 | 918.5 | 22.03 | 50 | 617.7 | 3.865 | 50 |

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
comparator was run five times at `dc10608`; the tables give the median reading
of each column and the ratio of the two medians. A kernel is listed when that
ratio is at least five.

Apple M4 Pro (`dyson`, macOS, rustc 1.100.1;
[run log](fast/Apple-Silicon/results/alt_suite_20261201.md)):

| Primitive | Comparator | Unit | Kernel | Reference | Ratio |
|---|---|---|---:|---:|---:|
| AES-128 encrypt | `compare_aes128` | MiB/s | 11065.01 | 570.27 | 19.40x |
| AES-256 encrypt | `compare_aes256` | MiB/s | 8692.48 | 389.74 | 22.30x |
| SHA-256 digest | `compare_sha256` | MiB/s | 2749.22 | 391.89 | 7.02x |
| GHASH multiply | `compare_ghash` | Mops/s | 428.88 | 10.69 | 40.12x |

![Apple M4 Pro kernels against their references](assets/apple-go-fast-radar.svg)

AMD Ryzen AI Max+ 395 (`singerie`, pinned to one core, rustc 1.100.0;
[run log](fast/x86/results/alt_suite_20261201.md)):

| Primitive | Comparator | Unit | Kernel | Reference | Ratio |
|---|---|---|---:|---:|---:|
| AES-128 encrypt | `compare_aes128` | MiB/s | 14564.73 | 511.89 | 28.45x |
| AES-256 encrypt | `compare_aes256` | MiB/s | 9469.07 | 379.01 | 24.98x |
| GHASH multiply | `compare_ghash` | Mops/s | 100.61 | 7.68 | 13.10x |

![Ryzen AI Max+ 395 kernels against their references](assets/x86-go-fast-radar.svg)

## References

The [bibliography](BIBLIOGRAPHY.md) contains the BibTeX entries and the complete
local source inventory. [SPECIFICATIONS.md](SPECIFICATIONS.md) connects each
implemented construction to its specification and known-answer tests.
