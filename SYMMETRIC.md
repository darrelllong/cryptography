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

Every number in this section was measured on 2026-12-02 at cryptography
`833856a` (0.9.0). The cipher and hash tables are one sweep on three hosts;
[bench/sweep-2026-12-02](bench/sweep-2026-12-02/README.md) has the per-host
tables, the host records, the procedure and the merge commands. It also
compares each case with its reading of 2026-12-01 at `4faab92`, whose record is
[bench/sweep-2026-12-01](bench/sweep-2026-12-01/README.md).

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
| aes128 | 128 | 128 | 200.4 | 1.905 | 50 | 474 | 9.147 | 50 | 533 | 4.045 | 63 |
| aes128ct | 128 | 128 | 22.17 | 0.02002 | 50 | 46.21 | 0.04225 | 111 | 51.69 | 0.06374 | 50 |
| aes192 | 128 | 192 | 170.3 | 1.222 | 58 | 420.7 | 6.3 | 50 | 454.8 | 1.789 | 50 |
| aes192ct | 128 | 192 | 18.44 | 0.01017 | 50 | 38.31 | 0.05458 | 50 | 42.81 | 0.04779 | 50 |
| aes256 | 128 | 256 | 150.7 | 0.862 | 51 | 361.3 | 4.045 | 50 | 393.4 | 3.899 | 50 |
| aes256ct | 128 | 256 | 15.85 | 0.0119 | 50 | 32.53 | 0.01361 | 222 | 36.53 | 0.03186 | 50 |

### Camellia

| Cipher | Block | Key | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 MB/s | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|---|---|
| camellia128 | 128 | 128 | 71.57 | 0.1213 | 100 | 139.3 | 0.3013 | 100 | 167.1 | 0.7901 | 50 |
| camellia128ct | 128 | 128 | 3.958 | 0.03357 | 50 | 11.93 | 0.01174 | 50 | 10.02 | 0.005552 | 50 |
| camellia192 | 128 | 192 | 53.67 | 0.09911 | 53 | 103.9 | 0.2913 | 50 | 125.4 | 0.3601 | 50 |
| camellia192ct | 128 | 192 | 2.956 | 0.03018 | 50 | 8.943 | 0.008355 | 50 | 7.516 | 0.009207 | 50 |
| camellia256 | 128 | 256 | 53.64 | 0.1055 | 50 | 103.8 | 0.3237 | 50 | 125.3 | 0.4299 | 50 |
| camellia256ct | 128 | 256 | 2.964 | 0.02864 | 50 | 8.943 | 0.007016 | 50 | 7.513 | 0.002462 | 50 |

### CAST-128

| Cipher | Block | Key | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 MB/s | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|---|---|
| cast128 | 64 | 128 | 94.24 | 0.5131 | 50 | 190.6 | 1.246 | 50 | 231.4 | 0.9402 | 50 |
| cast128ct | 64 | 128 | 1.288 | 0.0001169 | 50 | 5.093 | 0.001716 | 50 | 3.625 | 0.001048 | 50 |

### DES / 3DES

| Cipher | Block | Key | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 MB/s | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|---|---|
| des | 64 | 56 | 40.53 | 0.05858 | 74 | 80.35 | 0.1398 | 57 | 72.7 | 0.1234 | 50 |
| desct | 64 | 56 | 3.591 | 0.001037 | 50 | 9.455 | 0.01543 | 351 | 6.9 | 0.001345 | 50 |
| 3des | 64 | 168 | 13.62 | 0.03708 | 50 | 25.62 | 0.04155 | 50 | 21.97 | 0.01747 | 50 |
| 3desct | 64 | 168 | 1.198 | 0.0002534 | 50 | 3.141 | 0.003932 | 50 | 2.297 | 0.0003023 | 50 |

### Grasshopper (GOST R 34.12-2015)

| Cipher | Block | Key | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 MB/s | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|---|---|
| grasshopper | 128 | 256 | 88.09 | 1.036 | 50 | 214.5 | 1.239 | 67 | 181.6 | 0.9185 | 50 |
| grasshopperct | 128 | 256 | 1.309 | 0.004024 | 50 | 4.636 | 0.004559 | 100 | 3.984 | 0.001383 | 50 |

### Magma (GOST R 34.12-2015)

| Cipher | Block | Key | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 MB/s | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|---|---|
| magma | 64 | 256 | 37.02 | 0.04394 | 50 | 67.95 | 0.1938 | 50 | 76.99 | 0.484 | 50 |
| magmact | 64 | 256 | 4.417 | 0.000828 | 50 | 15.24 | 0.01041 | 87 | 12.62 | 0.001892 | 50 |

### PRESENT

| Cipher | Block | Key | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 MB/s | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|---|---|
| present80 | 64 | 80 | 5.924 | 0.0009616 | 108 | 14.19 | 0.04083 | 834 | 5.768 | 0.001028 | 50 |
| present80ct | 64 | 80 | 1.473 | 0.0005241 | 50 | 4.561 | 0.005483 | 50 | 2.63 | 0.0002682 | 50 |
| present128 | 64 | 128 | 5.923 | 0.001122 | 69 | 14.74 | 0.2111 | 750 | 5.769 | 0.001492 | 50 |
| present128ct | 64 | 128 | 1.473 | 0.0003313 | 50 | 4.64 | 0.01799 | 470 | 2.629 | 0.0003585 | 50 |

### SEED

| Cipher | Block | Key | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 MB/s | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|---|---|
| seed | 128 | 128 | 39.55 | 0.0382 | 89 | 81.08 | 0.2068 | 50 | 85.09 | 0.1371 | 56 |
| seedct | 128 | 128 | 2.929 | 0.02638 | 50 | 8.222 | 0.008467 | 50 | 6.922 | 0.001038 | 50 |

### Serpent

| Cipher | Block | Key | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 MB/s | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|---|---|
| serpent128 | 128 | 128 | 15.09 | 0.05261 | 50 | 32.71 | 0.04112 | 50 | 32.63 | 0.06913 | 50 |
| serpent192 | 128 | 192 | 15.13 | 0.04461 | 50 | 32.73 | 0.03164 | 100 | 32.58 | 0.08357 | 50 |
| serpent256 | 128 | 256 | 15.12 | 0.04877 | 50 | 32.75 | 0.03336 | 114 | 32.58 | 0.0716 | 69 |

### SM4

| Cipher | Block | Key | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 MB/s | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|---|---|
| sm4 | 128 | 128 | 98.86 | 0.3543 | 50 | 179.2 | 1.153 | 50 | 233.5 | 0.9006 | 50 |
| sm4ct | 128 | 128 | 4.364 | 0.03296 | 50 | 12.1 | 0.01617 | 50 | 10.33 | 0.006414 | 50 |

### Twofish

| Cipher | Block | Key | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 MB/s | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|---|---|
| twofish128 | 128 | 128 | 155.4 | 1.026 | 50 | 314.7 | 4.072 | 50 | 367.1 | 2.488 | 50 |
| twofish128ct | 128 | 128 | 0.7134 | 0.0002377 | 50 | 2.019 | 0.0006518 | 50 | 1.93 | 0.0008945 | 50 |
| twofish192 | 128 | 192 | 155.7 | 0.9478 | 50 | 314.6 | 5.328 | 50 | 366.8 | 3.307 | 50 |
| twofish192ct | 128 | 192 | 0.5414 | 0.0002364 | 50 | 1.55 | 0.0002432 | 81 | 1.517 | 0.004509 | 50 |
| twofish256 | 128 | 256 | 156.1 | 0.7701 | 50 | 315.3 | 3.13 | 59 | 368.2 | 1.989 | 50 |
| twofish256ct | 128 | 256 | 0.4353 | 0.0002193 | 50 | 1.243 | 0.0001649 | 50 | 1.196 | 0.0003032 | 50 |

### Simon

| Cipher | Block | Key | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 MB/s | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|---|---|
| simon32_64 | 32 | 64 | 45.15 | 0.05047 | 117 | 88.02 | 0.1744 | 66 | 99.8 | 0.1776 | 50 |
| simon48_72 | 48 | 72 | 59.01 | 0.1175 | 50 | 114.5 | 0.5096 | 50 | 130.7 | 0.166 | 100 |
| simon48_96 | 48 | 96 | 59.01 | 0.07935 | 100 | 114.5 | 0.3599 | 50 | 120.3 | 0.2113 | 68 |
| simon64_96 | 64 | 96 | 78.97 | 0.9718 | 53 | 154.2 | 0.6025 | 67 | 174.6 | 0.415 | 94 |
| simon64_128 | 64 | 128 | 74.47 | 0.954 | 50 | 148.4 | 0.3869 | 84 | 166.4 | 0.5712 | 50 |
| simon96_96 | 96 | 96 | 78.29 | 0.3745 | 50 | 153 | 0.6512 | 51 | 172.9 | 0.6938 | 54 |
| simon96_144 | 96 | 144 | 75.68 | 0.3014 | 50 | 146.8 | 0.3958 | 68 | 166.2 | 0.2763 | 140 |
| simon128_128 | 128 | 128 | 162.3 | 1.204 | 50 | 322.9 | 3.507 | 50 | 286.1 | 1.489 | 50 |
| simon128_192 | 128 | 192 | 160.4 | 1.351 | 50 | 317.4 | 4.071 | 50 | 283.7 | 1.998 | 50 |
| simon128_256 | 128 | 256 | 153.3 | 0.9338 | 50 | 304.4 | 3.221 | 50 | 267.7 | 1.52 | 50 |

### Speck

| Cipher | Block | Key | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 MB/s | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|---|---|
| speck32_64 | 32 | 64 | 71.64 | 0.08504 | 150 | 156.9 | 0.392 | 100 | 221.8 | 0.6035 | 50 |
| speck48_72 | 48 | 72 | 106.8 | 0.4845 | 55 | 231.3 | 0.9224 | 100 | 320.2 | 2.292 | 50 |
| speck48_96 | 48 | 96 | 111.5 | 0.5147 | 56 | 243.7 | 1.919 | 50 | 297.2 | 2.202 | 50 |
| speck64_96 | 64 | 96 | 119.7 | 0.6822 | 50 | 251.7 | 2.111 | 50 | 458.2 | 0.4509 | 50 |
| speck64_128 | 64 | 128 | 115 | 0.5785 | 50 | 239.2 | 2.073 | 50 | 461.3 | 1.208 | 50 |
| speck96_96 | 96 | 96 | 168.5 | 1.231 | 59 | 361.9 | 4.729 | 50 | 430.8 | 3.573 | 50 |
| speck96_144 | 96 | 144 | 161.9 | 1.361 | 50 | 348.2 | 3.944 | 50 | 415.9 | 3.975 | 50 |
| speck128_128 | 128 | 128 | 392.9 | 4.569 | 50 | 969.2 | 20.4 | 130 | 1088 | 25.12 | 50 |
| speck128_192 | 128 | 192 | 378.6 | 3.678 | 50 | 935.4 | 28.47 | 50 | 1064 | 0.6436 | 50 |
| speck128_256 | 128 | 256 | 369.6 | 5.606 | 50 | 901.3 | 26.61 | 50 | 1012 | 28.51 | 50 |

### Stream ciphers

| Cipher | Block | Key | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 MB/s | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|---|---|
| chacha20 | stream | 256 | 375.6 | 5.245 | 50 | 905.3 | 33.5 | 50 | 1018 | 29.76 | 50 |
| xchacha20 | stream | 256 | 375.2 | 3.906 | 59 | 925.7 | 15.17 | 50 | 1030 | 2.901 | 50 |
| salsa20 | stream | 256 | 565.3 | 12.92 | 50 | 1442 | 42.22 | 50 | 1109 | 32.9 | 50 |
| rabbit | stream | 128 | 589.5 | 11.04 | 50 | 1916 | 74.59 | 50 | 1682 | 3.733 | 68 |
| snow3g | stream | 128 | 246.8 | 5.848 | 50 | 560.9 | 14.76 | 50 | 671.9 | 26.66 | 50 |
| snow3gct | stream | 128 | 15.7 | 0.1252 | 50 | 49.02 | 0.07209 | 50 | 41.19 | 0.05605 | 50 |
| zuc128 | stream | 128 | 314.3 | 3.461 | 50 | 505.8 | 9.481 | 50 | 671.4 | 11.47 | 50 |
| zuc128ct | stream | 128 | 17.34 | 0.1908 | 50 | 53.04 | 0.08399 | 100 | 44.26 | 0.07587 | 50 |

### What a keystream costs below a megabyte

The stream-cipher table times 262,144 bytes in one call: whole blocks, with one
construction spread over four thousand of them. A caller often asks for a
record or a word. `benchmarks/benches/keystream_sizes.rs` measures those shapes
for ChaCha20; these are criterion's estimates on the Cortex-X925 (`hathor`,
pinned to one core), recorded in
[keystream_sizes.txt](bench/sweep-2026-12-02/hathor/keystream_sizes.txt).

| Request | One call | A word at a time | Offset by one byte |
|---|---:|---:|---:|
| 4 B | 88.7 ns | 89.9 ns | 90.6 ns |
| 16 B | 88.6 ns | 97.3 ns | 91.1 ns |
| 64 B | 91.3 ns | 136.1 ns | 93.5 ns |
| 480 B | 570 ns | 921 ns | 569 ns |
| 512 B | 576 ns | 945 ns | 572 ns |
| 4 KiB | 4.40 µs | 7.36 µs | 4.39 µs |
| 1 MiB | 1.117 ms | — | 1.117 ms |

Construction alone is 18.1 ns, and a construction plus one block is 92.1 ns.
Three things follow:

- **Below one block, the cost is one construction and one block.** A four-byte
  request costs the same as a sixty-four-byte one (88.7 ns against 91.3 ns),
  and 20% of it is the constructor. A caller that needs a word at a time should
  hold one cipher, not build one per call.
- **One call for the whole buffer is worth 1.7×.** A page asked for a word at a
  time costs 7.36 µs against 4.40 µs in one call, because each call re-enters
  and re-checks, not because the keystream costs more. The ratio is 1.10× at
  sixteen bytes, where one block is the whole cost, and 1.67× by a page.
- **Alignment does not matter here.** A buffer starting one byte into its
  allocation measures within 2.9% of an aligned one at every size. The XOR is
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
| md5 | 128 | 461.8 | 4.634 | 50 | 792 | 13.73 | 50 | 800.9 | 2.451 | 50 |
| sha1 | 160 | 169.4 | 0.7584 | 79 | 424.4 | 8.491 | 50 | 471.6 | 3.293 | 50 |
| ripemd160 | 160 | 114.1 | 0.6933 | 51 | 421.9 | 8.491 | 50 | 444.3 | 4.898 | 50 |

### SHA-2 (FIPS 180-4)

| Hash | Out | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 MB/s | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|---|
| sha224 | 224 | 161.2 | 1.038 | 50 | 344 | 3.869 | 50 | 386.6 | 3.759 | 50 |
| sha256 | 256 | 160.9 | 1.191 | 50 | 344 | 3.536 | 50 | 387 | 3.527 | 50 |
| sha384 | 384 | 244.7 | 1.537 | 50 | 508.6 | 9.987 | 50 | 611.3 | 9.167 | 50 |
| sha512 | 512 | 243.8 | 1.424 | 100 | 508.6 | 11.66 | 50 | 609.2 | 11.88 | 50 |
| sha512_224 | 224 | 243.3 | 2.611 | 50 | 511.4 | 8.436 | 50 | 610.3 | 11.17 | 50 |
| sha512_256 | 256 | 244.9 | 1.718 | 50 | 507 | 10.39 | 50 | 615.1 | 1.755 | 50 |

### SHA-3 (FIPS 202)

| Hash | Out | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 MB/s | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|---|
| sha3_224 | 224 | 282.4 | 2.21 | 50 | 973.7 | 33.07 | 50 | 646.2 | 8.334 | 50 |
| sha3_256 | 256 | 265.2 | 3.861 | 52 | 927.9 | 21.79 | 50 | 609.2 | 26.33 | 50 |
| sha3_384 | 384 | 205.6 | 1.987 | 50 | 706.6 | 15.27 | 50 | 469.7 | 5.065 | 50 |
| sha3_512 | 512 | 143.5 | 0.9694 | 50 | 489.4 | 10.83 | 50 | 326.6 | 2.779 | 50 |

### SHAKE XOFs (FIPS 202; 32-byte squeeze)

| Hash | Out | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 MB/s | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|---|
| shake128 | xof | 324.3 | 4.077 | 50 | 1116 | 47.79 | 50 | 759.4 | 13.06 | 50 |
| shake256 | xof | 266.4 | 3.845 | 50 | 920 | 24.21 | 50 | 616.7 | 9.419 | 50 |

The radar charts plot representative cases of the tables above on a logarithmic
radial axis; the outer ring is faster.

![Symmetric throughput radar (Cortex-A76 / Cortex-X925 / Ryzen AI Max+ 395)](assets/sweep-2026-12-02-symmetric-radar.svg)

![Hash throughput radar (Cortex-A76 / Cortex-X925 / Ryzen AI Max+ 395)](assets/sweep-2026-12-02-hash-radar.svg)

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
comparator was run five times at `833856a`; the tables give the median reading
of each column and the ratio of the two medians. A kernel is listed when that
ratio is at least five.

Apple M4 Pro (`dyson`, macOS, rustc 1.100.1;
[run log](fast/Apple-Silicon/results/alt_suite_20261202.md)):

| Primitive | Comparator | Unit | Kernel | Reference | Ratio |
|---|---|---|---:|---:|---:|
| AES-128 encrypt | `compare_aes128` | MiB/s | 11363.64 | 528.90 | 21.49x |
| AES-256 encrypt | `compare_aes256` | MiB/s | 8179.96 | 374.18 | 21.86x |
| SHA-256 digest | `compare_sha256` | MiB/s | 2751.60 | 371.34 | 7.41x |
| GHASH multiply | `compare_ghash` | Mops/s | 401.33 | 10.31 | 38.93x |

![Apple M4 Pro kernels against their references](assets/apple-go-fast-radar.svg)

AMD Ryzen AI Max+ 395 (`singerie`, pinned to one core, rustc 1.100.0;
[run log](fast/x86/results/alt_suite_20261202.md)):

| Primitive | Comparator | Unit | Kernel | Reference | Ratio |
|---|---|---|---:|---:|---:|
| AES-128 encrypt | `compare_aes128` | MiB/s | 14973.20 | 512.18 | 29.23x |
| AES-256 encrypt | `compare_aes256` | MiB/s | 9502.36 | 379.89 | 25.01x |
| GHASH multiply | `compare_ghash` | Mops/s | 100.62 | 7.67 | 13.12x |

![Ryzen AI Max+ 395 kernels against their references](assets/x86-go-fast-radar.svg)

## References

The [bibliography](BIBLIOGRAPHY.md) contains the BibTeX entries and the complete
local source inventory. [SPECIFICATIONS.md](SPECIFICATIONS.md) connects each
implemented construction to its specification and known-answer tests.
