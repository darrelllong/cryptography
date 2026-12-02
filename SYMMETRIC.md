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

> **What is and is not current.** The cipher and hash tables below are the
> 2026-09-23 sweep with the Cortex-X925 column of 2026-09-28, and post-date every rewrite of this year's audit round: the
> SNOW 3G and ZUC arithmetic, the GHASH/POLYVAL multiply, and the MD5, SHA-1
> and SHA-2 compression functions. The go-fast comparison sections further
> down are older single-host snapshots, and their GHASH baseline is the one
> that multiply replaced, so their speedup figures are against a comparator
> this crate no longer ships.

Measured with [pilot-bench](https://github.com/darrelllong/pilot-bench)
driving `pilot_cipher`, a dedicated Rust binary that encrypts a fixed
workload per round and prints MB/s to stdout. Pilot repeats the round until
the chosen confidence interval is achieved, correcting for autocorrelation
and startup transients.

Columns: **Block** and **Key** in bits; **MB/s** mean; **CI width** the full
width of the **90%** confidence interval (the interval is the mean plus or
minus half of it); **Runs** rounds run. The cases were run with
`PILOT_PRESET=normal --confidence-level 0.90` (interval width at most 10% of
the mean, autocorrelation tolerance 0.2, ≥ 50 rounds minimum sample size) and
`PILOT_SESSION_LIMIT=300`, one case at a time on each of:

- AMD EPYC 7452 (`twilight`, Linux, idle), 2026-09-23, Pilot before `f01eec4`
- Intel Core i5-8259U (`dmz`, Linux, idle), 2026-09-23, Pilot before `f01eec4`
- Arm Cortex-A76 (`darby`, Raspberry Pi 5, Linux, idle), 2026-09-23, Pilot
  before `f01eec4`
- Arm Cortex-X925 (`baase`, NVIDIA GB10, Ubuntu 24.04, idle, pinned to one
  X925 core), 2026-09-28, Pilot `475063f`

The MB/s mean of the three older columns is the arithmetic mean of the rates
Pilot read, because Pilot before `475063f` averaged every performance index
that way; the arithmetic mean of rates is never less than the harmonic mean,
and so overstates the rate of a fixed amount of work. The Cortex-X925 column is
the harmonic mean, the total work over the total time, and its interval is
found from the reciprocals of the readings, so it is not symmetric about the
mean; the table gives its full width. Tables before 2026-09-28 printed the
interval as `±CI` and called it a half-width; it was the full width then as
well.

The raw per-host tables, the host notes and the merge commands are in
[bench/sweep-2026-09-23](bench/sweep-2026-09-23/README.md) and
[bench/sweep-2026-09-28](bench/sweep-2026-09-28/README.md). The compilers
differ with the hosts, which is part of what each column measures.

### AES

| Cipher | Block | Key | EPYC 7452 MB/s | EPYC 7452 CI width (90%) | EPYC 7452 Runs | i5-8259U MB/s | i5-8259U CI width (90%) | i5-8259U Runs | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| aes128 | 128 | 128 | 259.1 | 2.04 | 86 | 215 | 3.095 | 50 | 187 | 0.9462 | 860 | 488.9 | 8.392 | 54 |
| aes128ct | 128 | 128 | 38.07 | 0.1536 | 80 | 37.03 | 0.1609 | 110 | 25.17 | 0.08767 | 50 | 64.94 | 0.1187 | 150 |
| aes192 | 128 | 192 | 217.4 | 1.99 | 59 | 184.1 | 1.479 | 233 | 159.2 | 0.8312 | 80 | 423.6 | 6.384 | 50 |
| aes192ct | 128 | 192 | 31.46 | 0.1064 | 50 | 30.86 | 0.09317 | 52 | 21.06 | 0.06936 | 50 | 53.93 | 0.08277 | 250 |
| aes256 | 128 | 256 | 190.9 | 1.431 | 110 | 161.8 | 1.322 | 50 | 138.5 | 0.6975 | 50 | 358 | 3.246 | 100 |
| aes256ct | 128 | 256 | 26.9 | 0.09494 | 50 | 26.72 | 0.1323 | 202 | 17.97 | 0.04938 | 110 | 46.08 | 0.05174 | 150 |

### Camellia

| Cipher | Block | Key | EPYC 7452 MB/s | EPYC 7452 CI width (90%) | EPYC 7452 Runs | i5-8259U MB/s | i5-8259U CI width (90%) | i5-8259U Runs | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| camellia128 | 128 | 128 | 91.76 | 0.4113 | 200 | 84.37 | 0.2066 | 50 | 72.12 | 0.1417 | 80 | 139.7 | 0.3142 | 150 |
| camellia128ct | 128 | 128 | 6.022 | 0.006175 | 110 | 6.641 | 0.0541 | 80 | 4.307 | 0.0019 | 110 | 11.48 | 0.007347 | 50 |
| camellia192 | 128 | 192 | 67.78 | 0.3022 | 50 | 67.27 | 0.168 | 350 | 53.95 | 0.08325 | 50 | 103.9 | 0.21 | 104 |
| camellia192ct | 128 | 192 | 4.427 | 0.005752 | 50 | 4.971 | 0.01859 | 50 | 3.233 | 0.001876 | 80 | 8.607 | 0.004043 | 51 |
| camellia256 | 128 | 256 | 68.02 | 0.2852 | 50 | 68.95 | 0.3006 | 290 | 54.02 | 0.09356 | 50 | 103.8 | 0.3605 | 50 |
| camellia256ct | 128 | 256 | 4.415 | 0.02472 | 50 | 4.959 | 0.02753 | 260 | 3.221 | 0.04062 | 50 | 8.605 | 0.004369 | 50 |

### CAST-128

| Cipher | Block | Key | EPYC 7452 MB/s | EPYC 7452 CI width (90%) | EPYC 7452 Runs | i5-8259U MB/s | i5-8259U CI width (90%) | i5-8259U Runs | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| cast128 | 64 | 128 | 106.7 | 0.691 | 84 | 112.9 | 0.7696 | 50 | 87.19 | 0.2067 | 83 | 181.5 | 0.6818 | 100 |
| cast128ct | 64 | 128 | 1.855 | 0.004124 | 80 | 1.839 | 0.006345 | 56 | 1.292 | 0.006311 | 100 | 4.395 | 0.002263 | 150 |

### DES / 3DES

| Cipher | Block | Key | EPYC 7452 MB/s | EPYC 7452 CI width (90%) | EPYC 7452 Runs | i5-8259U MB/s | i5-8259U CI width (90%) | i5-8259U Runs | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| des | 64 | 56 | 57.1 | 0.2627 | 110 | 59.76 | 0.3133 | 50 | 40.62 | 0.2779 | 50 | 80.16 | 0.1219 | 100 |
| desct | 64 | 56 | 3.203 | 0.00619 | 50 | 3.003 | 0.01055 | 50 | 3.37 | 0.03264 | 51 | 9.714 | 0.01719 | 54 |
| 3des | 64 | 168 | 18.12 | 0.05389 | 51 | 19.78 | 0.07761 | 110 | 13.59 | 0.2065 | 50 | 25.62 | 0.03013 | 58 |
| 3desct | 64 | 168 | 1.062 | 0.001618 | 86 | 1.005 | 0.002548 | 50 | 1.123 | 0.007652 | 50 | 3.229 | 0.003245 | 50 |

### Grasshopper (GOST R 34.12-2015)

| Cipher | Block | Key | EPYC 7452 MB/s | EPYC 7452 CI width (90%) | EPYC 7452 Runs | i5-8259U MB/s | i5-8259U CI width (90%) | i5-8259U Runs | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| grasshopper | 128 | 256 | 100.3 | 0.5777 | 118 | 102.9 | 0.8583 | 50 | 86 | 0.6352 | 500 | 227.1 | 0.9166 | 150 |
| grasshopperct | 128 | 256 | 3.452 | 0.004624 | 50 | 3.904 | 0.01165 | 50 | 2.657 | 0.03653 | 50 | 6.382 | 0.007453 | 100 |

### Magma (GOST R 34.12-2015)

| Cipher | Block | Key | EPYC 7452 MB/s | EPYC 7452 CI width (90%) | EPYC 7452 Runs | i5-8259U MB/s | i5-8259U CI width (90%) | i5-8259U Runs | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| magma | 64 | 256 | 43.57 | 0.1581 | 54 | 47.13 | 0.1715 | 50 | 29.37 | 0.02028 | 80 | 67.79 | 0.1321 | 50 |
| magmact | 64 | 256 | 6.575 | 0.01082 | 50 | 6.499 | 0.04727 | 85 | 4.419 | 0.0004203 | 80 | 15.21 | 0.007195 | 100 |

### PRESENT

| Cipher | Block | Key | EPYC 7452 MB/s | EPYC 7452 CI width (90%) | EPYC 7452 Runs | i5-8259U MB/s | i5-8259U CI width (90%) | i5-8259U Runs | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| present80 | 64 | 80 | 2.812 | 0.01133 | 50 | 2.635 | 0.005212 | 143 | 2.702 | 0.03748 | 50 | 10.28 | 0.004701 | 50 |
| present80ct | 64 | 80 | 1.333 | 0.002494 | 50 | 1.271 | 0.02038 | 52 | 1.013 | 0.00496 | 50 | 3.52 | 0.00581 | 52 |
| present128 | 64 | 128 | 2.829 | 0.00514 | 80 | 2.635 | 0.0059 | 112 | 2.702 | 0.01988 | 130 | 10.28 | 0.005504 | 50 |
| present128ct | 64 | 128 | 1.338 | 0.002149 | 50 | 1.274 | 0.00975 | 56 | 1.013 | 0.005195 | 50 | 3.512 | 0.0008512 | 56 |

### SEED

| Cipher | Block | Key | EPYC 7452 MB/s | EPYC 7452 CI width (90%) | EPYC 7452 Runs | i5-8259U MB/s | i5-8259U CI width (90%) | i5-8259U Runs | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| seed | 128 | 128 | 48.73 | 0.2025 | 50 | 50.15 | 0.148 | 110 | 39.64 | 0.03308 | 51 | 80.91 | 0.181 | 62 |
| seedct | 128 | 128 | 4.25 | 0.0102 | 80 | 4.902 | 0.0175 | 118 | 3.219 | 0.03478 | 181 | 7.907 | 0.002686 | 69 |

### Serpent

| Cipher | Block | Key | EPYC 7452 MB/s | EPYC 7452 CI width (90%) | EPYC 7452 Runs | i5-8259U MB/s | i5-8259U CI width (90%) | i5-8259U Runs | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| serpent128 | 128 | 128 | 24.56 | 0.09073 | 50 | 24.58 | 0.1799 | 110 | 15.11 | 0.04457 | 50 | 32.98 | 0.04177 | 150 |
| serpent192 | 128 | 192 | 24.63 | 0.07263 | 50 | 24.77 | 0.6822 | 51 | 15.07 | 0.1768 | 53 | 32.96 | 0.05623 | 100 |
| serpent256 | 128 | 256 | 24.59 | 0.0859 | 50 | 24.7 | 0.1643 | 110 | 15.13 | 0.04147 | 80 | 32.96 | 0.06454 | 54 |

### SM4

| Cipher | Block | Key | EPYC 7452 MB/s | EPYC 7452 CI width (90%) | EPYC 7452 Runs | i5-8259U MB/s | i5-8259U CI width (90%) | i5-8259U Runs | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| sm4 | 128 | 128 | 139.4 | 1.153 | 50 | 120.3 | 0.3068 | 50 | 98.9 | 0.3264 | 50 | 177.9 | 0.813 | 100 |
| sm4ct | 128 | 128 | 6.532 | 0.01547 | 50 | 7.406 | 0.02472 | 170 | 4.736 | 0.002596 | 230 | 11.69 | 0.004796 | 100 |

### Twofish

| Cipher | Block | Key | EPYC 7452 MB/s | EPYC 7452 CI width (90%) | EPYC 7452 Runs | i5-8259U MB/s | i5-8259U CI width (90%) | i5-8259U Runs | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| twofish128 | 128 | 128 | 198.9 | 1.409 | 50 | 199.7 | 2.702 | 173 | 154.9 | 1.05 | 80 | 315.6 | 2.142 | 100 |
| twofish128ct | 128 | 128 | 1.02 | 0.003989 | 110 | 1.456 | 0.02872 | 50 | 0.866 | 0.003247 | 53 | 1.971 | 0.000349 | 50 |
| twofish192 | 128 | 192 | 197.7 | 2.01 | 80 | 88.66 | 0.7334 | 411 | 156.1 | 0.5255 | 50 | 314.2 | 3.087 | 88 |
| twofish192ct | 128 | 192 | 0.7884 | 0.00198 | 153 | 1.126 | 0.006314 | 50 | 0.6786 | 0.002655 | 76 | 1.487 | 0.0001877 | 50 |
| twofish256 | 128 | 256 | 198.3 | 2.145 | 230 | 200.5 | 1.232 | 232 | 155.8 | 0.7713 | 80 | 314.2 | 4.111 | 50 |
| twofish256ct | 128 | 256 | 0.6394 | 0.001587 | 84 | 0.9194 | 0.003647 | 50 | 0.5654 | 0.002494 | 50 | 1.197 | 0.0001488 | 50 |

### Simon

| Cipher | Block | Key | EPYC 7452 MB/s | EPYC 7452 CI width (90%) | EPYC 7452 Runs | i5-8259U MB/s | i5-8259U CI width (90%) | i5-8259U Runs | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| simon32_64 | 32 | 64 | 54.94 | 0.2045 | 56 | 47.63 | 0.1615 | 55 | 45.57 | 0.06187 | 50 | 87.96 | 0.2505 | 50 |
| simon48_72 | 48 | 72 | 72.99 | 0.3711 | 50 | 66.96 | 0.1127 | 204 | 59.46 | 0.1098 | 80 | 114.3 | 0.316 | 63 |
| simon48_96 | 48 | 96 | 72.92 | 0.3776 | 55 | 69.23 | 0.4673 | 85 | 59.52 | 0.09701 | 50 | 114.1 | 0.434 | 50 |
| simon64_96 | 64 | 96 | 94.55 | 0.658 | 50 | 91.55 | 0.7346 | 260 | 59.39 | 0.08706 | 147 | 153.5 | 0.8154 | 59 |
| simon64_128 | 64 | 128 | 90.45 | 0.4657 | 51 | 77.4 | 0.111 | 119 | 75.02 | 0.3532 | 140 | 147.9 | 0.2566 | 350 |
| simon96_96 | 96 | 96 | 98.19 | 0.593 | 50 | 94.27 | 0.2686 | 170 | 79.07 | 0.3511 | 50 | 152.3 | 0.3242 | 120 |
| simon96_144 | 96 | 144 | 93.83 | 0.4618 | 350 | 84.41 | 0.1445 | 203 | 76.45 | 0.2185 | 59 | 146.5 | 0.208 | 260 |
| simon128_128 | 128 | 128 | 159.5 | 1.28 | 52 | 116.2 | 0.3162 | 50 | 149.5 | 0.7668 | 81 | 320.7 | 4.37 | 50 |
| simon128_192 | 128 | 192 | 158.7 | 1.277 | 50 | 116.7 | 0.4071 | 110 | 148.3 | 0.6069 | 50 | 318.2 | 3.087 | 50 |
| simon128_256 | 128 | 256 | 151 | 1.169 | 113 | 92.51 | 0.2631 | 83 | 141.7 | 0.9359 | 80 | 303.8 | 3.461 | 50 |

### Speck

| Cipher | Block | Key | EPYC 7452 MB/s | EPYC 7452 CI width (90%) | EPYC 7452 Runs | i5-8259U MB/s | i5-8259U CI width (90%) | i5-8259U Runs | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| speck32_64 | 32 | 64 | 109.9 | 0.7187 | 53 | 87.63 | 0.1951 | 50 | 72.48 | 0.1344 | 148 | 155.9 | 0.3776 | 100 |
| speck48_72 | 48 | 72 | 164.9 | 1.355 | 80 | 124.6 | 0.3952 | 80 | 106 | 0.3471 | 56 | 231.2 | 1.138 | 100 |
| speck48_96 | 48 | 96 | 151.6 | 1.006 | 80 | 122.6 | 0.3341 | 51 | 112.9 | 0.4176 | 50 | 242.7 | 1.093 | 108 |
| speck64_96 | 64 | 96 | 233.7 | 2.088 | 200 | 185.2 | 1.046 | 53 | 120.9 | 0.4714 | 50 | 251.6 | 2.097 | 50 |
| speck64_128 | 64 | 128 | 227.9 | 2.245 | 204 | 177.1 | 0.5403 | 50 | 116.4 | 0.3956 | 50 | 239.1 | 1.215 | 100 |
| speck96_96 | 96 | 96 | 227.6 | 2.173 | 80 | 181.2 | 0.9105 | 50 | 172.6 | 1.299 | 200 | 361.2 | 5.115 | 50 |
| speck96_144 | 96 | 144 | 224.4 | 1.815 | 50 | 180.4 | 0.5488 | 110 | 167 | 0.8726 | 110 | 347.6 | 1.617 | 200 |
| speck128_128 | 128 | 128 | 565.3 | 9.356 | 50 | 211.6 | 2.429 | 260 | 302.6 | 1.822 | 50 | 967.6 | 38.55 | 50 |
| speck128_192 | 128 | 192 | 549.9 | 9.48 | 80 | 207 | 2.491 | 50 | 294.7 | 1.451 | 50 | 941.9 | 23.66 | 50 |
| speck128_256 | 128 | 256 | 535.6 | 4.455 | 50 | 200.1 | 2.442 | 170 | 229.1 | 1.382 | 387 | 901.8 | 26.66 | 53 |

### Stream ciphers

| Cipher | Block | Key | EPYC 7452 MB/s | EPYC 7452 CI width (90%) | EPYC 7452 Runs | i5-8259U MB/s | i5-8259U CI width (90%) | i5-8259U Runs | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| chacha20 | stream | 256 | 474.1 | 5.86 | 80 | 245.7 | 1.233 | 80 | 300.1 | 5.181 | 449 | 909.7 | 30.69 | 50 |
| xchacha20 | stream | 256 | 471.9 | 7.043 | 50 | 246.1 | 0.9889 | 50 | 377.5 | 2.648 | 50 | 920.3 | 18.52 | 66 |
| salsa20 | stream | 256 | 477.3 | 5.733 | 85 | 244 | 3.708 | 52 | 420.4 | 4.772 | 111 | 1184 | 49.51 | 50 |
| rabbit | stream | 128 | 549.5 | 6.65 | 50 | 281 | 2.272 | 50 | 359.9 | 4.032 | 142 | 1121 | 35.4 | 50 |
| snow3g | stream | 128 | 298.8 | 3.438 | 50 | 170.7 | 1.325 | 50 | 252.5 | 5.473 | 50 | 574.7 | 16.84 | 50 |
| snow3gct | stream | 128 | 24.54 | 0.06708 | 50 | 26.66 | 0.1126 | 80 | 18.06 | 0.0149 | 50 | 49.92 | 1.397 | 50 |
| zuc128 | stream | 128 | 344.2 | 3.813 | 50 | 337.7 | 6.877 | 143 | 271.1 | 2.188 | 350 | 510.6 | 10.28 | 50 |
| zuc128ct | stream | 128 | 26.01 | 0.06338 | 50 | 28.54 | 0.142 | 80 | 18.67 | 0.02207 | 50 | 51.38 | 0.1193 | 50 |

### What a keystream costs below a megabyte

The table above is a megabyte in one call, which is the best case: whole
blocks, one construction amortised over sixteen thousand of them. What a
caller actually asks for is often a record or a word.
`benchmarks/benches/keystream_sizes.rs` measures the other shapes; these are
`baase` (Cortex-X925, idle), criterion's median of each estimate.

| Request | One call | A word at a time | Offset by one byte |
|---|---:|---:|---:|
| 4 B | 89.5 ns | 90.4 ns | — |
| 16 B | 89.2 ns | 95.5 ns | 90.3 ns |
| 64 B | 91.9 ns | 134.0 ns | 92.6 ns |
| 480 B | 571 ns | 926 ns | 567 ns |
| 512 B | 574 ns | 951 ns | 568 ns |
| 4 KiB | 4.39 µs | 7.40 µs | 4.38 µs |
| 1 MiB | 1.114 ms | — | 1.115 ms |

Construction alone is 34.0 ns, and a construction plus one block is 91.2 ns.
Three things follow:

- **Below one block, the cost is the setup.** A four-byte request costs the
  same as a sixty-four-byte one, and 38% of it is the constructor. A caller
  that needs a word at a time should hold one cipher, not build one per call.
- **Holding the cipher is worth 1.7×.** Asking for a page a word at a time
  costs 7.40 µs against 4.39 µs in one call, because each call re-enters and
  re-checks rather than because the keystream costs more. The penalty is 1.07×
  at sixteen bytes, where the setup still dominates, and settles at 1.68× by a
  page.
- **Alignment does not matter here.** A buffer starting one byte into its
  allocation measures the same as an aligned one at every size, within the
  intervals. The XOR is byte-wise and the block generation does not touch the
  caller's buffer.

The marginal cost of a whole block, from the 64-to-512-byte span, is 68.9 ns,
which is 933 MB/s at a page and 942 MB/s at a megabyte: the keystream reaches
its asymptote well before the megabyte the table above uses.

### Hash and XOF throughput

`pilot_hash` reports the same MB/s shape as `pilot_cipher`, absorbing a
fixed input per round and finalizing into a hash digest or squeezing a
fixed-size XOF output. SHAKE128 / SHAKE256 squeeze 32 bytes per round so the
per-byte input cost dominates.

### MD5 / SHA-1 / RIPEMD-160 (legacy)

| Hash | Out | EPYC 7452 MB/s | EPYC 7452 CI width (90%) | EPYC 7452 Runs | i5-8259U MB/s | i5-8259U CI width (90%) | i5-8259U Runs | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| md5 | 128 | 524 | 5.391 | 50 | 501.3 | 3.232 | 298 | 461.9 | 4.03 | 53 | 786.9 | 14.05 | 50 |
| sha1 | 160 | 261.1 | 3.758 | 50 | 139.4 | 0.7217 | 320 | 170.4 | 0.5746 | 110 | 424.1 | 6.784 | 51 |
| ripemd160 | 160 | 168.9 | 2.048 | 80 | 66.67 | 3.347 | 50 | 99.44 | 0.3003 | 110 | 428.5 | 8.58 | 50 |

### SHA-2 (FIPS 180-4)

| Hash | Out | EPYC 7452 MB/s | EPYC 7452 CI width (90%) | EPYC 7452 Runs | i5-8259U MB/s | i5-8259U CI width (90%) | i5-8259U Runs | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| sha224 | 224 | 214.3 | 1.455 | 80 | 209.7 | 2.369 | 50 | 165.4 | 0.8062 | 112 | 343.2 | 3.297 | 50 |
| sha256 | 256 | 212.4 | 1.921 | 142 | 208.7 | 2.843 | 208 | 165.1 | 1.074 | 50 | 342.9 | 3.836 | 55 |
| sha384 | 384 | 333.6 | 3.943 | 50 | 280.4 | 1.45 | 80 | 246.2 | 3.926 | 208 | 509 | 8.359 | 50 |
| sha512 | 512 | 333.8 | 3.869 | 50 | 280.9 | 1.265 | 140 | 186.1 | 0.9578 | 80 | 508.6 | 8.157 | 50 |
| sha512_224 | 224 | 337.8 | 2.778 | 56 | 280 | 1.483 | 50 | 186.1 | 0.9495 | 207 | 509.3 | 7.967 | 50 |
| sha512_256 | 256 | 336.8 | 3.914 | 80 | 279 | 1.582 | 50 | 186 | 1.155 | 110 | 507 | 14.4 | 50 |

### SHA-3 (FIPS 202)

| Hash | Out | EPYC 7452 MB/s | EPYC 7452 CI width (90%) | EPYC 7452 Runs | i5-8259U MB/s | i5-8259U CI width (90%) | i5-8259U Runs | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| sha3_224 | 224 | 294.1 | 3.217 | 50 | 159.7 | 0.5992 | 50 | 81.92 | 0.299 | 140 | 709.1 | 24.79 | 50 |
| sha3_256 | 256 | 275.3 | 2.956 | 80 | 148.9 | 3.563 | 50 | 77.31 | 0.9678 | 290 | 674.9 | 18.46 | 50 |
| sha3_384 | 384 | 213.3 | 1.958 | 50 | 115 | 0.6979 | 50 | 62.82 | 0.1768 | 80 | 518.8 | 10.23 | 60 |
| sha3_512 | 512 | 147 | 1.078 | 50 | 79.96 | 0.1796 | 51 | 55.05 | 0.185 | 950 | 360.6 | 6.704 | 53 |

### SHAKE XOFs (FIPS 202; 32-byte squeeze)

| Hash | Out | EPYC 7452 MB/s | EPYC 7452 CI width (90%) | EPYC 7452 Runs | i5-8259U MB/s | i5-8259U CI width (90%) | i5-8259U Runs | Cortex-A76 MB/s | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 MB/s | Cortex-X925 CI width (90%) | Cortex-X925 Runs |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| shake128 | xof | 338.3 | 3.878 | 59 | 184.3 | 1.164 | 143 | 126.8 | 0.5039 | 50 | 830.9 | 11.75 | 255 |
| shake256 | xof | 276.1 | 2.753 | 80 | 136.1 | 0.347 | 50 | 103.2 | 0.4181 | 117 | 679 | 14.21 | 100 |

Cross-platform summary Kiviat diagrams (radar charts; log-radial axis,
outer ring = faster):

![Symmetric throughput Kiviat (EPYC 7452 / i5-8259U / Cortex-A76 / Cortex-X925)](assets/sweep-2026-09-28-symmetric-radar.svg)

![Hash throughput Kiviat (EPYC 7452 / i5-8259U / Cortex-A76 / Cortex-X925)](assets/sweep-2026-09-28-hash-radar.svg)
The Kiviat diagram (radar chart) below compares representative fast-vs-`Ct`
pairs across
table-driven ciphers. Simon and Speck are absent because their designs are
already table-free bitwise/ARX, so there is no software `Ct` variant to compare.

![Fast vs Ct throughput Kiviat diagram (radar chart)](assets/fast-vs-ct-radar.svg)

### Apple-Silicon Go-Fast Alternative (`fast/Apple-Silicon`)

These numbers come from the isolated Apple-Silicon alternative kernels in
`fast/Apple-Silicon/aarch64-alt`, using the local comparator binaries after
correctness checks against baseline/reference outputs. Unlike the Pilot tables
above, this section is a focused single-host microbenchmark snapshot on M4 Pro.

| Primitive | Comparator | Unit | Go-fast Throughput | Baseline/Reference Throughput | Speedup |
|---|---|---|---:|---:|---:|
| AES-128 encrypt | `compare_aes128` | MiB/s | 9803.92 | 502.88 | 19.50x |
| AES-256 encrypt | `compare_aes256` | MiB/s | 6040.76 | 264.80 | 22.81x |
| SHA-256 digest | `compare_sha256` | MiB/s | 2417.54 | 364.57 | 6.63x |
| GHASH multiply | `compare_ghash` | Mops/s | 117.79 | 9.23 (`ct_ref`) | 12.75x |

Promotion gate for the published go-fast set is $\ge 5\times$ speedup.
Exploratory results below that bar (not promoted):

- `compare_chacha20`: `1.53x`
- `compare_shake` (ML-KEM+ML-DSA-like): `1.07x`

Apple go-fast throughput Kiviat diagram (radar chart, two curves; per-axis normalized):

![Apple go-fast throughput Kiviat diagram (radar chart)](assets/apple-go-fast-radar.svg)

### x86 Go-Fast Alternative (`fast/x86`, moore.soe.ucsc.edu)

These numbers come from the isolated x86 alternative kernels in
`fast/x86/x86-alt`, measured on `moore.soe.ucsc.edu` (AMD EPYC 7452) after
correctness checks against baseline/reference outputs.
Source run log:
[fast/x86/results/alt_suite_20260310_061035.md](fast/x86/results/alt_suite_20260310_061035.md)

| Primitive | Comparator | Unit | Go-fast Throughput | Baseline/Reference Throughput | Speedup |
|---|---|---|---:|---:|---:|
| AES-128 encrypt | `compare_aes128` | MiB/s | 2557.36 | 248.95 | 10.27x |
| AES-256 encrypt | `compare_aes256` | MiB/s | 2043.97 | 185.42 | 11.02x |
| GHASH multiply | `compare_ghash` | Mops/s | 42.39 | 2.54 (`ct_ref`) | 16.71x |

All published x86 go-fast kernels currently clear the $\ge 5\times$ promotion gate.

x86 go-fast throughput Kiviat diagram (radar chart, two curves; per-axis normalized):

![x86 go-fast throughput Kiviat diagram (radar chart)](assets/x86-go-fast-radar.svg)

## References

The [bibliography](BIBLIOGRAPHY.md) contains the BibTeX entries and the complete
local source inventory. [SPECIFICATIONS.md](SPECIFICATIONS.md) connects each
implemented construction to its specification and known-answer tests.
