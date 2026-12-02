# cryptography

Rust implementations of block and stream ciphers, authenticated encryption,
hashes, deterministic random generators, classical public-key schemes, and
post-quantum KEMs and signatures, written from their published specifications.
The Cargo package is `cryptography-rs`; the Rust library is `cryptography`.

The root crate has one dependency: [rust-mp](https://github.com/darrelllong/rump),
the `rump` multiprecision library. It uses no C or FFI in production paths.
Default builds use portable Rust, with an audited volatile-write helper for
secret wiping. The optional `arm-sha3` feature adds runtime-detected aarch64
FEAT_SHA3 Keccak instructions, with a portable fallback. Separate crates under
[`fast/`](fast/) contain additional architecture-specific experiments.

[Build](#building) · [Examples](#howto) · [Verification](#how-to-verify-correctness) ·
[Benchmarks](#how-to-benchmark) · [Bibliography](BIBLIOGRAPHY.md)

## Implemented

### Symmetric ciphers and authenticated encryption

- Block ciphers: AES, DES/Triple-DES, CAST-128/CAST5, Camellia, Serpent,
  Twofish, SEED, SIMON, SPECK, PRESENT, Magma, Grasshopper/Kuznyechik, and SM4.
  SIMON and SPECK each cover all ten published variants.
- Stream ciphers: ChaCha20, XChaCha20, Salsa20, Rabbit, SNOW 3G, and ZUC-128.
- Modes: ECB, CBC, CFB, CFB8, OFB, CTR, XTS, and AES Key Wrap.
- Authenticated encryption: CCM, GCM, EAX, OCB3, SIV, AES-GCM-SIV, and
  ChaCha20-Poly1305. Standalone authenticators include CMAC, GMAC, and Poly1305.
- Table-driven cipher families have explicit `Ct` alternatives. Serpent's
  `Ct` names alias the same bitsliced implementation. See
  [timing properties](#timing-and-secret-handling) below.

### Hashes, MACs, and deterministic generators

- Hashes: MD5 and RIPEMD-160 for legacy compatibility; SHA-1; SHA-224,
  SHA-256, SHA-384, SHA-512, SHA-512/224, SHA-512/256; and
  SHA3-224/256/384/512.
- Extendable-output functions: SHAKE128 and SHAKE256.
- HMAC and HKDF, generic over the crate's fixed-output hashes.
- SP 800-90A generators: `CtrDrbgAes256` / `CtrDrbgAes256Ct` (AES-256,
  no derivation function), `HashDrbg` (SHA-256), and `HmacDrbg` (HMAC-SHA-256).
- `FastKeyErasure`: a ChaCha20 generator that replaces its key at each refill
  and wipes output bytes as they are served.

### Classical public-key cryptography

Public-key types are exported through `cryptography::vt`; most also have public
modules under `cryptography::public_key`. The namespace labels the timing policy,
and each operation's documentation states its exceptions.

- RSA arithmetic, OAEP encryption, and PSS signatures; DSA and finite-field DH.
- ECDSA, ECDH, ECIES, and EC-ElGamal on prime and binary Weierstrass curves,
  including the NIST curves and secp256k1.
- Ed25519, general twisted-Edwards signatures, DH, and ElGamal.
- X25519 and X448 key agreement with RFC 7748 wire encodings.
- RFC 9180 HPKE: X25519/HKDF-SHA256 with AES-128-GCM, AES-256-GCM, or
  ChaCha20-Poly1305, in base, PSK, auth, and auth-PSK modes.
- Historical and specialized primitives: Cocks, ElGamal, Rabin, Paillier,
  and Schmidt-Samoa.
- Standard key containers where defined, plus explicit crate-defined key
  blobs, PEM, and XML formats. See [ASYMMETRIC.md](ASYMMETRIC.md).

### Post-quantum cryptography

All of these implementations perform their arithmetic in Rust in this crate.
Reference implementations and published vectors are used for conformance tests.

| Family | Implemented parameter sets | Operations |
|---|---|---|
| ML-KEM, FIPS 203 | 512, 768, 1024 | Key generation, encapsulation, decapsulation |
| ML-DSA, FIPS 204 | 44, 65, 87 | Key generation, signing, verification, contexts |
| NTRU, PQC round 3 | HPS-2048-509, HPS-2048-677, HPS-4096-821, HRSS-701 | Key generation, encapsulation, decapsulation |
| NTRUEncrypt, SVES-3 | Nine EES parameter sets | Key generation, encryption, decryption |
| UOV, round-3 specification v3.0 | uov-Ip, uov-Is, uov-III, uov-V; classic, pkc, pkc+skc forms | Key generation, signing, verification, key expansion |
| HQC, specification v5.1 | HQC-1, HQC-3, HQC-5 | Key generation, encapsulation, decapsulation; 32-byte private-key seed |

[POSTQUANTUM.md](POSTQUANTUM.md) gives the APIs, wire formats, provenance,
parameter sizes, and benchmarks. The current HQC implementation reproduces all
300 published KAT records, 120 Reed-Solomon records, and 32 independently
generated rejection cases. Its [review](review/2026-11-30-hqc-clarity/README.md)
and [benchmark record](bench/hqc-2026-11-30/README.md) describe the tested code
and measurement conditions.

## Timing and secret handling

Timing properties belong to particular operations and implementations:

| Surface | Timing scope |
|---|---|
| Table-driven symmetric types such as `Aes128`, `Sm4`, and `Zuc128` | Variable-time; use their `Ct` alternatives when secret-dependent table access is unacceptable. |
| `Ct` cipher implementations | Written without secret-dependent branches or memory indices; selected emitted-code claims are checked by `scripts/ct_codegen.sh`. |
| `Gcm` / `Gmac` | Masked GHASH; the block cipher supplied by the caller must also meet the desired timing policy. `GcmVt` / `GmacVt` use variable-time GHASH. |
| X25519, X448 | Fixed-width RFC 7748 ladders with masked swaps. |
| Ed25519 key generation and signing | Fixed-width comb and scalar arithmetic; verification and general Edwards APIs have separate, variable-time paths. |
| ML-KEM and round-3 NTRU KEMs | Masked secret arithmetic and implicit rejection; the code-generation checks cover ML-KEM and NTRU-HPS-509 decapsulation. |
| UOV signing | Masked field arithmetic and elimination; a singular system causes a retry with a new vinegar vector, as specified. |
| HQC decapsulation | Arithmetic, decoding, comparison, and key selection are masked, but regenerating the private vectors uses key-dependent rejection sampling. **The complete operation is variable-time in the key.** |
| ML-DSA signing | Includes the specification's data-dependent rejection sampling; no blanket constant-time claim. |
| Big-integer public-key operations | Variable-time, including RSA, DSA, finite-field DH, and the general Weierstrass and Edwards operations. |

The assembly reviews cover Apple ARM, Linux ARM, and Linux x86-64 on the
recorded compilers. Branch counts are change detectors, not proofs: every changed
branch condition and memory access still needs review. Input-class timing
experiments for selected operations are recorded in
[`scripts/ct_timing/RESULTS.md`](scripts/ct_timing/RESULTS.md); they do not certify
other operations, inputs, compilers, or machines. HQC's sampler exception is
documented even though its code-generation check passes.

The crate has no operating-system entropy source. Its generators are deterministic;
callers supply external entropy for seeding, key generation, randomized padding,
salts, and nonces. Scheme-specific requirements also apply to deterministic
entry points: HQC's `encaps_with_randomness` takes a fresh secret random message,
not application plaintext.

Secrets owned by the crate are scrubbed on drop or after use with volatile writes.
The `wipe` feature is enabled on rump; Cargo feature unification therefore enables
limb wiping for other rump users in the same dependency graph. Caller-owned seeds
and serialized private-key copies remain the caller's responsibility. Wiping is
best effort and does not cover every copy, register, or swap page.

## Documentation

| Document | Contents |
|---|---|
| [MANUAL.md](MANUAL.md) | API usage and worked examples |
| [SPECIFICATIONS.md](SPECIFICATIONS.md) | Specifications, known-answer sources, and malformed-input tests |
| [SYMMETRIC.md](SYMMETRIC.md) | Ciphers, modes, hashes, generators, and throughput |
| [ASYMMETRIC.md](ASYMMETRIC.md) | Classical public-key schemes and serialization |
| [POSTQUANTUM.md](POSTQUANTUM.md) | ML-KEM, ML-DSA, NTRU, UOV, HQC, and their benchmarks |
| [BENCHMARKING.md](BENCHMARKING.md) | Pilot measurement conventions and archived runs |
| [ANALYSIS.md](ANALYSIS.md) | Coverage, implementation choices, and experiment notes |
| [R-REPORT.md](R-REPORT.md) | Symmetric-cipher randomness experiments and calibration |
| [AUDIT.md](AUDIT.md) | Implementation provenance and clean-room rewrites |
| [CHANGELOG.md](CHANGELOG.md) | Release history and current changes |
| [BIBLIOGRAPHY.md](BIBLIOGRAPHY.md) | BibTeX references and local paper inventory |

The sibling [`entropy`](https://github.com/darrelllong/entropy) repository uses
this crate for cipher-based generators and adds non-cryptographic generators,
OS entropy access, and NIST SP 800-22, DIEHARD, and DIEHARDER statistical batteries.


## HOWTO

The fixed keys, seeds, nonces, and small public-key examples below are test
fixtures. Applications must supply fresh entropy and use the parameter sizes
and nonce rules required by their protocol.

### Keys, IVs, nonces, and counters

Most constructors encode the required key size in the type signature, so the
expected size is visible in the API:

- `Aes128`, `Sm4`, `Seed`, `Camellia128`, `Serpent128`, `Twofish128`, and many
  others take `&[u8; 16]`
- `Aes192`, `Camellia192`, `Serpent192`, `Twofish192` take `&[u8; 24]`
- `Aes256`, `Camellia256`, `Serpent256`, `Twofish256` take `&[u8; 32]`
- `Present80` takes `&[u8; 10]`; `Present128` takes `&[u8; 16]`
- `Des` uses an 8-byte DES key; `TripleDes::new_2key` uses 16 bytes; `TripleDes::new_3key` uses 24 bytes; `TripleDesCt` takes the same keys over the constant-time DES core

The main variable-length exceptions are:

- `Cast128::with_key_bytes(&key)` for 5..=16-byte keys
- `Salsa20::with_key_bytes(&key, &nonce)` for 16- or 32-byte keys

Stream-cipher nonce/IV sizes are fixed by the constructor:

- `Salsa20`: 16- or 32-byte key, 8-byte nonce
- `Rabbit`: 16-byte key, 8-byte IV
- `ChaCha20`: 12-byte nonce, optional 32-bit block counter via `with_counter`
- `XChaCha20`: 24-byte nonce, optional 32-bit block counter via `with_counter`
- `Snow3g`: 16-byte key and 16-byte IV
- `Zuc128`: 16-byte key and 16-byte IV

The mode wrappers follow the block size or the standard profile:

- `Cbc`, `Cfb`, `Ofb`, and block-cipher `Ctr` take an IV/counter block exactly
  one cipher block long
- `Gcm` uses a 12-byte nonce in the 96-bit standard fast path
- `Xts` takes a 16-byte tweak value and two independent 128-bit block-cipher
  keys (for example two separate `Aes128` instances)

### Generic block-cipher example

All block ciphers implement the shared `BlockCipher` trait for in-place
operation on a mutable byte slice:

```rust
use cryptography::{Aes128, BlockCipher};

let key = [0u8; 16]; // AES-128 = 16-byte key
let cipher = Aes128::new(&key);
let mut block = [0u8; 16];

cipher.encrypt(&mut block);
cipher.decrypt(&mut block);
```

### Fixed-size block example

Each block cipher type also exposes typed helpers when the block size is known
at compile time:

```rust
use cryptography::Sm4;

let key = [0u8; 16]; // SM4 = 16-byte key
let cipher = Sm4::new(&key);
let block = [0u8; 16];

let ct = cipher.encrypt_block(&block);
let pt = cipher.decrypt_block(&ct);
assert_eq!(pt, block);
```

### Constant-time example

If you need the software constant-time path, use the dedicated `Ct` type:

```rust
use cryptography::Aes128Ct;

let key = [0u8; 16];
let cipher = Aes128Ct::new(&key);
let block = [0u8; 16];

let ct = cipher.encrypt_block(&block);
let pt = cipher.decrypt_block(&ct);
assert_eq!(pt, block);
```

### Modes of operation example

The generic mode wrappers accept any `BlockCipher` in the crate:

```rust
use cryptography::{Aes128, Cbc, Cmac, Ctr, Gcm, Xts};

let key = [0u8; 16];
let cipher = Aes128::new(&key);

let mut cbc_buf = [0u8; 32];
let iv = [0u8; 16]; // one AES block
Cbc::new(cipher).encrypt_nopad(&iv, &mut cbc_buf);

let mut ctr_buf = [0u8; 37];
let counter = [0u8; 16]; // one AES block
Ctr::new(Aes128::new(&key)).apply_keystream(&counter, &mut ctr_buf);

let tag = Cmac::new(Aes128::new(&key)).compute(b"header and body");
assert_eq!(tag.len(), 16);

let mut gcm_buf = [0u8; 23];
let nonce = [0u8; 12]; // standard 96-bit GCM nonce
let aad = b"header";
let tag = Gcm::new(Aes128::new(&key)).encrypt(&nonce, aad, &mut gcm_buf);
assert!(Gcm::new(Aes128::new(&key)).decrypt(&nonce, aad, &mut gcm_buf, &tag));

let aead = cryptography::ChaCha20Poly1305::new(&[0u8; 32]);
let (ct, tag) = aead.encrypt(&nonce, aad, b"hello");
assert_eq!(aead.decrypt(&nonce, aad, &ct, &tag), Some(b"hello".to_vec()));

let mut sector = [0u8; 32];
let tweak = [0u8; 16]; // one 16-byte tweak block
let data_key = [0u8; 16];
let tweak_key = [1u8; 16];
Xts::new(Aes128::new(&data_key), Aes128::new(&tweak_key)).encrypt_sector(&tweak, &mut sector);
```

The mode layer implements:

- SP 800-38A: ECB, CBC, CFB (full-block), CFB8, OFB, CTR
- SP 800-38B: CMAC
- SP 800-38C: CCM
- SP 800-38D: GCM, GMAC (`Gcm`/`Gmac` use masked GHASH;
  `GcmVt`/`GmacVt` use variable-time GHASH)
- SP 800-38E: XTS (for 128-bit block ciphers)
- SP 800-38F / RFC 3394: AES Key Wrap (`AesKeyWrap`, no padding)
- RFC 5297: SIV
- RFC 7253: OCB3, with the three tag lengths of its section 3.1 (`Ocb<C, 16>`,
  `Ocb<C, 12>`, `Ocb<C, 8>`; `Ocb<C>` is the 16-byte default)
- RFC 8452: AES-GCM-SIV (`Aes128GcmSiv`, `Aes256GcmSiv`)
- RFC 8439: Poly1305, ChaCha20-Poly1305
- Bellare-Rogaway-Wagner EAX

`Gcm` enforces the SP 800-38D per-call payload bound of
`68_719_476_704` bytes (`2^32 - 2` counter blocks) to prevent counter wrap.

### Stream-cipher example

SNOW 3G and ZUC produce keystream words and can fill a caller-supplied
buffer, while Salsa20, ChaCha20, and XChaCha20 apply their keystream directly
to plaintext or ciphertext:

```rust
use cryptography::{ChaCha20, Salsa20, Snow3g, XChaCha20, Zuc128};

let mut msg = *b"example message...";
let mut salsa = Salsa20::new(&[0u8; 32], &[0u8; 8]); // 32-byte key, 8-byte nonce
let mut chacha = ChaCha20::with_counter(&[1u8; 32], &[0u8; 12], 7); // 32-byte key, 12-byte nonce, u32 counter
let mut xchacha = XChaCha20::with_counter(&[2u8; 32], &[0u8; 24], 7); // 32-byte key, 24-byte nonce, u32 counter
let mut buf = [0u8; 64];
let mut snow = Snow3g::new(&[3u8; 16], &[0u8; 16]); // 16-byte key, 16-byte IV
let mut zuc = Zuc128::new(&[0u8; 16], &[0u8; 16]); // 16-byte key, 16-byte IV

salsa.apply_keystream(&mut msg);
chacha.apply_keystream(&mut msg);
xchacha.apply_keystream(&mut msg);
snow.fill(&mut buf);
zuc.fill(&mut buf);
```

The crate root exports:

- `StreamCipher` for byte-oriented keystream APIs
- `Aead` for detached-tag authenticated encryption wrappers, implemented for
  `Gcm`, `GcmVt`, `Ccm`, `Eax`, `Ocb`, `Siv`, `Aes128GcmSiv`, `Aes256GcmSiv`,
  and `ChaCha20Poly1305`

### Hash / XOF / HMAC example

SHA-1 / SHA-2 / SHA-3 expose fixed-output hashes, and SHAKE exposes
extendable-output functions:

For keyed integrity, use a MAC such as `Hmac<H>`. A raw digest is not a MAC;
in particular, a secret-prefixed Merkle-Damgard hash can allow length extension.
SHAKE provides variable-length hash output, not a standalone authentication API.

```rust
use cryptography::{Digest, Hmac, Sha256, Sha3_256, Shake128};

let digest = Sha256::digest(b"abc");
let mut out = [0u8; 32];
Shake128::digest(b"abc", &mut out);
let tag = Hmac::<Sha3_256>::compute(b"key", b"message");

assert_eq!(digest.len(), 32);
assert_eq!(out.len(), 32);
assert_eq!(tag.len(), Sha3_256::OUTPUT_LEN);
```

### CSPRNG example

The shared `Csprng` trait lets callers fill caller-owned buffers regardless of
which generator is underneath:

```rust
use cryptography::{Csprng, CtrDrbgAes256};

let seed_material = [0u8; 48]; // 32-byte AES key + 16-byte V
let mut drbg = CtrDrbgAes256::new(&seed_material);
let mut out = [0u8; 32];
drbg.fill_bytes(&mut out);
```

### Fast vs `Ct` variants

For AES, Camellia, CAST-128, DES/Triple-DES, Twofish, SEED, PRESENT,
Magma, Grasshopper, SM4, SNOW 3G, and ZUC,
the default type is the fast software implementation and the `Ct` type is the
separate constant-time software path.

Use the fast path when:

- you want the fastest portable software implementation in this crate
- your threat model does not require side-channel-resistant software behavior

Use the `Ct` path when:

- you need a software-only constant-time implementation
- you are willing to pay the throughput penalty documented in `ANALYSIS.md`

These `Ct` types are distinct from their table-driven counterparts. Serpent
is an exception: its `Ct` names alias the same bitsliced implementation.
Construction names alone do not establish a timing guarantee; see the
[operation-specific policy](#timing-and-secret-handling).

### Memory wiping

This crate scrubs its own secrets in every build: expanded key schedules and
DRBG state are wiped on drop, and secret temporaries (speculative AEAD
plaintext, KDF inputs, nonce material) are wiped before they are freed, all
through the volatile-write helper `zeroize_slice`.

Cipher types also expose `new_wiping(...)` constructors, which build the cipher
and erase the caller-provided key buffer:

```rust
use cryptography::Aes256Ct;

let mut key = [0x42u8; 32];
let _cipher = Aes256Ct::new_wiping(&mut key);

assert_eq!(key, [0u8; 32]);
```

Big integers come from the sibling `rump` crate, which is general-purpose and
keeps its limb wiping off by default because wiping costs speed. This crate
turns it on, so every `BigUint` wipes its limbs on drop. Cargo unifies
features, so any build that includes this crate wipes every rump value.

## Building

Rust **1.87 or newer** is required. The manifest currently uses `rust-mp` 0.4.0
from `../rump`, so keep the two checkouts side by side:

```text
git clone https://github.com/darrelllong/cryptography
git clone https://github.com/darrelllong/rump
cd cryptography
cargo build
```

CI checks out rump's `main`; keep the sibling checkout current when updating
this repository. Use `cryptography` in Rust imports even though the package is
named `cryptography-rs`.

There are no default features. Optional features are:

| Feature | Effect |
|---|---|
| `arm-sha3` | Runtime-detected aarch64 FEAT_SHA3 Keccak, with the portable path retained as fallback |
| `ct_profile` | Instrumentation and exported measurements for constant-time ANF helper costs |

```text
cargo build --release --features arm-sha3
cargo doc --no-deps
```

The experimental crates under `fast/`, fuzz targets under `fuzz/`, and comparative
benchmarks under `benchmarks/` have separate manifests and dependencies.

## How To Verify Correctness

Run the ordinary suite, then the release suite with both optional features:

```text
cargo test
cargo test --release --all-features
```

Tests live both beside their implementations and in [`tests/`](tests/).
They include known-answer vectors, fast/`Ct` equivalence, standard wire formats,
malformed inputs, secret wiping, and OpenSSL interoperability. Release builds
replay larger PQ vector sets than the default debug tests. Some expensive
checks, including the RFC 7748 million-iteration vectors, are explicitly ignored.

Run selected families, including their ignored full-vector replays:

```text
cargo test --release --lib public_key::hqc -- --include-ignored
cargo test --release --lib public_key::uov -- --include-ignored
cargo test --release --lib ntru -- --include-ignored
cargo test --release --lib rfc7748_section5_2_iter_1m -- --ignored
```

`CRYPTOGRAPHY_OPENSSL_REQUIRED=1 cargo test` makes unavailable OpenSSL
cross-checks fail instead of skip; use an OpenSSL 3 installation with the
algorithms/providers the tests require. CI runs those checks on Linux and macOS.

README and manual Rust examples are doctests:

```text
cargo test --doc
cargo fmt --all -- --check
cargo clippy --all-features --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps
```

Inspect emitted code for the recorded timing claims:

```text
bash scripts/ct_codegen.sh
bash scripts/ct_codegen.sh x86_64-unknown-linux-gnu
bash scripts/ct_codegen.sh aarch64-unknown-linux-gnu
```

Install the Rust standard library for a cross target before requesting it.
The script extracts fresh assembly, follows claim-specific callees, and flags
unclassified branch counts above the reviewed budgets. Passing a budget does
not prove constant time; the [timing policy](#timing-and-secret-handling) and
per-operation exceptions still apply. The separate
[`scripts/ct_timing`](scripts/ct_timing/) harness records statistical experiments,
and [`fuzz/`](fuzz/) contains the fuzz targets.

[SPECIFICATIONS.md](SPECIFICATIONS.md) records vector sources and negative-test
coverage. [AUDIT.md](AUDIT.md) and [`review/`](review/) preserve provenance and
review evidence.

## How To Benchmark

Publication-facing measurements use [Pilot](https://github.com/darrelllong/pilot-bench).
Build all three workloads:

```text
cargo build --release --bin pilot_cipher --bin pilot_hash --bin pilot_pk
bash scripts/bench_all.sh
bash scripts/bench_all_hash.sh
bash scripts/bench_all_pk_full.sh
```

The public-key sweep includes ML-KEM, ML-DSA, NTRU, UOV, and HQC. To run one
HQC operation directly:

```text
~/pilot-bench/build/cli/bench run_program --preset quick \
  --pi "hqc_1_decaps,ms/op,0,0,1" \
  -- ./target/release/pilot_pk hqc_1_decaps
```

The sweep scripts accept these settings:

| Variable | Purpose / default |
|---|---|
| `PILOT_BENCH_CLI` | Pilot executable; defaults to `~/pilot-bench/build/cli/bench` |
| `PILOT_PRESET` | `quick` by default; also accepts `normal` or `strict` |
| `PILOT_SESSION_LIMIT` | Per-case limit, 600 seconds by default |
| `PILOT_CONFIDENCE_LEVEL` | Optional override for the preset's confidence level |
| `PILOT_CIPHER_BYTES`, `PILOT_HASH_BYTES` | Bytes per workload invocation; 262144 by default |
| `PILOT_PK_ITERS_PERCENT` | Public-key batch scaling; 25 by default in the sweep scripts |

Tables report the mean and **full confidence-interval width**, not a half-width.
Pilot chooses repetitions and stopping points from the measurements.
[BENCHMARKING.md](BENCHMARKING.md) explains the conventions; the
[HQC run of November 30, 2026](bench/hqc-2026-11-30/README.md) preserves the
reviewed source revision, host, settings, and raw results.

## Public-Key How To

The `cryptography::vt` namespace exposes arithmetic, typed operations, and
serialization. Timing properties are documented [above](#timing-and-secret-handling);
not every scheme has every wrapper:

- core arithmetic primitives: `Rsa`, `Dsa`, `Cocks`, `ElGamal`, `Rabin`, `Paillier`, `SchmidtSamoa`
- shared arithmetic support (re-exported from [rump](https://github.com/darrelllong/rump)): `BigUint`, `BigInt`, `MontgomeryContext`
- usable wrappers:
  - `RsaOaep<H>` and `RsaPss<H>` for standards-based RSA encryption/signatures
  - standard key externalization via SPKI and PKCS #8 in DER or PEM for RSA, EC (ECDSA, ECDH, ECIES), DSA, DH, X25519, X448, Ed25519, ML-KEM and ML-DSA, plus PKCS #1 for RSA and SEC 1 for EC
  - crate-defined DER/PEM/XML key externalization for the non-RSA schemes, including `Dsa`, which stays their default
  - byte-oriented message wrappers where the scheme supports them; KEMs return
    shared secrets and key-agreement APIs return shared values
  - signature APIs and built-in key generation, with scheme-specific parameters
  - Paillier helper operations: ciphertext addition and rerandomization

Generate an RSA key pair from a CSPRNG:

```rust
use cryptography::vt::Rsa;
use cryptography::CtrDrbgAes256;

let seed = [0x55u8; 48];
let mut drbg = CtrDrbgAes256::new(&seed);
let (public, private) = Rsa::generate(&mut drbg, 1024).expect("RSA key");
```

Persist the RSA key pair in modern standard containers:

```rust
use cryptography::vt::Rsa;
use cryptography::CtrDrbgAes256;

let mut drbg = CtrDrbgAes256::new(&[0x55u8; 48]);
let (public, private) = Rsa::generate(&mut drbg, 1024).expect("RSA key");

let private_pem = private.to_pkcs8_pem();
let public_pem = public.to_spki_pem();

let private_again =
    cryptography::vt::RsaPrivateKey::from_pkcs8_pem(&private_pem).expect("PKCS #8");
let public_again =
    cryptography::vt::RsaPublicKey::from_spki_pem(&public_pem).expect("SPKI");

assert_eq!(private_again, private);
assert_eq!(public_again, public);
```

If you want a simple human-readable export for debugging, RSA also has the same
flat XML convenience format as the non-RSA schemes:

```rust
use cryptography::vt::Rsa;
use cryptography::CtrDrbgAes256;

let mut drbg = CtrDrbgAes256::new(&[0x55u8; 48]);
let (public, private) = Rsa::generate(&mut drbg, 1024).expect("RSA key");

let private_xml = private.to_xml();
let public_xml = public.to_xml();

let private_again = cryptography::vt::RsaPrivateKey::from_xml(&private_xml).expect("xml");
let public_again = cryptography::vt::RsaPublicKey::from_xml(&public_xml).expect("xml");

assert_eq!(private_again, private);
assert_eq!(public_again, public);
```

Elliptic-curve, DSA and Diffie-Hellman keys have the standard containers too,
under explicitly named methods; the crate-defined formats shown next remain
their defaults and are unchanged. An EC key has a standard encoding only on a
named curve (P-192 to P-521, secp256k1, the NIST binary curves), so its `to_*`
methods return `Option`:

```rust
use cryptography::vt::{p256, Ecdsa, EcdsaPrivateKey, EcdsaPublicKey};
use cryptography::CtrDrbgAes256;

let mut drbg = CtrDrbgAes256::new(&[0x31; 48]);
let (public, private) = Ecdsa::generate(p256(), &mut drbg);

let public_pem = public.to_spki_pem().expect("named curve"); // RFC 5480
let private_pem = private.to_pkcs8_pem().expect("named curve"); // RFC 5958 holding RFC 5915
let sec1_pem = private.to_sec1_pem().expect("named curve"); // "EC PRIVATE KEY"

let public_again = EcdsaPublicKey::from_spki_pem(&public_pem).expect("SPKI");
let private_again = EcdsaPrivateKey::from_pkcs8_pem(&private_pem).expect("PKCS #8");
assert_eq!(public_again.public_point(), public.public_point());
assert_eq!(private_again.private_scalar(), private.private_scalar());
assert!(EcdsaPrivateKey::from_sec1_pem(&sec1_pem).is_some());
```

DSA and DH keys add `to_spki_der` / `to_spki_pem` (RFC 3279) and
`to_pkcs8_der` / `to_pkcs8_pem`, and `DsaParams` / `DhParams` add `to_der`
(`Dss-Parms` and X9.42 `DomainParameters`). No standard defines a
Diffie-Hellman private key in PKCS #8, so `DhPrivateKey::to_pkcs8_der` follows
OpenSSL's convention. The `_der` decoders accept strict DER; `from_pkcs8_ber`,
`from_sec1_ber` and the `PRIVATE KEY` and `PUBLIC KEY` PEM decoders accept any
BER encoding, as RFC 5958 §2, RFC 5915 §4 and RFC 7468 §10 and §13 ask of
receivers. Every decoder validates the key it returns, and all are
cross-checked against OpenSSL 3.

X25519, X448 and Ed25519 keys follow RFC 8410, ML-KEM keys RFC 9935 and ML-DSA
keys RFC 9881, under the same method names. An ML private key is written as its
seed when it has one, and as the expanded key otherwise.

Persist a non-RSA key pair in the crate-defined portable format:

```rust
use cryptography::vt::Paillier;
use cryptography::CtrDrbgAes256;

let mut drbg = CtrDrbgAes256::new(&[0x23; 48]);
let (public, private) = Paillier::generate(&mut drbg, 512).expect("Paillier key");

let public_pem = public.to_pem();
let private_pem = private.to_pem();

let public_again = cryptography::vt::PaillierPublicKey::from_pem(&public_pem).expect("public");
let private_again = cryptography::vt::PaillierPrivateKey::from_pem(&private_pem).expect("private");

assert_eq!(public_again, public);
assert_eq!(private_again, private);
```

The same non-RSA keys can also be exported as flat XML:

```rust
use cryptography::vt::Paillier;
use cryptography::CtrDrbgAes256;

let mut drbg = CtrDrbgAes256::new(&[0x23; 48]);
let (public, private) = Paillier::generate(&mut drbg, 512).expect("Paillier key");

let public_xml = public.to_xml();
let private_xml = private.to_xml();

let public_again = cryptography::vt::PaillierPublicKey::from_xml(&public_xml).expect("public");
let private_again = cryptography::vt::PaillierPrivateKey::from_xml(&private_xml).expect("private");

assert_eq!(public_again, public);
assert_eq!(private_again, private);
```

Encrypt and decrypt with `RSAES-OAEP`:

```rust
use cryptography::vt::{Rsa, RsaOaep};
use cryptography::{CtrDrbgAes256, Sha256};

let mut drbg = CtrDrbgAes256::new(&[0x11; 48]);
let (public, private) = Rsa::generate(&mut drbg, 1024).expect("RSA key");
// The OAEP label is an optional context string. The empty label is the
// standard default when you do not need domain separation.
let ciphertext =
    RsaOaep::<Sha256>::encrypt_rng(&public, b"", b"hello", &mut drbg).expect("OAEP");
let plaintext = RsaOaep::<Sha256>::decrypt_rng(&private, b"", &ciphertext, &mut drbg).expect("OAEP");

assert_eq!(plaintext, b"hello");
```

Sign and verify with `RSASSA-PSS`:

```rust
use cryptography::vt::{Rsa, RsaPss};
use cryptography::{CtrDrbgAes256, Sha256};

let mut drbg = CtrDrbgAes256::new(&[0x22; 48]);
let (public, private) = Rsa::generate(&mut drbg, 1024).expect("RSA key");
let signature = RsaPss::<Sha256>::sign_rng(&private, b"message", 32, &mut drbg).expect("PSS");
assert!(RsaPss::<Sha256>::verify(&public, b"message", &signature, 32));
```

Generate and use a `DSA` key pair:

```rust
use cryptography::vt::{Dsa, FfcHash, FfcParameterSize};
use cryptography::{CtrDrbgAes256, Sha256};

let mut drbg = CtrDrbgAes256::new(&[0x24; 48]);
// Domain parameters per FIPS 186-4 A.1.1.2 and A.2.3; they carry the seed a
// third party needs to validate them.
let params = Dsa::generate_params(&mut drbg, FfcParameterSize::L2048N256, FfcHash::Sha256)
    .expect("SHA-256 is long enough for N = 256");
let (public, private) = Dsa::generate(&params, &mut drbg);
let signature = private
    .sign_message_bytes::<Sha256>(b"message")
    .expect("DSA sign");
assert!(public.verify_message_bytes::<Sha256>(b"message", &signature));
```

Generate and use an `ElGamal` key pair. This is raw ElGamal: its ciphertexts
are malleable and reveal a class of the message, so it is a primitive to build
on, not a way to protect a message on its own.

```rust
use cryptography::vt::{ElGamal, FfcHash, FfcParameterSize};
use cryptography::CtrDrbgAes256;

let mut drbg = CtrDrbgAes256::new(&[0x33u8; 48]);
let (public, private) =
    ElGamal::generate(&mut drbg, FfcParameterSize::L2048N256, FfcHash::Sha256)
        .expect("ElGamal key");
let ciphertext = public.encrypt_bytes(b"hi", &mut drbg).expect("message fits in F_p");
let plaintext = private.decrypt_bytes(&ciphertext).expect("valid ciphertext");

assert_eq!(plaintext, b"hi");
```

The arithmetic primitives remain available alongside their wrappers.
`Paillier` exposes its homomorphic operations directly:

```rust
use cryptography::vt::{BigUint, Paillier};
use cryptography::CtrDrbgAes256;

let p = BigUint::from_u64(257);
let q = BigUint::from_u64(263);
let (public, private) = Paillier::from_primes(&p, &q).expect("Paillier key");
let mut drbg = CtrDrbgAes256::new(&[0x52u8; 48]);

let left = public.encrypt(b"\x12", &mut drbg).expect("message fits");
let right = public.encrypt(b"\x34", &mut drbg).expect("message fits");
let combined = public
    .add_ciphertexts(&left, &right)
    .expect("ciphertexts are in range");

assert_eq!(private.decrypt(&combined).as_deref(), Some(&b"\x46"[..]));
```

If you want the ciphertext as bytes instead of a scheme-native integer or
pair, use the dedicated byte-to-byte helpers:

```rust
use cryptography::vt::{BigUint, Paillier};
use cryptography::CtrDrbgAes256;

let (public, private) =
    Paillier::from_primes(&BigUint::from_u64(257), &BigUint::from_u64(263)).expect("Paillier key");
let mut drbg = CtrDrbgAes256::new(&[0x52u8; 48]);

let ciphertext = public
    .encrypt_bytes(b"\x2A", &mut drbg)
    .expect("message fits");
let plaintext = private.decrypt_bytes(&ciphertext).expect("valid ciphertext");
assert_eq!(plaintext, b"\x2A");
```

Byte serialization does not turn a raw public-key primitive into authenticated
message encryption. RSA-OAEP has a key-size-dependent message bound, while
Paillier and ElGamal retain their algebraic message spaces. `Hpke` provides
RFC 9180 authenticated-encryption contexts and single-shot `seal` / `open` APIs;
[ASYMMETRIC.md](ASYMMETRIC.md) documents its suites and the other wrappers.

To run one public-key operation directly under Pilot:

```text
~/pilot-bench/build/cli/bench run_program --preset quick \
  --pi "rsa_sign_2048,ms/op,0,0,1" \
  -- ./target/release/pilot_pk rsa_sign_2048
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

[POSTQUANTUM.md](POSTQUANTUM.md) covers the other parameter sets and the
ML-KEM, ML-DSA, and NTRU APIs.

## Design Notes

- The default library uses portable Rust. Shared helpers cover small binary
  fields, hash buffering, curve arithmetic, wire encodings, and stream buffering;
  scheme-specific reductions and numerical specializations remain explicit.
- Two narrow, deliberate exceptions to the "no `unsafe`" rule:
  - `crate::ct::zeroize_slice` uses `ptr::write_volatile` so the compiler
    cannot elide key-clearing writes.
  - `src/hash/sha3.rs` includes an aarch64 FEAT_SHA3 fast path
    (`keccak_f1600_sha3`) gated on `arm-sha3` and runtime feature detection, with the
    portable scalar Keccak-f[1600] kept as the always-correct fallback. This
    is the only architecture-specific path in the in-tree library; AES does
    not use AES-NI / AESE intrinsics in `src/`.
- Optional alternative kernels (Apple Silicon and x86 "go-fast") live under
  `fast/` outside the main library tree.
- No heap allocation inside block encrypt/decrypt paths.
- Specifications and tests are mapped in [SPECIFICATIONS.md](SPECIFICATIONS.md);
  measurement conventions are in [BENCHMARKING.md](BENCHMARKING.md).
- Reference PDFs used during implementation live in `pubs/`.

## Local PDFs

The local paper inventory is in [BIBLIOGRAPHY.md](BIBLIOGRAPHY.md#local-copies);
the files are under [`pubs/`](pubs/).

## References

See [BIBLIOGRAPHY.md](BIBLIOGRAPHY.md#bibtex) for the BibTeX references.

<p align="center">
  <img src="assets/ship_of_fools.png" width="50%" alt="Ship of Fools">
</p>
