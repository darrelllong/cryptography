# cryptography

**0.9.0** implements symmetric cryptography, classical public-key schemes,
and post-quantum KEMs and signatures in Rust from published specifications.
The package is `cryptography-rs`; Rust code imports `cryptography`.

The default library uses portable Rust and depends on the sibling
[rump](https://github.com/darrelllong/rump) multiprecision crate. Production
unsafe code is confined to volatile secret wiping, the two instructions that
set the processor's data-independent-timing bit around the X25519 and X448
ladders on aarch64, and the optional, runtime-detected ARM SHA-3 path. There
is no C or FFI in the library. C and C++ programs reach the post-quantum
schemes through the separate [`capi/`](capi/README.md) crate, and
[rustls](https://docs.rs/rustls) runs TLS 1.3 on the library through the
separate [`rustls/`](rustls/README.md) crate.

[Build](#building) · [Examples](#howto) · [Algorithms](#implemented) ·
[Timing](#timing-and-secret-handling) · [Known answers](#known-answers) ·
[Validation](#how-to-verify-correctness) · [C and C++](capi/README.md) ·
[TLS](rustls/README.md) ·
[Manual](MANUAL.md) · [Bibliography](BIBLIOGRAPHY.md)

The repository is both an implementation library and an executable account of
how published constructions fit together: arithmetic, primitive operations,
modes, key encodings, known answers and measurements live alongside one another.
It includes historical algorithms to reproduce and compare specifications as
well as current post-quantum families.

Version 0.9.0 adds every RFC 9180 HPKE ciphersuite and the PKCS #1 v1.5 RSA
schemes to the HQC and UOV implementations of 0.8.1, with consolidated
arithmetic and buffering, stricter key validation, and fixes to secret
lifetime and wipe-test observation.
See [CHANGELOG.md](CHANGELOG.md) for release history. The current
[implementation map](ANALYSIS.md) explains shared code and the specialized
arithmetic retained for particular schemes.

## Building

Rust **1.87 or newer** is required. From crates.io:

```toml
[dependencies]
cryptography-rs = "0.9"
```

To build from source, keep the two checkouts side by side; the manifest uses
`rust-mp` 0.4.0 from `../rump`:

```text
git clone https://github.com/darrelllong/cryptography
git clone https://github.com/darrelllong/rump
cd cryptography
cargo build
```

For an application beside those checkouts, use a path dependency:

```toml
[dependencies]
cryptography-rs = { path = "../cryptography" }
```

The path is relative to the application's `Cargo.toml`. The cryptography
checkout still resolves its own `../rump` dependency; adding only the first
checkout is insufficient. Record both revisions when reproducing a build.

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

The experimental crates under `fast/`, fuzz targets under `fuzz/`, comparative
benchmarks under `benchmarks/`, the [C and C++ interface](capi/README.md)
under `capi/`, and the [rustls provider](rustls/README.md) under `rustls/`
have separate manifests and dependencies.

## Working with the library

| Task | Entry point | Contract to settle before use |
|---|---|---|
| Encrypt an authenticated record | `Gcm<Aes256Ct>` or `ChaCha20Poly1305` in the [manual](MANUAL.md#worked-example-a-bounded-authenticated-record) | Key origin, unique nonce allocation, authenticated metadata and replay policy |
| Hash, authenticate or derive keys | `Sha256`/SHA-3, `Hmac`, `Hkdf` in the [hash guide](src/hash/README.md) | These are different operations; define input framing and key-derivation labels |
| Generate pseudorandom bytes | [CTR_DRBG, HashDrbg, HmacDrbg, FastKeyErasure](src/cprng/README.md) | External entropy, reseeding and whether call boundaries change output |
| Exchange keys or seal to a recipient | [HPKE and agreement APIs](MANUAL.md#hpke-message-encryption-rfc-9180) | Peer-key authentication, suite, direction and message order |
| Use a post-quantum KEM or signature | [ML-KEM, ML-DSA, NTRU, UOV, HQC](POSTQUANTUM.md) | Parameter set, encoding, context and implicit-rejection semantics |
| Call ML-KEM, ML-DSA, UOV or HQC from C or C++ | [`cryptography.h` and `cryptography.hpp`](capi/README.md) | The caller draws every seed, salt and randomness input from the operating system |
| Run TLS 1.3 with rustls | [`cryptography_rustls::provider()`](rustls/README.md) | Ed25519 or ML-DSA server keys only; randomness comes from the sibling `entropy` crate |
| Change a shared kernel | [Architecture and review boundaries](ANALYSIS.md) | Numerical representation, timing, ownership, independent vectors and consumer features |

## HOWTO

These examples use fixed test values. Applications supply entropy for the
deterministic generators and allocate nonces according to the selected protocol.

### Authenticated encryption

`Gcm` supplies masked GHASH; `Aes256Ct` supplies the cipher's constant-time
software path. Use a unique nonce for every encryption under a given key.
Only accept decrypted bytes when authentication succeeds.

```rust
use cryptography::{Aes256Ct, Gcm};

let aead = Gcm::new(Aes256Ct::new(&[0x42; 32]));
let nonce = [0x24; 12]; // unique per encryption; fixed here for the example
let mut data = b"message".to_vec();
let tag = aead.encrypt(&nonce, b"header", &mut data);
let ciphertext = data.clone();
assert!(!aead.decrypt(&nonce, b"altered header", &mut data, &tag));
assert_eq!(data, ciphertext); // failed authentication releases no plaintext
assert!(aead.decrypt(&nonce, b"header", &mut data, &tag));
assert_eq!(data, b"message");
```

### Hashing

```rust
use cryptography::Sha256;

let mut hash = Sha256::new();
hash.update(b"mes");
hash.update(b"sage");
assert_eq!(hash.finalize(), Sha256::digest(b"message"));
```

### Public-key how to

See the [manual](MANUAL.md#public-key) for signatures, key agreement, HPKE,
and key persistence, and [POSTQUANTUM.md](POSTQUANTUM.md#working-examples)
for ML-KEM, ML-DSA, NTRU, UOV and HQC. Raw RSA, ElGamal and Paillier operations
retain their mathematical message spaces and do not provide authenticated
message encryption by themselves.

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

The `cryptography::vt` namespace re-exports the scheme types from
`cryptography::public_key`. Timing properties are stated per operation.

- RSA arithmetic, OAEP and PKCS #1 v1.5 encryption, and PSS and PKCS #1 v1.5
  signatures; DSA and finite-field DH.
- ECDSA, ECDH, ECIES, and EC-ElGamal on prime and binary Weierstrass curves,
  including the NIST curves and secp256k1.
- Ed25519, general twisted-Edwards signatures, DH, and ElGamal.
- X25519 and X448 key agreement with RFC 7748 wire encodings.
- RFC 9180 HPKE: every registered KEM (P-256, P-384, P-521, X25519, X448), KDF
  (HKDF-SHA256, HKDF-SHA384, HKDF-SHA512) and AEAD (AES-128-GCM, AES-256-GCM,
  ChaCha20-Poly1305, export-only), in base, PSK, auth, and auth-PSK modes.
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
describes its conformance checks. Published performance numbers come from
the [December sweep](bench/sweep-2026-12-02/README.md).

## Timing and secret handling

Timing properties belong to particular operations and implementations:

| Surface | Timing scope |
|---|---|
| Table-driven symmetric types such as `Aes128`, `Sm4`, and `Zuc128` | Variable-time; use their `Ct` alternatives when secret-dependent table access is unacceptable. |
| `Ct` cipher round functions | Arithmetic or fixed-scan S-boxes; selected encryption paths are checked by `scripts/ct_codegen.sh`. DES/TDEA constructors branch on key rejection. |
| `Gcm` / `Gmac` | Masked GHASH; the block cipher supplied by the caller must also meet the desired timing policy. `GcmVt` / `GmacVt` use variable-time GHASH. |
| X25519, X448 | Fixed-width RFC 7748 ladders with masked swaps, run with `PSTATE.DIT` set on aarch64 processors that have it. |
| Ed25519 key generation and signing | Fixed-width comb and scalar arithmetic; verification and general Edwards APIs have separate, variable-time paths. |
| ML-KEM and round-3 NTRU KEMs | Masked secret arithmetic and implicit rejection; the code-generation checks cover ML-KEM and NTRU-HPS-509 decapsulation. |
| UOV signing | Masked field arithmetic and elimination; a singular system causes a retry with a new vinegar vector, as specified. |
| HQC decapsulation | Arithmetic, decoding, comparison, and key selection are masked, but regenerating the private vectors uses key-dependent rejection sampling. **The complete operation is variable-time in the key.** |
| ML-DSA signing | Includes the specification's data-dependent rejection sampling. |
| Big-integer public-key operations | Variable-time, including RSA, DSA, finite-field DH, and the general Weierstrass and Edwards operations. |

The assembly reviews cover Apple ARM, Linux ARM, and Linux x86-64 on the
recorded compilers. Branch counts detect changes; changed branch conditions
and memory accesses require review. Input-class timing experiments, including
their tested operations, inputs and machines, are recorded in
[`scripts/ct_timing/RESULTS.md`](scripts/ct_timing/RESULTS.md).

The crate has no operating-system entropy source. Its generators are deterministic;
callers supply external entropy for seeding, key generation, randomized padding,
salts, and nonces. Scheme-specific requirements also apply to deterministic
entry points: HQC's `encaps_with_randomness` takes a fresh secret random message,
not application plaintext.

Secrets owned by the crate are scrubbed on drop or after use with volatile writes.
The `wipe` feature is enabled on rump; Cargo feature unification therefore enables
limb wiping for other rump users in the same dependency graph. Caller-owned seeds
and serialized private-key copies remain the caller's responsibility.

## Known answers

Each post-quantum implementation reproduces answers published by its
standard or its submitters. `cargo test --release` replays every record
counted here; a debug build replays a subset of the NTRU, UOV and HQC files.

| Scheme | Published answers reproduced | Source |
|---|---|---|
| ML-KEM-512, -768, -1024 | Per set: key generation, encapsulation, decapsulation of a valid and of a modified ciphertext, and two invalid keys refused | NIST ACVP-Server, FIPS 203 |
| | Per set: both keys, ciphertext, shared secret and one implicit-rejection secret | `pq-crystals/kyber`, run as an oracle |
| | Private keys in all three forms, public keys, and inconsistent keys refused | RFC 9935 Appendix C |
| ML-DSA-44, -65, -87 | Per set: two key generations, two deterministic and two hedged signatures, and five verification verdicts | NIST ACVP-Server, FIPS 204 |
| | Per set: both keys and three deterministic signatures | `pq-crystals/dilithium`, run as an oracle |
| | Private and public keys, and inconsistent keys refused | RFC 9881 Appendix C |
| NTRU-HPS-2048-509, -677, HPS-4096-821, HRSS-701 | 400 records, 100 per set: public key, private key, ciphertext and shared secret, byte for byte | `PQCkemKAT_*.rsp` of NIST's `NTRU-Round3.zip`, unmodified |
| NTRUEncrypt SVES-3, nine sets | 36 records of keys and ciphertexts with the random octets drawn; 72 of this crate's ciphertexts, each decrypted and accepted by the oracle | Security Innovation `libntruencrypt` 1.1.0, run as an oracle |
| UOV-Ip, -Is, -III, -V | 40 records, the first ten of each set: csk, signature, and digests of cpk, epk and esk, in the classic, pkc and pkc+skc variants | reference implementation of NIST's `UOV-R3.zip`, through its `PQCgenKAT_sign.c` |
| HQC-1, -3, -5 | 300 records, every one published: seed, shared secret, and digests of the encapsulation key and ciphertext | `PQCkemKAT_32.rsp` of HQC release v5.1.0 |
| | 120 Reed-Solomon samples: codeword, syndromes, error locator, error positions and decoder output | `rs.tv` of the same release |
| | 32 implicit-rejection keys for mutated ciphertexts | computed with Python's `hashlib`, independently of this crate |

The files are in [`tests/vectors/`](tests/vectors/) and [`kat/`](kat/README.md),
each with its origin in its header.
[POSTQUANTUM.md](POSTQUANTUM.md#known-answer-vectors) gives the commit,
retrieval date, regeneration script and test names for every row, and what a
replay compares. Thirteen of these records are also replayed through the
[C interface](capi/README.md#tests).

The symmetric and classical schemes are checked the same way: against the
examples of FIPS 197, FIPS 180-4, FIPS 202, SP 800-38A to 38D and SP 800-90A,
the NIST CAVP and ACVP files, and the vectors of the RFCs that define them,
including all 128 of RFC 9180. [SPECIFICATIONS.md](SPECIFICATIONS.md) names
the document, the vectors and the refusal tests for each algorithm.

To replay the complete files in any build:

```text
cargo test --release --lib public_key::hqc -- --include-ignored
cargo test --release --lib public_key::uov -- --include-ignored
cargo test --release --lib ntru -- --include-ignored
```

## How To Verify Correctness

Run the ordinary suite and the release suite with both optional features:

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

Rust examples in the README, manual, family guides and source-directory guides
are compiled and run as doctests. The link check validates local paths and
heading anchors in the maintained guide set:

```text
cargo test --doc
python3 scripts/check_docs.py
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

[VALIDATION.md](VALIDATION.md) gives the full release checklist, Miri commands,
and the limits of each check. [SPECIFICATIONS.md](SPECIFICATIONS.md) records vector sources and negative-test
coverage. [AUDIT.md](AUDIT.md) and [`review/`](review/) preserve provenance and
review evidence. The [December 1 review](review/2026-12-01-documentation/FINAL.md)
records the cross-review, measurements and validation results of that date.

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
| `PILOT_OUTPUT_ROOT` | Optional directory for separate raw results per case |
| `PILOT_PRESET` | `quick` by default; also accepts `normal` or `strict` |
| `PILOT_SESSION_LIMIT` | Per-case limit, 600 seconds by default |
| `PILOT_CONFIDENCE_LEVEL` | Optional confidence level; Pilot defaults to 0.95 |
| `PILOT_CIPHER_BYTES`, `PILOT_HASH_BYTES` | Bytes per workload invocation; 262144 by default |
| `PILOT_PK_ITERS_PERCENT` | Public-key batch scaling; 25 by default in the sweep scripts |

Tables report the mean and **full confidence-interval width**, not a half-width.
Pilot chooses repetitions and stopping points from the measurements.
[BENCHMARKING.md](BENCHMARKING.md) explains the conventions. The
[sweep of December 2, 2026](bench/sweep-2026-12-02/README.md) records the hosts,
settings and per-host tables behind the published columns. The earlier
[HQC run](bench/hqc-2026-11-30/README.md) preserves the source revision,
settings and raw results for that scheme's targeted review.

## Documentation

| Document | Contents |
|---|---|
| [MANUAL.md](MANUAL.md) | API usage and worked examples |
| [VALIDATION.md](VALIDATION.md) | Release commands and what each check establishes |
| [SPECIFICATIONS.md](SPECIFICATIONS.md) | Specifications, known-answer sources, and malformed-input tests |
| [SYMMETRIC.md](SYMMETRIC.md) | Ciphers, modes, hashes, generators, and throughput |
| [ASYMMETRIC.md](ASYMMETRIC.md) | Classical public-key schemes and serialization |
| [POSTQUANTUM.md](POSTQUANTUM.md) | ML-KEM, ML-DSA, NTRU, UOV, HQC, and their benchmarks |
| [BENCHMARKING.md](BENCHMARKING.md) | Pilot measurement conventions and archived runs |
| [ANALYSIS.md](ANALYSIS.md) | Dependency boundaries, shared-kernel invariants and refactor review obligations |
| [R-REPORT.md](R-REPORT.md) | Symmetric-cipher randomness experiments and calibration |
| [AUDIT.md](AUDIT.md) | Dated September audit, with a current resolution index pointing to later evidence |
| [CHANGELOG.md](CHANGELOG.md) | Release history and current changes |
| [BIBLIOGRAPHY.md](BIBLIOGRAPHY.md) | BibTeX references and local paper inventory |

The sibling [`entropy`](https://github.com/darrelllong/entropy) repository uses
this crate for cipher-based generators and adds non-cryptographic generators,
OS entropy access, and NIST SP 800-22, DIEHARD, and DIEHARDER statistical batteries.

## Design Notes

[ANALYSIS.md](ANALYSIS.md) maps the shared implementation layers and retained
specializations. Architecture experiments under [`fast/`](fast/) are separate
crates. The root library's only optional hardware kernel is ARM FEAT_SHA3
Keccak; AES uses software implementations.

## Local PDFs

The complete [local inventory](BIBLIOGRAPHY.md#local-copies) links to the
papers, standards and vector documents under [`pubs/`](pubs/).

## References

All BibTeX entries are in [BIBLIOGRAPHY.md](BIBLIOGRAPHY.md#bibtex).

<p align="center">
  <img src="assets/ship_of_fools.png" width="50%" alt="Ship of Fools">
</p>
