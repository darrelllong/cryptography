# Changelog

All notable changes to `cryptography-rs` are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html)
under Cargo's 0.x convention (a 0.x minor bump signals a breaking change;
0.x.y patch bumps are compatible).

## Unreleased

### Changed
- `cryptography-rustls` 0.9.2 requires `rng-entropy` 0.7.2, the first release
  whose `OsRng` reads `ProcessPrng` on Windows. 0.9.1 accepted 0.7.1, whose
  `OsRng` is `/dev/urandom` alone. The library is unchanged at 0.9.1.

## [0.9.1] — 2026-12-12

### Added
- `capi/`, a companion crate with a C interface (`include/cryptography.h`)
  and a header-only C++17 wrapper (`include/cryptography.hpp`) for ML-KEM,
  HQC, ML-DSA and UOV. Keys are opaque handles, every other value is a
  caller buffer, and every random input is a parameter, since neither the
  library nor the interface has an entropy source. `capi/tests/c_api.rs`
  replays 13 published known-answer records through the exported functions,
  and `capi/test.sh` also compiles and runs a C99 and a C++17 program. The
  library is unchanged: it contains no FFI, and the crate is excluded from
  the package.
- `rustls/`, a companion crate with a rustls `CryptoProvider` built on the
  library: TLS 1.3 with the three AEAD suites over the `Ct` AES, the
  masked GHASH and ChaCha20-Poly1305; X25519MLKEM768 and X25519 key exchange;
  Ed25519 and ML-DSA signing keys; and verification of those and of ECDSA
  and RSA certificate signatures. RSA and ECDSA private keys and NIST-curve
  ECDH are left out because the library runs them in variable time.
  Randomness comes from the sibling `entropy` crate's `OsRng`. An
  experimental X25519 and HQC-1 hybrid sits at a private-use codepoint.
  `rustls/tests/` runs handshakes against stock rustls on aws-lc-rs in both
  directions, changes every byte of every handshake, compares verification
  verdicts with aws-lc-rs, and runs Project Wycheproof's vectors.
  `rustls/interop/run.py` runs it against OpenSSL, Go and GnuTLS as server
  and as client, and `rustls/examples/sweep.rs` compares it with aws-lc-rs
  on a list of public servers. The crate is excluded from the library's
  package and published on its own as `cryptography-rustls`.
- `MlDsaPrivateKey::to_public_key`, the public key a private key implies,
  for a PKCS #8 key that carries no `publicKey`.
- README: a table of the published known answers each post-quantum scheme
  reproduces, with their sources.

## [0.9.0] — 2026-12-02

### Added
- HPKE implements every identifier RFC 9180 §7 registers, in every
  combination: the KEMs DHKEM(P-256, HKDF-SHA256), DHKEM(P-384, HKDF-SHA384),
  DHKEM(P-521, HKDF-SHA512), DHKEM(X25519, HKDF-SHA256) and DHKEM(X448,
  HKDF-SHA512), the KDFs HKDF-SHA256, HKDF-SHA384 and HKDF-SHA512, and the
  AEADs AES-128-GCM, AES-256-GCM, ChaCha20Poly1305 and export-only, with
  `DeriveKeyPair` and the key forms of §7.1, the single-shot functions of §6
  and the validation of §7.1.4. `pubs/rfc9180.txt` is the specification, and
  `tests/vectors/rfc9180_test_vectors.txt` holds the 128 vectors of the file
  the RFC cites, converted by `scripts/gen_hpke_vectors.py`; every vector is
  replayed through the public API over its 257 sequence numbers. RFC 9180
  publishes no known answers for KEM 0x0011 or KDF 0x0002; those are checked
  by round trips in every mode with every AEAD and by refusals.
- `RsaPkcs1v15Encrypt` and `RsaPkcs1v15Sign<H>`: RSAES-PKCS1-v1_5 and
  RSASSA-PKCS1-v1_5 (RFC 8017 §7.2, §8.2, §9.2). `H` is a `Pkcs1v15Digest`,
  sealed to the hash functions of §9.2 Note 1 that the crate has. Verification
  builds the encoded message and compares it whole (§8.2.2), so a `DigestInfo`
  in another BER form or without `NULL` parameters does not verify. Decryption
  returns one `None` for every error of §7.2.2. The tests cross-check
  signatures and ciphertexts with `openssl` in both directions.
- `EdwardsElGamalCiphertext::is_ciphertext_of`, the test every decoder and
  `decrypt_point` apply.
- `ntru_ees_core::tests::parameters_match_the_reference_table` checks N, q,
  the trapdoor form, dg, dm0, db, c, pkLen, the OID, the hash and the maximum
  message length of the nine NTRUEncrypt sets against the parameter table of
  libntruencrypt 1.1.0, extracted by
  `scripts/ees_ref_vectors/parameter_table.py` into
  `tests/vectors/ntru_ees_reference_parameters.txt`.
- `scripts/ct_timing/repeat.sh` runs the timing battery as separate processes
  and keeps every run with the host, the revisions and the binary's SHA-256.
  `scripts/ct_timing/runs/2026-12-02/` holds the December runs.
- `fuzz/campaigns/2026-12-02.txt`: all 51 fuzz targets, one hour each at
  `833856a`, with no crash, and the saved regression inputs replayed clean.

### Changed
- **Breaking.** HPKE's API follows the ciphersuite: `Hpke::new(kem, kdf,
  aead)` with `HpkeKem`, `HpkeKdf` and `HpkeAead`; keys are `HpkePublicKey`
  and `HpkePrivateKey`, with `serialize` and `deserialize`; the mode is a
  value, `HpkeMode<'a, K>`, carrying the PSK inputs and the sender's key. The
  eight per-mode functions `setup_sender*` and `setup_receiver*` are
  `Hpke::setup_sender` and `Hpke::setup_recipient`, `Hpke::derive_key_pair` is
  `HpkeKem::derive_key_pair`, and `send_export` and `receive_export` are new.
  A sender's context refuses `open` and a recipient's `seal` (§5.2). An X25519
  or X448 public key is the octets given (§7.1.1), so a message sealed to a
  noncanonical encoding of a key does not open under the canonical one.
- **Breaking.** `EdwardsElGamalPublicKey::encrypt_point` and
  `encrypt_point_with_nonce` return `Option<EdwardsElGamalCiphertext>`: `None`
  for a plaintext that is neither the neutral element nor in the subgroup of
  order `n`, and for a nonce outside `[1, n)`.
  `EdwardsElGamalPrivateKey::decrypt_point` returns `Option<EdwardsPoint>`
  and validates both points against the key's curve, as EC-ElGamal's does; a
  sum of ciphertexts whose nonces cancel is refused.
- **Breaking.** DSA refuses an empty digest: `DsaPublicKey::verify` returns
  `false` and `sign_digest`, `sign_digest_with_rng` and
  `sign_digest_with_nonce` return `None`. An empty digest stands for `z = 0`,
  under which `r = s = (y mod p) mod q` verifies from the public key alone.
  ECDSA already refused it.
- The X25519 and X448 ladders set `PSTATE.DIT`, the data-independent-timing
  bit of Armv8.4, for their own duration on aarch64 processors that report
  FEAT_DIT, and restore it on return (`ct::DataIndependentTiming`). With the
  bit clear an Apple M4 Pro separated an all-zero X25519 scalar from a dense
  one at `|t|` of 17 to 40 in five runs of five and two scalars by their swap
  counts in four; with it set, neither. The guard is two instructions of
  inline assembly, and with volatile wiping it is the default build's
  `unsafe` code.
- The timing battery reads both of an experiment's fixtures on every iteration
  and keeps one under a `black_box` mask, so its preparation runs the same
  instructions on the same addresses for both classes. A preparation that
  branched on the class, or copied one of two fixtures chosen by address,
  separated identical inputs at up to `|t|` = 59. `scripts/ct_timing/RESULTS.md`
  has the measurements: no operation under test is flagged on the Ryzen AI
  Max+ 395 or the Cortex-X925 in five runs each.
- The `Ct` types of AES, Grasshopper, Twofish and SNOW 3G take every run-time
  field product of a secret byte, key schedules included, behind an
  optimization barrier. A public constant times a secret byte, the shape of
  Grasshopper's linear transformation, Twofish's RS and MDS matrices and
  SNOW 3G's MULα and DIVα, is `ct::gf2_mul_by_public_ct`: the constant's
  multiples by the powers of x are built at compile time and one mask word
  computed from the secret selects among them behind one barrier. AES
  doubles the four bytes of a column at once, `ct::gf2_mul_x4_ct`, with one
  barrier for the column, and SNOW 3G's S-box mixing doubles a byte with
  `ct::gf2_mul_x_ct`. In AES one macro generates `xtime`, MixColumns and
  InvMixColumns on a packed column over the const form, which builds the
  tables, and over the barrier form. CAST-128,
  Camellia, Twofish and SNOW 3G select the
  table-driven or `Ct` path by a const generic, so a `Ct` type's machine code
  holds no table-driven arm.
- `scripts/ct_codegen.sh` reads the key schedule and both block directions of
  every `Ct` block cipher at every key size, initialisation and `fill` of
  `Snow3gCt` and `Zuc128Ct`, X448 agreement and Ed25519 key generation beside
  its earlier claims. It follows the functions whose address a claim takes,
  and lists every load that reads constant data at a register index. The
  budgets in `scripts/ct_budgets/` record the unclassified branches and the
  indexed loads of each claim on the three targets.
- `fe25519::fe_mul` is `#[inline]`. Without the attribute the compiler held it
  inline in the X25519 ladder in some builds and called it in others. Three
  runs with and without it on the Ryzen AI Max+ 395, the Cortex-X925 and the
  Cortex-A76: `x25519_agree` 0.0357 to 0.0276 ms, 0.0374 to 0.0280 ms and
  0.274 to 0.219 ms; `ed25519_sign` 0.0190 to 0.0168 ms, 0.0188 to 0.0165 ms
  and 0.113 to 0.099 ms; `ed25519_keygen` 0.0231 to 0.0207 ms, 0.0233 to
  0.0208 ms and 0.143 to 0.128 ms; `ed25519_verify` unchanged.
  `#[inline(always)]` measured within 1% of `#[inline]` on each.
- The crate package leaves out `bench/` and `review/`: 200 files, 4.2 MiB
  compressed.

- The published benchmark tables are one sweep: every column was measured on
  December 2, 2026 at `833856a`, the library of this release, with Pilot
  `a6e6e77`, one preset and one procedure, on a Cortex-A76 (`darby`), a
  Cortex-X925 (`hathor`) and a Ryzen AI Max+ 395 (`singerie`). HQC and UOV are
  in the full public-key suite, and the radar charts are redrawn from the
  same tables. The EPYC 7452 and i5-8259U columns of 2026-09-23 are no longer
  printed; their tables stay in `bench/sweep-2026-09-23/`. The keystream-size
  table, the fast-and-Ct chart and the `fast/` comparisons were measured at
  the same commit, the last on an Apple M4 Pro and on the Ryzen. Against
  0.8.1 on the Ryzen, Rabbit is 1.36 times faster and Salsa20 1.09 times, and
  Rabin encryption takes 0.43 of its time. Against the sweep of December 1 on
  the three hosts, X25519 is 1.25 to 1.35 times faster and Ed25519 signing
  1.12 to 1.14 times; on the Ryzen, the Cortex-X925 and the Cortex-A76 the
  AES `Ct` types run at 0.92, 0.70 and 0.86 of their rate there and
  `GrasshopperCt` at 0.74, 0.71 and 0.51, the cost of the barrier; and `edwards_elgamal_decrypt` takes 2.4 times as long, with its
  two validations. `bench/sweep-2026-12-02/README.md` has the hosts and the
  comparison, and `bench/sweep-2026-12-01/README.md` the procedure and a
  record of how far single cases moved between builds of nearly the same
  source.
- `scripts/splice_pilot_tables.py` replaces a document's benchmark tables
  with merged ones by section heading, and `scripts/compare_pilot_sweeps.py`
  writes a case-by-case comparison of two releases from their sweep tables.
- `BENCHMARKING.md` is rewritten from the scripts and the workload binaries:
  what each binary times, every case name with its iteration count, the
  variables the suites read, how to read a table (a throughput is a harmonic
  mean, and its interval is not symmetric about it), the procedure of a
  published sweep, the commands that take the hosts' tables into the guides,
  how far two runs and two builds differ, and the criterion, `fast/` and
  reference-implementation measurements. Pilot is built with
  `cmake --build`, which does not need `nproc`.
- The guides are rewritten against the source. `SYMMETRIC.md`,
  `ASYMMETRIC.md` and `POSTQUANTUM.md` give, for each family, what is
  implemented, the contract of each call (sizes, bounds, what fails and
  how), worked examples and what is and is not constant time. `MANUAL.md`,
  `ANALYSIS.md`, `SPECIFICATIONS.md`, `BIBLIOGRAPHY.md` and the
  `src/*/README.md` guides are revised with them, and `TODO.md` lists open
  work only. Every `rust` block of the three family guides and of the
  cipher, mode, hash, generator and public-key READMEs is compiled and run
  by `cargo test --doc`, as those of the README and the manual were.
  `scripts/check_docs.py`, which CI runs, checks every local link and anchor
  of the maintained guides, the files the bibliography names and the test
  functions `SPECIFICATIONS.md` names.
- Rewrote the README around current algorithms, setup, examples and validation;
  updated the manual and timing policy; replaced the duplicate method inventory
  with generated rustdoc guidance. The bibliography links every local source,
  and `VALIDATION.md` records reproducible release checks and their limits.
- An audit of the whole tree for duplication, comments and constructs; no
  output, wire format or public name changes. Block ciphers implement
  `BlockCipher` through one macro and stream ciphers `StreamCipher` through
  another; MD5, SHA-1, RIPEMD-160 and the two SHA-2 lines share one
  streaming core; the sixteen named curves are built by two
  functions from tables of their constants; DSA's and Diffie-Hellman's key
  types have one definition, as their parameter types had; EC-ElGamal and
  Edwards-ElGamal share one baby-step giant-step search; finite-field and
  factoring keys hold a `MontgomeryContext` rather than an `Option` of one;
  and fixed-count integer blobs decode through `io::decode_biguint_array`.
- Tests draw their arbitrary inputs from one generator
  (`test_utils::Xorshift64Star`) and observe drops through one probe
  (`test_utils::drop_probe`), where several modules each had their own; test
  bodies repeated per curve, per cipher or per parameter set are tables.
- The harness: `pilot_pk` has one timing loop and one function per family of
  parameter sets, with the same 161 operation names and iteration counts; the
  bench drivers share one Pilot invocation, which gives each case its own
  result directory when `PILOT_OUTPUT_ROOT` is set; the integration tests
  share their CAVP, DRBGVS and signature-encoding helpers; the fuzz targets
  share their round-trip and bit-flip helpers, with input layouts and
  selectors unchanged; and the two `fast/` crates compile one copy of their
  portable code from `fast/shared/`.
- Comments describe the present design and cite the sections they rely on;
  constants carry a name and a derivation.

### Fixed
- On `x86_64-unknown-linux-gnu` the compiler turned the mask of the MDS field
  product of `Twofish128Ct`, `Twofish192Ct` and `Twofish256Ct` into a branch
  on each bit of a secret byte, in the key schedule and in both block
  directions: the widened assembly check counts 40 unclassified branches in
  each of those claims on the earlier code and 8, all on the key length,
  with the barrier product.
- `scrub::tests::manifest_enables_rump_wipe_and_declares_no_wipe_feature`
  failed in a package unpacked from `cargo package`, whose `Cargo.toml` is
  rewritten without the path to rump. It reads `Cargo.toml.orig` where there
  is one.
- The `openssl` oracle of the tests read a refused signature as an algorithm
  the tool lacks under OpenSSL 4, whose `dgst -verify` prints the
  `unsupported` of a failed fetch beside "Verification failure"; a
  cross-check then skipped where it should fail.
- `oaep_decode` documented its three failures as indistinguishable by timing.
  The conversion before its scan handles one 64-bit limb fewer for each
  leading zero limb of the encoded message, which for `k ≡ 1 (mod 8)` is the
  octet `Y`; the documentation and the variable-time table say so, for
  RSAES-PKCS1-v1_5 as well.
- Drop-observation tests read uninitialized struct padding after typed moves.
  The shared probe now reads explicitly selected initialized fields, with an
  unsafe contract at each caller. Miri covers the padded-layout regression,
  stream ciphers, Ed25519 secret fields and mode/key wipe tests.
- The key-blob, PEM and XML decoders of EdDSA, Edwards-DH and
  Edwards-ElGamal accepted the neutral element written as the coordinates
  `(0, 1)`, as a public key and as the base point of an explicit curve. Under
  that EdDSA key `S·G = R + e·A` reduces to `S·G = R`, so `(S·G, S)` verified
  for every message; Edwards-DH agreed on the neutral element's encoding
  whatever the private scalar; and an Edwards-ElGamal ciphertext's `C2` was
  the plaintext point. `EdwardsPoint::new` now gives the neutral element for
  `(0, 1)`, `is_neutral` answers by value, and
  `TwistedEdwardsCurve::from_explicit` refuses a neutral base point, so every
  decoder refuses both. The compressed wire form was not affected.
- `EdDsaPrivateKey::sign_message` looped without end under a key whose curve
  has a neutral base point, which a key blob could carry. It tries at most
  `MAX_NONCE_DRAWS` nonces.
- The Edwards-ElGamal ciphertext decoders documented that they refuse a
  neutral component and accepted one written as `(0, 1)` in either position.
  They refuse a neutral `C1` and accept a neutral `C2`, the encryption of
  `M = −k·Q`, as EC-ElGamal's do.
- `Paillier::from_primes_with_base` accepted a base that is not a unit modulo
  `n`. A multiple of `n` made the constructor panic where it documents
  `None`; a base sharing one prime with `n` could yield a key pair whose
  public base reveals that prime. The constructor checks `gcd(g, n) = 1`.
- AES-GCM-SIV decryption panicked on a ciphertext or additional data longer
  than 2^36 bytes. RFC 8452 §5 has decryption fail, so it returns `false`,
  as the other AEADs do.
- Secrets that outlived their use: the clamped scalar bytes of a dropped
  `Ed25519PrivateKey`; the registers of SNOW 3G and ZUC and Rabbit's counter
  carry, which plain assignments cleared and a compiler may remove; the
  minimal-length copy of the encoded message in RSA's I2OSP during OAEP
  decoding; the last keystream block of CTR_DRBG's `generate`; the copy of
  `C` in Hash_DRBG's `generate`; and the first X25519 agreement of HPKE's
  `AuthDecap` when the sender's key is of low order and the second fails.
- The counter increments of CTR, GCM, SIV, EAX and CTR_DRBG stopped at the
  first byte that did not carry, so their time depended on the counter's
  trailing `0xff` bytes, and some of those counters are secret (CTR_DRBG's
  `V`, GCM's pre-counter block for an IV that is not 96 bits). They share
  `ct::increment_be`, which reads and writes every byte and carries through
  64-bit words: two additions for a counter block, with no branch on the
  counter. Keystream-heavy callers gained from it: UOV verification under a
  compressed public key and signing under a compressed secret key, which
  expand the public map with AES-CTR, take 0.82 to 0.85 of their former time
  on a Ryzen AI Max+ 395.
- `HpkeContext::open` on a spent context decrypted the message, then refused
  it and dropped the plaintext without wiping it. `open` and `seal` refuse a
  spent context before they call the AEAD.
- `scripts/ct_codegen.sh` looked a callee up by its label and passed over one
  it did not find, so a callee LLVM emits as an alias of an identical
  function (`_a = _b` on Mach-O, `.set a, b` on ELF) was never read: SHA-256's
  `update` under the tag comparison and `DesCt::new` under `des-ct`. Aliases
  are resolved, a callee with no code found fails the run, and the two claims
  were read again on all three targets: the tag comparison has two more
  branches, both on the message length, and `des-ct` has the documented
  refusal of a weak key. Their budgets are 5 and 1.
- `bench_public_key` took 529 bits as the smallest modulus for RSAES-OAEP
  with SHA-256, which left the message out of RFC 8017 §7.1.1 step 1b; sizes
  from 529 to 776 bits, and odd sizes, panicked. The bound is computed from
  the message.
- `bench_mlkem_ref.sh` and `bench_mldsa_ref.sh` called `mktemp` with a
  template GNU `mktemp` refuses, and `bench_ees_only.sh` expanded an empty
  array under `set -u`, which bash 3.2 rejects. The radar chart generator
  wrote titles and units into the SVG unescaped.
- `bench_mlkem_ref.sh`, `bench_mldsa_ref.sh` and `bench_ees_only.sh` ran
  Pilot with no session limit and stopped on any failure. They go through
  the shared invocation, which passes `PILOT_SESSION_LIMIT` and marks a case
  that reaches it `(limit)`.

## [0.8.1] — 2026-11-30

### Added
- UOV, the Unbalanced Oil and Vinegar signature scheme, from its NIST
  additional-signatures Round-3 specification (v3.0, 2026-08-30): the four
  parameter sets uov-Ip, uov-Is, uov-III and uov-V in the classic, pkc and
  pkc+skc variants, as `cryptography::vt::{Uov, UovParameterSet, UovVariant,
  UovPublicKey, UovPrivateKey, UovSignature}`. Keys convert between forms by
  UOV.ExpandPK and UOV.ExpandSK, signing is constant time in the secret key
  (claims `uov-sign-gf16` and `uov-sign-gf256` of `scripts/ct_codegen.sh`,
  read on all three targets),
  and an imported esk must equal its seed's expansion. Conformance:
  `tests/vectors/uov_r3_kat.txt`, ten records per set from the submission's
  reference implementation run through NIST's KAT harness
  (`scripts/fetch_uov_ref.sh`, `scripts/gen_uov_ref_vectors.sh`); every
  record, every set and every variant reproduced byte for byte. `pilot_pk`
  measures `uov_<set>_<variant>_<keygen|sign|verify>`, and the sweep scripts
  include them.
- HQC, the code-based KEM NIST selected for standardization, from its
  specification v5.1 (2026-11-09): HQC-1, HQC-3 and HQC-5 as
  `cryptography::vt::{Hqc, HqcParameterSet, HqcPublicKey, HqcPrivateKey,
  HqcCiphertext, HqcSharedSecret}`, with the 32-byte seed as the
  decapsulation key. Arithmetic, decoding, ciphertext comparison and shared-key
  selection use masked operations (`hqc-decaps` of `scripts/ct_codegen.sh`,
  read on all three targets). Decapsulation as a whole is variable-time in
  the key: regenerating the private vectors repeats SampleSupport1's
  key-dependent rejection sampling.
  Conformance: `tests/vectors/hqc_kat.txt` keeps all 300 records of the
  known-answer files the HQC team publishes with its v5.1.0 release, and
  `tests/vectors/hqc_rs.txt` samples its Reed-Solomon vectors
  (`scripts/fetch_hqc_ref.sh`, `scripts/gen_hqc_vectors.sh`); every record of
  every set is reproduced. `pilot_pk` measures `hqc_<1|3|5>_<keygen|encaps|decaps>`,
  `fuzz_hqc` exercises it, and the sweep scripts include it.
- `ct::nonzero_mask_u64`, `ct::lt_mask_u64` and `ct::gf2_inverse_ct`, the
  last now UOV's and HQC's field inverse.

### Changed
- The README now reflects the implemented algorithms, timing limitations,
  build features, verification commands, and benchmark records. BibTeX
  references and the local paper inventory moved to `BIBLIOGRAPHY.md`.
- UOV's internals: the field is chosen in one place (`Profile::procedures`,
  a trait instantiated once per field) rather than in four `match`es; the
  products of key generation are `t_matrices` and `s_matrices`, where one
  function took a flag and returned an `Option`; a prepared field element
  (`Scalar`) and a prepared vector word (`Spread`) are named apart; signing
  makes its buffers once per signature; and ExpandP is read as a stream, 4 KiB
  of keystream at a time, so no expansion holds the whole keystream and
  verification under a cpk skips, uncomputed, the coefficients of monomials
  whose product is zero (the lazy sampling of §5.1.2). The constant-time
  claim is read per field, `uov-sign-gf16` and `uov-sign-gf256`, starting at
  the signing code itself, which the trait call keeps the public wrapper's
  reading from reaching.
- One implementation of multiplication in GF(2^k), k ≤ 8, serves the crate:
  `ct::gf2_mul_x` and `ct::gf2_mul` replace the copies in AES (`xtime`),
  SNOW 3G (`MULx` and its constant multiply), Kuznyechik and Twofish, and
  supply UOV's F_16 and F_256 through runtime variants with mask barriers.
  Kuznyechik keeps an early-exit product for the
  tables it builds at compile time. `ct::SecretVec` (a scrubbed heap buffer)
  replaces ECIES's private one, and `ct::boxed_secret` the seed-boxing
  helpers of ML-KEM and ML-DSA.
- The aarch64-unknown-linux-gnu codegen budgets for tag-comparison and
  ed25519-sign are 3 and 9 under rustc 1.100.0, read on baase: SHA-256's
  padding position and the comb table's initialisation state, both public.
- The Cortex-X925 column of the published benchmark tables was taken again on
  2026-09-28 with Pilot `f01eec4` (public key) and `475063f` (symmetric and
  hash), and added to the tables beside the EPYC 7452, i5-8259U and Cortex-A76
  columns of 2026-09-23, which were produced with Pilot before `f01eec4`. All
  three prime-searching key-generation cases now converge on it. See
  `bench/sweep-2026-09-28/README.md`.
- The Pilot scripts declare a time per operation (`ms/op`) as performance-index
  type 0, not type 1, which is for rates.
- `rust-mp` is required at 0.4.0, the version rump's `main` now carries.
  Rump's breaking change is in its `gf2` Wiedemann solver, which this crate
  does not use, and the types `vt` re-exports are as they were; a consumer
  that names `rust-mp` itself names 0.4 with this.

### Fixed
- HQC now scrubs the secret-word multiplication tables, Hadamard scratch
  array, reconstructed ciphertext and implicit-rejection key after use.
  The deterministic encapsulation API documents that its message argument
  must be fresh secret randomness.
- UOV's scalar products and masked pivot-row additions could compile into
  secret-dependent branches on Linux ARM and x86, respectively. Runtime mask
  barriers prevent those rewrites; const table generation shares the same
  field arithmetic. The solver also reuses its scratch buffer across retries.
- UOV's key encoder appended whole words and then truncated, so writing an
  esk into an exactly sized buffer could reallocate and leave a copy of the
  key unscrubbed; it now writes only the encoded bytes. Found and fixed by
  Codex, with a test that the buffer is never reallocated.
- The benchmark tables and documentation called Pilot's interval a half-width
  and printed it as `±CI`; Pilot prints the full width. The column is now
  `CI width`.

## [0.8.0] — 2026-09-23

The manifest read 0.7.0 from 2026-06-09 to this release and that version was
never published, so everything since 0.6.2 is here. The minor bump is for the
breaking change under **Changed**: `Ed25519Signature::nonce_point` and
`::response` return owned values.

### Fixed
- **Ed25519 signing published its nonce.** The fixed-base multiplication ran
  one window per 8 bits of the scalar and indexed a 256-entry table with 8 bits
  of it, so both its loop count and its memory pattern followed the secret.
  `scripts/ct_timing` measured one key signing two messages whose reduced
  nonces differ in weight: they separated at `|t|` of 7.2, 7.9, 35 and 244 on
  four machines. Partial knowledge of many nonces recovers the private key by
  lattice reduction, which makes the nonce the worst thing a signature scheme
  can leak.

  Signing and key generation now use a fixed-base comb over a fixed-width
  field with masked table reads (`ed25519_group`, on the `fe25519` field
  X25519 already used) and fixed-width arithmetic modulo `L` (`sc25519`).
  Neither branches on a secret, indexes memory with one, or hands one to a
  variable-width big integer. `scripts/ct_codegen.sh` carries the claim as
  `ed25519-sign`, following signing four calls deep into the comb, the
  field, the scalar arithmetic and SHA-512, with every unclassified branch
  read on all three targets: message lengths, the comb table's one-time
  initialisation, and SHA-512's padding. The measured pair is at the noise
  floor on every host in runs the instrument's own artifacts do not spoil.
  On an Apple M4 Pro the same change made key generation 16.7× faster and
  signing 19.3×; verification, which reads only public data, is unchanged in
  both time and kind.
- `SPECIFICATIONS.md` claimed three things the tree does not hold. It named
  PKCS #1 v1.5 and RFC 8017 §8.2 among the RSA padding schemes, and there is
  no v1.5 anywhere in the crate; it listed DSA parameter *generation* among
  the operations its known answers cover, while the CAVP file has no PQGGen
  vectors and the tests validate given parameters instead; and it called the
  X25519/X448 million-iteration cases release-only when they are
  `#[ignore]`-gated. Each row now says what is there. Edwards ElGamal key
  generation, which the table covered and no test did, has
  `generated_pairs_are_consistent`.
- ML-KEM's implicit rejection selected the shared secret with a mask, which
  the compiler rewrote into a conditional move between two stack addresses
  followed by a load: the address read then depended on whether the ciphertext
  was well formed. It now goes through `ct::select_u8`, whose barrier keeps
  the selection arithmetic. NTRU's `ct_select` and the OAEP message-index
  selection take the same route. `scripts/ct_codegen.sh` found this once the
  claim covered ML-KEM decapsulation.
- X25519's field canonicalisation was compiled into a conditional branch on
  the value being encoded. `fe_to_bytes` subtracts `p` under a mask built from
  the borrow, which the source writes branch-free, but under rustc 1.93.1 on
  `aarch64-apple-darwin` the optimizer recognised the select and emitted
  `cmp`/`b.lt` over it — a branch on the secret the mask was there to protect.
  The select now goes through `ct::select_u64`, whose `black_box` barrier
  keeps it arithmetic; X448's identical canonicalisation takes the same route.
  `scripts/ct_codegen.sh` found this, and now fails the build if it returns.

### Changed
- `Ed25519Signature::nonce_point` and `::response` return owned values rather
  than references: a signature now holds `R` and `S` as RFC 8032 encodes them,
  with the decoded point as a cache that parsing fills. Signing builds no big
  integer at all.
- The sweep tooling takes any number of platforms. `merge_three_pilot_tables.py`
  is `merge_pilot_tables.py` and reads repeated `--input LABEL=PATH`;
  `generate_three_platform_radar.py` is `generate_platform_radar.py` and draws
  one curve per CSV column, refusing to draw more curves than it has
  distinguishable colours; `build_radar_csvs.py` writes a column per platform
  rather than exactly three. The 2026-09-17 sweep has four hosts, which the
  old interface could not express.
- Spec-fixed widths, round counts, table sizes and bounds across the ciphers,
  hashes, curve modules, HMAC, HKDF, RFC 6979, ML-KEM, ML-DSA and the prime
  policy are named for what fixes them, and the ones that follow from another
  are derived rather than written out: AES's expanded key from `Nb(Nr + 1)`,
  SHA-3's rate from its capacity, Camellia's round count from its six-round
  `FL` stages, Serpent's 33 round keys from 32 rounds plus output whitening.

### Added
- `benchmarks/benches/keystream_sizes.rs`, which prices a ChaCha20 keystream
  at the sizes and shapes a caller asks for rather than only at a megabyte in
  one call: a word, an AES block, a ChaCha block, a 480-byte record with its
  32-byte tail, whole blocks, a page and a megabyte; one call against a word
  at a time; a buffer offset by one byte; and construction alone against
  construction plus one block.
- `SPECIFICATIONS.md` gains a table naming the test behind each public-key
  operation, so a reader after the signature-verification case goes straight
  to it rather than opening the file and searching.
- `fuzz_counter_reuse`, which puts a call boundary at every offset the fuzzer
  can reach and requires the stream to continue rather than restart: chunked
  encryption equals one call, a counter advanced `m` blocks equals a stream
  started `m` blocks later, the remaining keystream falls by exactly what was
  taken, and CTR agrees with itself across a block-aligned split. 3,816,879
  inputs in five minutes, no crash.
- `ChaCha20::keystream_remaining` and `XChaCha20::keystream_remaining`, which
  were private while the keystream calls panic at that bound: a caller told
  to respect a limit could not read it.
- `fuzz_key_pair`, which crosses two freshly generated key pairs in Ed25519,
  ECDSA, X25519, ML-KEM and ML-DSA and requires each scheme to fail closed,
  and splices one ML-KEM decapsulation key's secret vector under another's
  public part — leaving the modulus check, the hash check and canonical
  packing intact — so that only FIPS 203 §7.1's pair-wise test can refuse it.
- `fuzz_explicit_curve`, which drives `CurveParams::from_explicit`, the gate
  an invalid-curve attack has to pass. Random bytes almost never give a field
  size the SEC 1 security-level step admits, so the target replaces one field
  of a named curve at a time and its seeds carry the unperturbed curves; an
  accepted curve must hold its base point on the curve, in the prime-order
  subgroup, and annihilated by the order.
- `fuzz_hpke`, which drives HPKE's four modes and three AEADs from the
  fuzzer's bytes: the round trip must return the message, a tampered tag must
  be refused without moving the sequence number, a foreign encapsulation must
  not open the message, and both sides must export the same secret. Its seeds
  carry one input per mode, since a PSK mode needs a key and an identifier
  together before a setup succeeds.
- RFC 9180 HPKE over `DHKEM(X25519, HKDF-SHA256)` with `HKDF-SHA256` and the
  AES-128-GCM, AES-256-GCM and ChaCha20Poly1305 AEADs, in all four modes:
  base, PSK, auth and auth-PSK, with context `seal`/`open`/`export`, the
  single-shot `Seal`/`Open`, and `DeriveKeyPair`. This is the crate's
  message-encryption interface; the raw schemes remain primitives. Appendix
  A.1 and A.2 are checked in full — the key schedule's intermediate values
  included — from `tests/vectors/hpke_rfc9180.txt`.
- `scripts/ct_timing` gains a negative control of the operations' own
  weight — the same message signed under the same key in both classes — since
  its 32-byte control stayed quiet while heavier rows drifted on unchanged
  code. `RESULTS.md` records four ways earlier versions of the harness
  measured themselves, and three repeats per host of every row that ever
  flagged.
- `scripts/ct_timing`, the measured counterpart to the machine-code evidence:
  the dudect interleaved input-class experiment (Reparaz, Balasch and
  Verbauwhede, ePrint 2016/1123) with its protocol fixed in the source and a
  positive control that must be flagged for a run to count. Runs on
  aarch64-apple-darwin and x86_64-unknown-linux-gnu are in its `RESULTS.md`.
- `SPECIFICATIONS.md`: for every algorithm, the specification and section it
  is written from, the source of its known answers, and the tests that refuse
  malformed input, keeping conformance, interoperability and refusal apart.
- `scripts/ct_codegen.sh`, which extracts the release assembly behind each
  constant-time claim the crate makes — the tag comparison, every `Ct` block
  cipher, the ChaCha20 keystream, the Poly1305 MAC, the X25519 and X448
  ladders, a complete key agreement, a complete AEAD open, and ML-KEM and NTRU
  decapsulation — together with the functions each one calls, and classifies
  every conditional branch as a loop the source bounds, a guard that ends in a
  panic or the allocator, or unclassified. `scripts/ct_probe` gives each claim
  a symbol of its own, the build is pinned to one codegen unit so the reading
  is the same everywhere, and `scripts/ct_budgets/<triple>.txt` records how
  many unclassified branches a reading accounted for, which `--accept`
  rewrites and CI enforces on both platforms. What those readings found is in
  the claims table at the top of the script: round counts, encoding widths,
  message lengths, loop bounds and path selectors, and nothing that tests a
  key, a scalar, a tag or a plaintext byte.
- Fast-key-erasure tests for the evidence the review asks of the
  construction: served bytes appear in no buffer it keeps, an interrupted
  fill leaves none behind, reseeding after a simulated state compromise
  leaves the captured state's predictions behind, and a second process with
  the same key produces the same stream, so the core carries no process
  identity (the reseed-on-fork policy is the caller's).
- `HashDrbg` (SP 800-90A Rev. 1 Hash_DRBG, SHA-256), `HmacDrbg` (HMAC_DRBG,
  HMAC-SHA-256) and `FastKeyErasure` (fast-key-erasure ChaCha20), moved here
  from `rng-entropy` so the cryptographic generator mechanisms have one owner;
  entropy keeps operating-system seeding, per-thread use and its adapters.
  Each Hash/HMAC `generate` is one Generate request and reports
  `DrbgError::{ReseedRequired, RequestTooLarge, InputTooShort}`; both pass all
  120 CAVP SHA-256 trials of `drbgvectors_no_reseed` and
  `drbgvectors_pr_false` (`tests/kat_hash_hmac_drbg.rs`) and reproduce
  entropy's earlier golden streams; `FastKeyErasure` matches OpenSSL's
  ChaCha20 over its first two refills.
- `ChaCha20::keystream` writes keystream without reading the buffer, and
  `apply_keystream`/`keystream` compute whole blocks straight into the
  caller's buffer instead of through the internal 64-byte block, matching the
  one-block path at every length up to 700 bytes and every split. Against the
  previous release, paired and interleaved on one core: 1.07× (64 KiB) to
  1.26× (8-byte requests) on an AMD EPYC 7452, 1.19× to 1.39× on a Cortex-A76
  (Raspberry Pi 5). Computing four blocks side by side, one array lane per
  block, was measured and not adopted: 0.81× and 0.92× on those hosts.
- `tests/wipe_behaviour.rs` observes that dropping a `ChaCha20` zeroes its
  key-bearing state and buffered keystream block, a contract entropy's
  fast-key-erasure generator relies on; `ChaCha20` is `#[repr(C)]` so those
  128 bytes have a fixed place.
- `fuzz/regressions/`, minimized inputs for `fuzz_elgamal` and
  `fuzz_ec_elgamal`, and `fuzz/campaigns/2026-09-16.txt`, the record of a
  four-hour campaign over all 45 targets (build, hosts, executions and
  coverage per target).
- `Cargo.lock` is tracked, so a test report names the resolved dependency
  graph it was built from.
- `step_p_ees443ep1_refusal_rate_under_independent_seeds`, a release-only
  test that measures the `ees443ep1` refusal rate under ten key, coin and
  message seeds other than the fixed one, ten million encryptions pooled.
- NIST ACVP known answers from the official `usnistgov/ACVP-Server`
  repository, with provenance headers: ML-KEM keyGen, encapsulation,
  decapsulation (valid and modified ciphertext) and the key checks for all
  three parameter sets (`tests/vectors/ml_kem_acvp_fips203.txt`); ML-DSA
  keyGen, deterministic and hedged sigGen, and sigVer with NIST's verdict for
  all three parameter sets (`tests/vectors/ml_dsa_fips204_subset.txt`,
  replacing an undocumented two-vector subset).
- Tests that are experiments rather than self-comparisons: HMAC `verify`
  refusals (every flipped tag bit, every prefix, wrong key or message); SHA-3
  and SHAKE at the padding edge and every Merkle–Damgård hash at its padding
  boundaries against OpenSSL; Keccak round constants, ρ and π derived from
  FIPS 202's algorithms and SHA-224's IV from its definition; all six RFC 4503
  Rabbit vectors and the later blocks of the eSTREAM Salsa20 vector; the
  chunked-fill continuation of SNOW 3G and ZUC; every `new_wiping`
  constructor; ML-DSA-87 on a 256 KiB stack; NTRU key generation under a
  source that samples a zero polynomial.
- `Zuc128::new_wiping`, so both ZUC paths have the key-erasure constructor.
- `CurveParams::from_explicit` and `ExplicitField`, the constructor for curve
  parameters received from outside the process, and
  `CurveParams::validate_domain_parameters`, the SEC 1 v2.0 domain-parameter
  validation primitive it applies; `primes::MAX_NONCE_DRAWS`, the draw bound
  of randomized DSA and ECDSA signing.
- `TripleDesCt`, Triple-DES over the constant-time DES core. `TripleDes` and
  `TripleDesCt` report their keying option through `mode()` (`TDesMode` gains
  `SingleKey`), and both reject repeated key components
  (`DesKeyError::RepeatedKeyComponent`), as SP 800-67 requires.
- Standard signature encodings: `EcdsaSignature::{to_der, from_der}`
  (X9.62 / RFC 3279 §2.2.3 `ECDSA-Sig-Value`) and `DsaSignature::{to_der, from_der}`
  (RFC 3279 `Dss-Sig-Value`).
- FIPS 186-4 domain parameters: `FfcParameterSize`, `FfcHash`, `FfcSeed`,
  `DsaParams`, `Dsa::generate_params`, `DhParams::{new, with_seed, seed}` and
  the parameter accessors, third-party validation per Appendix A.1.1.3 and
  A.2.4, and separately named generators for toy sizes no standard covers.
- SEC 1 ECIES setup types: `EciesSetup` (with `EciesSetup::RECOMMENDED`),
  `EciesKdf`, `EciesHash`, `EciesEncryption`, `EciesMac`, `EciesDhPrimitive`,
  `EciesPointFormat`, and `EciesError`.
- `MlDsa::sign_deterministic`, the FIPS 204 deterministic variant.
- Public-point validation: `CurveParams::{is_valid_public_point, same_curve}`
  and `TwistedEdwardsCurve::{is_valid_public_point, is_in_prime_subgroup}`.
- OCB tag lengths per RFC 7253 §3.1: `Ocb<C, const TAG_LEN: usize = 16>` with
  16-, 12-, and 8-byte tags (other lengths fail to compile), and
  `Ocb::tag_len`; the RFC's 96-bit sample and iterative outputs for all nine
  AES-OCB variants are pinned.
- `Ecdh::from_secret_scalar`, mirroring `Ecdsa::from_secret_scalar`.
- Known answers from published standards in `tests/kat_*.rs`: RFC 6979
  Appendix A.2 (DSA and all fifteen curves), RFC 5903, RFC 7748 §6, the GCM
  specification's test cases 3–18, RFC 7253, the XChaCha20 draft, FIPS 180 and
  FIPS 202 examples, RFC 1321, the RIPEMD-160 paper, RFC 4231, the NIST CMAC
  examples, CAVP CTR_DRBG, RFC 8439 Appendix A, and RFC 8452 Appendix C.
- Oracle-generated known answers for every ML-KEM and ML-DSA parameter set
  (`tests/vectors/ml_{kem,dsa}_ref_kat.txt`, regenerated by
  `scripts/gen_pq_ref_vectors.sh`), NTRUEncrypt interoperability vectors
  (`tests/vectors/ntru_ees_sves3_reference.txt`, `scripts/ees_ref_vectors/`),
  NIST CAVP FIPS 186-4 domain-parameter records, SEC 1 GEC 2 vectors, CAVP
  ANS X9.63 KDF and ECC CDH vectors, RFC 8452 Appendix C.2, SP 800-67
  Appendix B, and IEEE P1619/D16 Annex B. OpenSSL interoperability tests cover
  P-256 ECDSA both ways and RSA keys from `openssl genrsa`.
- `kat/README.md` records that the NTRU KAT files are unmodified copies from
  NIST's round-3 package, with their SHA-256 digests. The specifications the
  code follows are kept in `pubs/`.
- `src/bin/cipher_encrypt`, the driver `scripts/cipher_randomness.R` needs;
  `R-REPORT.md` and `scripts/cipher_plots/` are regenerated.
- Standard key encodings beside the crate's own formats, which stay the
  default. Public keys gain `to_spki_der`, `to_spki_pem` and their decoders
  (RFC 5280 SubjectPublicKeyInfo); private keys gain `to_pkcs8_der`,
  `to_pkcs8_pem` and their decoders (RFC 5958); EC private keys also gain
  `to_sec1_der` and `to_sec1_pem` (RFC 5915); and `DsaParams` and `DhParams`
  gain `to_der` and `from_der`. EC keys follow RFC 5480 with named curves
  only; DSA and DH follow RFC 3279; X25519, X448 and Ed25519 follow RFC 8410;
  ML-KEM follows RFC 9935 and ML-DSA RFC 9881. No standard defines a DH
  private key in PKCS #8, so the crate follows OpenSSL's convention and says
  so. Every family is cross-checked against OpenSSL 3.
- BER receivers where the RFCs require them: `from_pkcs8_ber` on private
  keys (RFC 5958 §2, "receivers MUST support BER") and `from_sec1_ber` on EC
  private keys (RFC 5915 §4). The `PRIVATE KEY` and `PUBLIC KEY` PEM decoders
  accept BER contents too (RFC 7468 §10 and §13). Every `_der` method stays
  strict DER, and contents an algorithm's RFC requires in DER stay DER inside
  a BER container.
- Policy tests: wiping is always on and never feature-gated, and no source
  file outside the audited sites contains unsafe code. CI lints the
  `ct_profile` feature.
- `pilot_cipher 3desct` and `scripts/bench_ees_only.sh <set>`.
- **P-224 compressed-point decoding** through `rump::modular::mod_sqrt`.
- `RsaPrivateKey::decrypt_raw_blinded`, the raw private operation with base
  blinding.
- `Hmac::finalize_into`.
- `arm-sha3` cargo feature for the aarch64 FEAT_SHA3 Keccak path, now opt-in.
- `#![deny(unsafe_code)]` at the crate root; the only exceptions are the
  audited volatile-write helper and the opt-in `arm-sha3` path.
- **Every Rust code block in `MANUAL.md` and `README.md` is a doctest**
  (`#[cfg(doctest)]` includes at the crate root): 32 from the manual and 20
  from the README, which with the five source doctests makes the 57 that
  `cargo test --doc` compiles; all but the manual's file-encryption example
  (`rust,no_run`, it reads a file that need not exist) also run.
- `CtrDrbg::instantiate(entropy_input, personalization_string)` and
  `reseed_with_additional_input(entropy_input, additional_input)`, the
  SP 800-90A §10.2.1.3.1 and §10.2.1.4.1 no-df forms (zero-pad and XOR into
  the entropy input, at most `seedlen` bytes); the CAVP harness calls them
  with the vector fields as NIST names them.
- Fuzz targets for what had none: `fuzz_pkix_parse` (every PKCS #8,
  SubjectPublicKeyInfo, SEC 1, RFC 3279 parameter and signature parser in
  DER, BER and PEM, with the encoding required to be idempotent when a parse
  succeeds), `fuzz_aead_decrypt` (GCM on both GHASH back ends, AES-GCM-SIV,
  CCM, OCB, SIV, EAX and ChaCha20-Poly1305: honest ciphertexts open, one
  flipped bit in ciphertext, tag, AAD or nonce is refused, a payload under a
  payload tag is refused), `fuzz_mac` (HMAC, CMAC, GMAC on both back ends,
  Poly1305), `fuzz_ntru` (all nine NTRUEncrypt sets and the four round-3
  KEMs, with flipped ciphertexts refused or implicitly rejected),
  `fuzz_x25519` (X25519 and X448 clamping, symmetry and the all-zero refusal)
  and `fuzz_edwards_dh`.
- `fuzz/seeds/` seeds for the targets whose inputs mutation does not find
  (key blobs, DER containers), written by `cargo run --manifest-path
  fuzz/Cargo.toml --bin seed_corpus` from fixed-seed keys.
- `scripts/cipher_randomness.R --calibrate N` runs the battery on `N`
  streams of OS randomness across forked workers and appends one row per
  stream to `scripts/null_calibration/pvalues.csv` (kept gzipped in the
  repository, 400,000 streams from dennard and twilight); the report's
  calibration section gives each test's rejection rate at α and at α/m with
  a Clopper-Pearson interval, the Kolmogorov-Smirnov uniformity of its
  p-values, the battery's own false-failure rate (1.05 × 10⁻³ against the
  bound 10⁻³), and the Spearman correlations between tests.

### Changed
- `FastKeyErasure::fill` writes whole refills straight into the caller's
  buffer: the next key and the served bytes are consecutive parts of one
  ChaCha20 keystream, so bytes bound for the caller never enter the
  generator and need no erasing. Only a partial refill is buffered, and its
  bytes are still erased as they are served. Bulk fills run at 860 MiB/s
  against 453 MiB/s word at a time on an Apple M4 Pro; the stream is
  unchanged however a caller splits its requests.
- Hash_DRBG's additions modulo 2^440 are a carry loop over the fixed 55
  bytes instead of big integers: 30.6 ns against 122.5 ns per §10.1.1.4
  update on an Apple M4 Pro (fastest of 101 samples of 10,000 additions),
  with no allocation. The big-integer statement remains in the tests as the
  oracle the loop is checked against, on boundary cases and pseudorandom
  inputs of every addend width the mechanism uses.
- ChaCha20's block, key and nonce sizes, CAST-128's key-length bounds and the
  public-key benchmark's OAEP modulus floor are named constants deriving
  their values from RFC 8439 §2.3, RFC 2144 §2.5 and RFC 8017 §7.1.1.
- **NTRUEncrypt dense sets: precomputation counts are derived.** `minCallsR`
  and `minCallsMask` change no output, only how often a draw needs a further
  hash call. For the eight dense sets they are now the least block counts
  that keep that probability below 2⁻⁴⁰, computed exactly from MGF-TP-1's
  binomial tail and IGF-2's distinct-index chain (6/32, 6/36, 7/13, 6/23,
  9/10, 9/19, 9/17, 12/12 for mask/r), replacing values that came from a
  reference release; `ees449ep1`'s old count left a 2⁻¹⁴·⁷ chance.
  `ees443ep1` keeps EESS #1 v3.1 Table 5's (5, 8). The module documents each
  dense-set field's source and checking experiment in a table, and tests
  recompute the rule and show ciphertexts independent of the counts.
- The AEAD and MAC modes name their sizes and bounds: block, tag and key
  lengths, CMAC's reduction polynomials, GCM's counter field and short IV,
  CCM's nonce and tag ranges, key wrap's minimum lengths, OCB's offset table
  and nonce bound, and the padding rules of GCM-SIV and ChaCha20-Poly1305,
  each citing the section that fixes it.
- Constants in the new generators and the NTRU code are named with their
  sources: SP 800-90A's domain-separation and initial-state bytes, the fixed
  fast-key-erasure nonce, 3⁵ = 243 trits per octet, and test thresholds with
  their derivations.
- **Finite-field groups have a size policy**: `q ≥ 2^15`
  (`primes::MIN_SUBGROUP_ORDER_BITS`), `p ≤ 16 384` bits
  (`primes::MAX_MODULUS_BITS`) and `q ≤ 512` bits
  (`primes::MAX_SUBGROUP_ORDER_BITS`), checked before any primality test on
  every DSA, DH and ElGamal constructor and parser, so a parameter blob cannot
  buy seconds of hardened primality testing and no one-element keyspace
  passes. `DsaPrivateKey::sign_digest` (RFC 6979) is bounded by
  `MAX_NONCE_DRAWS` like the randomized signer. `ElGamalPrivateKey::decrypt_raw`
  and `decrypt` return `Option` and refuse a ciphertext with `γ` or `δ` out of
  range or `γ` outside the order-`q` subgroup; `m = 0` is refused at
  encryption. DH keys cache a Montgomery context; `DsaParams` and `DhParams`
  come from one macro. New: `Dsa::with_secret_exponent`,
  `DsaPublicKey::from_public_component`, `Dh::from_secret_exponent`,
  `Dh::with_secret_exponent`, `DhPublicKey::from_public_component`, and the
  NIST CAVP DSA KeyPair/SigGen/SigVer and KAS FFC ephemeral suites
  (`tests/kat_fips186_dsa.rs`, `tests/kat_kas_ffc.rs`) with fixed answers for
  signing, verification verdicts and the DH shared secret.
- **Breaking — Serpent byte order.** `Serpent128/192/256` take keys and
  blocks in the little-endian word order of the Serpent paper (§2), the
  order the NESSIE test vectors and deployed Serpent libraries use:
  `Serpent128::new(&[0x80, 0, …, 0]).encrypt_block(&[0; 16])` is
  `264E5481EFF42A4606ABDA06C0BFDA3D`. Earlier versions reversed the 16 key
  and block bytes around that core and documented the opposite; their
  ciphertexts decrypt with the new API only after reversing key, plaintext
  and ciphertext bytes. The tests pin the submission's `ecb_vk.txt` and
  `ecb_vt.txt` entries (I = 1 and 121, all key sizes) and the standard-order
  vector directly. `Serpent*Ct` remain as aliases of the fast types, whose
  bitsliced round function is constant-time by construction; the duplicate
  benchmark rows are gone.
- **Simon's `z` sequences are derived at compile time** from the paper's
  §3.2 recurrences and checked bit for bit against every sequence it prints;
  PRESENT is compared on random keys against a bit-level transcription of the
  paper; SEED's schedule against a transcription of RFC 4269 §2.3 and all of
  Appendix B.1; Twofish against `ECB_TBL.TXT` I = 1–5 per key size and the
  chained `ECB_E_M.TXT`; CAST-128 against RFC 2144 B.2's full maintenance
  test (ignored, 0.4 s in release); Magma against RFC 8891 Appendix A's
  intermediate values; the Kuznyechik fused-table posture is stated
  (six index bits per lookup, 128 KiB working set). Every block cipher
  expands its key schedule into the new instance, and CAST-128's wiping
  constructor wipes before refusing a bad key length.
- **`AesGcmSiv<C>` is generic over the AES implementation** (sealed
  `GcmSivBlockCipher`), with `Aes128GcmSivCt` and `Aes256GcmSivCt` beside the
  T-table aliases; all RFC 8452 Appendix C records pass on both. SIV enforces
  RFC 5297's limits (`siv::MAX_PLAINTEXT_BYTES`, 2^39 − 128 bits under 32-bit
  counter addition, §2.5; `siv::MAX_AD_COMPONENTS`, 126, §7) and XTS refuses
  data units above `XTS_MAX_DATA_UNIT_BLOCKS` (2^20, SP 800-38E §4); decrypt
  paths return `false` rather than panic, and GCM decrypt returns `false` for
  over-long ciphertext, AAD or IV. `GcmVt` and `GmacVt` say on the type that
  their GHASH is variable-time in both operands; `Gcm`, `Gmac` and `Cmac`
  document that only a full-length tag verifies; the GHASH multiply and
  Poly1305 finish masks pass through `black_box`. New known answers: SP
  800-38C Appendix C.1–C.4 and RFC 3610 packet vectors 1–24
  (`tests/kat_ccm.rs`), SP 800-38A's AES-192 and CFB8 AES-192/256 cases, and
  tampering refusals for GCM, GCM-SIV and ChaCha20-Poly1305 on every vector;
  `tests/wipe_modes.rs` observes every mode's Drop wipe. The GCM test cases
  3–18 are checked digit by digit against the McGrew–Viega 2005 specification
  now kept in `pubs/`.
- **`CurveParams::from_explicit` checks admissibility before arithmetic**:
  field size at a SEC 1 security level, coefficient sizes, the reduction
  polynomial's degree and `n ≤ 2·bits(q) + 2` bits are checked before any
  context or irreducibility test (a 16 KB polynomial or a 1 MiB modulus
  previously cost 40–68 s of CPU). Binary compressed points with `x = 0`
  decode to `(0, √b)` per SEC 1 §2.3.4 step 2.4.2; a prime-field compressed
  2-torsion point under tag `03` is refused (step 2.4.1 gives no field
  element); `encode_point` and `encode_point_compressed` reduce their
  coordinates instead of panicking on a non-canonical point; the differential
  scalar-multiplication test has an independent affine reference on prime
  curves; the embedding-degree helper is named for what it computes.
- **`zeroize_slice` is bounded by the sealed `Zeroable` trait** (primitive
  integers, `bool`, arrays of them) and writes zeros, not `Default`. Policy
  tests say what they check: the manifest gate parses the rump dependency
  table, the constant-time gate is a spelling gate beside an ignored
  release-only timing experiment (equal-length compares differing at byte 0
  and at byte 4095 run within 0.2% of each other), and the root-export gate
  no longer claims `vt` is a gate. The unsafe-code gate scans `tests/`,
  `fuzz/` and `benchmarks/` too and recognises `expect(unsafe_code)`,
  `unsafe trait` and `unsafe extern`; the audited sites are the volatile
  writer, the NEON Keccak path, the gate itself and the drop-observation
  tests.
- **OpenSSL cross-check helpers distinguish a missing algorithm from a broken
  invocation**: usage errors, unknown options and invalid commands panic;
  only an algorithm the installed tool lacks skips. `CRYPTOGRAPHY_OPENSSL_REQUIRED=1`
  turns every skip into a failure (except `enc`'s refusal of XTS, which no
  installation changes), and CI sets it. LibreSSL-only hosts need OpenSSL 3
  for the affected cross-checks.
- **CI** checks out rump's `main`, prints each run's build identity (this commit, rump's commit, the toolchain, the `Cargo.lock` digest and the OpenSSL found), installs OpenSSL 3, runs the
  `ct_profile` suite and the full suite plus clippy under `arm-sha3`, checks
  the fuzz, benchmark and fast crates, asserts entropy's manifest points at
  this checkout, and runs the release-only ignored tests weekly and on
  dispatch.
- **PKIX receivers**: `OneAsymmetricKey` requires version 2 exactly when a
  public key is present (RFC 5958 §2); the BER receivers accept primitive
  values under unassigned universal tags as the DER decoders do, so every
  DER the strict decoders accept converts to itself; `read_explicit` requires
  exactly one DER value; integer-sequence blobs decode at most their
  schema's field count (16 by default), BER constructed values and string
  segments at most 4096 per value, PEM encapsulated text at most 1 MiB;
  `WipedBytes` asserts against the size it was asked for.
- **Twisted Edwards point encodings are `⌈(bits(p)+1)/8⌉` octets**, the
  RFC 8032 `b`-bit form: 32 for Ed25519 (unchanged) and 57 for Ed448, whose
  sign bit is bit 455. Explicit Edwards parameters in EdDsa, Edwards-DH and
  Edwards-ElGamal blobs, PEM and XML go through
  `TwistedEdwardsCurve::from_explicit` (Ed25519 by comparison, otherwise `p`
  and `n` prime by the hardened test with `p` capped at 1024 bits, `a` a
  square and `d` a non-square, `G` on the curve, the Hasse cofactor even and
  at most 8, no small embedding degree, `[n]G` neutral). EdDsa verification
  requires `R` canonical and non-neutral and lets the equation fix its order.
  X25519 and X448 public keys store the canonical `u`; `X25519PrivateKey`
  compares in constant time; the X25519 ladder and key generation wipe every
  intermediate as X448 does; the Ed25519 verification table is built on first
  use; `TwistedEdwardsCurve::new` refuses `p ≤ 1` and `n ≤ 1`; `decrypt_int`
  on both ElGamal variants refuses bounds above `2^40`.
- **RSA key generation follows FIPS 186-4 B.3.3 under B.3.1**: `p, q ≥
  √2·2^(nlen/2−1)`, `|p − q| > 2^(nlen/2−100)`, `d > 2^(nlen/2)`, `e` odd in
  `(2^16, 2^256)` and coprime to `p − 1` and `q − 1`, `nlen` even; the modulus
  is exactly `nlen` bits, and `Rsa::generate` fixes `e = 65537` before drawing
  the primes.
- **`RsaPss::verify` takes the salt length** (RFC 8017 §9.1.2 step 10's
  `sLen`) and `RsaPss::sign_rng` takes it too; a signature made with another
  salt length does not verify. `PaillierPrivateKey::decrypt_raw` and `decrypt`
  return `Option` and refuse `c ≥ n²`. Rabin's redundancy tag is 128 bits
  (former ciphertexts do not decrypt) and `Rabin::generate` requires at least
  `Rabin::MIN_GENERATED_BITS` (140). Private-key parsers cap `n`, `p` and `q`
  at 16 384 bits before the hardened primality test; `Rsa::from_primes` tests
  each prime once; MGF1 refuses a mask longer than RFC 8017 B.2.1 allows.
- **ECDSA signing emits the FIPS 186-5 §6.4.1 value of `s`.** The low-`s`
  form moved to `EcdsaSignature::to_low_s`, and the RFC 6979 known-answer
  test pins every `s` exactly. Signing and verification refuse an empty
  digest, and `verify` documents the `z ≡ 0` structure the equation has; the
  RFC 6979 signing loop is bounded by `MAX_NONCE_DRAWS` like the randomized
  one. `CurveParams::scalar_invert` is what signing and verification use.
- **One `ec_io` layer encodes and decodes the crate-defined EC key formats**
  for ECDSA, ECDH, EC-ElGamal and ECIES: the blob's field-type octet must be
  `00` or `01`, every path validates through `CurveParams::from_explicit`,
  `is_valid_public_point` and `public_point_for_scalar`, and every temporary
  holding `d` is wiped. `EcElGamal::encrypt_point` and
  `encrypt_point_with_nonce` return `Option` and refuse a plaintext outside
  the subgroup of order `n`; the Koblitz embedding retries until its point
  lies in that subgroup. The EC-ElGamal ciphertext blob, PEM and XML carry a
  form octet per point (`0` for the identity, `4` for a finite point) and
  round-trip `C₂ = ∞`; the former four-field encoding no longer parses.
- **`CtrDrbgAes256` is now `CtrDrbg<Aes256>`**, with `CtrDrbgAes256Ct =
  CtrDrbg<Aes256Ct>` beside it and the sealed `CtrDrbgCipher` trait naming
  the two approved instantiations; the DRBG keys an encrypt-only schedule
  once per update instead of three full schedules per request, and
  `generate` takes additional input as `Option<&[u8]>` of up to 48 bytes,
  zero-padded per SP 800-90A §10.2.1.5.1 (an existing `Some(&[u8; 48])` still
  compiles). Both aliases pass every DRBGVS group.
- **Withdrawn and bypass constructors leave the public API**:
  `Des::new_unchecked`, `DesCt::new_unchecked`, `TripleDes::new_single_key`,
  `new_single_key_unchecked`, `new_single_key_wiping` and their `TripleDesCt`
  twins are crate-private test helpers (FIPS 46-3 withdrawn 2005; SP 800-67
  Rev. 2 withdrew keying option 3). AES and Camellia expand their key
  schedules directly into the new instance.
- **Infallible functions no longer return `Option`**: `MlKem::keygen_from_seed`,
  `MlKem::encaps_with_randomness`, `MlKem::encaps`, `MlDsa::keygen` and
  `MlDsa::keygen_from_seed` return their pair directly. `MlKem::keygen` keeps
  `Option` for the pair-wise test; `MlKem::decaps` for a parameter-set
  mismatch.
- **`MlDsa::verify_with_context` returns `Option<bool>`**: `None` is FIPS 204
  Algorithm 3's error indication for a context longer than 255 bytes, which a
  `bool` could not tell from an invalid signature.
- **`Digest::finalize_reset` resets to a fresh hasher** after scrubbing the
  consumed state, for every hash; `finalize_into` and `finalize_reset`
  document their length panics, and `Xof::update` documents the panic on
  absorbing after a squeeze.
- **`MlKem::keygen` runs the pair-wise consistency test** FIPS 140-3 IG
  10.3.A asks of a new key pair, in the form of FIPS 203 §7.1 step 4, on the
  public key it returns (encapsulating under that key's own cached matrix)
  and the private key, before returning them; the random source now supplies
  96 bytes per call. `keygen_from_seed` takes no random source and runs no
  test.
- ML-KEM's cached matrix Â and ML-DSA's polynomial vectors and matrix are
  sized to the parameter set and live on the heap; an ML-DSA public key is
  pointer-sized instead of 64 KiB by value, and ML-DSA-87 signs and verifies
  on a 256 KiB thread stack.
- NTRU round-3 key generation applies the zero-polynomial rule that
  encapsulation follows: it redraws its sampling bits once when `f` (or `g`
  for HRSS) samples to zero and panics on a second refusal. Release builds
  replay all 100 entries of each NIST KAT file by default; debug builds sample
  eight; the ignored `nist_kat_full` replays all 100 in any build.
- `Snow3g`, `Zuc128` and their `next_word` discard path, `Salsa20`'s
  wiping constructor and the SNOW 3G / ZUC initialisation are documented and
  structured as the standards describe: the table-driven types carry a
  variable-time warning, `next_word` wipes the partial word it discards,
  `Salsa20::with_key_bytes_wiping` wipes its buffers before refusing a bad
  key length, and the Document 3 traces start from the production key loading.
- **Randomized DSA and ECDSA signing draw at most 64 nonces.**
  `sign_digest_with_rng` returns `None` after `MAX_NONCE_DRAWS` consecutive
  draws with `r = 0` or `s = 0`, the mark of a random source stuck on one
  `k`; a working source signs on the first draw.
- **NTRUEncrypt key generation and encryption bound their retries.** Eight
  non-invertible candidates for `F` or `g` in a row, 64 attempts in a row
  refused by the `dm0` weight check, or 256 rejected index draws in a row are
  reported as a broken random source by a panic, as the NTRU round-3 KEMs
  already report a refused coin draw.
- **Clean-room rewrites of code copied from other implementations.** A
  provenance audit found that ML-KEM's arithmetic core and ML-DSA came from the
  pq-crystals reference code, the NTRU round-3 KEMs from the round-3 reference
  C, NTRUEncrypt's encodings and drivers from libntru, Poly1305 from
  poly1305-donna, the GHASH multiply from BearSSL, SNOW 3G and ZUC arithmetic
  from the C listings in their specifications, and X25519's inversion naming
  from libsodium. Each is rewritten from its specification (FIPS 203, FIPS 204,
  the NTRU round-3 specification, EESS #1 v3.1, RFC 8439, SP 800-38D, the
  ETSI/SAGE specifications, RFC 7748) without consulting any implementation,
  and each reproduces the same published or oracle-generated known answers.
  Measured costs: ML-KEM-768 1.38–1.73× slower, ML-DSA-65 signing 1.30×
  slower, NTRU round-3 key generation about 2× slower, GCM tag computation at
  0.31× throughput. `AUDIT.md` records the findings.
- MD5, SHA-1, and SHA-2 compression functions are written in RFC 1321 §3.4
  and FIPS 180-4 §6 notation instead of following secondary pseudocode, with
  tests that recompute MD5's T table from sines and the SHA-2 constants and
  initial values from prime roots. MD5 is about 2.3× faster.
- **NTRUEncrypt follows EESS #1 v3.1** (the public text of IEEE 1363.1) and
  interoperates in both directions with the standard authors' reference
  implementation: 4-octet hash counters, hashed IGF seed, most-significant-bit
  first packing, the specified trit and index orders, `g` with dg + 1 ones, and
  corrected ees401ep1 and ees443ep1 parameters. Key blobs follow the reference
  layout, `PUBLIC_KEY_BYTES` and `PRIVATE_KEY_BYTES` are full wire lengths, and
  private-key import runs the standard's key-pair validation. **Breaking:** keys
  and ciphertexts from earlier versions do not interoperate.
- **ECIES implements SEC 1 v2.0 §5.1** with an explicit setup: ANSI-X9.63-KDF,
  the §3.8 encryption schemes, the §3.7 MACs, standard or cofactor
  Diffie–Hellman, and SharedInfo₁/₂. **Breaking:** `encrypt` and `decrypt` take
  the setup and SharedInfo, and the old AES-256-GCM ciphertext format is gone.
- **Domain parameters follow FIPS 186-4.** **Breaking:**
  `Dsa::generate(rng, bits)` becomes `Dsa::generate(&DsaParams, rng)`, and
  `Dh::generate_params` and `ElGamal::generate` take a size and a hash instead
  of a bit count. `DhPrivateKey::agree_element` refuses results 1 and p − 1.
- **One parse-time validation policy.** Private keys are fully validated with
  the hash-hardened primality test and recomputed relations. Public keys are
  validated structurally, with subgroup membership where a prime-order subgroup
  exists; domain parameters a key pair will be generated over take the
  hardened test.
- **Breaking:** `DhParams` fields are private; `DhPublicKey::params()` returns
  `Option<DhParams>`; `EcElGamalPrivateKey::{decrypt_point, decrypt}` return
  `Option`; `key_schedule` and `KeySchedule` are reachable only as
  `cryptography::des::…`, and `DesKeyError` is exported at the root.
- **RSA keys follow RFC 8017 §3.1–3.2.** Constructors reject `e < 3` or
  `e ≥ n`, the default exponent search stays below `n`, and parsers require
  `n` and `e` odd, `3 ≤ e < n`, and `d < n`.
- **Memory wiping is always on.** This crate scrubs its own secrets in every
  build, including temporaries in modes, ciphers, hashes, and key
  serialization, and it enables rump's `BigUint` limb wiping, which rump keeps
  opt-in because it is general-purpose. The owner decided this on 2026-09-11.
- **ChaCha20 enforces RFC 8439's counter limit**: exhausting the 32-bit block
  counter panics, ChaCha20-Poly1305 encryption asserts the 2^38 − 64 byte
  limit, and decryption returns `false` beyond it.
- DSA and ECDSA share one RFC 6979 generator, which retries on `r = 0` or
  `s = 0`; one strict X.690 DER reader and writer serves every format; CMAC
  subkeys are derived once and shared by EAX and SIV (`Eax::new` and
  `Siv::new` now require `C: BlockCipher`).
- **Breaking:** `decrypt_int` in EC-ElGamal and Edwards ElGamal takes an
  exclusive `bound` (was `max_m` and an inclusive `max_message`), and
  `Ocb::new(cipher)` needs the tag length spelled out where inference cannot
  fix it (`Ocb::<_, 16>::new`).
- OpenSSL cross-checks distinguish a missing tool, an algorithm the installed
  tool rejects (reported and skipped), and a mismatch (a failure). OpenSSL 3
  gets the legacy provider for DES, CAST5, and SEED.
- Public-key modules take modular arithmetic, encoding, narrowing, hex parsing,
  shifts, and the twisted-Edwards square root from rump instead of hand-rolled
  helpers.
- **Multiprecision layer extracted to the sibling
  [rump](https://github.com/darrelllong/rump) crate** (package `rust-mp`, lib
  `rump`), which is now the only dependency; `quick-xml` is gone. **Breaking:**
  the `public_key::bigint` shim and the `public_key::primes` re-exports of rump
  are removed; the bigint types remain available through `vt::`. GF(2^m)
  arithmetic is rump's `Gf2m` context, which the binary curves thread as one
  field context, and the random samplers are rump's, reached through the
  `Csprng` bridge in `primes`. RSA-2048 decryption, signing, and key generation
  are about 17% faster through rump's fixed-window exponentiation.
- Prime-curve and twisted-Edwards scalar multiplication stay in the Montgomery
  domain across the whole ladder: `ecdsa_sign` 1.47 → 0.72 ms and `ecdh_agree`
  1.38 → 0.69 ms on Apple M1.
- The hand-written key serialization methods are generated by
  `impl_xml_serialization!` and `impl_blob_pem_serialization!`.
- HKDF-expand streams rounds through one keyed HMAC state, and CMAC's
  unsupported-block-size panic moved from `compute` to `new`.
- AEAD modes document nonce-reuse consequences, asserting mode methods document
  `# Panics`, and `CtrDrbgAes256` documents fork safety.
- Clippy is clean with `-D warnings` under the default and `ct_profile`
  feature sets.
- The `vt` documentation names the modules that document their own
  constant-time scope instead of implying only X25519 and X448 avoid
  secret-dependent timing.
- `POSTQUANTUM.md` math notation uses KaTeX-rendered LaTeX.
- RSA's standard encodings run on the same shared PKIX layer. Their PEM
  decoders follow RFC 7468's grammar and reject non-canonical base64, PKCS #8
  decoding accepts RFC 5958 version 2 keys, and intermediate DER is wiped.
- ML-KEM and ML-DSA private keys keep their seed when generated from or
  imported with one, `MlKem::keygen` wipes its seed, and `MlKemPrivateKey`
  equality is constant-time.
- Ed25519 decodes public keys and signature R values exactly as RFC 8032
  §5.1.3 specifies and verifies with §5.1.7's cofactored equation, as the owner
  decided on 2026-09-11. Small-order and mixed-order keys the crate used to
  refuse are accepted; they bind no secret, so a caller that needs a key tied to
  one should check `is_valid_public_point`.
- ML-KEM private-key importers that take a decapsulation key without its seed
  (`from_wire_bytes`, `from_key_blob`, and the PKCS #8 `expandedKey` form)
  run FIPS 203 §7.1's pair-wise consistency test, which needs fresh random
  bytes, so all four importers now take a random source. RFC 9935's
  inconsistent example C.4.1 #2 is rejected.
- OpenSSL cross-check tests prefer OpenSSL 3 over LibreSSL when both are
  installed, and `CRYPTOGRAPHY_OPENSSL` overrides the choice.
- Every PEM decoder, including the crate's own formats, follows RFC 7468 §2:
  text before the boundary is ignored, CRLF, CR and LF all end lines,
  whitespace between the boundaries is ignored, and the base64 must be
  canonical, so non-canonical base64 the crate used to accept is now refused.
- Point negation on Weierstrass and Edwards curves and in Rabin uses rump's
  `BigUint::mod_neg`, and Edwards point encoding and decoding use rump's
  little-endian conversions instead of reversing big-endian copies. These and
  the C.3.3 Lucas test need rump's additions of 2026-09-11.
- Test code decodes hex and reads vector files through one shared set of
  helpers in `src/test_utils/vectors.rs`, which the integration tests compile
  too. 84 hand-rolled copies are gone, and malformed hex now fails the test
  instead of being silently truncated or padded.
- **The randomness battery is seven distinct tests, not twenty**: byte
  frequency χ² (256 cells), KS against Uniform(0,1), Knuth's serial test on
  pairs, gap test, permutation test on 4-tuples, Bartlett's cumulative
  periodogram and the Wald-Wolfowitz runs test on the whole bit stream, all
  on one chunk width (the 16- and 32-byte chunks were decimations of the
  8-byte one). A cipher fails when any p-value falls below α/m (Bonferroni,
  α = 0.001); entropy, moments and Fisher's g are reported, not counted,
  since the plug-in entropy deficit is the byte χ² statistic over 2L ln 2.
  The gap test pools its tail at an expected count of 50 (measured on
  60,000 null streams: 5 gave a rejection rate of 1.42 × 10⁻³ at α = 10⁻³,
  50 gave 9.2 × 10⁻⁴). The script needs only base R, runs the spectral
  test on the largest 5-smooth prefix so the FFT is O(n log n), and takes
  half a second per stream instead of forty.
- Fuzz targets with structured inputs (`fuzz_dsa`, `fuzz_dh`, `fuzz_ecies`)
  take a length-prefixed key blob instead of splitting the input in half;
  `fuzz_ecdsa` and `fuzz_ecdh` cover all sixteen named curves; `fuzz_hash`
  covers all thirteen digests and both SHAKEs; `fuzz_rabin` uses a generated
  512-bit key; `fuzz_ml_kem` and `fuzz_ml_dsa` flip the bit the fuzzer
  chooses in ciphertexts, signatures and public keys; `fuzz_des` compares
  the T-table and constant-time DES and TDEA through the checked
  constructors; `fuzz_dsa` and `fuzz_ecdsa` reduce the digest as FIPS 186-4
  does before verifying and draw scalars at the order's bit width;
  `fuzz_cprng` checks the DRBG against properties derived in the target
  (instantiate and reseed as the padded XOR, a request as the prefix of a
  longer one up to the 64 KiB maximum, the reseed counter).

### Removed
- Sixteen dated `benchmarks/pilot_*.md` dumps, eight orphaned single-platform
  radar generators and their charts, five unreferenced sweep radars,
  `scripts/merge_pilot_tables.py`, and five copy-pasted
  `scripts/bench_ees*_only.sh` scripts.
- `src/bin/ees_regression_gen.rs` and the self-generated NTRUEncrypt digests,
  replaced by interoperability vectors.
- `tests/vectors/ml_kem_ref_zetas.txt` and `tests/vectors/ml_dsa_ref_zetas.txt`,
  reference-derived tables no longer used.
- The non-FIPS `generate_prime_order_group`, the old ECIES construction, and
  the transitional `test_utils::run_openssl`.

### Fixed
- OpenSSL cross-checks pass under OpenSSL 3.0, the release Ubuntu 24.04 CI
  runners carry. They ask for PKCS #8 with `pkcs8 -topk8 -nocrypt`
  (`test_utils::openssl3_pkcs8_der`), because OpenSSL 3.0's `pkey -outform
  DER` writes an EC, DSA or RSA key's traditional structure. The RSA BER
  cross-check first probes whether the installed tool reads the
  `rsaEncryption` NULL written with three length octets (OpenSSL 3.0.13 and
  3.5.5 do not; 3.5.7 and 3.6.4 do), and reports rather than fails that
  form's refusal only where the probe was refused.
- `R-REPORT.md` stated the battery's Bonferroni rule as an unconditional
  bound. It holds only when every p-value is valid under the null, and
  several tests take theirs from asymptotic laws, so α is reported as a
  nominal rate beside the calibration that measures it; the report also
  states that a pass is not a security claim.
- **The randomness report could declare PASS without valid p-values.** Its
  verdict dropped missing values before `all(p >= α/m)`, so seven NA values,
  one value and six NA, values of 2 or `+Inf` all passed. A battery result
  must now be exactly the seven named tests, each a finite probability in
  [0, 1]; anything else, or a cipher whose encryption or analysis errors, is
  reported as **INVALID** with the reason, and the script exits 0 when all
  pass, 1 when some fail and 2 when some are invalid. `--self-test` checks
  39 fixed cases, and CI runs it.
- **Retained ciphertexts and analyses did not identify what was measured.**
  The report now builds `cipher_encrypt` first and records the source commits
  and uncommitted-change digests of this crate and rump, the compiler, and
  the SHA-256 of the executable, plaintext and script, and each ciphertext's
  digest with when it was encrypted and analysed. A kept ciphertext is reused
  only for the same executable and plaintext with its recorded length and
  digest, an analysis only for the same ciphertext, script and battery
  version, and every file is written atomically.
- **Held-out calibration protocol.** `--calibrate N --held-out` writes fresh
  null streams to per-host files with the script's digest in each row, and
  `--held-out-report` applies a decision fixed before those streams were
  drawn: a one-sided exact binomial test for excess rejections at α/m per
  test and at α for the battery. Its first campaign, 400,000 streams on
  dennard and moore (`scripts/null_calibration/held_out-*.csv.gz`), found
  every test calibrated at α/m (51–62 rejections against 57.1 expected; the
  gap test 57) and the battery within α (397 against 400); the tuning rows'
  79 gap rejections did not recur. At that size the rule flags a count of 77,
  so it excludes rates of about 1.34 × α/m and above, not smaller excesses.
- **Raw ElGamal's limits are stated where it is used.** The module, the byte
  helpers, `ASYMMETRIC.md`, `MANUAL.md` and `README.md` say that its
  ciphertexts are malleable and publish the message's subgroup coset
  (`δ^q = m^q`) or, under a safe prime, its quadratic character, and the test
  `raw_ciphertexts_publish_the_message_class` recovers the character in all
  440 message and nonce pairs modulo 23.
- **ElGamal did not require a primitive `g`, and could send the plaintext
  in the clear.** `from_secret_exponent` and the parsers of keys with
  exponent bound `p − 1` accepted any `1 < g < p`. Under a `g` of small order
  some nonces gave `b^k = 1` and `δ = m`, and a secret with `g^a = 1` gave a
  key with `b = 1`. The 1985 scheme takes `g` primitive, and recognizing a
  primitive root needs the factorization of `p − 1`, so that shape now
  requires a safe prime `p = 2q + 1` and checks `g ≠ p − 1`, `g^q ≠ 1`
  (breaking: keys over other primes are refused). Under a safe prime the
  remaining leaks are `a = q` (`b = p − 1`) and the nonce `k = q`
  (`γ = p − 1`, `b^k = ±1`), both giving `δ = ±m`: the secret is refused,
  `encrypt_with_nonce` refuses the nonce, `encrypt` redraws past it (at most
  `MAX_NONCE_DRAWS`), and decryption refuses `γ = p − 1`. Keys in a
  prime-order subgroup were never affected. Found by `fuzz_elgamal`.
- `ElGamal::from_secret_exponent` panicked on `p = 0` (rump's subtraction
  underflow forming `p − 1`); it returns `None`. Found by `fuzz_elgamal`.
- `fuzz_ec_elgamal` asserted that byte messages round-trip exactly, which the
  Koblitz embedding does not promise: `EcElGamalPrivateKey::decrypt` returns
  the message without its leading zero bytes, as documented. The target
  compares against that.
- The release-only `constant_time_eq_mask` timing experiment, now
  `constant_time_eq_mask_has_no_gross_early_exit` and documented as a check
  for that one regression rather than a constant-time certification, compared the
  means of five samples per case, which contention on a busy host could
  push past its 25 % band (ratio 4.55 during parallel builds). It compares
  the fastest of 101 interleaved samples per case: ratios 0.988–1.016 over
  ten runs at load 84 on 10 cores, and 0.001 against an early-exit compare.
- The five tests that bound a refusal of oversized parameters by wall-clock
  time (DSA, EC, EdDSA, ElGamal, FFC groups) failed on a loaded host: one
  debug-build refusal took 69 ms against a 50 ms bound at load 200 on 128
  cores. They take the fastest of three runs against 500 ms
  (`test_utils::REFUSAL_BOUND`), still an order of magnitude below the
  arithmetic the refusal rules out.
- **ECDSA rejected valid signatures** with `s > n/2`, about half of what
  OpenSSL produces. The verifier accepts any `1 ≤ s < n`; signing still emits
  the low-s form.
- **The B-409 curve had the wrong subgroup order.** It now matches FIPS 186-4
  D.1.3.4.2, and every named curve is tested for `n·G = ∞`.
- **Standard RSA key parsers rejected keys** whose `d` is reduced modulo φ(n).
- **ZUC-128 and SNOW 3G `fill`** discarded the tail of a partial keystream word.
- **`CtrDrbgAes256::fill_bytes` panicked above 64 KiB.**
- **Twisted-Edwards addition was hard-coded for `a = −1`.**
- **The `ct_profile` feature did not compile.**
- **FIPS 186-4 prime testing used rump's strong Lucas test**, which accepts
  only a subset of what Appendix C.3.3 accepts. It now runs C.3.3's own Lucas
  test through rump's `is_lucas_probable_prime`.
- **NTRU round-3 encapsulation could produce ciphertexts its own
  decapsulation rejects.** The specification's Ternary sampler can yield
  r = 0, or m = 0 for HRSS, which its sample spaces exclude and decapsulation
  refuses. Encapsulation now redraws its coins once in that case and panics if
  the second draw is refused too, which a working random source reaches with
  probability below 2^−1598. Decapsulation keeps rejecting zero polynomials,
  as the owner decided on 2026-09-11.
- **OpenSSL cross-check tests passed without comparing anything** when the
  installed tool lacked an algorithm.
- **`scripts/cipher_randomness.R` could not run**: its driver was never
  committed.
- **The randomness battery's gap and spectrum tests were miscalibrated.**
  randtoolbox's `gap.test` never pools rare long gaps, so a single one decided
  the result: on OS-random bytes it rejected 16 times in 300 at α = 0.001,
  where about 0.3 rejections are expected. The battery now runs Knuth's gap
  test from *TAOCP* Vol. 2 §3.3.2. The spectrum test estimated its scale from
  the data and almost never rejected; Bartlett's cumulative periodogram test
  replaces it. The bit-stream runs test no longer counts three times.
- ElGamal's byte wrapper round-trips a zero message; Paillier `rerandomize`
  range-checks before drawing randomness; DSA verification is tested against
  out-of-range `r` and `s`.
- A GCM unit test used a vector that appears in no published source; it now
  uses the specification's Test Case 4, and every GCM value in the crate was
  checked against NIST's copy of the specification. Serpent vectors are cited
  to the authors' submission files.
- Documentation drift: Speck's vectors are from Appendix C; SEED cites RFC
  4269; DSA cites FIPS 186-4; ML-DSA private keys are 2560, 4032, and 4896
  bytes; the NTRU HPS public-key formula includes its factor of 3; stale
  references to an in-tree bigint layer, a "Python reference", and the old
  wiping policy are gone; benchmark tables for rewritten code are marked stale.
- `POSTQUANTUM.md` correctness sweep, `scripts/build_radar_csvs.py` gained the
  HPS-677/821 axes, `scripts/bench_all_pk_full.sh` measures EES1171EP1, and
  `tests/manual_examples.rs` exercises NTRUEncrypt.
- **EC-ElGamal byte encryption returned `None` for every message**: the
  Koblitz x-coordinate buffer was two bytes short of the curve's coordinate
  width once the capacity became `⌊(bits − 1)/8⌋ − 1`. The buffer is sized
  from the coordinate width; the round-trip tests on nine curves run again.
- The manual's RSA-PSS example asked for a 64-byte salt with SHA-512 under a
  1024-bit key, which RFC 8017 §9.1.1 step 3 forbids (emLen ≥ hLen + sLen +
  2); it uses a 32-byte salt and says why. The README's RSA and Paillier
  examples each stand alone (the OAEP example needs a 1024-bit key: a
  512-bit modulus cannot hold a SHA-256 OAEP block).
- The NTRUEncrypt refusal-rate test runs enough trials to expect at least 25
  refusals per set that refuses at all and bounds the count at four standard
  deviations; its first form allowed one refusal too few for `ees443ep1`. A
  release-only test (`--ignored`) with 100,000, 1,000,000 and 30,000 trials
  decides `dm0` against `dm0 ± 1` by binomial likelihood; the table's value
  won by 57 to 171 nats on every set.
- The IKEv2 KE payloads in the RFC 5903 test are length-checked before their
  header is read.

### Security
- **`DsaPrivateKey::sign_digest` looped forever on a group where every
  nonce is rejected**, and **ElGamal decryption validated nothing**, so a
  small-order `γ` leaked bits of the private exponent; both are bounded and
  validated as above.
- **Blob and BER parsers had no element-count bound**, a twenty-fold memory
  amplification from hostile input; bounded as above.
- **Ed448-sized Edwards curves encoded points into 56 octets**, overwriting
  bit 447 of `y` with the sign, so about half of all points round-tripped to
  a different point with no error. Encodings now carry the sign in a bit of
  their own.
- **RSAES-OAEP accepted a nonzero leading octet.** RFC 8017 §7.1.2 step 3g
  was checked on a buffer that had already been wiped, so it could never
  fire; the check now reads the octet first, inside the same full-scan mask.
- **EC-ElGamal's byte-message encryption produced undecryptable
  ciphertexts on the cofactor curves**: the Koblitz embedding landed outside
  the subgroup of order `n` about two thirds of the time on B-163 and K-163,
  and decryption rightly refused the result. Every plaintext point is now in
  the subgroup.
- **`EcdsaPrivateKey` and `EciesPrivateKey` left the private scalar's DER in
  freed memory** on every PEM encode and decode and, for ECDSA, on every
  blob encode; the shared `ec_io` layer wipes those temporaries.
- **NTRU round-3 key generation could emit an all-zero key pair.** The
  specification's samplers can yield `f = 0` (or `g = 0` for HRSS); with
  `h = 0` every ciphertext is `Lift(m)`. Key generation now refuses such
  draws (see Changed).
- **ML-KEM and NTRU shared secrets and NTRU private keys compared with an
  early-exit equality**; they now compare in constant time, as the other
  secret-bearing types do.
- **ML-DSA signing left μ in memory and verification destroyed none of its
  intermediates** (FIPS 204 §3.6.3); both now wipe every intermediate. The
  NTRU polynomial multiplier wipes its scratch (the convolution buffer and
  every Karatsuba level), which also serves NTRUEncrypt; the NEON Keccak path
  wipes its column parities; SHAKE finalizes its sponge in place instead of
  copying it.
- **Explicit curve parameters in EC key blobs and XML were taken on trust.**
  The ECDSA, ECDH, ECIES and EC-ElGamal decoders now build them through
  `CurveParams::from_explicit`, which accepts a named curve of this crate or
  parameters that pass the SEC 1 v2.0 validation primitive in full
  (§3.1.1.2.1 over `F_p`, §3.1.2.2.1 over `F_2^m`): field size at a standard
  security level, `p` and `n` prime, reduced coefficients and base point, a
  non-singular curve with `G` on it, the cofactor the Hasse bound fixes,
  `n·G = ∞`, and neither an anomalous curve nor a small embedding degree.
  Parameters outside the primitive's sizes (a 160-bit prime field, say) are
  refused.
- **ML-DSA private keys were imported on their length alone.**
  `MlDsaPrivateKey::from_wire_bytes` and `from_key_blob` now regenerate the
  public key as the PKCS #8 `expandedKey` path does: `s1` and `s2` in
  `[−η, η]`, and `t0` and `tr` the ones ρ, `s1` and `s2` produce.
- **ECDH accepted a peer key on a different curve**, enabling an invalid-curve
  attack on the static scalar; agreement now requires the same curve.
- **EC-ElGamal decrypted unvalidated ciphertext points.**
- **Weierstrass and Edwards decoders accepted non-canonical coordinates**, and
  the Weierstrass decoders skipped subgroup checks on cofactor curves.
- **Binary-curve key blobs could panic the parser** through a reducible modulus
  polynomial.
- **ML-KEM divided by q on secret operands** (the KyberSlash pattern,
  CVE-2024-37880).
- **RSA OAEP decryption and PSS verification skipped RFC 8017's range check.**
- **DSA public keys were not checked for subgroup membership.**
- **Paillier had a `debug_assert!` reachable from crafted ciphertext**, and CCM
  decryption panicked on an attacker-chosen length.
- **Secret temporaries were freed unwiped** in AEAD modes, key schedules,
  hashes, Ed25519 signing, and key serialization.
- **Key encoders left unwiped copies of secrets.** PEM, XML and DER encoders
  grew their output buffers as they wrote, so reallocation could leave copies
  of private-key material in freed memory. They now allocate the exact final
  size up front, and PEM decoding and BER conversion use wiped buffers that
  never grow.
- **An EC public key could be the point at infinity.** ECDSA, ECDH and
  EC-ElGamal wire-byte imports accepted the identity encoding. Under an ECDSA
  identity key, a signature built entirely from public data verified, and under
  EC-ElGamal the ciphertext carried the plaintext. ECDSA's blob, PEM and XML
  imports also skipped SEC 1 §3.2.2.1's coordinate range check, and a crafted
  private key could derive the identity as its public key. Every EC public-key
  import now performs SEC 1 §3.2.2.1 validation, private-key imports require a
  valid public point, and ECDSA verification refuses the identity.
- **NTRUEncrypt ees443ep1 and ees1499ep1 were malleable.** Their last trit
  pair decodes two bits past the zero padding, and EESS #1 v3.1 §10.2.3 never
  checks them, so adding 1 to the final ciphertext coefficient left the
  plaintext unchanged about two times in three. Decryption now also requires
  those bits to be the zeros an honest encryptor writes, in constant time. The
  check goes beyond the letter of the specification, honest ciphertexts still
  decrypt, and the reference interoperability vectors pass both ways.

## [0.6.2] — 2026-05-08

### Added
- `CHANGELOG.md` — backfilled release notes for 0.5.0, 0.6.0, and 0.6.1 in
  Keep-a-Changelog format, plus this entry.

## [0.6.1] — 2026-05-08

### Added
- `pilot_hash` benchmark binary plus `scripts/bench_all_hash.sh` for hash-only
  sweeps; pilot binaries now honour the `PILOT_CONFIDENCE_LEVEL` environment
  variable.
- Scripts for three-platform Pilot merge, CSV extraction, and Kiviat radar
  generation (`scripts/merge_three_pilot_tables.py`,
  `scripts/build_radar_csvs.py`, `scripts/generate_three_platform_radar.py`).
- 2026-05-08 three-platform Pilot benchmark sweep across Wigner, Moore, and
  Darby, archived under `bench/sweep-2026-05-08/`.

### Changed
- Canonical performance tables refreshed against the 2026-05-08 sweep.

### Fixed
- Assorted small bugs surfaced by the post-sweep documentation audit.

## [0.6.0] — 2026-05-05

First publish under the post-NTRU-refactor architecture. Validated against all
400 NIST round-3 KAT vectors (HPS-509, HPS-677, HPS-821, HRSS-701).

### Added
- NTRUEncrypt **EES443EP1** — first product-form parameter set.
- NTRUEncrypt **EES541EP1** with pilot_pk targets.
- NTRUEncrypt **EES1087EP1** — 192-bit dense-trapdoor sibling of EES1087EP2.
- NTRUEncrypt **EES1499EP1**.
- Per-set byte-format regression digests for the IEEE 1363.1 EES sets
  (9 SHA-256 anchors).
- Full byte-for-byte validation against all 400 NIST round-3 KAT vectors
  (previously only `count = 0` was checked).
- NTRUEncrypt EES sizes table in `POSTQUANTUM.md`.

### Changed
- **Trait-based shared OWCPA + KEM core.** The per-set NTRU modules now
  implement `NtruVariant<const N, const LOGQ>`; the OWCPA and FO-KEM logic
  lives once in `ntru_pqc_shared` instead of being copy-pasted four times.
- Public API + tests are now generated by the `define_pqc_kem!` and
  `define_ees_set!` macros.
- `Trapdoor` dispatch consolidated into enum methods (`to_wire`, `from_wire`,
  `sample_iid`, `sample_via_igf`), replacing four scattered `match` sites.
- `NtruVariant::WEIGHT` no longer has a default — variants must set it
  explicitly, eliminating the silent-misuse footgun. (HRSS-701, which doesn't
  use fixed-weight sampling, sets `WEIGHT = 0` with a comment.)
- `kem_keypair_seeded` / `kem_enc_seeded` / `kem_dec` take stack scratch
  slices instead of allocating with `vec!`.
- MGF rejection sampler bounded with an assertion on the iteration counter.
- Module docstrings use KaTeX-rendered LaTeX for math instead of backtick
  ASCII.

### Security
- **Constant-time polynomial multiplication.** Removed the variable-time
  `if ai == 0 { continue; }` early-exit in `poly_mul_schoolbook` that leaked
  the zero pattern of the secret operands `f`, `r`, and `m`. Each `(i, j)`
  pair now issues exactly one `wrapping_mul` and one `wrapping_add`.
- **Side-channel boundary now enforced by the type system.** All thirteen
  per-set NTRU modules narrowed from `pub mod` to `pub(crate) mod`;
  external users reach the types only through `crate::vt::*`, the
  side-channel-aware namespace.

### Breaking
- The `pub mod` → `pub(crate) mod` narrowing above means any code that
  previously imported `cryptography::public_key::ntru_<set>::*` directly
  (rather than via `crate::vt`) will no longer compile. Migrate imports to
  the `cryptography::public_key::vt` namespace.

## [0.5.0] — 2026-05-05

Initial publish to crates.io under the `cryptography-rs` name.

[0.9.1]: https://github.com/darrelllong/cryptography/compare/v0.9.0...v0.9.1
[0.9.0]: https://github.com/darrelllong/cryptography/compare/31f0617db3b2c91e3bb681f71b3aeb451a19e24c...v0.9.0
[0.8.1]: https://github.com/darrelllong/cryptography/compare/v0.8.0...31f0617db3b2c91e3bb681f71b3aeb451a19e24c
[0.8.0]: https://github.com/darrelllong/cryptography/compare/v0.6.2...v0.8.0
[0.6.2]: https://github.com/darrelllong/cryptography/compare/v0.6.1...v0.6.2
[0.6.1]: https://github.com/darrelllong/cryptography/compare/v0.6.0...v0.6.1
[0.6.0]: https://github.com/darrelllong/cryptography/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/darrelllong/cryptography/releases/tag/v0.5.0
