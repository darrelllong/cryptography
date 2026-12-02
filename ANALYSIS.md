# Implementation map

The 0.8.2 library separates reusable mechanics from algorithm-specific
arithmetic. [SPECIFICATIONS.md](SPECIFICATIONS.md) connects implementations to
standards and test vectors; [VALIDATION.md](VALIDATION.md) describes the checks.

## Source layout

| Area | Responsibility |
|---|---|
| `src/ciphers/` | Block and stream ciphers, shared trait implementations and byte-stream buffering |
| `src/modes/` | Modes, authenticated encryption and block-cipher MACs |
| `src/hash/` | Hash compression/permutation functions, shared streaming buffers, HMAC and HKDF |
| `src/cprng/` | Deterministic generators; callers provide entropy |
| `src/public_key/` | Scheme arithmetic, key validation, serialization and cryptographic policy over rump |
| `src/ct.rs` | Mask operations, binary-field helpers, counter increments and volatile wiping |
| `src/test_utils/`, `tests/common/` | Shared vector readers, test randomness and drop observations |
| `scripts/`, `benchmarks/`, `fuzz/`, `fast/` | Validation, measurements, fuzzing and separate architecture experiments |

The default production code is portable Rust. The root crate depends on
[rump](https://github.com/darrelllong/rump) for multiprecision arithmetic and
enables its `wipe` feature. The optional `arm-sha3` feature selects a hardware
Keccak kernel only after runtime detection. Other platform experiments remain
under `fast/`. No production path calls a C implementation.

## Shared code and retained specializations

Small binary fields share polynomial multiplication and inversion helpers.
Their field width and reduction polynomial remain explicit: equal byte widths
do not imply equal fields. Constant-time runtime operations retain mask barriers;
compile-time table construction does not need those barriers. UOV's packed lane
operations and HQC's polynomial/code arithmetic retain their distinct layouts.

Hash families share buffering and padding machinery while keeping their own
compression functions. Cipher families share trait adapters; SNOW 3G and ZUC
share byte-stream mechanics while retaining their different state transitions.
The sixteen named Weierstrass curves use tables of constants and common builders.
DSA and DH share finite-field key structure, and the two curve ElGamal variants
share bounded discrete-log search. Encoding helpers enforce common syntax while
scheme constructors enforce mathematical validity.

The boundary with rump is arithmetic versus cryptographic policy. General big
integers, binary fields and number theory belong in rump. Hardened primality
testing, group construction and the CSPRNG bridge remain here. The sibling
[entropy](https://github.com/darrelllong/entropy) repository owns OS entropy,
generator adapters and statistical batteries. This release does not require
factoring to depend on cryptography or enable rump wiping on its own.

## Evidence and limits

Known-answer tests compare bytes to published or independently generated
vectors. Round trips test consistency; malformed-input tests exercise rejection.
OpenSSL checks cover the interoperable algorithms and formats it supports.
Miri checks the drop-test instrument and its concrete layouts for invalid memory
reads. It does not prove that every secret copy is erased.

Assembly checks inspect selected claims on recorded compiler/target pairs.
Branch budgets detect changes; they are not constant-time proofs. UOV's specified
singular-system retry and HQC's key-dependent sampler remain documented even
when those checks pass. Statistical timing experiments have their own input and
host limits. See [the timing policy](README.md#timing-and-secret-handling).

Benchmark results are measurements, not correctness tests. Follow
[BENCHMARKING.md](BENCHMARKING.md) for Pilot settings and archived evidence.
The family guides [SYMMETRIC.md](SYMMETRIC.md), [ASYMMETRIC.md](ASYMMETRIC.md)
and [POSTQUANTUM.md](POSTQUANTUM.md) explain algorithm-specific choices.
