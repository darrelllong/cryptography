# aarch64-alt

Opt-in Apple-Silicon alternative kernels for cryptography primitives.

This crate is intentionally separate from the baseline `src/` tree:

- The root `src/` tree is the canonical reference. It uses scoped unsafe code
  for volatile wiping and optional runtime-detected ARM SHA-3; experimental
  AES/GHASH/SHA-256 kernels are not silently substituted into root APIs.
- `aarch64-alt` is for macOS/aarch64 users who want acceleration.

## Current kernels

- `aes128_armv8`: AES-128 encrypt/decrypt using ARM FEAT_AES intrinsics.
- `aes256_armv8`: AES-256 encrypt/decrypt using ARM FEAT_AES intrinsics.
- `sha256_armv8`: SHA-256 one-shot digest using ARM FEAT_SHA2 intrinsics.
- `ghash_armv8`: GHASH multiply using ARM carry-less multiply intrinsics.
- `sha3_armv8`: one-shot SHA3-512 using FEAT_SHA3 Keccak intrinsics. Check
  `is_supported()` before calling; an unsupported digest call panics.

## Correctness check against baseline

```bash
bash fast/Apple-Silicon/scripts/compare_aes128_alt.sh 5000
bash fast/Apple-Silicon/scripts/compare_aes256_alt.sh 5000
bash fast/Apple-Silicon/scripts/compare_sha256_alt.sh 5000
bash fast/Apple-Silicon/scripts/compare_ghash_alt.sh 5000
```

Each command checks output parity against the corresponding baseline type in
`cryptography` over random vectors and then prints a small throughput
microbenchmark.

## Build and evidence boundaries

From the repository root on the intended architecture:

```sh
cargo test --manifest-path fast/Apple-Silicon/aarch64-alt/Cargo.toml
```

The dependency is the root `cryptography` crate by path. These kernels do not
implement every root cipher/mode interface and do not replace protocol framing,
nonce handling or AEAD. Comparators check primitive output parity, then time a
specified workload; they do not establish a full application speedup or extend
the root crate's constant-time review to every intrinsic wrapper.

The shared AES expansion, GHASH references and comparison driver live in
[fast/shared](../../shared/). Keep expected outputs independent of a changed
kernel, record feature availability and build flags, and distinguish a missing
CPU feature from a parity failure. Historical measurements in
[the parent guide](../README.md#baseline) retain their original host and compiler.
