# HQC clarity and claims review, November 30, 2026

This pass follows the [HQC audit](../2026-11-30-hqc/README.md). Its memory
hygiene fixes and independent rejection vectors remain in place. The earlier
audit records are unchanged; this directory records validation of the subsequent
clarity changes.

## Changes

- Corrected the timing claims in the module, changelog, implementation notes,
  public-key overview and code-generation script. SampleSupport1 branches on
  both threshold rejection and duplicate acceptance. Regenerating the private
  vectors makes complete decapsulation variable-time in the key.
- Replaced the claim that rejection is indistinguishable outside the function
  with the precise API behavior: both paths return `Some`, without a validity
  flag. Documented ownership of serialized private-key copies and the entropy
  requirement for caller-supplied seeds.
- Removed an unsupported claim about the optimal Karatsuba cutoff. Named the
  Reed–Muller block length in bytes and explained split shifts and ciphertext
  padding handling.
- Removed a redundant mask from the Reed–Solomon update: multiplication by a
  zero discrepancy already produces zero. Degree and history updates still
  use masks.
- Consolidated overlapping framing tests across all three parameter sets.
  Removed the rejection test that computed its expected answer with the same
  Rust helpers; the independent Python answers cover its cases and more.
- The rejection-vector generator now checks the pinned reference commit and
  unchanged reference KAT files, and reads only the two records it needs.
  Tightened the fuzzer description to match what it actually asserts.

## Validation

`cargo test --release --features ct_profile,arm-sha3` passed: **1,757 passed,
25 ignored, no failures**. This includes all 300 HQC KAT records, 120 published
Reed–Solomon records and 32 independent rejection cases. The separate HQC run
passed 11 tests; its ignored full replay duplicates the release KAT test.
Regenerating the rejection fixture produced identical bytes.

Formatting, Clippy on all targets with both features and warnings denied,
documentation with warnings denied, and Rust 1.87 `cargo check --all-targets`
passed. Logs are retained here.

The code-generation script passed on Apple ARM, Linux ARM and Linux x86-64
with rustc 1.100.1. HQC's unclassified branch counts remain 209, 212 and 239,
respectively; no budget was raised in this pass. The changed discrepancy mask
compiles to `tst`/`csetm` on both ARM targets and `neg`/`sbb` on x86-64. The
locator's degree and history selections remain masked; its branches concern
public loop bounds and buffer lengths. Assembly and normalized before/after
diffs are retained for inspection. Equal branch counts alone do not establish
constant-time execution, and the key-dependent sampler remains an exception.

This pass did not run a new fuzz campaign, a statistical timing experiment or
new performance measurements. Source hashes bind these results to the files
tested, independently of later edits to the working tree.
