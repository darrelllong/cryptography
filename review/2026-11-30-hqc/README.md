# HQC implementation review, November 30, 2026

## Scope

Reviewed `src/public_key/hqc.rs` against HQC specification v5.1, including
parameter tables, hash domain separators, both sparse samplers, binary
polynomial multiplication and reduction, Reed–Solomon and Reed–Muller
decoding, the KEM transform, parsing, secret storage, and the generated
decapsulation code. Also inspected the shared finite-field, mask, and
zeroization helpers in `src/ct.rs` and the SHA-3/SHAKE state cleanup.

The starting implementation was commit `bed6549`. Changes are on
`codex/hqc-audit`. This review found no arithmetic or wire-conformance
counterexample in the exercised cases. It found and fixed omissions in
temporary-buffer wiping and an incomplete randomness contract.

## Findings and changes

### Secret-derived temporary buffers were not scrubbed

Four buffers outlived their logical use without an explicit wipe:

- `schoolbook`'s multiplication table contains multiples of a secret word;
  entry 1 contains the word itself. It is now wiped after each word's products.
- `hadamard`'s second array retains an intermediate transform of the secretly
  unmasked codeword. The caller already wiped the returned coefficients, but
  not this scratch array. The scratch array is now wiped before return.
- `decaps`'s reconstructed ciphertext was an ordinary `Vec`. For a rejected
  input it is a function of the secretly decoded candidate message, rather
  than a copy of the received public ciphertext. It now uses `SecretVec`,
  including cleanup on unwinding.
- The implicit-rejection key was an ordinary stack array consumed by value.
  Selection now borrows the array and explicitly wipes it afterward.

These are memory-retention defects, not a demonstrated remote key-recovery
attack. Volatile writes protect the named storage against dead-store removal;
they do not promise to erase every compiler-created copy, register spill,
caller serialization, or cloned value. The existing zeroization helper
documents that boundary.

### Deterministic encapsulation did not explain the secrecy of its input

`encaps_with_randomness` called its input a message without stating that it
must be fresh, uniform secret randomness. Given that message, the public-key
hash and public salt suffice to derive the shared key. The API now documents
the requirement, fresh salt sampling, caller cleanup, and the ordinary
`encaps` API that obtains both draws from a cryptographic RNG. The function's
behavior and wire format are unchanged.

### Key-dependent rejection sampling remains

`SampleSupport1` repeats draws outside its rejection threshold or at an
already selected position. Both the threshold decision and duplicate
acceptance depend on the private-key seed. Decapsulation regenerates the
private vectors from that seed, so it repeats this key-dependent work.
The control flow is independent of the chosen ciphertext, but it is not
independent of the key. This is documented in the module and stated in the
blog draft. A requirement for fully key-independent decapsulation needs
separate design work, such as retaining an expanded private key and assessing
its setup path. This review did not replace the specified sampler or claim
that its leakage is harmless.

## Regression and conformance checks

- Replayed all 300 upstream KEM known-answer records in release mode. All
  generated public keys and ciphertext digests, private-key seeds, shared
  secrets, and valid decapsulations match.
- Replayed 120 upstream Reed–Solomon records, including beyond-capacity
  inputs, checking the encoded word, syndromes, error-locator polynomial,
  error positions and decoder output.
- Regenerated the existing KEM and Reed–Solomon fixture files from the
  pinned upstream release. Both are byte-identical to the checked-in files.
- Added 32 independently calculated implicit-rejection answers across all
  parameter sets. Cases alter `u`, `v`, salt, each unused high bit, fill the
  entire ciphertext with zero, `0xff`, or `0xaa`, and use a different private
  key. Every case returns the exact expected rejection key.
- The new generator, `scripts/hqc_vectors/rejection.py`, uses Python's
  `hashlib` and the original upstream KAT bytes. It does not call this crate's
  hash, XOF, decoder, or KEM helpers. No upstream implementation code was
  compiled or executed.
- Added boundary checks for all three parameter sets: empty, short and long
  wire encodings; every public-key padding bit; unknown/empty key-blob tags;
  incorrect encapsulation randomness lengths; and all six mismatched
  private-key/ciphertext parameter combinations.
- Existing exhaustive candidate-reduction, scalar-reference ring-product,
  code-generator, parameter-table, and Reed–Muller distance tests pass.

## Validation

Host validation used rustc 1.100.1 and LLVM 23.1.6 on
`aarch64-apple-darwin`. The full release suite with `ct_profile,arm-sha3`
passed **1,759 tests**, with **25 explicitly ignored tests**. It includes the
300-record KEM replay; its separate ignored full-replay entry is redundant
in release mode. Clippy with both features and all targets passed with warnings
denied. Formatting and documentation checks passed. Rust 1.87 passed
`cargo check --all-targets` using its own compiler.

The retained logs and assembly listings identify the exact compiler checks.
Code was also emitted for Linux ARM64 and x86-64 with Rust 1.100.1; these are
cross-compilation checks, not execution tests on Linux. The HQC unclassified
branch counts are 209 on macOS ARM64, 212 on Linux ARM64, and 239 on Linux
x86-64. The macOS and x86 budgets were updated after reading the changed
control flow. On macOS the additional guard tests the reconstructed
ciphertext length before wiping. On x86 the cleanup tests length, its remainder
modulo eight, and whether a complete eight-byte block remains, while changes
to unwind cleanup remove one guard. The net increase is two unclassified
branches. The key-selection loops remain masked. The new table, transform
scratch and rejection-key wipes remain present as zero stores in optimized
code. A baseline x86 build from the starting revision reproduces the old
237-branch count.

Generated-code inspection checks branch operands and volatile stores; a
branch-count budget alone is not a constant-time proof. The review did not
perform a new fuzz campaign, timing-distribution experiment, or physical
side-channel assessment.

The Cortex-X925 benchmark figures in `POSTQUANTUM.md` predate these changes.
They were not rerun or presented as measurements of the changed implementation.
