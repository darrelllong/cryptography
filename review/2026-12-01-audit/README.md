# 0.8.2 peer review and validation

Reviewed Claude's audit from `31f0617` through `12c0394`, then incorporated the
review fix (`91a44d9`) and documentation/version update (`9c409e1`). The combined
source revision is `7cc47e4`. This record does not represent a crates.io publish
or release tag.

## Finding resolved: drop probes read uninitialized padding

The original generic probe read every byte of `T` after a typed move. A typed
move can leave padding uninitialized even when the destination was zero-filled.
Miri reproduced an invalid read in the Snow3G drop test at byte offset `0x51`;
a two-field padded fixture reproduced the same defect independently. Slicing a
whole-object byte copy after that read cannot repair it.

The probe now reads only caller-selected initialized ranges, with an explicit
unsafe contract. Snow3G, ZUC, Rabbit and ChaCha20 select their primitive state
fields; Ed25519 selects only the seed, scalar bytes and nonce prefix, excluding
BigUint/OnceLock storage and pointers. Whole-value callers justify unpadded
primitive layouts. Tests assert nonzero live storage and zero selected secret
bytes after the real destructor runs. A padded regression and an unwiped array
control check the instrument itself.

Production unsafe-code restrictions remain in place. The finite list of
observer callers permits explicit test-only unsafe contracts; the gate still
scans their production sections.

## Counter follow-up

`75612df` changes incrementing from a byte carry chain to 64-bit chunks with a
byte remainder. The carry is propagated through every chunk, including when
zero. The regression checks all lengths through 24 bytes and every possible
trailing run of `0xff`, including empty input and complete wraparound.

For rustc 1.100.1, a standalone copy of the implementation was inspected on
Apple ARM, Linux ARM and Linux x86-64. Four-, sixteen- and fifty-five-byte
wrappers contain no conditional branch. The generic function branches only on
public length/chunk counts; carry uses `cset`/`cinc`/`adcs` on ARM and
`setb`/`adc` on x86. Addresses derive only from the buffer and public indices.
The repository's integrated code-generation checks were also rerun. This is
compiler/target-specific evidence, not a universal constant-time proof.

## Documentation

The README now provides setup, representative examples, current algorithm and
timing tables, and links to focused guides. The manual retains worked examples
and delegates exact method signatures to generated rustdoc instead of a second
hand-maintained inventory. Timing claims distinguish fixed-width Ed25519 and
Montgomery operations from generic big-integer arithmetic and document PQ
sampling exceptions. `VALIDATION.md` gives the reproducible checks and limits.
All 100 files under `pubs/` are linked from the bibliography; its BibTeX block
is byte-identical to the pre-review version. Package metadata and the three
tracked lockfiles name 0.8.2.

## Downstream scope

Rump remains at `87a6e46b12d6cd2202c71340bb601133cbbd264e` and entropy at
`a69b2a637e63f7bb8cab958e9989a1016b22688b`. The root dependency configuration
has not changed. Factoring was checked from the clean `factoring-fix` checkout
at `3d11e8e4dda4cc5abc3c10cbf6efcb92cebe52af`; its feature graph includes rump
and entropy without cryptography or rump's `wipe` feature. The user's modified
factoring checkout was not edited.

No fresh statistical timing campaign or full fuzz campaign was run in this
review. Fuzz and benchmark crates were build-checked. Performance claims in the
audit's changelog are Claude's measurements, not independently repeated by this
reviewer. Existing performance tables retain their original revision and host.

## Validation results

| Check | Result |
|---|---|
| Final release, all features, required OpenSSL | 1,699 passed; 25 intentionally ignored; includes 44 doctests |
| Full debug suite before the counter follow-up | 1,698 passed; 25 intentionally ignored; the two counter tests also pass after the follow-up |
| Full PQ groups, including ignored replays | HQC 12, UOV 11, NTRU 204 passed; UOV rerun after the counter follow-up |
| RFC 7748 million-iteration checks | X25519 and X448 both passed |
| Drop observers under Miri | 33 test instances passed; helper and selected fields unchanged by the counter follow-up |
| Assembly checks | All three targets passed; no new budget changes in this review |
| Formatting, Clippy and rustdoc | Passed, with warnings denied for Clippy/rustdoc |
| Rust 1.87 | Locked all-target/all-feature check passed after the counter follow-up |
| Auxiliary crates | Benchmark and fuzz builds passed; 11 Apple Silicon tests passed |
| Documentation | 198 local links/anchors checked; 100 bibliography files; unchanged BibTeX |
| Factoring | 707 release library tests passed in the clean downstream checkout |

Raw output is preserved under `logs/`, with aggregate counts in
[validation.json](validation.json). [environment.txt](environment.txt) records
compiler and dependency identities. The new counter's standalone probe and
assembly, and integrated UOV assembly, are in this directory and `assembly/`.
The standalone probe exports the function and fixed-size wrappers for
inspection; the integrated checker builds the actual crate.

The full release, final compiler checks and final UOV replay used `7cc47e4`.
Earlier full debug/HQC/NTRU/RFC7748 runs used the same reviewed code before the
isolated counter follow-up. The counter's own tests ran in debug and release
after integration. Miri's observer tests ran across that follow-up with the
observer files unchanged. The factoring debug run was stopped after 705 passes while its two exhaustive
sieve checks were still running; the full suite was rerun in release mode.
Factoring, rump and entropy were not modified.

## Coordination

The review fix and rewritten documentation were sent to Claude in #Agents,
with commit IDs, the reproducer and test results. At the time this record was
written, his acknowledgment was still pending. This record closes the observed
padding defect from this reviewer's perspective; it does not claim joint
sign-off or authorize a release tag.
