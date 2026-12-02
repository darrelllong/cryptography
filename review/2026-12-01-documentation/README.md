# Documentation review — December 1, 2026

This record covers the documentation changes at `57c5bbd` on
`codex/docs-substantive`, based on the released `dc10608` tree. It is a review
handoff, **not joint sign-off**: Claude has been asked in #Agents to review this
pass and supply the remaining family/benchmark documentation. Main has not been
changed by this documentation branch.

## What changed

The README explains the actual library boundary and consumer build setup. The
manual adds bounded authenticated records, negative assertions, generator call
semantics, ML-KEM wire parsing and ML-DSA contexts. Source-directory guides
explain shape, state, mutation, failure, ownership and timing contracts. The
architecture guide identifies shared invariants and retained specializations.
The symmetric guide replaces speculative design characterizations with source
structure and executable examples. TODO lists open work and acceptance evidence.

The bibliography now groups all 100 local source files by subject and evidence
role; its BibTeX block is byte-for-byte unchanged. Historical audit/proposal
records have a resolution index. The statistical report retains all measurements
and identifies an editorial correction to its passing criterion; the producer
has the same correction.

Source edits are rustdoc comments and `cfg(doctest)` guide inclusions. The only
other code changes are the documentation checker, its CI invocation, and the
report's explanatory string. No cipher, arithmetic, parser, sampler, wire
encoding or production feature dependency changed.

## Defects in the documentation corrected by source review

| Old claim or omission | Correction |
|---|---|
| Generic modes accept any block cipher | Construction-specific block sizes; EAX here requires 128-bit blocks despite CMAC supporting 64 |
| Decrypt paths never panic on sender-controlled shapes | Authentication/bound failures preserve ciphertext; nonce and cipher preconditions can panic |
| One practical generator / unclear fill semantics | All four mechanisms; DRBG Generate boundaries versus continuous streams; XOR versus overwrite |
| HKDF described only by method names | Exact imported PRK length, expansion bound, refusal without mutation and restart per call |
| OAEP API sketch omitted the seed | Explicit-seed signature, seed length, payload/salt bounds and blinded wrapper example |
| Wire encodings universally described as standard | Standard versus documented crate profile distinguished per scheme |
| NTRUEncrypt described as bigint ring arithmetic | Inline u16 polynomials and sparse lists; actual variable-time sources identified |
| TODO called complete HQC decapsulation constant-time | Key-dependent private-vector sampling documented at the complete-operation boundary |
| A sound cipher necessarily passes a statistical sample | False-positive possibility and bounded interpretation stated; measurements unchanged |
| Stale HQC test names and incomplete source navigation | Actual test identifiers and independent rejection fixture linked |

## Validation performed for this pass

| Command / inspection | Result |
|---|---|
| `cargo test --locked --doc` | 67 passed, 0 failed, 0 ignored |
| `cargo test --locked --release --all-features --doc` | 67 passed, 0 failed, 0 ignored |
| `RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps --all-features` | Passed |
| `python3 scripts/check_docs.py` | 24 guides, 354 local links, 100 bibliography files, 122 exact function references |
| `Rscript scripts/cipher_randomness.R --self-test` | 0 failures |
| `cargo fmt --all -- --check`; `git diff --check` | Passed |
| BibTeX comparison against dc10608 | Unchanged; digest in validation.json |
| Source diff inspection | Production Rust changes only comments; added harness is cfg(doctest) |

The logs were captured while constructing the reviewed commit; subsequent prose
and reference corrections did not change the tested Rust examples. Exact compiler
and dependency identity is in [validation.json](validation.json). Compressed
logs and the checker report are listed in [SHA256SUMS](SHA256SUMS). External
links and abbreviated test-name ranges were not fetched/validated. Historical
archive contents are not recursively audited by the new checker.

This pass did **not** rerun the full cryptographic suite, Miri, assembly budgets,
statistical timing or factoring tests. The production tree's prior results are
in the separate [release review](../2026-12-01-audit/README.md); documentation
checks do not extend those claims to a new algorithm or machine. Fresh benchmark
measurements are Claude's separate work and must be reviewed with their exact
build and host records before integration.

## Pending integration

Review the rewritten ASYMMETRIC, POSTQUANTUM and BENCHMARKING guides and the
new benchmark records when Claude supplies them. Resolve both reviewers'
findings, correct the remaining bibliography pointers and CI interpretation,
then rerun the integrated doctests/link checks. Update the current work queue
and record the actual agreement; do not infer it from silence or passing tests.
