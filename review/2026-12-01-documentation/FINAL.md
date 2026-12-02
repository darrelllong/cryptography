# Final 0.8.2 review — December 2, 2026

This records the source and documentation cross-review with Claude in
Mattermost #Agents, following the [December 1 handoff](README.md).
Claude accepted the guide corrections at `c32570c` and `fda2674`; Codex
accepted the code simplifications, HPKE fix and final measurements at
`b329682`. Claude then accepted `ca15f3c`, and Codex accepted the open
decisions recorded in `516d2ce`. The release changes are in [CHANGELOG.md](../../CHANGELOG.md).

Production code was fixed at `4faab9279863614611c7d466becccf2eef499f0c`.
`a884f9f` removes duplicate wipe tests and updates their selectors;
`fda2674` corrects the sampler and branch-review descriptions. Later changes
are documentation, benchmark records and figures.

## Review results

Both reviewers checked the guides against the source. Corrections cover
return types and exports, nonce and input bounds, failure and mutation
semantics, random-sampler limits, standard versus crate-defined encodings,
and the operations covered by emitted-code checks. All Rust guide examples
run as doctests. Repeated cautions and completed TODO entries were removed.
The bibliography retains all 100 local sources; its BibTeX block is
byte-for-byte unchanged from `dc10608`.

The complexity review removed redundant option handling, generic wrappers,
helper copies and duplicate wipe tests. The byte-reading test helpers keep
an explicit unsafe contract: size equality alone does not establish that
all bytes of an arbitrary Rust value are initialized. Rabbit retains a
separate observation of its buffered keystream, which is outside its core.

Review also found that an exhausted HPKE context decrypted before rejecting
sequence-number overflow, then freed the resulting plaintext without wiping
it. `open` and `seal` now check the next sequence number before calling the
AEAD and assign it only after success. The exhaustion regression covers both.

## Validation

| Source | Check | Result |
|---|---|---|
| `4faab92` | Required-OpenSSL release suite, all features | 1,739 passed, 0 failed, 25 ignored; includes 84 doctests |
| `4faab92` | Assembly checks on Apple ARM, Linux ARM and Linux x86-64 | All 24 claims passed on each target; budgets unchanged |
| `a884f9f` | Changed core-wipe, Rabbit-buffer and source-policy tests | 3 + 1 + 10 passed |
| `fda2674` | Rabbit buffer-drop test under Miri | 1 passed |
| `fda2674` | Full debug suite | 1,737 passed, 0 failed, 25 ignored; includes 84 doctests |
| `fda2674` | Clippy and rustdoc with all features and warnings denied; Rust 1.87 all-target/all-feature check | Passed |
| `fda2674` | Fuzz, benchmarks, probe and timing crates; Apple kernels | Passed; 11 Apple tests |
| `fda2674` | Assembly checks on the same three targets, after test cleanup | Passed |
| `516d2ce` plus final wording corrections | Documentation links, bibliography and exact test references | 27 guides, 504 local links, 100 bibliography files, 122 exact function references |
| `c32570c` | R report producer self-test | 0 failures |
| `3d11e8e` in factoring-fix | Full downstream release suite | 756 passed, 0 failed, 3 ignored |

The full release run preceded removal of two redundant tests. The changed
tests were rerun after that removal. The printed assembly branch reports
and contexts match the preceding validated run after generated symbol labels
and output paths are normalized. No branch budget was raised.

[Retained logs](final/) include compiler and source identities, Claude's
matrix commands and outputs, Codex's release and all-feature checks, and
checksums in [SHA256SUMS](final/SHA256SUMS). `current-identities.json`
identifies the production-code freeze; `downstream-run-identities.json`
identifies the earlier factoring run. The latter's cryptography checkout
predates the final source, so it is not the identity of the later release run.

Rump remains at `87a6e46` and entropy at `a69b2a6`. Factoring's feature graph
contains rump and entropy without cryptography or rump's `wipe` feature.
The modified factoring checkout was not edited.

## Measurements

The December 1–2 sweep measured `4faab92` on all three hosts: 67 symmetric,
15 hash and 149 public-key cases per host. No case hit the session limit.
Independent parsing matched every published mean, interval width and run
count to its host table, all 231 release-comparison ratios, all 240 sweep
chart values, and all 28 fast-versus-Ct chart values. The seven hardware
comparator pairs and ratios match the medians of their five retained runs.
The interval-overlap statements and quoted performance ratios were checked
against the same tables. All ten SVG figures were rendered and inspected.
The numerical check results are retained beside the validation logs.

The [sweep record](../../bench/sweep-2026-12-01/README.md) identifies each
host, source, compiler, binary and measurement procedure. Earlier builds and
an anomalous first run are retained. Changing unrelated source affected LLVM's
inlining decisions, so the final tables were measured again at the final
production code. TODO now records the X25519 inlining question without
claiming a speedup absent from the published build.

## Integration

The work is integrated on `main`, version 0.8.2. Development branches for
this task were removed after their changes were integrated or verified as
patch-equivalent; the branch-cleanup record is retained. Only `main` remains
in this repository's local and remote branch inventories. The authorized
push destinations are `origin` (GitHub) and `sequoia`.
