# Work queue

Open work for the 0.8.2 tree. Completed changes belong in
[CHANGELOG.md](CHANGELOG.md); September's findings remain in
[AUDIT.md](AUDIT.md) with a resolution index. An item is complete when its
acceptance evidence is recorded, not merely when code or a Markdown paragraph
exists. Publication and destructive history decisions require the repository
owner's explicit direction; they are not part of the ordinary test workflow.

## Current documentation and measurement work

| Work | Why it remains open | Acceptance evidence |
|---|---|---|
| Cross-review the rewritten guides | API examples and accurate constraints must agree across the README, manual, family guides and source documentation | Independent source review, all guide doctests, local links/source inventory, and correction of reported discrepancies |
| Integrate the December benchmark sweep | New measurements must replace the appropriate columns without silently mixing compiler, source or averaging conventions | Per-host source/build identity, raw case results, merge commands, regenerated figures and recomputed prose ratios; retain older runs as dated records |
| Refresh experimental hardware comparisons when making new claims | Some `fast/` tables use an older GHASH comparator and older Pilot averaging conventions | Fresh parity checks and matched baselines on the named hardware; a primitive microbenchmark is not a whole-application speedup |

The existing tables state their measurement dates. Do not call a table current
because its document was edited today. Use [BENCHMARKING.md](BENCHMARKING.md)
for the evidence needed to publish a replacement.

## Timing and secret-state evidence

### Repeat complete-operation experiments across builds and hosts

The [timing results](scripts/ct_timing/RESULTS.md) include input-dependent signals,
process-placement artifacts and attempted countermeasures. Build repeated
process runs into the harness and retain their distributions, controls, host
conditions and binary identities. Reproduce the recorded X25519 input-class
behavior before attributing it to a particular instruction or adopting a fix.
A candidate must preserve RFC 7748 behavior for every accepted input, including
twist points, and must be measured on the complete operation.

The [assembly checker](scripts/ct_codegen.sh) follows selected claims and callees
on three target architectures; its branch budgets are change detectors, not
proofs about all execution paths or all compilers. Extend coverage only with
an explicit public/secret-input model and review of memory indices as well as
branch conditions. Do not describe a passing script as universal timing
qualification.

HQC's arithmetic, decoding and selection use masked operations, but private
vector regeneration uses key-dependent rejection sampling. **Complete HQC
decapsulation is variable-time in the key.** UOV singular-system retries and
ML-DSA rejection loops also retain their specified behavior. Any proposed
sampler change needs conformance evidence and a justified distribution, not
only a lower branch count. The current scope is in
[README.md](README.md#timing-and-secret-handling).

### Continue targeted fuzz campaigns

The [fuzz package](fuzz/) contains parser, AEAD, key-consistency and counter
state targets. The [campaign records](fuzz/campaigns/) identify what has actually
run; compiling a new target is not a campaign. Select the current target list,
record revisions/features/corpus/duration, and include targets added since the
last full run. Replay [saved regressions](scripts/fuzz_regressions.sh) before
and after a campaign. Preserve a refused AEAD call's original buffer and test
counter exhaustion with direct boundary tests, since a fuzzer cannot practically
allocate every maximum-length case.

## Scheme coverage and documentary gaps

| Work or decision | Current boundary | Acceptance criteria |
|---|---|---|
| Additional HPKE suites | RFC 9180 X25519/HKDF-SHA256 with AES-128-GCM, AES-256-GCM and ChaCha20-Poly1305; all four modes exist | Implement any new KEM/KDF or export-only suite from its specified profile, with independent vectors and malformed-input/context/sequence tests |
| RSA PKCS #1 v1.5 policy | OAEP and PSS are implemented; v1.5 encryption/signatures are absent | Decide whether interoperability requires verification only, more, or an explicit omission; do not document unsupported padding as present |
| Dense NTRUEncrypt parameter provenance | The source separates published fields, interoperability-derived values and a mathematically derived precomputation rule | Obtain and identify the relevant complete normative tables if claiming those profiles; compare every field and retain contradictions rather than hiding them behind passing KATs |
| Further shared-code changes | Shared binary-field, buffering, encoding and RNG mechanics exist; specialized layouts remain intentional | Apply [the refactor review criteria](ANALYSIS.md#reviewing-the-next-consolidation), including independent oracles, emitted-code review and downstream feature graphs |

The [NTRUEncrypt source notes](src/public_key/ntru_ees_core.rs) already derive
`minCallsR`/`minCallsMask` for the implemented dense profile and test output
independence from precomputation. That work is complete; the remaining gap is
normative provenance for the fields the notes explicitly identify. Similarly,
HashDrbg, HmacDrbg and FastKeyErasure now belong to cryptography, so moving their
cores out of entropy is no longer an open task.

## Statistical report calibration

The R report's gap-test pooling depends on stream length. A campaign using a
new `--bytes` value needs calibration at that length, recorded alongside its
null-generator samples and decision rule. Preserve the distinction between a
valid p-value, a failed statistical test and an invalid/incomplete run. The
script self-test checks those rules; it does not calibrate a new sample length
or prove cryptographic security. See [R-REPORT.md](R-REPORT.md) for the dated
experiment and [VALIDATION.md](VALIDATION.md) for the producer self-test.

## Publication and history decisions

The manifest currently requires `rust-mp` **0.4.0** through `../rump`. A source
checkout therefore needs the sibling checkout described in [README.md](README.md#building).
Before publishing a package, verify the registry availability and compatibility
of the exact dependency version, run package validation, and review the path
requirement enforced by `src/scrub.rs`. Do not infer today's registry state from
September's recorded queries. Keep a reproducible source-build path even if a
registry-only consumption path is added.

The September notes also proposed handling pre-audit published packages and a
prepared history rewrite. Those are separate owner decisions: first inventory
today's releases, tags, remotes and downstream references; identify which history
and later fixes would be retained; then obtain explicit direction for any yank,
delete or force-push. No history rewrite or publication is implied by the
ordinary 0.8.2 integration or by this work queue.
