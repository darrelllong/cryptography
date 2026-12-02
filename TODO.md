# Work queue

Open work for 0.8.2. Completed changes are in [CHANGELOG.md](CHANGELOG.md).
[The September audit](AUDIT.md) links its findings to their resolutions.

## Measurements

The EPYC 7452 and i5-8259U hosts were not measured for 0.8.2. Their results
remain in [the September record](bench/sweep-2026-09-23/README.md). Use the
[December procedure](BENCHMARKING.md#a-sweep-for-publication) when adding new columns.

The [December comparison](bench/sweep-2026-12-01/README.md#what-a-build-decided)
found that the compiler called X25519's `fe25519::fe_mul` in one build and
inlined it in another. The four Ryzen X25519 cases took about 0.78 times their
former latency; Cortex-X925 agreement took about 0.75 times its earlier reading.
Measure X25519 and Ed25519 together across builds before deciding whether an
inline attribute helps. Include emitted-code review and complete-operation
timing measurements.

The [timing results](scripts/ct_timing/RESULTS.md) include input-dependent
signals and process-placement artifacts. Add repeated process runs to the
harness, retaining distributions, controls, host conditions and binary
identities. Reproduce the X25519 input-class behavior before selecting a
countermeasure; it must preserve RFC 7748 behavior, including twist points.

## Validation coverage

- Extend [assembly checks](scripts/ct_codegen.sh) to additional operations
  with a defined public/secret-input model. Review memory indices as well as
  branch conditions.
- Run the [fuzz targets](fuzz/) added since the last
  [recorded campaigns](fuzz/campaigns/). Record revisions, features, corpus
  and duration, and replay [saved regressions](scripts/fuzz_regressions.sh).
- Calibrate the R report's gap-test pooling when changing `--bytes`. Retain
  null-generator samples at that length and the decision rule alongside the
  [report](R-REPORT.md).

## Scheme coverage

| Work or decision | Current implementation | Next evidence needed |
|---|---|---|
| Additional HPKE suites | RFC 9180 X25519/HKDF-SHA256 with AES-128-GCM, AES-256-GCM and ChaCha20-Poly1305; all four modes | A specified profile, independent vectors, and malformed-input/context/sequence tests for each new suite |
| RSA PKCS #1 v1.5 | OAEP and PSS; no v1.5 encryption or signatures | An interoperability requirement defining whether verification alone or more is needed |
| Dense NTRUEncrypt parameter provenance | Published fields, interoperability-derived values and a derived precomputation rule are identified separately | Complete normative tables for the fields identified in [the source notes](src/public_key/ntru_ees_core.rs) |
| Further shared-code changes | Shared field, buffering, encoding and RNG mechanics, with specialized layouts retained | A concrete duplicate and the representation, timing and consumer checks in [ANALYSIS.md](ANALYSIS.md#reviewing-the-next-consolidation) |

## Packaging and historical releases

The manifest requires `rust-mp` **0.4.0** through `../rump`. For registry
publication, verify the dependency version's availability and compatibility,
run package validation, and check the path requirement in `src/scrub.rs`.
The supported source-build layout is in [README.md](README.md#building).

September's proposals concerning pre-audit packages and a history rewrite
remain separate decisions. Inventory the affected releases, tags and downstream
references before proposing a specific change to the owner.
