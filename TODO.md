# Work queue

Open work for 0.8.2. Completed changes are in [CHANGELOG.md](CHANGELOG.md).
[The September audit](AUDIT.md) links its findings to their resolutions.

## Measurements

The EPYC 7452 and i5-8259U hosts were not measured for 0.8.2. Their results
remain in [the September record](bench/sweep-2026-09-23/README.md). Use the
[December procedure](BENCHMARKING.md#a-sweep-for-publication) when adding new columns.

The [December comparison](bench/sweep-2026-12-01/README.md#what-a-build-decided)
shows X25519 performance changing when LLVM inlines `fe25519::fe_mul`;
the final Ryzen build again calls it out of line. Measure X25519 and Ed25519
together across builds before deciding whether an inline attribute helps.
Include emitted-code review and complete-operation timing measurements.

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

## Open decisions

The December cross-review documented each of these as the code has it. None
has been changed.

| Question | The code today | Source |
|---|---|---|
| Should the `Ct` ciphers use the barrier forms of the field multiply? | AES `xtime`, `GrasshopperCt`, Twofish's MDS and key schedule, and `Snow3gCt` call the const `gf2_mul` and `gf2_mul_x` on secret bytes. HQC and UOV use `gf2_mul_ct` and `gf2_mul_x_ct`, because LLVM turned the mask into a branch in UOV. The assembly checks read encryption of ten `Ct` types and find no such branch; `Snow3gCt`, `Zuc128Ct`, the other key sizes and cipher decrypt paths are outside the checker's coverage. A change needs the assembly budgets read again and the sweep's `Ct` rows measured again. | [ct.rs](src/ct.rs), [cipher guide](src/ciphers/README.md#naming-conventions) |
| Should OCB refuse an empty nonce? | `Ocb` accepts 0 to 15 bytes. RFC 7253 §4.2 takes any nonce of at most 120 bits; the registered AEAD parameter sets of §3.1 have a minimum of one byte. | [ocb.rs](src/modes/ocb.rs) |
| Should Edwards ElGamal point encryption validate its inputs? | `encrypt_point`, `encrypt_point_with_nonce` and `decrypt_point` do not validate points; `encrypt_point_with_nonce` does not range-check its nonce. EC-ElGamal's `decrypt_point` refuses a ciphertext point that is not a valid public point. | [edwards_elgamal.rs](src/public_key/edwards_elgamal.rs), [ec_elgamal.rs](src/public_key/ec_elgamal.rs) |
| Should DSA refuse an empty digest? | DSA signs and verifies an empty digest. ECDSA refuses one. | [dsa.rs](src/public_key/dsa.rs), [ecdsa.rs](src/public_key/ecdsa.rs) |
| Should round-3 NTRU key import check more than length? | `from_wire_bytes` accepts every byte string of the right length, an all-zero public key included. | [ntru_pqc_shared.rs](src/public_key/ntru_pqc_shared.rs) |

## Packaging and historical releases

The manifest requires `rust-mp` **0.4.0** through `../rump`. For registry
publication, verify the dependency version's availability and compatibility,
run package validation, and check the path requirement in `src/scrub.rs`.
The supported source-build layout is in [README.md](README.md#building).

September's proposals concerning pre-audit packages and a history rewrite
remain separate decisions. Inventory the affected releases, tags and downstream
references before proposing a specific change to the owner.
