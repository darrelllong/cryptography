# UOV review, November 30, 2026

Reviewed `src/public_key/uov.rs` against the Round-3 v3.0 specification,
particularly Figure 2, the encodings in section 3.3, Gaussian elimination
in Algorithm 1, and the compact-key signing formulas in section 5.1.3.

The review covered field and packed-vector arithmetic, key expansion,
the public map, compact and expanded signing, masked pivot selection,
the 256-attempt limit, length checks, parameter-set matching, expanded-key
consistency checks, and secret-buffer ownership. No functional defect was
identified in this pass. Public-key AES expansion uses a public seed;
verification's indexed accumulators contain public signature-derived values.

Documentation changes specify the entropy required by `keygen_from_seed`
and `sign_with_salt`, identify the caller's responsibility for serialized
private-key copies, and describe compact signing without implying that it
materializes S. The unsupported approximate probability for exhausting all
256 attempts was removed. The code-generation probe's documentation now
acknowledges the sampling and result/refusal exceptions, including HQC's
key-dependent sampling. No executable UOV code changed.

## Validation

`cargo test --release --features ct_profile,arm-sha3 --lib uov` passed:
**10 passed, one ignored**. Its release KAT test replays all 40 checked-in
reference records, covering all four parameter sets, compact and expanded
signing, and both public-key forms. Other tests cover field arithmetic,
packed products, singular and nonsingular systems, dirty scratch reuse,
wire and blob round trips, inconsistent expanded keys, and tampered
messages and signatures. The ignored test duplicates that release replay.
Formatting and documentation with warnings denied also passed.

The [HQC clarity pass](../2026-11-30-hqc-clarity/README.md) ran the entire
release suite (1,757 passed, 25 ignored), Clippy, the Rust 1.87 check and
the three-target code-generation script. Its UOV branch counts were
232/234 on Apple ARM, 234/236 on Linux ARM and 376/368 on Linux x86-64
(GF16/GF256); all were within the existing budgets. The subsequent UOV
and probe edits affect comments only. The corresponding UOV assembly is
retained here, and the full code-generation logs are in that earlier record.

Signing still exposes the number of singular systems retried, as specified.
Branch-count checks and source review are not a portable timing guarantee.
No new fuzz campaign or timing experiment was run in this pass, and the
reference oracle was not regenerated. Logs and hashes identify the reviewed
files and retained evidence.
