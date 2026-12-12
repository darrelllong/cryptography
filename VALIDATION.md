# Validation

Run these commands from the repository root, with the required sibling rump
checkout at `../rump`. Record both revisions, the compiler and the target when
reporting results; a moving dependency branch is not a reproducible identity.

```text
git rev-parse HEAD
git -C ../rump rev-parse HEAD
rustc -Vv
cargo -V
```

## Release checks

```text
cargo fmt --all -- --check
cargo clippy --locked --all-features --all-targets -- -D warnings
cargo test --locked
CRYPTOGRAPHY_OPENSSL_REQUIRED=1 cargo test --locked --release --all-features
RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps --all-features
```

Use OpenSSL 3 with the required algorithms/providers. The environment setting
makes unavailable interoperability checks fail instead of skip. README, manual,
family-guide and source-directory Rust examples run as doctests in `cargo test`;
run `cargo test --doc` to check them alone. [SPECIFICATIONS.md](SPECIFICATIONS.md) maps tests to vector sources.

The minimum supported Rust version is 1.87. With rustup's Cargo proxy on PATH:

```text
cargo +1.87 check --locked --all-targets --all-features
```

Release builds select larger vector replays. Explicitly include the ignored
full PQ and RFC 7748 checks when preparing a release:

```text
cargo test --locked --release --lib public_key::hqc -- --include-ignored
cargo test --locked --release --lib public_key::uov -- --include-ignored
cargo test --locked --release --lib ntru -- --include-ignored
cargo test --locked --release --lib rfc7748_section5_2_iter_1m -- --ignored
```

Inspect the reported test counts. A command that selects zero tests is not
validation. Tests for numerical agreement, malformed-input handling and wire
formats answer different questions; a successful round trip alone cannot
establish conformance.

## Documentation changes

Documentation assertions are part of the interface. For a change limited to
Markdown, rustdoc comments and the doctest harness, run:

```text
python3 scripts/check_docs.py
cargo test --locked --doc
cargo test --locked --release --all-features --doc
RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps --all-features
cargo fmt --all -- --check
```

The Python checker has an explicit list of maintained guides. It checks local
Markdown/HTML link targets, Markdown heading fragments, all regular files in the
bibliography inventory, and exact function references in the public-key test
table. It does not fetch external URLs, resolve abbreviated test ranges or
recursively rewrite historical archives. Add new maintained guides to its list.
The Rust examples are included under `cfg(doctest)` in `src/lib.rs`; add new
example-bearing guides there as well. Pseudocode must be fenced as `text`.
Do not turn a broken executable example into `ignore` to make the gate pass.

Review contracts against the actual implementation: parameter and output sizes,
mutation on failure, panic versus returned error, call-boundary state changes,
input ownership and timing at the complete-operation boundary. A compiling happy
path does not validate these claims. Add negative assertions to the example
where they teach the contract, and point to independent KATs for conformance.

Generated reports need their producer updated when changing explanatory text.
Run `Rscript scripts/cipher_randomness.R --self-test` after editing that report's
template. Keep past measurements and build identities intact, and label editorial
clarifications. Do not present a documentation rebuild as a fresh crypto suite,
Miri run, timing experiment or downstream factoring run. If production behavior
changes too, use the relevant broader checks below and the release matrix above.

## Drop tests under Miri

The drop probe reads selected initialized fields before and after an actual
destructor call. Its unsafe contract excludes padding, pointer representations,
inactive enum storage and freed allocations. Zero-initializing storage before
a typed move does not make subsequent padding reads valid. Padded structures
must select field ranges before the read, not slice a whole-object copy later.

Install Miri for a nightly toolchain and run the affected probes:

```text
rustup component add --toolchain nightly miri
cargo +nightly miri test --lib selected_fields_exclude_uninitialized_padding
cargo +nightly miri test --lib unwiped_control_retains_its_bytes
cargo +nightly miri test --lib buffered_keystream_is_zero_after_drop
cargo +nightly miri test --lib drop_leaves_no_secret_bytes_in_the_key
cargo +nightly miri test --lib wiped_on_drop
cargo +nightly miri test --test wipe_behaviour --test wipe_modes
```

These check the observation mechanism and the selected concrete layouts. The
positive control retains a plain array, so the instrument cannot pass merely by
returning zeros. Field-level assertions cover the named secret storage, not
all copies, registers, allocator behavior or swap. Production volatile wiping
and the test-only observer have separate unsafe-code allowlists. The source
policy test scans the repository for additional exceptions. In six modules
with drop probes, it scans only the prefix before the first `#[cfg(test)]`
section: review must also establish that everything after that boundary is
test-only. This text scan is not a Rust parser or a substitute for the crate's
`deny(unsafe_code)` lint.

## Constant-time checks

Install the standard library for the cross targets, then use the compiler whose
assembly is being reviewed:

```text
bash scripts/ct_codegen.sh aarch64-apple-darwin
bash scripts/ct_codegen.sh x86_64-unknown-linux-gnu
bash scripts/ct_codegen.sh aarch64-unknown-linux-gnu
```

The script builds fresh assembly, resolves aliases, and follows each claim's
callees, the functions whose address its code takes among them. For each claim
it lists the conditional branches and the loads that read constant data at a
register index, and compares two counts with the reviewed budgets in
`scripts/ct_budgets/<triple>.txt`: the unclassified branches and the indexed
loads. It refuses a claim that calls or jumps through a pointer its code did
not form. A budget failure requires reading the changed code before changing a
budget. Passing does not prove constant time: every branch condition and every
index still needs review, including backward branches and failure guards, and
the load listing does not follow a table passed to a function or kept on the
stack or the heap. [The timing table](README.md#timing-and-secret-handling)
states the scope and sampling exceptions. In particular, HQC's complete
decapsulation remains variable-time in the key.

[`scripts/ct_timing/RESULTS.md`](scripts/ct_timing/RESULTS.md) records statistical
timing experiments with their input classes and host conditions. Neither those
experiments nor assembly from one compiler certify other builds or machines.

## Auxiliary crates and downstream compatibility

```text
cargo check --locked --manifest-path benchmarks/Cargo.toml --all-targets
cargo check --manifest-path fuzz/Cargo.toml --bins
capi/test.sh
cargo test --release --locked --manifest-path rustls/Cargo.toml
```

[`capi/test.sh`](capi/README.md#tests) needs a C99 and a C++17 compiler. It
replays known answers through the C interface and runs a C and a C++ program
linked with the static library.

The [rustls provider's tests](rustls/README.md#tests) need the `entropy`
checkout beside this repository and a C compiler for their aws-lc-rs peer.
They run TLS 1.3 handshakes between the provider and stock rustls on
aws-lc-rs in both directions. The Wycheproof vectors, the runs against
OpenSSL, Go and GnuTLS, and the sweep of public servers need the network or
other software, and are run by hand as that guide describes.

The two `fast/` crates have platform-specific requirements and separate test
suites. Root `--all-features` exercises the optional ARM SHA-3 path on capable
ARM hosts and its portable fallback elsewhere.

When shared arithmetic changes, also test rump and its downstream repositories
against the intended dependency revisions. The cryptography crate enables rump's
`wipe` feature; factoring's independent rump dependency need not enable it.
Check the actual Cargo feature graph rather than inferring behavior from a
sibling checkout. Factoring's integration tests use shared host locks and must
not run concurrently from multiple worktrees.

Benchmarking is separate from correctness and timing validation. Follow
[BENCHMARKING.md](BENCHMARKING.md), and set `PILOT_OUTPUT_ROOT` when preserving
per-case raw results. Existing benchmark tables describe their recorded source
and host, not an unmeasured newer revision.

## Evidence to retain and how to resolve a failure

| Check | Retain | A failure means |
|---|---|---|
| KAT / interoperability | Source and dependency revisions, command/profile, selected count, log, oracle version | Investigate arithmetic, encoding and profile selection before replacing expected outputs |
| Malformed-input test | Input shape, expected refusal, buffer/state before and after | A parser or operation contract changed; a round trip cannot waive it |
| Miri drop probe | Nightly version, exact test selectors and log | Fix the observation's memory validity or the owned-state wipe; do not read padding/freed allocations to force a result |
| Constant-time assembly | Compiler/target/features, assembly, traversed callees, budget diff | Classify every changed condition and memory index; an unexplained budget increase is not a fix |
| Statistical timing | Input classes, sample count, host/build identity and analysis settings | Investigate at the test's sensitivity; neither significant nor nonsignificant results alone establish a universal claim |
| Downstream compatibility | Resolved feature graph and exact consumer revisions | Find the ownership/API/feature change; keep factoring's optional cryptographic dependencies out of its independent graph |
| Documentation | Doctest results, link/reference report, source review findings | Correct the text or example, or explicitly explain the unsupported behavior |

The [December 1 release review](review/2026-12-01-audit/README.md) is a concrete
example of retained logs and scope. It names the tested tree and does not certify
later commits. Use a new dated record for a new release or changed algorithm;
do not silently attach new claims to an old manifest.
