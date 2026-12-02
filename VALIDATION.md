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
makes unavailable interoperability checks fail instead of skip. README and
manual examples run as doctests in `cargo test`; run `cargo test --doc` to check
them alone. [SPECIFICATIONS.md](SPECIFICATIONS.md) maps tests to vector sources.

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
cargo +nightly miri test --lib state_is_zero_after_drop
cargo +nightly miri test --lib drop_leaves_no_secret_bytes_in_the_key
cargo +nightly miri test --lib wiped_on_drop
cargo +nightly miri test --test wipe_behaviour --test wipe_modes
```

These check the observation mechanism and the selected concrete layouts. The
positive control retains a plain array, so the instrument cannot pass merely by
returning zeros. Field-level assertions cover the named secret storage, not
all copies, registers, allocator behavior or swap. Production volatile wiping
and the test-only observer have separate unsafe-code allowlists; the source
policy test checks that production exceptions remain confined.

## Constant-time checks

Install the standard library for the cross targets, then use the compiler whose
assembly is being reviewed:

```text
bash scripts/ct_codegen.sh aarch64-apple-darwin
bash scripts/ct_codegen.sh x86_64-unknown-linux-gnu
bash scripts/ct_codegen.sh aarch64-unknown-linux-gnu
```

The script builds fresh assembly, resolves aliases, follows selected callees and
compares branch counts with reviewed budgets. A budget failure requires reading
the changed code before changing a budget. Passing does not prove constant time:
branch conditions and memory indices still need review, including backward
branches and failure guards. [The timing table](README.md#timing-and-secret-handling)
states the scope and sampling exceptions. In particular, HQC's complete
decapsulation remains variable-time in the key.

[`scripts/ct_timing/RESULTS.md`](scripts/ct_timing/RESULTS.md) records statistical
timing experiments with their input classes and host conditions. Neither those
experiments nor assembly from one compiler certify other builds or machines.

## Auxiliary crates and downstream compatibility

```text
cargo check --locked --manifest-path benchmarks/Cargo.toml --all-targets
cargo check --manifest-path fuzz/Cargo.toml --bins
```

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
