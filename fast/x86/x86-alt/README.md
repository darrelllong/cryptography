# x86 Alternative Kernels

Opt-in x86_64 acceleration kernels that are isolated from baseline `src/`.

Current kernels:

- AES-128 (AES-NI)
- AES-256 (AES-NI)
- GHASH multiply (PCLMULQDQ)

Usage:

```bash
bash fast/x86/scripts/run_alt_suite.sh
```

## API and build boundaries

From the repository root on x86/x86_64:

```sh
cargo test --manifest-path fast/x86/x86-alt/Cargo.toml
```

AES constructors check AES-NI and return `MissingAesFeature` when it is absent.
Block methods take exactly 16 bytes; buffer methods reject lengths that are not
multiples of 16 with `InvalidLength`. They perform raw block transformations,
not padding or authenticated encryption. GHASH separately requires PCLMULQDQ.
Check each wrapper's support contract before interpreting benchmark output.

The [shared code](../../shared/) supplies portable AES key expansion, GHASH
reference arithmetic, deterministic test inputs and the comparison driver for
both architecture crates. Intrinsic parity with that reference and a measured
speedup are separate claims. The root crate does not select these experimental
AES/GHASH types automatically, and their measurements do not describe its
portable `Ct` implementations. See [the parent workflow](../README.md) and
[benchmark conventions](../../../BENCHMARKING.md) before publishing a result.
