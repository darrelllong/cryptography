# bin

Binary utilities for benchmarking, piloting, and statistical testing.

These are not part of the library API.  They exist to exercise the library
from the outside, produce benchmark data, and sanity-check implementations
interactively.

| File | Purpose |
|------|---------|
| `bench_public_key.rs` | Exploratory latency (ms/op) for the classical public-key operations listed in its source; takes the modulus size and optional `--skip-*` flags |
| `cipher_encrypt.rs` | Driver for the R randomness battery (`scripts/cipher_randomness.R`): `cipher_encrypt <name> < plaintext > ciphertext` encrypts stdin under one of the battery's 34 cipher names — block ciphers in CTR mode, stream ciphers in native keystream mode — with a fresh `/dev/urandom` key and IV that are never emitted; statistical use only. No or an unknown name lists the names on stderr and exits 2 |
| `pilot_cipher.rs` | Throughput driver for symmetric ciphers (`pilot_cipher <name>` prints MB/s); driven by `pilot-bench` via `scripts/bench_all.sh` |
| `pilot_hash.rs` | Throughput driver for hashes and XOFs (`pilot_hash <name>` prints MB/s); driven by `scripts/bench_all_hash.sh` |
| `pilot_pk.rs` | Latency driver for public-key operations (`pilot_pk <operation>` prints ms/op); driven by `scripts/bench_all_pk*.sh` |
| `pilot_sm4.rs` | Minimal SM4 ECB throughput driver kept as a smoke check for the table-driven path |
| `profile_ct_anf.rs` | Profiles constant-time ANF S-box helper activity per cipher (build with `--features ct_profile`) |

## Running

```sh
# Run a specific binary
cargo run --release --bin pilot_cipher -- aes128

# Public-key latency table
cargo run --release --bin bench_public_key -- 2048
```

Run commands from the repository root. Each `pilot_*` workload prints one
numeric observation on stdout; Pilot invokes it repeatedly to estimate a mean
and confidence interval. The sweep scripts wrap those observations in Markdown
tables. A single invocation is a workload smoke check, not a publication-quality
estimate.

## Reproduce an observation without changing its meaning

```sh
cargo build --release --bin pilot_cipher --bin pilot_hash --bin pilot_pk
PILOT_CIPHER_BYTES=262144 ./target/release/pilot_cipher aes128ct
PILOT_HASH_BYTES=262144 ./target/release/pilot_hash sha256
PILOT_PK_SEED=example PILOT_PK_ITERS_PERCENT=25 ./target/release/pilot_pk hqc_1_decaps
```

`PILOT_PK_SEED` pins the benchmark's deterministic randomness for comparison.
Without it the driver mixes process/time material to vary trajectories; this is
benchmark seeding, **not cryptographic OS entropy**. Key generation includes
sampling work. Encapsulation, decapsulation, signing and verification drivers
prepare their keys/input outside the timed operation as shown in `pilot_pk.rs`;
check each case before comparing it to a differently scoped benchmark.

Published sweeps use [BENCHMARKING.md](../../BENCHMARKING.md)'s Pilot workflow.
Keep the executable/build identity, dependency revision, CPU affinity, workload
size, preset and seed policy with the output. Throughput uses MB/s and latency
uses ms/op; a table's CI column is the **full** confidence-interval width.
Preserve per-case raw results with `PILOT_OUTPUT_ROOT`, and label unconverged
cases instead of presenting them as equally precise estimates.

## Statistical driver is intentionally irreversible

`cipher_encrypt` reads an entire input and returns equally many ciphertext
bytes. It discards the fresh OS-random key and IV, so the output cannot serve as
an encrypted file that the caller later decrypts. It belongs to the R battery's
sampling experiment only. Do not use it for key generation or application data
storage. The library itself does not obtain OS entropy.

The generated [randomness report](../../R-REPORT.md) names its exact source,
executable and samples. Passing selected statistical tests is not a security
proof; a failure also needs interpretation at the test's significance level.
The report script has a self-test for decision, caching and output rules:

```sh
Rscript scripts/cipher_randomness.R --self-test
```
