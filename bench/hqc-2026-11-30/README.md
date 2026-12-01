# HQC benchmark, November 30, 2026

Measurements of the reviewed HQC v5.1 implementation, including secret-buffer
wiping. All nine Pilot sessions exited successfully and met their stopping
criteria. Pilot chose 50 rounds for eight cases and 184 for HQC-5 encapsulation.

- Host: `baase`, NVIDIA GB10 Cortex-X925, Linux aarch64, CPU 9, performance governor.
- Rust: 1.100.0, LLVM 23.1.5; `cargo build --release --bin pilot_pk`, default features.
- Cryptography: `ae110026e1ee472fe18c6862ed7c6cbc003b4db9`.
- rust-mp: `87a6e46b12d6cd2202c71340bb601133cbbd264e`.
- Pilot: `a6e6e7739bb6a01725a6001a10bcfd5ac69d57d3`.
- Pilot settings: normal preset, confidence level 0.90, session limit 300 seconds.
- `PILOT_PK_ITERS_PERCENT=25`: 60, 20, and 10 operations per batch at HQC-1,
  HQC-3, and HQC-5. Encapsulation reuses one public key within each timed batch,
  amortizing public-key expansion. Decapsulation reuses a ciphertext within each batch.

The run began at 2026-12-01 05:41 UTC, November 30 in Pacific time.
`results.tar.gz` preserves the original `run.sh`, `identity.txt`, build log,
per-session logs and exit statuses, and Pilot's exported data directories.
The executable is omitted; its SHA-256 is recorded in `identity.txt` along
with the HQC source and Cargo lockfile hashes.

`results.csv` transcribes the means and full 90% confidence interval widths
from Pilot's console summaries. Its half-width column is the full width
divided by two, for the blog's mean ± presentation. The original CSV exports
in the archive retain additional precision. `POSTQUANTUM.md` uses full widths.

To inspect the raw records, extract the archive into an empty directory:

```sh
mkdir raw
tar -xzf results.tar.gz -C raw
```
