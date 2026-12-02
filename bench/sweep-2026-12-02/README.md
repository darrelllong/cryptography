# Sweep of 2026-12-02

The symmetric, hash and public-key surfaces of cryptography 0.9.0 on three
hosts: `singerie`, an AMD Ryzen AI Max+ 395; `hathor`, an Arm Cortex-X925; and
`darby`, an Arm Cortex-A76 (Raspberry Pi 5). The tables of the guides are
these runs. The instruments and the procedure are those of
[the sweep of 2026-12-01](../sweep-2026-12-01/README.md): Pilot `a6e6e77` with
the `normal` preset, a confidence level of 0.90 and a session limit of 300 s,
each suite pinned to one core by
[`run-sweep.sh`](../sweep-2026-12-01/run-sweep.sh).

## Hosts

| Tag | CPU | Benchmark core | OS | Toolchain | Frequency scaling |
|---|---|---|---|---|---|
| `singerie` | AMD Ryzen AI Max+ 395, 16 cores and 32 threads | CPU 9; its sibling thread idle | Linux 7.2.7 (AMD Ryzen AI Developer Platform 1) | rustc 1.100.0 | `amd-pstate-epp`, governor `powersave`, preference `balance_performance` |
| `hathor` | NVIDIA GB10: ten Cortex-X925 and ten Cortex-A725 cores | CPU 9, a Cortex-X925 | Linux 7.0 (Ubuntu 24.04.5) | rustc 1.100.0 | `cppc_cpufreq`, governor `performance` |
| `darby` | Raspberry Pi 5: four Cortex-A76 cores | CPU 3 | Linux 6.18 (Debian 13) | rustc 1.100.0 | `cpufreq-dt`, governor `ondemand` |

All three measured cryptography `833856a` with rump `87a6e46`.
`<host>/host.txt` has the kernel, the scaling settings, the commits and the
SHA-256 of each binary, and `<host>/frequency.txt` is what
[`frequency_summary.py`](../sweep-2026-12-01/frequency_summary.py) prints for
the frequency log of that run.

| Host | Start | Symmetric | Hash | Public key | Benchmark core while a suite ran |
|---|---|---:|---:|---:|---|
| `singerie` | 13:08 | 72 s | 0.75 s | 386 s | median 5.02 GHz; all but 28 of 20,120 samples within 3% of it |
| `hathor` | 13:08 | 134 s | 0.94 s | 386 s | median 3.90 GHz; all 23,328 samples within 3% of it |
| `darby` | 13:16 | 176 s | 2.27 s | 1354 s | median 2.40 GHz; all 70,726 samples within 3% of it |

No case on any host stopped at the session limit.

## Against the sweep of 2026-12-01

The earlier sweep measured `4faab92`. Each case's reading here over its
reading there, as a ratio of speeds:

| Host | Cases | Within 2% | Beyond 5% |
|---|---:|---:|---:|
| Ryzen AI Max+ 395 | 231 | 177 | 36 |
| Cortex-X925 | 231 | 196 | 18 |
| Cortex-A76 | 231 | 176 | 23 |

[comparison.md](comparison.md) lists every case on the Ryzen. The cases that
moved by more than 5% on all three hosts, faster above 1:

| Case | Ryzen AI Max+ 395 | Cortex-X925 | Cortex-A76 | What changed |
|---|---:|---:|---:|---|
| `edwards_elgamal_decrypt` | 0.42 | 0.41 | 0.42 | `decrypt_point` validates both points against the key's curve |
| `grasshopperct` | 0.74 | 0.71 | 0.51 | each product of the linear transformation passes a barrier |
| `aes256ct` | 0.92 | 0.70 | 0.86 | the column doubling passes a barrier |
| `aes192ct` | 0.92 | 0.70 | 0.86 | the column doubling passes a barrier |
| `aes128ct` | 0.92 | 0.70 | 0.85 | the column doubling passes a barrier |
| `ed25519_keygen` | 1.09 | 1.12 | 1.12 | `fe25519::fe_mul` is inline in the group operations |
| `ed25519_sign` | 1.12 | 1.13 | 1.14 | `fe25519::fe_mul` is inline in the group operations |
| `x25519_keygen` | 1.28 | 1.33 | 1.25 | `fe25519::fe_mul` is inline in the ladder |
| `x25519_scalar_mult` | 1.29 | 1.35 | 1.25 | `fe25519::fe_mul` is inline in the ladder |
| `x25519_agree` | 1.29 | 1.34 | 1.25 | `fe25519::fe_mul` is inline in the ladder |
| `x25519_scalar_mult_base` | 1.29 | 1.34 | 1.25 | `fe25519::fe_mul` is inline in the ladder |

37 more cases moved by more than 5% on one or two hosts and not on all
three, which is what two builds of nearly the same source do
([the earlier record](../sweep-2026-12-01/README.md#what-a-build-decided)).

[`singerie/x25519-inner.txt`](singerie/x25519-inner.txt) counts the ladder
`x25519_inner` in the two binaries: 705 instructions and 10 calls to
`fe25519::fe_mul` at `4faab92`, 2,966 instructions and 0 calls at
`833856a`. `<host>/fe-mul-inlining.txt` is the measurement behind the
attribute: three builds of `473edd4`, as committed, with `#[inline]` and with
`#[inline(always)]`, three interleaved runs of five cases each.

## Files

- `<host>/symmetric.md`, `hash.md`, `pk.md`: the tables as the drivers print
  them; `merged/` joins the three hosts, and `csv/` is the input of the radar
  charts under `assets/`.
- `hathor/keystream_sizes.txt`: the ChaCha20 keystream-size benchmark of
  `benchmarks/`, at the same commit.
- `comparison.md`: `scripts/compare_pilot_sweeps.py` over
  `../sweep-2026-12-01/singerie` and `singerie`.
