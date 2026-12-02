# Sweep — 2026-12-01

The symmetric, hash and public-key surfaces of cryptography 0.8.2 on three
hosts: `singerie`, an AMD Ryzen AI Max+ 395; `hathor`, an Arm Cortex-X925; and
`darby`, an Arm Cortex-A76 (Raspberry Pi 5). The published tables carry these
three columns and no others: one release, one Pilot, one preset and one
procedure. The public-key suite includes HQC and UOV.

## Instruments

```bash
export PILOT_PRESET=normal PILOT_CONFIDENCE_LEVEL=0.90 PILOT_SESSION_LIMIT=300
export PILOT_OUTPUT_ROOT=<run>/pilot
taskset -c <core> bash scripts/bench_all.sh         > <host>/symmetric.md
taskset -c <core> bash scripts/bench_all_hash.sh    > <host>/hash.md
taskset -c <core> bash scripts/bench_all_pk_full.sh > <host>/pk.md
```

Pilot `a6e6e77` on all three hosts, with the preset, confidence level and
session limit of every sweep since 2026-09-17. [`run-sweep.sh`](run-sweep.sh)
is what each host ran. It builds the three workload binaries from the named
commit with the default release profile, pins Pilot and every workload process
to one core, keeps that core busy for two seconds before each suite, and
samples the core's frequency fifty times a second from another core.
`PILOT_OUTPUT_ROOT` gives each case a directory of its own for Pilot's raw
readings, which stay on the host.

## Hosts

| Tag | CPU | Benchmark core | OS | Toolchain | Frequency scaling |
|---|---|---|---|---|---|
| `singerie` | AMD Ryzen AI Max+ 395, 16 cores and 32 threads | CPU 9; its sibling thread idle | Linux 7.2.7 (AMD Ryzen AI Developer Platform 1) | rustc 1.100.0 | `amd-pstate-epp`, governor `powersave`, preference `balance_performance` |
| `hathor` | NVIDIA GB10: ten Cortex-X925 and ten Cortex-A725 cores | CPU 9, a Cortex-X925 | Linux 7.0 (Ubuntu 24.04.5) | rustc 1.100.0 | `cppc_cpufreq`, governor `performance` |
| `darby` | Raspberry Pi 5: four Cortex-A76 cores | CPU 3 | Linux 6.18 (Debian 13) | rustc 1.100.0 | `cpufreq-dt`, governor `ondemand` |

All three measured cryptography `4faab92` with rump `87a6e46`. The commits
after it change tests and documents: `a884f9f`, built on `singerie`, gives the
three workload binaries of `singerie/host.txt` byte for byte. `<host>/host.txt`
has the kernel, the scaling settings, the commits and the SHA-256 of each
binary, and `<host>/frequency.txt` is what
[`frequency_summary.py`](frequency_summary.py) prints for the frequency log of
that run; the log itself stays on the host. `singerie` has a resident llama.cpp
server, which used no processor time when sampled; the other two hosts were
idle. The scaling settings were left as found.

| Host | Start | Symmetric | Hash | Public key | Benchmark core while a suite ran |
|---|---|---:|---:|---:|---|
| `singerie` | 23:43 | 89 s | 0.78 s | 359 s | median 5.02 GHz; all but 3 of 19,616 samples within 3% of it |
| `hathor` | 23:53 | 70 s | 1.10 s | 394 s | 3.900 GHz in every one of 20,971 samples |
| `darby` | 23:53 | 174 s | 2.57 s | 1331 s | 2.400 GHz in every one of 69,521 samples |

No case on any host stopped at the session limit. On `singerie` the pinned core
rises from 3.5 GHz to 5.03 GHz over its first quarter second of work, which is
what the two seconds before each suite are for. `darby` reported 60 °C at its
start and 58 °C at its end, and no throttling.

## The CI column

Pilot prints the full width $W$ of the confidence interval, and the `normal`
preset stops when that width is at most 10% of the mean. A time (ms/op) is
averaged arithmetically, and its interval is the mean plus or minus $W/2$. A
rate (MB/s) is averaged as its harmonic mean $H$, the total work over the
total time, and its interval is found from the reciprocals of the readings,
so it is not symmetric about $H$. Its ends are $1/(y + d)$ and $1/(y - d)$
with $y = 1/H$ and $d = W y^2 / (1 + \sqrt{1 + W^2 y^2})$, as Pilot's
`libpilot.h` gives them.

## The merge

```bash
D=bench/sweep-2026-12-01
for pair in "sym symmetric" "hash hash" "pk pk"; do
    set -- $pair
    python3 scripts/merge_pilot_tables.py --mode "$1" \
        --input "Cortex-A76=$D/darby/$2.md" \
        --input "Cortex-X925=$D/hathor/$2.md" \
        --input "Ryzen AI Max+ 395=$D/singerie/$2.md" \
        --out "$D/merged/$2.md"
done
python3 scripts/build_radar_csvs.py --sweep sweep-2026-12-01 \
  --platforms "Cortex-A76,Cortex-X925,Ryzen AI Max+ 395" \
  --columns   "Cortex-A76,Cortex-X925,Ryzen AI Max+ 395"
python3 scripts/generate_platform_radar.py --csv bench/sweep-2026-12-01/csv/<set>.csv \
  --out assets/sweep-2026-12-01-<set>-radar.svg --title "…" --units "…" \
  --legend "Cortex-A76 (Raspberry Pi 5);Cortex-X925 (NVIDIA GB10);Ryzen AI Max+ 395"
python3 scripts/splice_pilot_tables.py SYMMETRIC.md \
  bench/sweep-2026-12-01/merged/symmetric.md bench/sweep-2026-12-01/merged/hash.md
python3 scripts/splice_pilot_tables.py ASYMMETRIC.md bench/sweep-2026-12-01/merged/pk.md
python3 scripts/splice_pilot_tables.py POSTQUANTUM.md bench/sweep-2026-12-01/merged/pk.md \
  --rename "HQC (code-based KEM)=HQC (specification v5.1)"
python3 scripts/compare_pilot_sweeps.py \
  --before bench/sweep-2026-12-01/singerie-before \
  --before bench/sweep-2026-12-01/singerie-before-2 \
  --after bench/sweep-2026-12-01/singerie \
  --before-label 0.8.1 --after-label 0.8.2 \
  --title "0.8.1 and 0.8.2 on the Ryzen AI Max+ 395" --out bench/sweep-2026-12-01/comparison.md
```

## 0.8.1 and 0.8.2 on the Ryzen

`singerie` ran the same procedure twice on one build of `31f0617` (0.8.1), at
19:50 and at 20:15. The tables are in `singerie-before/` and
`singerie-before-2/`, and [comparison.md](comparison.md) lists every case
beside its 0.8.2 reading.

Two runs of the same binaries differ by a median of 0.11% over the symmetric
cases, 0.23% over the hashes and 0.15% over the public-key cases. The largest
differences are 2.9% (`zuc128`), 0.9% (`sha1`) and 6.2% (`dsa_keygen_1024`, a
prime search). Pilot's interval for a case describes one run: in 38 of the 231
cases the second run's interval does not overlap the first's, with the ends of
each interval found as above.

From 0.8.1 to 0.8.2, 64 of the 67 symmetric cases, 11 of the 15 hashes and 112
of the 149 public-key cases are within 2%. Four changes follow from the source:

| Case | 0.8.1 | 0.8.2 | Ratio | Source |
|---|---:|---:|---:|---|
| `rabbit` | 1,234 MB/s | 1,668 MB/s | 1.35 | the keystream is combined with the buffer a slice at a time |
| `salsa20` | 1,014 MB/s | 1,120 MB/s | 1.11 | the same change |
| `rabin_encrypt_1024` | 0.001865 ms | 0.0007931 ms | 0.43 | one squaring and one reduction, where it multiplied |
| `uov_*_pkc_verify`, `uov_*_pkcskc_sign` (eight cases) | | | 0.82 to 0.85 | the public map is expanded with AES-CTR, whose counter increment carries through 64-bit words |

Salsa20's source changed in two loops, and
[`singerie-dc10608/salsa20-loops.txt`](singerie-dc10608/salsa20-loops.txt)
separates them: three builds of `dc10608`, three runs each. The commit as it
stands reads 1,118, 1,122 and 1,120 MB/s. With the block's output words written
by an index loop it reads 1,111, 1,112 and 1,081, and with the keystream
combined a byte at a time by index it reads 1,036, 1,019 and 1,035.

## What a build decided

Other cases moved with the build and not with the code of the primitive. Three
more builds of the 0.8.2 source ran the same procedure on the Ryzen.
`singerie-b3315dc/` is an earlier commit. `singerie-dc10608/` differs from it
in one function, `ct::increment_be`, and from the published `4faab92` in
`primes::key_pair`, GMAC verification, HPKE's sequence check and the homes of
two helpers, `xor_in_place` and `i2osp`. `singerie-one-codegen-unit/` is
`75612df`, whose library is that of `dc10608`, built with `codegen-units = 1`.
Between `dc10608` and `4faab92`, 50 of the 231 cases differ by more than 2%.

| Case | 0.8.1 | `b3315dc` | `dc10608` | `75612df`, one codegen unit | `4faab92` |
|---|---:|---:|---:|---:|---:|
| `x25519_agree` (ms) | 0.03562 | 0.03583 | 0.02775 | 0.02814 | 0.03561 |
| `ripemd160` (MB/s) | 445.1 | 444.3 | 397 | 427.5 | 452.4 |
| `uov_v_classic_keygen` (ms) | 39.11 | 39.44 | 46.75 | 41.29 | 37.8 |
| `ntruhps509_keygen` (ms) | 0.95 | 0.9617 | 1.034 | 1.033 | 0.9609 |
| `ntruees1087ep2_decrypt` (ms) | 0.258 | 0.2585 | 0.2893 | 0.2363 | 0.2889 |
| `serpent256` (MB/s) | 32.64 | 32.58 | 32.62 | 43.26 | 32.56 |
| `speck128_256` (MB/s) | 1,002 | 1,022 | 1,006 | 786.3 | 1,014 |
| `sha3_256` (MB/s) | 601.6 | 616.1 | 618.1 | 557.3 | 617.1 |

X25519 shows the mechanism.
[`singerie/x25519-inner.txt`](singerie/x25519-inner.txt) counts the
instructions of the ladder `x25519_inner` in each binary and its calls to
`fe25519::fe_mul`: 687 instructions and 10 calls in the 0.8.1 binary, 765 and
10 at `b3315dc`, 2,966 and 0 at `dc10608`, where the compiler inlined the
multiplication, and 705 and 10 at `4faab92`. `x25519_agree` reads 0.02775 ms
with the multiplication inlined and 0.03561 ms with it called. The Cortex-X925
shows the same steps: 0.03747 ms in `hathor-b3315dc/`, 0.02807 ms in
`hathor-dc10608/` and 0.03735 ms in `hathor/`. None of these commits changed
the ladder or the field arithmetic.

The default release profile divides the crate into sixteen codegen units, and
which functions share a unit, and so what is inlined into what, shifts with an
edit elsewhere in the crate. One codegen unit is not uniformly better: in that
build Serpent gains and Speck-128/256 and SHA-3 lose. The published tables are
of the default profile, the one a dependent crate gets.

## The two runs of `dc10608`

`singerie` ran the whole procedure twice at `dc10608`, at 21:20 and at 22:40
(`singerie-dc10608-first/` and `singerie-dc10608/`). In the first run `seed`
read 64.3 MB/s and in the second 85.13 MB/s, from the same `pilot_cipher` (the
SHA-256 in the two `host.txt` files). Every one of the first run's 50 rounds
lies between 63.68 and 64.46 MB/s and every one of the second's 54 between
84.40 and 85.42 (`seed-readings.csv` in each directory), and the benchmark core
did not fall below 5.000 GHz during the first run's symmetric suite, so the
reading is not a frequency fault. `singerie-37e6fb8/` is a third run of the
same `pilot_cipher`, at 20:57 from a commit whose cipher and hash binaries are
byte for byte those of `dc10608`: `seed` read 85.07 MB/s there, and it reads
85.13 MB/s in the published run. The cause of the one reading was not found.
The other 230 cases of the two runs differ by a median of 0.12% and by at most
4.9% (`dsa_keygen_1024`).
