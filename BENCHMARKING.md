# Benchmarking

The crate is measured in four ways. Each answers a different question and has
its own tools.

| Question | Tool | Result |
|---|---|---|
| How fast is each primitive on a host? | [pilot-bench](https://github.com/darrelllong/pilot-bench) driving `pilot_cipher`, `pilot_hash` and `pilot_pk` | a sweep record under [`bench/`](bench/), and from it the tables and radar charts of [SYMMETRIC.md](SYMMETRIC.md), [ASYMMETRIC.md](ASYMMETRIC.md) and [POSTQUANTUM.md](POSTQUANTUM.md) |
| What does one call cost at a given size? | criterion, in the [`benchmarks/`](benchmarks/) crate | criterion's output, kept in the sweep record that quotes it |
| How much faster is a hardware kernel than the portable code? | the comparator binaries under [`fast/`](fast/) | `fast/*/results/` |
| How does a reference implementation time on the same host? | `scripts/bench_mlkem_ref.sh`, `scripts/bench_mldsa_ref.sh` | standard output |

The current sweep record is
[bench/sweep-2026-12-02](bench/sweep-2026-12-02/README.md), measured by the
procedure that [bench/sweep-2026-12-01](bench/sweep-2026-12-01/README.md)
records. Multiprecision
kernels are measured in [rump](https://github.com/darrelllong/rump), which
owns that code.

## The workload binaries

`src/bin/pilot_cipher.rs`, `pilot_hash.rs` and `pilot_pk.rs` each take one case
name and print one number. One process is one reading: Pilot runs the process
again for the next one.

### `pilot_cipher <name>`

The buffer is `PILOT_CIPHER_BYTES` long (default 262,144). A block cipher
uses the whole blocks of it, and at least one block. Every byte of the buffer
is written before the clock starts, so its pages are mapped by then.

- A block cipher is keyed before the clock starts. The timed region is one
  `BlockCipher::encrypt` call per block, in place, over the buffer: 16,384
  calls for a 128-bit block at the default size.
- A stream cipher is constructed inside the timed region and makes one
  `apply_keystream` or `fill` call over the whole buffer.

The number printed is bytes over seconds over 10^6, so a megabyte is 10^6
bytes. Keys are fixed (`0x01` repeated, except that DES and TDEA use keys
their weak-key checks accept) and nonces are zero.

### `pilot_hash <name>`

The buffer is `PILOT_HASH_BYTES` long (default 262,144) and is written before
the clock starts; the hasher is constructed before it too. For a digest the
timed region is one `update` over the buffer, the allocation of the output
and one `finalize_into`. For an XOF the output is allocated first, and the
timed region is one `update` and one `squeeze` of `PILOT_HASH_XOF_OUT` bytes
(default 32). The number printed is megabytes of input per second.

### `pilot_pk <operation>`

The process seeds an AES-256 CTR_DRBG, makes whatever the operation needs (a
key pair, a ciphertext, a signature), starts the clock, runs the operation $n$
times and prints the mean in milliseconds. A key-generation case generates a
new key on each of the $n$ iterations.

$n$ is the case's base count scaled by `PILOT_PK_ITERS_PERCENT` (1 to 100,
default 25) and rounded up. The base counts are in the
[table of cases](#pilot_pk-cases): 3 for `rsa_keygen_2048`, 5,000 for
`rabin_encrypt_1024`, more for a cheaper operation.

The seed is the SHA-384 digest of the time and the process identifier. Each
process therefore takes its own path through the rejection loop of ML-DSA
signing and the prime searches of key generation, and the mean over rounds is
a mean over those paths. `PILOT_PK_SEED=<string>` puts the string in place of
the time and process identifier, so that every process follows one path.

## Building

Pilot needs a C++ compiler, CMake 3.14 or later and Boost 1.74 or later.

```bash
git clone https://github.com/darrelllong/pilot-bench.git ~/pilot-bench
cmake -S ~/pilot-bench -B ~/pilot-bench/build -DCMAKE_BUILD_TYPE=Release -DWITH_TUI=OFF
cmake --build ~/pilot-bench/build --parallel --target bench
```

The command-line tool is then `~/pilot-bench/build/cli/bench`. The workloads
build with the crate's release profile:

```bash
cargo build --release --bin pilot_cipher --bin pilot_hash --bin pilot_pk
```

## Running a suite

```bash
bash scripts/bench_all.sh          > symmetric.md   # 67 cipher cases, MB/s
bash scripts/bench_all_hash.sh     > hash.md        # 15 hash and XOF cases, MB/s
bash scripts/bench_all_pk_full.sh  > pk.md          # 149 public-key cases, ms/op
bash scripts/bench_all_pk.sh                        # 84 of the 149
bash scripts/bench_ees_only.sh 443ep1               # one NTRUEncrypt parameter set
```

Each script runs its cases one after another and writes Markdown tables to
standard output, one `###` section per family. `bench_all_pk.sh` leaves out
the finite-field cases, RSA, X25519, X448 and NTRUEncrypt. A case whose Pilot
run fails stops the script, with Pilot's output on standard error.

The scripts read these variables:

| Variable | Default | Meaning |
|---|---|---|
| `PILOT_BENCH_CLI` | `~/pilot-bench/build/cli/bench` | the Pilot command-line tool |
| `PILOT_CIPHER_BIN`, `PILOT_HASH_BIN`, `PILOT_PK_BIN` | `target/release/pilot_*` | the workload binaries |
| `PILOT_PRESET` | `quick` | Pilot's stopping rule (below) |
| `PILOT_CONFIDENCE_LEVEL` | unset: Pilot's 0.95 | the level of the interval, in (0, 1); the table header prints it |
| `PILOT_SESSION_LIMIT` | `600` | seconds one case may run |
| `PILOT_OUTPUT_ROOT` | unset | a directory under which each case keeps Pilot's raw readings in a subdirectory of its own name. Unset, Pilot names its directory by the second it started, and two cases that start within one second share one. |
| `PILOT_CIPHER_BYTES`, `PILOT_HASH_BYTES` | `262144` | bytes per round |
| `PILOT_HASH_XOF_OUT` | `32` | bytes squeezed per XOF round |
| `PILOT_PK_ITERS_PERCENT` | `25` | percentage of each base iteration count |
| `PILOT_PK_SEED` | unset | pins the DRBG seed of `pilot_pk` |

Pilot's presets:

| Preset | Stops when the interval's width is at most | Autocorrelation limit | Minimum sample |
|---|---:|---:|---:|
| `quick` | 20% of the mean | 0.8 | 30 |
| `normal` | 10% of the mean | 0.2 | 50 |
| `strict` | 10% of the mean | 0.1 | 200 |

## Reading a table

```
| Cipher               | Block |   Key |   MB/s   | CI width (90%) | Runs  |
| aes128               |   128 |   128 |    534.8 |    3.539 |    50 |
```

- **MB/s** or **ms/op** is Pilot's mean of the readings. A throughput is
  declared to Pilot as a rate, which it averages by the harmonic mean: the
  total work over the total time. A latency is declared as an ordinary value
  and averaged arithmetically.
- **CI width** is the full width $W$ of the confidence interval at the level
  in the header. For a latency the interval is the mean plus or minus $W/2$.
  For a throughput Pilot finds the interval from the reciprocals of the
  readings, so it is not symmetric about the harmonic mean $H$: its ends are
  $1/(y + d)$ and $1/(y - d)$, with $y = 1/H$ and
  $d = W y^2 / (1 + \sqrt{1 + W^2 y^2})$ (Pilot's `libpilot.h`).
- **Runs** is the number of rounds Pilot ran before it stopped.
- **`(limit)`** after the run count marks a case that reached
  `PILOT_SESSION_LIMIT` before its interval reached the preset's target. The
  mean and the width are those of the rounds it ran.

The cases that search for primes are the ones that approach the limit:
`rsa_keygen_*`, `dsa_keygen_1024`, `elgamal_keygen_1024` and the key
generation of Paillier, Cocks, Rabin and Schmidt-Samoa. Their timing has a
long tail, so they need several times the minimum number of rounds. In the
sweep of 2026-12-01 `elgamal_keygen_1024` took 371 to 416 rounds on the three
hosts and none stopped at the limit.

Records before 2026-09-28 print the same width under a `±CI` heading.

## A sweep for publication

The tables in the guides come from one sweep: every host at one commit of the
crate, one commit of Pilot, one preset and one procedure.

1. Use `PILOT_PRESET=normal`, `PILOT_CONFIDENCE_LEVEL=0.90` and
   `PILOT_SESSION_LIMIT=300`, and set `PILOT_OUTPUT_ROOT`.
2. Pin the whole script to one core (`taskset -c <core> bash
   scripts/bench_all.sh`) and leave that core's sibling thread idle.
3. Keep the core busy for two seconds before each suite. A core under a
   governor other than `performance` starts below its working frequency: on
   the Ryzen it takes a quarter of a second of work to rise from 3.5 GHz to
   5.03 GHz.
4. Log the core's frequency from another core while the suites run.
5. Record the host with the tables: the kernel, the scaling driver and
   governor, `rustc --version`, the commits of cryptography, rump and Pilot,
   and the SHA-256 of each workload binary.

[`bench/sweep-2026-12-01/run-sweep.sh`](bench/sweep-2026-12-01/run-sweep.sh)
does all five for a Linux host and is the script to start the next sweep
from. It builds the binaries from a named commit, takes the driver scripts
from a second named commit, and writes `symmetric.md`, `hash.md`, `pk.md`,
`host.txt`, the frequency log and each suite's wall-clock time into one
directory. It needs Linux: `taskset` and the cpufreq files of sysfs.

Before a run is published:

- no row carries `(limit)`, and the three `.stderr` files are empty;
- the frequency log is flat while each suite ran;
- a case that differs from the previous record by more than the
  [spread between runs](#how-far-two-numbers-differ) is looked at before it
  is printed. If the whole suite is run again on that host, both runs go
  into the record and the record says which one the tables are.

## From the hosts' tables to the documents

Each host's files go into `bench/sweep-<date>/<host>/`. The scripts below turn
them into what the guides print.

```bash
D=bench/sweep-2026-12-02

# 1. One table per family with a column group per host.
for pair in "sym symmetric" "hash hash" "pk pk"; do
    set -- $pair
    python3 scripts/merge_pilot_tables.py --mode "$1" \
        --input "Cortex-A76=$D/darby/$2.md" \
        --input "Cortex-X925=$D/hathor/$2.md" \
        --input "Ryzen AI Max+ 395=$D/singerie/$2.md" \
        --out "$D/merged/$2.md"
done

# 2. The merged tables into the guides, by section heading.
python3 scripts/splice_pilot_tables.py SYMMETRIC.md $D/merged/symmetric.md $D/merged/hash.md
python3 scripts/splice_pilot_tables.py ASYMMETRIC.md $D/merged/pk.md
python3 scripts/splice_pilot_tables.py POSTQUANTUM.md $D/merged/pk.md \
    --rename "HQC (code-based KEM)=HQC (specification v5.1)"

# 3. The radar charts: a CSV per chart, then an SVG per CSV.
P="Cortex-A76,Cortex-X925,Ryzen AI Max+ 395"
python3 scripts/build_radar_csvs.py --sweep sweep-2026-12-02 --platforms "$P" --columns "$P"
python3 scripts/generate_platform_radar.py --csv $D/csv/symmetric.csv \
    --out assets/sweep-2026-12-02-symmetric-radar.svg \
    --title "Symmetric throughput (2026-12-02)" --units "MB/s" \
    --legend "Cortex-A76 (Raspberry Pi 5);Cortex-X925 (NVIDIA GB10);Ryzen AI Max+ 395"

# 4. One sweep against the last, case by case, on one host.
python3 scripts/compare_pilot_sweeps.py \
    --before bench/sweep-2026-12-01/singerie --after $D/singerie \
    --before-label 4faab92 --after-label 833856a \
    --title "4faab92 and 833856a (0.9.0) on the Ryzen AI Max+ 395" --out $D/comparison.md

# 5. Links, anchors and file references of every guide.
python3 scripts/check_docs.py
```

`merge_pilot_tables.py` takes the column order from the order of its `--input`
flags and prints `n/a` where a host has no row. Under each heading whose
title a merged file also has, `splice_pilot_tables.py` replaces the table
whose header has a `CI width` column, and it reports the titles it did not
find. `build_radar_csvs.py` writes
`symmetric`, `hash`, `pk_rsa_ec`, `pk_pq`, `pk_mlkem`, `pk_mldsa` and `pk_ntru`
CSVs into `bench/sweep-<date>/csv/`; a public-key chart plots operations per
second, the reciprocal of ms/op. Each radial axis is logarithmic.

The prose of a performance section quotes figures from its tables. After a
splice every quoted figure is read again from the merged tables, and each
comparison the text makes (which of two cases is faster, by what ratio, on
which hosts) is recomputed from them.

## How far two numbers differ

Pilot's interval describes the rounds of one run. Two things move a number
that the interval does not cover, and the sweep record of 2026-12-01 measures
both on the Ryzen AI Max+ 395.

**A second run of the same binaries.** Over the 231 cases the two runs differ
by a median of 0.11% (symmetric), 0.23% (hash) and 0.15% (public key), and by
at most 2.9% for a symmetric case and 6.2% for a prime search. In 38 of the
231 cases the two runs' intervals do not overlap.

**A build of nearly the same source.** The release profile compiles the crate
in sixteen code-generation units, and an edit to one function can change what
the compiler inlines in another. Two commits of December 1 that differ in no line of
X25519 read `x25519_agree` at 0.02775 ms and at 0.03561 ms: the compiler
inlined the field multiplication into the ladder in the first and called it in
the second. Between those two commits 50 of the 231 cases differ by more than
2%. [That record](bench/sweep-2026-12-01/README.md#what-a-build-decided) lists
the largest and the instruction counts behind the X25519 one, and
`fe25519::fe_mul` has been `#[inline]` since.

A difference between two releases is therefore read against a second run of
the older build, which is what `compare_pilot_sweeps.py` does when it is
given two `--before` directories, and a case that moved is traced to a source
change before the text attributes it to one.

## Case names

### `pilot_cipher` cases

| Family | Names |
|---|---|
| AES | `aes128`, `aes192`, `aes256`, and each with `ct` appended |
| Camellia | `camellia128`, `camellia192`, `camellia256`, and each with `ct` |
| CAST-128 | `cast128`, `cast128ct` (`cast5`, `cast5ct` are accepted too) |
| DES, TDEA | `des`, `desct`, `3des`, `3desct` |
| Grasshopper | `grasshopper`, `grasshopperct` |
| Magma | `magma`, `magmact` |
| PRESENT | `present80`, `present128`, and each with `ct` |
| SEED | `seed`, `seedct` |
| Serpent | `serpent128`, `serpent192`, `serpent256` |
| SM4 | `sm4`, `sm4ct` |
| Twofish | `twofish128`, `twofish192`, `twofish256`, and each with `ct` |
| Simon | `simon32_64`, `simon48_72`, `simon48_96`, `simon64_96`, `simon64_128`, `simon96_96`, `simon96_144`, `simon128_128`, `simon128_192`, `simon128_256` |
| Speck | `speck32_64`, `speck48_72`, `speck48_96`, `speck64_96`, `speck64_128`, `speck96_96`, `speck96_144`, `speck128_128`, `speck128_192`, `speck128_256` |
| Stream | `chacha20`, `xchacha20`, `salsa20`, `rabbit`, `snow3g`, `snow3gct`, `zuc128`, `zuc128ct` |

`bench_all.sh` runs these 67. The binary also accepts `serpent128ct`,
`serpent192ct` and `serpent256ct`, which name the same bitsliced code as the
plain Serpent names and are not run. Simon and Speck have no `Ct` type.

### `pilot_hash` cases

| Family | Names |
|---|---|
| MD5, SHA-1, RIPEMD-160 | `md5`, `sha1`, `ripemd160` |
| SHA-2 | `sha224`, `sha256`, `sha384`, `sha512`, `sha512_224`, `sha512_256` |
| SHA-3 | `sha3_224`, `sha3_256`, `sha3_384`, `sha3_512` |
| SHAKE | `shake128`, `shake256` |

### `pilot_pk` cases

Messages are 32 bytes unless the row says otherwise. Base iterations are
listed in the order of the operations.

| Cases | Operation | Base iterations |
|---|---|---|
| `ecdsa_keygen`, `ecdsa_sign`, `ecdsa_verify` | ECDSA on P-256 with SHA-256 | 1000, 1000, 500 |
| `ecdh_keygen`, `ecdh_agree`, `ecdh_serialize` | ECDH on P-256: a key pair, the shared x-coordinate, the public key as wire bytes | 1000 each |
| `ecies_keygen`, `ecies_encrypt`, `ecies_decrypt` | ECIES on P-256 with `EciesSetup::RECOMMENDED` | 1000, 500, 500 |
| `ec_elgamal_keygen`, `ec_elgamal_encrypt`, `ec_elgamal_decrypt` | EC ElGamal on P-256, 16-byte message | 1000, 500, 500 |
| `ed25519_keygen`, `ed25519_sign`, `ed25519_verify` | Ed25519 | 1000 each |
| `edwards_dh_keygen`, `edwards_dh_agree`, `edwards_dh_serialize` | Diffie-Hellman on the Ed25519 curve: a key pair, the shared point compressed, the public key as wire bytes | 1000 each |
| `edwards_elgamal_keygen`, `edwards_elgamal_encrypt`, `edwards_elgamal_decrypt` | ElGamal in the exponent on the Ed25519 curve: encrypts the integer 7 and decrypts with a search bound of 32 | 1000, 500, 500 |
| `x25519_keygen`, `x25519_agree`, `x25519_scalar_mult_base`, `x25519_scalar_mult` | X25519 (RFC 7748) | 2000 each |
| `x448_keygen`, `x448_agree`, `x448_scalar_mult_base`, `x448_scalar_mult` | X448 (RFC 7748) | 500 each |
| `rsa_keygen_1024`, `rsa_encrypt_1024`, `rsa_decrypt_1024`, `rsa_sign_1024`, `rsa_verify_1024` | RSAES-OAEP and RSASSA-PSS with SHA-256 and a 32-byte salt | 10, 1000, 100, 100, 1000 |
| `rsa_keygen_2048`, `rsa_encrypt_2048`, `rsa_decrypt_2048`, `rsa_sign_2048`, `rsa_verify_2048` | the same at 2048 bits | 3, 500, 20, 20, 200 |
| `dsa_keygen_1024`, `dsa_sign_1024`, `dsa_verify_1024` | DSA with SHA-256 over FIPS 186-4 domain parameters, $L = 1024$, $N = 160$; `keygen` generates the parameters and then a key pair | 10, 100, 100 |
| `elgamal_keygen_1024`, `elgamal_encrypt_1024`, `elgamal_decrypt_1024` | ElGamal over a group of the same size; `keygen` generates the group and then a key pair | 5, 100, 100 |
| `paillier_keygen_1024`, `paillier_encrypt_1024`, `paillier_decrypt_1024`, `paillier_rerandomize_1024`, `paillier_add_1024` | Paillier with a 1024-bit modulus; `add` is the product of two ciphertexts that decrypts to the sum | 20, 30, 30, 50, 2000 |
| `cocks_keygen_1024`, `cocks_encrypt_1024`, `cocks_decrypt_1024` | Cocks | 20, 300, 1500 |
| `rabin_keygen_1024`, `rabin_encrypt_1024`, `rabin_decrypt_1024` | Rabin | 20, 5000, 200 |
| `schmidt_samoa_keygen_1024`, `schmidt_samoa_encrypt_1024`, `schmidt_samoa_decrypt_1024` | Schmidt-Samoa | 20, 300, 1000 |
| `mlkem<512\|768\|1024>_<keygen\|encaps\|decaps>` | ML-KEM (FIPS 203) | 200, 120, 80 by parameter set |
| `mldsa<44\|65\|87>_<keygen\|sign\|verify>` | ML-DSA (FIPS 204) | 120, 80, 60 by parameter set; `sign` runs four times as many |
| `ntruhps<509\|677\|821>_<keygen\|encaps\|decaps>`, `ntruhrss701_<keygen\|encaps\|decaps>` | NTRU (round 3) | 80, 60, 40; 60 |
| `ntruees<set>_<keygen\|encrypt\|decrypt>` for `401ep1`, `443ep1`, `449ep1`, `541ep1`, `677ep1`, `1087ep1`, `1087ep2`, `1171ep1`, `1499ep1` | NTRUEncrypt (IEEE 1363.1) | `keygen` 20, 40, 20, 20, 15, 15, 10, 8, 8 by set; `encrypt` and `decrypt` 40, 80, 40, 40, 30, 30, 20, 15, 15 |
| `hqc_<1\|3\|5>_<keygen\|encaps\|decaps>` | HQC (specification v5.1) | 240, 80, 40 by level |
| `uov_<ip\|is\|iii\|v>_<classic\|pkc\|pkcskc>_<keygen\|sign\|verify>` | UOV (round 3) | `keygen` 40, 32, 12, 4 by set; `sign` and `verify` 400, 320, 120, 40 |

`bench_all_pk_full.sh` runs 149 of these 161. The twelve it leaves out are
UOV's `pkc` key generation and signing and `pkcskc` verification, which do the
work of `classic` key generation and signing and of `pkc` verification.

## One case by hand

```bash
~/pilot-bench/build/cli/bench run_program --preset normal --confidence-level 0.90 \
    --pi "aes256,MB/s,0,1,1" -- ./target/release/pilot_cipher aes256

~/pilot-bench/build/cli/bench run_program --preset normal --confidence-level 0.90 \
    --pi "ecdsa_sign,ms/op,0,0,1" -- ./target/release/pilot_pk ecdsa_sign
```

The fields of `--pi` are the name, the unit, the column of standard output
that holds the reading, the kind of value (`1` a rate, `0` an ordinary value)
and whether the interval of this index must meet the preset's target.

## Criterion benchmarks

The `benchmarks/` crate holds what one number per process does not express: a
cost as a function of request size, or of how a buffer is presented.

```bash
cargo bench --manifest-path benchmarks/Cargo.toml --bench keystream_sizes
```

| Bench | Measures |
|---|---|
| `keystream_sizes` | ChaCha20 at 4 bytes to a mebibyte: in one call, a word at a time, and through a slice one byte into its allocation; and construction alone |
| `drbg_bench` | `generate` of Hash_DRBG and HMAC_DRBG with SHA-256 at the request sizes a buffered caller uses |
| `cipher_bench` | every cipher family over a mebibyte: a block cipher a block at a time, a stream cipher constructed and run in one call |
| `aes_bench` | AES block encryption; with `--features libsodium`, NaCl's secretbox (XSalsa20-Poly1305) beside it |

The keystream table of [SYMMETRIC.md](SYMMETRIC.md) is `keystream_sizes` on
the Cortex-X925, pinned to one core; its output is
[bench/sweep-2026-12-02/hathor/keystream_sizes.txt](bench/sweep-2026-12-02/hathor/keystream_sizes.txt).

## Hardware kernels in `fast/`

The crates under [`fast/Apple-Silicon`](fast/Apple-Silicon/README.md) and
[`fast/x86`](fast/x86/README.md) are separate from the library and use
architecture intrinsics. Each comparator binary checks a kernel against a
portable reference on random inputs and then times both.

```bash
bash fast/Apple-Silicon/scripts/run_alt_suite.sh   # AES-128, AES-256, SHA-256, GHASH
bash fast/x86/scripts/run_alt_suite.sh             # AES-128, AES-256, GHASH
```

A suite script runs each comparator once and writes a dated report into the
crate's `results/` directory. The figures in [SYMMETRIC.md](SYMMETRIC.md) are
the medians of five runs of each comparator at one commit; the two
`results/alt_suite_20261201.md` files hold all five readings. A kernel is
published when it is at least five times as fast as its reference.

`fast/Apple-Silicon/scripts/` also has three scripts that measure the
library's own code. `run_hotspots_symmetric.sh` runs Pilot over eight pairs
of a table-driven cipher and its `Ct` sibling and prints their ratio,
`run_hotspots_pk.sh` runs it over eight public-key cases, and
`profile_ct_anf.sh` builds with the `ct_profile` feature and reports how much
of each `Ct` cipher's time its ANF S-box helpers take.

## Reference implementations

`scripts/fetch_mlkem_refs.sh` and `scripts/fetch_mldsa_refs.sh` download the
pq-crystals reference C into `third_party/`, which git ignores.
`scripts/bench_mlkem_ref.sh` and `scripts/bench_mldsa_ref.sh` build a timing
harness around that code and run it under Pilot with the same variables as
the suites, so the reference and the crate are timed on one host with one
stopping rule.

## Multiprecision kernels

The integer kernels and their GMP mirror are in rump:

```bash
cd ../rump
cargo run --release --bin bench_bigint
bash scripts/bench_gmp.sh
```
