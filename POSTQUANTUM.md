# POSTQUANTUM

## Scope

This document covers the post-quantum implementations in this repo, lattice,
multivariate and code-based:

- `MlKem` (`ML-KEM-512/768/1024`) for key encapsulation (FIPS 203)
- `MlDsa` (`ML-DSA-44/65/87`) for signatures (FIPS 204)
- `NtruHps509`, `NtruHps677`, `NtruHps821`, `NtruHrss701` for NIST PQC round-3
  NTRU CCA-secure key encapsulation
- `NtruEes401Ep1` … `NtruEes1499Ep1` (nine parameter sets) for the IEEE
  Std 1363.1-2008 NTRUEncrypt SVES-3 public-key encryption scheme
- `Uov` (`uov-Ip`, `uov-Is`, `uov-III`, `uov-V`, each in the classic, pkc and
  pkc+skc variants) for signatures (UOV, Round-3 specification v3.0 of NIST's
  additional signature process)
- `Hqc` (`HQC-1/3/5`) for key encapsulation (HQC specification v5.1, the
  code-based KEM NIST selected for standardization in 2025)

The implementations are pure Rust in-tree arithmetic (no C/FFI in production
paths), each written from its specification: ML-KEM from FIPS 203, ML-DSA from
FIPS 204, NTRU from the round-3 specification, NTRUEncrypt from EESS #1
v3.1, UOV from its Round-3 specification, and HQC from its specification
v5.1. No reference code is used in the crate. Reference implementations serve
only as black-box oracles for test vectors, driven by original harnesses that
call their public API: `tests/vectors/ml_kem_ref_kat.txt` and
`tests/vectors/ml_dsa_ref_kat.txt` come from the pq-crystals reference
implementations (`scripts/gen_pq_ref_vectors.sh`, with the trees fetched on
demand into a gitignored `third_party/` directory by
`scripts/fetch_ml{kem,dsa}_refs.sh`), and
`tests/vectors/ntru_ees_sves3_reference.txt` comes from Security Innovation's
NTRUEncrypt reference at a pinned commit, and `tests/vectors/uov_r3_kat.txt`
comes from the UOV Round-3 submission's reference implementation run through
NIST's KAT harness (`scripts/gen_uov_ref_vectors.sh`, with the package fetched
by `scripts/fetch_uov_ref.sh`). `tests/vectors/hqc_kat.txt` and
`tests/vectors/hqc_rs.txt` are reduced from the known-answer files the HQC
team publishes with its v5.1.0 release (`scripts/gen_hqc_vectors.sh`, with
the repository fetched by `scripts/fetch_hqc_ref.sh`); no HQC code is built.
Known-answer testing also runs
against NIST's round-3 NTRU KAT files and a NIST ACVP subset for ML-KEM and
ML-DSA.

Earlier versions of the ML-KEM, ML-DSA, NTRU, and NTRUEncrypt code were
transcribed or ported from reference implementations. `AUDIT.md` records the
provenance audit that found this and the clean-room rewrites that replaced
them.

## Foundations

This code sits on the worst-case/average-case lattice line of work started by:

- Miklos Ajtai (1996): worst-case to average-case reductions for lattice problems
- Ajtai and Dwork (1997): one of the first lattice-based public-key cryptosystems

That lineage is the conceptual backbone for modern constructions such as
module-LWE and module-SIS used by ML-KEM and ML-DSA.

UOV comes from the multivariate line instead: Patarin's Oil and Vinegar scheme
(1997), whose balanced form Kipnis and Shamir broke (1998), made unbalanced by
Kipnis, Patarin and Goubin (1999). Its security rests on the hardness of
inverting a random-looking system of quadratic equations over a small field
(the MQ problem) and of recovering the subspace on which the public equations
vanish.

HQC comes from the coding line begun by McEliece (1978): its security rests on
decoding random quasi-cyclic codes (the QCSD problem), and, unlike McEliece's,
the code that carries the message is public (concatenated Reed-Muller and
Reed-Solomon codes), so nothing about it needs hiding.

## What Is Implemented

### ML-KEM (FIPS 203)

- Parameter sets: 512, 768, 1024
- APIs:
  - `MlKem::keygen`, `MlKem::keygen_from_seed`. `keygen` draws `d` and `z`
    and then runs the pair-wise consistency test of FIPS 140-3 IG 10.3.A on
    the new pair (encapsulate under a 32-byte random message, decapsulate,
    compare, as FIPS 203 §7.1 step 4 lays it out), so it takes 96 bytes from
    the random source; `keygen_from_seed` is KeyGen_internal alone.
  - `MlKem::encaps`, `MlKem::encaps_with_randomness`
  - `MlKem::decaps`
- Types:
  - `MlKemPublicKey`, `MlKemPrivateKey`, `MlKemCiphertext`, `MlKemSharedSecret`

### ML-DSA (FIPS 204)

- Parameter sets: 44, 65, 87
- APIs:
  - `MlDsa::keygen`, `MlDsa::keygen_from_seed`
  - `MlDsa::sign`, `MlDsa::sign_with_randomness`,
    `MlDsa::sign_with_randomness_and_context`
  - `MlDsa::verify`, `MlDsa::verify_with_context`
- Types:
  - `MlDsaPublicKey`, `MlDsaPrivateKey`, `MlDsaSignature`

### UOV (NIST additional signatures, round 3)

- Parameter sets: uov-Ip, uov-Is, uov-III, uov-V (Table 4), each in the three
  variants of §3.2.4 — classic, pkc and pkc+skc — which store one key pair in
  different forms; a signature made under any of them verifies under the
  others
- APIs:
  - `Uov::keygen`, `Uov::keygen_from_seed`
  - `Uov::sign`, `Uov::sign_with_salt`
  - `Uov::verify`
  - `UovPublicKey::expand` (UOV.ExpandPK), `UovPrivateKey::expand`
    (UOV.ExpandSK), `UovPrivateKey::compact`
- Types:
  - `UovParameterSet`, `UovVariant`, `UovPublicKey`, `UovPrivateKey`,
    `UovSignature`

### HQC (specification v5.1)

- Parameter sets: HQC-1, HQC-3, HQC-5 (Table 8)
- APIs:
  - `Hqc::keygen`, `Hqc::keygen_from_seed`; the decapsulation key is the
    32-byte seed, and `HqcPrivateKey::public_key` derives the encapsulation
    key from it
  - `Hqc::encaps`, `Hqc::encaps_with_randomness`
  - `Hqc::decaps`
- Types:
  - `HqcParameterSet`, `HqcPublicKey`, `HqcPrivateKey`, `HqcCiphertext`,
    `HqcSharedSecret`

### NTRU (NIST PQC round 3, 2020-10-16 submission)

- Parameter sets:
  - `NtruHps509` (`ntruhps2048509`, NIST level 1)
  - `NtruHps677` (`ntruhps2048677`, NIST level 3)
  - `NtruHps821` (`ntruhps4096821`, NIST level 5)
  - `NtruHrss701` (`ntruhrss701`, NIST level 1)
- APIs (each `Ntru*` namespace):
  - `keygen`, `encaps`, `decaps`
- Types (per parameter set):
  - `Ntru*PublicKey`, `Ntru*PrivateKey`, `Ntru*Ciphertext`, `Ntru*SharedSecret`

NTRU is a clean-room implementation of the round-3 specification, *NTRU —
Algorithm Specifications and Supporting Documentation* (kept as
`pubs/ntru-round3-specification.pdf`); the round-3 reference implementation
served only as a known-answer oracle, through the KAT files it produced
(`AUDIT.md` holds the provenance record). Each parameter set reproduces all
100 entries of its NIST round-3 known-answer file byte for byte (keys,
ciphertexts, shared secrets, and decapsulation): eight sampled entries under a
debug `cargo test`, all 100 under a release `cargo test`, and all 100 in any
build under `cargo test --lib -- ntru --ignored`. The four KAT files in `kat/`
are unmodified copies from NIST's round-3 submission package; `kat/README.md`
records their source and SHA-256 digests. Two details follow the KAT files
rather than the specification's wording, both recorded in `AUDIT.md`:
`Fixed_Type` sorts its keys as signed 32-bit integers, which the text describes
as unsigned, and `pack_S3` encodes `v_{5i+j-1}` where the text's index is
`v_{5i+j}`. Key generation, like encapsulation, never uses a zero polynomial:
it redraws its sampling bits once when `f` (or `g`, for HRSS) samples to zero
and panics on a second refusal, since `f = 0` would publish `h = 0` and every
ciphertext would carry `Lift(m)` in the clear.

### NTRUEncrypt (IEEE Std 1363.1-2008)

- Parameter sets (each a distinct type; eight from IEEE Std 1363.1-2008 /
  ANSI X9.98, and `NtruEes443Ep1` from EESS #1 v3.1):
  - `NtruEes401Ep1`  (112-bit security)
  - `NtruEes443Ep1`  (128-bit security)
  - `NtruEes449Ep1`  (128-bit security)
  - `NtruEes541Ep1`  (112-bit security)
  - `NtruEes677Ep1`  (192-bit security)
  - `NtruEes1087Ep1` (192-bit security)
  - `NtruEes1087Ep2` (256-bit security)
  - `NtruEes1171Ep1` (256-bit security)
  - `NtruEes1499Ep1` (256-bit security)
- APIs (each `NtruEes*Ep*` type):
  - `keygen(rng) -> (pk, sk)`
  - `encrypt(pk, msg, rng) -> Result<ct, NtruEesError>`
    (`MessageTooLong` if `msg.len() > MAX_MESSAGE_BYTES`)
  - `decrypt(sk, ct) -> Result<Vec<u8>, NtruEesError>`
  - associated constant `MAX_MESSAGE_BYTES` per parameter set
- Types (per parameter set):
  - `NtruEes*Ep*PublicKey`, `NtruEes*Ep*PrivateKey`, `NtruEes*Ep*Ciphertext`
- Shared error: `NtruEesError`

NTRUEncrypt is a public-key *encryption* scheme (not a KEM); the ciphertext
carries the message bytes directly under SVES-3 padding rather than a derived
shared secret. Validation is by interoperability with the standard authors'
reference implementation (Security Innovation's `libntruencrypt` 1.1.0, run
purely as an oracle by `scripts/ees_ref_vectors/`). For every parameter set,
`tests/vectors/ntru_ees_sves3_reference.txt` holds the reference key blobs, the
reference ciphertexts of 0-, 1-, max−1- and max-octet messages, and the exact
random octets the reference drew for each. The `define_ees_set!` tests parse
those keys and re-encode them byte-for-byte, decrypt every ciphertext, and
re-encrypt with the recorded randomness to reproduce each ciphertext exactly.
The file also holds this crate's own ciphertexts, under the reference keys and
under a key pair from this crate's `keygen`. The reference implementation
decrypted all of them and accepted those key blobs, and the tests pin them as
well. `tbuktu/libntru` describes itself as following IEEE P1363.1 but does not
interoperate with the reference: it decrypts none of the reference
ciphertexts, because its hash counters, bit orders and `g` weights differ. It is
therefore not used as a yardstick.

## Why This Design

- **In-tree arithmetic**: keeps the math auditable and lets us tune performance
  directly in Rust.
- **Strict wire parsing**: malformed encodings should fail at parse time rather
  than leak into later call sites.
- **Deterministic test entry points**: ML-KEM and ML-DSA expose explicit
  seed/randomness APIs (`keygen_from_seed`, `encaps_with_randomness`,
  `sign_with_randomness[_and_context]`) for KATs and differential tests. NTRU
  routes its KAT tests through a deterministic CSPRNG (`CtrDrbgAes256` seeded
  with the KAT's seed bytes) passed into the standard `keygen` / `encaps` entry
  points; NTRUEncrypt's interoperability tests replay the reference
  implementation's recorded random octets into `encrypt` through the same
  `Csprng` parameter. UOV has `keygen_from_seed` and `sign_with_salt`, and its
  KAT test drives `keygen` and `sign` through `CtrDrbgAes256` as NTRU's does.
  HQC has `keygen_from_seed` and `encaps_with_randomness`, and replays the
  published KAT files through `CtrDrbgAes256` the same way.
- **`cryptography::vt` namespace**: side-channel characteristics are explicit at
  import sites.

## Serialization

The PQ schemes use a `to_wire_bytes` / `from_wire_bytes` pair on every public
key, private key, and ciphertext type — these emit the compact byte layouts
specified by FIPS 203 / FIPS 204 (for ML-KEM and ML-DSA) and by the round-3
NTRU and IEEE 1363.1 specifications (for NTRU and NTRUEncrypt). ML-KEM and
ML-DSA additionally expose a self-describing `to_key_blob` / `from_key_blob`
pair on key types, which prepends the parameter set so the parser can recover
it without an out-of-band hint. Either pair, on an ML-DSA private key,
regenerates the public key before accepting it, the check the PKCS #8
`expandedKey` path makes (`s1` and `s2` within $[-\eta, \eta]$, `t0` and `tr`
the values $\rho$, `s1` and `s2` produce); on an ML-KEM private key without
its seed, it runs the FIPS 203 §7.1 key pair check, whose pair-wise test draws
from the random source the importer takes. NTRU does not have a key-blob form: its
parameter set is bound to the type itself (e.g. `NtruHps509PrivateKey`) and the
wire layout is the only encoding. NTRUEncrypt keys are bound to their type too,
and their wire layout is the reference implementation's key blob: a tag, the
OID length and the three-octet parameter-set OID precede the packed key, so a
key for another parameter set is rejected at parse time. EESS #1 v3.1 §10.2.1
leaves the key format to the implementation ("as long as it is unambiguous"),
and a private key is imported only if it passes the standard's key pair
validation (kpv3, §10.2.4.1).

UOV keys and signatures encode as §3.3 of its specification lays them out: a
public key as epk ($P^{(1)} \Vert P^{(2)} \Vert P^{(3)}$) or cpk
($\mathrm{seed}_{pk} \Vert P^{(3)}$), a private key as esk
($\mathrm{seed}_{sk} \Vert O \Vert P^{(1)} \Vert S$) or csk
($\mathrm{seed}_{sk}$), and a signature as $s \Vert \mathrm{salt}$. `from_wire_bytes`
tells the two forms of a key apart by length, which differs in every
parameter set, and the key blob's tag is the parameter set's row in Table 4.
An esk is accepted only if it equals UOV.ExpandSK of the seed it begins with.

HQC keys and ciphertexts encode as §3.6 and §3.7 of its specification define
them and §4.2 sizes them: the encapsulation key as
$\mathrm{seed}_{ek} \Vert s$, the decapsulation key as the 32-byte seed alone,
and a ciphertext as $u \Vert v \Vert \mathrm{salt}$, each vector in
$\lceil n/8 \rceil$ little-endian bytes. An encapsulation key whose last byte
has bits set from $n$ on is refused, since every vector of $R$ is encoded with
those bits zero (`mask_n`, §3.3); a ciphertext of the right length is always
accepted and, if encryption would not produce it, decapsulates to the
implicit-rejection key. The key blob's tag is the security level, 1, 3 or 5.

## Theory of Operation

### ML-KEM (FIPS 203)

At a high level:

1. `keygen` samples a public matrix seed and secret short vectors, then derives
   `(pk, sk)` where `sk` includes auxiliary values required for CCA security.
2. `encaps` samples ephemeral randomness, derives `(ciphertext, shared_secret)`
   against a recipient `pk`.
3. `decaps` recomputes and validates the encapsulation relation and returns the
   same `shared_secret` as the encapsulator (or an implicit-rejection value for
   malformed ciphertexts).

Operationally, treat the returned shared secret as KDF input, not as a final
application key.

**Implementation notes.** Coefficients stay canonical in $[0, q)$; products are
reduced by a Barrett reduction derived in the source (shift 25, multiplier
$\lfloor 2^{25}/q \rfloor = 10079$) and a masked conditional subtraction, with no
Montgomery form. Both NTT tables are computed at compile time from $\zeta = 17$
and checked against FIPS 203 Appendix A. Compression multiplies by
$\lceil 2^{33}/q \rceil$ and shifts by 33 (Granlund–Montgomery), so no division
touches secret data, and message encoding and the implicit-rejection selection
are branch-free.

### ML-DSA (FIPS 204)

At a high level:

1. `keygen` expands a deterministic seed into matrix and short vectors, then
   packs `(pk, sk)` with the hash/transcript material required by verification.
2. `sign` computes a Fiat-Shamir challenge over message transcript data and
   uses rejection sampling until the signature bounds are satisfied.
3. `verify` reconstructs the challenge transcript from `(pk, message,
   signature)` and accepts iff it matches.

The optional context is part of the signed transcript and must match exactly at
verification time.

**Implementation notes.** Coefficients stay in $[0, q)$ with a Barrett reduction
($m = \lfloor 2^{64}/q \rfloor$) instead of Montgomery multiplication, and the
$\zeta$ table is computed at compile time from $\zeta = 1753$. Decompose,
Power2Round, MakeHint and the rejection tests run without secret-dependent
branches, table indices or divisions, using multiply-and-shift divisions
derived at compile time and masks; the rejection samplers of Algorithms 29 and
31 branch, as the standard's own loops do, only on which XOF candidates are
discarded. Every signing attempt evaluates all rejection tests, so timing
reveals only that an attempt was rejected; in the deterministic variant the
attempt count is a function of the message, the leak FIPS 204 §3.6.1 names,
which is why hedged signing is the default.
Signing stops after 814 attempts, the smallest cap FIPS 204 Appendix C allows,
and a private key whose $s_1$ or $s_2$ lies outside $[-\eta, \eta]$ makes
signing return `None`.

### UOV (NIST additional signatures, round 3)

The secret is an $m$-dimensional oil subspace of $\mathbb{F}_q^n$, spanned by
the columns of a $v \times m$ matrix $O$ stacked on the identity $I_m$
($v = n - m$), and the public key is $m$ quadratic forms that all vanish on it.
Each form is an upper-triangular matrix with blocks $P^{(1)}_i$ ($v \times v$),
$P^{(2)}_i$ ($v \times m$) and $P^{(3)}_i$ ($m \times m$); the first two come
from AES-128-CTR under a public seed, and
$P^{(3)}_i = \mathrm{Upper}(-O^{T} P^{(1)}_i O - O^{T} P^{(2)}_i)$ is the one block
that makes the form vanish on the oil space.

1. `keygen` expands $\mathrm{seed}_{sk}$ with SHAKE256 into
   $\mathrm{seed}_{pk}$ and $O$, expands $\mathrm{seed}_{pk}$ into
   $P^{(1)}$ and $P^{(2)}$, and derives $P^{(3)}$; an expanded secret key also
   holds $S_i = (P^{(1)}_i + P^{(1)T}_i) O + P^{(2)}_i$.
2. `sign` hashes the message and a random 128-bit salt to
   $t \in \mathbb{F}_q^m$, then fixes the vinegar part $v$ of the preimage
   pseudorandomly from the message, salt, $\mathrm{seed}_{sk}$ and a counter.
   Along $s = (v, 0) + (O x, x)$ every form is linear in $x$, so $x$ solves the
   $m \times m$ system $(v^{T} S_i) x = t_i - v^{T} P^{(1)}_i v$; a
   singular system moves on to the next counter.
3. `verify` evaluates $s^{T} P_i s$ for every $i$ and compares the result
   with the hash of the message and salt.

**Implementation notes.** Vectors of field elements are packed into 64-bit
words exactly as §3.3 lays them out in bytes and multiplied by a scalar a word
at a time with masks, no tables, so the arithmetic on secrets is constant
time; inverses are a fixed exponentiation. The Gaussian elimination of §5.1.1
is constant time up to its final singular-or-not branch, whose vinegar vector
is then discarded. A compact secret key signs by the reordering of §5.1.3,
$v^{T} S_i = v^{T} P^{(2)}_i + (v^{T} (P^{(1)}_i + P^{(1)T}_i)) O$,
without forming $S$. Verification adds each monomial's coefficients into the
accumulator for the value of $s_j s_k$ and multiplies the accumulators out
once (§5.1.2); a monomial whose product is zero is skipped, and under a
compressed key its coefficients are not computed at all (§5.1.2's lazy
sampling). ExpandP is the crate's `Ctr` mode over `Aes128`, computed 4 KiB at
a time as it is read, so no expansion holds the whole keystream; the optional
4-round AES of §3.2.2 belongs to no parameter set and is not provided. The
field is a type parameter of the arithmetic, chosen at run time in one place.

### HQC (specification v5.1)

Vectors live in $R = \mathbb{F}_2[X]/(X^n - 1)$. The decapsulation key's seed
yields two sparse secrets $x, y$ of weight $\omega$ and a dense public $h$, and
the encapsulation key is $s = x + h y$ with the seed of $h$.

1. `encaps` draws a message $m$ and a salt, hashes them with $H(ek)$ to the
   shared key $K$ and a seed $\theta$, and from $\theta$ draws sparse
   $r_1, r_2, e$; the ciphertext is $u = r_1 + h r_2$ and
   $v = C(m) + s r_2 + e$ (truncated to the code's length), with $C$ the
   concatenated code.
2. `decaps` computes $v - u y = C(m) + x r_2 - r_1 y + e$, a codeword plus a
   low-weight error, decodes it (Reed-Muller by Hadamard transform, then
   Reed-Solomon by Berlekamp's algorithm), and re-encrypts: if the
   re-encryption reproduces the ciphertext the key is $K$, otherwise the
   implicit-rejection key $\bar K = J(H(ek) \Vert \sigma \Vert c)$.

**Implementation notes.** Every product in HQC has a public dense factor and a
secret sparse one; they are multiplied as dense polynomials, as §3.4 directs,
by Karatsuba over 64-bit words whose carry-less products read a table of the
secret word's multiples at indices taken from the public word. The fixed-weight
vectors are written by scanning every word, the de-duplication of
SampleSupport2 is a select, and both decoders run as fixed sequences of masked
operations: Berlekamp's secret-offset update becomes a polynomial shifted every
step. SampleSupport1's rejections while deriving $x$ and $y$ depend on the key,
not the ciphertext. Decapsulation repeats that sampling from the private-key
seed, so the complete operation is variable-time in the key. Reductions
modulo $n$ use a reciprocal (Granlund and Montgomery) rather than a division.

### NTRU (NIST PQC round 3)

At a high level (HPS variants):

1. `keygen` samples a trinary $f$ (IID-uniform) and a trinary $g$ of fixed
   weight $q/8 - 2$, computes $f^{-1} \bmod 3$ and $(g\cdot f)^{-1} \bmod q$,
   and, with $G = 3g$ and $v = (G\cdot f)^{-1} \in S_q$, derives the public
   polynomial $h = v\cdot G\cdot G$ and its inverse $h_q = v\cdot f\cdot f$
   in $S_q$. The private key bundles $f$, $f^{-1} \bmod 3$, $h_q$, and a
   32-byte PRF key for implicit rejection.
2. `encaps` samples $(r, m)$ (IID for $r$, fixed-weight for $m$), derives
   the shared secret
   `K = SHA3-256(pack3(r) ‖ pack3(m))`, lifts
   $r$ into $\mathbb{Z}_q$, and emits the ciphertext
   $c = r\cdot h + \text{lift}(m)$ packed sum-zero. `encaps` never creates a
   zero polynomial. The specification's sampler reduces each coin byte mod 3,
   so it can return $r = 0$ (and, for HRSS, $m = 0$), outside its own sample
   space; with uniform coins a `Ternary` polynomial is zero with probability
   $(86/256)^{n-1}$, below $2^{-799}$ for every set. Such coins are wiped and
   a fresh draw is taken, which yields the specification's sampler
   conditioned on its sample space: the output distribution changes only on
   that event, and an implementation that never excludes zero still
   decapsulates every ciphertext `encaps` emits. A second refused draw in a
   row panics, because the random source is broken. The zero tests are
   branch-free, and the retry count reveals only whether a discarded draw was
   refused.
3. `decaps` recovers $(r, m)$ via the trapdoor $(f, f^{-1}_3, h^{-1})$,
   checks that $r$ is ternary and non-zero, that $m$ has weight $q/8 - 2$
   (HPS) or is non-zero (HRSS), and that the ciphertext's padding bits are
   zero, and returns
   `K = SHA3-256(pack3(r) ‖ pack3(m))` on
   success or `K = SHA3-256(prf ‖ c)` on any
   consistency failure (implicit rejection). Requiring $r \neq 0$ follows the
   specification's definition of $T$ as the non-zero ternary polynomials, and
   zero polynomials serve no purpose: with $r = 0$ the ciphertext is
   $\text{lift}(m)$, which exposes $m$ and $K$. The owner decided on
   2026-09-11 that `encaps` never creates them and `decaps` rejects them, so
   every ciphertext `encaps` emits decapsulates to the sender's $K$.

HRSS-701 differs from the HPS sets in four places: $f$ and $g$ come from the
`sample_iid_plus` distribution (each polynomial $v$ is sampled IID-uniform
mod 3 and then post-conditioned by conditionally negating its even-indexed
coefficients to enforce $\langle x\cdot v, v \rangle \geq 0$), the keygen
uses $g \gets 3\cdot(x - 1)\cdot g$ instead of $g \gets 3\cdot g$, the
message-space check on $m$ reduces to $m \neq 0$, and the encryption lift is
$\mathrm{Lift}(m) = (x - 1)\cdot S_3\!\left(m / (x - 1)\right)$ rather than
the bare $\mathbb{Z}_3 \to \mathbb{Z}_q$ map.

### NTRUEncrypt (IEEE Std 1363.1-2008)

At a high level (SVES-3, the only padding mode this crate implements). Every
encoding convention is listed in the module documentation of
`src/public_key/ntru_ees_core.rs`, with its section of EESS #1 v3.1 (the
public edition of the specification behind IEEE 1363.1 and X9.98, 2015).

1. `keygen` samples the private component $F$ and retries until
   $f = 1 + 3F$ is invertible in $R_q = \mathbb{Z}_q[x]/(x^N - 1)$. $F$ is a
   trinary polynomial with $df$ coefficients $+1$ and $df$ coefficients $-1$
   for eight parameter sets, and product form $F = F_1 \cdot F_2 + F_3$ for
   `EES443EP1`. It then samples $g$ with $dg + 1$ coefficients $+1$ and $dg$
   coefficients $-1$ until $g$ is invertible too (EESS #1 v3.1 §10.2.1), and
   publishes $h = 3 \cdot f^{-1} \cdot g \bmod q$. The private key stores $F$
   next to $h$, trit-packed or as index lists, whichever is shorter. Modulo
   2 both $f$ and $g$ take the value 1 at $x = 1$, so a candidate fails only
   by sharing a factor with $\Phi_N(x)$ over $\mathbb{F}_2$, whose
   irreducible factors have degree $\mathrm{ord}_N(2) \ge 73$ for every set
   here; eight failures in a row, or 256 rejected index draws in a row, are
   reported as a broken random source by a panic.
2. `encrypt(pk, msg)` rejects messages longer than `MAX_MESSAGE_BYTES`, draws
   the random component $b$ (`db / 8` octets) and forms
   `M = b ‖ len ‖ msg ‖ zeros`. The blinding polynomial $r$, the same shape as
   $F$, comes from the index generation function IGF-2 over
   `sData = OID ‖ msg ‖ b ‖ hTrunc`. IGF-2 hashes `sData` once and expands the
   digest with `Hash(Z ‖ I2OSP(counter, 4))`. The encrypter computes
   $R = r \cdot h \bmod q$ and maps $M$ to trits, three bits to two trits. It
   masks those trits with MGF-TP-1 of $R \bmod 4$ and requires the masked
   representative $m'$ to hold at least $dm0$ of each trit value, drawing a new
   $b$ otherwise. The mask is hash output, so the refusal probability per
   attempt is exactly $1 - \Pr[\text{every count} \ge dm0]$ under the
   multinomial on $N$ uniform trits: $3.49 \times 10^{-2}$ for `ees401ep1`,
   $9.74 \times 10^{-4}$ for `ees443ep1`, $0.155$ for `ees449ep1` and below
   $10^{-8}$ for the other six sets (the table in `ntru_ees_core.rs`, checked
   by a test that measures every set, and for `ees443ep1` by a million-trial
   run: 1038 refusals in 1,001,038 attempts). Sixty-four refusals in a row,
   below $0.155^{64} < 2^{-172}$ for a working random source, are a panic. The
   ciphertext is
   $e = R + m' \bmod q$, packed at 11 bits per coefficient, most significant
   bit first.
3. `decrypt(sk, e)` computes $e + 3 \cdot F \cdot e \bmod q$, lifts it into
   $[-q/2, q/2)$ and reduces mod 3 to recover $m'$. It recovers
   $R = e - m' \bmod q$, removes the mask, decodes $M$, re-derives $r$ from
   the recovered `msg` and `b`, and checks $r \cdot h = R$. Six checks run
   before the single accept/reject decision, and their results fold into one
   flag: the weight check, trit-pair validity, the length bound, the zero
   padding, the bits past the padding and the re-encryption comparison. Any
   failure returns `NtruEesError::InvalidCiphertext`. The module
   documentation lists the timing dependence that remains: the `sData` hash
   length follows the recovered message length, rejection-sampling loops run
   a data-dependent number of times, and sparse convolutions touch memory at
   secret indices.

Of the nine parameter sets, only `EES443EP1` uses product form for $F$ and
$r$. Each factor has $df_i$ coefficients $+1$ and $df_i$ coefficients $-1$,
with $(df_1, df_2, df_3) = (9, 8, 5)$. Each multiplication by $F$ or $r$ then
reduces to three sparse convolutions plus an addition, which is why the
`EES443EP1` row is disproportionately fast in the benchmark table below.

As specified, `EES443EP1` and `EES1499EP1` ciphertexts are malleable. For
these two degrees the last trit pair writes two bits past the zero padding;
EESS #1 v3.1 §10.2.3 step i drops them unchecked, and the standard authors'
reference implementation behaves the same way. Adding 1 to the top ciphertext
coefficient therefore leaves the plaintext unchanged whenever the mask
coefficient there is 0 or −1, about two times in three, and subtracting 2 does
so in the remaining third, which defeats IND-CCA2 for those sets. (`EES677EP1`
has one such bit, but its pair also writes the last padding bit, which is
checked.)

The crate closes the hole with a check that goes beyond the letter of
§10.2.3, decided by the owner on 2026-09-11: decryption also fails unless
every decoded bit past the zero padding is zero. The check cannot reject an
honest ciphertext. An honest encryptor's bits there are the zeros that §10.2.2
step g appends to reach a multiple of three bits, and when decryption recovers
its masked message the trit pairs decode back to exactly those bits.
Interoperability is unchanged, and the reference vectors still pass in both
directions. The crate does reject tampered ciphertexts that the reference
implementation accepts. Tests in `ntru_ees_core` measure how often each
tampering used to keep the plaintext, and confirm that none now decrypts.

## Working Examples

Each example below is exercised end-to-end by
`tests/manual_examples.rs::manual_postquantum_examples` (same call shape and
roundtrip assertions; the test uses its own DRBG seed rather than the per-block
seed in each snippet).

### ML-KEM end-to-end + wire/blob roundtrips

```rust
use cryptography::vt::{
    MlKem, MlKemParameterSet, MlKemPrivateKey, MlKemPublicKey,
};
use cryptography::CtrDrbgAes256;

let mut rng = CtrDrbgAes256::new(&[0x11u8; 48]);

let (pk, sk) = MlKem::keygen(MlKemParameterSet::MlKem768, &mut rng).expect("keygen");
let (ct, ss_sender) = MlKem::encaps(&pk, &mut rng);
let ss_receiver = MlKem::decaps(&sk, &ct).expect("decaps");
assert_eq!(ss_sender.to_wire_bytes(), ss_receiver.to_wire_bytes());

let pk_wire = pk.to_wire_bytes();
let pk_round = MlKemPublicKey::from_wire_bytes(MlKemParameterSet::MlKem768, &pk_wire).expect("pk");
assert_eq!(pk_round, pk);

let sk_blob = sk.to_key_blob();
let sk_round = MlKemPrivateKey::from_key_blob(&sk_blob, &mut rng).expect("sk");
assert_eq!(sk_round, sk);
```

### ML-DSA sign/verify + context + signature wire roundtrip

```rust
use cryptography::vt::{
    MlDsa, MlDsaParameterSet, MlDsaSignature,
};
use cryptography::CtrDrbgAes256;

let mut rng = CtrDrbgAes256::new(&[0x22u8; 48]);
let (pk, sk) = MlDsa::keygen(MlDsaParameterSet::MlDsa65, &mut rng);

let sig = MlDsa::sign(&sk, b"release manifest", &mut rng).expect("sign");
assert!(MlDsa::verify(&pk, b"release manifest", &sig));
assert!(!MlDsa::verify(&pk, b"tampered", &sig));

let ctx = b"bundle:v1";
let rnd = [0x5Cu8; 32];
let sig_ctx = MlDsa::sign_with_randomness_and_context(&sk, b"payload", &rnd, ctx).expect("sign");
assert_eq!(MlDsa::verify_with_context(&pk, b"payload", &sig_ctx, ctx), Some(true));
assert_eq!(MlDsa::verify_with_context(&pk, b"payload", &sig_ctx, b"bundle:v2"), Some(false));

let sig_wire = sig.to_wire_bytes();
let sig_round =
    MlDsaSignature::from_wire_bytes(MlDsaParameterSet::MlDsa65, &sig_wire).expect("sig");
assert!(MlDsa::verify(&pk, b"release manifest", &sig_round));
```

### UOV sign/verify across key forms + wire roundtrip

```rust
use cryptography::vt::{
    Uov, UovParameterSet, UovPrivateKey, UovPublicKey, UovSignature, UovVariant,
};
use cryptography::CtrDrbgAes256;

let mut rng = CtrDrbgAes256::new(&[0x33u8; 48]);
let params = UovParameterSet::UovIp;
let (cpk, csk) = Uov::keygen(params, UovVariant::PkcSkc, &mut rng);

let sig = Uov::sign(&csk, b"release manifest", &mut rng).expect("sign");
assert!(Uov::verify(&cpk, b"release manifest", &sig));
assert!(!Uov::verify(&cpk, b"tampered", &sig));

// The expanded forms hold the same key pair and sign and verify faster.
let (epk, esk) = (cpk.expand(), csk.expand());
let salt: [u8; 16] = sig.to_wire_bytes()[params.signature_len() - 16..].try_into().unwrap();
assert_eq!(Uov::sign_with_salt(&esk, b"release manifest", &salt), Some(sig.clone()));
assert!(Uov::verify(&epk, b"release manifest", &sig));

let pk_round = UovPublicKey::from_wire_bytes(params, &cpk.to_wire_bytes()).expect("cpk");
let sk_round = UovPrivateKey::from_key_blob(&csk.to_key_blob()).expect("csk");
let sig_round = UovSignature::from_wire_bytes(params, &sig.to_wire_bytes()).expect("sig");
assert_eq!(sk_round, csk);
assert!(Uov::verify(&pk_round, b"release manifest", &sig_round));
```

### HQC encapsulate/decapsulate + wire roundtrip

```rust
use cryptography::vt::{Hqc, HqcCiphertext, HqcParameterSet, HqcPrivateKey, HqcPublicKey};
use cryptography::CtrDrbgAes256;

let mut rng = CtrDrbgAes256::new(&[0x44u8; 48]);
let params = HqcParameterSet::Hqc1;
let (pk, sk) = Hqc::keygen(params, &mut rng);

let (ct, sender_key) = Hqc::encaps(&pk, &mut rng);
let receiver_key = Hqc::decaps(&sk, &ct).expect("same parameter set");
assert_eq!(sender_key, receiver_key);

// The decapsulation key is a 32-byte seed; the encapsulation key follows from it.
let sk_round = HqcPrivateKey::from_wire_bytes(params, &sk.to_wire_bytes()).expect("dk");
assert_eq!(sk_round.public_key(), pk);
let pk_round = HqcPublicKey::from_key_blob(&pk.to_key_blob()).expect("ek");
let ct_round = HqcCiphertext::from_wire_bytes(params, &ct.to_wire_bytes()).expect("c");
assert_eq!(Hqc::decaps(&sk_round, &ct_round), Some(receiver_key));
assert_eq!(pk_round, pk);
```

### NTRU end-to-end + wire roundtrip

```rust
use cryptography::vt::{NtruHps509, NtruHps509Ciphertext, NtruHps509PublicKey};
use cryptography::CtrDrbgAes256;

let mut rng = CtrDrbgAes256::new(&[11u8; 48]);

let (pk, sk) = NtruHps509::keygen(&mut rng);
let (ct, ss_sender) = NtruHps509::encaps(&pk, &mut rng);
let ss_receiver = NtruHps509::decaps(&sk, &ct);
assert_eq!(ss_sender.as_bytes(), ss_receiver.as_bytes());

let pk_round = NtruHps509PublicKey::from_wire_bytes(&pk.to_wire_bytes()).expect("pk");
let ct_round = NtruHps509Ciphertext::from_wire_bytes(&ct.to_wire_bytes()).expect("ct");
assert_eq!(pk_round, pk);
assert_eq!(ct_round, ct);
```

The other parameter sets (`NtruHps677`, `NtruHps821`, `NtruHrss701`) expose
identical `keygen`, `encaps`, `decaps` shapes; only the byte sizes change.

### NTRUEncrypt encrypt/decrypt + wire roundtrip

```rust
use cryptography::vt::{
    NtruEes443Ep1, NtruEes443Ep1Ciphertext, NtruEes443Ep1PublicKey, NtruEesError,
};
use cryptography::CtrDrbgAes256;

let mut rng = CtrDrbgAes256::new(&[0x44u8; 48]);

let (pk, sk) = NtruEes443Ep1::keygen(&mut rng);

let msg: &[u8] = b"public-key encryption, not a KEM";
assert!(msg.len() <= NtruEes443Ep1::MAX_MESSAGE_BYTES);

let ct = NtruEes443Ep1::encrypt(&pk, msg, &mut rng).expect("encrypt");
let pt = NtruEes443Ep1::decrypt(&sk, &ct).expect("decrypt");
assert_eq!(pt, msg);

let pk_round =
    NtruEes443Ep1PublicKey::from_wire_bytes(&pk.to_wire_bytes()).expect("pk");
let ct_round =
    NtruEes443Ep1Ciphertext::from_wire_bytes(&ct.to_wire_bytes()).expect("ct");
assert_eq!(pk_round, pk);
assert_eq!(ct_round, ct);

let too_big = vec![0u8; NtruEes443Ep1::MAX_MESSAGE_BYTES + 1];
let err = NtruEes443Ep1::encrypt(&pk, &too_big, &mut rng).unwrap_err();
assert_eq!(err, NtruEesError::MessageTooLong);
```

The other eight parameter sets (`NtruEes401Ep1`, `NtruEes449Ep1`,
`NtruEes541Ep1`, `NtruEes677Ep1`, `NtruEes1087Ep1`, `NtruEes1087Ep2`,
`NtruEes1171Ep1`, `NtruEes1499Ep1`) expose identical `keygen` / `encrypt` /
`decrypt` shapes; the byte sizes and `MAX_MESSAGE_BYTES` differ per set.

## Parameter Comparison

### ML-KEM: Security vs. Cost

**Key and ciphertext sizes (bytes; FIPS 203 §7)**

| Parameter | Security | Public Key | Private Key | Ciphertext | Shared Secret |
|---|:---:|---:|---:|---:|---:|
| ML-KEM-512  | NIST 1 |   800 | 1 632 |   768 | 32 |
| ML-KEM-768  | NIST 3 | 1 184 | 2 400 | 1 088 | 32 |
| ML-KEM-1024 | NIST 5 | 1 568 | 3 168 | 1 568 | 32 |

**Operations per second across parameter sets and hosts.** Each axis is one
operation (keygen, encaps, decaps) of one parameter set, and the outer ring is
faster. The interval widths are in the benchmark tables below.

![ML-KEM operations per second (Cortex-A76 / Cortex-X925 / Ryzen AI Max+ 395)](assets/sweep-2026-12-01-mlkem-radar.svg)

### ML-DSA: Security vs. Cost

**Key and signature sizes (bytes; FIPS 204 Table 2)**

| Parameter | Security | Public Key | Private Key | Signature |
|---|:---:|---:|---:|---:|
| ML-DSA-44 | NIST 2 | 1 312 | 2 560 | 2 420 |
| ML-DSA-65 | NIST 3 | 1 952 | 4 032 | 3 309 |
| ML-DSA-87 | NIST 5 | 2 592 | 4 896 | 4 627 |

**Operations per second across parameter sets and hosts.** Each axis is one
operation (keygen, sign, verify) of one parameter set, and the outer ring is
faster. The interval widths are in the benchmark tables below.

![ML-DSA operations per second (Cortex-A76 / Cortex-X925 / Ryzen AI Max+ 395)](assets/sweep-2026-12-01-mldsa-radar.svg)

### UOV: Security vs. Cost

**Key and signature sizes (bytes; Table 4 of the UOV Round-3 specification).**
pkc stores (cpk, esk), classic (epk, esk) and pkc+skc (cpk, csk); csk is 32
bytes in every set.

| Parameter | Security | q | epk | esk | cpk | Signature |
|---|:---:|---:|---:|---:|---:|---:|
| uov-Ip | NIST 1 | 256 | 321 300 | 278 087 | 46 591 | 135 |
| uov-Is | NIST 1 | 16 | 412 160 | 348 704 | 66 576 | 96 |
| uov-III | NIST 3 | 256 | 1 347 912 | 1 167 440 | 189 232 | 209 |
| uov-V | NIST 5 | 256 | 3 232 320 | 2 801 024 | 446 992 | 275 |

### HQC: Security vs. Cost

**Key, ciphertext and shared-key sizes (bytes; Table 9 of the HQC specification).**

| Parameter | Security | n | Encapsulation key | Decapsulation key | Ciphertext | Shared key |
|---|:---:|---:|---:|---:|---:|---:|
| HQC-1 | NIST 1 | 17 669 | 2 241 | 32 | 4 433 | 32 |
| HQC-3 | NIST 3 | 35 851 | 4 514 | 32 | 8 978 | 32 |
| HQC-5 | NIST 5 | 57 637 | 7 237 | 32 | 14 421 | 32 |

### NTRU: Security vs. Cost

**Key and ciphertext sizes (bytes; round-3 submission Table 2.1)**

| Parameter | Security | Public Key | Private Key | Ciphertext | Shared Secret |
|---|:---:|---:|---:|---:|---:|
| NtruHps509  | NIST 1 |   699 |   935 |   699 | 32 |
| NtruHrss701 | NIST 1 | 1 138 | 1 450 | 1 138 | 32 |
| NtruHps677  | NIST 3 |   930 | 1 234 |   930 | 32 |
| NtruHps821  | NIST 5 | 1 230 | 1 590 | 1 230 | 32 |

**Operations per second across parameter sets and hosts.** Each axis is one
operation (keygen, encaps, decaps) of one parameter set, and the outer ring is
faster. The interval widths are in the benchmark tables below.

![NTRU operations per second (Cortex-A76 / Cortex-X925 / Ryzen AI Max+ 395)](assets/sweep-2026-12-01-ntru-radar.svg)

### NTRUEncrypt (IEEE 1363.1): Security vs. Cost

**Key, ciphertext, and message sizes (bytes; key blobs and ciphertexts in the
reference implementation's wire format, message limits from the parameter
tables)**

| Parameter | Security | Public Key | Private Key | Ciphertext | Max Message |
|---|:---:|---:|---:|---:|---:|
| EES401EP1  | 112-bit |   557 |   638 |   552 |  60 |
| EES443EP1  | 128-bit |   615 |   665 |   610 |  49 |
| EES449EP1  | 128-bit |   623 |   713 |   618 |  67 |
| EES541EP1  | 112-bit |   749 |   858 |   744 |  86 |
| EES677EP1  | 192-bit |   936 | 1 072 |   931 | 101 |
| EES1087EP1 | 192-bit | 1 500 | 1 674 | 1 495 | 178 |
| EES1087EP2 | 256-bit | 1 500 | 1 718 | 1 495 | 170 |
| EES1171EP1 | 256-bit | 1 616 | 1 851 | 1 611 | 186 |
| EES1499EP1 | 256-bit | 2 067 | 2 285 | 2 062 | 247 |

Public and private keys are the reference implementation's key blobs. Each
starts with a tag, the OID length and the three-octet parameter-set OID,
followed by $h$ packed at 11 bits per coefficient (`⌈11N/8⌉` octets, which is
also the ciphertext length). A private key appends $F$ in whichever packing is
shorter. Six of the dense sets use five trits per octet (`⌈N/5⌉` octets).
`EES1087EP1`, `EES1499EP1` and the product-form `EES443EP1` use index lists at
`⌈log₂ N⌉` bits per index. The public key is kept because SVES-3 decryption
re-encrypts to validate the ciphertext. The message limit is
$\lfloor \lfloor N/2 \rfloor \cdot 3/8 \rfloor - 1 - db/8$, the
`maxMsgLenBytes` of each parameter table. `EES443EP1` uses $db = 256$ bits, as
its reference definition does, so its limit is 49.

### Cross-scheme comparison at NIST Level 3 / 192-bit security

| Metric | ML-KEM-768 | ML-DSA-65 | NTRU-HPS-677 | NTRUEncrypt EES677EP1 |
|---|---:|---:|---:|---:|
| Function | KEM | Signature | KEM | PKE |
| Quoted security | NIST 3 | NIST 3 | NIST 3 | 192-bit |
| Public key (bytes) | 1 184 | 1 952 | 930 | 936 |
| Private key (bytes) | 2 400 | 4 000 | 1 234 | 1 072 |
| Payload (bytes) | 1 088 CT + 32 SS | 3 309 sig | 930 CT + 32 SS | 931 CT (≤ 101 B msg) |
| Keygen, Ryzen AI Max+ 395 (ms/op) | 0.114 | 0.09245 | 0.9807 | 0.5739 |
| Primary op, Ryzen AI Max+ 395 (ms/op) | 0.02275 encaps | 0.3438 sign | 0.05681 encaps | 0.1087 encrypt |
| Secondary op, Ryzen AI Max+ 395 (ms/op) | 0.02958 decaps | 0.03177 verify | 0.07383 decaps | 0.2123 decrypt |

The timings are the Ryzen AI Max+ 395 column of the 2026-12-01 sweep; their
interval widths are in the per-scheme tables below. A KEM, a signature and a
public-key encryption scheme do different jobs, so the columns are not
alternatives to one another. Three things are visible at this level:

- ML-DSA signing costs 15.1× ML-KEM encapsulation, because of the
  rejection-sampling loop. ML-DSA verification costs 1.07× ML-KEM decapsulation
  (0.03177 ms against 0.02958 ms).
- The two NTRU-family schemes have the smallest public keys at this level
  (about 930 bytes) and the dearest key generation: 0.9807 ms and 0.5739 ms
  against ML-KEM's 0.114 ms, because the polynomial inversion in $R_q$ has no
  NTT to use.
- NTRUEncrypt costs 1.9× NTRU-HPS-677 encapsulation to encrypt and 2.9× its
  decapsulation to decrypt. SVES-3 decryption re-encrypts to check the
  ciphertext, which is most of the second figure.

## Benchmarks

Every number in this section was measured on 2026-12-01 at cryptography
`dc10608` (0.8.2), in one sweep on three hosts.
[bench/sweep-2026-12-01](bench/sweep-2026-12-01/README.md) has the per-host
tables, the host records, the procedure and the merge commands. It also
compares 0.8.1 with 0.8.2 case by case and records how far single cases moved
between builds of nearly the same source.

`pilot_pk` runs the named operation a fixed number of times per round and
prints the mean milliseconds per operation, with every key, ciphertext or
signature the operation needs made before the clock starts.
[pilot-bench](https://github.com/darrelllong/pilot-bench) repeats the round
until the interval reaches its target, correcting for autocorrelation and
startup transients. The sweep ran `scripts/bench_all_pk_full.sh` with
`PILOT_PRESET=normal`, a 90% confidence level and a 300-second session limit
(interval width at most 10% of the mean, autocorrelation tolerance 0.2, at
least 50 rounds), one case at a time, pinned to one core, on:

- Arm Cortex-A76: `darby`, a Raspberry Pi 5, Debian 13, rustc 1.100.0
- Arm Cortex-X925: `hathor`, an NVIDIA GB10, Ubuntu 24.04, rustc 1.100.0
- AMD Ryzen AI Max+ 395: `singerie`, Linux 7.2, rustc 1.100.0

Columns: **ms/op** the mean; **CI width** the full width of the 90% confidence
interval, which is the mean plus or minus half of it; **Runs** the rounds Pilot
ran.

### ML-KEM (FIPS 203)

| Operation | Cortex-A76 ms/op | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 ms/op | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 ms/op | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|
| mlkem512_keygen | 0.2039 | 0.0001916 | 50 | 0.06355 | 7.154e-05 | 200 | 0.07106 | 3.897e-05 | 100 |
| mlkem512_encaps | 0.04835 | 0.0003819 | 50 | 0.01337 | 0.0001401 | 50 | 0.01648 | 3.138e-05 | 50 |
| mlkem512_decaps | 0.06254 | 0.0001648 | 50 | 0.01732 | 5.67e-05 | 150 | 0.02149 | 6.932e-05 | 100 |
| mlkem768_keygen | 0.3214 | 0.0003264 | 50 | 0.1032 | 0.0001283 | 150 | 0.114 | 0.0001944 | 50 |
| mlkem768_encaps | 0.06527 | 0.0003611 | 50 | 0.01777 | 0.000242 | 50 | 0.02275 | 0.0001195 | 50 |
| mlkem768_decaps | 0.08464 | 0.000365 | 50 | 0.02316 | 0.0001555 | 100 | 0.02958 | 0.0002198 | 50 |
| mlkem1024_keygen | 0.4778 | 0.0006132 | 50 | 0.158 | 0.0002815 | 100 | 0.1725 | 0.0002461 | 50 |
| mlkem1024_encaps | 0.08608 | 0.0005047 | 50 | 0.02325 | 0.0003156 | 67 | 0.03049 | 0.0001748 | 50 |
| mlkem1024_decaps | 0.1109 | 0.0002963 | 200 | 0.03019 | 0.0002528 | 75 | 0.03931 | 0.0002975 | 50 |

### ML-DSA (FIPS 204)

| Operation | Cortex-A76 ms/op | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 ms/op | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 ms/op | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|
| mldsa44_keygen | 0.1342 | 0.0002483 | 66 | 0.03905 | 0.000178 | 79 | 0.04962 | 0.0002034 | 50 |
| mldsa44_sign | 0.6269 | 0.0177 | 50 | 0.1555 | 0.005942 | 50 | 0.2139 | 0.007717 | 50 |
| mldsa44_verify | 0.06621 | 0.000311 | 50 | 0.01658 | 0.0001553 | 50 | 0.02242 | 0.0001338 | 50 |
| mldsa65_keygen | 0.2356 | 0.0006619 | 50 | 0.07223 | 0.0001699 | 150 | 0.09245 | 0.0002083 | 50 |
| mldsa65_sign | 1.002 | 0.0492 | 50 | 0.2402 | 0.01033 | 50 | 0.3438 | 0.01424 | 50 |
| mldsa65_verify | 0.09211 | 0.0005016 | 50 | 0.02349 | 0.0003667 | 50 | 0.03177 | 0.0002718 | 50 |
| mldsa87_keygen | 0.352 | 0.000684 | 50 | 0.103 | 0.0002212 | 150 | 0.1322 | 0.0004023 | 50 |
| mldsa87_sign | 1.02 | 0.05004 | 50 | 0.2485 | 0.01106 | 50 | 0.3566 | 0.01898 | 50 |
| mldsa87_verify | 0.1307 | 0.0007064 | 50 | 0.03338 | 0.0003459 | 59 | 0.04559 | 0.0003045 | 50 |

### UOV (NIST additional signatures, round 3)

pkc key generation and signing are classic's, and pkc+skc verification is
pkc's, so the sweep does not repeat them.

| Operation | Cortex-A76 ms/op | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 ms/op | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 ms/op | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|
| uov_ip_classic_keygen | 8.892 | 0.02151 | 150 | 2.572 | 0.002876 | 50 | 2.718 | 0.00351 | 51 |
| uov_ip_classic_sign | 0.3994 | 0.001306 | 50 | 0.1156 | 0.000341 | 50 | 0.08383 | 0.0002415 | 50 |
| uov_ip_classic_verify | 0.2036 | 0.001783 | 50 | 0.0682 | 0.0006602 | 50 | 0.06286 | 0.0003149 | 50 |
| uov_ip_pkc_verify | 1.745 | 0.00586 | 66 | 0.7029 | 0.002429 | 50 | 0.6382 | 0.004051 | 50 |
| uov_ip_pkcskc_keygen | 6.643 | 0.003878 | 50 | 1.973 | 0.002339 | 80 | 2.078 | 0.002929 | 50 |
| uov_ip_pkcskc_sign | 2.312 | 0.00409 | 50 | 0.8892 | 0.001385 | 50 | 0.755 | 0.002786 | 50 |
| uov_is_classic_keygen | 10.56 | 0.003307 | 250 | 3.167 | 0.00283 | 50 | 2.886 | 0.003144 | 50 |
| uov_is_classic_sign | 0.3311 | 0.00352 | 50 | 0.09998 | 0.001338 | 50 | 0.07355 | 0.001067 | 50 |
| uov_is_classic_verify | 0.1993 | 0.0004695 | 50 | 0.05861 | 0.000369 | 50 | 0.08339 | 5.218e-05 | 50 |
| uov_is_pkc_verify | 2.054 | 0.01526 | 50 | 0.8125 | 0.006293 | 54 | 0.8214 | 0.006838 | 50 |
| uov_is_pkcskc_keygen | 8.012 | 0.006386 | 50 | 2.466 | 0.003223 | 50 | 2.23 | 0.004589 | 50 |
| uov_is_pkcskc_sign | 2.609 | 0.007853 | 50 | 1.035 | 0.001865 | 50 | 0.9193 | 0.006442 | 50 |
| uov_iii_classic_keygen | 49.68 | 0.06264 | 50 | 13.71 | 0.01655 | 50 | 15.4 | 0.02997 | 50 |
| uov_iii_classic_sign | 1.451 | 0.005286 | 50 | 0.4024 | 0.001861 | 50 | 0.2712 | 0.001674 | 50 |
| uov_iii_classic_verify | 0.5318 | 0.003706 | 95 | 0.173 | 0.002077 | 50 | 0.1626 | 0.0003464 | 50 |
| uov_iii_pkc_verify | 6.737 | 0.01608 | 50 | 2.721 | 0.01772 | 50 | 2.514 | 0.02001 | 50 |
| uov_iii_pkcskc_keygen | 36.21 | 0.06661 | 55 | 10.24 | 0.01214 | 50 | 11.39 | 0.02361 | 50 |
| uov_iii_pkcskc_sign | 9.022 | 0.01287 | 50 | 3.304 | 0.008051 | 50 | 2.949 | 0.01048 | 50 |
| uov_v_classic_keygen | 151.1 | 0.1843 | 50 | 40.82 | 0.06963 | 50 | 46.75 | 0.08949 | 50 |
| uov_v_classic_sign | 3.348 | 0.02303 | 50 | 0.9123 | 0.01124 | 50 | 0.6548 | 0.000586 | 50 |
| uov_v_classic_verify | 0.9504 | 0.009188 | 50 | 0.3029 | 0.003605 | 50 | 0.2879 | 0.001236 | 50 |
| uov_v_pkc_verify | 15.74 | 0.05388 | 50 | 6.378 | 0.02437 | 50 | 5.862 | 0.03827 | 50 |
| uov_v_pkcskc_keygen | 109.4 | 0.1902 | 50 | 29.9 | 0.06352 | 50 | 33.92 | 0.06724 | 50 |
| uov_v_pkcskc_sign | 21.52 | 0.05604 | 50 | 7.871 | 0.02222 | 50 | 7.101 | 0.02478 | 50 |

### HQC (specification v5.1)

`PILOT_PK_ITERS_PERCENT=25` gives rounds of 60, 20 and 10 operations at HQC-1,
HQC-3 and HQC-5.

| Operation | Cortex-A76 ms/op | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 ms/op | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 ms/op | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|
| hqc_1_keygen | 0.4462 | 0.0004731 | 50 | 0.1638 | 0.0001041 | 85 | 0.1688 | 0.0002487 | 50 |
| hqc_1_encaps | 0.9053 | 0.0002122 | 50 | 0.3515 | 0.0004149 | 50 | 0.3289 | 0.0003051 | 50 |
| hqc_1_decaps | 1.858 | 0.0004011 | 50 | 0.6904 | 0.0003516 | 100 | 0.69 | 0.0003342 | 78 |
| hqc_3_keygen | 1.328 | 0.0007053 | 50 | 0.4996 | 0.0004644 | 50 | 0.4953 | 0.0006147 | 50 |
| hqc_3_encaps | 2.664 | 0.003673 | 50 | 1.038 | 0.0008094 | 50 | 0.9679 | 0.001056 | 50 |
| hqc_3_decaps | 5.256 | 0.001227 | 50 | 1.951 | 0.0009229 | 50 | 1.952 | 0.0009272 | 50 |
| hqc_5_keygen | 3.092 | 0.000981 | 50 | 1.157 | 0.0007481 | 60 | 1.16 | 0.0008005 | 50 |
| hqc_5_encaps | 6.194 | 0.003816 | 50 | 2.365 | 0.001359 | 50 | 2.253 | 0.001776 | 50 |
| hqc_5_decaps | 12.25 | 0.002626 | 50 | 4.481 | 0.001883 | 50 | 4.562 | 0.00195 | 50 |

### NTRU (NIST PQC round 3)

| Operation | Cortex-A76 ms/op | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 ms/op | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 ms/op | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|
| ntruhps509_keygen | 3.692 | 0.001035 | 50 | 1.175 | 0.0007499 | 50 | 1.034 | 0.001415 | 50 |
| ntruhps509_encaps | 0.1424 | 0.0004092 | 50 | 0.04608 | 0.0001803 | 66 | 0.04224 | 0.0001972 | 62 |
| ntruhps509_decaps | 0.2527 | 0.0004757 | 50 | 0.07954 | 0.0002319 | 50 | 0.07077 | 0.0002866 | 50 |
| ntruhps677_keygen | 3.352 | 0.001081 | 50 | 1.045 | 0.0005544 | 50 | 0.9807 | 0.001631 | 50 |
| ntruhps677_encaps | 0.1893 | 0.0003173 | 50 | 0.05876 | 0.0002882 | 50 | 0.05681 | 0.0002511 | 50 |
| ntruhps677_decaps | 0.2511 | 0.0003146 | 75 | 0.07739 | 0.0002443 | 50 | 0.07383 | 0.0004324 | 50 |
| ntruhps821_keygen | 6.535 | 0.003409 | 50 | 1.853 | 0.001121 | 50 | 1.7 | 0.002569 | 92 |
| ntruhps821_encaps | 0.2669 | 0.0005866 | 50 | 0.07962 | 0.0003962 | 50 | 0.07558 | 0.0002224 | 50 |
| ntruhps821_decaps | 0.4627 | 0.0003158 | 122 | 0.1306 | 0.0002041 | 550 | 0.1206 | 0.0004908 | 61 |
| ntruhrss701_keygen | 4.046 | 0.0008695 | 50 | 1.266 | 0.000578 | 50 | 1.18 | 0.00238 | 51 |
| ntruhrss701_encaps | 0.1212 | 0.0002441 | 81 | 0.04008 | 0.0001418 | 100 | 0.03673 | 0.0002597 | 50 |
| ntruhrss701_decaps | 0.2907 | 0.0005952 | 50 | 0.08995 | 0.0003692 | 50 | 0.08367 | 0.0003943 | 51 |

### NTRUEncrypt (IEEE Std 1363.1-2008)

| Operation | Cortex-A76 ms/op | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 ms/op | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 ms/op | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|
| ntruees401ep1_keygen | 0.8522 | 0.002272 | 50 | 0.3363 | 0.0007767 | 100 | 0.3419 | 0.0006975 | 104 |
| ntruees401ep1_encrypt | 0.1721 | 0.004435 | 50 | 0.05418 | 0.001672 | 50 | 0.05658 | 0.001988 | 50 |
| ntruees401ep1_decrypt | 0.3054 | 0.001237 | 54 | 0.09514 | 0.0004776 | 50 | 0.1093 | 0.000878 | 50 |
| ntruees443ep1_keygen | 0.8729 | 0.001222 | 50 | 0.3279 | 0.001261 | 50 | 0.3246 | 0.0007612 | 50 |
| ntruees443ep1_encrypt | 0.04912 | 0.0004467 | 50 | 0.01671 | 0.0001497 | 50 | 0.01688 | 0.0002374 | 50 |
| ntruees443ep1_decrypt | 0.08519 | 0.0004404 | 88 | 0.02566 | 0.0002026 | 100 | 0.02513 | 0.0002856 | 50 |
| ntruees449ep1_keygen | 1.051 | 0.002174 | 50 | 0.4128 | 0.001269 | 50 | 0.4108 | 0.001521 | 50 |
| ntruees449ep1_encrypt | 0.3043 | 0.01525 | 50 | 0.08531 | 0.003642 | 100 | 0.08041 | 0.003814 | 50 |
| ntruees449ep1_decrypt | 0.4666 | 0.001511 | 50 | 0.1249 | 0.0007191 | 50 | 0.1416 | 0.0008879 | 50 |
| ntruees541ep1_keygen | 0.7609 | 0.0009286 | 138 | 0.3735 | 0.0005937 | 150 | 0.3616 | 0.001273 | 50 |
| ntruees541ep1_encrypt | 0.1175 | 0.0009741 | 50 | 0.03318 | 0.0007396 | 56 | 0.0321 | 0.00048 | 50 |
| ntruees541ep1_decrypt | 0.1975 | 0.0009537 | 51 | 0.0569 | 0.0006537 | 50 | 0.06446 | 0.0005228 | 50 |
| ntruees677ep1_keygen | 1.437 | 0.002669 | 50 | 0.5629 | 0.001955 | 50 | 0.5739 | 0.002287 | 50 |
| ntruees677ep1_encrypt | 0.4034 | 0.0007507 | 100 | 0.1117 | 0.0003359 | 100 | 0.1087 | 0.0005719 | 50 |
| ntruees677ep1_decrypt | 0.7205 | 0.0008853 | 79 | 0.2048 | 0.0006781 | 100 | 0.2123 | 0.0007213 | 50 |
| ntruees1087ep1_keygen | 1.794 | 0.002992 | 50 | 0.8749 | 0.001632 | 55 | 0.8488 | 0.001647 | 50 |
| ntruees1087ep1_encrypt | 0.2599 | 0.001154 | 50 | 0.07402 | 0.0004437 | 50 | 0.07216 | 0.0004491 | 50 |
| ntruees1087ep1_decrypt | 0.4644 | 0.001515 | 50 | 0.1368 | 0.001018 | 50 | 0.1565 | 0.0008891 | 50 |
| ntruees1087ep2_keygen | 1.887 | 0.002348 | 90 | 0.9192 | 0.001041 | 150 | 0.9052 | 0.002304 | 50 |
| ntruees1087ep2_encrypt | 0.4705 | 0.001202 | 100 | 0.1321 | 0.0009539 | 50 | 0.1291 | 9.03e-05 | 50 |
| ntruees1087ep2_decrypt | 0.8567 | 0.002288 | 50 | 0.2505 | 0.0009208 | 50 | 0.2893 | 0.001085 | 50 |
| ntruees1171ep1_keygen | 2.56 | 0.00802 | 50 | 0.9815 | 0.003587 | 50 | 0.934 | 0.003461 | 50 |
| ntruees1171ep1_encrypt | 0.4088 | 0.001088 | 100 | 0.1279 | 0.0009228 | 50 | 0.1262 | 0.001715 | 50 |
| ntruees1171ep1_decrypt | 0.8542 | 0.002352 | 50 | 0.2359 | 0.001389 | 50 | 0.2455 | 0.001774 | 50 |
| ntruees1499ep1_keygen | 4.248 | 0.004647 | 50 | 1.503 | 0.002142 | 200 | 1.49 | 0.004266 | 50 |
| ntruees1499ep1_encrypt | 0.4285 | 0.001222 | 50 | 0.1272 | 0.0007795 | 81 | 0.1213 | 0.002273 | 50 |
| ntruees1499ep1_decrypt | 0.8055 | 0.002396 | 52 | 0.2273 | 0.000996 | 50 | 0.2358 | 0.002269 | 57 |

## Benchmark Discussion

- `ML-KEM` costs rise with the parameter set and the intervals are tight:
  ML-KEM-768 encapsulation is 0.06527 ms on the Cortex-A76, 0.01777 ms on the
  Cortex-X925 and 0.02275 ms on the Ryzen AI Max+ 395, with intervals 0.55%,
  1.4% and 0.53% of the mean wide.
- `ML-DSA` verification is cheaper than signing at every level on every host,
  by 7.4× to 10.9×.
- `ML-DSA` signing time is set by the rejection loop, and each process draws
  its own seed. ML-DSA-44 is the cheapest to sign on every host. ML-DSA-65 and
  ML-DSA-87 are close (1.002 against 1.02 ms on the Cortex-A76, 0.2402 against
  0.2485 ms on the Cortex-X925, 0.3438 against 0.3566 ms on the Ryzen AI Max+
  395), and on every host their two intervals overlap, so which of the two
  reads higher in a sweep is the draw of that run.
- `NTRU` key generation is dominated by its polynomial inversions and is the
  slowest operation of every round-3 parameter set on every host: on the Ryzen
  AI Max+ 395 it is 14.6× HPS-509 decapsulation and 32.1× HRSS-701
  encapsulation.
- `NTRU-HRSS-701` has the cheapest encapsulation of the four round-3 sets on
  every host (0.03673 ms on the Ryzen AI Max+ 395), and it is dearer than every
  ML-KEM encapsulation there (ML-KEM-512 at 0.01648 ms, ML-KEM-768 at 0.02275
  ms and ML-KEM-1024 at 0.03049 ms). `EES443EP1` encrypts and decrypts for less
  still (0.01688 ms and 0.02513 ms): it is the one product-form parameter set,
  so each of its convolutions is three sparse ones and an addition.
- `NTRU-HPS-509` key generation costs 14.6× ML-KEM-512's on the Ryzen AI Max+
  395 (1.034 ms against 0.07106 ms), 18.5× on the Cortex-X925 and 18.1× on the
  Cortex-A76. The NTRU rings are $\mathbb{Z}_q[x] / (x^N - 1)$ with prime $N$,
  which have no direct radix-2 NTT. Their products are Karatsuba's
  (`ntru_poly_mul.rs`), and key generation inverts twice with them: in the
  field by an Itoh–Tsujii chain and modulo $q$ by the specification's Newton
  iteration.
- `HQC` costs grow with the ring length as Karatsuba predicts: $n$ rises from
  17 669 to 57 637, so the dense products of §3.4 should cost
  $(57\,637/17\,669)^{\log_2 3} = 6.5$ times as much at HQC-5 as at HQC-1, and
  keygen, encaps and decaps measure 7.1×, 6.7× and 6.5× on the Cortex-X925
  (3.1× predicted at HQC-3, 2.8× to 3.1× measured). Decapsulation costs 1.9× to
  2.0× encapsulation because the decapsulation key is the 32-byte seed: each
  decapsulation derives $x$, $y$ and $s = x + h y$ again before it decrypts and
  re-encrypts. Against ML-KEM on the same host HQC is 26× slower to encapsulate
  at the first level (0.3515 ms against ML-KEM-512's 0.01337 ms) and 148×
  slower to decapsulate at the fifth (4.481 ms against ML-KEM-1024's 0.03019
  ms): ML-KEM's ring stays at degree 256 with an NTT, and HQC's grows with the
  security level and has none.

Timing baselines for the pq-crystals reference C, which the fetch scripts
download into the gitignored `third_party/` directory (it is not vendored), are
available through:

- `scripts/bench_mlkem_ref.sh`
- `scripts/bench_mldsa_ref.sh`

These are for cross-checking and performance calibration, not for production
integration.

## Validation

- Full crate tests (`cargo test`) include ML-KEM, ML-DSA, NTRU, and
  NTRUEncrypt roundtrip/tamper checks.
- ML-KEM and ML-DSA are pinned byte-for-byte, for every parameter set, to
  known-answer vectors produced by the pq-crystals reference implementations
  used as oracles (`tests/vectors/ml_kem_ref_kat.txt`,
  `tests/vectors/ml_dsa_ref_kat.txt`; each header names the reference commit,
  and `scripts/gen_pq_ref_vectors.sh` regenerates them reproducibly). These
  pin `keygen_from_seed` (public *and* private key bytes, so the secret-key
  wire layout is fixed), ML-KEM `encaps_with_randomness` (ciphertext and
  shared secret), `decaps` on both a freshly generated and an imported
  decapsulation key, the implicit-rejection output `J(z || c')` for a
  corrupted ciphertext, and ML-DSA deterministic signing (`rnd = 0^32`) over
  messages of 0, 33, and 200 bytes plus verification of each signature.
- NIST ACVP vectors from the official `usnistgov/ACVP-Server` repository add
  an independent check for every parameter set, each file carrying the exact
  URLs, commit, retrieval date and `tgId`/`tcId` of every case.
  `tests/vectors/ml_kem_acvp_fips203.txt` (commit `975de31e`) holds keyGen,
  encapsulation, valid and modified-ciphertext decapsulation (the test asserts
  `K = J(z || c)` for the modified one), and the key checks that must refuse a
  modified `H(ek)` and an out-of-range `ek`, for ML-KEM-512/768/1024;
  `tests/vectors/ml_kem_fips203_subset.txt` (commit `112690e8`) is the earlier
  ML-KEM-512 subset. `tests/vectors/ml_dsa_fips204_subset.txt` (commit
  `975de31e`) holds keyGen (public and secret key), deterministic and hedged
  sigGen, and sigVer with NIST's verdict for each of its five reasons (valid,
  modified message, commitment, `z` and hint), for ML-DSA-44/65/87. Negative
  tests also cover a flipped bit at every offset of a reference signature,
  non-canonical hint encodings on every parameter set, a signature under
  another parameter set, and context strings longer than 255 bytes.
- Specification-level tests pin the arithmetic to the standards themselves: the
  NTT tables against FIPS 203 Appendix A and FIPS 204 Appendix B, ML-KEM's
  Barrett reduction over all $2^{25}$ inputs, ML-DSA's Decompose, Power2Round,
  and CoeffFromHalfByte exhaustively against the specification's formulas, NTT
  round trips and schoolbook products, literal FIPS 204 algorithms as test
  oracles, exact rejection-bound boundaries, the 814-attempt signing cap, and
  refusal of private keys with out-of-range $s_1$ or $s_2$.
- NTRU reproduces all 100 entries of the NIST PQC round-3 KAT file for each
  parameter set byte for byte, eight sampled entries by default and the full
  sweep under `cargo test --release --lib -- ntru --ignored`. The files in
  `kat/` are unmodified copies from NIST's submission package
  (`kat/README.md` gives their source and SHA-256 digests).
- UOV reproduces the Round-3 submission's reference implementation, run
  through NIST's KAT harness, for all four parameter sets and all three
  variants: `tests/vectors/uov_r3_kat.txt` holds the first ten records per
  set (seed, message, csk, SHA-256 digests of cpk, epk and esk, and the
  signature), regenerated by `scripts/gen_uov_ref_vectors.sh`, whose
  cross-check asserts that the variants agree on every field. `reference_kat`
  replays each set's first record in a debug build and all forty in a release
  build: key generation from the KAT DRBG, both expansions, esk import,
  signing under esk and (by the §5.1.3 path) under csk, and verification
  under cpk and epk. Unit tests check the sizes against Table 4, the field
  arithmetic exhaustively (including FIPS 197's {57}·{83} = {c1} in
  $\mathbb{F}_{256}$), word-wise against scalar products, the elimination on
  random and singular systems, refusal of altered signatures and of an esk
  that is not its seed's expansion, and every wire and blob round trip.
- HQC reproduces every record of the known-answer files the HQC team
  publishes with its v5.1.0 release, for all three parameter sets:
  `tests/vectors/hqc_kat.txt` keeps the 300 records with the encapsulation key
  and the ciphertext as SHA-256 digests, and `reference_kat` replays the first
  record of each set in a debug build and all 300 in a release build (key
  generation and encapsulation from the KAT DRBG, decapsulation of the
  result). `tests/vectors/hqc_rs.txt` keeps five of the team's Reed-Solomon
  samples from each of eight scenarios per set, including words beyond the
  correction capacity, and pins the encoding, the syndromes, the
  error-locator polynomial, the error positions and the decoded message. Unit
  tests check the sizes, Table 4's masks and rejection thresholds, the
  printed generator polynomials and Reed-Muller matrix, the reduction modulo
  n over every candidate, the ring product against its definition, Reed-Muller
  decoding up to half the distance, and implicit rejection (the key is
  $J(H(ek) \Vert \sigma \Vert c)$ for a ciphertext altered in u, v, the salt,
  or u's bits from n on).
- NTRUEncrypt parameter sets are checked against
  `tests/vectors/ntru_ees_sves3_reference.txt` by tests generated by the
  `define_ees_set!` macro in `ntru_ees_core.rs`. The reference implementation's
  key blobs must parse and re-encode byte-for-byte, its ciphertexts must
  decrypt, and replaying the random octets it drew must reproduce each
  ciphertext exactly. This crate's own ciphertexts and key pairs, which the
  reference implementation accepted, are pinned the same way, and
  `scripts/ees_ref_vectors/generate.sh` regenerates the file. Negative tests
  reject key blobs with a wrong tag, OID or length, set padding bits, repeated
  or overlapping private-key indices, out-of-range indices or trit octets,
  wrong weights, and a public key that fails kpv3 against the private key.

## References

Primary standards PDFs are stored in `pubs/`. The canonical BibTeX entries are
in [README.md](README.md).

- Miklos Ajtai, "Generating Hard Instances of Lattice Problems (Extended
  Abstract)," *Proceedings of the Twenty-Eighth Annual ACM Symposium on Theory
  of Computing (STOC '96)*, pp. 99-108, 1996.
  DOI: [10.1145/237814.237838](https://doi.org/10.1145/237814.237838)
- Miklos Ajtai and Cynthia Dwork, "A Public-Key Cryptosystem with
  Worst-Case/Average-Case Equivalence," *Proceedings of the Twenty-Ninth
  Annual ACM Symposium on Theory of Computing (STOC '97)*, pp. 284-293, 1997.
  DOI: [10.1145/258533.258604](https://doi.org/10.1145/258533.258604)
- National Institute of Standards and Technology, *Module-Lattice-Based
  Key-Encapsulation Mechanism Standard (FIPS 203)*, 2024.
  DOI: [10.6028/NIST.FIPS.203](https://doi.org/10.6028/NIST.FIPS.203)
  (local copy: `pubs/fips203-ml-kem.pdf`)
- National Institute of Standards and Technology, *Module-Lattice-Based Digital
  Signature Standard (FIPS 204)*, 2024.
  DOI: [10.6028/NIST.FIPS.204](https://doi.org/10.6028/NIST.FIPS.204)
  (local copy: `pubs/fips204-ml-dsa.pdf`)
- Cong Chen, Oussama Danba, Jeffrey Hoffstein, Andreas Hülsing, Joost Rijneveld,
  John M. Schanck, Peter Schwabe, William Whyte, Zhenfei Zhang, Tsunekazu Saito,
  Takashi Yamakawa, and Keita Xagawa, *NTRU — Algorithm Specifications and
  Supporting Documentation* (round-3 NIST PQC submission), 2020-09-30,
  published in NIST's submission package `NTRU-Round3.zip`
  (<https://csrc.nist.gov/CSRC/media/Projects/post-quantum-cryptography/documents/round-3/submissions/NTRU-Round3.zip>)
  (local copy: `pubs/ntru-round3-specification.pdf`). This crate's round-3 NTRU
  implementation is written from that specification and validates against the
  package's KAT files.
- Ward Beullens, Ming-Shing Chen, Jintai Ding, Boru Gong, Matthias J.
  Kannwischer, Jacques Patarin, Bo-Yuan Peng, Dieter Schmidt, Cheng-Jhih Shih,
  Chengdong Tao and Bo-Yin Yang, *UOV: Unbalanced Oil and Vinegar — Algorithm
  Specifications and Supporting Documentation*, version 3.0, 2026-08-30,
  NIST additional signatures Round 3, published in NIST's package `UOV-R3.zip`
  (<https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/UOV-R3.zip>)
  (local copy: `pubs/uov-round3-specification.pdf`). This crate's UOV is
  written from that specification and validates against the package's
  reference implementation.
- Aviad Kipnis, Jacques Patarin and Louis Goubin, "Unbalanced Oil and Vinegar
  Signature Schemes," *EUROCRYPT '99*, LNCS 1592, pp. 206–222, 1999.
  DOI: [10.1007/3-540-48910-X_15](https://doi.org/10.1007/3-540-48910-X_15)
  (local copy:
  `pubs/kipnis-patarin-goubin-1999-unbalanced-oil-and-vinegar-signature-schemes.pdf`)
- Aviad Kipnis and Adi Shamir, "Cryptanalysis of the Oil and Vinegar
  Signature Scheme," *CRYPTO '98*, LNCS 1462, pp. 257–266, 1998 (the attack
  on balanced Oil and Vinegar that motivates $v > m$).
  DOI: [10.1007/BFb0055733](https://doi.org/10.1007/BFb0055733)
  (local copy:
  `pubs/kipnis-shamir-1998-cryptanalysis-of-the-oil-and-vinegar-signature-scheme.pdf`)
- Ward Beullens, "Improved Cryptanalysis of UOV and Rainbow," *EUROCRYPT
  2021*, LNCS 12696, pp. 348–373, 2021 (the oil-space description UOV v3.0
  is written in, and the intersection attack of its §4.4).
  DOI: [10.1007/978-3-030-77870-5_13](https://doi.org/10.1007/978-3-030-77870-5_13)
  (local copy: `pubs/beullens-2021-improved-cryptanalysis-of-uov-and-rainbow.pdf`)
- Ward Beullens, Ming-Shing Chen, Shih-Hao Hung, Matthias J. Kannwischer,
  Bo-Yuan Peng, Cheng-Jhih Shih and Bo-Yin Yang, "Oil and Vinegar: Modern
  Parameters and Implementations," *IACR TCHES* 2023(3), pp. 321–365.
  DOI: [10.46586/tches.v2023.i3.321-365](https://doi.org/10.46586/tches.v2023.i3.321-365)
- Philippe Gaborit, Carlos Aguilar-Melchor, Nicolas Aragon, Slim Bettaieb,
  Loïc Bidoux, Olivier Blazy, Jean-Christophe Deneuville, Edoardo Persichetti,
  Gilles Zémor, Jurjen Bos, Arnaud Dion, Jérôme Lacan, Jean-Marc Robert, Pascal
  Véron, Paulo L. Barreto, Santosh Ghosh, Shay Gueron, Tim Güneysu, Rafael
  Misoczki, Jan Richter-Brockmann, Nicolas Sendrier, Jean-Pierre Tillich and
  Valentin Vasseur, *Hamming Quasi-Cyclic (HQC)*, version 5.1, 2026-11-09 (<https://pqc-hqc.org/doc/hqc_specifications_v5.1.pdf>, local
  copy: `pubs/hqc-specification-v5.1.pdf`). This crate's HQC is written from
  that specification and validates against the HQC team's published
  known-answer files.
- Torbjörn Granlund and Peter L. Montgomery, "Division by invariant integers
  using multiplication," *PLDI '94*, pp. 61–72, 1994 (the reciprocal that
  reduces SampleSupport1's candidates).
- K. E. Batcher, "Sorting networks and their applications", *AFIPS Spring
  Joint Computer Conference*, 1968, pp. 307–314 (the constant-time sort in
  `Fixed_Type`).
- D. E. Knuth, *The Art of Computer Programming*, Vol. 3: *Sorting and
  Searching*, 2nd ed., Addison-Wesley, 1998, §5.3.4.
- T. Itoh and S. Tsujii, "A fast algorithm for computing multiplicative
  inverses in GF(2^m) using normal bases", *Information and Computation*
  78(3), 1988, pp. 171–177 (the addition chain behind the constant-time
  inversions in $S/2$ and $S/3$).
- R. Lidl and H. Niederreiter, *Finite Fields*, Encyclopedia of Mathematics
  and its Applications 20, Cambridge University Press, 2nd ed., 1997.
- IEEE Standards Association, *IEEE Standard Specification for Public Key
  Cryptographic Techniques Based on Hard Problems over Lattices*, IEEE Std
  1363.1-2008, 2008-08-29.
  DOI: [10.1109/IEEESTD.2009.4800404](https://doi.org/10.1109/IEEESTD.2009.4800404)
  The IEEE text itself is not held here. The NTRUEncrypt implementation follows
  its public companion, the Consortium for Efficient Embedded Security's
  *EESS #1: Implementation Aspects of NTRUEncrypt*, v3.1, 2015-09-20 (local
  copy: `pubs/eess1-v3.1.pdf`), whose section numbers the code cites, and is
  validated by interoperability with the standard authors' reference
  implementation.
- Reference code is used only as a black-box oracle for test vectors and as a
  benchmark baseline, never as a source for this crate's code. It is fetched on
  demand into a gitignored `third_party/` directory by
  `scripts/fetch_mlkem_refs.sh`, `scripts/fetch_mldsa_refs.sh` and
  `scripts/fetch_uov_ref.sh` (the UOV package, checked against its SHA-256)
  and `scripts/fetch_hqc_ref.sh` (the HQC repository at its v5.1.0 commit, of
  which only the known-answer files are read), and into a
  scratch build by `scripts/ees_ref_vectors/generate.sh` (Security Innovation's
  NTRUEncrypt at a pinned commit). None of it is vendored in the repository.
