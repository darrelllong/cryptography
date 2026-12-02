# Post-quantum cryptography

This guide covers the post-quantum schemes under
[`src/public_key/`](src/public_key/README.md): ML-KEM, ML-DSA, the round-3
NTRU KEMs, NTRUEncrypt SVES-3, UOV and HQC. Sizes are bytes unless marked as
bits. Section, table and algorithm numbers refer to the specification named
for the scheme. Local copies are in `pubs/` and indexed in
[BIBLIOGRAPHY.md](BIBLIOGRAPHY.md#local-copies). The
[manual](MANUAL.md#post-quantum) has protocol-level examples, and
[SPECIFICATIONS.md](SPECIFICATIONS.md#which-test-checks-which-public-key-operation)
names the test behind each operation.

## Scope

| Scheme | Function | Written from | Parameter sets | Source |
|---|---|---|---|---|
| ML-KEM | KEM | [FIPS 203](pubs/fips203-ml-kem.pdf), 2024-08-13 | ML-KEM-512, ML-KEM-768, ML-KEM-1024 | [`ml_kem.rs`](src/public_key/ml_kem.rs) |
| ML-DSA | signature | [FIPS 204](pubs/fips204-ml-dsa.pdf), 2024-08-13 | ML-DSA-44, ML-DSA-65, ML-DSA-87 | [`ml_dsa.rs`](src/public_key/ml_dsa.rs) |
| NTRU, round 3 | KEM | [NTRU: Algorithm Specifications and Supporting Documentation](pubs/ntru-round3-specification.pdf), 2020-09-30 | ntruhps2048509, ntruhps2048677, ntruhps4096821, ntruhrss701 | [`ntru_pqc_shared.rs`](src/public_key/ntru_pqc_shared.rs), [`ntru_poly_mul.rs`](src/public_key/ntru_poly_mul.rs), `ntru_hps509.rs`, `ntru_hps677.rs`, `ntru_hps821.rs`, `ntru_hrss701.rs` |
| NTRUEncrypt SVES-3 | public-key encryption | [EESS #1 v3.1](pubs/eess1-v3.1.pdf), 2015-09-20 | ees401ep1, ees443ep1, ees449ep1, ees541ep1, ees677ep1, ees1087ep1, ees1087ep2, ees1171ep1, ees1499ep1 | [`ntru_ees_core.rs`](src/public_key/ntru_ees_core.rs) and nine `ntru_ees*.rs` modules |
| UOV | signature | [UOV v3.0](pubs/uov-round3-specification.pdf), 2026-08-30 | uov-Ip, uov-Is, uov-III, uov-V, each in the classic, pkc and pkc+skc variants | [`uov.rs`](src/public_key/uov.rs) |
| HQC | KEM | [HQC v5.1](pubs/hqc-specification-v5.1.pdf), 2026-11-09 | HQC-1, HQC-3, HQC-5 | [`hqc.rs`](src/public_key/hqc.rs) |

FIPS 203 and FIPS 204 are standards. The NTRU, UOV and HQC documents are their
submitters' specifications. EESS #1 is the public edition of the specification
behind IEEE Std 1363.1-2008 and ANSI X9.98.

The code is written from these documents and uses SHA-1, SHA-256, SHA-3, SHAKE
and AES from this crate. Other implementations are run only as oracles for
test vectors ([Validation](#validation)).

Not implemented:

- ML-KEM: K-PKE (FIPS 203 Algorithms 13 to 15) is not exposed as an
  encryption scheme, as §3.3 requires.
- ML-DSA: HashML-DSA (FIPS 204 Algorithms 4 and 5). No entry point accepts a
  precomputed $M'$ or $\mu$.
- Round-3 NTRU: seeded key generation and encapsulation, and any validation
  of an imported key beyond its length.
- NTRUEncrypt: schemes other than SVES-3, parameter sets other than the nine
  listed, and the ASN.1 of EESS #1 §11.
- UOV: the 4-round AES option for ExpandP (§3.2.2) and the row-limited
  elimination (§5.1.1).
- HQC: a stored expanded decapsulation key. The key is the 32-byte seed.
- PKIX: `SubjectPublicKeyInfo` and PKCS #8 exist for ML-KEM and ML-DSA keys
  only. The crate produces no certificate or CMS structure.

## Conventions

**Paths.** Every type is exported from `cryptography::vt`. The modules
`cryptography::public_key::{ml_kem, ml_dsa, uov, hqc}` are public and hold the
same types. The NTRU and NTRUEncrypt modules are crate-private, so their types
are reachable only through `cryptography::vt`. The name `vt` does not select
an implementation or change its timing.

**Randomness.** Randomized operations take `&mut R` with
`R: cryptography::Csprng`:

```text
pub trait Csprng {
    fn fill_bytes(&mut self, out: &mut [u8]);
    fn next_u64(&mut self) -> u64 { ... }
}
```

`fill_bytes` has no failure return, so the failed-RBG outputs of FIPS 203
Algorithms 19 and 20 and FIPS 204 Algorithms 1 and 2 have no counterpart. The
crate does not check the security strength of the generator. Its generators
([SYMMETRIC.md](SYMMETRIC.md#csprngs)) are deterministic and take a secret
seed from the caller.

**Names.** `keygen` draws from a generator. `keygen_from_seed`,
`encaps_with_randomness`, `sign_with_randomness` and `sign_with_salt` take the
random input from the caller and are deterministic. `to_wire_bytes` and
`from_wire_bytes` use the scheme's own byte layout, which does not carry the
parameter set. `to_key_blob` and `from_key_blob` are crate-defined: one byte
naming the parameter set, then the wire bytes.

**Refusals.** Parsers return `Option<Self>`, and `None` is the refusal. Only
NTRUEncrypt has an error enum, `NtruEesError`. A KEM decapsulation returns a
shared secret for a forged ciphertext too (implicit rejection), so its return
value is not an authentication result.

**Secrets.** `Debug` on a private key or shared secret prints `<redacted>`.
Private keys and shared secrets wipe their storage when dropped. Buffers
returned by `to_wire_bytes`, `to_key_blob` and `to_pkcs8_der` are copies the
caller owns; `cryptography::zeroize_slice` wipes them.

## Encodings

| Scheme | `to_wire_bytes` layout | Parameter set comes from | `to_key_blob` | PKIX containers |
|---|---|---|---|---|
| ML-KEM | FIPS 203 encodings of `ek`, `dk` and `c` (Algorithms 13, 14 and 16) | `MlKemParameterSet` argument | keys | `SubjectPublicKeyInfo` and PKCS #8, RFC 9935 |
| ML-DSA | FIPS 204 pkEncode, skEncode, sigEncode (Algorithms 22, 24, 26) | `MlDsaParameterSet` argument | keys and signatures | `SubjectPublicKeyInfo` and PKCS #8, RFC 9881 |
| NTRU, round 3 | `pack_Rq0`, `pack_S3`, `pack_Sq` of the specification's §1.8 | the type | none | none |
| NTRUEncrypt | crate-defined profile: the reference implementation's key framing around EESS #1 RE2OSP (§8.6.1) | the type, and a three-octet identifier inside each key | none | none |
| UOV | the §3.3 layouts of epk, cpk, esk, csk and the signature | `UovParameterSet` argument | keys and signatures | none |
| HQC | the §4.2 layouts of the keys and ciphertext | `HqcParameterSet` argument | keys | none |

## Timing Claims

`scripts/ct_codegen.sh` builds the probe crate `scripts/ct_probe` for one
target, extracts the release assembly of each claimed operation, and lists its
conditional branches as loop back-edges, failure guards or unclassified. A
person reads the unclassified branches, `scripts/ct_budgets/<triple>.txt`
records how many a reading accounted for, and the script fails when a build
shows more. Budgets exist for `aarch64-apple-darwin`,
`aarch64-unknown-linux-gnu` and `x86_64-unknown-linux-gnu`. The script
classifies branches, not memory addresses, and a reading holds for the
compiler and target it was made on.
[VALIDATION.md](VALIDATION.md#constant-time-checks) gives the commands.

| Operation | Claim | Calls followed | Documented exception |
|---|---|---|---|
| `MlKem::decaps` | `ml-kem-decaps` | one level | none |
| `NtruHps509::decaps` | `ntru-hps509-decaps` | none | none |
| UOV signing, $q = 16$ (uov-Is) | `uov-sign-gf16` | three levels | the retry when the linear system is singular (§5.1.1) |
| UOV signing, $q = 256$ (uov-Ip, uov-III, uov-V) | `uov-sign-gf256` | three levels | the same |
| `Hqc::decaps` | `hqc-decaps` | three levels | SampleSupport1's rejections while regenerating $x$ and $y$: decapsulation as a whole is variable-time in the key |

A callee the compiler inlined is part of its caller's listing. A callee left
out of line beyond the stated depth is not listed. No other operation in this
guide has a claim.

## ML-KEM

[`ml_kem.rs`](src/public_key/ml_kem.rs) implements FIPS 203 Algorithms 3 to 21
for the three parameter sets of §8 Table 2. The module documentation maps
each algorithm to its function.

### ML-KEM parameters

$n = 256$ and $q = 3329$. The encapsulation key is $384k + 32$ bytes, the
decapsulation key $768k + 96$ and the ciphertext $32(d_u k + d_v)$ (§8
Table 3).

| Set | Category | $k$ | $\eta_1$ | $\eta_2$ | $d_u$ | $d_v$ | `ek` | `dk` | `c` | $K$ |
|---|:---:|:---:|:---:|:---:|:---:|:---:|---:|---:|---:|---:|
| `MlKem512` | 1 | 2 | 3 | 2 | 10 | 4 | 800 | 1632 | 768 | 32 |
| `MlKem768` | 3 | 3 | 2 | 2 | 10 | 4 | 1184 | 2400 | 1088 | 32 |
| `MlKem1024` | 5 | 4 | 2 | 2 | 11 | 5 | 1568 | 3168 | 1568 | 32 |

`MlKemParameterSet` returns these from `k()`, `public_key_len()`,
`private_key_len()`, `ciphertext_len()` and `shared_secret_len()`.

### ML-KEM API

```text
MlKem::keygen<R: Csprng>(params: MlKemParameterSet, rng: &mut R)
    -> Option<(MlKemPublicKey, MlKemPrivateKey)>
MlKem::keygen_from_seed(params: MlKemParameterSet, seed: &[u8; 64])
    -> (MlKemPublicKey, MlKemPrivateKey)
MlKem::encaps<R: Csprng>(public_key: &MlKemPublicKey, rng: &mut R)
    -> (MlKemCiphertext, MlKemSharedSecret)
MlKem::encaps_with_randomness(public_key: &MlKemPublicKey, randomness: &[u8; 32])
    -> (MlKemCiphertext, MlKemSharedSecret)
MlKem::decaps(private_key: &MlKemPrivateKey, ciphertext: &MlKemCiphertext)
    -> Option<MlKemSharedSecret>

MlKemPublicKey
    from_wire_bytes(params: MlKemParameterSet, bytes: &[u8]) -> Option<Self>
    from_key_blob(blob: &[u8]) -> Option<Self>
    from_spki_der(der: &[u8]) -> Option<Self>
    from_spki_pem(pem: &str) -> Option<Self>
    to_wire_bytes(&self) -> Vec<u8>     to_key_blob(&self) -> Vec<u8>
    to_spki_der(&self) -> Vec<u8>       to_spki_pem(&self) -> String
    parameter_set(&self) -> MlKemParameterSet

MlKemPrivateKey
    from_wire_bytes<R: Csprng>(params: MlKemParameterSet, bytes: &[u8], rng: &mut R) -> Option<Self>
    from_key_blob<R: Csprng>(blob: &[u8], rng: &mut R) -> Option<Self>
    from_pkcs8_der<R: Csprng>(der: &[u8], rng: &mut R) -> Option<Self>
    from_pkcs8_ber<R: Csprng>(ber: &[u8], rng: &mut R) -> Option<Self>
    from_pkcs8_pem<R: Csprng>(pem: &str, rng: &mut R) -> Option<Self>
    to_wire_bytes(&self) -> Vec<u8>     to_key_blob(&self) -> Vec<u8>
    to_pkcs8_der(&self) -> Vec<u8>      to_pkcs8_pem(&self) -> String
    parameter_set(&self) -> MlKemParameterSet

MlKemCiphertext
    from_wire_bytes(params: MlKemParameterSet, bytes: &[u8]) -> Option<Self>
    to_wire_bytes(&self) -> Vec<u8>     parameter_set(&self) -> MlKemParameterSet

MlKemSharedSecret
    from_wire_bytes(bytes: &[u8]) -> Option<Self>
    to_wire_bytes(&self) -> [u8; 32]
```

| Entry point | FIPS 203 | Bytes drawn from `rng` |
|---|---|---:|
| `keygen` | ML-KEM.KeyGen (Algorithm 19), then the pair-wise consistency test of §7.1 step 4 on the new pair | 96 |
| `keygen_from_seed` | ML-KEM.KeyGen_internal (Algorithm 16) on `seed` $= d \Vert z$ | 0 |
| `encaps` | ML-KEM.Encaps (Algorithm 20) | 32 |
| `encaps_with_randomness` | ML-KEM.Encaps_internal (Algorithm 17) with $m$ = `randomness` | 0 |
| `decaps` | ML-KEM.Decaps (Algorithm 21) | 0 |
| a private-key importer reading `dk` without its seed | the key pair check of §7.1 | 32, once the earlier checks pass |

FIPS 203 §3.3 reserves the two derandomized entry points for testing and
requires the generator behind `keygen` and `encaps` to be an approved RBG of
strength 128, 192 and 256 bits for the three sets.

The shared secret is 32 bytes. §3.3 permits its direct use as a symmetric key
and requires any further derivation to follow SP 800-108 and SP 800-56C.

A private key from `keygen`, `keygen_from_seed`, or a PKCS #8 `seed` or `both`
retains its 64-byte seed. A key read from `dk` alone has none. The seed decides
only which PKCS #8 form the key writes, and `==` ignores it. The private key
has no accessor for the public key: `ek` is bytes $[384k, 768k + 32)$ of `dk`.

Each key expands the matrix $\hat{A}$ on first use and keeps it, which §3.3
permits. A clone starts with an empty cache.

### ML-KEM key checks and failures

Every `MlKemPublicKey`, `MlKemPrivateKey` and `MlKemCiphertext` passed its
checks when it was built. `encaps` checks nothing further, and `decaps` checks
only that the parameter sets match.

| FIPS 203 check | Where it runs |
|---|---|
| §7.2 type check: `ek` is $384k + 32$ bytes | `MlKemPublicKey::from_wire_bytes` |
| §7.2 modulus check: every 12-bit coefficient is below $q$ | `MlKemPublicKey::from_wire_bytes`; on the `ek` inside `dk` in `MlKemPrivateKey::from_wire_bytes` |
| §7.3 ciphertext type check: `c` is $32(d_u k + d_v)$ bytes | `MlKemCiphertext::from_wire_bytes` |
| §7.3 decapsulation-key type check: `dk` is $768k + 96$ bytes | `MlKemPrivateKey::from_wire_bytes` |
| §7.3 hash check: the stored $H(ek)$ equals the hash of the embedded `ek` | `MlKemPrivateKey::from_wire_bytes` |
| §7.1 step 4, pair-wise consistency | `MlKemPrivateKey::from_wire_bytes`, and `MlKem::keygen` on the pair it returns |
| §7.1 step 1, seed consistency | `from_pkcs8_*` on a `both`: the expanded key must equal the one the seed generates |

`from_key_blob`, `from_spki_*` and a PKCS #8 `expandedKey` reach the same
`from_wire_bytes` checks. The crate adds one check FIPS 203 does not ask for: a
`dk` whose $\hat{s}$ is not canonically packed is refused.

The checks do not establish that a pair came from ML-KEM.KeyGen (§7.1): an
expanded key whose $z$ alone was altered passes.

| Call | Result | Condition |
|---|---|---|
| `MlKem::keygen` | `None` | the new pair failed the pair-wise consistency test, which is a fault of the module and not a condition to retry |
| `MlKem::decaps` | `None` | the key and the ciphertext belong to different parameter sets |
| `MlKem::decaps` | `Some(K)` | always, within one parameter set. For a ciphertext that is not the re-encryption of its own decryption, $K$ is the implicit-rejection value $\bar{K} = J(z \Vert c)$. |
| `MlKemPublicKey::from_wire_bytes` | `None` | wrong length, or a coefficient field in $[q, 4095]$ |
| `MlKemPrivateKey::from_wire_bytes` | `None` | wrong length, a failed check from the table above, or a non-canonical $\hat{s}$ |
| `MlKemCiphertext::from_wire_bytes` | `None` | wrong length. Every byte string of the right length is accepted. |
| `MlKemSharedSecret::from_wire_bytes` | `None` | not 32 bytes |
| `from_key_blob` | `None` | empty input, unknown tag, or a body `from_wire_bytes` refuses |
| `from_spki_der` | `None` | not strict DER, trailing bytes, an identifier other than the three below, parameters present, or a key `from_wire_bytes` refuses |
| `from_pkcs8_der` | `None` | not strict DER, trailing bytes, wrong identifier, parameters present, a `privateKey` that is not a DER `seed`, `expandedKey` or `both` of the parameter set's sizes, a refused expanded key, a `both` that fails seed consistency, or a version 2 `publicKey` that differs from the `ek` inside the key |

### ML-KEM encodings

`to_wire_bytes` gives the FIPS 203 byte strings:

```text
ek = ByteEncode12(t̂) ‖ ρ                 384k + 32 bytes
dk = dk_PKE ‖ ek ‖ H(ek) ‖ z              768k + 96 bytes, dk_PKE = ByteEncode12(ŝ)
c  = c1 ‖ c2                              32·du·k + 32·dv bytes
```

`to_key_blob` on a key prepends the tag `0x02`, `0x03` or `0x04`. The
ciphertext and the shared secret have no blob form.

The PKIX forms follow RFC 9935:

- `to_spki_der` and `to_spki_pem` write a `SubjectPublicKeyInfo` (§4) under
  `id-alg-ml-kem-512`, `-768` or `-1024` (2.16.840.1.101.3.4.4.1, .2, .3) with
  the parameters absent (§3) and `ek` as the `subjectPublicKey`. The PEM label
  is `PUBLIC KEY` (RFC 7468 §13).
- `to_pkcs8_der` and `to_pkcs8_pem` write a version 1 `OneAsymmetricKey` with
  no public key. Its `privateKey` is the §6 `CHOICE`: the 64-byte `seed`
  $d \Vert z$ when the key retains one, otherwise the `expandedKey` `dk`.
  `both` is never written. The PEM label is `PRIVATE KEY` (RFC 7468 §10).
- `from_pkcs8_der` accepts the three alternatives, told apart by tag. A `seed`
  is expanded by ML-KEM.KeyGen_internal. Only an `expandedKey` draws from
  `rng`. Attributes are ignored.
- `from_pkcs8_ber` accepts any BER encoding of the container (RFC 5958 §2).
  `from_pkcs8_pem` and `from_spki_pem` do the same for the armored container.
  The `CHOICE` inside must still be DER (RFC 9935 §6).

### ML-KEM algorithm and implementation

With $H$ = SHA3-256, $G$ = SHA3-512, $J$ = SHAKE256 to 32 bytes,
$\mathrm{PRF}_\eta(s, b)$ = SHAKE256($s \Vert b$) to $64\eta$ bytes and
SampleNTT over SHAKE128:

```text
KeyGen_internal(d, z):   (ρ, σ) = G(d ‖ k)
                         Â[i][j] = SampleNTT(ρ ‖ j ‖ i)
                         s[i] = CBD_η1(PRF(σ, i))        e[i] = CBD_η1(PRF(σ, k + i))
                         t̂ = Â ∘ NTT(s) + NTT(e)
                         ek = ByteEncode12(t̂) ‖ ρ
                         dk = ByteEncode12(NTT(s)) ‖ ek ‖ H(ek) ‖ z

Encaps_internal(ek, m):  (K, r) = G(m ‖ H(ek))
                         y[i] = CBD_η1(PRF(r, i))    e1[i] = CBD_η2(PRF(r, k + i))    e2 = CBD_η2(PRF(r, 2k))
                         u = NTT⁻¹(Âᵀ ∘ NTT(y)) + e1
                         v = NTT⁻¹(t̂ᵀ ∘ NTT(y)) + e2 + Decompress_1(m)
                         c = ByteEncode_du(Compress_du(u)) ‖ ByteEncode_dv(Compress_dv(v))

Decaps_internal(dk, c):  m′ = ByteEncode_1(Compress_1(v′ − NTT⁻¹(ŝᵀ ∘ NTT(u′))))
                         (K′, r′) = G(m′ ‖ H(ek))        K̄ = J(z ‖ c)
                         c′ = K-PKE.Encrypt(ek, m′, r′)
                         K = K′ if c = c′, otherwise K̄
```

Implementation choices, each in `ml_kem.rs`:

- Coefficients are canonical integers in $[0, q)$ held in `u16`. There is no
  Montgomery or signed form.
- Sums and differences reduce by one masked subtraction (`reduce_once`).
  Products reduce by Barrett's method with shift 25 and multiplier
  $\lfloor 2^{25}/q \rfloor = 10079$ (`barrett_almost_reduce`). The source
  derives the bound, and a test checks all $2^{25}$ inputs.
- `NTT_ZETAS` and `MULTIPLY_GAMMAS` are computed at compile time from
  $\zeta = 17$ and compared with Appendix A by a test. NTT (Algorithm 9),
  NTT⁻¹ (Algorithm 10) and MultiplyNTTs (Algorithms 11 and 12) follow the
  pseudocode on canonical values.
- Compress$_d$ replaces the division by $q$ with a multiplication by
  $\lceil 2^{33}/q \rceil = 2\,580\,335$ and a shift by 33
  (`compress_rounding`), exact for every dividend the scheme forms.
- SampleNTT (Algorithm 7) is an unbounded rejection loop on the public seed
  $\rho$. SamplePolyCBD (Algorithm 8) adds bits at public positions.
- ByteEncode and ByteDecode (Algorithms 5 and 6) run through a bit
  accumulator whose control flow depends on $d$ alone.

### ML-KEM timing and secrets

The claim `ml-kem-decaps` covers decapsulation, including the comparison of
$c$ with $c'$ (`constant_time_eq_mask`) and the choice between $K'$ and
$\bar{K}$ (`select_u8`). On secret values the arithmetic core performs only
additions, subtractions, multiplications, shifts and masks: no data-dependent
branch or table index, and no `/` or `%`. Its branches are on lengths, the
parameter $d$, the SampleNTT candidates derived from $\rho$, the §7.2 modulus
check on `ek`, and whether an imported key is accepted. Debug builds also
assert on secret values. Key generation and encapsulation run the same core
and have no claim.

[`scripts/ct_timing/RESULTS.md`](scripts/ct_timing/RESULTS.md) records a
two-class timing experiment on `MlKem::decaps`, a well-formed ciphertext
against a tampered one, at commit `e312ab3` on four hosts. None was flagged.

`MlKemPrivateKey` wipes `dk` and a retained seed on drop.
`MlKemSharedSecret` wipes its 32 bytes on drop. Both compare with `==` without
an early exit. Key generation, encapsulation and decapsulation wipe the
secret vectors, seeds, hash inputs and candidate keys they form before
returning, and the implicit-rejection flag, which §6.3 forbids returning. The
cached $\hat{A}$ is public and is not wiped.

## ML-DSA

[`ml_dsa.rs`](src/public_key/ml_dsa.rs) implements ML-DSA.KeyGen, ML-DSA.Sign
and ML-DSA.Verify (FIPS 204 Algorithms 1 to 3) over the internal Algorithms 6
to 8 and the auxiliary algorithms of §7, for the three parameter sets of
Table 1. The module documentation maps each algorithm to its function.

### ML-DSA parameters

$n = 256$, $q = 8\,380\,417 = 2^{23} - 2^{13} + 1$, $d = 13$ (Table 1). Sizes
are from Table 2.

| Set | Category | $(k, \ell)$ | $\eta$ | $\tau$ | $\beta = \tau\eta$ | $\gamma_1$ | $\gamma_2$ | $\omega$ | $\tilde{c}$ bytes | Public key | Private key | Signature |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|---:|---:|---:|---:|
| `MlDsa44` | 2 | (4, 4) | 2 | 39 | 78 | $2^{17}$ | $(q-1)/88$ | 80 | 32 | 1312 | 2560 | 2420 |
| `MlDsa65` | 3 | (6, 5) | 4 | 49 | 196 | $2^{19}$ | $(q-1)/32$ | 55 | 48 | 1952 | 4032 | 3309 |
| `MlDsa87` | 5 | (8, 7) | 2 | 60 | 120 | $2^{19}$ | $(q-1)/32$ | 75 | 64 | 2592 | 4896 | 4627 |

`MlDsaParameterSet` returns the sizes from `public_key_len()`,
`private_key_len()` and `signature_len()`. A message is a byte string of any
length. A context is at most 255 bytes (`MAX_CONTEXT_BYTES`).

### ML-DSA API

```text
MlDsa::keygen<R: Csprng>(params: MlDsaParameterSet, rng: &mut R)
    -> (MlDsaPublicKey, MlDsaPrivateKey)
MlDsa::keygen_from_seed(params: MlDsaParameterSet, seed: &[u8; 32])
    -> (MlDsaPublicKey, MlDsaPrivateKey)

MlDsa::sign<R: Csprng>(private_key: &MlDsaPrivateKey, message: &[u8], rng: &mut R)
    -> Option<MlDsaSignature>
MlDsa::sign_deterministic(private_key: &MlDsaPrivateKey, message: &[u8])
    -> Option<MlDsaSignature>
MlDsa::sign_with_randomness(private_key: &MlDsaPrivateKey, message: &[u8],
    randomness: &[u8; 32]) -> Option<MlDsaSignature>
MlDsa::sign_with_randomness_and_context(private_key: &MlDsaPrivateKey, message: &[u8],
    randomness: &[u8; 32], context: &[u8]) -> Option<MlDsaSignature>

MlDsa::verify(public_key: &MlDsaPublicKey, message: &[u8], signature: &MlDsaSignature)
    -> bool
MlDsa::verify_with_context(public_key: &MlDsaPublicKey, message: &[u8],
    signature: &MlDsaSignature, context: &[u8]) -> Option<bool>

MlDsaPublicKey
    from_wire_bytes(params: MlDsaParameterSet, bytes: &[u8]) -> Option<Self>
    from_key_blob(blob: &[u8]) -> Option<Self>
    from_spki_der(der: &[u8]) -> Option<Self>
    from_spki_pem(pem: &str) -> Option<Self>
    to_wire_bytes(&self) -> Vec<u8>     to_key_blob(&self) -> Vec<u8>
    to_spki_der(&self) -> Vec<u8>       to_spki_pem(&self) -> String
    parameter_set(&self) -> MlDsaParameterSet

MlDsaPrivateKey
    from_wire_bytes(params: MlDsaParameterSet, bytes: &[u8]) -> Option<Self>
    from_key_blob(blob: &[u8]) -> Option<Self>
    from_pkcs8_der(der: &[u8]) -> Option<Self>
    from_pkcs8_ber(ber: &[u8]) -> Option<Self>
    from_pkcs8_pem(pem: &str) -> Option<Self>
    to_wire_bytes(&self) -> Vec<u8>     to_key_blob(&self) -> Vec<u8>
    to_pkcs8_der(&self) -> Vec<u8>      to_pkcs8_pem(&self) -> String
    parameter_set(&self) -> MlDsaParameterSet

MlDsaSignature
    from_wire_bytes(params: MlDsaParameterSet, bytes: &[u8]) -> Option<Self>
    from_key_blob(blob: &[u8]) -> Option<Self>
    to_wire_bytes(&self) -> Vec<u8>     to_key_blob(&self) -> Vec<u8>
    parameter_set(&self) -> MlDsaParameterSet
```

`keygen` draws the 32-byte seed $\xi$ and calls `keygen_from_seed`, which is
ML-DSA.KeyGen_internal (Algorithm 6). `sign` draws the 32-byte `rnd`.

### ML-DSA contexts and signing variants

ML-DSA.Sign and ML-DSA.Verify (Algorithms 2 and 3) sign
$M' = \mathtt{0x00} \Vert |ctx| \Vert ctx \Vert M$. The context is a signed
input: a signature verifies only under the context it was made with.

| Entry point | Context | `rnd` (Algorithm 2 line 5) | Variant |
|---|---|---|---|
| `sign` | empty | 32 bytes from `rng` | hedged |
| `sign_with_randomness` | empty | the caller's | hedged when `rnd` is fresh and random |
| `sign_with_randomness_and_context` | the caller's | the caller's | hedged when `rnd` is fresh and random |
| `sign_deterministic` | empty | $0^{32}$ | deterministic |

No entry point draws `rnd` and takes a context. Hedged signing with a context
is `sign_with_randomness_and_context` with 32 bytes the caller drew, as the
[example](#ml-dsa-signing-contexts-and-key-encodings) does. Deterministic
signing with a context is the same call with `&[0; 32]`. `verify` uses the
empty context, and `verify_with_context` takes one. One verification
algorithm accepts signatures of both variants.

FIPS 204 §3.4 says the deterministic variant should not be used where
side-channel attacks are a concern and cannot be otherwise mitigated. With
`rnd` fixed, the number of rejected attempts is a function of the key and the
message, and §3.6.1 footnote 3 names the resulting timing leak about the
message.

### ML-DSA key checks and failures

| Call | Result | Condition |
|---|---|---|
| every `sign*` | `None` | the context is longer than 255 bytes, or 814 consecutive attempts were rejected (`SIGN_ATTEMPT_LIMIT`, the smallest cap Appendix C Table 3 allows) |
| `verify` | `false` | the signature is invalid, or belongs to another parameter set than the key |
| `verify_with_context` | `None` | the context is longer than 255 bytes; nothing was verified |
| `verify_with_context` | `Some(false)` | the signature is invalid for this key, message and context, or belongs to another parameter set |
| `MlDsaPublicKey::from_wire_bytes` | `None` | wrong length. Every byte string of the right length is a valid pkDecode input. |
| `MlDsaPrivateKey::from_wire_bytes` | `None` | wrong length; a coefficient of $s_1$ or $s_2$ outside $[-\eta, \eta]$; or a $t_0$ or $tr$ other than the one $\rho$, $s_1$ and $s_2$ produce |
| `MlDsaSignature::from_wire_bytes` | `None` | wrong length, or a hint that HintBitUnpack (Algorithm 21) rejects: indices not strictly increasing within a polynomial, a running count that decreases or exceeds $\omega$, or a nonzero byte after the last index |
| `from_key_blob` | `None` | empty input, unknown tag, or a body `from_wire_bytes` refuses |
| `from_spki_der` | `None` | not strict DER, trailing bytes, an identifier other than the three below, parameters present, or a key of the wrong length |
| `from_pkcs8_der` | `None` | not strict DER, trailing bytes, wrong identifier, parameters present, a `privateKey` that is not a DER `seed`, `expandedKey` or `both` of the parameter set's sizes, a refused expanded key, a `both` whose expanded key is not the one $\xi$ generates, or a version 2 `publicKey` that differs from the key the private key yields |

The private-key import regenerates the public key from $\rho$, $s_1$ and
$s_2$ (Algorithm 6 lines 5, 6 and 8) and compares the $t_0$ and $tr$ it
carries with the recomputed ones. These checks refuse the inconsistent
expanded keys of RFC 9881 Appendix C.4. Without $\xi$ nothing shows that $K$,
$s_1$ and $s_2$ came from key generation. A public key is checked for its
length, the check FIPS 204 §3.6.2 requires of it.

`keygen` and `keygen_from_seed` cannot fail.

### ML-DSA encodings

`to_wire_bytes` gives the FIPS 204 encodings:

```text
pk = ρ ‖ t1                               pkEncode, Algorithm 22
sk = ρ ‖ K ‖ tr ‖ s1 ‖ s2 ‖ t0            skEncode, Algorithm 24
σ  = c̃ ‖ z ‖ h                            sigEncode, Algorithm 26
```

`to_key_blob` on a key or a signature prepends the tag `0x44`, `0x65` or
`0x87`.

The PKIX forms follow RFC 9881:

- `to_spki_der` and `to_spki_pem` write a `SubjectPublicKeyInfo` (§4) under
  `id-ml-dsa-44`, `-65` or `-87` (2.16.840.1.101.3.4.3.17, .18, .19) with the
  parameters absent (§2) and `pk` as the `subjectPublicKey`.
- `to_pkcs8_der` and `to_pkcs8_pem` write a version 1 `OneAsymmetricKey` with
  no public key. Its `privateKey` is the §6 `CHOICE`: the 32-byte `seed`
  $\xi$ when the key retains one, otherwise the `expandedKey` `sk`. `both` is
  never written. Keys from `keygen`, `keygen_from_seed`, a `seed` or a `both`
  retain $\xi$; keys read from `sk` alone do not.
- `from_pkcs8_der` accepts the three alternatives, told apart by tag.
  `from_pkcs8_ber` accepts any BER encoding of the container, and the PEM
  readers do the same for the armored container. The `CHOICE` inside must
  still be DER. Attributes are ignored.

A signature has no PKIX wrapper here: `to_wire_bytes` is the bare $\sigma$.

### ML-DSA algorithm and implementation

With $H$ = SHAKE256 and the matrix expanded with SHAKE128:

```text
KeyGen_internal(ξ):   (ρ, ρ′, K) = H(ξ ‖ k ‖ ℓ, 128)
                      Â = ExpandA(ρ)        (s1, s2) = ExpandS(ρ′)
                      t = NTT⁻¹(Â ∘ NTT(s1)) + s2        (t1, t0) = Power2Round(t)
                      pk = ρ ‖ t1        tr = H(pk, 64)        sk = ρ ‖ K ‖ tr ‖ s1 ‖ s2 ‖ t0

Sign_internal(sk, M′, rnd):
                      μ = H(tr ‖ M′, 64)        ρ″ = H(K ‖ rnd ‖ μ, 64)        κ = 0
                      repeat:
                        y = ExpandMask(ρ″, κ)        w = NTT⁻¹(Â ∘ NTT(y))        w1 = HighBits(w)
                        c̃ = H(μ ‖ w1Encode(w1), λ/4)        c = SampleInBall(c̃)
                        z = y + c·s1        r0 = LowBits(w − c·s2)
                        h = MakeHint(−c·t0, w − c·s2 + c·t0)
                        κ = κ + ℓ
                      until ‖z‖∞ < γ1 − β and ‖r0‖∞ < γ2 − β and ‖c·t0‖∞ < γ2 and weight(h) ≤ ω
                      σ = c̃ ‖ z ‖ h

Verify_internal(pk, M′, σ):
                      μ = H(H(pk, 64) ‖ M′, 64)        c = SampleInBall(c̃)
                      w′ = NTT⁻¹(Â ∘ NTT(z) − NTT(c) ∘ NTT(t1·2^d))
                      accept iff ‖z‖∞ < γ1 − β and c̃ = H(μ ‖ w1Encode(UseHint(h, w′)), λ/4)
```

Implementation choices, each in `ml_dsa.rs`:

- Elements of $R_q$ and $T_q$ are held with coefficients in $[0, q)$. Products
  reduce by Barrett's method with the reciprocal $\lfloor 2^{64}/q \rfloor$
  (`reduce`). MontgomeryReduce (Algorithm 49) is not used.
- `ZETAS` is computed at compile time from $\zeta = 1753$ and compared with
  Appendix B by a test.
- Decompose (Algorithm 36) divides by $2\gamma_2$ with a multiply-and-shift
  derived at compile time (`FloorDivision::derive`). Power2Round, MakeHint and
  the rejection tests use masks.
- `matrix_vector_ntt` sums the $\ell$ products of a row as integers and
  reduces once, in place of AddNTT (Algorithm 44) after each product.
- A key caches what depends on it alone: a public key $tr$, $\hat{A}$ and
  NTT($t_1 2^d$); a private key $K$, $tr$, $\hat{A}$ and the NTTs of $s_1$,
  $s_2$ and $t_0$. §3.6.3 permits storing $\hat{A}$.
- `sign_attempt` evaluates the four rejection tests of Algorithm 7 lines 23
  and 28 on every attempt (`rejection_mask`), where the pseudocode skips the
  second pair once the first rejects.
- The rejection loop is capped at 814 attempts. RejNTTPoly, RejBoundedPoly
  and SampleInBall are not capped.
- A signature is decoded when it is produced or parsed, and verification uses
  the decoded form.

### ML-DSA timing and secrets

No ML-DSA operation has a claim in `scripts/ct_codegen.sh`.

Written to be independent of secret values: the arithmetic on $s_1$, $s_2$,
$t_0$, $K$, $\rho'$, $\rho''$, $y$, $w$ and the challenge and response of a
rejected attempt; `power2_round`, `decompose` and `make_hint`; the rejection
tests and the hint count; the placement of the challenge's nonzero entries in
`sample_in_ball`, which scans every position under a mask. Each signing
attempt does the same work whichever test rejects it.

Variable-time, as FIPS 204 specifies the loops:

- `rej_bounded_poly` (Algorithm 31), during key generation, branches on
  whether a nibble derived from the secret $\rho'$ is one of the discarded
  values, and stores an accepted coefficient at a position that counts the
  acceptances before it.
- `sample_in_ball` (Algorithm 29), during signing, discards bytes above its
  current index.
- The signing loop runs until an attempt is accepted. The attempt count is a
  function of `rnd`, $K$ and the message.
- Verification branches on public values and stops at the first response
  coefficient out of bounds.

`MlDsaPrivateKey` wipes its encoded key, a retained seed and its cached
expansion on drop, and compares with `==` without an early exit. Signing wipes
its per-attempt scratch on every exit, and $\mu$ and $\rho''$ after the last
attempt. Verification wipes its intermediates, as §3.6.3 asks.

## Round-3 NTRU KEMs

[`ntru_pqc_shared.rs`](src/public_key/ntru_pqc_shared.rs) implements the KEM
of the round-3 specification (§1.12) over its deterministic public-key
encryption (§1.11), samplers (§1.10), arithmetic (§1.9) and encodings (§1.8).
The code is generic in the degree $n$ and a `ParameterSet` that fixes
$\log_2 q$ and the family. Each of the four per-set modules is one
`define_ntru_kem!` invocation.
[`ntru_poly_mul.rs`](src/public_key/ntru_poly_mul.rs) multiplies in
$\mathbb{Z}[x]/(x^n - 1)$.

### NTRU parameters

Sizes are the derived constants of §1.6. Each namespace type carries them as
`PUBLIC_KEY_BYTES`, `PRIVATE_KEY_BYTES`, `CIPHERTEXT_BYTES` and
`SHARED_SECRET_BYTES`. The specification assigns two security categories per
set (§5.3), one relative to local models of computation and one relative to
non-local models.

| Type | Specification name | $n$ | $q$ | Family | Public key, ciphertext | Private key | Shared secret | Category, local | Category, non-local |
|---|---|---:|---:|---|---:|---:|---:|:---:|:---:|
| `NtruHps509` | ntruhps2048509 | 509 | 2048 | ntru-hps | 699 | 935 | 32 | 1 | none |
| `NtruHps677` | ntruhps2048677 | 677 | 2048 | ntru-hps | 930 | 1234 | 32 | 3 | 1 |
| `NtruHps821` | ntruhps4096821 | 821 | 4096 | ntru-hps | 1230 | 1590 | 32 | 5 | 3 |
| `NtruHrss701` | ntruhrss701 | 701 | 8192 | ntru-hrss | 1138 | 1450 | 32 | 3 | 1 |

### NTRU API

The four namespaces have the same shape. For `NtruHps509`:

```text
NtruHps509::keygen<R: Csprng>(rng: &mut R) -> (NtruHps509PublicKey, NtruHps509PrivateKey)
NtruHps509::encaps<R: Csprng>(pk: &NtruHps509PublicKey, rng: &mut R)
    -> (NtruHps509Ciphertext, NtruHps509SharedSecret)
NtruHps509::decaps(sk: &NtruHps509PrivateKey, ct: &NtruHps509Ciphertext)
    -> NtruHps509SharedSecret

NtruHps509PublicKey, NtruHps509PrivateKey, NtruHps509Ciphertext
    from_wire_bytes(bytes: &[u8]) -> Option<Self>
    to_wire_bytes(&self) -> [u8; LEN]
    as_bytes(&self) -> &[u8; LEN]

NtruHps509SharedSecret
    to_wire_bytes(&self) -> [u8; 32]
    as_bytes(&self) -> &[u8; 32]
```

`LEN` is the type's length constant. `to_wire_bytes` returns an array by
value, and `as_bytes` borrows the same bytes without a copy. The shared secret
has no constructor from bytes.

`keygen` makes two requests of `rng`: the sampling coins, then the 32-byte
implicit-rejection key. `encaps` makes one request for its coins. The coins
are 2413, 3211, 3895 and 1400 bytes for the four sets in table order. This is
the order and split under which the round-3 known-answer files reproduce.

### NTRU failures

| Call | Result | Condition |
|---|---|---|
| `from_wire_bytes` on a key or ciphertext | `None` | wrong length. Nothing else is checked. |
| `keygen` | panic | two consecutive coin requests sampled a zero polynomial (`COIN_DRAW_LIMIT`). A uniform source does this with probability below $2^{-1598}$. |
| `encaps` | panic | the same, for its coins |
| `decaps` | a shared secret | always. When the recovered $r$ or $m$ lies outside its sample space, or the padding bits of the ciphertext's last byte are not zero, the result is SHA3-256(`prf_key` $\Vert$ `ct`). |

### NTRU encodings

```text
public key   pack_Rq0(h)                                        §1.8.3
private key  pack_S3(f) ‖ pack_S3(f_p) ‖ pack_Sq(h_q) ‖ prf_key   §1.11.1, §1.12.1
ciphertext   pack_Rq0(c)                                        §1.8.3
```

`pack_Rq0` and `pack_Sq` write coefficients 0 to $n - 2$ at $\log_2 q$ bits
each, least significant bit first. `pack_S3` writes five coefficients per byte
in base 3. The padding bits of a public key and of $h_q$ are not examined.

### NTRU algorithm and implementation

$R = \mathbb{Z}[x]/(x^n - 1)$, $\Phi_1 = x - 1$,
$\Phi_n = (x^n - 1)/(x - 1)$ and $S = \mathbb{Z}[x]/\Phi_n$.

```text
Key_Pair:      (f, g) = Sample_fg(coins)        f_p = 1/f in S/3
               G = 3g        v = 1/(G·f) in S/q        h = v·G·G        h_q = v·f·f
Encapsulate:   (r, m) = Sample_rm(coins)
               K = SHA3-256(pack_S3(r) ‖ pack_S3(m))
               c = r·h + Lift(m) in R/q
Decapsulate:   m = (c·f mod q, centered) · f_p in S/3
               r = (c − Lift(m)) · h_q in S/q
               K = SHA3-256(pack_S3(r) ‖ pack_S3(m)) if r and m are in their sample spaces
                   and the padding is zero, otherwise SHA3-256(prf_key ‖ c)
```

For ntru-hps, $f$ and $r$ are ternary with independent coefficients
(`Ternary`, §1.10.3), $g$ and $m$ are ternary of fixed weight $q/8 - 2$
(`Fixed_Type`, §1.10.5), and Lift is the identity. For ntru-hrss, $f$ and
$g/\Phi_1$ come from `Ternary_Plus` (§1.10.4), $r$ and $m$ from `Ternary`,
and $\mathrm{Lift}(m) = \Phi_1 \cdot S3(m/\Phi_1)$ (§1.9.3).

The specification leaves the inversions, the sort and the internal
representation to the implementer. The choices, each derived in the function's
documentation:

- A polynomial is a `[u16; N]`. Arithmetic modulo $2^{16}$ is arithmetic
  modulo every $q$ in use, since $q$ divides $2^{16}$.
- `poly_mul_cyclic` is Karatsuba down to a schoolbook base at 48 coefficients
  (`KARA_THRESHOLD`), then a fold by $x^n = 1$. Neither level branches on
  coefficient values.
- `S2_inverse` and `S3_inverse` raise to the power $p^{n-1} - 2$ along an
  Itoh–Tsujii addition chain (`field_inverse`). The sequence of
  multiplications depends on $n$ and $p$ alone.
- `Sq_inverse` is the specification's Newton iteration, run modulo $2^{16}$
  (`sq_inverse`).
- The ntru-hrss Lift divides by $\Phi_1$ with a prefix-sum recurrence
  (`s3_divide_by_phi1`).
- `Fixed_Type` sorts with Batcher's bitonic network
  (`sort_u32_constant_time`), which §1.10.5 note 2 requires to be constant
  time.
- Reduction modulo 3 folds digits in radices $2^8$, $2^4$ and $2^2$
  (`ct_mod3`).

Four readings differ from the literal text of the specification. The first
three are fixed by the round-3 known-answer files, and the source documents
each at the function named:

- `fixed_type`: §1.10.5 step 16 says "Sort A". The keys are sorted as signed
  32-bit integers. The 300 ntru-hps known-answer entries reproduce under this
  order and none under unsigned order.
- `pack_s3`: §1.8.7 step 5 indexes $v_{5i+j}$. The code packs
  $v_{5i+j-1}$, the reading under which the bytes encode $v_0$ to $v_{n-2}$.
- `s3_digits`: §1.8.8 step 5 has no solution for bytes 243 to 255. They are
  read as the byte minus 243.
- Zero polynomials. `Ternary` and `Ternary_Plus` can return 0, which lies
  outside the sample spaces (§1.2 item 13 defines $T$ as the non-zero ternary
  polynomials). `sample_fg` and `sample_rm` refuse coins that give $f = 0$,
  $r = 0$ or, for ntru-hrss, $g = 0$ or $m = 0$, and the caller draws again.
  A uniform source is refused with probability below $2^{-799}$ per draw.
  `dpke_decrypt` rejects $r = 0$ and an ntru-hrss $m = 0$. Every accepted key
  pair and ciphertext is the one the literal procedure produces from the same
  coins.

### NTRU timing and secrets

The claim `ntru-hps509-decaps` covers `NtruHps509::decaps`. The script reads
that function's emitted body and follows none of its calls.

The four parameter sets instantiate the same generic functions
(`decapsulate`, `dpke_decrypt`) and call the same multiplier, so the three
unread decapsulations run the same source with other constants.
NTRU-HRSS-701 also runs the ntru-hrss branch of `lift` and tests $m \ne 0$
in place of the fixed weight, paths the NTRU-HPS-509 reading does not
contain. Key generation and encapsulation have no claim for any set.

Sampling, key generation, encapsulation, decryption, decapsulation and the
implicit-rejection selection branch only on $n$, $q$, the family, loop
counters and buffer lengths. The one exception is the redraw above, a branch
on whether a discarded coin draw sampled zero. Secret values meet additions,
subtractions, shifts, masks and multiplications, with no secret-indexed table
and no `/` or `%`. The multiplications are constant-time only where the
processor's multiplier is.

Private keys and shared secrets wipe their bytes on drop and compare with
`==` without an early exit. The functions wipe the secret polynomials and
coin buffers they hold, and `poly_mul_cyclic` wipes its work buffer.

## NTRUEncrypt SVES-3

[`ntru_ees_core.rs`](src/public_key/ntru_ees_core.rs) implements the SVES-3
encryption scheme of EESS #1 v3.1 §10.2: key generation (§10.2.1), encryption
(§10.2.2), decryption (§10.2.3), key pair validation kpv3 (§10.2.4.1) when a
private key is imported, and step a of the public-key plausibility test
(§10.2.5.2.2) when any key is imported. It is public-key encryption of a
message of at most `MAX_MESSAGE_BYTES` bytes, not a KEM. Each of the nine
per-set modules is one `define_ees_set!` invocation.

### NTRUEncrypt sources and conformance

The IEEE and ANSI texts are not held. EESS #1 v3.1 tabulates only
product-form parameter sets, so the fields come from these sources:

| Fields | Source |
|---|---|
| every field of ees443ep1 | EESS #1 v3.1 §10.3.6 Table 5 |
| $N$ and $d_F$ of the eight dense sets | Hirschhorn, Hoffstein, Howgrave-Graham and Whyte 2009, Table 1 ([local copy](pubs/hirschhorn-hoffstein-howgrave-graham-whyte-2009-choosing-ntruencrypt-parameters-in-light-of-combined-lattice-reduction-and-mitm-approaches.pdf)) |
| $d_r = d_F$, $d_g = \lfloor N/3 \rfloor$, $d_{m_0} = d_F$ of the dense sets | the same paper, §1.1 and §6 |
| `db`, `c`, pkLen, the identifier, the hash and maxMsgLenBytes of the dense sets | no available publication. They are fixed by interoperability with the reference implementation: a recorded ciphertext reproduces only under the right values. |
| `minCallsR`, `minCallsMask` of the dense sets | the module's own precomputation rule. They change how often a further hash call is needed, not any output. |

Conformance is to this profile, not to the parameter tables of IEEE Std
1363.1-2008. Where EESS #1 is silent or contradicts itself, the reading is the
one Security Innovation's reference implementation exhibits as a black-box
oracle. The module documentation lists the thirteen such conventions with
their sections.

### NTRUEncrypt parameters

$q = 2048$ and $p = 3$ for every set. The private polynomial is
$f = 1 + 3F$. $T(a, b)$ is the set of ternary polynomials with $a$
coefficients $+1$ and $b$ coefficients $-1$.

| Type | Security (bits) | $N$ | $F$ | $g$ | $d_{m_0}$ | `db` (bits) | `c` (bits) | pkLen (bits) | Hash |
|---|---:|---:|---|---|---:|---:|---:|---:|---|
| `NtruEes401Ep1` | 112 | 401 | $T(113, 113)$ | $T(134, 133)$ | 113 | 112 | 11 | 112 | SHA-1 |
| `NtruEes443Ep1` | 128 | 443 | $F_1 F_2 + F_3$, $F_i \in T(d_i, d_i)$, $(d_1, d_2, d_3) = (9, 8, 5)$ | $T(149, 148)$ | 115 | 256 | 9 | 128 | SHA-256 |
| `NtruEes449Ep1` | 128 | 449 | $T(134, 134)$ | $T(150, 149)$ | 134 | 128 | 9 | 128 | SHA-1 |
| `NtruEes541Ep1` | 112 | 541 | $T(49, 49)$ | $T(181, 180)$ | 49 | 112 | 12 | 112 | SHA-1 |
| `NtruEes677Ep1` | 192 | 677 | $T(157, 157)$ | $T(226, 225)$ | 157 | 192 | 11 | 192 | SHA-256 |
| `NtruEes1087Ep1` | 192 | 1087 | $T(63, 63)$ | $T(363, 362)$ | 63 | 192 | 13 | 192 | SHA-256 |
| `NtruEes1087Ep2` | 256 | 1087 | $T(120, 120)$ | $T(363, 362)$ | 120 | 256 | 13 | 256 | SHA-256 |
| `NtruEes1171Ep1` | 256 | 1171 | $T(106, 106)$ | $T(391, 390)$ | 106 | 256 | 12 | 256 | SHA-256 |
| `NtruEes1499Ep1` | 256 | 1499 | $T(79, 79)$ | $T(500, 499)$ | 79 | 256 | 13 | 256 | SHA-256 |

`db` is the bit length of the random component $b$, `c` the width of an IGF-2
candidate and pkLen the number of bits of the packed $h$ that enter the
blinding seed.

Each namespace type carries the sizes below as `PUBLIC_KEY_BYTES`,
`PRIVATE_KEY_BYTES`, `CIPHERTEXT_BYTES` and `MAX_MESSAGE_BYTES`.

| Type | Identifier | Public key | Private key | $F$ packed as | Ciphertext | Longest message |
|---|---|---:|---:|---|---:|---:|
| `NtruEes401Ep1` | `00 02 04` | 557 | 638 | trits | 552 | 60 |
| `NtruEes443Ep1` | `00 03 11` | 615 | 665 | index lists | 610 | 49 |
| `NtruEes449Ep1` | `00 03 03` | 623 | 713 | trits | 618 | 67 |
| `NtruEes541Ep1` | `00 02 05` | 749 | 858 | trits | 744 | 86 |
| `NtruEes677Ep1` | `00 05 03` | 936 | 1072 | trits | 931 | 101 |
| `NtruEes1087Ep1` | `00 05 05` | 1500 | 1674 | index lists | 1495 | 178 |
| `NtruEes1087Ep2` | `00 06 03` | 1500 | 1718 | trits | 1495 | 170 |
| `NtruEes1171Ep1` | `00 06 04` | 1616 | 1851 | trits | 1611 | 186 |
| `NtruEes1499Ep1` | `00 06 05` | 2067 | 2285 | index lists | 2062 | 247 |

The longest message is
$\lfloor \lfloor N/2 \rfloor \cdot 3/8 \rfloor - 1 - \mathtt{db}/8$ bytes
(`EesParams::max_message_bytes`).

### NTRUEncrypt API

The nine namespaces have the same shape. For `NtruEes443Ep1`:

```text
NtruEes443Ep1::keygen<R: Csprng>(rng: &mut R)
    -> (NtruEes443Ep1PublicKey, NtruEes443Ep1PrivateKey)
NtruEes443Ep1::encrypt<R: Csprng>(pk: &NtruEes443Ep1PublicKey, msg: &[u8], rng: &mut R)
    -> Result<NtruEes443Ep1Ciphertext, NtruEesError>
NtruEes443Ep1::decrypt(sk: &NtruEes443Ep1PrivateKey, ct: &NtruEes443Ep1Ciphertext)
    -> Result<Vec<u8>, NtruEesError>

NtruEes443Ep1PublicKey, NtruEes443Ep1Ciphertext
    from_wire_bytes(bytes: &[u8]) -> Option<Self>
    to_wire_bytes(&self) -> Vec<u8>
    as_bytes(&self) -> &[u8]

NtruEes443Ep1PrivateKey
    from_wire_bytes(bytes: &[u8]) -> Option<Self>
    to_wire_bytes(&self) -> Vec<u8>
    public_key(&self) -> &NtruEes443Ep1PublicKey

pub enum NtruEesError { MessageTooLong, InvalidCiphertext }
```

`keygen` draws a variable number of bytes, four per index draw. `encrypt`
draws `db`/8 bytes for the random component $b$ on each attempt. There is no
entry point that takes $b$ from the caller.

### NTRUEncrypt failures

| Call | Result | Condition |
|---|---|---|
| `encrypt` | `Err(MessageTooLong)` | `msg.len() > MAX_MESSAGE_BYTES` |
| `encrypt` | panic | 64 consecutive values of $b$ failed the weight check of §10.2.2 step p (`ENCRYPT_ATTEMPT_LIMIT`) |
| `decrypt` | `Err(InvalidCiphertext)` | a check listed below failed. The cause is not reported. |
| `keygen` | panic | 8 consecutive candidates for $F$, or for $g$, were not invertible (`KEYGEN_DRAW_LIMIT`), or 256 consecutive 32-bit index draws were rejected (`INDEX_DRAW_LIMIT`) |
| `PublicKey::from_wire_bytes` | `None` | wrong length; a tag other than `0x01`; an identifier length other than 3; another set's identifier; a nonzero bit after the $11N$ coefficient bits; or coefficients of $h$ that do not sum to 3 modulo $q$ |
| `PrivateKey::from_wire_bytes` | `None` | wrong length; a tag other than `0x02`; any public-key fault above; an $F$ that does not decode with this set's $\pm 1$ counts (a trit octet of 243 or more, a nonzero trit past degree $N - 1$, an index of $N$ or more, a repeated index, set padding bits); or a pair that fails kpv3 |
| `Ciphertext::from_wire_bytes` | `None` | wrong length, or a nonzero bit after the $11N$ coefficient bits |

Each panic reports a broken random source. A working source refuses a
key-generation candidate with probability below $2^{-199}$ and an index draw
with probability below $2^{-21}$. It fails step p with the probability of the
set: 0.155 for ees449ep1, 0.035 for ees401ep1, $9.7 \times 10^{-4}$ for
ees443ep1 and below $10^{-8}$ for the other six (the "Step p refusals" table
of the module documentation, which
`step_p_refusal_rates_by_parameter_set` measures against).

kpv3 requires $(1 + 3F) \cdot h \bmod q$ to equal $3g$ for a $g$ with exactly
$d_g + 1$ coefficients $+1$ and $d_g$ coefficients $-1$. The plausibility test
$h(1) \equiv 3 \pmod q$ refuses an all-zero $h$, under which encryption would
publish the plaintext.

Decryption computes every check, folds the results into flags without a
branch, and makes one accept-or-reject selection:

1. each trit value occurs at least $d_{m_0}$ times in the recovered
   representative;
2. no trit pair is the unused pair $(-1, -1)$;
3. the recovered length is at most `MAX_MESSAGE_BYTES`;
4. the padding octets after the message are zero;
5. the decoded bits past the padding are zero;
6. the blinding value re-derived from the recovered message and $b$ gives
   $r \cdot h = e - m'$.

Check 5 is not in EESS #1 v3.1 §10.2.3. For $N$ = 443 and 1499 the last trit
pair writes two bits past the padding, which §10.2.3 step i drops unchecked.
As specified, adding 1 to coefficient $N - 1$ of a ciphertext leaves the
plaintext unchanged whenever the mask coefficient there is 0 or $-1$, and
subtracting 2 does so otherwise, so those two sets are malleable. An honest
encryptor's bits there are the zeros §10.2.2 step g appends, so check 5
rejects no honest ciphertext. It rejects the tampered ciphertexts, which the
reference implementation accepts
(`tampering_past_the_message_is_rejected_ees443ep1`,
`tampering_past_the_message_is_rejected_ees1499ep1`).

### NTRUEncrypt encodings

The wire format is a crate-defined profile. EESS #1 v3.1 §10.2.1 leaves the
key format open ("as long as it is unambiguous"), and its §11 ASN.1 covers
product-form private keys only. The module uses the reference
implementation's framing for interoperability:

```text
public key   01 03 id0 id1 id2 ‖ RE2OSP(h)
private key  02 03 id0 id1 id2 ‖ RE2OSP(h) ‖ packed F
ciphertext   RE2OSP(e)
```

RE2OSP (§8.6.1) packs the $N$ coefficients in increasing degree at 11 bits
each, most significant bit first, with the unused final bits zero. The three
identifier octets are the reference implementation's, not a DER object
identifier. $F$ is packed in whichever form is shorter for the set: five
base-3 digits per octet, or the $+1$ and then $-1$ index lists at
$\lceil \log_2 N \rceil$ bits per index. A product-form $F$ is always index
lists. The private key carries $h$ because decryption re-encrypts.

### NTRUEncrypt algorithm and implementation

```text
keygen:   F at random in the set's shape, f = 1 + 3F, redrawn until f is invertible mod q
          g at random in T(dg + 1, dg), redrawn until g is invertible mod q
          h = 3·f⁻¹·g mod q
encrypt:  b = db/8 random octets
          M = b ‖ len(msg) ‖ msg ‖ 00…00
          r = blinding polynomial from IGF-2 over sData = id ‖ msg ‖ b ‖ hTrunc
          R = r·h mod q
          m′ = trits(M) + MGF-TP-1(RE2OSP(R mod 4))  mod 3
          draw a new b if some trit value occurs fewer than dm0 times in m′
          e = R + m′ mod q
decrypt:  m′ = (e + 3·F·e mod q), lifted to [−q/2, q/2), mod 3
          R = e − m′ mod q
          M = trits⁻¹(m′ − MGF-TP-1(RE2OSP(R mod 4)) mod 3)
          re-derive r from the recovered msg and b, and require r·h = R
```

`hTrunc` is the first pkLen bits of the packed $h$. IGF-2 (§9.4.2.1) and
MGF-TP-1 (§9.4.1.1) read one hash stream $\mathrm{Hash}(Z \Vert C)$ for a
four-octet big-endian counter $C$, with $Z = \mathrm{Hash}(\mathrm{seed})$.

The ring arithmetic does not use big integers:

- A dense element of $\mathbb{Z}_q[x]/(x^N - 1)$ is `Poly<N>`, an inline
  `[u16; N]`. Dense products go through the shared `poly_mul_cyclic`.
- $F$, $g$ and the blinding value $r$ are sparse: `TernaryPoly` holds the
  degrees of the $+1$ and of the $-1$ coefficients as two `Vec<u16>`.
  Multiplying by one adds and subtracts rotations of the dense operand
  (`TernaryPoly::mul_dense`). A product-form element costs three such
  convolutions and one addition (`ProductPoly::mul_dense`).
- Inversion modulo $q$ inverts modulo 2 by the extended Euclidean algorithm
  (`poly_inverse_mod2_cyclic`, §7.3.4.2) and lifts by Newton iteration
  (`poly_inverse_mod_q_cyclic`).
- Key generation samples $T(a, b)$ by a partial Fisher–Yates shuffle whose
  indices come from rejection sampling on 32-bit draws (`random_ternary`,
  `random_below`).

### NTRUEncrypt timing and secrets

NTRUEncrypt has no claim in `scripts/ct_codegen.sh`. It is variable-time in
these places:

- `Hash(sData)` runs one more compression per 64 octets of recovered message
  length.
- The loops of MGF-TP-1 and IGF-2 skip discarded octets, rejected candidates
  and repeated indices, so their iteration counts follow the hash output.
- Sparse convolutions by $F$ and by the recovered $r$, and IGF-2's table of
  drawn indices, touch memory at offsets set by secret indices.
- Key-blob parsing and validation, key generation, and the final
  accept-or-reject branch.

A rejected ciphertext runs the same stages as an accepted one, because the
checks fold into flags before the single selection.

The index lists of $F$ are wiped when a private key is dropped. `==` on a
private key is the derived comparison and is not constant-time. Buffers that
hold secret-derived data are wiped before release. Arrays returned by value,
such as the mask and message trits, and the hashers' internal state can leave
copies that are not.

## UOV

[`uov.rs`](src/public_key/uov.rs) implements the five procedures of Figure 2
(UOV.CompactKeyGen, UOV.ExpandSK, UOV.ExpandPK, UOV.Sign, UOV.Verify) and the
three variants of Figure 3, for the four parameter sets of Table 4.

### UOV parameters

In every set the salt and $\mathrm{seed}_{pk}$ are 16 bytes and
$\mathrm{seed}_{sk}$ is 32 bytes. $v = n - m$ is the number of vinegar
variables. Sizes are Table 4's.

| Set | NIST level | $n$ | $m$ | $v$ | $q$ | epk | cpk | esk | csk | Signature |
|---|:---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `UovIp` | 1 | 119 | 45 | 74 | 256 | 321 300 | 46 591 | 278 087 | 32 | 135 |
| `UovIs` | 1 | 160 | 64 | 96 | 16 | 412 160 | 66 576 | 348 704 | 32 | 96 |
| `UovIII` | 3 | 193 | 72 | 121 | 256 | 1 347 912 | 189 232 | 1 167 440 | 32 | 209 |
| `UovV` | 5 | 259 | 96 | 163 | 256 | 3 232 320 | 446 992 | 2 801 024 | 32 | 275 |

A variant chooses the forms in which one key pair is stored (§3.2.4):

| `UovVariant` | Public key | Secret key |
|---|---|---|
| `Classic` | expanded, epk | expanded, esk |
| `Pkc` | compressed, cpk | expanded, esk |
| `PkcSkc` | compressed, cpk | compact, csk $= \mathrm{seed}_{sk}$ |

One $\mathrm{seed}_{sk}$ gives the same key pair in each variant, and a
signature made under one form of a key verifies under the others.
`UovParameterSet` returns the sizes from `public_key_len(variant)`,
`private_key_len(variant)` and `signature_len()`.

### UOV API

```text
Uov::keygen<R: Csprng>(params: UovParameterSet, variant: UovVariant, rng: &mut R)
    -> (UovPublicKey, UovPrivateKey)
Uov::keygen_from_seed(params: UovParameterSet, variant: UovVariant, seed_sk: &[u8; 32])
    -> (UovPublicKey, UovPrivateKey)
Uov::sign<R: Csprng>(private_key: &UovPrivateKey, message: &[u8], rng: &mut R)
    -> Option<UovSignature>
Uov::sign_with_salt(private_key: &UovPrivateKey, message: &[u8], salt: &[u8; 16])
    -> Option<UovSignature>
Uov::verify(public_key: &UovPublicKey, message: &[u8], signature: &UovSignature) -> bool

UovPublicKey
    from_wire_bytes(params: UovParameterSet, bytes: &[u8]) -> Option<Self>
    from_key_blob(blob: &[u8]) -> Option<Self>
    to_wire_bytes(&self) -> Vec<u8>     to_key_blob(&self) -> Vec<u8>
    expand(&self) -> Self               is_compressed(&self) -> bool
    parameter_set(&self) -> UovParameterSet

UovPrivateKey
    from_wire_bytes(params: UovParameterSet, bytes: &[u8]) -> Option<Self>
    from_key_blob(blob: &[u8]) -> Option<Self>
    to_wire_bytes(&self) -> Vec<u8>     to_key_blob(&self) -> Vec<u8>
    expand(&self) -> Self               compact(&self) -> Self
    is_compact(&self) -> bool           parameter_set(&self) -> UovParameterSet

UovSignature
    from_wire_bytes(params: UovParameterSet, bytes: &[u8]) -> Option<Self>
    from_key_blob(blob: &[u8]) -> Option<Self>
    to_wire_bytes(&self) -> Vec<u8>     to_key_blob(&self) -> Vec<u8>
    parameter_set(&self) -> UovParameterSet
```

`keygen` draws the 32-byte $\mathrm{seed}_{sk}$. `sign` draws the 16-byte
salt. `sign_with_salt` is deterministic in the key, message and salt. UOV.Sign
draws a fresh uniformly random salt for each signature.

`UovPublicKey::expand` is UOV.ExpandPK and `UovPrivateKey::expand` is
UOV.ExpandSK. Each returns a copy when the key is already expanded.
`UovPrivateKey::compact` returns the csk that an esk begins with. No method
compresses an epk.

Signing under a csk derives $\mathrm{seed}_{pk}$, $O$, $P^{(1)}$ and
$P^{(2)}$ again for each signature and never forms $S$ (§5.1.3). Verifying
under a cpk computes $P^{(1)}$ and $P^{(2)}$ from the AES-128-CTR keystream as
it reaches them and does not hold the expanded key. The expanded forms do that
work once.

### UOV failures

| Call | Result | Condition |
|---|---|---|
| `sign`, `sign_with_salt` | `None` | the linear system was singular for all 256 values of the counter |
| `verify` | `false` | the signature is invalid, or belongs to another parameter set than the key |
| `UovPublicKey::from_wire_bytes` | `None` | the length is neither \|epk\| nor \|cpk\|. The two lengths differ in every set, and every byte string of either length is accepted. |
| `UovPrivateKey::from_wire_bytes` | `None` | the length is neither 32 nor \|esk\|, or an esk is not UOV.ExpandSK of the seed it begins with |
| `UovSignature::from_wire_bytes` | `None` | wrong length. Every byte string of the right length is accepted. |
| `from_key_blob` | `None` | empty input, unknown tag, or a body `from_wire_bytes` refuses |

`keygen` and `keygen_from_seed` cannot fail. The esk check expands the seed
and compares the whole encoding without an early exit.

### UOV encodings

`to_wire_bytes` gives the §3.3 layouts. The form is told from the length.

```text
epk = P1 ‖ P2 ‖ P3                 m-vectors, one per monomial
cpk = seed_pk ‖ P3
esk = seed_sk ‖ O ‖ P1 ‖ S
csk = seed_sk
σ   = s ‖ salt                     s is n field elements
```

A field element takes 8 bits for $q = 256$ and 4 bits for $q = 16$, where
element $i$ of a vector is the low half of byte $i/2$ for even $i$ and the
high half for odd $i$. `to_key_blob` on a key or a signature prepends the tag
1, 2, 3 or 4.

### UOV algorithm and implementation

$\mathbb{F}_{16} = \mathbb{F}_2[x]/(x^4 + x + 1)$ and
$\mathbb{F}_{256} = \mathbb{F}_2[x]/(x^8 + x^4 + x^3 + x + 1)$ (§3.3).

The secret is an $m$-dimensional oil subspace of $\mathbb{F}_q^n$, spanned by
the columns of a $v \times m$ matrix $O$ stacked on the identity $I_m$. The
public key is $m$ quadratic forms that vanish on it. Each form is an
upper-triangular matrix with blocks $P^{(1)}_i$ ($v \times v$), $P^{(2)}_i$
($v \times m$) and $P^{(3)}_i$ ($m \times m$).

```text
Expand_sk:   seed_pk ‖ O = SHAKE256(seed_sk)
ExpandP:     P1 ‖ P2 = AES-128-CTR keystream under seed_pk, zero initial counter block
KeyGen:      P3_i = Upper(−Oᵀ·P1_i·O − Oᵀ·P2_i)
ExpandSK:    S_i = (P1_i + P1_iᵀ)·O + P2_i
Sign:        t = SHAKE256(μ ‖ salt) in F_q^m
             for ctr = 0, 1, …, 255:
               v = SHAKE256(μ ‖ salt ‖ seed_sk ‖ ctr) in F_q^v
               solve (vᵀ·S_i)·x = t_i − vᵀ·P1_i·v for x in F_q^m; on a singular system take the next ctr
               s = (v + O·x, x)
             σ = s ‖ salt
Verify:      accept iff sᵀ·P_i·s = t_i for every i, with t = SHAKE256(μ ‖ salt)
```

Implementation choices, each in `uov.rs`:

- A vector of field elements is held in little-endian 64-bit words exactly
  as §3.3 lays it out in bytes. A vector is multiplied by a field element a
  word at a time with masks (`scalar`, `spread_word`, `lane_product`) and no
  table.
- An inverse is $a^{q-2}$ by a fixed square-and-multiply chain
  (`gf2_inverse_ct` in `src/ct.rs`).
- `solve` is the Gaussian elimination of §5.1.1 Algorithm 1. It adds every
  later row to the pivot row under a mask and decides the singular case once,
  at the end.
- A compact key signs through `linearize_compact`, the reordering
  $v^{T} S_i = v^{T} P^{(2)}_i + (v^{T}(P^{(1)}_i + P^{(1)T}_i))\,O$ of
  §5.1.3.
- `verify_map` adds each monomial's coefficient vector into the accumulator
  for the value of $s_j s_k$ and multiplies the accumulators out once
  (§5.1.2). A monomial whose product is zero adds nothing. Under a cpk its
  coefficients are skipped in the keystream and not computed.
- `ExpandP` is `Ctr<Aes128>` computed 4 KiB at a time as it is read
  (`EXPAND_P_BLOCKS`), so no expansion holds the whole keystream.
- The field is a type parameter of the arithmetic, chosen at run time in one
  place, `Profile::procedures`.

### UOV timing and secrets

The claims `uov-sign-gf16` and `uov-sign-gf256` cover the signing procedure
behind `Uov::sign` and `Uov::sign_with_salt` over each field. The secrets are
$\mathrm{seed}_{sk}$, $O$, $S$, the vinegar vector, the system
$[L \mid t - y]$ and everything derived from them before the signature is
formed. Arithmetic on them uses masks in place of branches and does not index
memory by a secret value.

The documented exception is the retry (§5.1.1): an attempt whose system is
singular moves to the next counter, which timing shows, and its vinegar
vector is discarded.

The branches the readings found test lengths, indices, allocations, the key's
form, the parameter set, SHAKE256 positions, AES over the public
$\mathrm{seed}_{pk}$ and the singular-system result. Scalar field
multiplication (`gf2_mul_ct`) and the pivot-row mask in `solve` pass their
masks through `black_box`, which keeps LLVM from branching on the multiplier's
bits on `aarch64-unknown-linux-gnu` and from skipping the masked row addition
on `x86_64`.

Key generation uses the same masked field arithmetic and has no claim.
Verification handles public values and branches and indexes on them.

`UovPrivateKey` wipes $\mathrm{seed}_{sk}$, $O$ and $S$ on drop and compares
with `==` without an early exit. Signing holds its vinegar vector, system and
scratch in buffers that are wiped on drop.

## HQC

[`hqc.rs`](src/public_key/hqc.rs) implements HQC-KEM (§3.7) over HQC-PKE
(§3.6) with the concatenated Reed-Solomon and Reed-Muller code of §3.5, for
the three parameter sets of Table 8.

### HQC parameters

Vectors live in $R = \mathbb{F}_2[X]/(X^n - 1)$ and take $\lceil n/8 \rceil$
bytes. The seed is 32 bytes, the salt 16 and the shared secret 32 (§4.2).
Sizes are Table 9's.

| Set | NIST level | $n$ | $n_1$ | $n_2$ (bytes) | $k$ (bits) | $\omega$ | $\omega_r = \omega_e$ | `ek` | `dk` | `c` | $K$ |
|---|:---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `Hqc1` | 1 | 17 669 | 46 | 48 | 128 | 67 | 76 | 2241 | 32 | 4433 | 32 |
| `Hqc3` | 3 | 35 851 | 56 | 80 | 192 | 101 | 114 | 4514 | 32 | 8978 | 32 |
| `Hqc5` | 5 | 57 637 | 90 | 80 | 256 | 132 | 150 | 7237 | 32 | 14 421 | 32 |

The outer code is a shortened Reed-Solomon code $[n_1, k/8]$ over
$\mathbb{F}_{256}$ that corrects 15, 16 and 29 symbol errors (Table 6). The
inner code is RM(1, 7), of length 128, repeated 3, 5 and 5 times (Table 7).
`HqcParameterSet` returns `public_key_len()`, `private_key_len()`,
`ciphertext_len()` and `message_len()`, the last being $k/8$ = 16, 24, 32.

### HQC API

```text
Hqc::keygen<R: Csprng>(params: HqcParameterSet, rng: &mut R)
    -> (HqcPublicKey, HqcPrivateKey)
Hqc::keygen_from_seed(params: HqcParameterSet, seed: &[u8; 32])
    -> (HqcPublicKey, HqcPrivateKey)
Hqc::encaps<R: Csprng>(public_key: &HqcPublicKey, rng: &mut R)
    -> (HqcCiphertext, HqcSharedSecret)
Hqc::encaps_with_randomness(public_key: &HqcPublicKey, message: &[u8], salt: &[u8; 16])
    -> Option<(HqcCiphertext, HqcSharedSecret)>
Hqc::decaps(private_key: &HqcPrivateKey, ciphertext: &HqcCiphertext)
    -> Option<HqcSharedSecret>

HqcPublicKey
    from_wire_bytes(params: HqcParameterSet, bytes: &[u8]) -> Option<Self>
    from_key_blob(blob: &[u8]) -> Option<Self>
    to_wire_bytes(&self) -> Vec<u8>     to_key_blob(&self) -> Vec<u8>
    parameter_set(&self) -> HqcParameterSet

HqcPrivateKey
    from_wire_bytes(params: HqcParameterSet, bytes: &[u8]) -> Option<Self>
    from_key_blob(blob: &[u8]) -> Option<Self>
    to_wire_bytes(&self) -> Vec<u8>     to_key_blob(&self) -> Vec<u8>
    public_key(&self) -> HqcPublicKey   parameter_set(&self) -> HqcParameterSet

HqcCiphertext
    from_wire_bytes(params: HqcParameterSet, bytes: &[u8]) -> Option<Self>
    to_wire_bytes(&self) -> Vec<u8>     parameter_set(&self) -> HqcParameterSet

HqcSharedSecret
    from_wire_bytes(bytes: &[u8]) -> Option<Self>
    to_wire_bytes(&self) -> [u8; 32]
```

The decapsulation key is the 32-byte seed $\mathrm{seed}_{KEM}$.
`HqcPrivateKey::public_key` derives the encapsulation key from it
(HQC-KEM.Keygen lines 2 to 7), and `decaps` derives the key pair again on
every call. `keygen` draws the 32-byte seed. `encaps` draws the message $m$
($k/8$ bytes) and then the 16-byte salt.

`encaps_with_randomness` takes $m$ and the salt from the caller. `message` is
the secret random value of HQC-KEM.Encaps line 1, not application plaintext:
the shared key and the encryption randomness derive from it. It and the salt
must be fresh uniformly random bytes for each encapsulation.

### HQC failures

| Call | Result | Condition |
|---|---|---|
| `encaps_with_randomness` | `None` | `message.len()` is not `message_len()` |
| `decaps` | `None` | the key and the ciphertext belong to different parameter sets |
| `decaps` | `Some(K)` | always, within one parameter set. For a ciphertext that re-encryption does not reproduce, $K$ is the implicit-rejection key $\bar{K} = J(H(ek) \Vert \sigma \Vert c)$. |
| `HqcPublicKey::from_wire_bytes` | `None` | wrong length, or a bit of $s$ set at position $n$ or above |
| `HqcPrivateKey::from_wire_bytes` | `None` | not 32 bytes. Every 32-byte string is a key. |
| `HqcCiphertext::from_wire_bytes` | `None` | wrong length. Every byte string of the right length is accepted. |
| `HqcSharedSecret::from_wire_bytes` | `None` | not 32 bytes |
| `from_key_blob` | `None` | empty input, unknown tag, or a body `from_wire_bytes` refuses |

`keygen`, `keygen_from_seed` and `encaps` cannot fail. The Reed-Solomon
decoder returns a best-effort message with no failure signal; the comparison
of the whole re-encrypted ciphertext decides.

### HQC encodings

`to_wire_bytes` gives the layouts of §4.2. Bit $i$ of a vector is bit
$i \bmod 8$ of byte $\lfloor i/8 \rfloor$ (§2.1), and the bits from $n$ on are
zero in every vector the scheme encodes (`mask_n`, §3.3).

```text
ek = seed_ek ‖ s                   32 + ⌈n/8⌉ bytes
dk = seed_KEM                      32 bytes
c  = u ‖ v ‖ salt                  ⌈n/8⌉ + n1·n2 + 16 bytes
```

`to_key_blob` on a key prepends the tag 1, 3 or 5. The ciphertext and the
shared secret have no blob form.

### HQC algorithm and implementation

With $G$ and $I$ = SHA3-512 and $H$ and $J$ = SHA3-256, each over its input
followed by its domain byte (Table 2), and SHAKE256 as the XOF:

```text
Keygen:   seed_PKE = the first 32 bytes of SHAKE256(seed_KEM ‖ k/8)
          (seed_dk, seed_ek) = I(seed_PKE)
          y, x = two vectors of weight ω from SHAKE256(seed_dk)      SampleFixedWeightVect$
          h = SHAKE256(seed_ek) as a vector of R
          s = x + h·y        ek = seed_ek ‖ s        dk = seed_KEM
Encaps:   (K, θ) = G(H(ek) ‖ m ‖ salt)
          r2, e, r1 = three vectors of weight ωr from SHAKE256(θ)    SampleFixedWeightVect
          u = r1 + h·r2
          v = C.Encode(m) + Truncate(s·r2 + e)
          c = u ‖ v ‖ salt
Decaps:   regenerate (ek, y) from seed_KEM; σ = the next k/8 bytes of that SHAKE256 stream
          m′ = C.Decode(v − Truncate(u·y))
          (K′, θ′) = G(H(ek) ‖ m′ ‖ salt)        c′ = Encrypt(ek, m′, θ′) ‖ salt
          K = K′ if c′ = c, otherwise K̄ = J(H(ek) ‖ σ ‖ c)
```

$v - u y = C(m) + x r_2 - r_1 y + e$ is a codeword plus a low-weight error.
C.Decode is the duplicated Reed-Muller decoder (sum the copies, Hadamard
transform, peak) followed by the Reed-Solomon decoder (syndromes, Berlekamp's
error locator, error positions and values).

Implementation choices, each in `hqc.rs`:

- A vector of $R$ is little-endian 64-bit words.
- Every product has a public dense factor ($h$, $s$ or $u$) and a secret
  sparse one ($y$ or $r_2$). `ring_mul` multiplies them as dense polynomials,
  as §3.4 directs: Karatsuba down to schoolbook blocks of 16 words
  (`SCHOOLBOOK_WORDS`), whose 64-bit carry-less products read a 16-entry table
  of the secret word's multiples at indices taken from the public word
  (`window_table`, `clmul`).
- SampleSupport1 (`sample_fixed_weight_uniform`) rejects three-byte
  candidates at or above `rejection_threshold_n` and positions already
  taken. Reduction modulo $n$ multiplies by $\lceil 2^{40}/n \rceil$ and
  shifts (`reduce_candidate`).
- SampleSupport2 (`sample_fixed_weight`) draws a fixed number of bytes and
  replaces a repeated position with a select.
- `vector_from_support` writes every word of the vector for every position.
- `rs_error_locator` holds $X^{\mu - \rho}\sigma_\rho$ and shifts it one place
  per step, so Berlekamp's update reads fixed positions.
- $\mathbb{F}_{256}$ uses the shared `gf2_mul_ct` of `src/ct.rs` with
  $p(X) = X^8 + X^4 + X^3 + X + 1$. The Reed-Solomon generator polynomials are
  computed at compile time and compared with §3.5.2 by a test.

### HQC timing and secrets

The claim `hqc-decaps` covers `Hqc::decaps` with one documented exception.
The vector arithmetic, both decoders, the comparison of the whole
re-encrypted ciphertext (`constant_time_eq_mask`) and the choice between
$K'$ and $\bar{K}$ (`select_u8`) use masked operations and public table
indices.

The exception is SampleSupport1. Its threshold rejections and its acceptance
of a non-duplicate position branch on draws derived from the private-key
seed. Decapsulation repeats that sampling to regenerate $x$ and $y$, so
decapsulation as a whole is variable-time in the key. The sampling work does
not depend on the ciphertext.

Key generation runs the same sampler and has no claim. Encapsulation samples
with SampleSupport2, which has no rejection loop, and has no claim either.

`HqcPrivateKey` wipes its seed on drop and `HqcSharedSecret` its 32 bytes.
Both compare with `==` without an early exit. The secret vectors, products,
the decoded message, $\sigma$ and the re-encrypted ciphertext are held in
buffers that are wiped on drop.

## Working Examples

Each block is a doctest: `src/lib.rs` includes this file under
`cfg(doctest)`, and `cargo test --doc` compiles and runs it. The DRBG seeds
are fixed so that the examples are deterministic.

### ML-KEM: keys, encapsulation and rejected inputs

```rust
use cryptography::vt::{
    MlKem, MlKemCiphertext, MlKemParameterSet, MlKemPrivateKey, MlKemPublicKey,
};
use cryptography::CtrDrbgAes256;

let mut rng = CtrDrbgAes256::new(&[0x11; 48]);
let params = MlKemParameterSet::MlKem768;

// Key generation, encapsulation, decapsulation.
let (pk, sk) = MlKem::keygen(params, &mut rng).expect("pair-wise consistency");
let (ct, sender) = MlKem::encaps(&pk, &mut rng);
let receiver = MlKem::decaps(&sk, &ct).expect("same parameter set");
assert_eq!(sender, receiver);

// A wire form needs the parameter set from the caller. A key blob carries it.
let pk2 = MlKemPublicKey::from_wire_bytes(params, &pk.to_wire_bytes()).expect("ek");
let ct2 = MlKemCiphertext::from_wire_bytes(params, &ct.to_wire_bytes()).expect("c");
let sk2 = MlKemPrivateKey::from_key_blob(&sk.to_key_blob(), &mut rng).expect("dk");
assert_eq!((&pk2, &sk2, &ct2), (&pk, &sk, &ct));
assert_eq!(MlKem::decaps(&sk2, &ct2), Some(receiver));

// A modified ciphertext still decapsulates. The result is the
// implicit-rejection secret, which the sender does not hold.
let mut bytes = ct.to_wire_bytes();
bytes[0] ^= 1;
let forged = MlKemCiphertext::from_wire_bytes(params, &bytes).expect("right length");
let rejected = MlKem::decaps(&sk, &forged).expect("same parameter set");
assert_ne!(rejected, sender);

// Refusals: a short ciphertext, a coefficient field of 4095, another parameter set.
assert!(MlKemCiphertext::from_wire_bytes(params, &bytes[1..]).is_none());
let mut ek = pk.to_wire_bytes();
ek[0] = 0xff;
ek[1] |= 0x0f;
assert!(MlKemPublicKey::from_wire_bytes(params, &ek).is_none());
let (_, sk512) = MlKem::keygen_from_seed(MlKemParameterSet::MlKem512, &[7; 64]);
assert!(MlKem::decaps(&sk512, &ct).is_none());
```

The RFC 9935 containers, and a decapsulation key read without its seed:

```rust
use cryptography::vt::{MlKem, MlKemParameterSet, MlKemPrivateKey, MlKemPublicKey};
use cryptography::CtrDrbgAes256;

let mut rng = CtrDrbgAes256::new(&[0x12; 48]);
let params = MlKemParameterSet::MlKem512;
let (pk, sk) = MlKem::keygen_from_seed(params, &[0x42; 64]);

// SubjectPublicKeyInfo in DER and PEM.
assert_eq!(MlKemPublicKey::from_spki_der(&pk.to_spki_der()).as_ref(), Some(&pk));
let pem = pk.to_spki_pem();
assert!(pem.starts_with("-----BEGIN PUBLIC KEY-----\n"));
assert_eq!(MlKemPublicKey::from_spki_pem(&pem).as_ref(), Some(&pk));

// PKCS #8. This key retains its seed, so it writes the 64-byte seed form.
let seed_form = sk.to_pkcs8_der();
assert!(seed_form.len() < 100);
assert_eq!(MlKemPrivateKey::from_pkcs8_der(&seed_form, &mut rng).as_ref(), Some(&sk));

// A key read from dk alone passes the section 7.1 checks, has no seed, and
// writes the expanded form.
let mut dk = sk.to_wire_bytes();
let seedless = MlKemPrivateKey::from_wire_bytes(params, &dk, &mut rng).expect("key pair check");
assert_eq!(seedless, sk);
let expanded_pem = seedless.to_pkcs8_pem();
assert!(seedless.to_pkcs8_der().len() > params.private_key_len());
assert_eq!(MlKemPrivateKey::from_pkcs8_pem(&expanded_pem, &mut rng).as_ref(), Some(&sk));

// The hash check refuses a dk whose stored H(ek) was altered.
let h_ek = dk.len() - 64;
dk[h_ek] ^= 1;
assert!(MlKemPrivateKey::from_wire_bytes(params, &dk, &mut rng).is_none());
cryptography::zeroize_slice(&mut dk);
```

### ML-DSA: signing, contexts and key encodings

```rust
use cryptography::vt::{
    MlDsa, MlDsaParameterSet, MlDsaPrivateKey, MlDsaPublicKey, MlDsaSignature,
};
use cryptography::{Csprng, CtrDrbgAes256};

let mut rng = CtrDrbgAes256::new(&[0x22; 48]);
let params = MlDsaParameterSet::MlDsa65;
let (pk, sk) = MlDsa::keygen(params, &mut rng);

// Hedged signing with the empty context.
let sig = MlDsa::sign(&sk, b"release manifest", &mut rng).expect("below the attempt cap");
assert!(MlDsa::verify(&pk, b"release manifest", &sig));
assert!(!MlDsa::verify(&pk, b"tampered", &sig));

// Hedged signing with a context: the caller draws rnd.
let mut rnd = [0u8; 32];
rng.fill_bytes(&mut rnd);
let ctx = b"bundle:v1";
let sig_ctx =
    MlDsa::sign_with_randomness_and_context(&sk, b"payload", &rnd, ctx).expect("sign");
assert_eq!(MlDsa::verify_with_context(&pk, b"payload", &sig_ctx, ctx), Some(true));
assert_eq!(MlDsa::verify_with_context(&pk, b"payload", &sig_ctx, b"bundle:v2"), Some(false));
assert!(!MlDsa::verify(&pk, b"payload", &sig_ctx)); // the empty context is another context

// A context longer than 255 bytes is refused on both sides.
let long = [0u8; 256];
assert!(MlDsa::sign_with_randomness_and_context(&sk, b"payload", &rnd, &long).is_none());
assert_eq!(MlDsa::verify_with_context(&pk, b"payload", &sig_ctx, &long), None);

// The deterministic variant repeats. The hedged variant does not.
assert_eq!(MlDsa::sign_deterministic(&sk, b"m"), MlDsa::sign_deterministic(&sk, b"m"));
assert_ne!(MlDsa::sign(&sk, b"m", &mut rng), MlDsa::sign(&sk, b"m", &mut rng));

// Signature wire form. A flipped bit of the commitment hash parses and does
// not verify. A wrong length does not parse.
let mut wire = sig.to_wire_bytes();
assert_eq!(wire.len(), params.signature_len());
wire[0] ^= 1;
let altered = MlDsaSignature::from_wire_bytes(params, &wire).expect("right length");
assert!(!MlDsa::verify(&pk, b"release manifest", &altered));
assert!(MlDsaSignature::from_wire_bytes(params, &wire[1..]).is_none());
assert!(MlDsaSignature::from_wire_bytes(MlDsaParameterSet::MlDsa44, &wire).is_none());

// RFC 9881 containers, and an expanded key read from a key blob.
assert_eq!(MlDsaPublicKey::from_spki_pem(&pk.to_spki_pem()).as_ref(), Some(&pk));
assert_eq!(MlDsaPrivateKey::from_pkcs8_der(&sk.to_pkcs8_der()).as_ref(), Some(&sk));
let seedless = MlDsaPrivateKey::from_key_blob(&sk.to_key_blob()).expect("consistent key");
assert_eq!(seedless, sk);
assert!(seedless.to_pkcs8_der().len() > params.private_key_len());

// An expanded key with an altered t0 is refused.
let mut expanded = sk.to_wire_bytes();
let last = expanded.len() - 1;
expanded[last] ^= 1;
assert!(MlDsaPrivateKey::from_wire_bytes(params, &expanded).is_none());
cryptography::zeroize_slice(&mut expanded);
```

### NTRU-HPS-509: encapsulation and implicit rejection

```rust
use cryptography::vt::{
    NtruHps509, NtruHps509Ciphertext, NtruHps509PrivateKey, NtruHps509PublicKey,
};
use cryptography::CtrDrbgAes256;

let mut rng = CtrDrbgAes256::new(&[0x33; 48]);
let (pk, sk) = NtruHps509::keygen(&mut rng);
let (ct, sender) = NtruHps509::encaps(&pk, &mut rng);
let receiver = NtruHps509::decaps(&sk, &ct);
assert_eq!(sender, receiver);

// The parameter set is the type, and the wire forms are fixed-size arrays.
let pk_bytes: [u8; NtruHps509::PUBLIC_KEY_BYTES] = pk.to_wire_bytes();
assert_eq!((pk_bytes.len(), sk.as_bytes().len(), ct.as_bytes().len()), (699, 935, 699));
let pk2 = NtruHps509PublicKey::from_wire_bytes(&pk_bytes).expect("pk");
let sk2 = NtruHps509PrivateKey::from_wire_bytes(sk.as_bytes()).expect("sk");
let ct2 = NtruHps509Ciphertext::from_wire_bytes(ct.as_bytes()).expect("ct");
assert_eq!((&pk2, &sk2, &ct2), (&pk, &sk, &ct));
assert_eq!(NtruHps509::decaps(&sk2, &ct2), receiver);

// A modified ciphertext decapsulates to the implicit-rejection secret.
let mut bytes = ct.to_wire_bytes();
bytes[0] ^= 1;
let forged = NtruHps509Ciphertext::from_wire_bytes(&bytes).expect("right length");
assert_ne!(NtruHps509::decaps(&sk, &forged), sender);

// Parsing checks the length and nothing else.
assert!(NtruHps509Ciphertext::from_wire_bytes(&bytes[1..]).is_none());
assert!(NtruHps509PublicKey::from_wire_bytes(&[0u8; NtruHps509::PUBLIC_KEY_BYTES]).is_some());
```

### NTRUEncrypt: encryption and rejected inputs

```rust
use cryptography::vt::{
    NtruEes443Ep1, NtruEes443Ep1Ciphertext, NtruEes443Ep1PrivateKey, NtruEes443Ep1PublicKey,
    NtruEes449Ep1PublicKey, NtruEesError,
};
use cryptography::CtrDrbgAes256;

let mut rng = CtrDrbgAes256::new(&[0x44; 48]);
let (pk, sk) = NtruEes443Ep1::keygen(&mut rng);

let msg: &[u8] = b"a short message, not a KEM";
assert!(msg.len() <= NtruEes443Ep1::MAX_MESSAGE_BYTES);
let ct = NtruEes443Ep1::encrypt(&pk, msg, &mut rng).expect("within the length bound");
assert_eq!(NtruEes443Ep1::decrypt(&sk, &ct).as_deref(), Ok(msg));

// Wire round trips. The private key carries its public key.
let pk2 = NtruEes443Ep1PublicKey::from_wire_bytes(&pk.to_wire_bytes()).expect("pk");
let sk2 = NtruEes443Ep1PrivateKey::from_wire_bytes(&sk.to_wire_bytes()).expect("kpv3");
let ct2 = NtruEes443Ep1Ciphertext::from_wire_bytes(ct.as_bytes()).expect("ct");
assert_eq!((&pk2, &sk2, &ct2), (&pk, &sk, &ct));
assert_eq!(sk2.public_key(), &pk);
assert_eq!(NtruEes443Ep1::decrypt(&sk2, &ct2).as_deref(), Ok(msg));

// A message one byte too long.
let too_long = vec![0u8; NtruEes443Ep1::MAX_MESSAGE_BYTES + 1];
assert_eq!(
    NtruEes443Ep1::encrypt(&pk, &too_long, &mut rng),
    Err(NtruEesError::MessageTooLong)
);

// A tampered ciphertext parses and fails decryption.
let mut bytes = ct.to_wire_bytes();
bytes[0] ^= 0x80;
let tampered = NtruEes443Ep1Ciphertext::from_wire_bytes(&bytes).expect("canonical packing");
assert_eq!(
    NtruEes443Ep1::decrypt(&sk, &tampered),
    Err(NtruEesError::InvalidCiphertext)
);

// A key of another parameter set, or with one altered coefficient, does not parse.
assert!(NtruEes449Ep1PublicKey::from_wire_bytes(pk.as_bytes()).is_none());
let mut blob = pk.to_wire_bytes();
blob[5] ^= 0x80;
assert!(NtruEes443Ep1PublicKey::from_wire_bytes(&blob).is_none());
```

### UOV: signatures across key forms

```rust
use cryptography::vt::{
    Uov, UovParameterSet, UovPrivateKey, UovPublicKey, UovSignature, UovVariant,
};
use cryptography::CtrDrbgAes256;

let mut rng = CtrDrbgAes256::new(&[0x55; 48]);
let params = UovParameterSet::UovIp;

// pkc+skc: a 32-byte secret key and a compressed public key.
let (cpk, csk) = Uov::keygen(params, UovVariant::PkcSkc, &mut rng);
assert!(cpk.is_compressed() && csk.is_compact());
assert_eq!(csk.to_wire_bytes().len(), 32);
let sig = Uov::sign(&csk, b"release manifest", &mut rng).expect("an invertible system");
assert!(Uov::verify(&cpk, b"release manifest", &sig));
assert!(!Uov::verify(&cpk, b"tampered", &sig));

// The expanded forms hold the same key pair.
let (epk, esk) = (cpk.expand(), csk.expand());
assert_eq!(epk.to_wire_bytes().len(), params.public_key_len(UovVariant::Classic));
assert!(Uov::verify(&epk, b"release manifest", &sig));
let salt: [u8; 16] = sig.to_wire_bytes()[params.signature_len() - 16..].try_into().unwrap();
assert_eq!(Uov::sign_with_salt(&esk, b"release manifest", &salt).as_ref(), Some(&sig));
assert_eq!(esk.compact(), csk);

// Wire and blob round trips.
let cpk2 = UovPublicKey::from_wire_bytes(params, &cpk.to_wire_bytes()).expect("cpk");
let csk2 = UovPrivateKey::from_key_blob(&csk.to_key_blob()).expect("csk");
let sig2 = UovSignature::from_key_blob(&sig.to_key_blob()).expect("signature");
assert_eq!((&cpk2, &csk2, &sig2), (&cpk, &csk, &sig));

// An altered signature parses and does not verify. Its length is wrong for
// uov-Is.
let mut bytes = sig.to_wire_bytes();
bytes[0] ^= 1;
let altered = UovSignature::from_wire_bytes(params, &bytes).expect("right length");
assert!(!Uov::verify(&cpk, b"release manifest", &altered));
assert!(UovSignature::from_wire_bytes(UovParameterSet::UovIs, &bytes).is_none());

// An esk that is not the expansion of the seed it begins with is refused.
let mut esk_bytes = esk.to_wire_bytes();
let last = esk_bytes.len() - 1;
esk_bytes[last] ^= 1;
assert!(UovPrivateKey::from_wire_bytes(params, &esk_bytes).is_none());
cryptography::zeroize_slice(&mut esk_bytes);
```

### HQC: encapsulation and implicit rejection

```rust
use cryptography::vt::{Hqc, HqcCiphertext, HqcParameterSet, HqcPrivateKey, HqcPublicKey};
use cryptography::CtrDrbgAes256;

let mut rng = CtrDrbgAes256::new(&[0x66; 48]);
let params = HqcParameterSet::Hqc1;
let (pk, sk) = Hqc::keygen(params, &mut rng);
let (ct, sender) = Hqc::encaps(&pk, &mut rng);
let receiver = Hqc::decaps(&sk, &ct).expect("same parameter set");
assert_eq!(sender, receiver);

// The decapsulation key is a 32-byte seed, and the encapsulation key follows from it.
let sk2 = HqcPrivateKey::from_wire_bytes(params, &sk.to_wire_bytes()).expect("32 bytes");
assert_eq!(sk2.public_key(), pk);
let pk2 = HqcPublicKey::from_key_blob(&pk.to_key_blob()).expect("ek");
let ct2 = HqcCiphertext::from_wire_bytes(params, &ct.to_wire_bytes()).expect("c");
assert_eq!(pk2, pk);
assert_eq!(Hqc::decaps(&sk2, &ct2).as_ref(), Some(&receiver));

// A modified ciphertext still decapsulates. The result is the
// implicit-rejection key, which the sender does not hold.
let mut bytes = ct.to_wire_bytes();
bytes[0] ^= 1;
let forged = HqcCiphertext::from_wire_bytes(params, &bytes).expect("right length");
let rejected = Hqc::decaps(&sk, &forged).expect("same parameter set");
assert_ne!(rejected, sender);

// Refusals: a short ciphertext, an encapsulation key with a bit set at
// position n or above, a message of the wrong length, another parameter set.
assert!(HqcCiphertext::from_wire_bytes(params, &bytes[1..]).is_none());
let mut ek = pk.to_wire_bytes();
*ek.last_mut().unwrap() |= 0x80;
assert!(HqcPublicKey::from_wire_bytes(params, &ek).is_none());
assert!(Hqc::encaps_with_randomness(&pk, &[0u8; 15], &[0u8; 16]).is_none());
let (_, sk3) = Hqc::keygen_from_seed(HqcParameterSet::Hqc3, &[9; 32]);
assert!(Hqc::decaps(&sk3, &ct).is_none());
```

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
interval widths are in the per-scheme tables below. Three things are visible
at this level:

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

`scripts/bench_mlkem_ref.sh` and `scripts/bench_mldsa_ref.sh` time the
pq-crystals reference C under Pilot on the same host;
[BENCHMARKING.md](BENCHMARKING.md#reference-implementations) has the
procedure.

## Validation

`cargo test` runs the tests named here. Each vector file's header states its
origin. No other implementation is kept in the repository: the fetch scripts
download into the gitignored `third_party/`, and
`scripts/ees_ref_vectors/generate.sh` builds its oracle in a scratch
directory. [CHANGELOG.md](CHANGELOG.md) holds the history of the
implementations; its 0.8.0 entry records their rewrite from the
specifications.

### Known-answer vectors

| Scheme | File | Origin and content | Regenerate | Tests |
|---|---|---|---|---|
| ML-KEM | `tests/vectors/ml_kem_acvp_fips203.txt` | NIST `usnistgov/ACVP-Server` at commit `975de31e`, retrieved 2026-09-15. Per parameter set: one keyGen case, one encapsulation, one valid and one modified-ciphertext decapsulation, one `dk` with a modified $H(ek)$ and one `ek` with a coefficient out of range. The header lists each `tgId` and `tcId`. | copied from the published JSON; no script | `ml_kem_keygen_matches_nist_acvp_for_every_parameter_set`, `ml_kem_encapsulation_matches_nist_acvp_for_every_parameter_set`, `ml_kem_decapsulation_matches_nist_acvp_for_every_parameter_set`, `ml_kem_key_checks_refuse_nist_acvp_invalid_keys` |
| ML-KEM | `tests/vectors/ml_kem_fips203_subset.txt` | the same repository at commit `112690e8`. ML-KEM-512 only: keyGen, encapsulation and a modified-ciphertext decapsulation. | copied; no script | `ml_kem_512_acvp_keygen_encaps_and_implicit_rejection_decaps` |
| ML-KEM | `tests/vectors/ml_kem_ref_kat.txt` | `pq-crystals/kyber` at commit `4768bd37`, run as an oracle by `scripts/pq_ref_vectors/gen_mlkem.c`. Per parameter set: the seed, both keys, the encapsulation randomness, the ciphertext and shared secret, and the implicit-rejection secret of one corrupted ciphertext. | `scripts/fetch_mlkem_refs.sh`, then `scripts/gen_pq_ref_vectors.sh` | `ml_kem_keygen_matches_reference_kat_for_every_parameter_set`, `ml_kem_encaps_and_decaps_match_reference_kat_for_every_parameter_set`, `ml_kem_implicit_rejection_matches_reference_kat_for_every_parameter_set` |
| ML-KEM | `tests/vectors/rfc9935_appendix_c.txt` | RFC 9935 Appendix C from rfc-editor.org, retrieved 2026-09-11: the private keys of C.1 in the three forms, the public keys of C.2, the inconsistent private keys of C.4.1 | verbatim text; no script | `rfc9935_appendix_c1_private_keys_decode_in_every_form`, `rfc9935_appendix_c4_inconsistent_private_keys` |
| ML-DSA | `tests/vectors/ml_dsa_fips204_subset.txt` | NIST `usnistgov/ACVP-Server` at commit `975de31e`, retrieved 2026-09-15. Per parameter set: two keyGen cases, two deterministic and two hedged sigGen cases, and five sigVer cases, one for each of NIST's reasons (valid, modified message, modified commitment, modified hint, modified $z$). | copied from the published JSON; no script | `acvp_keygen_vectors_match_for_every_parameter_set`, `acvp_siggen_vectors_match_for_every_parameter_set_and_both_variants`, `acvp_sigver_vectors_get_nists_verdict_for_every_parameter_set` |
| ML-DSA | `tests/vectors/ml_dsa_ref_kat.txt` | `pq-crystals/dilithium` at commit `6e00625c`, run as an oracle by `scripts/pq_ref_vectors/gen_mldsa.c`. Per parameter set: the seed, both keys, and deterministic signatures of messages of 0, 33 and 200 bytes with the empty context. | `scripts/fetch_mldsa_refs.sh`, then `scripts/gen_pq_ref_vectors.sh` | `keygen_matches_reference_kat_for_every_parameter_set`, `deterministic_signing_matches_reference_kat_for_every_parameter_set`, `verify_refuses_reference_signature_with_one_flipped_bit_at_every_offset` |
| ML-DSA | `tests/vectors/rfc9881_appendix_c.txt` | RFC 9881 Appendix C from rfc-editor.org, retrieved 2026-09-11: the private keys of C.1, the public keys of C.2, the inconsistent private keys of C.4 | verbatim text; no script | `rfc9881_appendix_c1_private_keys_decode_in_every_form`, `rfc9881_appendix_c4_inconsistent_private_keys_are_refused` |
| NTRU, round 3 | `kat/ntruhps509.rsp`, `kat/ntruhps677.rsp`, `kat/ntruhps821.rsp`, `kat/ntruhrss701.rsp` | unmodified copies of the `PQCkemKAT_*.rsp` files in NIST's `NTRU-Round3.zip`, 100 entries each. [`kat/README.md`](kat/README.md) gives the path of each inside the package and its SHA-256. | copied; no script | `nist_kat`, `nist_kat_full`, once per parameter set |
| NTRUEncrypt | `tests/vectors/ntru_ees_sves3_reference.txt` | Security Innovation's `libntruencrypt` 1.1.0 at commit `3d360042`, run as an oracle by `scripts/ees_ref_vectors/ees_ref_vectors.c`. Per parameter set: the oracle's key blobs, its ciphertexts of messages of 0, 1, max − 1 and max octets, and every random octet it drew (36 records). Also this crate's ciphertexts under the oracle's keys and under key pairs from its own `keygen` (72 records), every one of which the oracle decrypted and accepted. | `scripts/ees_ref_vectors/generate.sh` | `reference_implementation_vectors`, `crate_vector_blocks_are_reproduced`, once per parameter set |
| UOV | `tests/vectors/uov_r3_kat.txt` | the reference implementation in NIST's `UOV-R3.zip` (SHA-256 `13a1c0e9…c7b9`), run through the package's own `nistkat/PQCgenKAT_sign.c`. The first ten records of each parameter set: the DRBG seed, the message, csk and the signature in full, and SHA-256 digests of cpk, epk and esk. `scripts/uov_ref_vectors/reduce_kat.py` checks that the three variants agree on every field. | `scripts/fetch_uov_ref.sh`, then `scripts/gen_uov_ref_vectors.sh` | `reference_kat`, `reference_kat_full` |
| HQC | `tests/vectors/hqc_kat.txt` | every record of the `PQCkemKAT_32.rsp` files the HQC team publishes with release v5.1.0 (commit `06567ccb`): 300 records, with the encapsulation key and the ciphertext as SHA-256 digests. No HQC code is built. | `scripts/fetch_hqc_ref.sh`, then `scripts/gen_hqc_vectors.sh` | `reference_kat`, `reference_kat_full` |
| HQC | `tests/vectors/hqc_rs.txt` | the first five samples of each of the eight scenarios of the team's `rs.tv` files, per parameter set (120 samples): message, codeword, corrupted word, syndromes, error locator, error positions and decoder output | the same two scripts | `reed_solomon_matches_published_vectors` |
| HQC | `tests/vectors/hqc_rejection.txt` | implicit-rejection keys for mutated ciphertexts, computed with Python's `hashlib` and not with this crate | `python3 -I scripts/hqc_vectors/rejection.py` | `rejection_matches_independent_hashlib_answers` |

### What a replay checks, and how much runs by default

- NTRU: `nist_kat` seeds `CtrDrbgAes256` with the entry's seed and compares
  the public key, private key, ciphertext and shared secret byte for byte,
  then decapsulates. A debug build replays entries 0, 1, 7, 23, 42, 67, 83 and
  99 of each file; a release build replays all 100. `nist_kat_full` is
  ignored by default and replays all 100 in any build:
  `cargo test --lib ntru -- --ignored`.
- UOV: `reference_kat` generates the key from the KAT DRBG, compares csk and
  the digests of cpk, epk and esk, imports the esk, signs under esk and under
  csk, and verifies under cpk and epk. A debug build replays the first record
  of each set; a release build replays all 40. `reference_kat_full` is ignored
  by default: `cargo test --lib uov -- --ignored`.
- HQC: `reference_kat` generates the key and encapsulates from the KAT DRBG,
  compares the seed, the digests and the shared secret, and decapsulates. A
  debug build replays the first record of each set; a release build replays
  all 300. `reference_kat_full` is ignored by default:
  `cargo test --lib hqc -- --ignored`.
- NTRUEncrypt: each key blob must parse and re-encode byte for byte, each
  ciphertext must decrypt, and encryption fed the recorded random octets must
  reproduce the recorded ciphertext. The oracle's verdict on the crate's own
  blocks is the digest recorded in the file header; the tests do not run the
  oracle.

### Other tests

- ML-KEM: the NTT tables against FIPS 203 Appendix A
  (`ml_kem_ntt_tables_match_fips203_appendix_a`); the Barrett reduction over
  all $2^{25}$ inputs (`barrett_reduction_is_exact_on_its_whole_domain`);
  Compress for every input and every $d$
  (`compress_rounding_matches_division_for_every_input`); NTT round trips and
  schoolbook products; the pair-wise consistency test on every import path
  (`expanded_keys_get_the_pair_wise_consistency_test_on_every_import_path`);
  the refusals of `spki_and_pkcs8_refuse_what_rfc9935_does_not_allow`.
- ML-DSA: the zeta table against FIPS 204 Appendix B
  (`ml_dsa_zetas_match_fips204_appendix_b`); Power2Round and Decompose for
  every residue and CoeffFromHalfByte for every nibble against the
  pseudocode; the samplers against Algorithms 29 to 31 as written; the
  rejection bounds at their exact boundaries
  (`ml_dsa_rejection_tests_sit_exactly_on_their_bounds`); the attempt cap
  (`signing_returns_nothing_once_the_attempt_limit_is_spent`); non-canonical
  hint encodings; out-of-range and inconsistent expanded keys.
- ML-KEM and ML-DSA: `openssl_ml_kem_keys_interoperate` and
  `openssl_ml_dsa_keys_and_signatures_interoperate` exchange keys,
  ciphertexts and signatures with an installed OpenSSL that lists the
  algorithm. Without one the tests print a skip and pass. Setting
  `CRYPTOGRAPHY_OPENSSL_REQUIRED=1` turns the skip into a failure.
- NTRU: the helpers, encodings, inversions, Lift and samplers against their
  definitions in the shared module's tests; the zero-polynomial redraw and its
  panic (`keygen_never_uses_zero_f`, `encaps_never_uses_zero_r`,
  `keygen_panics_when_two_draws_sample_zero_f`).
- NTRUEncrypt: each decryption rule on its own
  (`each_decryption_failure_rule_rejects_on_its_own`); malformed key blobs;
  measured step p refusal rates; the panics at the draw limits; the
  precomputation rule (`precomputation_counts_follow_the_rule`,
  `output_does_not_depend_on_precomputation`).
- UOV: sizes against Table 4 (`sizes_match_table_4`); field arithmetic and
  word-wise products against scalar products; the elimination on solvable and
  singular systems (`gaussian_elimination_solves_or_refuses`); one key pair
  across variants (`variants_store_one_key_pair`).
- HQC: sizes against Table 9; the constants of Tables 4 and 7; the generator
  polynomials of §3.5.2 and the Reed-Muller matrix of §3.5.3; the reduction
  modulo $n$ against division; the ring product against its definition;
  Reed-Muller decoding within its distance.

## References

The inventory of local copies and the BibTeX entries the crate keeps are in
[BIBLIOGRAPHY.md](BIBLIOGRAPHY.md#bibtex).

Specifications:

- National Institute of Standards and Technology, *Module-Lattice-Based
  Key-Encapsulation Mechanism Standard*, FIPS 203, 2024-08-13.
  DOI: [10.6028/NIST.FIPS.203](https://doi.org/10.6028/NIST.FIPS.203).
  Local copy: [pubs/fips203-ml-kem.pdf](pubs/fips203-ml-kem.pdf).
- National Institute of Standards and Technology, *Module-Lattice-Based
  Digital Signature Standard*, FIPS 204, 2024-08-13.
  DOI: [10.6028/NIST.FIPS.204](https://doi.org/10.6028/NIST.FIPS.204).
  Local copy: [pubs/fips204-ml-dsa.pdf](pubs/fips204-ml-dsa.pdf).
- National Institute of Standards and Technology, SP 800-227, which FIPS 203
  cites for the conditions on using a KEM. Local copy:
  [pubs/sp800-227-kem-properties.pdf](pubs/sp800-227-kem-properties.pdf).
- RFC 9935 (ML-KEM) and RFC 9881 (ML-DSA), the X.509 algorithm identifiers
  and key formats. Not held in `pubs/`; their Appendix C examples are in
  `tests/vectors/`. The containers are RFC 5958
  ([pubs/rfc5958.txt](pubs/rfc5958.txt)) and the text form RFC 7468
  ([pubs/rfc7468.txt](pubs/rfc7468.txt)).
- Cong Chen, Oussama Danba, Jeffrey Hoffstein, Andreas Hülsing, Joost
  Rijneveld, John M. Schanck, Tsunekazu Saito, Peter Schwabe, William Whyte,
  Keita Xagawa, Takashi Yamakawa and Zhenfei Zhang, *NTRU: Algorithm
  Specifications and Supporting Documentation*, 2020-09-30, the
  `Supporting_Documentation/ntru.pdf` of NIST's `NTRU-Round3.zip`
  (<https://csrc.nist.gov/CSRC/media/Projects/post-quantum-cryptography/documents/round-3/submissions/NTRU-Round3.zip>).
  Local copy:
  [pubs/ntru-round3-specification.pdf](pubs/ntru-round3-specification.pdf).
- Consortium for Efficient Embedded Security, *EESS #1: Implementation
  Aspects of NTRUEncrypt*, version 3.1, 2015-09-20. Local copy:
  [pubs/eess1-v3.1.pdf](pubs/eess1-v3.1.pdf). The 2003 edition is
  [pubs/eess1v2.pdf](pubs/eess1v2.pdf).
- Philip S. Hirschhorn, Jeffrey Hoffstein, Nick Howgrave-Graham and William
  Whyte, "Choosing NTRUEncrypt Parameters in Light of Combined Lattice
  Reduction and MITM Approaches," *ACNS 2009*, LNCS 5536, pp. 437–455. Local
  copy:
  [pubs/hirschhorn-hoffstein-howgrave-graham-whyte-2009-…pdf](pubs/hirschhorn-hoffstein-howgrave-graham-whyte-2009-choosing-ntruencrypt-parameters-in-light-of-combined-lattice-reduction-and-mitm-approaches.pdf).
- Ward Beullens, Ming-Shing Chen, Jintai Ding, Boru Gong, Matthias J.
  Kannwischer, Jacques Patarin, Bo-Yuan Peng, Dieter Schmidt, Cheng-Jhih Shih,
  Chengdong Tao and Bo-Yin Yang, *UOV: Unbalanced Oil and Vinegar. Algorithm
  Specifications and Supporting Documentation*, version 3.0, 2026-08-30, in
  NIST's `UOV-R3.zip`
  (<https://csrc.nist.gov/csrc/media/Projects/pqc-dig-sig/documents/UOV-R3.zip>).
  Local copy:
  [pubs/uov-round3-specification.pdf](pubs/uov-round3-specification.pdf).
- Philippe Gaborit, Carlos Aguilar-Melchor, Nicolas Aragon, Slim Bettaieb,
  Loïc Bidoux, Olivier Blazy, Jean-Christophe Deneuville, Edoardo Persichetti,
  Gilles Zémor, Jurjen Bos, Arnaud Dion, Jérôme Lacan, Jean-Marc Robert,
  Pascal Véron, Paulo L. Barreto, Santosh Ghosh, Shay Gueron, Tim Güneysu,
  Rafael Misoczki, Jan Richter-Brockmann, Nicolas Sendrier, Jean-Pierre
  Tillich and Valentin Vasseur, *Hamming Quasi-Cyclic (HQC)*, version 5.1,
  2026-11-09 (<https://pqc-hqc.org/doc/hqc_specifications_v5.1.pdf>). Local
  copy: [pubs/hqc-specification-v5.1.pdf](pubs/hqc-specification-v5.1.pdf).

Background on UOV held in `pubs/`:

- Aviad Kipnis, Jacques Patarin and Louis Goubin, "Unbalanced Oil and Vinegar
  Signature Schemes," *EUROCRYPT '99*, LNCS 1592, pp. 206–222.
  DOI: [10.1007/3-540-48910-X_15](https://doi.org/10.1007/3-540-48910-X_15).
  Local copy:
  [pubs/kipnis-patarin-goubin-1999-…pdf](pubs/kipnis-patarin-goubin-1999-unbalanced-oil-and-vinegar-signature-schemes.pdf).
- Aviad Kipnis and Adi Shamir, "Cryptanalysis of the Oil and Vinegar
  Signature Scheme," *CRYPTO '98*, LNCS 1462, pp. 257–266.
  DOI: [10.1007/BFb0055733](https://doi.org/10.1007/BFb0055733). Local copy:
  [pubs/kipnis-shamir-1998-…pdf](pubs/kipnis-shamir-1998-cryptanalysis-of-the-oil-and-vinegar-signature-scheme.pdf).
- Ward Beullens, "Improved Cryptanalysis of UOV and Rainbow," *EUROCRYPT
  2021*, LNCS 12696, pp. 348–373.
  DOI: [10.1007/978-3-030-77870-5_13](https://doi.org/10.1007/978-3-030-77870-5_13).
  Local copy:
  [pubs/beullens-2021-…pdf](pubs/beullens-2021-improved-cryptanalysis-of-uov-and-rainbow.pdf).

Methods the source cites where it uses them:

- P. Barrett, "Implementing the Rivest Shamir and Adleman public key
  encryption algorithm on a standard digital signal processor," *CRYPTO '86*,
  LNCS 263, pp. 311–323: the reductions of `ml_kem.rs` and `ml_dsa.rs`.
- Torbjörn Granlund and Peter L. Montgomery, "Division by invariant integers
  using multiplication," *PLDI '94*: Compress in `ml_kem.rs`,
  `FloorDivision` in `ml_dsa.rs`, `reduce_candidate` in `hqc.rs`.
- Anatolii Karatsuba and Yuri Ofman, "Multiplication of multidigit numbers on
  automata," *Soviet Physics Doklady* 7, 1963, pp. 595–596:
  `ntru_poly_mul.rs` and `ring_mul` in `hqc.rs`. Local copy:
  [pubs/karatsuba-ofman-1963-…pdf](pubs/karatsuba-ofman-1963-multiplication-of-multidigit-numbers-on-automata.pdf).
- K. E. Batcher, "Sorting networks and their applications," *AFIPS Spring
  Joint Computer Conference* 32, 1968, pp. 307–314, and D. E. Knuth, *The Art
  of Computer Programming*, vol. 3, 2nd ed., §5.3.4:
  `sort_u32_constant_time`.
- T. Itoh and S. Tsujii, "A fast algorithm for computing multiplicative
  inverses in GF(2^m) using normal bases," *Information and Computation*
  78(3), 1988, pp. 171–177, and R. Lidl and H. Niederreiter, *Finite Fields*,
  Theorem 1.46: `field_inverse`.
