# ASYMMETRIC

## Arithmetic Foundation

The public-key layer is built on:

- `BigUint`
- `BigInt`
- `MontgomeryContext`
- number theory from `rump`, plus the cryptographic policy layered on it in
  `src/public_key/primes.rs`

The bigint backend (the sibling `rump` crate) stores `u64` limbs in
little-endian limb order and uses Montgomery multiplication for repeated
modular arithmetic under odd moduli. This supports the classical integer and generic curve schemes; fixed-width
curve implementations and PQ schemes have separate arithmetic.

Implementation references for multiplication-kernel upgrades are tracked in
`pubs/comba-1990-exponentiation-cryptosystems-on-the-ibm-pc.pdf` and
`pubs/karatsuba-ofman-1963-multiplication-of-multidigit-numbers-on-automata.pdf`.

The design goal is:

- keep the arithmetic visible and auditable
- keep the scheme logic close to the published arithmetic
- keep open the option of swapping the arithmetic backend later if larger-key
  performance demands it

The broader implementation policy matches the rest of the crate:

- pure idiomatic Rust
- portable arithmetic, with optional runtime-detected ARM SHA-3 in the hash layer
- no C/FFI escape hatches
- minimal dependencies unless they clearly improve interoperability or
  maintainability

That is why the bigint and Montgomery code depend on no third-party
arithmetic: they live in the sibling [rump](https://github.com/darrelllong/rump)
crate — extracted from this tree, same author, same pure-Rust and
scrub-on-drop policies — while RSA key persistence uses standard DER/PEM
structures where that buys real compatibility.

## Three-Level API

The public-key layer uses a common pattern, but it is not literally identical
across every scheme:

1. Arithmetic maps such as `encrypt_raw`, `encrypt_with_nonce`,
   `encrypt_point_with_nonce`, or `sign_digest_with_nonce`, which keep the underlying math
   explicit.
2. Typed wrappers such as `encrypt`, `decrypt`, `sign_message`, and
   `verify_message`, which work with the scheme's natural ciphertext or
   signature type.
3. Byte wrappers such as `encrypt_bytes`, `decrypt_bytes`,
   `verify_message_bytes`, standard compact wire encodings, and crate-defined
   key blobs.

Not every scheme exposes all three layers, and that is intentional:

- key-agreement schemes return shared-secret material, not ciphertexts
- signature schemes expose signing and verification rather than encryption
- hybrid schemes such as `ECIES` are naturally byte-oriented at the top layer

The consistency target for new APIs is:

- use `*_with_nonce` for deterministic or caller-supplied randomness entry points
- use `to_wire_bytes` / `from_wire_bytes` for compact standard encodings that
  omit curve or algorithm parameters
- use `to_key_blob` / `from_key_blob` for the crate-defined self-describing
  binary formats

Level 1 remains the right place for arithmetic tests and direct cross-checks.
Level 2 is the normal typed interface. Level 3 is the byte-oriented convenience
layer for schemes that naturally have one.

## Naming Conventions

Naming follows explicit intent throughout:

- Serialization distinguishes compact from self-describing formats:
  `to_key_blob` / `from_key_blob` for the crate-defined binary blob,
  `to_wire_bytes` / `from_wire_bytes` for compact standard encodings.
- Deterministic or caller-supplied randomness entry points use
  `sign_digest_with_nonce` rather than generic `sign_with_k`.
- Verification of precomputed digests uses `verify_digest_scalar`.
- DH agreement methods name the returned form explicitly:
  - finite-field DH: `agree_element`
  - short-Weierstrass ECDH: `agree_x_coordinate`
  - Edwards DH: `agree_compressed_point`

Public-key exports are grouped under `cryptography::vt`. The namespace carries
no runtime behavior; [timing guarantees](README.md#timing-and-secret-handling)
belong to individual operations, including the fixed-width exceptions.

## Public-Key Surface

### Integer and finite-field schemes

- `Rsa` — encryption and signatures
- `Dsa` — signatures (FIPS 186-4; FIPS 186-5 keeps DSA for verification only)
- `Cocks` — encryption (historical; 1973)
- `ElGamal` — encryption
- `Rabin` — encryption
- `Paillier` — additively homomorphic encryption
- `SchmidtSamoa` — encryption
- `Dh` — finite-field Diffie-Hellman key exchange

### Post-quantum schemes

- `MlKem` (`ML-KEM-512/768/1024`) — key encapsulation mechanism
- `MlDsa` (`ML-DSA-44/65/87`) — digital signatures
- `Uov` (`uov-Ip/Is/III/V`, classic, pkc and pkc+skc) — multivariate digital
  signatures
- `Hqc` (`HQC-1/3/5`) — code-based key encapsulation mechanism
- Details, usage notes, and PQ-specific benchmarks are documented in
  [POSTQUANTUM.md](POSTQUANTUM.md).

### Short-Weierstrass elliptic-curve schemes

- `Ecdh` — EC Diffie-Hellman key exchange (ANSI X9.63 / SEC 1)
- `Ecdsa` — EC Digital Signature Algorithm (FIPS 186-5)
- `EcElGamal` — EC-ElGamal encryption with additive homomorphism
- `Ecies` — Elliptic Curve Integrated Encryption Scheme (SEC 1 v2.0 §5.1)

### Twisted Edwards schemes

- `EdwardsDh` — Edwards-curve Diffie-Hellman key agreement
- `EdDsa` — generic Edwards-curve Schnorr/EdDSA-style signatures
- `Ed25519` — RFC 8032 Edwards-curve signatures
- `EdwardsElGamal` — Edwards-curve ElGamal encryption

### Montgomery-curve ECDH (RFC 7748)

- `X25519` — Curve25519 ECDH, constant-time Montgomery ladder
- `X448` — Curve448 ECDH, constant-time Montgomery ladder

Their fixed-width arithmetic is described in the [Curve25519 / Curve448 ECDH
section](#curve25519--curve448-ecdh-rfc-7748). Other operation-specific timing
guarantees and exceptions are listed in the [README](README.md#timing-and-secret-handling).

The Edwards arithmetic is generic over `TwistedEdwardsCurve`, but the only
built-in named Edwards domain currently shipped in-tree is `ed25519()`.

Points encode in the RFC 8032 `b`-bit form, `⌈(bits(p) + 1)/8⌉` octets with
the sign of `x` in the top bit of the last octet: 32 octets for Ed25519 and
57 for an Ed448-sized field (RFC 8032 §5.1.2, §5.2.2). Decoding refuses a
`y ≥ p` and any set bit between `bits(p)` and the sign bit, so every point has
one encoding.

Explicit Edwards parameters arriving in an EdDsa, Edwards-DH or
Edwards-ElGamal blob, PEM or XML document go through
`TwistedEdwardsCurve::from_explicit` before any expensive work: Ed25519's
parameters are accepted by comparison; any others must have `p` of at most
`MAX_EXPLICIT_FIELD_BITS` (1024) bits and `n` of at most `bits(p) + 1`, every
coefficient and coordinate reduced, `p` and `n` prime by the hardened test,
`a` a square and `d` a non-square (the completeness condition of the addition
law), `G` on the curve, a Hasse cofactor `h = ⌊(√p + 1)²/n⌋` that is even and
at most `MAX_EXPLICIT_COFACTOR` (8), no embedding degree below 100, and
`[n]G` neutral. EdDsa verification requires `R` to be canonical, on the curve
and non-neutral, and lets the equation `S·G = R + e·A` fix its order, since
`A` is validated into the prime-order subgroup on import.

### Wrapper layers

- `RsaOaep<H>` for `RSAES-OAEP`
- `RsaPss<H>` for `RSASSA-PSS`

Every implemented scheme has:

- explicit key construction from mathematical parameters
- built-in key generation
- key serialization
- byte-oriented encrypt/decrypt helpers where encryption is defined
- byte-oriented sign/verify helpers where signatures are defined

`RSA` has the richest standards surface because RFC 8017 defines both
encryption and signature encodings. `DSA` and `ECDSA` are the standard
signature constructions; they do not need extra padding profiles. The other
schemes expose crate-defined message and serialization wrappers, which is the
honest thing to do because there is no equally universal RFC/NIST padding story
for those primitive forms.

## Serialization

### RSA

`RSA` uses real modern standards:

- public keys:
  - PKCS #1
  - SubjectPublicKeyInfo (SPKI)
- private keys:
  - PKCS #1
  - PKCS #8
- containers:
  - DER
  - PEM

RSA also has an optional XML export/import path purely for orthogonality and
debugging convenience; the canonical interoperable formats remain PKCS / X.509.

### Non-RSA Schemes

Most non-RSA key types use the crate-defined integer-sequence framing for
`to_key_blob()` / `from_key_blob()`. `Ed25519` is the main exception: its
canonical fixed-width forms are exposed as `to_raw_bytes()` /
`from_raw_bytes()` (32-byte compressed public key or 32-byte seed), matching
RFC 8032.

`Dsa`, `Cocks`, `ElGamal`, `Rabin`, `Paillier`, `SchmidtSamoa`, `Dh`,
`Ecdsa`, `EcElGamal`, `Ecies`, `Ecdh`, `EdwardsDh`, `EdwardsElGamal`,
`EdDsa`, and `Ed25519` use crate-defined formats:

- binary: DER `SEQUENCE` of positive `INTEGER`s
- text:
  - scheme-specific PEM labels
  - a simple fixed-schema XML form

This deliberately copies the structural simplicity of the RSA key material
without pretending that those schemes have standard OIDs or a real PKCS/X.509
profile.

Every DER reader — the integer-sequence blobs and the RSA PKCS #1 / PKCS #8 /
SPKI containers alike — is one strict X.690 DER parser: definite lengths in
the fewest octets, `INTEGER`s in the fewest octets, non-negative, no trailing
bytes. BER-style encodings (a long-form length below 128, a redundant leading
`00` on an integer, an indefinite length) are rejected, so every key and
signature has exactly one accepted encoding.

Parsing also validates, under one policy for every scheme (stated in full in
the `public_key` module docs): a private key is validated completely —
hardened primality on every prime it carries, the scheme's algebraic
relations, derived values recomputed rather than trusted — while a public key
is validated structurally — ranges, parity, subgroup membership
(`y^q ≡ 1 (mod p)` for `DSA` and `DH`), and one fixed-base primality test per
public prime, so loading someone else's key never costs the 76-round hardened
test. `DhParams` and `DsaParams` are the exceptions in the public-looking
direction: a group the crate will generate a secret over is validated as
private material, and parameters that carry a FIPS 186-4 seed record are also
validated against it (Appendix A.1.1.3 and A.2.4).

The short-Weierstrass EC public key types (`EcdhPublicKey`, `EcdsaPublicKey`,
`EciesPublicKey`, `EcElGamalPublicKey`) encode the curve domain parameters
`(p, a, b, n, h, Gx, Gy)` alongside the public point `(Qx, Qy)`, so
deserialization can reconstruct the `CurveParams` without a separate OID lookup
or parameter database. The Edwards key types do the same job for
`TwistedEdwardsCurve`, carrying the Edwards parameters together with the
compressed public point.

## Scheme Notes

### Integer and finite-field schemes

#### RSA

Reference: PKCS #1 v2.2 (RFC 8017) for OAEP, PSS, and the conventional key
formats used by the interoperable RSA layer in this crate.

Core arithmetic:

```math
c = m^e \bmod n,\qquad m = c^d \bmod n
```

with:

```math
n = pq,\qquad d \equiv e^{-1} \pmod{\lambda(n)}
```

The default key-generation path deliberately chooses the standard sparse public
exponent:

```math
e = 65{,}537
```

That keeps the public operation cheap while preserving the conventional RSA
shape. The matching private exponent `d` is the full modular inverse modulo
`\lambda(n)`, so the raw private operation is much heavier than the raw public
operation.

The practical RSA layer is the most complete in the crate:

- standards-based OAEP encryption
- standards-based PSS signatures
- standard key serialization
- generated or imported keys

So RSA is the "real protocol" path in the integer family: the raw arithmetic is
still present, but the intended surface is padded OAEP/PSS rather than textbook
RSA on caller-supplied integers.

The serialization story is also distinct from the other public-key families.
RSA uses PKCS#1, PKCS#8, and SPKI-compatible encodings, so it interoperates
with external tooling instead of relying on the crate-defined integer-sequence
format used elsewhere.

One practical caveat matters for the benchmark tables: private operations use
CRT recombination ($d_P$, $d_Q$, $q_{\text{Inv}}$), which substantially reduces
`decrypt`/`sign` latency, but the public side remains much faster because
it uses the standard sparse $e = 65{,}537$.

#### ElGamal

Reference: Taher ElGamal, "A Public Key Cryptosystem and a Signature Scheme
Based on Discrete Logarithms" (1985); see `pubs/elgamal-1985.pdf`.

Core arithmetic:

```math
\gamma = g^k \bmod p,\qquad \delta = m \cdot y^k \bmod p,\qquad y = g^a \bmod p
```

The paper works with a large prime `p` and a primitive element of
$\mathbb{Z}_p^*$, and `ElGamal::from_secret_exponent` requires exactly that.
Recognizing a primitive root needs the factorization of $p - 1$, so `p` must
be a safe prime $p = 2q + 1$ (both hardened probable primes, at most 16 384
bits); then `g` is primitive exactly when $1 < g < p - 1$ and $g^q \ne 1$.
The secret must satisfy $1 \le a \le p - 2$ and $a \ne q$, since $a = q$
gives $y = p - 1$; and the one nonce $k = q$, which gives $\gamma = p - 1$
and $y^k = \pm 1$, is refused, because both would make $\delta = \pm m$.
Every parser of a key with bound $p - 1$ applies the same checks. Generated
keys work in a prime-order subgroup instead, with $p = kq + 1$ for a large
cofactor `k` (a safe prime $p = 2q + 1$ would be far slower to find).
`ElGamal::generate(rng, size, hash)` takes that group from FIPS 186-4
Appendix A — `p` and `q` by A.1.1.2 at one of the four §4.2 `(L, N)` pairs,
`g` by A.2.3 — and `ElGamal::generate_toy(rng, bits)` makes groups below 1024
bits for tests, following no standard. No NIST standard specifies ElGamal
encryption itself, and the key formats have no place for the FIPS 186-4 seed
record, so a key's group cannot be revalidated from the key.

The public key stores the real ephemeral bound used for encryption, so the
random ephemeral exponent is sampled from the right range instead of from the
full `p - 1` interval. Generated keys use the subgroup order `q` for that
bound; keys over a safe prime with a primitive `g` use `p - 1`.

The API follows the same layered pattern as the EC and Edwards ElGamal wrappers:

- an explicit-nonce entry point for deterministic fixtures
- a randomized ciphertext layer over the raw group element
- byte helpers that frame the bigint ciphertext pair into the crate-defined
  binary format

So the finite-field ElGamal path is still useful for reproducible KATs and
in-repo byte-oriented tests even though its wire format is crate-specific.

This is still multiplicative ElGamal, not one of the additive homomorphic
variants. The native plaintext group law is multiplication modulo `p`; the byte
helpers are only a serialization layer over that arithmetic.

It is raw ElGamal and not a message-encryption scheme: it is malleable
($(\gamma, c\delta)$ decrypts to $cm$), and every ciphertext publishes a class
of the message. Under a subgroup key $\delta^q = m^q$ gives the message's coset
of the order-$q$ subgroup; under a safe-prime key the public quadratic
characters give $\chi(m) = \chi(\delta)$ when $\chi(y) = 1$ and
$\chi(m) = \chi(\delta)\chi(\gamma)$ otherwise. Protecting messages needs a
specified KEM, KDF and AEAD composition, which the crate does not provide; the
test `raw_ciphertexts_publish_the_message_class` pins both identities.

#### DSA

Reference: FIPS 186-4, Digital Signature Standard (`pubs/fips186-4.pdf`).
FIPS 186-5 (`pubs/fips186-5.pdf`) no longer approves DSA for generating
signatures, allows it only for verifying signatures made earlier, and no longer
contains its specification.

Core arithmetic:

```math
r = (g^k \bmod p) \bmod q,\qquad
s = k^{-1}(z + xr) \bmod q
```

with verification:

```math
w = s^{-1} \bmod q,\qquad
u_1 = zw \bmod q,\qquad
u_2 = rw \bmod q
```

and acceptance when:

```math
\bigl(g^{u_1} y^{u_2} \bmod p\bigr) \bmod q = r
```

Domain parameters are generated apart from key pairs, as FIPS 186-4 §4.3
describes. `Dsa::generate_params(rng, size, hash)` runs Appendix A.1.1.2 for
`p` and `q` at one of the §4.2 pairs — `(1024, 160)`, `(2048, 224)`,
`(2048, 256)`, `(3072, 256)` — with a SHA-2 hash at least `N` bits long, and
A.2.3 for `g` with index 1. Its Miller-Rabin rounds are Table C.1's (bases from
the caller's RNG), followed by a Lucas test. The resulting `DsaParams` keeps
the seed record (`FfcSeed`: hash, `domain_parameter_seed`, `counter`, `index`)
and serializes it, and `DsaParams::with_seed` validates third-party parameters
by A.1.1.3 and A.2.4. Validation has no RNG to draw bases from, so its
primality test is the crate's hardened one (64 SHAKE256-derived bases after
twelve fixed ones) rather than C.3.1's random bases. Both routines are checked
against NIST's CAVP `PQGGen.rsp` and `PQGVer.rsp` vectors
(`tests/vectors/fips186_4_ffc_domain_parameters.txt`).
`Dsa::generate(&params, rng)` then draws `x` uniformly from `[1, q)`, the
distribution of Appendix B.1.2. `Dsa::generate_toy_params(rng, bits)` makes
groups below 1024 bits for tests and follows no standard.

`sign_digest_with_rng` samples the per-message nonce uniformly from `[1, q)`,
the distribution of Appendix B.2.2, drawing again when `r = 0` or `s = 0` as
§4.6 directs and giving up with `None` after `MAX_NONCE_DRAWS = 64` such
draws in a row (about `(2/q)^64` for a working source; a source stuck on the
one `k` that zeroes `s` fails every draw, and a stalled source is reported by
`rump`'s own 256-rejection panic before the bound matters); `sign_digest`
derives `k` by RFC 6979, which FIPS 186-4 does not list among its approved
methods, and stops at the same bound. Every DSA, DH and ElGamal group must
have `q ≥ 2^15`, `p ≤ 16 384` bits and `q ≤ 512` bits, checked before any
primality test. Signing leaks the bit length of `k` through the variable-time
exponentiation; DH and ElGamal exponentiate a peer-chosen base with the static
secret. ElGamal decryption refuses `γ` or `δ` outside `[1, p)` and, when the
key carries `q`, a `γ` outside the order-`q` subgroup; the encryptor refuses
`m = 0`. The digest
representative is the leftmost $\min(N, \mathrm{outlen})$ bits of the hash,
with $N = \mathrm{bits}(q)$ (§4.6).

The public API is intentionally parallel to `ECDSA`:

- digest-level signing and verification for callers who already own the hash
- message-level helpers parameterized by a `Digest`
- an explicit-nonce signing entry point for deterministic tests and fixtures

The important distinction from `EdDsa` and `Ed25519` is that `DSA` signs a
digest representative `z`; it does not hash internally unless the caller uses
the message-level wrapper.

Like `ElGamal` and `Dh`, generated `DSA` keys carry the full subgroup domain
parameters `(p, q, g)` in the key object and in the crate-defined key blob.
That keeps key import self-contained instead of depending on an external
parameter registry. The key blobs do not carry the seed record; `DsaParams`
does, in an eight-field form beside the original three-field one.

#### Cocks

Reference: the historical Clifford Cocks construction; the implementation here
keeps the original arithmetic rather than wrapping it in a modern standards
profile.

Core arithmetic:

```math
c = m^n \bmod n,\qquad n = pq,\qquad \pi \equiv p^{-1} \pmod{q - 1}
```

with the private recovery map:

```math
m = c^\pi \bmod q
```

Cocks is historically important: Clifford Cocks described it in a CESG
memorandum in November 1973, declassified by GCHQ in December 1997; RSA was
published independently in 1977. The scheme is unusual because the public
exponent is the modulus itself. The crate keeps that arithmetic intact and
adds the byte-level serialization layer on top instead of inventing a
modernized padding story that the literature does not standardize. The map is
deterministic (equal messages give equal ciphertexts) and carries no
OAEP-like layer, so it is not IND-CPA; and its private exponentiation runs in
variable time on the secret exponent, as the module documentation states.

The private exponent is:

```math
\pi \equiv p^{-1} \pmod{q - 1}
```

and the key observation is what happens modulo $q$: $c^\pi \equiv m^{pq\pi}
\pmod q$, and since $p\pi \equiv 1 \pmod{q-1}$, $pq\pi \equiv q \equiv 1
\pmod{q-1}$, so Fermat gives $m^{pq\pi} \equiv m \pmod q$.

From an API perspective, `Cocks` stays intentionally narrow:

- raw arithmetic on the integer plaintext representative
- byte helpers for the crate-defined framed encoding
- no attempt at standards-style padding or interoperable key containers

That restraint is deliberate. This is an educational historical primitive in
the repo, not a recommendation for modern deployment.

#### Rabin

Reference: the classic Rabin trapdoor permutation; the implementation keeps the
core squaring trapdoor visible and adds only the minimal disambiguation layer
needed for practical decryption.

Core arithmetic:

```math
c = m^2 \bmod n,\qquad n = pq
```

Decryption computes square roots modulo `p` and `q`, then recombines them with
the Chinese remainder theorem to recover the four square roots modulo `n`.
Because plain Rabin is ambiguous, the implementation uses a tagged-message
variant: a fixed 128-bit tag occupies the low bits of the encoded plaintext
(`m·2^128 + tag`, then shifted into the upper half of the residues) and
selects the intended root at decrypt time. The scheme is deterministic and
not IND-CPA, and the tag is the only thing between a decryption oracle and
the factorization: a chosen ciphertext whose root is accepted with the wrong
sign yields a factor of `n` through a gcd, which the tag makes a `2^-126`
event per query.

The implementation requires Blum primes:

```math
p \equiv q \equiv 3 \pmod 4
```

That condition makes square-root extraction cheap, because a square root of
`c` modulo `p` can be written directly as:

```math
c^{(p + 1)/4} \bmod p
```

and likewise modulo `q`, avoiding a heavier general-purpose square-root
algorithm during decryption.

Rabin is historically important because it is one of the earliest public-key
trapdoor constructions with a tight reduction story: in the plain setting,
inverting the squaring map modulo $n = pq$ is essentially equivalent to
factoring $n$. The fixed 128-bit disambiguation tag used here is what lets
the code identify the intended root among the four CRT roots and turn the raw
squaring trapdoor into a deterministic decryptor; decryption reports the first
matching root in the order `x, −x, y, −y`.

The API follows that same philosophy:

- raw encryption over the integer representative
- byte wrappers that carry the tagged plaintext encoding
- key generation that enforces the Blum-prime precondition directly

So the practical wrapper is small, but it is enough to make the square-root
ambiguity explicit and auditable rather than leaving that selection logic to
callers.

#### Paillier

Reference: Pascal Paillier, "Public-Key Cryptosystems Based on Composite
Degree Residuosity Classes" (1999); see `pubs/paillier-1999.pdf`.

Core arithmetic:

```math
c = \zeta^m r^n \bmod n^2
```

with decryption:

```math
m = L(c^\lambda \bmod n^2)\,\mu \bmod n,\qquad L(u) = \frac{u - 1}{n}
```

`Paillier` exposes both encryption/decryption and the natural homomorphic
operations:

- ciphertext rerandomization
- ciphertext multiplication modulo $n^2$, corresponding to plaintext addition

That homomorphic surface is a real part of the scheme, not an extra trick, so
it is intentionally part of the usable API.

If `c_1` encrypts `m_1` and `c_2` encrypts `m_2`, then:

```math
c_1 c_2 \bmod n^2
```

decrypts to:

```math
m_1 + m_2 \pmod n
```

The wrapper keeps that property visible through
`PaillierPublicKey::add_ciphertexts(...)`, and `rerandomize(...)` preserves the
same plaintext while refreshing the random factor so identical messages do not
stay linkable across ciphertext refreshes.

That is the intended way to read the API surface:

- the raw ciphertext type is still just the integer modulo $n^2$
- the byte helpers serialize that integer into a crate-defined framing
- the homomorphic operations are first-class because they are part of the
  reason to choose the scheme at all

Among the integer schemes, this is the clearest "use it for its special
algebra" path rather than for generic public-key encryption.

#### Schmidt-Samoa

Reference: Katja Schmidt-Samoa (2005); see `pubs/schmidt-samoa.pdf` and the
matching BibTeX entry in the repository references.

Core arithmetic:

```math
c = m^n \bmod n,\qquad n = p^2 q,\qquad \gamma = pq
```

with the private exponent chosen so that:

```math
d \equiv n^{-1} \pmod{\mathrm{lcm}(p - 1, q - 1)}
```

and decryption:

```math
m = c^d \bmod \gamma
```

The unusual choice $n = p^2 q$ is the point of the construction: it gives the
scheme enough structure to choose
$d \equiv n^{-1} \pmod{\mathrm{lcm}(p-1, q-1)}$ and recover the plaintext
modulo $\gamma = pq$, rather than modulo the full public
modulus.

Like Cocks, Schmidt-Samoa uses the modulus itself as the public exponent. It
is mathematically neat and implemented faithfully here, but it does not have
the same standards ecosystem or deployment relevance as RSA. Like Cocks it is
a deterministic map with no padding layer (not IND-CPA), and its private
exponentiation runs in variable time on the secret exponent.

The wrapper therefore stays minimal:

- raw arithmetic for the underlying construction
- byte helpers for crate-local usability
- no attempt to present it as a standards-grade interoperable scheme

This keeps the scheme available for study and comparison without pretending it
belongs in the same operational category as the RSA layer.

#### Diffie-Hellman

Reference: NIST SP 800-56A Rev. 3 (`pubs/sp800-56a-r3.pdf`) — the FFC DH
primitive (§5.7.1.1), FFC full public-key validation (§5.6.2.3.1), and FIPS
186-type domain parameters (§5.5.1.1). The key-agreement schemes of its §6
(key derivation, key confirmation) are not implemented.

Core arithmetic:

```math
y = g^x \bmod p
```

with shared secret:

```math
s = y_{\mathrm{peer}}^x \bmod p
```

`DH` works in a prime-order subgroup, as `DSA` and `ElGamal` do, with an
explicit subgroup order `q`. The public key stores `(p, q, g, y)` so the receiver can validate that the peer's
contribution actually lies in the correct subgroup before computing the shared
secret. The validation check is:

```math
1 < y < p \qquad \text{and} \qquad y^q \equiv 1 \pmod{p}
```

For odd `q` that is SP 800-56A §5.6.2.3.1, whose bound $y \le p - 2$ follows
because $p - 1$ has order 2.

`DhPrivateKey::agree_element` returns `None` when the peer key belongs to a
different group or fails the subgroup check, and when the result is
$z \le 1$ or $z = p - 1$ (§5.7.1.1 step 2); the public-key parsers apply the
same membership check, so a blob whose `y` lies outside the subgroup never
becomes a `DhPublicKey`. The raw shared secret is returned as a
`BigUint`; callers are expected to apply their own KDF before using it as
keying material. SP 800-56A's shared secret `Z` is that integer encoded at the
byte length of `p` (its Appendix C.1), which `to_be_bytes` is not: it drops
leading zero bytes.

That return shape is intentionally lower-level than the EC variants. `DH`
returns the shared group element itself, not a byte-oriented KDF input chosen
by the library. The crate leaves that derivation step to the caller rather than
quietly committing to a KDF policy here.

Like `DSA`, the key blobs carry `(p, q, g)` explicitly. That makes `DhParams`
and the generated keys self-contained and avoids any hidden dependency on an
external parameter database. `DhParams` has no public fields: it is built by
`Dh::generate_params`, `Dh::generate_toy_params`, `DhParams::new(p, q, g)`,
`DhParams::with_seed(p, q, g, seed)`, or the parsers, and each validates,
because these are the groups the crate generates fresh secrets over (a
composite `p` that survives fixed Miller-Rabin bases would split `Z_p^*` into
components where a discrete logarithm is cheap). `DhPublicKey::params()`
therefore returns `Option<DhParams>`, re-validating a peer's group under that
rule before it can be reused for key generation.

`Dh::generate_params(rng, size, hash)` generates FIPS 186-type parameters the
way SP 800-56A §5.5.1.1 requires — FIPS 186-4 A.1.1.2 and A.2.3, with index 2,
keeping the seed record — and only at that section's parameter-size sets FB
`(2048, 224)` and FC `(2048, 256)`; it refuses the other two FIPS 186-4 pairs.
The same section says FIPS 186-type parameters should be used only for backward
compatibility and requires an approved safe-prime group (its Appendix D) above
112 bits of security; those groups are not implemented.
`DhParams::with_seed` validates third-party parameters by FIPS 186-4 A.1.1.3
and A.2.4, and `Dh::generate_toy_params(rng, bits)` makes groups below 1024
bits for tests, following no standard.

### Short-Weierstrass elliptic-curve schemes

#### ECDH

References: [SEC 1 v2.0](pubs/sec1-v2-elliptic-curve-cryptography.pdf),
[SEC 2 v2.0](pubs/sec2-v2-recommended-elliptic-curve-domain-parameters.pdf),
and [NIST SP 800-56A Rev. 3](pubs/sp800-56a-r3.pdf).

Shared secret:

```math
S = d \cdot Q_{\mathrm{peer}}, \qquad \text{secret} = S_x
```

`ECDH` follows SEC 1 v2.0: the shared secret is the x-coordinate of the point
product, zero-padded to the curve's coordinate length.
`EcdhPrivateKey::agree` returns `None` when the product is the point at
infinity.

`EcdhPublicKey` and `EcdhPrivateKey` carry the full `CurveParams` so both sides
can use any of the named curves (`p256`, `p384`, `p521`, `secp256k1`, etc.)
without a separate curve-identifier negotiation layer.

On the representation side, the short-Weierstrass public key types now expose
both of the forms the Edwards writeup already calls out:

- compact SEC 1 point encodings via `to_wire_bytes` / `from_wire_bytes`
- the crate-defined self-describing key blob that carries the full curve
  parameters

That split is deliberate. The compact form is what a peer would normally place
on the wire when the curve is already known; the self-describing blob is what
the repo uses when it wants a standalone serialized key without an external OID
or curve registry.

Because the blob and the XML form carry the curve itself, their decoders (in
ECDSA, ECDH, ECIES and EC-ElGamal alike) build it through
`CurveParams::from_explicit`, which accepts the parameters on one of the two
grounds SEC 1 v2.0 §3.1.1.2 and §3.1.2.2 give a party that did not generate
them: they equal a named curve of this crate, or they pass the validation
primitive of §3.1.1.2.1 (prime fields) or §3.1.2.2.1 (binary fields) in full,
available on its own as `CurveParams::validate_domain_parameters`. The
primitive fixes the field sizes it admits, $\lceil \log_2 p \rceil \in \{192,
224, 256, 384, 521\}$ and $m \in \{163, 233, 239, 283, 409, 571\}$ under a
Table 1 reduction polynomial, and then requires $p$ and $n$ prime, reduced
coefficients and base point, a non-singular curve with $G$ on it, the
cofactor $h = \lfloor (\sqrt{q} + 1)^2 / n \rfloor$ with $h \le 2^{t/8}$,
$n G = \mathcal{O}$, and neither an anomalous curve nor an embedding degree
below 100 (over $\mathbb{F}_{2^m}$ the primitive bounds $\mathrm{ord}_n(2) \ge 100m$,
which implies it). A sound curve no name
covers, P-256 with $-G$ as base point say, decodes; a 160-bit curve does not,
whatever its merits, because the primitive has no security level for it.
`CurveParams::new` and `new_binary` remain the constructors for parameters the
caller vouches for.

As with `DH`, `EcdhPrivateKey::agree` returns raw shared-secret material, not a
KDF output. The returned bytes are the padded x-coordinate and should be fed
through a KDF before use as a symmetric key.

#### ECIES

Reference: SEC 1 v2.0, "SEC 1: Elliptic Curve Cryptography", §5.1
(`pubs/sec1-v2-elliptic-curve-cryptography.pdf`), with its components in §2.3
(octet conversions), §3.3 (Diffie–Hellman primitives), §3.6.1
(ANSI-X9.63-KDF), §3.7 (MAC schemes) and §3.8 (symmetric encryption schemes).
Known answers: GEC 2 v0.3 §3 (`pubs/gec2-v0.3-test-vectors-for-sec1.pdf`), and
NIST CAVP's ANS X9.63 KDF and ECC CDH primitive vectors (`tests/vectors/`).

`ECIES` encrypts arbitrary byte strings to a static EC public key. Ephemeral
Diffie–Hellman yields a shared field element, a KDF expands it into an
encryption key and a MAC key, and the message is encrypted and then tagged.
Encryption costs two scalar multiplications (`k·G` and `k·Q`); decryption costs
one, plus `n·R` under the standard primitive.

SEC 1 makes ECIES a family. The recipient chooses five options, and
`EciesSetup` carries them explicitly:

| SEC 1 §5.1.1 | Type | Options |
|---|---|---|
| KDF (§3.6) | `EciesKdf` | ANSI-X9.63-KDF with SHA-1, SHA-224, SHA-256, SHA-384 or SHA-512 |
| MAC (§3.7) | `EciesMac` | HMAC-SHA-1-160/80, HMAC-SHA-224-112/224, HMAC-SHA-256-128/256, HMAC-SHA-384-192/384, HMAC-SHA-512-256/512, CMAC-AES-128/192/256 |
| ENC (§3.8) | `EciesEncryption` | XOR (SEC 1 v2.0 key layout, or v1.0 backwards compatibility), 3-key TDES-CBC, AES-128/192/256-CBC, AES-128/192/256-CTR |
| primitive (§3.3) | `EciesDhPrimitive` | standard, cofactor |
| point compression (§2.3.3) | `EciesPointFormat` | uncompressed, compressed |

`EciesSetup::RECOMMENDED` is ANSI-X9.63-KDF with SHA-256, AES-128-CTR,
HMAC-SHA-256-256, cofactor Diffie–Hellman and uncompressed points, aimed at
the 128-bit level of P-256.

**Encryption (§5.1.3):**

1. Generate an ephemeral key pair $(k, R)$ with $R = k \cdot G$, and encode $R$
   (§2.3.3).
2. Compute $z = x(k \cdot Q)$, or $z = x(h \cdot k \cdot Q)$ under the cofactor
   primitive; the point at infinity is "invalid". Encode $z$ as the octet
   string $Z$ (§2.3.5).
3. Derive $\mathit{enckeylen} + \mathit{mackeylen}$ octets of keying data:

```math
K = \mathrm{Hash}(Z \mathbin\| \mathtt{00000001} \mathbin\| \mathit{SharedInfo}_1)
    \mathbin\| \mathrm{Hash}(Z \mathbin\| \mathtt{00000002} \mathbin\| \mathit{SharedInfo}_1)
    \mathbin\| \cdots
```

4. Split $K$: $EK$ is the leftmost $\mathit{enckeylen}$ octets and $MK$ the
   rightmost $\mathit{mackeylen}$, except that XOR outside backwards
   compatibility mode takes $MK$ from the left.
5. Encrypt $EM = \mathrm{ENC}_{EK}(M)$. The CBC IV and the CTR initial counter
   block are zero and are not transmitted.
6. Tag $D = \mathrm{MAC}_{MK}(EM \mathbin\| \mathit{SharedInfo}_2)$.

**Ciphertext:**

```text
R   04 || X || Y   (1 + 2·coord_len octets)  or  02/03 || X   (1 + coord_len octets)
EM  as long as the message
D   maclen octets: x/8 for HMAC-Hash-x, 16 for CMAC-AES-x
```

**Decryption (§5.1.4):** parse `R` by its leading octet (either encoding is
accepted), decode it, require full validation (including `n·R = O`) under the
standard primitive or partial validation under the cofactor primitive,
recompute $Z$, $K$, $EK$ and $MK$, check $D$ in constant time, and only then
decrypt. Every failure returns `None`.

Three consequences come from the standard, not from this crate:

- `R` is not authenticated. `−R`, the other encoding of `R`, and under the
  cofactor primitive `R` plus a point whose order divides `h` all decrypt to
  the same plaintext; Appendix B.4.1 calls this benign malleability. Put `R`
  into SharedInfo₁ if ciphertexts must be unique.
- The MAC covers `EM ‖ SharedInfo₂` with no separator, so SharedInfo₂ needs a
  suffix-free format (§5.1.1 step 8). Without one, moving octets between the
  end of `EM` and SharedInfo₂ keeps the tag valid and truncates the plaintext.
- The CBC schemes take whole blocks only: SEC 1 defines no padding, and SP
  800-38A Appendix A (`pubs/sp800-38a.pdf`) leaves padding outside its scope.

This makes `ECIES` the practical "encrypt arbitrary bytes to an EC key" path
in the short-Weierstrass family. Unlike `EC-ElGamal`, it does not try to expose
the group law of the plaintext space; it uses the EC operation only for key
establishment, then hands the data path to the symmetric scheme and MAC the
setup names.

The key objects follow the same representation pattern as `ECDH` and `ECDSA`:
they can be serialized either as compact SEC 1 points when the curve is known
out-of-band or as the crate-defined self-describing blob when the curve
parameters need to travel with the key.

#### EC-ElGamal

Reference: the ElGamal paper for the discrete-logarithm construction
([local copy](pubs/elgamal-1985.pdf));
[SEC 1 v2.0](pubs/sec1-v2-elliptic-curve-cryptography.pdf) and
[SEC 2 v2.0](pubs/sec2-v2-recommended-elliptic-curve-domain-parameters.pdf)
for the elliptic-curve group and point encodings.

EC-ElGamal has three distinct plaintext layers stacked on the same key pair.

**Point layer** — encrypt an arbitrary curve point `M`:

```math
(C_1, C_2) = (k \cdot G,\; M + k \cdot Q)
```

Decryption recovers `M` via:

```math
M = C_2 - d \cdot C_1
```

**Byte layer** — encrypt arbitrary bytes via Koblitz embedding: the message
bytes are padded and placed into an x-coordinate candidate; `decode_point` is
called with the `0x02` compressed prefix until a valid curve point is found.
The last byte of the padded x-coordinate is an iteration counter
$j \in [0, 255]$; the first byte of the decoded x-coordinate is stripped
during recovery, leaving the original message bytes. The square root is
`rump`'s general Tonelli–Shanks, so every prime field (P-224 included) and, by
the half-trace, every binary field decompresses; on the cofactor curves the
index is retried until the point lies in the subgroup of order `n`, so every
ciphertext decrypts.

The message capacity per ciphertext is `⌊(bits − 1)/8⌋ − 1` bytes, `bits`
being `⌈log2 p⌉` on a prime field and `m` on `F_2^m` (30 bytes on P-256, 19
on B-163), so that `message ‖ j` is always a field element.

**Integer layer** — additively homomorphic encryption of a small integer `m`:

```math
\text{encrypt\_int}(m) = \text{encrypt\_point}(m \cdot G)
```

Homomorphic addition of two ciphertexts:

```math
(C_1 + C_1',\; C_2 + C_2') \;\xrightarrow{\text{decrypt}}\; (m_1 + m_2) \cdot G
```

The integer $m$ is recovered from $m \cdot G$ via baby-step giant-step
(BSGS) with $O\left(\sqrt{m_{\max}}\right)$ precomputation.

So `EC-ElGamal` is intentionally the arithmetic-rich counterpart to `ECIES`:

- point encryption for direct group-element work
- byte encryption for bounded arbitrary payloads via Koblitz embedding
- additive homomorphism on the integer layer

The practical constraint is capacity. Because the byte layer embeds the payload
into an x-coordinate candidate, each ciphertext can carry only `⌊(bits − 1)/8⌋ − 1`
bytes. That is why `ECIES` exists alongside it: `ECIES` is the general-purpose
byte-encryption path, while `EC-ElGamal` is the path that preserves the group
structure when that algebra matters.

As with the other short-Weierstrass public key types, the public key can be
serialized either as a compact SEC 1 point or as the crate-defined blob that
embeds the full curve parameters.

#### ECDSA

References: [FIPS 186-5](pubs/fips186-5.pdf),
[SEC 1 v2.0](pubs/sec1-v2-elliptic-curve-cryptography.pdf) and
[SEC 2 v2.0](pubs/sec2-v2-recommended-elliptic-curve-domain-parameters.pdf).

Core arithmetic (FIPS 186-5):

```math
r = (k \cdot G)_x \bmod n,\qquad
s = k^{-1}(z + rd) \bmod n
```

with verification:

```math
w = s^{-1} \bmod n,\qquad
u_1 = zw \bmod n,\qquad
u_2 = rw \bmod n
```

and acceptance when:

```math
(u_1 \cdot G + u_2 \cdot Q)_x \bmod n = r
```

The per-message nonce `k` is derived deterministically (RFC 6979) or drawn
from the crate's `Csprng`. The digest representative `z` is the leftmost
`bits(n)` bits of the hash output, matching the FIPS 186-5 truncation rule for
hash functions wider than the group order.

Verification is exactly the FIPS 186-5 / SEC 1 predicate: any `1 ≤ s < n` is
accepted. The signer emits `s = k⁻¹(z + r·d) mod n` exactly as FIPS 186-5
§6.4.1 computes it, so deterministic signatures reproduce the RFC 6979 vectors
digit for digit. Because `(r, n − s)` verifies whenever `(r, s)` does,
protocols that forbid malleable signatures fix the representative with
`EcdsaSignature::to_low_s(curve)` (`s ≤ n/2`); that is a protocol rule, not a
verification requirement — a verifier that rejected high-`s` would refuse
about half of the conforming signatures other implementations produce. Empty
digests are refused by sign and verify. `EcdsaSignature::to_der` / `from_der`
are the X9.62 / RFC 3279 §2.2.3
`ECDSA-Sig-Value` (`SEQUENCE { r INTEGER, s INTEGER }`), and the test suite
cross-checks both directions against the installed OpenSSL when one is
present.

The key types (`EcdsaPublicKey`, `EcdsaPrivateKey`) carry the full `CurveParams`
and work with any named curve.

The API mirrors the `DSA` surface closely:

- digest-level signing and verification
- message-level helpers parameterized by a `Digest`
- an explicit-nonce signing path for deterministic tests and vectors

So the short-Weierstrass and finite-field signature families line up on the
same caller model even though their underlying groups differ.

Like the other short-Weierstrass key types, `EcdsaPublicKey` supports both
compact SEC 1 point encodings and the self-describing crate-defined key blob.
That matches the Edwards writeup's clearer separation between "wire point" and
"standalone serialized key" forms.

The important practical caveat is the same one called out for the Edwards side:
the arithmetic is generic and variable-time. The implementation is correct and
well tested, but it is not a hardened constant-time signing engine.

### Twisted Edwards schemes

#### Edwards DH

Reference: NIST SP 800-56A Rev. 3 for the DH model (external standard) with
Edwards-group arithmetic and compressed-point conventions matching FIPS 186-5
(`pubs/fips186-5.pdf`).

`EdwardsDh` provides the same core operation on a twisted Edwards curve:

```math
S = d \cdot Q_{\mathrm{peer}}
```

The difference is the wire representation. `EdwardsDhPrivateKey::agree`
returns the compressed Edwards encoding of the shared point, so the output is a
canonical 32-byte value on the built-in Ed25519 curve instead of a bare
x-coordinate. That matches the way the Edwards side of the crate already treats
points as compressed byte strings.

The implementation is generic over `TwistedEdwardsCurve`, but the in-tree named
fixture and benchmark path today is the built-in `ed25519()` domain.

#### Edwards ElGamal

Reference: [ElGamal 1985](pubs/elgamal-1985.pdf) for the encryption law.
The crate applies it to its twisted-Edwards group; the built-in Ed25519
domain and compressed points follow [RFC 8032](pubs/rfc8032-eddsa.pdf).
This is a crate-defined encryption format, not RFC 8032 encryption.

`EdwardsElGamal` mirrors the same ElGamal construction on a twisted Edwards
group:

```math
(C_1, C_2) = (k \cdot B,\; M + k \cdot Q)
```

with decryption:

```math
M = C_2 - d \cdot C_1
```

As with the short-Weierstrass variant, the module exposes:

- point encryption
- integer encryption via `m \cdot B`
- homomorphic ciphertext addition

The main distinction is representation: the Edwards wrapper uses compressed
Edwards point encodings throughout, which makes ciphertext serialization more
compact and keeps it aligned with the `Ed25519` / `EdDsa` side of the crate.

As with `EdwardsDh`, the machinery accepts any caller-supplied
`TwistedEdwardsCurve`, but the in-tree deterministic fixtures and benchmarks
currently target the built-in `ed25519()` domain.

#### Ed25519

References: [RFC 8032](pubs/rfc8032-eddsa.pdf), sections 5.1 and 7.1,
and [FIPS 186-5](pubs/fips186-5.pdf) for EdDSA.

`Ed25519` is the fixed-curve RFC 8032 signature construction built on the
Edwards arithmetic in this crate. Unlike the generic `EdDsa` layer, it follows
the standard seed-hash-and-clamp flow exactly:

```math
h = \mathrm{SHA\text{-}512}(\text{seed})
```

Clamp the lower 32 bytes of `h` to derive the secret scalar `a`, and use the
upper 32 bytes as the deterministic nonce prefix. Signing then computes:

```math
r = H(\text{prefix} \parallel M) \bmod n
```

```math
R = r \cdot B,\qquad
k = H(\mathrm{enc}(R) \parallel \mathrm{enc}(A) \parallel M) \bmod n
```

```math
S = r + ka \bmod n
```

The standard 64-byte signature is:

```math
\sigma = \mathrm{enc}(R) \parallel \mathrm{enc}_{\mathrm{LE}}(S)
```

Verification checks:

```math
S \cdot B = R + kA
```

The API exposes the real RFC shapes directly:

- private key: 32-byte seed
- public key: 32-byte compressed point
- signature: 64-byte `R || S`

So this is the standards-conformant Edwards path, while `EdDsa` remains the
more explicit curve-generic signature layer for callers who want direct scalar
control.

Key generation and signing use fixed-width comb and scalar arithmetic.
Verification uses the separate variable-time Edwards path.

The test coverage for this module includes the full RFC 8032 section 7.1
Ed25519 vector set, along with strict parsing and rejection checks for malformed
public keys and signatures.

### Curve25519 / Curve448 ECDH (RFC 7748)

Reference: RFC 7748, "Elliptic Curves for Security", §5 (X25519, X448) and
§5.2 (test vectors).

`X25519` and `X448` are the Montgomery-form ECDH primitives:

```math
\text{X25519}: \quad y^2 = x^3 + 486662\,x^2 + x \quad \text{over } \mathrm{GF}(2^{255} - 19)
```

```math
\text{X448}: \quad y^2 = x^3 + 156326\,x^2 + x \quad \text{over } \mathrm{GF}(2^{448} - 2^{224} - 1)
```

The crate ships these as a constant-time exception within `cryptography::vt`.
X25519 and X448 use dedicated fixed-radix limb representations:

- X25519: 5 limbs of radix $2^{51}$, two-pass carry reduction with the
  `2^{255} \equiv 19 \pmod p` wrap-around factor.
- X448: 8 limbs of radix $2^{56}$, two-pass carry reduction with the
  `2^{448} \equiv 2^{224} + 1 \pmod p` wrap-around factor.

In both cases the Montgomery ladder uses mask-driven `cswap` so the access
pattern depends on the loop index, not on the secret scalar bit. Field
multiply, square, conditional subtract, and final canonicalisation are
written without data-dependent branches or table lookups.

Scalar clamping follows RFC 7748 §5 exactly:

- X25519: `k[0] &= 248; k[31] &= 127; k[31] |= 64`
- X448: `k[0] &= 252; k[55] |= 128`

The encoded `u`-coordinate inputs likewise follow the spec:

- X25519: high bit of `u[31]` is masked off before decoding
- X448: full 448-bit `u`-coordinate, no masking

Public keys are stored in canonical form: an imported `u` at or above `p` is
reduced on import, so `to_raw_bytes` and the SPKI encoding emit the reduced
coordinate and equality compares coordinates, not octet strings.

The shared-secret API (`agree`) returns `Option<[u8; N]>` and rejects the
all-zero output, as RFC 7748 §6 recommends for low-order point detection.
The raw `scalar_mult` function exposes the unconditional RFC 7748 mapping
(useful for KAT validation and protocol layers that prefer to do their own
low-order check).

Example (X25519):

```rust
use cryptography::CtrDrbgAes256;
use cryptography::vt::X25519;

let mut rng = CtrDrbgAes256::new(&[0x33u8; 48]);
let (pub_a, priv_a) = X25519::generate(&mut rng);
let (pub_b, priv_b) = X25519::generate(&mut rng);
let shared_a = priv_a.agree(&pub_b).expect("non-low-order");
let shared_b = priv_b.agree(&pub_a).expect("non-low-order");
assert_eq!(shared_a, shared_b);
```

Test coverage in `cargo test`:

- RFC 7748 §5.2 single-step vectors for X25519 and X448
- iterated tests at 1 and 1000 iterations (run by default)
- iterated tests at 1 000 000 iterations (gated `#[ignore]`; run with
  `cargo test --release -- --ignored rfc7748_section5_2_iter_1m`)
- ECDH symmetry round-trip (`A * (B * G) == B * (A * G)`)
- low-order rejection by `agree`
- field-arithmetic sanity (`x * x^{-1} = 1`)

## Byte-Oriented APIs

The public-key wrappers now distinguish clearly between:

- the arithmetic interfaces (`encrypt_raw`, `decrypt_raw`, typed ciphertexts)
- the usable byte-to-byte helpers

Examples:

- `CocksPublicKey::encrypt_bytes` / `CocksPrivateKey::decrypt_bytes`
- `DsaPrivateKey::sign_message_bytes::<H>` / `DsaPublicKey::verify_message_bytes::<H>`
- `EcElGamalPublicKey::encrypt` / `EcElGamalPrivateKey::decrypt` (Koblitz byte layer)
- `EciesPublicKey::encrypt` / `EciesPrivateKey::decrypt` (arbitrary-length bytes under XOR or CTR setups)
- `EcdsaPrivateKey::sign_message::<H>` / `EcdsaPublicKey::verify_message::<H>`
- `ElGamalPublicKey::encrypt_bytes` / `ElGamalPrivateKey::decrypt_bytes`
- `PaillierPublicKey::encrypt_bytes` / `PaillierPrivateKey::decrypt_bytes`
- `RabinPublicKey::encrypt_bytes` / `RabinPrivateKey::decrypt_bytes`
- `SchmidtSamoaPublicKey::encrypt_bytes` / `SchmidtSamoaPrivateKey::decrypt_bytes`

For the schemes whose native ciphertext is a bigint or a pair of bigints, these
helpers serialize the ciphertext into the same crate-defined binary framing used
throughout the non-RSA key formats.

## Public-Key Performance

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

`elgamal_keygen_1024`, `dsa_keygen_1024` and `rsa_keygen_2048` search for
primes, and the first two generate FIPS 186-4 domain parameters as part of the
operation. Their timing has a long tail: they took 147 to 424 rounds to reach
the 10% target, where 105 to 134 of the 149 cases on each host stopped at the
minimum of 50. RSA encryption and verification use the public exponent 65537,
which has two set bits, and decryption and signing use the Chinese remainder
theorem with exponents as long as the primes: at 2048 bits the private
operation costs 29 to 33 times the public one.

### Finite-field public key (1024-bit)

| Operation | Cortex-A76 ms/op | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 ms/op | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 ms/op | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|
| rsa_keygen_1024 | 70.37 | 5.029 | 50 | 21.25 | 1.184 | 100 | 19.98 | 1.668 | 50 |
| rsa_encrypt_1024 | 0.03109 | 4.101e-05 | 50 | 0.008885 | 2.31e-05 | 50 | 0.007595 | 2.115e-05 | 50 |
| rsa_decrypt_1024 | 0.514 | 0.0009358 | 50 | 0.1273 | 0.0003204 | 50 | 0.1349 | 0.0003742 | 50 |
| rsa_sign_1024 | 0.5132 | 0.0007985 | 50 | 0.1274 | 0.0002187 | 50 | 0.1354 | 0.000388 | 50 |
| rsa_verify_1024 | 0.03081 | 4.869e-05 | 50 | 0.008803 | 2.302e-05 | 50 | 0.007531 | 2.116e-05 | 50 |
| elgamal_keygen_1024 | 120.5 | 12.03 | 424 | 33.65 | 3.357 | 414 | 26.84 | 2.683 | 359 |
| elgamal_encrypt_1024 | 0.5676 | 0.0006178 | 50 | 0.1447 | 0.000194 | 50 | 0.1321 | 0.0004174 | 50 |
| elgamal_decrypt_1024 | 0.565 | 0.001972 | 54 | 0.1412 | 0.0004624 | 50 | 0.1269 | 0.0005049 | 50 |
| dsa_keygen_1024 | 112 | 11.19 | 243 | 31.94 | 3.183 | 293 | 27.74 | 2.772 | 261 |
| dsa_sign_1024 | 0.2975 | 0.002577 | 50 | 0.07719 | 0.0008061 | 93 | 0.0692 | 0.001066 | 50 |
| dsa_verify_1024 | 0.5673 | 0.002647 | 50 | 0.1414 | 0.0006061 | 50 | 0.1272 | 0.0004954 | 50 |
| paillier_keygen_1024 | 65.17 | 2.39 | 50 | 18.02 | 0.8467 | 50 | 17.42 | 0.6649 | 50 |
| paillier_encrypt_1024 | 8.179 | 0.007489 | 100 | 2.17 | 0.003435 | 50 | 1.861 | 0.002358 | 50 |
| paillier_decrypt_1024 | 6.436 | 0.01497 | 50 | 1.696 | 0.003515 | 50 | 1.435 | 0.003508 | 50 |
| paillier_rerandomize_1024 | 6.484 | 0.009214 | 58 | 1.722 | 0.003119 | 78 | 1.475 | 0.00343 | 50 |
| paillier_add_1024 | 0.022 | 1.711e-05 | 50 | 0.005858 | 9.09e-06 | 50 | 0.004983 | 9.044e-06 | 50 |
| cocks_keygen_1024 | 57.88 | 2.518 | 50 | 16.02 | 0.5715 | 50 | 16.29 | 0.6985 | 50 |
| cocks_encrypt_1024 | 1.709 | 0.002948 | 50 | 0.425 | 0.0009795 | 50 | 0.3843 | 0.001005 | 50 |
| cocks_decrypt_1024 | 0.2394 | 0.0007295 | 50 | 0.05731 | 0.0002195 | 50 | 0.06221 | 0.0002184 | 50 |
| rabin_keygen_1024 | 81.16 | 5.052 | 66 | 23.45 | 2.091 | 50 | 20.95 | 1.35 | 50 |
| rabin_encrypt_1024 | 0.003209 | 3.156e-05 | 50 | 0.001206 | 1.568e-05 | 50 | 0.0008058 | 8.157e-06 | 50 |
| rabin_decrypt_1024 | 0.503 | 0.001001 | 50 | 0.1236 | 0.0004149 | 61 | 0.1326 | 0.0006421 | 50 |
| schmidt_samoa_keygen_1024 | 21.78 | 0.8636 | 50 | 6.742 | 0.2442 | 50 | 6.254 | 0.188 | 50 |
| schmidt_samoa_encrypt_1024 | 1.705 | 0.003502 | 50 | 0.4233 | 0.0008013 | 50 | 0.3848 | 0.0009084 | 50 |
| schmidt_samoa_decrypt_1024 | 0.5592 | 0.001497 | 50 | 0.1335 | 0.0003983 | 50 | 0.1369 | 0.0004425 | 50 |

### RSA (2048-bit)

| Operation | Cortex-A76 ms/op | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 ms/op | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 ms/op | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|
| rsa_keygen_2048 | 716.6 | 71.65 | 177 | 182.2 | 18.2 | 170 | 155.3 | 15.48 | 147 |
| rsa_encrypt_2048 | 0.1079 | 7.44e-05 | 50 | 0.03058 | 3.409e-05 | 72 | 0.02494 | 3.073e-05 | 50 |
| rsa_decrypt_2048 | 3.543 | 0.00474 | 50 | 0.8998 | 0.0009909 | 69 | 0.8076 | 0.001372 | 50 |
| rsa_sign_2048 | 3.539 | 0.004711 | 50 | 0.8997 | 0.001223 | 50 | 0.8082 | 0.001256 | 50 |
| rsa_verify_2048 | 0.1065 | 6.539e-05 | 50 | 0.03007 | 3.771e-05 | 50 | 0.02448 | 4.7e-05 | 50 |

### ECDSA / ECDH (P-256)

| Operation | Cortex-A76 ms/op | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 ms/op | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 ms/op | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|
| ecdsa_keygen | 1.454 | 0.00944 | 50 | 0.5042 | 0.05008 | 84 | 0.55 | 0.002671 | 50 |
| ecdsa_sign | 1.465 | 0.0193 | 50 | 0.4686 | 0.003121 | 50 | 0.5455 | 0.002504 | 50 |
| ecdsa_verify | 2.938 | 0.03577 | 50 | 0.9416 | 0.001892 | 50 | 1.107 | 0.005321 | 50 |
| ecdh_keygen | 1.45 | 0.003626 | 50 | 0.474 | 0.001037 | 50 | 0.5502 | 0.002168 | 50 |
| ecdh_agree | 1.44 | 0.004 | 50 | 0.4611 | 0.004053 | 50 | 0.5409 | 0.00217 | 50 |
| ecdh_serialize | 0.0002222 | 6.502e-06 | 50 | 7.674e-05 | 1.774e-06 | 50 | 6.732e-05 | 2.049e-06 | 50 |

### ECIES / EC ElGamal (P-256)

| Operation | Cortex-A76 ms/op | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 ms/op | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 ms/op | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|
| ecies_keygen | 1.452 | 0.007236 | 50 | 0.4849 | 0.03517 | 50 | 0.5495 | 0.001494 | 50 |
| ecies_encrypt | 2.907 | 0.04703 | 50 | 0.9461 | 0.003306 | 50 | 1.1 | 0.008033 | 50 |
| ecies_decrypt | 1.465 | 0.02366 | 50 | 0.4636 | 0.001584 | 50 | 0.5441 | 0.003059 | 50 |
| ec_elgamal_keygen | 1.451 | 0.004427 | 50 | 0.4741 | 0.000794 | 50 | 0.5498 | 0.001978 | 50 |
| ec_elgamal_encrypt | 4.371 | 0.01255 | 50 | 1.436 | 0.03525 | 50 | 1.659 | 0.00673 | 50 |
| ec_elgamal_decrypt | 4.27 | 0.03726 | 50 | 1.377 | 0.005269 | 50 | 1.611 | 0.007588 | 50 |

### Ed25519 / Edwards DH / Edwards ElGamal

| Operation | Cortex-A76 ms/op | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 ms/op | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 ms/op | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|
| ed25519_keygen | 0.1434 | 5.339e-05 | 50 | 0.0233 | 0.0001993 | 50 | 0.0228 | 5.779e-05 | 50 |
| ed25519_sign | 0.1131 | 4.922e-05 | 350 | 0.01879 | 2.008e-05 | 50 | 0.01878 | 5.285e-05 | 50 |
| ed25519_verify | 1.978 | 0.007773 | 63 | 0.6406 | 0.06358 | 64 | 0.7139 | 0.003278 | 50 |
| edwards_dh_keygen | 1.666 | 0.01648 | 50 | 0.5264 | 0.004171 | 85 | 0.5908 | 0.002523 | 50 |
| edwards_dh_agree | 0.8355 | 0.008844 | 50 | 0.2634 | 0.001002 | 50 | 0.3037 | 0.001552 | 50 |
| edwards_dh_serialize | 6.428e-05 | 1.162e-06 | 50 | 2.266e-05 | 3.264e-07 | 50 | 2.318e-05 | 2.478e-07 | 50 |
| edwards_elgamal_keygen | 1.663 | 0.007968 | 50 | 0.5247 | 0.001319 | 50 | 0.5909 | 0.003168 | 50 |
| edwards_elgamal_encrypt | 1.778 | 0.02148 | 50 | 0.5667 | 0.0005974 | 50 | 0.6506 | 0.002856 | 50 |
| edwards_elgamal_decrypt | 1.386 | 0.01523 | 50 | 0.4307 | 0.000877 | 50 | 0.4937 | 0.001166 | 50 |

### X25519 / X448 (RFC 7748)

| Operation | Cortex-A76 ms/op | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 ms/op | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 ms/op | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|
| x25519_keygen | 0.2196 | 4.112e-05 | 240 | 0.0285 | 1.527e-05 | 50 | 0.0282 | 9.18e-06 | 50 |
| x25519_agree | 0.2187 | 2.156e-05 | 50 | 0.02807 | 1.845e-05 | 52 | 0.02775 | 8.412e-06 | 50 |
| x25519_scalar_mult_base | 0.2187 | 1.854e-05 | 50 | 0.02807 | 1.098e-05 | 100 | 0.02775 | 8.935e-06 | 50 |
| x25519_scalar_mult | 0.2187 | 4.539e-05 | 100 | 0.02807 | 2.169e-05 | 50 | 0.02775 | 8.175e-06 | 59 |
| x448_keygen | 1.011 | 0.0001524 | 50 | 0.1689 | 0.0001699 | 50 | 0.1479 | 0.0001844 | 50 |
| x448_agree | 1.01 | 0.000106 | 75 | 0.1683 | 0.000184 | 50 | 0.1474 | 0.0001533 | 50 |
| x448_scalar_mult_base | 1.01 | 0.0002533 | 50 | 0.1684 | 0.0001917 | 50 | 0.1473 | 0.0001241 | 50 |
| x448_scalar_mult | 1.01 | 0.0001513 | 50 | 0.1683 | 0.0001652 | 50 | 0.1473 | 0.0001471 | 50 |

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


The radar charts plot representative cases of the tables above as operations
per second on a logarithmic radial axis; the outer ring is faster.

![RSA, DSA and elliptic-curve operations per second (Cortex-A76 / Cortex-X925 / Ryzen AI Max+ 395)](assets/sweep-2026-12-01-pk-rsa-ec-radar.svg)

![Post-quantum operations per second (Cortex-A76 / Cortex-X925 / Ryzen AI Max+ 395)](assets/sweep-2026-12-01-pk-pq-radar.svg)

The first chart covers RSA, DSA, ECDSA, ECDH, Ed25519, X25519 and X448. The
second takes representative axes from ML-KEM, ML-DSA and NTRU;
[POSTQUANTUM.md](POSTQUANTUM.md) has a chart for each of those schemes and the
HQC and UOV tables.

## Practical Guidance

- Use `RSA` when you need standards-backed encryption or signatures.
- Use `DSA`, `ECDSA`, or `Ed25519` when you need a standards-backed digital signature.
- Use `ECIES` when you need public-key encryption over an elliptic curve.
- Use `ECDH` or `DH` when you need key agreement without a full encryption layer.
- Use the other implemented schemes when you explicitly want those primitives
  and understand their wrapper model.
- Use `CtrDrbgAes256` (or another strong `Csprng`) for all randomized public-key
  operations.
- Keep an eye on 2048-bit and larger timings; the `rump` bigint backend is
  respectable but not a tuned industrial multiprecision library. The policy
  shared by both crates is to keep the arithmetic kernels pure Rust.

## References

The primary public-key papers and standards are stored in `pubs/`. The BibTeX
index is in [README.md](README.md).
