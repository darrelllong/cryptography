# Classical public-key cryptography

This guide covers the classical public-key schemes of the crate: everything
under `src/public_key/` that is not post-quantum. ML-KEM, ML-DSA, NTRU,
NTRUEncrypt, UOV and HQC are in [POSTQUANTUM.md](POSTQUANTUM.md). The
[manual](MANUAL.md) has further application examples,
[SPECIFICATIONS.md](SPECIFICATIONS.md) maps each scheme to the known answers
that check it, and the [source-directory guide](src/public_key/README.md)
lists the files.

Sizes are bytes unless marked as bits. Every `rust` block is compiled and run
by `cargo test --doc`. The examples seed `CtrDrbgAes256` with a constant and
use 1024-bit RSA and 512-bit groups so that they run quickly; both are test
fixtures.

## What Is Implemented

| Scheme | Types | Source | Specification followed | Not implemented |
|---|---|---|---|---|
| RSA primitive | `Rsa`, `RsaPublicKey`, `RsaPrivateKey` | `rsa.rs` | RFC 8017 §3 (keys) and the maps of §5.1; key generation by FIPS 186-4 B.3.3 under B.3.1 | multi-prime keys, the range checks of §5.1 on the raw maps |
| RSAES-OAEP, RSASSA-PSS | `RsaOaep<H>`, `RsaPss<H>` | `rsa_pkcs1.rs` | RFC 8017 §7.1, §8.1, §9.1, B.2.1 | an MGF1 hash that differs from the scheme hash |
| RSAES-PKCS1-v1_5, RSASSA-PKCS1-v1_5 | `RsaPkcs1v15Encrypt`, `RsaPkcs1v15Sign<H>`, `Pkcs1v15Digest` | `rsa_pkcs1.rs` | RFC 8017 §7.2, §8.2, §9.2 | MD2, a verifier that reads a `DigestInfo` in BER (§9.2 Note 2) or without `NULL` parameters |
| DSA | `Dsa`, `DsaParams`, `DsaPublicKey`, `DsaPrivateKey`, `DsaSignature` | `dsa.rs`, `primes.rs` | FIPS 186-4 §4.6, §4.7, A.1.1.2, A.1.1.3, A.2.3, A.2.4; RFC 6979 §3.2 | SHA-1 domain parameters, the provable-prime construction of A.1.2 |
| Finite-field Diffie-Hellman | `Dh`, `DhParams`, `DhPublicKey`, `DhPrivateKey` | `dh.rs`, `primes.rs` | SP 800-56A Rev. 3 §5.7.1.1, §5.6.2.3.1, §5.5.1.1 | the key-agreement schemes of §6, a KDF, key confirmation, the safe-prime groups of Appendix D |
| ElGamal encryption | `ElGamal`, `ElGamalPublicKey`, `ElGamalPrivateKey`, `ElGamalCiphertext` | `elgamal.rs` | ElGamal (1985), the encryption map | the signature scheme of the same paper, any padding |
| Paillier | `Paillier`, `PaillierPublicKey`, `PaillierPrivateKey` | `paillier.rs` | Paillier (1999) §4 | CRT decryption (the private key holds no primes) |
| Rabin | `Rabin`, `RabinPublicKey`, `RabinPrivateKey` | `rabin.rs` | Rabin (1979), with a crate-defined 128-bit tag that selects the root | Rabin signatures |
| Cocks | `Cocks`, `CocksPublicKey`, `CocksPrivateKey` | `cocks.rs` | Cocks (1973) | any padding |
| Schmidt-Samoa | `SchmidtSamoa`, `SchmidtSamoaPublicKey`, `SchmidtSamoaPrivateKey` | `schmidt_samoa.rs` | Schmidt-Samoa (2005) | any padding |
| Short-Weierstrass curves | `CurveParams`, `AffinePoint`, `ExplicitField`, sixteen named constructors | `ec.rs` | SEC 1 v2.0 §2.3.3, §2.3.4, §3.1, §3.2; SEC 2 v2.0; FIPS 186-4 D.1.2, D.1.3 | the hybrid point form, even-degree binary fields |
| ECDSA | `Ecdsa`, `EcdsaPublicKey`, `EcdsaPrivateKey`, `EcdsaSignature` | `ecdsa.rs` | FIPS 186-5 §6.4.1, §6.4.2; RFC 6979 §3.2 | |
| ECDH | `Ecdh`, `EcdhPublicKey`, `EcdhPrivateKey` | `ecdh.rs` | SEC 1 v2.0 §3.3.1 | the cofactor primitive (ECIES has it), a KDF |
| ECIES | `Ecies`, `EciesPublicKey`, `EciesPrivateKey`, `EciesSetup` and its option types | `ecies.rs` | SEC 1 v2.0 §5.1 with §3.3, §3.6.1, §3.7, §3.8 | the KDFs of §3.6 other than ANSI-X9.63-KDF |
| EC-ElGamal | `EcElGamal`, `EcElGamalPublicKey`, `EcElGamalPrivateKey`, `EcElGamalCiphertext` | `ec_elgamal.rs` | crate-defined: ElGamal's map over a curve group | an authenticated mode |
| Twisted Edwards curves | `TwistedEdwardsCurve`, `EdwardsPoint`, `ed25519()` | `ec_edwards.rs` | RFC 8032 §5.1.2, §5.1.3 point encoding | a named Ed448 curve |
| Ed25519 | `Ed25519`, `Ed25519PublicKey`, `Ed25519PrivateKey`, `Ed25519Signature` | `ed25519.rs`, `ed25519_group.rs`, `sc25519.rs`, `fe25519.rs` | RFC 8032 §5.1 (pure Ed25519) | Ed25519ctx, Ed25519ph, Ed448 |
| EdDSA over any Edwards curve | `EdDsa`, `EdDsaPublicKey`, `EdDsaPrivateKey`, `EdDsaSignature` | `eddsa.rs` | crate-defined Schnorr signature; not RFC 8032 | deterministic nonces |
| Edwards Diffie-Hellman | `EdwardsDh`, `EdwardsDhPublicKey`, `EdwardsDhPrivateKey` | `edwards_dh.rs` | crate-defined | a KDF |
| Edwards ElGamal | `EdwardsElGamal`, `EdwardsElGamalPublicKey`, `EdwardsElGamalPrivateKey`, `EdwardsElGamalCiphertext` | `edwards_elgamal.rs` | crate-defined | a byte-message layer |
| X25519, X448 | `X25519`, `X25519PublicKey`, `X25519PrivateKey`, and the `X448` counterparts | `x25519.rs`, `x448.rs`, `montgomery_ladder.rs`, `fe25519.rs` | RFC 7748 §5, §6.1, §6.2 | |
| HPKE | `Hpke`, `HpkeKem`, `HpkeKdf`, `HpkeAead`, `HpkeMode`, `HpkePublicKey`, `HpkePrivateKey`, `HpkeContext` | `hpke.rs` | RFC 9180 §4 to §7: every KEM, KDF and AEAD identifier of Tables 2, 3 and 5, the four modes, the single-shot functions | identifiers that later documents add to the registries of §11 |

## Conventions Shared by Every Scheme

### Where the names live

Except for the `ec_edwards` row, the table's types are re-exported from
`cryptography::vt`, together with
rump's `BigUint`, `BigInt`, `Sign`, `MontgomeryContext`, `MontgomeryResidue`
and `MontgomeryScratch`. `vt` is a namespace. It selects no implementation and
changes no timing: X25519, X448 and Ed25519 are exported from it beside the
variable-time schemes ([Timing and Secret Handling](#timing-and-secret-handling)).

These names are reached through their modules only:

| Path | Items |
|---|---|
| `cryptography::public_key::ec_edwards` | `ed25519`, `TwistedEdwardsCurve`, `EdwardsPoint`, `MAX_EXPLICIT_FIELD_BITS`, `MAX_EXPLICIT_COFACTOR` |
| `cryptography::public_key::primes` | `MAX_NONCE_DRAWS`, `MAX_MODULUS_BITS`, `MAX_SUBGROUP_ORDER_BITS`, `MIN_SUBGROUP_ORDER_BITS`, `is_probable_prime_untrusted`, `random_below`, `random_nonzero_below`, `random_coprime_below`, `random_probable_prime` |
| `cryptography::public_key::x25519`, `x448` | `X25519_LEN` (32), `X448_LEN` (56) |

### Arithmetic

Integers are `BigUint` values from the sibling
[rump](https://github.com/darrelllong/rump) crate: little-endian `u64` limbs,
Montgomery multiplication under odd moduli (`MontgomeryContext`), and the
number theory (`mod_pow`, `mod_inverse`, `mod_sqrt`, `gcd`, `lcm`,
Miller-Rabin, the strong Lucas test). Binary curves use rump's `Gf2m`.
X25519, X448 and Ed25519 signing do not use rump: they have fixed-width limb
arithmetic of their own.

### Randomness

The crate has no operating-system entropy source. Every randomized operation
takes a `&mut R` with `R: cryptography::Csprng`, and the caller seeds it.
The integer samplers in `public_key::primes` delegate to `rump::random`:

| Sampler | Panic condition |
|---|---|
| `random_below` | 256 consecutive rejected draws |
| `random_nonzero_below` | 256 consecutive zero results from `random_below`, or that sampler's panic |
| `random_coprime_below` | 256 consecutive repetitions of the same rejected candidate, or a panic from `random_nonzero_below`; distinct rejected candidates do not exhaust a draw limit |
| `random_probable_prime` | `64 * bits` candidates without a prime, or 256 consecutive repetitions of the same composite candidate |

Signers and encryptors that call these samplers propagate their panics.

### Method names

| Name | Meaning |
|---|---|
| `generate` | a fresh key pair, returned as `(public, private)` |
| `from_primes`, `from_secret_exponent`, `from_secret_scalar` | a key pair from caller-supplied secret values, which are validated |
| `encrypt_raw`, `decrypt_raw` | the arithmetic map on `BigUint` representatives, no encoding |
| `*_with_nonce` | the caller supplies the per-message secret; for fixed vectors |
| `*_with_rng`, `*_rng` | the per-message secret, seed or salt is drawn from the generator |
| `encrypt`, `decrypt`, `sign_message`, `verify_message` | the typed operation on the scheme's ciphertext or signature type |
| `*_bytes` | the same operation with the ciphertext or signature serialized |
| `to_wire_bytes`, `from_wire_bytes` | the public point alone: a SEC 1 octet string on a Weierstrass curve, the RFC 8032 form on an Edwards curve |
| `to_raw_bytes`, `from_raw_bytes` | the fixed-width key bytes of RFC 7748 and RFC 8032 |
| `to_key_blob`, `to_pem`, `to_xml` | the crate-defined encodings. On Ed25519 keys and on DSA, ECDSA and Ed25519 signatures `to_key_blob` returns the bytes a standard defines |
| `to_der`, `to_spki_*`, `to_pkcs8_*`, `to_pkcs1_*`, `to_sec1_*` | encodings a standard defines |

`HpkeKem::generate_key_pair` and `HpkeKem::derive_key_pair` return
`(private, public)`, the order of RFC 9180 §4, and the HPKE key types name
their byte forms `serialize` and `deserialize`, as RFC 9180 §7.1 does.

### Failure reporting

Fallible constructors, parsers, decryptors and agreement functions return
`Option`. Verifiers return `bool`. `EciesPublicKey::encrypt` returns
`Result<Vec<u8>, EciesError>`. A `None` or `false` does not say which check
failed. A refusal is a return value; a stalled random source is reported by
the panic described above.

## Encodings

### Which encodings exist

These two tables are complete: an encoding that is not listed does not exist.

| Key types | Crate-defined | Defined by a standard |
|---|---|---|
| RSA | XML | PKCS #1 `RSAPublicKey` and `RSAPrivateKey` (RFC 8017 A.1.1, A.1.2), `SubjectPublicKeyInfo` under `rsaEncryption` (RFC 3279 §2.3.1), PKCS #8 (RFC 5958); each in DER and PEM |
| DSA | key blob, PEM, XML | `SubjectPublicKeyInfo` under `id-dsa` (RFC 3279 §2.3.2), PKCS #8 (RFC 5958 §2), `DsaParams::to_der` as `Dss-Parms` |
| Diffie-Hellman | key blob, PEM, XML | `SubjectPublicKeyInfo` under `dhpublicnumber` (RFC 3279 §2.3.3), `DhParams::to_der` as X9.42 `DomainParameters`. The PKCS #8 form follows the convention OpenSSL reads and writes; no published standard defines it |
| ElGamal, Paillier, Rabin, Cocks, Schmidt-Samoa | key blob, PEM, XML | none |
| ECDSA, ECDH, ECIES | key blob, PEM, XML | SEC 1 §2.3.3 point (`to_wire_bytes`); on a named curve also `SubjectPublicKeyInfo` (RFC 5480), `ECPrivateKey` (RFC 5915) and PKCS #8 |
| EC-ElGamal | key blob, PEM, XML | SEC 1 §2.3.3 point (`to_wire_bytes`); no PKIX container |
| EdDSA, Edwards DH, Edwards ElGamal | key blob, PEM, XML | the RFC 8032 point form (`to_wire_bytes`); no PKIX container |
| Ed25519 | PEM under a crate label, XML | the 32-byte RFC 8032 forms (`to_raw_bytes`, also named `to_key_blob`), `SubjectPublicKeyInfo` and PKCS #8 (RFC 8410 §4, §7) |
| X25519, X448 | none | the raw RFC 7748 bytes, `SubjectPublicKeyInfo` and PKCS #8 (RFC 8410 §4, §7) |
| HPKE | none | `serialize` and `deserialize` (RFC 9180 §7.1.1, §7.1.2): on P-256, P-384 and P-521 the uncompressed SEC 1 point and the big-endian scalar, on X25519 and X448 the RFC 7748 bytes with the scalar clamped; no PKIX container |

| Signature or ciphertext | Encoding | Status |
|---|---|---|
| `DsaSignature`, `EcdsaSignature` | `to_der`: `SEQUENCE { r INTEGER, s INTEGER }`; `to_key_blob` returns the same bytes | `Dss-Sig-Value` (RFC 3279 §2.2.2), `ECDSA-Sig-Value` (RFC 3279 §2.2.3) |
| RSA-OAEP and RSAES-PKCS1-v1_5 ciphertexts, RSA-PSS and RSASSA-PKCS1-v1_5 signatures | $k$ bytes, $k = \lceil \mathrm{bits}(n)/8 \rceil$ | RFC 8017 I2OSP |
| `Ed25519Signature` | 64 bytes $R \parallel S$ (`to_key_blob`) | RFC 8032 §5.1.6 |
| ECIES ciphertext | $R \parallel EM \parallel D$ | SEC 1 §5.1.3 step 9 |
| HPKE | `enc`, a serialized public key of the KEM (32 to 133 bytes), and for each message the ciphertext with a 16-byte tag. RFC 9180 §10 leaves the framing of the two to the application | RFC 9180 §4.1, §5.2 |
| `EdDsaSignature` | blob `[Rx, Ry, S]` | crate-defined |
| `ElGamalCiphertext` | blob `[gamma, delta]` | crate-defined |
| Paillier, Rabin, Cocks, Schmidt-Samoa `encrypt_bytes` output | blob `[c]` | crate-defined |
| `EcElGamalCiphertext` | blob `[c1form, c1x, c1y, c2form, c2x, c2y]`, PEM, XML | crate-defined |
| `EdwardsElGamalCiphertext` | blob `[C1x, C1y, C2x, C2y]`, PEM, XML | crate-defined |

### The crate-defined key blob, PEM and XML

A key blob is a DER `SEQUENCE` of non-negative `INTEGER`s in a fixed order
(`io.rs`). It carries no algorithm identifier: two types with the same field
count can have identical blobs. The PEM label or the XML root element is what
names the type.

| Type | Blob fields |
|---|---|
| `DsaParams`, `DhParams` | `[p, q, g]`, or `[p, q, g, hash, seedlen, domain_parameter_seed, counter, index]` with a FIPS 186-4 seed record |
| `DsaPublicKey`, `DhPublicKey` | `[p, q, g, y]` |
| `DsaPrivateKey`, `DhPrivateKey` | `[p, q, g, x]` |
| `ElGamalPublicKey` | `[p, exponent_bound, g, b]` |
| `ElGamalPrivateKey` | `[p, exponent_modulus, a]` |
| `PaillierPublicKey` | `[n, zeta]` |
| `PaillierPrivateKey` | `[n, lambda, u]` |
| `RabinPublicKey` | `[n]` |
| `RabinPrivateKey` | `[n, p, q]` |
| `CocksPublicKey` | `[n]` |
| `CocksPrivateKey` | `[pi, q]` |
| `SchmidtSamoaPublicKey` | `[n]` |
| `SchmidtSamoaPrivateKey` | `[d, gamma]` |
| Weierstrass public keys | one field-type octet (`00` prime field, `01` binary field), then `[p, a, b, n, h, Gx, Gy, Qx, Qy]` |
| Weierstrass private keys | the same octet, then `[p, a, b, n, h, Gx, Gy, d]` |
| `EdDsaPublicKey`, `EdwardsDhPublicKey`, `EdwardsElGamalPublicKey` | `[p, a, d, n, Gx, Gy, Qx, Qy]` |
| `EdDsaPrivateKey`, `EdwardsDhPrivateKey`, `EdwardsElGamalPrivateKey` | `[p, a, d, n, Gx, Gy, scalar]` |
| `Ed25519PublicKey`, `Ed25519PrivateKey` | not a `SEQUENCE`: the raw 32 bytes |

On a binary field the blob's `p` is the reduction polynomial as a bit pattern.
In the seeded parameter form, `hash` is the last arc of the hash function's
NIST object identifier (SHA-256 1, SHA-384 2, SHA-512 3, SHA-224 4,
SHA-512/224 5, SHA-512/256 6) and `seedlen` is in bits.

`to_pem` wraps the blob in RFC 7468 text under the label
`CRYPTOGRAPHY <SCHEME> <ROLE>`: for example `CRYPTOGRAPHY DSA PUBLIC KEY`,
`CRYPTOGRAPHY DH PARAMETERS`, `CRYPTOGRAPHY SCHMIDT-SAMOA PRIVATE KEY`,
`CRYPTOGRAPHY EC-ELGAMAL CIPHERTEXT`, `CRYPTOGRAPHY EDWARDS-DH PUBLIC KEY`.
The labels are defined by this crate.

`to_xml` writes one root element named after the Rust type, with one child
element per field in schema order and each value in uppercase hexadecimal:

```text
<RabinPublicKey><n>C5A3...</n></RabinPublicKey>
```

The XML reader accepts exactly what the writer emits, plus whitespace between
elements and around values. It has no attributes, comments, declarations or
escapes. The Weierstrass XML form has the elements `p, a, b, n, h, degree, gx,
gy` followed by `qx, qy` or `d`, with `degree` 0 on a prime field and $m$ on
$\mathbb{F}_{2^m}$. RSA's XML fields are `[e, n]` and `[e, d, n, p, q]`.

### DER, BER and PEM rules

Every decoder named `*_der` and every decoder of a `SEQUENCE`-shaped blob
reads strict X.690 DER through one reader (`io.rs`, `DerReader`): definite
lengths in the fewest
octets, each `INTEGER` in the fewest octets and non-negative, no trailing
bytes. A long-form length below 128, a redundant leading `00` on an integer
and an indefinite length are refused. A key or signature therefore has one
accepted DER encoding.

Where a standard requires a receiver to accept BER, the input is converted to
DER first and the strict decoder reads the result:

| Entry point | Accepts | Basis |
|---|---|---|
| `from_pkcs8_ber` (RSA, DSA, DH, ECDSA, ECDH, ECIES, Ed25519, X25519, X448) | any BER encoding of `OneAsymmetricKey` | RFC 5958 §2 |
| `from_sec1_ber` (ECDSA, ECDH, ECIES) | any BER encoding of `ECPrivateKey` | RFC 5915 §4 |
| `from_pkcs8_pem`, `from_spki_pem` | BER contents under `PRIVATE KEY` and `PUBLIC KEY` | RFC 7468 §10, §13 |
| `from_sec1_pem`, `from_pkcs1_pem`, `from_pem` | DER contents only | RFC 5915 §4 describes the text form as DER; RFC 7468 does not define the PKCS #1 labels |

Contents that an algorithm's specification requires in DER stay DER inside a
BER container: an `RSAPublicKey` (RFC 3279 §2.3.1), a DSA public `INTEGER`
(§2.3.2) and an `ECPoint` are taken as they are. The BER converter refuses a
constructed value with more than 4,096 members and nesting deeper than 32.

The PEM reader follows RFC 7468 §2: text before the `BEGIN` line is skipped,
CRLF, CR and LF all end a line, whitespace and other characters outside the
base64 alphabet between the boundaries are ignored, lines may have any length,
the `END` label must match, and the base64 must be canonical (whole quanta,
zero pad bits). The text between the boundaries is limited to
`MAX_PEM_ENCAPSULATED_TEXT`, 1 MiB. The writer emits 64-character lines ending
in LF.

### What a parser validates

A parser of an integer, Weierstrass or generic Edwards key validates before it
returns the key. The amount of work depends on whether the material is private
(`mod.rs`, "Parse-time validation policy"). X25519, X448 and Ed25519 keys are
byte strings under the rules of RFC 7748 and RFC 8032, stated in their
sections.

| Material | Checks |
|---|---|
| Private keys | every prime by the hardened test, the scheme's algebraic relations, derived values recomputed. A blob that omits the primes (Cocks, Paillier, Schmidt-Samoa) gets the consistency its fields allow |
| Public keys | ranges, parity, subgroup membership where a prime-order subgroup exists, and one fixed-base Miller-Rabin test per public prime |
| `DsaParams`, `DhParams` | validated as private material, because the crate generates secrets over them; with a seed record also FIPS 186-4 A.1.1.3 and A.2.4 |
| Explicit curve parameters | `CurveParams::from_explicit` or `TwistedEdwardsCurve::from_explicit` |

The hardened test is `primes::is_probable_prime_untrusted`: rump's fixed-base
test (trial division and twelve fixed Miller-Rabin bases), then 64
(`HARDENED_HASH_ROUNDS`) Miller-Rabin bases derived from the candidate with
SHAKE256, so the bases cannot be known before the candidate is fixed.
Candidates of at most 10 bits are decided exactly by the fixed-base test.

Finite-field sizes are bounded before any arithmetic (`primes.rs`):

| Constant | Value | Applies to |
|---|---|---|
| `MAX_MODULUS_BITS` | 16,384 | the modulus $p$ of a DSA, DH or ElGamal group, and $n$, $p$, $q$ of a parsed RSA private key |
| `MIN_SUBGROUP_ORDER_BITS` | 16 | the subgroup order $q$ of a DSA, DH or subgroup-shaped ElGamal key ($q \ge 2^{15}$) |
| `MAX_SUBGROUP_ORDER_BITS` | 512 | the same $q$ |
| `MAX_NONCE_DRAWS` | 64 | per-message secrets a signer or encryptor tries before returning `None` |

Public RSA, Paillier, Rabin, Cocks and Schmidt-Samoa moduli are not tested for
compositeness and have no size bound. A prime modulus breaks only the key of
whoever published it.

## Timing and Secret Handling

### Operations written to be independent of secrets

`scripts/ct_codegen.sh` builds a probe crate in release mode, extracts the
assembly of each claimed operation and of the functions it calls, and lists
every conditional branch and every load that reads constant data at a register
index. Its claims table has seven entries in this family:

| Claim | Operation | What the reading of the branches found |
|---|---|---|
| `x25519-ladder` | `X25519::scalar_mult` | the ladder's loop over the scalar's bits |
| `x448-ladder` | `X448::scalar_mult` | the ladder's loop over the scalar's bits |
| `x25519-agree` | `X25519PrivateKey::agree` | RFC 7748 §6.1's all-zero test of the shared secret, which is the value returned |
| `x448-agree` | `X448PrivateKey::agree` | RFC 7748 §6.2's all-zero test of the shared secret, which is the value returned |
| `ed25519-sign` | `Ed25519PrivateKey::sign_message` | the message length through SHA-512, the comb's fixed position and entry counts, the fixed limb loops of the field and of the arithmetic modulo $L$ |
| `ed25519-from-seed` | `Ed25519::from_seed` | SHA-512's buffer positions for the 32-byte seed, the one-time state of the comb table, capacities and lengths of the buffers, the public key's coordinates, and the test of the decoded scalar's top limb for zero, which clamping makes nonzero for every seed |
| `ed25519-generate` | `Ed25519::generate` | as `ed25519-from-seed` |

The only indexed load in these claims is SHA-512's round constant at the round
number. `scripts/ct_budgets/` records the counts of unclassified branches and
of indexed loads a reading accounted for on `aarch64-apple-darwin`,
`aarch64-unknown-linux-gnu` and `x86_64-unknown-linux-gnu`, and the script
fails when a build produces more of either.

The source makes the same statement for code that shares those paths and is
not a separate entry in the table: `scalar_mult_base`, `generate` and
`to_public_key` of X25519 and X448 run the ladder; `X448PrivateKey::agree` is
the X448 ladder and the same all-zero test; `Ed25519::generate` and
`Ed25519::from_seed` compute $A = a \cdot B$ with the comb that signing uses.

[scripts/ct_timing/RESULTS.md](scripts/ct_timing/RESULTS.md) records
two-class timing experiments on `X25519::scalar_mult` and
`Ed25519::sign_message`, host by host, with the runs that separated two input
classes and the runs that did not. For X25519 it records one processor, an
Apple M4 Pro, that separates scalars by how often the ladder's conditional
swap fires while its `PSTATE.DIT` bit is clear, and not while it is set. The
X25519 and X448 ladders set that bit for their own duration on aarch64
processors that report FEAT_DIT (`ct::DataIndependentTiming`).

Three smaller pieces use masks: OAEP decoding folds its three failure
conditions into one mask over a full scan of the data block (RFC 8017 §7.1.2
step 3g), RSAES-PKCS1-v1_5 decoding folds its four into one mask over a full
scan of the encoded message (§7.2.2 step 3), and the ECIES tag check uses
`ct::constant_time_eq_mask`, the comparison the script's `tag-comparison`
claim reads.

### Variable-time operations

| Operation | Secret | What the running time and memory access depend on |
|---|---|---|
| RSA private operation | $d_P$, $d_Q$, and $d$ on the fault fallback | rump's windowed exponentiation: the sequence of squarings and multiplications follows the exponent. `decrypt_raw_blinded` hides the ciphertext from that exponentiation, not the exponent |
| RSAES-OAEP decryption | the encoded message | the private operation; the limb count of its result, one fewer for each leading 64-bit limb of the encoded message that is zero (for $k \equiv 1 \pmod 8$ that limb is the byte $Y$ alone, one of the three conditions of §7.1.2 step 3g); whether the decoding succeeds; the length of the message returned |
| RSAES-PKCS1-v1_5 decryption | the encoded message | the private operation; the limb count of its result, one fewer for each leading 64-bit limb of the encoded message that is zero (for $k \equiv 1 \pmod 8$ that limb is the first byte alone, the first condition of §7.2.2 step 3); whether the decoding succeeds; the length of the message returned |
| RSA, Paillier, Rabin, Cocks, Schmidt-Samoa key generation | the primes | the number of candidates the prime search rejects |
| DSA signing | $k$ | the exponentiation $g^k$ (bit length and Hamming weight of $k$) and the inversion $k^{-1} \bmod q$ |
| DH agreement | $x$ | the exponentiation $y^x$ with a peer-chosen base |
| ElGamal | $a$ on decryption, $k$ on encryption | the exponentiations $\gamma^{q-a}$, $g^k$, $b^k$ |
| Paillier decryption | $\lambda$ | the exponentiation $c^{\lambda} \bmod n^2$ |
| Rabin decryption | $p$, $q$ | the exponentiations by $(p+1)/4$ and $(q+1)/4$, and which of the four roots carries the tag |
| Cocks, Schmidt-Samoa decryption | $\pi$, $d$ | the exponentiation |
| Weierstrass scalar multiplication over $\mathbb{F}_p$ (ECDSA, ECDH, ECIES, EC-ElGamal, the P-256, P-384 and P-521 KEMs of HPKE) | $d$, $k$ | a 4-bit window: the table index is a window of the scalar, zero windows skip the addition, and the window count follows the scalar's bit length |
| Weierstrass scalar multiplication over $\mathbb{F}_{2^m}$ | $d$, $k$ | double-and-add: one doubling per bit of the scalar and one addition per set bit |
| ECDSA signing | $k$ | also the inversion $k^{-1} \bmod n$, a binary extended Euclid |
| EC-ElGamal byte and integer layers | the plaintext | the Koblitz index search and the baby-step giant-step search |
| Edwards scalar multiplication (EdDSA, Edwards DH, Edwards ElGamal) | $d$, $k$ | a fixed window: the table index is a window of the scalar, the window count follows its bit length, and doubling branches on a neutral accumulator |
| Ed25519 verification, every other verifier | none | public inputs only |

HPKE runs a KEM, HKDF and an AEAD: `Gcm` over `Aes128Ct` or `Aes256Ct`, or
`ChaCha20Poly1305`. Its X25519 and X448 KEMs compute every public key and
every agreement on the ladders of the claims table. Its P-256, P-384 and P-521
KEMs use the Weierstrass scalar multiplication of the table above, on a
private key or on the ephemeral key of an encapsulation. The claims table has
entries for the two ladders and the X25519 agreement, for `Aes128Ct` block
encryption and for ChaCha20-Poly1305 opening. HPKE as a whole, HKDF and GCM
are not entries.

### What is wiped

- A `BigUint` wipes its limbs when dropped, because the crate enables rump's
  `wipe` feature. That covers the private exponents, primes, scalars and
  cached Montgomery contexts of the integer, Weierstrass and Edwards key
  types, and the `BigUint` temporaries of their operations.
- `X25519PrivateKey`, `X448PrivateKey`, `Ed25519PrivateKey` and `HpkeContext`
  implement `Drop` and wipe their byte fields: the scalar; the seed, clamped
  scalar and nonce prefix; the AEAD key, base nonce and exporter secret. An
  `HpkePrivateKey` holds an `X25519PrivateKey`, an `X448PrivateKey` or an
  `EcdhPrivateKey`, each of which wipes its own scalar.
- The ladder wipes its clamped scalar and final-step intermediates. Ed25519
  signing wipes the nonce, its digest and the reduced scalars. The RFC 6979
  generator wipes its HMAC key, state and candidates. OAEP wipes the encoded
  message, seed, masks and data block. RSAES-PKCS1-v1_5 wipes the encoded
  message and the padding string `encrypt_rng` draws. ECIES holds $Z$, the
  keying data and the recomputed tag in buffers that wipe on drop.
- Encoders of private keys wipe their intermediate buffers.

What an operation returns belongs to the caller and is not wiped: a shared
secret returned as `Vec<u8>` or `[u8; N]`, a decrypted message, and an encoded
private key as `Vec<u8>` or `String`.

The `Debug` form of a private key type is its name and `<redacted>`. `==` on
`X25519PrivateKey`, `X448PrivateKey`, `Ed25519PrivateKey` and
`EdDsaPrivateKey` compares in constant time. The integer-scheme private keys
derive `==` from `BigUint`, a limb comparison with no timing claim. The
Weierstrass, Edwards-DH and Edwards-ElGamal private keys do not implement
`==`.

## Integer and Finite-Field Schemes

### RSA

Source: `rsa.rs` (primitive), `rsa_pkcs1.rs` (OAEP, PSS, PKCS #1 v1.5),
`rsa_io.rs` (encodings). Specifications:
[RFC 8017](pubs/rfc8017-pkcs1-v2_2.pdf) and, for key generation,
[FIPS 186-4](pubs/fips186-4.pdf) Appendix B.3.

```math
n = pq,\qquad d \equiv e^{-1} \pmod{\lambda(n)},\qquad \lambda(n) = \mathrm{lcm}(p-1,\ q-1)
```

```math
c = m^e \bmod n,\qquad m = c^d \bmod n
```

```text
Rsa::generate<R: Csprng>(rng: &mut R, bits: usize) -> Option<(RsaPublicKey, RsaPrivateKey)>
Rsa::generate_with_exponent<R: Csprng>(rng: &mut R, bits: usize, exponent: &BigUint) -> Option<(RsaPublicKey, RsaPrivateKey)>
Rsa::from_primes(p: &BigUint, q: &BigUint) -> Option<(RsaPublicKey, RsaPrivateKey)>
Rsa::from_primes_with_exponent(p: &BigUint, q: &BigUint, exponent: &BigUint) -> Option<(RsaPublicKey, RsaPrivateKey)>

RsaPublicKey::exponent(&self) -> &BigUint                       // e
RsaPublicKey::modulus(&self) -> &BigUint                        // n
RsaPublicKey::encrypt_raw(&self, message: &BigUint) -> BigUint
RsaPrivateKey::exponent(&self) -> &BigUint                      // d
RsaPrivateKey::modulus(&self) -> &BigUint
RsaPrivateKey::decrypt_raw(&self, ciphertext: &BigUint) -> BigUint
RsaPrivateKey::decrypt_raw_blinded<R: Csprng>(&self, ciphertext: &BigUint, rng: &mut R) -> BigUint
```

**Key generation.** `Rsa::generate` follows FIPS 186-4 B.3.3 (random probable
primes) under the criteria of B.3.1, with $e = 65537$.

| Rule | Source of the rule | Behaviour |
|---|---|---|
| `bits` (`nlen`) even and at least 32 | `MIN_MODULUS_BITS`; B.3.3 step 1 admits only 2048 and 3072, and that restriction is not applied | otherwise `None` |
| $e$ odd, 17 to 256 bits, shorter than `bits` | B.3.3 step 2, `FIPS_EXPONENT_BITS` | otherwise `None` |
| $\gcd(p-1, e) = \gcd(q-1, e) = 1$ | B.3.1 2(a) | the prime is redrawn |
| $p^2$ and $q^2$ have at least `nlen` bits | B.3.1 2(b), 2(c) | the prime is redrawn; $n$ then has exactly `bits` bits |
| $\lvert p - q\rvert > 2^{nlen/2 - 100}$ | B.3.1 2(d) | $q$ is redrawn; below `nlen = 202` this reduces to $p \ne q$ |
| $d > 2^{nlen/2}$ | B.3.1 3(a) | both primes are redrawn |

Each candidate prime comes from rump's sampler and then passes the hardened
test. `Rsa::from_primes_with_exponent` requires distinct hardened probable
primes, $3 \le e < n$ (RFC 8017 §3.1) and $\gcd(e, \lambda(n)) = 1$.
`Rsa::from_primes` tries $e = 2^k + 1$ for $k = 16, 17, \dots$ and takes the
first one coprime to $\lambda(n)$; it returns `None` once the candidate reaches
$n$, which is always the case for $n \le 65537$.

**The raw operations** are RSAEP and RSADP without their range checks.
`encrypt_raw` computes `mod_pow(message, e, n)` and `decrypt_raw` reduces its
input modulo $p$ and $q$, so an integer at or above $n$ is reduced, not
refused. Neither enforces a byte-message shape or adds padding. `RsaOaep`,
`RsaPss`, `RsaPkcs1v15Encrypt` and `RsaPkcs1v15Sign` check the ranges RFC 8017
requires.

`decrypt_raw` uses the Chinese remainder theorem with cached Montgomery
contexts for $p$ and $q$:

```math
m_1 = c^{d_P} \bmod p,\quad m_2 = c^{d_Q} \bmod q,\quad h = q_{\mathrm{inv}}(m_1 - m_2) \bmod p,\quad m = m_2 + hq
```

It then checks $m^e \equiv c \pmod n$. On a mismatch, which a fault in either
half would cause, it recomputes $c^d \bmod n$ without the CRT, so a faulty
half is never released. `decrypt_raw_blinded` draws $r$, computes
$(c \cdot r^e)^d \cdot r^{-1} \bmod n$, and redraws an $r$ that has no inverse.

#### RSAES-OAEP and RSASSA-PSS

```text
RsaOaep::<H>::encrypt(public: &RsaPublicKey, label: &[u8], message: &[u8], seed: &[u8]) -> Option<Vec<u8>>
RsaOaep::<H>::encrypt_rng<R: Csprng>(public: &RsaPublicKey, label: &[u8], message: &[u8], rng: &mut R) -> Option<Vec<u8>>
RsaOaep::<H>::decrypt(private: &RsaPrivateKey, label: &[u8], ciphertext: &[u8]) -> Option<Vec<u8>>
RsaOaep::<H>::decrypt_rng<R: Csprng>(private: &RsaPrivateKey, label: &[u8], ciphertext: &[u8], rng: &mut R) -> Option<Vec<u8>>

RsaPss::<H>::sign(private: &RsaPrivateKey, message: &[u8], salt: &[u8]) -> Option<Vec<u8>>
RsaPss::<H>::sign_rng<R: Csprng>(private: &RsaPrivateKey, message: &[u8], salt_len: usize, rng: &mut R) -> Option<Vec<u8>>
RsaPss::<H>::verify(public: &RsaPublicKey, message: &[u8], signature: &[u8], salt_len: usize) -> bool
```

`H` is any `cryptography::hash::Digest`. It is the label hash and the MGF1
hash of OAEP, and the message hash and the MGF1 hash of PSS. With
$k = \lceil \mathrm{bits}(n)/8 \rceil$ and $hLen$ = `H::OUTPUT_LEN`:

| Quantity | Value |
|---|---|
| OAEP ciphertext, PSS signature | $k$ bytes |
| OAEP seed (`encrypt`) | exactly $hLen$ bytes |
| OAEP maximum message | $k - 2\,hLen - 2$ bytes: 190 for a 2048-bit key with SHA-256, 62 for a 1024-bit key with SHA-256 |
| OAEP smallest modulus | $k \ge 2\,hLen + 2$ |
| PSS encoded length | $emLen = \lceil (\mathrm{bits}(n) - 1)/8 \rceil$ |
| PSS maximum salt | $emLen - hLen - 2$ bytes |

| Operation | Refuses |
|---|---|
| `encrypt`, `encrypt_rng` | a seed that is not $hLen$ bytes, a modulus with $k < 2\,hLen + 2$, a message longer than the maximum |
| `decrypt`, `decrypt_rng` | a ciphertext that is not $k$ bytes, a representative $c \ge n$ (§7.1.2 steps 1 and 2a), and any decoding failure of step 3g (wrong label hash, no `01` separator, nonzero leading octet) |
| `sign`, `sign_rng` | $emLen < hLen + sLen + 2$ (§9.1.1 step 3) |
| `verify` | a signature that is not $k$ bytes, a representative $s \ge n$ (§8.1.2 step 2a), and each check of §9.1.2: the `bc` trailer, the zero high bits, the zero padding, the `01` separator at the position `salt_len` fixes, and $H = H'$ |

The salt length is a parameter of the scheme. The verifier states it, and a
signature made with another salt length does not verify. `decrypt` and `sign`
use the unblinded private operation; `decrypt_rng` and `sign_rng` use
`decrypt_raw_blinded`.

#### RSAES-PKCS1-v1_5 and RSASSA-PKCS1-v1_5

```math
EM = \mathtt{00} \parallel \mathtt{02} \parallel PS \parallel \mathtt{00} \parallel M,\qquad C = \mathrm{I2OSP}(\mathrm{OS2IP}(EM)^e \bmod n,\ k)
```

```math
EM = \mathtt{00} \parallel \mathtt{01} \parallel PS \parallel \mathtt{00} \parallel T,\qquad T = \mathit{prefix}_H \parallel \mathrm{Hash}(M),\qquad S = \mathrm{I2OSP}(\mathrm{OS2IP}(EM)^d \bmod n,\ k)
```

```text
RsaPkcs1v15Encrypt::encrypt(public: &RsaPublicKey, message: &[u8], padding: &[u8]) -> Option<Vec<u8>>
RsaPkcs1v15Encrypt::encrypt_rng<R: Csprng>(public: &RsaPublicKey, message: &[u8], rng: &mut R) -> Option<Vec<u8>>
RsaPkcs1v15Encrypt::decrypt(private: &RsaPrivateKey, ciphertext: &[u8]) -> Option<Vec<u8>>
RsaPkcs1v15Encrypt::decrypt_rng<R: Csprng>(private: &RsaPrivateKey, ciphertext: &[u8], rng: &mut R) -> Option<Vec<u8>>

RsaPkcs1v15Sign::<H>::sign(private: &RsaPrivateKey, message: &[u8]) -> Option<Vec<u8>>
RsaPkcs1v15Sign::<H>::sign_rng<R: Csprng>(private: &RsaPrivateKey, message: &[u8], rng: &mut R) -> Option<Vec<u8>>
RsaPkcs1v15Sign::<H>::verify(public: &RsaPublicKey, message: &[u8], signature: &[u8]) -> bool

<H as Pkcs1v15Digest>::DIGEST_INFO_PREFIX: &'static [u8]                 // prefix_H
```

These are the schemes of RFC 8017 §7.2 and §8.2, with the encoding of §9.2 for
signatures. RFC 8017 includes both only for compatibility with existing
applications: §7 requires new applications to support RSAES-OAEP, and §8
requires RSASSA-PSS in them.

In encryption $PS$ is nonzero bytes. `encrypt_rng` draws them, drawing a zero
byte again; `encrypt` takes them from the caller, for fixed vectors. In a
signature $PS$ is bytes `ff` and $T$ is the DER `DigestInfo` that §9.2 Note 1
prints for the hash function, `DIGEST_INFO_PREFIX` followed by the hash value.
`H` is a `Pkcs1v15Digest`, a sealed trait implemented for the hash functions
of that note which the crate has:

| `H` | Prefix | $tLen$ | Smallest $k$, $tLen + 11$ |
|---|---|---|---|
| `Md5` | 18 bytes | 34 | 45 |
| `Sha1` | 15 bytes | 35 | 46 |
| `Sha224`, `Sha512_224` | 19 bytes | 47 | 58 |
| `Sha256`, `Sha512_256` | 19 bytes | 51 | 62 |
| `Sha384` | 19 bytes | 67 | 78 |
| `Sha512` | 19 bytes | 83 | 94 |

| Quantity | Value |
|---|---|
| Ciphertext, signature | $k$ bytes |
| Encryption $PS$ | $k - mLen - 3$ bytes, at least 8 |
| Maximum message | $k - 11$ bytes: 245 for a 2048-bit key, 117 for a 1024-bit key |
| Signature $PS$ | $k - tLen - 3$ bytes, at least 8 |

| Operation | Refuses |
|---|---|
| `encrypt`, `encrypt_rng` | a message longer than $k - 11$ bytes (§7.2.1 step 1); `encrypt` also a padding string that is not $k - mLen - 3$ bytes or holds a zero byte |
| `decrypt`, `decrypt_rng` | a ciphertext that is not $k$ bytes, a modulus with $k < 11$, a representative $c \ge n$ (§7.2.2 steps 1 and 2b), and each decoding failure of step 3: a first byte that is not `00`, a second that is not `02`, no `00` after $PS$, a $PS$ shorter than 8 bytes |
| `sign`, `sign_rng` | a modulus with $k < tLen + 11$ (§9.2 step 3) |
| `verify` | a signature that is not $k$ bytes, a representative $s \ge n$ (§8.2.2 steps 1 and 2b), a modulus `sign` refuses, and every encoded message but the one §9.2 gives for the message |

`verify` builds the encoded message again and compares all $k$ bytes (§8.2.2
steps 3 and 4). It parses nothing: a signature whose `DigestInfo` is BER that
is not DER (§9.2 Note 2), or is followed by further bytes, does not verify.
Neither does one whose `DigestInfo` omits the `NULL` parameters. Appendix B.1
has implementations accept the SHA identifiers with and without parameters
where an `AlgorithmIdentifier` is read; the comparison reads none, and B.1's
exception fixes `NULL` in the `DigestInfo` of this encoding.

A key and a message have one signature, which `sign` and `sign_rng` both
return. `decrypt` and `decrypt_rng` return the same `None` for every refusal.
`decrypt` and `sign` use the unblinded private operation; `decrypt_rng` and
`sign_rng` use `decrypt_raw_blinded`. `encrypt_rng` panics when one byte of
$PS$ is drawn as zero 32 times in a row. A working generator does that to one
byte with probability $2^{-256}$, so to a $PS$ of $k - mLen - 3$ bytes with
probability at most $(k - mLen - 3) \cdot 2^{-256}$.

#### RSA key encodings

```text
RsaPublicKey:   to_pkcs1_der  to_pkcs1_pem  to_spki_der  to_spki_pem  to_xml
                from_pkcs1_der  from_pkcs1_pem  from_spki_der  from_spki_pem  from_xml
RsaPrivateKey:  to_pkcs1_der  to_pkcs1_pem  to_pkcs8_der  to_pkcs8_pem  to_xml
                from_pkcs1_der  from_pkcs1_pem  from_pkcs8_der  from_pkcs8_ber  from_pkcs8_pem  from_xml
```

The encoders return `Vec<u8>` or `String`; every decoder returns
`Option<Self>`. The PEM labels are `RSA PUBLIC KEY`, `RSA PRIVATE KEY`,
`PUBLIC KEY` and `PRIVATE KEY`. RSA keys have no `to_key_blob`.

- The algorithm identifier must be `rsaEncryption` with `NULL` parameters.
  `id-RSASSA-PSS` and `id-RSAES-OAEP` are not read.
- A public key must have $n$ odd, $e$ odd and $3 \le e < n$.
- A private key must be a two-prime key (`version` 0) with $n$, $p$ and $q$
  of at most 16,384 bits. It is rebuilt from its primes: both pass the
  hardened test, $pq$ must equal $n$, $d$ must satisfy $0 < d < n$ and
  $ed \equiv 1 \pmod{\lambda(n)}$, and $d_P$, $d_Q$, $q_{\mathrm{inv}}$ must
  equal the recomputed values. The $d$ of the file is kept, so a key written
  with $d = e^{-1} \bmod \varphi(n)$ re-encodes byte for byte.
- A version 2 PKCS #8 `publicKey` must match the private key's $(n, e)$.

```rust
use cryptography::vt::{
    BigUint, Rsa, RsaOaep, RsaPkcs1v15Encrypt, RsaPkcs1v15Sign, RsaPrivateKey, RsaPss,
    RsaPublicKey,
};
use cryptography::{CtrDrbgAes256, Sha1, Sha256};

let mut rng = CtrDrbgAes256::new(&[0x11; 48]);
let (public, private) = Rsa::generate(&mut rng, 1024).expect("even size of at least 32 bits");
assert_eq!(public.modulus().bits(), 1024);
assert_eq!(public.exponent(), &BigUint::from_u64(65_537));

// OAEP: k = 128, hLen = 32, so at most 128 - 64 - 2 = 62 message bytes.
let ciphertext =
    RsaOaep::<Sha256>::encrypt_rng(&public, b"label", b"attack at dawn", &mut rng).unwrap();
assert_eq!(ciphertext.len(), 128);
let opened = RsaOaep::<Sha256>::decrypt_rng(&private, b"label", &ciphertext, &mut rng);
assert_eq!(opened.as_deref(), Some(&b"attack at dawn"[..]));
assert!(RsaOaep::<Sha256>::decrypt_rng(&private, b"other", &ciphertext, &mut rng).is_none());
let mut tampered = ciphertext.clone();
tampered[100] ^= 1;
assert!(RsaOaep::<Sha256>::decrypt_rng(&private, b"label", &tampered, &mut rng).is_none());
assert!(RsaOaep::<Sha256>::encrypt_rng(&public, b"label", &[0; 63], &mut rng).is_none());

// PSS: the verifier names the salt length the signer used.
let signature = RsaPss::<Sha256>::sign_rng(&private, b"message", 32, &mut rng).unwrap();
assert!(RsaPss::<Sha256>::verify(&public, b"message", &signature, 32));
assert!(!RsaPss::<Sha256>::verify(&public, b"message", &signature, 20));
assert!(!RsaPss::<Sha256>::verify(&public, b"changed", &signature, 32));

// PKCS #1 v1.5 encryption: at most k - 11 = 117 message bytes.
let ciphertext = RsaPkcs1v15Encrypt::encrypt_rng(&public, b"attack at dawn", &mut rng).unwrap();
assert_eq!(ciphertext.len(), 128);
let opened = RsaPkcs1v15Encrypt::decrypt_rng(&private, &ciphertext, &mut rng);
assert_eq!(opened.as_deref(), Some(&b"attack at dawn"[..]));
assert!(RsaPkcs1v15Encrypt::encrypt_rng(&public, &[0; 117], &mut rng).is_some());
assert!(RsaPkcs1v15Encrypt::encrypt_rng(&public, &[0; 118], &mut rng).is_none());

// PKCS #1 v1.5 signatures: one signature per key and message, and the hash
// function is part of what is signed.
let signature = RsaPkcs1v15Sign::<Sha256>::sign_rng(&private, b"message", &mut rng).unwrap();
assert_eq!(RsaPkcs1v15Sign::<Sha256>::sign(&private, b"message"), Some(signature.clone()));
assert!(RsaPkcs1v15Sign::<Sha256>::verify(&public, b"message", &signature));
assert!(!RsaPkcs1v15Sign::<Sha256>::verify(&public, b"changed", &signature));
assert!(!RsaPkcs1v15Sign::<Sha1>::verify(&public, b"message", &signature));

// Standard containers. Strict DER: one trailing byte is refused.
let pkcs8 = private.to_pkcs8_pem();
let restored = RsaPrivateKey::from_pkcs8_pem(&pkcs8).expect("PKCS #8");
assert_eq!(restored.exponent(), private.exponent());
let mut spki = public.to_spki_der();
assert_eq!(RsaPublicKey::from_spki_der(&spki), Some(public.clone()));
spki.push(0);
assert!(RsaPublicKey::from_spki_der(&spki).is_none());

// The raw map reduces an out-of-range integer; it does not refuse it.
let m = BigUint::from_u64(42);
assert_eq!(public.encrypt_raw(&m.add(public.modulus())), public.encrypt_raw(&m));
assert_eq!(private.decrypt_raw(&public.encrypt_raw(&m)), m);
```

### Finite-field domain parameters

Source: `primes.rs`. Specification: [FIPS 186-4](pubs/fips186-4.pdf)
Appendix A and C.3. DSA, Diffie-Hellman and generated ElGamal keys share one
group structure: a prime $p$, a prime $q$ dividing $p - 1$, and a generator
$g$ of the subgroup of order $q$.

`DsaParams` and `DhParams` are one type over the same validated state,
produced by the macro `impl_ffc_params!`. `impl_ffc_keys!` produces the key
types of both schemes: the accessors, `from_public_component`, `params`,
`to_public_key` and the field conversions behind the crate-defined formats.

```text
enum FfcParameterSize { L1024N160, L2048N224, L2048N256, L3072N256 }   // FIPS 186-4 §4.2
    ::ALL  .l()  .n()  ::from_lengths(l: usize, n: usize) -> Option<Self>
enum FfcHash { Sha224, Sha256, Sha384, Sha512, Sha512_224, Sha512_256 }
    .output_bits()
FfcSeed::new(hash: FfcHash, domain_parameter_seed: &[u8], counter: u16, index: u8) -> FfcSeed
    .hash()  .domain_parameter_seed()  .seedlen()  .counter()  .index()

// P is DsaParams or DhParams.
P::new(p: BigUint, q: BigUint, g: BigUint) -> Option<P>
P::with_seed(p: BigUint, q: BigUint, g: BigUint, seed: FfcSeed) -> Option<P>
P::modulus(&self) -> &BigUint
P::subgroup_order(&self) -> &BigUint
P::generator(&self) -> &BigUint
P::seed(&self) -> Option<&FfcSeed>
P: to_key_blob  from_key_blob  to_pem  from_pem  to_xml  from_xml  to_der  from_der
```

| FIPS 186-4 | Function in `primes.rs` | Use |
|---|---|---|
| A.1.1.2, $p$ and $q$ from a seed | `generate_probable_primes` | `Dsa::generate_params`, `Dh::generate_params`, `ElGamal::generate` |
| A.2.3, canonical $g$ from the seed and an `index` | `canonical_generator` | the same generators; index 1 for DSA, 2 for DH and ElGamal |
| A.1.1.3, validate $p$ and $q$ against the seed and counter | `validate_probable_primes` | `with_seed`, and the eight-field blob and XML forms |
| A.2.4, validate a canonical $g$ | `validate_canonical_generator` | the same |
| A.2.2, partial validation of $g$ | `validate_prime_order_group` | `new`, the three-field forms, `from_der` |
| C.3.1 and C.3.3 with Table C.1's rounds | `is_probable_prime_fips186_4` | generation: Miller-Rabin with bases from the caller's generator, then one Lucas test |

Generation draws an $N$-bit seed, so $seedlen = N$. It returns `None` when the
hash output is shorter than $N$ bits: SHA-224 and SHA-512/224 serve only
$N \le 224$. SHA-1 is not offered. A.2.1, the unverifiable generator, is not
used for standard sizes.

The code departs from the letter of Appendix A in three places. Validation
has no random bit generator, so `with_seed` uses the
hardened test where A.1.1.3 calls for C.3's tests with random bases. Seeds are
byte strings, so `seedlen` is a multiple of 8. A.1.1.3's steps run in another
order with the same verdict: the hash-only comparison with $p$ comes before
any primality test on $p$. Validation repeats the generator's search for $p$
and costs about as much as generation.

`new` checks, in this order: the size bounds, $q < p$, $q$ and $p$ prime by
the hardened test, $q \mid p - 1$, $1 < g < p$ and $g^q \equiv 1 \pmod p$.
Nothing in a seedless set shows how it was generated.

The toy generators (`Dsa::generate_toy_params`, `Dh::generate_toy_params`,
`ElGamal::generate_toy`) follow no standard. They accept 19 to 1023 bits,
`None` otherwise, so that no size FIPS 186-4 defines goes through them. The
subgroup order has $\mathrm{clamp}(\lfloor bits/4 \rfloor, 16, 256)$ bits,
$p = kq + 1$ for a random even $k$, and $g = h^k \bmod p$ for a random $h$.
They keep no seed.

Parameter generation does not terminate on a generator that returns one seed
forever when that seed yields no primes: A.1.1.2 draws again.

### DSA

Source: `dsa.rs`. Specification: [FIPS 186-4](pubs/fips186-4.pdf) §4.
[FIPS 186-5](pubs/fips186-5.pdf) does not specify DSA and approves it only
for verifying signatures.

```math
r = (g^k \bmod p) \bmod q,\qquad s = k^{-1}(z + xr) \bmod q
```

```math
w = s^{-1} \bmod q,\quad u_1 = zw \bmod q,\quad u_2 = rw \bmod q,\quad
\text{accept when } (g^{u_1} y^{u_2} \bmod p) \bmod q = r
```

$z$ is the leftmost $\min(N, outlen)$ bits of the digest, $N = \mathrm{bits}(q)$
(§4.6; `digest_to_scalar` in `rfc6979.rs`).

```text
Dsa::generate_params<R: Csprng>(rng: &mut R, size: FfcParameterSize, hash: FfcHash) -> Option<DsaParams>
Dsa::generate_toy_params<R: Csprng>(rng: &mut R, bits: usize) -> Option<DsaParams>
Dsa::generate<R: Csprng>(params: &DsaParams, rng: &mut R) -> (DsaPublicKey, DsaPrivateKey)
Dsa::with_secret_exponent(params: &DsaParams, secret: &BigUint) -> Option<(DsaPublicKey, DsaPrivateKey)>
Dsa::from_secret_exponent(prime: &BigUint, subgroup_order: &BigUint, generator: &BigUint, secret: &BigUint) -> Option<(DsaPublicKey, DsaPrivateKey)>

DsaPrivateKey::sign_message<H: Digest>(&self, message: &[u8]) -> Option<DsaSignature>
DsaPrivateKey::sign_message_with_rng<H: Digest, R: Csprng>(&self, message: &[u8], rng: &mut R) -> Option<DsaSignature>
DsaPrivateKey::sign_digest<H: Digest>(&self, digest: &[u8]) -> Option<DsaSignature>
DsaPrivateKey::sign_digest_with_rng<R: Csprng>(&self, digest: &[u8], rng: &mut R) -> Option<DsaSignature>
DsaPrivateKey::sign_digest_with_nonce(&self, digest: &[u8], nonce: &BigUint) -> Option<DsaSignature>
DsaPublicKey::verify_message<H: Digest>(&self, message: &[u8], signature: &DsaSignature) -> bool
DsaPublicKey::verify(&self, digest: &[u8], signature: &DsaSignature) -> bool
DsaPublicKey::verify_digest_scalar(&self, hash: &BigUint, signature: &DsaSignature) -> bool

DsaPublicKey::from_public_component(params: &DsaParams, y: BigUint) -> Option<DsaPublicKey>
DsaPublicKey::params(&self) -> Option<DsaParams>
DsaPrivateKey::params(&self) -> DsaParams
DsaPrivateKey::to_public_key(&self) -> DsaPublicKey
DsaSignature::r(&self) -> &BigUint
DsaSignature::s(&self) -> &BigUint
DsaSignature::to_der(&self) -> Vec<u8>
DsaSignature::from_der(der: &[u8]) -> Option<DsaSignature>
```

Each signer has a `*_bytes` form that returns the `Dss-Sig-Value`, and
`verify_bytes` and `verify_message_bytes` read one. Keys have `modulus`,
`subgroup_order`, `generator`, and `public_component` or `exponent`.

| Entry point | Per-message secret $k$ | Standing |
|---|---|---|
| `sign_message_with_rng`, `sign_digest_with_rng` | uniform on $[1, q-1]$ | the distribution of FIPS 186-4 B.2.2 |
| `sign_message`, `sign_digest` | [RFC 6979](pubs/rfc6979-deterministic-dsa-ecdsa.pdf) §3.2 with HMAC over `H` | not an approved method of FIPS 186-4 B.2; the signatures verify under §4.7 |
| `sign_digest_with_nonce` | the caller's | for fixed vectors; a repeated $k$ reveals $x$ |

`Dsa::generate` draws $x$ uniformly from $[1, q-1]$, the distribution of
B.1.2. In `sign_digest::<H>`, `H` is the HMAC hash of RFC 6979 §3.2, which
specifies the hash that produced the digest.

| Operation | Returns `None` or `false` when |
|---|---|
| `with_secret_exponent`, `from_secret_exponent` | $x \notin [1, q-1]$, or the group fails `DsaParams::new` |
| `sign_digest_with_nonce` | the digest is empty, $k \notin [1, q-1]$, $r = 0$ or $s = 0$ |
| the other signers | the digest is empty, or `MAX_NONCE_DRAWS` (64) candidates in a row gave $r = 0$ or $s = 0$ |
| `verify` | the digest is empty; $r$ or $s$ outside $[1, q-1]$ (§4.7 step 1); the equation fails |
| `DsaSignature::from_der` | not strict DER, not two integers, or a zero component. The range against $q$ is checked at verification |
| `from_public_component`, public-key parsers | $y \le 1$, $y \ge p$ or $y^q \not\equiv 1 \pmod p$ |
| `DsaPublicKey::params` | the key's group fails the hardened validation. A parsed public key has had the fixed-base test only |

`verify_digest_scalar` takes $z$ directly and does not refuse $z = 0$, under
which the pair $r = s = (y \bmod p) \bmod q$ verifies from the public key
alone. A key carries $(p, q, g)$ and no seed record, so the parameters
extracted from a key have none.
`DsaParams::to_der` writes `Dss-Parms`, which has no field for the seed
record.

```rust
use cryptography::vt::{
    BigUint, Dsa, DsaParams, DsaPrivateKey, DsaPublicKey, DsaSignature, FfcHash, FfcParameterSize,
    FfcSeed,
};
use cryptography::{CtrDrbgAes256, Sha256};

let mut rng = CtrDrbgAes256::new(&[0x22; 48]);
let params = Dsa::generate_params(&mut rng, FfcParameterSize::L2048N224, FfcHash::Sha256)
    .expect("SHA-256 is at least N = 224 bits");
assert_eq!(params.modulus().bits(), 2048);
assert_eq!(params.subgroup_order().bits(), 224);
// SHA-224 is shorter than N = 256.
assert!(Dsa::generate_params(&mut rng, FfcParameterSize::L2048N256, FfcHash::Sha224).is_none());

// A third party validates by A.1.1.3 and A.2.4. A wrong counter is refused.
let seed = params.seed().expect("generated parameters keep their seed record");
assert_eq!((seed.seedlen(), seed.index()), (224, 1));
let (p, q, g) = (params.modulus(), params.subgroup_order(), params.generator());
let forged = FfcSeed::new(seed.hash(), seed.domain_parameter_seed(), seed.counter() + 1, 1);
assert!(DsaParams::with_seed(p.clone(), q.clone(), g.clone(), forged).is_none());
assert_eq!(DsaParams::from_key_blob(&params.to_key_blob()), Some(params.clone()));

let (public, private) = Dsa::generate(&params, &mut rng);
let signature = private.sign_message::<Sha256>(b"message").expect("signature");
assert!(public.verify_message::<Sha256>(b"message", &signature));
assert!(!public.verify_message::<Sha256>(b"changed", &signature));
// RFC 6979 signatures are a function of the key and the message.
assert_eq!(private.sign_message::<Sha256>(b"message"), Some(signature.clone()));

// Dss-Sig-Value, then the key containers.
let der = signature.to_der();
assert_eq!(DsaSignature::from_der(&der), Some(signature));
assert!(public.verify_message_bytes::<Sha256>(b"message", &der));
assert!(DsaSignature::from_der(&der[..der.len() - 1]).is_none());
assert_eq!(DsaPublicKey::from_spki_der(&public.to_spki_der()), Some(public.clone()));
assert_eq!(DsaPrivateKey::from_pkcs8_pem(&private.to_pkcs8_pem()), Some(private.clone()));

// Refusals: a nonce outside [1, q - 1], and a public value outside the subgroup.
assert!(private.sign_digest_with_nonce(&[1; 32], &BigUint::zero()).is_none());
assert!(private.sign_digest_with_nonce(&[1; 32], q).is_none());
assert!(DsaPublicKey::from_public_component(&params, p.sub(&BigUint::one())).is_none());
```

### Finite-field Diffie-Hellman

Source: `dh.rs`. Specification:
[SP 800-56A Rev. 3](pubs/sp800-56a-r3.pdf).

```math
y = g^x \bmod p,\qquad z = y_{\mathrm{peer}}^{\,x} \bmod p
```

```text
Dh::generate_params<R: Csprng>(rng: &mut R, size: FfcParameterSize, hash: FfcHash) -> Option<DhParams>
Dh::generate_toy_params<R: Csprng>(rng: &mut R, bits: usize) -> Option<DhParams>
Dh::generate<R: Csprng>(params: &DhParams, rng: &mut R) -> (DhPublicKey, DhPrivateKey)
Dh::with_secret_exponent(params: &DhParams, secret: &BigUint) -> Option<(DhPublicKey, DhPrivateKey)>
Dh::from_secret_exponent(prime: &BigUint, subgroup_order: &BigUint, generator: &BigUint, secret: &BigUint) -> Option<(DhPublicKey, DhPrivateKey)>

DhPrivateKey::agree_element(&self, peer: &DhPublicKey) -> Option<BigUint>
DhPublicKey::from_public_component(params: &DhParams, y: BigUint) -> Option<DhPublicKey>
DhPublicKey::params(&self) -> Option<DhParams>
DhPrivateKey::params(&self) -> DhParams
DhPrivateKey::to_public_key(&self) -> DhPublicKey
```

`Dh::generate_params` produces what §5.5.1.1 calls FIPS 186-type parameters,
by FIPS 186-4 A.1.1.2 and A.2.3 with index 2, and only at that section's
parameter-size sets FB `(2048, 224)` and FC `(2048, 256)`. It returns `None`
for `L1024N160` and `L3072N256`. The same section says FIPS 186-type
parameters should be used only for backward compatibility and requires an
approved safe-prime group of Appendix D above 112 bits of security. Those
groups are not implemented. `Dh::generate` draws $x$ uniformly from
$[1, q-1]$, the distribution of §5.6.1.1.4.

`agree_element` is the FFC DH primitive of §5.7.1.1. It returns `None` when

- the peer's $(p, q, g)$ differ from this key's,
- the peer's $y$ fails $1 < y < p$ and $y^q \equiv 1 \pmod p$, the full
  public-key validation of §5.6.2.3.1, or
- $z \le 1$ or $z = p - 1$ (§5.7.1.1 step 2).

The public-key parsers and `from_public_component` apply the same membership
check, so a `DhPublicKey` is always in the subgroup.

The result is the integer $z$. SP 800-56A's shared secret $Z$ is $z$ as a byte
string of the length of $p$ (Appendix C.1): use
`z.to_be_bytes_padded(len)`. `to_be_bytes` drops leading zero bytes and is not
that conversion. No KDF is applied.

`DhParams::to_der` writes X9.42 `DomainParameters` in the order $p$, $g$, $q$,
with `ValidationParms` (the seed and counter) when a seed record is present.
`ValidationParms` has no field for the hash or the index, so `from_der` checks
its shape and returns parameters without a seed record. A present `j` must
satisfy $p = jq + 1$.

```rust
use cryptography::vt::{BigUint, Dh, DhParams, DhPublicKey, FfcHash, FfcParameterSize};
use cryptography::CtrDrbgAes256;

let mut rng = CtrDrbgAes256::new(&[0x33; 48]);
let params = Dh::generate_params(&mut rng, FfcParameterSize::L2048N256, FfcHash::Sha256)
    .expect("set FC with a 256-bit hash");
assert!(Dh::generate_params(&mut rng, FfcParameterSize::L3072N256, FfcHash::Sha256).is_none());

let (alice_public, alice_private) = Dh::generate(&params, &mut rng);
let (bob_public, bob_private) = Dh::generate(&params, &mut rng);

// The public key travels as a SubjectPublicKeyInfo and is validated on arrival.
let received = DhPublicKey::from_spki_der(&bob_public.to_spki_der()).expect("in the subgroup");
let z_alice = alice_private.agree_element(&received).expect("same group");
let z_bob = bob_private.agree_element(&alice_public).expect("same group");
assert_eq!(z_alice, z_bob);
// SP 800-56A Appendix C.1: Z has the byte length of p.
assert_eq!(z_alice.to_be_bytes_padded(256).len(), 256);

// p - 1 has order 2, outside the subgroup of odd order q.
let p_minus_one = params.modulus().sub(&BigUint::one());
assert!(DhPublicKey::from_public_component(&params, p_minus_one).is_none());

// A key from another group is refused.
let other = Dh::generate_toy_params(&mut rng, 512).expect("19 to 1023 bits");
let (stranger, _) = Dh::generate(&other, &mut rng);
assert!(alice_private.agree_element(&stranger).is_none());

// DomainParameters has no room for the hash and index: no seed record survives.
assert!(params.seed().is_some());
let reread = DhParams::from_der(&params.to_der()).expect("valid group");
assert!(reread.seed().is_none());
assert_eq!(reread.modulus(), params.modulus());
```

### ElGamal

Source: `elgamal.rs`. Specification: [ElGamal (1985)](pubs/elgamal-1985.pdf)
§II. No NIST standard specifies ElGamal encryption.

```math
b = g^a \bmod p,\qquad \gamma = g^k \bmod p,\qquad \delta = m \cdot b^k \bmod p,\qquad
m = \gamma^{\,t-a} \cdot \delta \bmod p
```

$t$ is the key's exponent modulus: $p - 1$ or the subgroup order $q$. The code
multiplies by $\gamma^{t-a}$ and computes no modular inverse.

A key has one of two group shapes, named by its exponent bound.

| Shape | Built by | Group checks |
|---|---|---|
| bound $p - 1$: the paper's prime $p$ with a primitive $g$ | `ElGamal::from_secret_exponent` | $p$ a safe prime ($p$ and $q = (p-1)/2$ prime, $p$ of at most 16,384 bits); $1 < g < p - 1$ and $g^q \ne 1$; $1 \le a \le p - 2$ and $a \ne q$ |
| bound $q$: a subgroup of prime order $q$ | `ElGamal::generate` (FIPS 186-4 A.1.1.2 and A.2.3, index 2), `ElGamal::generate_toy` | the size bounds; $g$, $b$ and every $\gamma$ decrypted must satisfy $x^q \equiv 1 \pmod p$ |

A safe prime is required for the first shape because recognizing a primitive
root needs the factorization of $p - 1$.

```text
ElGamal::from_secret_exponent(prime: &BigUint, generator: &BigUint, secret: &BigUint) -> Option<(ElGamalPublicKey, ElGamalPrivateKey)>
ElGamal::generate<R: Csprng>(rng: &mut R, size: FfcParameterSize, hash: FfcHash) -> Option<(ElGamalPublicKey, ElGamalPrivateKey)>
ElGamal::generate_toy<R: Csprng>(rng: &mut R, bits: usize) -> Option<(ElGamalPublicKey, ElGamalPrivateKey)>

ElGamalPublicKey::encrypt_with_nonce(&self, message: &BigUint, ephemeral: &BigUint) -> Option<ElGamalCiphertext>
ElGamalPublicKey::encrypt<R: Csprng>(&self, message: &[u8], rng: &mut R) -> Option<ElGamalCiphertext>
ElGamalPublicKey::encrypt_bytes<R: Csprng>(&self, message: &[u8], rng: &mut R) -> Option<Vec<u8>>
ElGamalPrivateKey::decrypt_raw(&self, ciphertext: &ElGamalCiphertext) -> Option<BigUint>
ElGamalPrivateKey::decrypt(&self, ciphertext: &ElGamalCiphertext) -> Option<Vec<u8>>
ElGamalPrivateKey::decrypt_bytes(&self, ciphertext: &[u8]) -> Option<Vec<u8>>

ElGamalPublicKey:   modulus()  generator()  public_component()  ephemeral_exclusive_bound()
ElGamalPrivateKey:  modulus()  exponent()  exponent_modulus()
ElGamalCiphertext:  gamma()  delta()  to_key_blob()  from_key_blob(blob: &[u8]) -> Option<Self>
```

| Operation | Refuses |
|---|---|
| `encrypt_with_nonce` | $m = 0$ or $m \ge p$; $k = 0$ or $k \ge$ the bound; under a safe-prime key $k = q$, the one nonce that gives $\gamma = p - 1$ and $\delta = \pm m$ |
| `encrypt`, `encrypt_bytes` | a byte string whose integer is 0 or at least $p$; 64 refused nonces in a row |
| `decrypt_raw`, `decrypt`, `decrypt_bytes` | $\gamma \le 1$ or $\gamma \ge p - 1$; $\delta = 0$ or $\delta \ge p$; under a subgroup key a $\gamma$ with $\gamma^q \not\equiv 1$ |
| `ElGamalCiphertext::from_key_blob` | not two integers, or a zero component |

A byte message is carried as the integer it encodes. Any message of at most
$\lfloor (\mathrm{bits}(p) - 1)/8 \rfloor$ bytes fits. An empty or all-zero
message encodes 0 and is refused. Leading zero bytes do not survive:
`[0x00, 0x12]` decrypts to `[0x12]`.

This is the raw map. It is malleable, since $(\gamma, c\delta)$ decrypts to
$cm$, and every ciphertext publishes a class of the message. Under a subgroup
key $\delta^q = m^q$ gives the coset of $m$. Under a safe-prime key the
quadratic characters are public: $\chi(m) = \chi(\delta)$ when $\chi(b) = 1$
and $\chi(m) = \chi(\delta)\chi(\gamma)$ otherwise. The test
`raw_ciphertexts_publish_the_message_class` checks both identities. The crate
provides [HPKE](#hpke) for message encryption.

An ElGamal key has no place for a FIPS 186-4 seed record, so the group of a
generated key cannot be revalidated from the key. The private key holds
$(p, t, a)$ and no generator, so it cannot produce its public key.

```rust
use cryptography::vt::{BigUint, ElGamal, ElGamalCiphertext, ElGamalPublicKey, MontgomeryContext};
use cryptography::CtrDrbgAes256;

let n = BigUint::from_u64;
// The paper's shape with small numbers: p = 23 = 2*11 + 1, g = 5, a = 7.
let (public, private) = ElGamal::from_secret_exponent(&n(23), &n(5), &n(7)).expect("safe prime");
assert_eq!(public.public_component(), &n(17)); // 5^7 mod 23
let ciphertext = public.encrypt_with_nonce(&n(10), &n(3)).expect("m and k in range");
assert_eq!((ciphertext.gamma(), ciphertext.delta()), (&n(10), &n(2)));
assert_eq!(private.decrypt_raw(&ciphertext), Some(n(10)));

// Refused: a non-primitive generator, m = 0, and the nonce k = q = 11.
assert!(ElGamal::from_secret_exponent(&n(23), &n(2), &n(7)).is_none()); // 2 has order 11
assert!(public.encrypt_with_nonce(&n(0), &n(3)).is_none());
assert!(public.encrypt_with_nonce(&n(10), &n(11)).is_none());

// A generated key works in a subgroup of prime order q.
let mut rng = CtrDrbgAes256::new(&[0x44; 48]);
let (public, private) = ElGamal::generate_toy(&mut rng, 512).expect("19 to 1023 bits");
let q = public.ephemeral_exclusive_bound().clone();
assert_eq!(q.bits(), 128);
let blob = public.encrypt_bytes(b"raw group element", &mut rng).expect("below p");
assert_eq!(private.decrypt_bytes(&blob).as_deref(), Some(&b"raw group element"[..]));
assert_eq!(ElGamalPublicKey::from_key_blob(&public.to_key_blob()), Some(public.clone()));

// Malleable: under one nonce, the encryption of 2m is (gamma, 2 * delta).
let one = public.encrypt_with_nonce(&n(21), &n(1234)).unwrap();
let two = public.encrypt_with_nonce(&n(42), &n(1234)).unwrap();
assert_eq!(two.gamma(), one.gamma());
assert_eq!(two.delta(), &one.delta().add(one.delta()).rem(public.modulus()));

// The ciphertext blob is SEQUENCE { gamma, delta }. A zero component does not parse.
let sequence = |gamma: u8, delta: u8| [0x30, 0x06, 0x02, 0x01, gamma, 0x02, 0x01, delta];
assert!(ElGamalCiphertext::from_key_blob(&sequence(3, 5)).is_some());
assert!(ElGamalCiphertext::from_key_blob(&sequence(0, 5)).is_none());
// gamma = 3 is outside the subgroup of order q, so decryption refuses it.
let outside = ElGamalCiphertext::from_key_blob(&sequence(3, 5)).unwrap();
let field = MontgomeryContext::new(public.modulus()).expect("odd modulus");
assert_ne!(field.pow(outside.gamma(), &q), n(1));
assert!(private.decrypt_raw(&outside).is_none());
```

### Paillier

Source: `paillier.rs`. Specification:
[Paillier (1999)](pubs/paillier-1999.pdf) §4, Scheme 1. The fast-decryption
variant, Scheme 3, is not implemented.

```math
c = \zeta^m r^n \bmod n^2,\qquad
m = L(c^{\lambda} \bmod n^2)\cdot u \bmod n,\qquad
L(x) = \frac{x - 1}{n},\qquad u = L(\zeta^{\lambda} \bmod n^2)^{-1} \bmod n
```

with $n = pq$ and $\lambda = \mathrm{lcm}(p-1, q-1)$. The source calls the
paper's base $g$ `zeta`. Ciphertexts are plain `BigUint` values in $[0, n^2)$.

```text
Paillier::generate<R: Csprng>(rng: &mut R, bits: usize) -> Option<(PaillierPublicKey, PaillierPrivateKey)>
Paillier::from_primes(p: &BigUint, q: &BigUint) -> Option<(PaillierPublicKey, PaillierPrivateKey)>
Paillier::from_primes_with_base(p: &BigUint, q: &BigUint, base: &BigUint) -> Option<(PaillierPublicKey, PaillierPrivateKey)>

PaillierPublicKey::encrypt_with_nonce(&self, message: &BigUint, nonce: &BigUint) -> Option<BigUint>
PaillierPublicKey::encrypt<R: Csprng>(&self, message: &[u8], rng: &mut R) -> Option<BigUint>
PaillierPublicKey::encrypt_bytes<R: Csprng>(&self, message: &[u8], rng: &mut R) -> Option<Vec<u8>>
PaillierPublicKey::add_ciphertexts(&self, lhs: &BigUint, rhs: &BigUint) -> Option<BigUint>
PaillierPublicKey::rerandomize<R: Csprng>(&self, ciphertext: &BigUint, rng: &mut R) -> Option<BigUint>
PaillierPrivateKey::decrypt_raw(&self, ciphertext: &BigUint) -> Option<BigUint>
PaillierPrivateKey::decrypt(&self, ciphertext: &BigUint) -> Option<Vec<u8>>
PaillierPrivateKey::decrypt_bytes(&self, ciphertext: &[u8]) -> Option<Vec<u8>>

PaillierPublicKey:   modulus()  generator()  max_plaintext_exclusive()
PaillierPrivateKey:  modulus()  lambda()  decryption_factor()
```

`generate` and `from_primes` use the base $\zeta = n + 1$. `generate` takes
`bits` of at least 8 (`MIN_GENERATED_BITS`) and gives $p$ half of them and $q$
the rest.

| Operation | Refuses |
|---|---|
| `from_primes_with_base` | equal or composite primes; $\gcd(n, (p-1)(q-1)) \ne 1$; a base that reduces modulo $n^2$ to at most 1; a base that is not a unit modulo $n$; a base for which $L(\zeta^{\lambda} \bmod n^2)$ has no inverse modulo $n$ |
| `encrypt_with_nonce` | $m \ge n$; a nonce that is 0, at least $n$, or shares a factor with $n$ |
| `add_ciphertexts`, `rerandomize`, `decrypt_raw` | an input at or above $n^2$ |

`add_ciphertexts` multiplies modulo $n^2$, and the product decrypts to
$m_1 + m_2 \bmod n$. `rerandomize` multiplies by $r^n$, an encryption of zero.
`decrypt_raw` does not panic on any input below $n^2$: a value that shares a
factor with $n$ is not a ciphertext and decrypts to an unspecified value.

The scheme is malleable by construction, so a decryptor exposed to chosen
ciphertexts is a plaintext oracle. `decrypt` returns the integer's shortest
big-endian form: leading zero bytes of a message do not survive, and the
integer 0 comes back as the single byte `00`.

A private-key blob `[n, lambda, u]` holds no primes. Its parser checks $n$ odd,
$\lambda$ even with $1 < \lambda < n$ and $\gcd(\lambda, n) = 1$, $u$ a unit
modulo $n$, and $2^{n\lambda} \equiv 1 \pmod{n^2}$. It cannot tie $u$ to
$\lambda$, because the base is not in the blob.

```rust
use cryptography::vt::{BigUint, Paillier, PaillierPrivateKey};
use cryptography::CtrDrbgAes256;

let n = BigUint::from_u64;
let mut rng = CtrDrbgAes256::new(&[0x55; 48]);
let (public, private) = Paillier::generate(&mut rng, 512).expect("at least 8 bits");

// Enc(20) * Enc(22) mod n^2 decrypts to 42.
let twenty = public.encrypt_with_nonce(&n(20), &n(3)).expect("m < n, nonce a unit");
let twenty_two = public.encrypt_with_nonce(&n(22), &n(5)).expect("m < n, nonce a unit");
let sum = public.add_ciphertexts(&twenty, &twenty_two).expect("both below n^2");
assert_eq!(private.decrypt_raw(&sum), Some(n(42)));

// Rerandomizing changes the ciphertext and keeps the plaintext.
let fresh = public.rerandomize(&sum, &mut rng).expect("below n^2");
assert_ne!(fresh, sum);
assert_eq!(private.decrypt_raw(&fresh), Some(n(42)));

// Bytes, and the private-key blob.
let blob = public.encrypt_bytes(b"tally", &mut rng).expect("below n");
let restored = PaillierPrivateKey::from_key_blob(&private.to_key_blob()).expect("consistent");
assert_eq!(restored.decrypt_bytes(&blob).as_deref(), Some(&b"tally"[..]));

// Refused: a ciphertext at or above n^2, a plaintext at or above n.
let n_squared = public.modulus().mul(public.modulus());
assert!(private.decrypt_raw(&n_squared).is_none());
assert!(public.encrypt_with_nonce(public.modulus(), &n(3)).is_none());

// A base must be a unit modulo n. With p = 5, q = 7: n + 1 = 36 is, 5 is not.
assert!(Paillier::from_primes_with_base(&n(5), &n(7), &n(36)).is_some());
assert!(Paillier::from_primes_with_base(&n(5), &n(7), &n(5)).is_none());
```

### Rabin

Source: `rabin.rs`. Specification:
[Rabin (1979)](pubs/rabin-1979-digitalized-signatures-and-public-key-functions.pdf)
for the squaring map. The redundancy that selects the root is defined by this
crate.

```math
c = \bigl(m \cdot 2^{128} + T + \lfloor n/2 \rfloor\bigr)^2 \bmod n,\qquad n = pq,\qquad p \equiv q \equiv 3 \pmod 4
```

$T$ is the constant `TAG`, the first 128 bits of
`SHA-256("cryptography-rs Rabin redundancy tag")`. Decryption computes
$c^{(p+1)/4} \bmod p$ and $c^{(q+1)/4} \bmod q$, combines them into the four
square roots $x, -x, y, -y$ modulo $n$, and returns the message of the first
root in that order that lies in $[\lfloor n/2 \rfloor, n)$ and carries $T$ in
its low 128 bits.

```text
Rabin::generate<R: Csprng>(rng: &mut R, bits: usize) -> Option<(RabinPublicKey, RabinPrivateKey)>
Rabin::from_primes(p: &BigUint, q: &BigUint) -> Option<(RabinPublicKey, RabinPrivateKey)>
Rabin::MIN_GENERATED_BITS: usize = 140

RabinPublicKey::encrypt_raw(&self, message: &BigUint) -> Option<BigUint>
RabinPublicKey::encrypt(&self, message: &[u8]) -> Option<BigUint>
RabinPublicKey::encrypt_bytes(&self, message: &[u8]) -> Option<Vec<u8>>
RabinPrivateKey::decrypt_raw(&self, ciphertext: &BigUint) -> Option<BigUint>
RabinPrivateKey::decrypt(&self, ciphertext: &BigUint) -> Option<Vec<u8>>
RabinPrivateKey::decrypt_bytes(&self, ciphertext: &[u8]) -> Option<Vec<u8>>

RabinPublicKey:   modulus()
RabinPrivateKey:  p()  q()
```

| Operation | Refuses |
|---|---|
| `from_primes` | equal or composite primes, a prime not congruent to 3 modulo 4 |
| `generate` | `bits` below 140, where no one-byte message fits |
| `encrypt_raw`, `encrypt`, `encrypt_bytes` | a message whose tagged payload is not below $n$. Any message of at most $\lfloor (\mathrm{bits}(n) - 130)/8 \rfloor$ bytes fits |
| `decrypt_raw`, `decrypt`, `decrypt_bytes` | a ciphertext none of whose four roots qualifies |

A root other than the one the sender squared reveals a factor of $n$ through
a gcd. The tag is what keeps the decryptor from returning one: a wrong root
carries it with probability about $2^{-128}$.

### Cocks

Source: `cocks.rs`. Specification: the
[CESG note of 20 November 1973](pubs/cocks-1973-note-on-non-secret-encryption.pdf).

```math
c = m^n \bmod n,\qquad n = pq,\qquad \pi = p^{-1} \bmod (q-1),\qquad m = c^{\pi} \bmod q
```

Modulo $q$, $c^{\pi} = m^{pq\pi}$ and $pq\pi \equiv q \equiv 1 \pmod{q-1}$, so
Fermat's theorem gives $m$. The note recovers the message modulo both primes.
This code stores $\pi$ and $q$ only and recovers modulo $q$, so a plaintext
must be below $q$.

```text
Cocks::generate<R: Csprng>(rng: &mut R, bits: usize) -> Option<(CocksPublicKey, CocksPrivateKey)>
Cocks::from_primes(p: &BigUint, q: &BigUint) -> Option<(CocksPublicKey, CocksPrivateKey)>

CocksPublicKey::max_plaintext_exclusive(&self) -> BigUint       // floor(sqrt(n))
CocksPublicKey::encrypt_raw(&self, message: &BigUint) -> BigUint
CocksPublicKey::encrypt(&self, message: &[u8]) -> Option<BigUint>
CocksPublicKey::encrypt_bytes(&self, message: &[u8]) -> Option<Vec<u8>>
CocksPrivateKey::decrypt_raw(&self, ciphertext: &BigUint) -> BigUint
CocksPrivateKey::decrypt(&self, ciphertext: &BigUint) -> Vec<u8>
CocksPrivateKey::decrypt_bytes(&self, ciphertext: &[u8]) -> Option<Vec<u8>>

CocksPublicKey:   modulus()
CocksPrivateKey:  exponent()  q()
```

`from_primes` requires $p < q$, both hardened probable primes, and $p$
invertible modulo $q - 1$. `generate` takes `bits` of at least 8. The byte
wrappers accept a message only when its integer is below
$\lfloor \sqrt{n} \rfloor$, a public bound that is below $q$ because $p < q$.
`encrypt_raw` and `decrypt_raw` apply the maps to any integer and refuse
nothing; `decrypt_raw` returns a value in $[0, q)$. `decrypt_bytes` returns
`None` only when the blob does not decode.

### Schmidt-Samoa

Source: `schmidt_samoa.rs`. Specification:
[Schmidt-Samoa (2005)](pubs/schmidt-samoa.pdf), Theorem 2.

```math
c = m^n \bmod n,\qquad n = p^2 q,\qquad d = n^{-1} \bmod \mathrm{lcm}(p-1, q-1),\qquad m = c^d \bmod pq
```

The paper takes $d$ as the inverse modulo $\varphi(pq)$. The inverse modulo
$\mathrm{lcm}(p-1, q-1)$ inverts the same map. The paper's index set requires
$p$ and $q$ of equal bit length, which `from_primes` does not check. The
source calls $pq$ `gamma`.

```text
SchmidtSamoa::generate<R: Csprng>(rng: &mut R, bits: usize) -> Option<(SchmidtSamoaPublicKey, SchmidtSamoaPrivateKey)>
SchmidtSamoa::from_primes(p: &BigUint, q: &BigUint) -> Option<(SchmidtSamoaPublicKey, SchmidtSamoaPrivateKey)>

SchmidtSamoaPublicKey::max_plaintext_exclusive(&self) -> BigUint     // floor(sqrt(n))
SchmidtSamoaPublicKey::encrypt_raw(&self, message: &BigUint) -> BigUint
SchmidtSamoaPublicKey::encrypt(&self, message: &[u8]) -> Option<BigUint>
SchmidtSamoaPublicKey::encrypt_bytes(&self, message: &[u8]) -> Option<Vec<u8>>
SchmidtSamoaPrivateKey::decrypt_raw(&self, ciphertext: &BigUint) -> BigUint
SchmidtSamoaPrivateKey::decrypt(&self, ciphertext: &BigUint) -> Vec<u8>
SchmidtSamoaPrivateKey::decrypt_bytes(&self, ciphertext: &[u8]) -> Option<Vec<u8>>

SchmidtSamoaPublicKey:   modulus()
SchmidtSamoaPrivateKey:  exponent()  gamma()
```

`from_primes` requires distinct hardened probable primes with $p \nmid q - 1$
and $q \nmid p - 1$. `generate` takes `bits` of at least 8 and gives $p$ a
third of them. The byte wrappers accept a message only when its integer is
below $\lfloor \sqrt{n} \rfloor$, which is below $pq$. The raw maps refuse
nothing.

Rabin, Cocks and Schmidt-Samoa are deterministic: equal messages give equal
ciphertexts. Cocks and Schmidt-Samoa are multiplicative. Each of the three
returns a decrypted message as the integer's shortest big-endian form.

```rust
use cryptography::vt::{BigUint, Cocks, Rabin, RabinPrivateKey, SchmidtSamoa};
use cryptography::CtrDrbgAes256;

let mut rng = CtrDrbgAes256::new(&[0x66; 48]);
let (rabin_public, rabin_private) = Rabin::generate(&mut rng, 512).expect("at least 140 bits");
let (cocks_public, cocks_private) = Cocks::generate(&mut rng, 512).expect("at least 8 bits");
let (ss_public, ss_private) = SchmidtSamoa::generate(&mut rng, 512).expect("at least 8 bits");

let message = b"three trapdoors";
let rabin_ct = rabin_public.encrypt_bytes(message).expect("fits under the tag");
let cocks_ct = cocks_public.encrypt_bytes(message).expect("below sqrt(n)");
let ss_ct = ss_public.encrypt_bytes(message).expect("below sqrt(n)");
assert_eq!(rabin_private.decrypt_bytes(&rabin_ct).as_deref(), Some(&message[..]));
assert_eq!(cocks_private.decrypt_bytes(&cocks_ct).as_deref(), Some(&message[..]));
assert_eq!(ss_private.decrypt_bytes(&ss_ct).as_deref(), Some(&message[..]));

// Deterministic: the same message gives the same ciphertext.
assert_eq!(rabin_public.encrypt_bytes(message), Some(rabin_ct));

// Rabin: a ciphertext that is not a tagged square is refused.
let ciphertext = rabin_public.encrypt(message).unwrap();
assert!(rabin_private.decrypt(&ciphertext.add(&BigUint::one())).is_none());

// Capacity. Rabin loses 130 bits to the tag and the half-modulus offset.
let rabin_capacity = (rabin_public.modulus().bits() - 130) / 8;
assert!(rabin_public.encrypt(&vec![0xff; rabin_capacity]).is_some());
assert!(rabin_public.encrypt(&vec![0xff; rabin_capacity + 2]).is_none());
assert!(cocks_public.encrypt(&[0xff; 64]).is_none()); // 512 bits is above sqrt(n)
assert!(ss_public.encrypt(&[0xff; 64]).is_none());

// Rabin's private blob carries the primes and is rebuilt from them.
let restored = RabinPrivateKey::from_key_blob(&rabin_private.to_key_blob()).expect("Blum primes");
assert_eq!(restored.p(), rabin_private.p());
assert!(Rabin::from_primes(&BigUint::from_u64(13), &BigUint::from_u64(7)).is_none()); // 13 = 1 mod 4
```

## Short-Weierstrass Curves

### Curve arithmetic and domain parameters

Source: `ec.rs`. Specifications:
[SEC 1 v2.0](pubs/sec1-v2-elliptic-curve-cryptography.pdf),
[SEC 2 v2.0](pubs/sec2-v2-recommended-elliptic-curve-domain-parameters.pdf),
[FIPS 186-4](pubs/fips186-4.pdf) Appendix D.

```math
y^2 = x^3 + ax + b \ \text{ over } \mathbb{F}_p,\qquad
y^2 + xy = x^3 + ax^2 + b \ \text{ over } \mathbb{F}_{2^m}
```

`CurveParams` has the public fields `p`, `a`, `b`, `n`, `h` (a `u64`), `gx`,
`gy` and `coord_len`. On a binary curve `p` holds the reduction polynomial as
a bit pattern. `AffinePoint` has the public fields `x`, `y` and `infinity`.

| Constructor | Curve | Field bits | `coord_len` | Cofactor $h$ |
|---|---|---|---|---|
| `p192()` | secp192r1, P-192 | 192 | 24 | 1 |
| `p224()` | secp224r1, P-224 | 224 | 28 | 1 |
| `p256()` | secp256r1, P-256 | 256 | 32 | 1 |
| `p384()` | secp384r1, P-384 | 384 | 48 | 1 |
| `p521()` | secp521r1, P-521 | 521 | 66 | 1 |
| `secp256k1()` | secp256k1 | 256 | 32 | 1 |
| `b163()`, `k163()` | sect163r2, sect163k1 | 163 | 21 | 2, 2 |
| `b233()`, `k233()` | sect233r1, sect233k1 | 233 | 30 | 2, 4 |
| `b283()`, `k283()` | sect283r1, sect283k1 | 283 | 36 | 2, 4 |
| `b409()`, `k409()` | sect409r1, sect409k1 | 409 | 52 | 2, 4 |
| `b571()`, `k571()` | sect571r1, sect571k1 | 571 | 72 | 2, 4 |

Each constructor returns a `CurveParams`, not an `Option`.

```text
CurveParams::new(field_prime, curve_a, curve_b, subgroup_order: BigUint, cofactor: u64, base_x, base_y: BigUint) -> Option<CurveParams>
CurveParams::new_binary(modulus_poly: BigUint, degree: usize, curve_a, curve_b, subgroup_order: BigUint, cofactor: u64, base_point: (BigUint, BigUint)) -> Option<CurveParams>
CurveParams::from_explicit(field: ExplicitField, curve_a, curve_b, subgroup_order: BigUint, cofactor: u64, base_x, base_y: BigUint) -> Option<CurveParams>
CurveParams::validate_domain_parameters(&self) -> bool
CurveParams::same_curve(&self, other: &CurveParams) -> bool
CurveParams::gf2m_degree(&self) -> Option<usize>

CurveParams::base_point(&self) -> AffinePoint
CurveParams::add(&self, p: &AffinePoint, q: &AffinePoint) -> AffinePoint
CurveParams::double(&self, p: &AffinePoint) -> AffinePoint
CurveParams::negate(&self, point: &AffinePoint) -> AffinePoint
CurveParams::scalar_mul(&self, point: &AffinePoint, k: &BigUint) -> AffinePoint
CurveParams::diffie_hellman(&self, private_scalar: &BigUint, public_point: &AffinePoint) -> AffinePoint
CurveParams::scalar_invert(&self, k: &BigUint) -> Option<BigUint>
CurveParams::random_scalar<R: Csprng>(&self, rng: &mut R) -> BigUint
CurveParams::generate_keypair<R: Csprng>(&self, rng: &mut R) -> (BigUint, AffinePoint)

CurveParams::is_on_curve(&self, point: &AffinePoint) -> bool
CurveParams::is_in_prime_subgroup(&self, point: &AffinePoint) -> bool
CurveParams::is_valid_public_point(&self, point: &AffinePoint) -> bool
CurveParams::encode_point(&self, point: &AffinePoint) -> Vec<u8>
CurveParams::encode_point_compressed(&self, point: &AffinePoint) -> Vec<u8>
CurveParams::decode_point(&self, bytes: &[u8]) -> Option<AffinePoint>

enum ExplicitField { Prime(BigUint), Binary { modulus: BigUint, degree: usize } }
AffinePoint::new(x: BigUint, y: BigUint) -> AffinePoint      AffinePoint::infinity()      .is_infinity()
```

**Three ways to obtain parameters.**

| Constructor | Checks | Use for |
|---|---|---|
| a named constructor | none needed | the sixteen curves above |
| `new`, `new_binary` | only what the arithmetic needs: $n > 1$, $p$ and $n$ odd; for a binary field an irreducible polynomial of the stated odd degree | parameters the caller vouches for |
| `from_explicit` | sizes first, then equality with a named curve or the full SEC 1 validation primitive | parameters from outside the process; every key-blob, PEM and XML decoder uses it |

`from_explicit` accepts parameters on one of the two grounds SEC 1 §3.1.1.2
and §3.1.2.2 give a party that did not generate them: they equal a named
curve field for field, or they pass `validate_domain_parameters`, which is
§3.1.1.2.1 over $\mathbb{F}_p$ and §3.1.2.2.1 over $\mathbb{F}_{2^m}$:

- the field size is one the primitive admits:
  $\lceil \log_2 p \rceil \in \{192, 224, 256, 384, 521\}$, or
  $m \in \{163, 233, 239, 283, 409, 571\}$ under a reduction polynomial of
  SEC 1 Table 1;
- $p$ and $n$ are prime by the hardened test;
- $a$, $b$, $G_x$, $G_y$ are reduced field elements;
- the curve is non-singular ($4a^3 + 27b^2 \not\equiv 0$, or $b \ne 0$) and
  $G$ is on it;
- $h = \lfloor (\sqrt{q} + 1)^2 / n \rfloor$ with $q$ the field size, and
  $h \le 2^{t/8}$ at the security level $t$ of that size;
- $nG = \mathcal{O}$;
- the curve is not anomalous, and $p^B \not\equiv 1 \pmod n$ for
  $1 \le B < 100$ over $\mathbb{F}_p$, $2^B \not\equiv 1 \pmod n$ for
  $1 \le B < 100m$ over $\mathbb{F}_{2^m}$.

Before any of that, `from_explicit` refuses a field size the primitive does
not admit, an unreduced coefficient or coordinate, and an $n$ more than two
bits longer than the field. P-256 with $-G$ as its base point is accepted by
validation. A 160-bit curve is refused whatever its properties.

**Points.** `encode_point` writes `04 || X || Y` (SEC 1 §2.3.3), each
coordinate in `coord_len` big-endian bytes. `encode_point_compressed` writes
`02 || X` or `03 || X`. Both write the single octet `00` for the point at
infinity. `decode_point` (§2.3.4) accepts those forms and returns `None` for
any other length or first octet, a coordinate that is not a reduced field
element, uncompressed coordinates off the curve, and a compressed $x$ with no
$y$ on the curve. Square roots come from `rump::modular::mod_sqrt`, which
serves every odd prime, and from the half-trace over $\mathbb{F}_{2^m}$.

`decode_point` returns $\mathcal{O}$ for `00`, as the standard directs, and it
returns points of order 2. Neither is a public key.
`is_valid_public_point` is the public-key validation of SEC 1 §3.2.2.1: not
$\mathcal{O}$, reduced coordinates, on the curve, and $nQ = \mathcal{O}$. Every
key decoder applies it. `is_on_curve` is weaker: the Jacobian formulas never
read $b$, so a point on another curve over the same field is multiplied as if
it were on this one.

**Implementation.** Over $\mathbb{F}_p$ points are in Jacobian coordinates on
Montgomery residues, and `scalar_mul` is a left-to-right fixed 4-bit window
(`PRIME_WINDOW_BITS`) with a 15-entry table and one inversion at the end.
Doubling uses the general-$a$ formula, with no special case for $a = -3$.
Over $\mathbb{F}_{2^m}$ points are in López-Dahab coordinates and `scalar_mul`
is left-to-right double-and-add.

```rust
use cryptography::vt::{
    b163, k233, p256, p384, p521, secp256k1, AffinePoint, BigUint, CurveParams, ExplicitField,
};

// The table above, checked.
for (curve, bits, coord_len, h) in [
    (p256(), 256, 32, 1),
    (p384(), 384, 48, 1),
    (p521(), 521, 66, 1),
    (secp256k1(), 256, 32, 1),
    (b163(), 163, 21, 2),
    (k233(), 233, 30, 4),
] {
    assert_eq!(curve.gf2m_degree().unwrap_or(curve.p.bits()), bits);
    assert_eq!((curve.coord_len, curve.h), (coord_len, h));
    assert!(curve.is_valid_public_point(&curve.base_point()));
    assert!(curve.scalar_mul(&curve.base_point(), &curve.n).is_infinity());
}

// SEC 1 point encodings on P-256.
let curve = p256();
let point = curve.scalar_mul(&curve.base_point(), &BigUint::from_u64(7));
let uncompressed = curve.encode_point(&point);
let compressed = curve.encode_point_compressed(&point);
assert_eq!((uncompressed.len(), compressed.len()), (65, 33));
assert_eq!(curve.decode_point(&uncompressed), Some(point.clone()));
assert_eq!(curve.decode_point(&compressed), Some(point.clone()));

// Refused by the decoder: a point off the curve, the hybrid form, a short string.
let mut off_curve = uncompressed.clone();
off_curve[64] ^= 1;
assert!(curve.decode_point(&off_curve).is_none());
let mut hybrid = uncompressed.clone();
hybrid[0] = 0x06;
assert!(curve.decode_point(&hybrid).is_none());
assert!(curve.decode_point(&uncompressed[..64]).is_none());

// The identity decodes, and is not a public key.
let identity = curve.decode_point(&[0x00]).expect("SEC 1 step 1");
assert!(identity.is_infinity());
assert!(curve.is_on_curve(&identity) && !curve.is_valid_public_point(&identity));

// Explicit parameters: P-256 under the base point -G passes the SEC 1
// primitive; the same parameters with another b do not.
let minus_g = curve.negate(&curve.base_point());
let explicit = |b: BigUint, g: &AffinePoint| {
    CurveParams::from_explicit(
        ExplicitField::Prime(curve.p.clone()),
        curve.a.clone(),
        b,
        curve.n.clone(),
        curve.h,
        g.x.clone(),
        g.y.clone(),
    )
};
let renamed = explicit(curve.b.clone(), &minus_g).expect("valid domain parameters");
assert!(!renamed.same_curve(&curve));
assert!(explicit(curve.b.add(&BigUint::one()), &minus_g).is_none());
```

### ECDSA

Source: `ecdsa.rs`. Specifications: [FIPS 186-5](pubs/fips186-5.pdf) §6.4,
SEC 1 v2.0 §4.1, [RFC 6979](pubs/rfc6979-deterministic-dsa-ecdsa.pdf).

```math
r = (kG)_x \bmod n,\qquad s = k^{-1}(z + rd) \bmod n
```

```math
w = s^{-1} \bmod n,\quad u_1 = zw \bmod n,\quad u_2 = rw \bmod n,\quad
\text{accept when } (u_1 G + u_2 Q)_x \bmod n = r
```

$z$ is the leftmost $\min(N, outlen)$ bits of the digest, $N = \mathrm{bits}(n)$
(§6.4.1 step 2, §6.4.2 step 2).

```text
Ecdsa::generate<R: Csprng>(curve: CurveParams, rng: &mut R) -> (EcdsaPublicKey, EcdsaPrivateKey)
Ecdsa::from_secret_scalar(curve: CurveParams, secret: &BigUint) -> Option<(EcdsaPublicKey, EcdsaPrivateKey)>

EcdsaPrivateKey::sign_message<H: Digest>(&self, message: &[u8]) -> Option<EcdsaSignature>
EcdsaPrivateKey::sign_message_with_rng<H: Digest, R: Csprng>(&self, message: &[u8], rng: &mut R) -> Option<EcdsaSignature>
EcdsaPrivateKey::sign_digest<H: Digest>(&self, digest: &[u8]) -> Option<EcdsaSignature>
EcdsaPrivateKey::sign_digest_with_rng<R: Csprng>(&self, digest: &[u8], rng: &mut R) -> Option<EcdsaSignature>
EcdsaPrivateKey::sign_digest_with_nonce(&self, digest: &[u8], nonce: &BigUint) -> Option<EcdsaSignature>
EcdsaPublicKey::verify_message<H: Digest>(&self, message: &[u8], signature: &EcdsaSignature) -> bool
EcdsaPublicKey::verify(&self, digest: &[u8], signature: &EcdsaSignature) -> bool
EcdsaPublicKey::verify_digest_scalar(&self, hash: &BigUint, signature: &EcdsaSignature) -> bool

EcdsaSignature::r(&self) -> &BigUint
EcdsaSignature::s(&self) -> &BigUint
EcdsaSignature::to_low_s(&self, curve: &CurveParams) -> EcdsaSignature
EcdsaSignature::to_der(&self) -> Vec<u8>
EcdsaSignature::from_der(der: &[u8]) -> Option<EcdsaSignature>

EcdsaPublicKey:   curve()  public_point()  to_wire_bytes()  from_wire_bytes(curve: CurveParams, bytes: &[u8]) -> Option<Self>
EcdsaPrivateKey:  curve()  private_scalar()  to_public_key()
```

Each signer has a `*_bytes` form that returns the `ECDSA-Sig-Value`, and
`verify_bytes` and `verify_message_bytes` read one.

| Entry point | Per-message secret $k$ |
|---|---|
| `sign_message`, `sign_digest` | RFC 6979 §3.2 with HMAC over `H`, the process FIPS 186-5 A.3.3 gives for deterministic ECDSA. A.3.3 specifies the hash that produced the digest as `H` |
| `sign_message_with_rng`, `sign_digest_with_rng` | uniform on $[1, n-1]$ by rejection sampling |
| `sign_digest_with_nonce` | the caller's; a repeated $k$ reveals $d$ |

`Ecdsa::generate` draws $d$ uniformly from $[1, n-1]$ by rejection sampling
(FIPS 186-5 A.2.2, SEC 1 §3.2.1).

Signing emits $s$ as §6.4.1 computes it, so deterministic signatures reproduce
the RFC 6979 vectors. $(r, n - s)$ verifies whenever $(r, s)$ does.
Verification follows §6.4.2 and accepts every $1 \le s < n$.
`to_low_s` returns the representative with $s \le (n-1)/2$ for protocols that
require one.

| Operation | Returns `None` or `false` when |
|---|---|
| `from_secret_scalar` | $d \notin [1, n-1]$, or $dG$ is not a valid public key |
| every signer | the digest is empty |
| `sign_digest_with_nonce` | $k \notin [1, n-1]$, $r = 0$ or $s = 0$ |
| the other signers | `MAX_NONCE_DRAWS` (64) candidates in a row gave $r = 0$ or $s = 0$ |
| `verify` | the digest is empty; $r$ or $s$ outside $[1, n-1]$; the sum $u_1 G + u_2 Q$ is $\mathcal{O}$; the equation fails |
| `EcdsaSignature::from_der` | not strict DER, not two integers, or a zero component |
| `from_wire_bytes` and every key decoder | a point that fails `is_valid_public_point`, the octet `00` included |

`verify_digest_scalar` takes $z$ directly and does not refuse $z = 0$. Under
$z \equiv 0 \pmod n$ the verification equation has solutions computable from
the public key alone. FIPS 186-5 leaves that case to the hash function.

```rust
use cryptography::vt::{p256, secp256k1, BigUint, Ecdsa, EcdsaPrivateKey, EcdsaPublicKey, EcdsaSignature};
use cryptography::{CtrDrbgAes256, Sha256};

let mut rng = CtrDrbgAes256::new(&[0x77; 48]);
let (public, private) = Ecdsa::generate(p256(), &mut rng);

let signature = private.sign_message::<Sha256>(b"message").expect("signature");
assert!(public.verify_message::<Sha256>(b"message", &signature));
assert!(!public.verify_message::<Sha256>(b"changed", &signature));
assert_eq!(private.sign_message::<Sha256>(b"message"), Some(signature.clone()));

// (r, s) and (r, n - s) both verify. Find a signature whose s is the high one.
let curve = public.curve();
let (text, high) = (0u8..=255)
    .map(|i| ([i], private.sign_message::<Sha256>(&[i]).unwrap()))
    .find(|(_, candidate)| &candidate.to_low_s(curve) != candidate)
    .expect("about half of all signatures have s > n/2");
let low = high.to_low_s(curve);
assert_eq!(low.s(), &curve.n.sub(high.s()));
assert!(public.verify_message::<Sha256>(&text, &high));
assert!(public.verify_message::<Sha256>(&text, &low));

// ECDSA-Sig-Value in strict DER.
let der = signature.to_der();
assert_eq!(EcdsaSignature::from_der(&der), Some(signature));
assert!(public.verify_message_bytes::<Sha256>(b"message", &der));
let mut trailing = der.clone();
trailing.push(0);
assert!(EcdsaSignature::from_der(&trailing).is_none());

// An empty digest is refused by signing and by verification.
assert!(private.sign_digest::<Sha256>(&[]).is_none());
assert!(!public.verify(&[], &low));

// Key encodings. The identity and a point on another curve are not keys.
let spki = public.to_spki_pem().expect("P-256 is a named curve");
let restored = EcdsaPublicKey::from_spki_pem(&spki).expect("RFC 5480");
assert_eq!(restored.public_point(), public.public_point());
let pkcs8 = private.to_pkcs8_der().expect("P-256 is a named curve");
let same = EcdsaPrivateKey::from_pkcs8_der(&pkcs8).expect("RFC 5958");
assert_eq!(same.private_scalar(), private.private_scalar());
assert!(EcdsaPublicKey::from_wire_bytes(p256(), &[0x00]).is_none());
assert!(EcdsaPublicKey::from_wire_bytes(secp256k1(), &public.to_wire_bytes()).is_none());
assert!(Ecdsa::from_secret_scalar(p256(), &BigUint::zero()).is_none());
```

### ECDH

Source: `ecdh.rs`. Specification: SEC 1 v2.0 §3.3.1, the elliptic curve
Diffie-Hellman primitive.

```math
S = d \cdot Q_{\mathrm{peer}},\qquad z = S_x
```

```text
Ecdh::generate<R: Csprng>(curve: CurveParams, rng: &mut R) -> (EcdhPublicKey, EcdhPrivateKey)
Ecdh::from_secret_scalar(curve: CurveParams, secret: &BigUint) -> Option<(EcdhPublicKey, EcdhPrivateKey)>
EcdhPrivateKey::agree_x_coordinate(&self, peer: &EcdhPublicKey) -> Option<Vec<u8>>

EcdhPublicKey:   curve()  public_point()  to_wire_bytes()  from_wire_bytes(curve: CurveParams, bytes: &[u8]) -> Option<Self>
EcdhPrivateKey:  curve()  private_scalar()  to_public_key()
```

`agree_x_coordinate` returns $S_x$ as `coord_len` big-endian bytes, the
field-element conversion of SEC 1 §2.3.5: 32 bytes on P-256, 66 on P-521. It
returns `None` when the peer's curve is not this key's curve
(`CurveParams::same_curve`) and when $S = \mathcal{O}$. No KDF is applied.

A decoded `EcdhPublicKey` has been validated into the subgroup of order $n$,
so `agree_x_coordinate` does not multiply a point of small order. The cofactor
primitive of §3.3.2 is available only inside ECIES.
`from_secret_scalar` imports a scalar fixed elsewhere, such as the `i` and `r`
of [RFC 5903](pubs/rfc5903.txt) §8, and returns `None` unless $1 \le d < n$.

```rust
use cryptography::vt::{p256, p384, BigUint, Ecdh, EcdhPrivateKey, EcdhPublicKey};
use cryptography::CtrDrbgAes256;

let mut rng = CtrDrbgAes256::new(&[0x88; 48]);
let (alice_public, alice_private) = Ecdh::generate(p384(), &mut rng);
let (bob_public, bob_private) = Ecdh::generate(p384(), &mut rng);

// The public key crosses the wire as a SEC 1 point and is validated on arrival.
let wire = bob_public.to_wire_bytes();
assert_eq!(wire.len(), 1 + 2 * 48);
let received = EcdhPublicKey::from_wire_bytes(p384(), &wire).expect("valid public key");
let z_alice = alice_private.agree_x_coordinate(&received).expect("same curve");
let z_bob = bob_private.agree_x_coordinate(&alice_public).expect("same curve");
assert_eq!(z_alice, z_bob);
assert_eq!(z_alice.len(), 48);

// A compressed point is accepted; a corrupted one is not a point of the curve.
let compressed = p384().encode_point_compressed(bob_public.public_point());
assert!(EcdhPublicKey::from_wire_bytes(p384(), &compressed).is_some());
let mut corrupted = wire.clone();
corrupted[96] ^= 1;
assert!(EcdhPublicKey::from_wire_bytes(p384(), &corrupted).is_none());

// A key on another curve is refused at agreement.
let (stranger, _) = Ecdh::generate(p256(), &mut rng);
assert!(alice_private.agree_x_coordinate(&stranger).is_none());

// SEC 1 ECPrivateKey round trip, and the scalar range.
let sec1 = alice_private.to_sec1_der().expect("P-384 is a named curve");
let restored = EcdhPrivateKey::from_sec1_der(&sec1).expect("RFC 5915");
assert_eq!(restored.agree_x_coordinate(&bob_public), Some(z_alice));
assert!(Ecdh::from_secret_scalar(p384(), &p384().n).is_none());
assert!(Ecdh::from_secret_scalar(p384(), &BigUint::one()).is_some());
```

### ECIES

Source: `ecies.rs`. Specification: SEC 1 v2.0 §5.1, with its components in
§2.3 (conversions), §3.3 (Diffie-Hellman primitives), §3.6.1
(ANSI-X9.63-KDF), §3.7 (MAC schemes) and §3.8 (symmetric encryption schemes).

SEC 1 defines a family. The recipient chooses the options, and `EciesSetup`
carries them. Both operations take a setup. A ciphertext does not record its
setup, and the module has no default.

| SEC 1 §5.1.1 | Type | Options |
|---|---|---|
| step 1, KDF | `EciesKdf` | `AnsiX963(EciesHash)` with `Sha1`, `Sha224`, `Sha256`, `Sha384`, `Sha512` |
| step 2, MAC | `EciesMac` | `HmacSha1_160`, `HmacSha1_80`, `HmacSha224_112`, `HmacSha224_224`, `HmacSha256_128`, `HmacSha256_256`, `HmacSha384_192`, `HmacSha384_384`, `HmacSha512_256`, `HmacSha512_512`, `CmacAes128`, `CmacAes192`, `CmacAes256` |
| steps 3 and 9, encryption | `EciesEncryption` | `Xor`, `XorBackwardsCompatible`, `TdesCbc`, `Aes128Cbc`, `Aes192Cbc`, `Aes256Cbc`, `Aes128Ctr`, `Aes192Ctr`, `Aes256Ctr` |
| step 4, primitive | `EciesDhPrimitive` | `Standard` (§3.3.1), `Cofactor` (§3.3.2) |
| step 7, point compression | `EciesPointFormat` | `Uncompressed`, `Compressed` |

`EciesSetup::RECOMMENDED` is ANSI-X9.63-KDF with SHA-256, AES-128-CTR,
HMAC-SHA-256-256, the cofactor primitive and an uncompressed $R$, aimed at the
128-bit level of P-256.

```text
EciesSetup::new(kdf: EciesKdf, encryption: EciesEncryption, mac: EciesMac, dh: EciesDhPrimitive, point_format: EciesPointFormat) -> EciesSetup   // const fn
EciesSetup::RECOMMENDED
EciesSetup:  kdf()  encryption()  mac()  dh_primitive()  point_format()
EciesMac::tag_len(self) -> usize

Ecies::generate<R: Csprng>(curve: CurveParams, rng: &mut R) -> (EciesPublicKey, EciesPrivateKey)
EciesPublicKey::encrypt<R: Csprng>(&self, setup: EciesSetup, message: &[u8], shared_info1: &[u8], shared_info2: &[u8], rng: &mut R) -> Result<Vec<u8>, EciesError>
EciesPrivateKey::decrypt(&self, setup: EciesSetup, ciphertext: &[u8], shared_info1: &[u8], shared_info2: &[u8]) -> Option<Vec<u8>>

EciesPublicKey:   curve()  public_point()  to_wire_bytes()  from_wire_bytes(curve: CurveParams, bytes: &[u8]) -> Option<Self>
EciesPrivateKey:  curve()  private_scalar()  to_public_key()
```

`Ecies` has no constructor from a scalar. An existing private key enters
through a decoder (`from_pkcs8_der`, `from_sec1_der`, `from_key_blob`).

**Encryption (§5.1.3).**

1. Draw $k$ uniformly from $[1, n-1]$ and compute $R = kG$.
2. Compute $z = (kQ)_x$, or $z = (hkQ)_x$ under the cofactor primitive, and
   encode it as $Z$ in `coord_len` bytes (§2.3.5).
3. Derive $enckeylen + mackeylen$ bytes of keying data:

```math
K = \mathrm{Hash}(Z \parallel \mathtt{00000001} \parallel \mathit{SharedInfo}_1) \parallel
    \mathrm{Hash}(Z \parallel \mathtt{00000002} \parallel \mathit{SharedInfo}_1) \parallel \cdots
```

4. Split $K$: $EK$ is the leftmost $enckeylen$ bytes and $MK$ the rest. `Xor`
   takes $MK$ from the left instead, the SEC 1 v2.0 layout;
   `XorBackwardsCompatible` keeps the v1.0 layout.
5. $EM = \mathrm{ENC}_{EK}(M)$. The CBC IV and the CTR initial counter block
   are zero and are not transmitted (§3.8).
6. $D = \mathrm{MAC}_{MK}(EM \parallel \mathit{SharedInfo}_2)$.
7. Output $R \parallel EM \parallel D$.

| Part | Length |
|---|---|
| $R$ | `1 + 2 * coord_len` uncompressed, `1 + coord_len` compressed |
| $EM$ | the message length |
| $D$ | `EciesMac::tag_len`: the last number of the MAC's name divided by 8 for HMAC, 16 for CMAC |

Under `RECOMMENDED` on P-256 a ciphertext is 97 bytes longer than the message.
The XOR schemes take a key as long as the message from the KDF.

**Decryption (§5.1.4)** reads the length of $R$ from its first octet and
accepts either point form whatever the setup says. It decodes $R$, requires
full validation of $R$ under the standard primitive and partial validation
(on the curve, not $\mathcal{O}$) under the cofactor primitive, recomputes the
keys, checks $D$ in constant time, and only then decrypts.

| Operation | Outcome |
|---|---|
| `encrypt` on a CBC scheme with an empty or non-block-aligned message | `Err(EciesError::MessageNotBlockAligned)`. SEC 1 names no padding |
| `encrypt` when the KDF input or output would exceed the limits of §3.6.1 | `Err(EciesError::KeyDataTooLong)` |
| `encrypt` under `TdesCbc` when the derived key has a weak, semi-weak or repeated component | `Err(EciesError::RejectedDerivedKey)`. The refusal is the crate's TDES key policy, not a step of SEC 1. Encrypting again draws a fresh key |
| `encrypt` on domain parameters whose $n$ is not the order of $G$ | `Err(EciesError::InvalidSharedSecret)` |
| `decrypt` on any failure: a ciphertext too short, an invalid $R$, a shared point at $\mathcal{O}$, a tag mismatch, a CBC body that is not whole blocks | `None` |

From SEC 1:

- $R$ is not an input to the KDF. $-R$, the other encoding of $R$, and under
  the cofactor primitive $R$ plus a point of order dividing $h$ decrypt to the
  same plaintext. Appendix B.4.1 suggests putting $R$ into SharedInfo₁ when a
  ciphertext must be unique.
- The MAC covers $EM \parallel \mathit{SharedInfo}_2$ with no separator.
  SharedInfo₂ needs a format that makes the concatenation parse uniquely
  (§5.1.1 step 8), or bytes can move between the two under the same tag.
- An absent SharedInfo and an empty one are the same input: pass `&[]`.

```rust
use cryptography::vt::{
    p256, p384, Ecies, EciesDhPrimitive, EciesEncryption, EciesError, EciesHash, EciesKdf,
    EciesMac, EciesPointFormat, EciesPrivateKey, EciesSetup,
};
use cryptography::CtrDrbgAes256;

let mut rng = CtrDrbgAes256::new(&[0x99; 48]);
let (public, private) = Ecies::generate(p256(), &mut rng);
let setup = EciesSetup::RECOMMENDED;

let ciphertext = public
    .encrypt(setup, b"hybrid encryption", b"kdf context", b"mac context", &mut rng)
    .expect("CTR takes any length");
assert_eq!(ciphertext.len(), b"hybrid encryption".len() + 65 + 32);
assert_eq!(
    private.decrypt(setup, &ciphertext, b"kdf context", b"mac context").as_deref(),
    Some(&b"hybrid encryption"[..])
);

// Refused: a changed byte, a changed SharedInfo, another setup.
let mut tampered = ciphertext.clone();
tampered[70] ^= 1;
assert!(private.decrypt(setup, &tampered, b"kdf context", b"mac context").is_none());
assert!(private.decrypt(setup, &ciphertext, b"kdf context", b"other").is_none());
assert!(private.decrypt(setup, &ciphertext, b"other", b"mac context").is_none());

// A setup for P-384: SHA-384, AES-256-CBC, a 48-byte tag, compressed R.
let strong = EciesSetup::new(
    EciesKdf::AnsiX963(EciesHash::Sha384),
    EciesEncryption::Aes256Cbc,
    EciesMac::HmacSha384_384,
    EciesDhPrimitive::Standard,
    EciesPointFormat::Compressed,
);
let (public, private) = Ecies::generate(p384(), &mut rng);
let block = [0x5a; 32];
let ciphertext = public.encrypt(strong, &block, &[], &[], &mut rng).expect("two whole blocks");
assert_eq!(ciphertext.len(), (1 + 48) + 32 + 48);
// CBC has no padding in SEC 1: a partial block is an error, not a silent pad.
assert_eq!(
    public.encrypt(strong, &block[..31], &[], &[], &mut rng),
    Err(EciesError::MessageNotBlockAligned)
);

// The private key in PKCS #8, then decryption with the restored key.
let pkcs8 = private.to_pkcs8_pem().expect("P-384 is a named curve");
let restored = EciesPrivateKey::from_pkcs8_pem(&pkcs8).expect("RFC 5958");
assert_eq!(restored.decrypt(strong, &ciphertext, &[], &[]).as_deref(), Some(&block[..]));
assert!(restored.decrypt(setup, &ciphertext, &[], &[]).is_none());
```

### EC-ElGamal

Source: `ec_elgamal.rs`. The encryption map is
[ElGamal's](pubs/elgamal-1985.pdf) over a curve group. The byte embedding, the
integer layer and the ciphertext format are defined by this crate.

```math
(C_1, C_2) = (kG,\ M + kQ),\qquad M = C_2 - d\,C_1
```

```text
EcElGamal::generate<R: Csprng>(curve: CurveParams, rng: &mut R) -> (EcElGamalPublicKey, EcElGamalPrivateKey)

EcElGamalPublicKey::encrypt_point<R: Csprng>(&self, m: &AffinePoint, rng: &mut R) -> Option<EcElGamalCiphertext>
EcElGamalPublicKey::encrypt_point_with_nonce(&self, m: &AffinePoint, k: &BigUint) -> Option<EcElGamalCiphertext>
EcElGamalPublicKey::encrypt<R: Csprng>(&self, message: &[u8], rng: &mut R) -> Option<EcElGamalCiphertext>
EcElGamalPublicKey::encrypt_int<R: Csprng>(&self, m: u64, rng: &mut R) -> EcElGamalCiphertext
EcElGamalPublicKey::add_ciphertexts(&self, ct1: &EcElGamalCiphertext, ct2: &EcElGamalCiphertext) -> EcElGamalCiphertext
EcElGamalPrivateKey::decrypt_point(&self, ct: &EcElGamalCiphertext) -> Option<AffinePoint>
EcElGamalPrivateKey::decrypt(&self, ct: &EcElGamalCiphertext) -> Option<Vec<u8>>
EcElGamalPrivateKey::decrypt_int(&self, ct: &EcElGamalCiphertext, bound: u64) -> Option<u64>
EcElGamalPrivateKey::MAX_DECRYPT_INT_BOUND: u64 = 1 << 40

EcElGamalPublicKey:   curve()  public_point()  to_wire_bytes()  from_wire_bytes(curve: CurveParams, bytes: &[u8]) -> Option<Self>
EcElGamalPrivateKey:  curve()  private_scalar()  to_public_key()
EcElGamalCiphertext:  c1()  c2()  to_key_blob  from_key_blob  to_pem  from_pem  to_xml  from_xml
```

There are three plaintext layers over one key pair.

| Layer | Plaintext | Limits |
|---|---|---|
| point: `encrypt_point`, `decrypt_point` | $\mathcal{O}$ or a point of the subgroup of order $n$ | any other point gives `None` |
| bytes: `encrypt`, `decrypt` | at most $\lfloor (bits - 1)/8 \rfloor - 1$ bytes, $bits$ the field size: 30 on P-256, 19 on B-163 | a longer message gives `None`; leading zero bytes do not survive |
| integer: `encrypt_int`, `decrypt_int` | a `u64` $m$, embedded as $mG$ | `decrypt_int(ct, bound)` returns the least $m < bound$ with $mG$ equal to the decrypted point; `None` when there is none or `bound` exceeds $2^{40}$ |

The byte layer is a Koblitz embedding. The message, left-padded with zeros,
is followed by one index byte $j$ to form an $x$-coordinate. The first $j$ in
$0..255$ for which `02 || x` decodes to a point of the subgroup gives the
plaintext point. On a cofactor curve the subgroup test is what makes every
ciphertext decryptable. `encrypt` returns `None` if no index works, which has
probability about $(1 - 1/2h)^{256}$ per message.

`add_ciphertexts` adds componentwise. The sum of encryptions of $m_1$ and
$m_2$ decrypts to $(m_1 + m_2)G$. `decrypt_int` recovers the integer by
baby-step giant-step with $\lceil \sqrt{bound} \rceil$ table entries.

**Ciphertext validation.** A ciphertext carries no curve. The blob fields
`c1form` and `c2form` are 0 for $\mathcal{O}$ (with zero coordinates) and 4
for a finite point; the decoders refuse any other form value and check
nothing else. `decrypt_point` validates both points against the key's curve
before it uses $d$: $C_1$ must be a valid public point, so $C_1 = \mathcal{O}$
is refused, and $C_2$ must be a valid public point or $\mathcal{O}$.
$C_2 = \mathcal{O}$ is an ordinary ciphertext, the encryption of $M = -kQ$.

EC-ElGamal keys have the crate-defined encodings and the SEC 1 point, and no
PKIX container. `EcElGamal` has no constructor from a scalar; a private key is
imported with `from_key_blob`, `from_pem` or `from_xml`.

```rust
use cryptography::vt::{p256, BigUint, EcElGamal, EcElGamalCiphertext, EcElGamalPublicKey};
use cryptography::CtrDrbgAes256;

let mut rng = CtrDrbgAes256::new(&[0xaa; 48]);
let (public, private) = EcElGamal::generate(p256(), &mut rng);
let curve = public.curve().clone();

// Byte layer: at most 30 bytes on P-256.
let ciphertext = public.encrypt(&[0x41; 30], &mut rng).expect("fits one x-coordinate");
assert_eq!(private.decrypt(&ciphertext), Some(vec![0x41; 30]));
assert!(public.encrypt(&[0x41; 31], &mut rng).is_none());

// Integer layer: ciphertexts add, and the bound of decrypt_int is exclusive.
let sum = public.add_ciphertexts(&public.encrypt_int(9, &mut rng), &public.encrypt_int(6, &mut rng));
assert_eq!(private.decrypt_int(&sum, 16), Some(15));
assert_eq!(private.decrypt_int(&sum, 15), None);
assert_eq!(private.decrypt_int(&sum, (1 << 40) + 1), None);

// Serialization: the ciphertext blob, and the key as a SEC 1 point.
let restored = EcElGamalCiphertext::from_key_blob(&sum.to_key_blob()).expect("two points");
assert_eq!(private.decrypt_int(&restored, 16), Some(15));
let wire = public.to_wire_bytes();
assert!(EcElGamalPublicKey::from_wire_bytes(p256(), &wire).is_some());
assert!(EcElGamalPublicKey::from_wire_bytes(p256(), &[0x00]).is_none());

// C2 = O is a ciphertext: the encryption of M = -kQ. It survives the blob.
let k = BigUint::from_u64(12345);
let m = curve.negate(&curve.scalar_mul(public.public_point(), &k));
let ciphertext = public.encrypt_point_with_nonce(&m, &k).expect("M is in the subgroup");
assert!(ciphertext.c2().is_infinity());
let reread = EcElGamalCiphertext::from_key_blob(&ciphertext.to_key_blob()).expect("form 0");
assert_eq!(private.decrypt_point(&reread), Some(m.clone()));

// C1 = O is refused by decryption. Nonces k and n - k cancel in C1.
let n_minus_k = curve.n.sub(&k);
let cancelling = public.add_ciphertexts(
    &public.encrypt_point_with_nonce(&m, &k).unwrap(),
    &public.encrypt_point_with_nonce(&m, &n_minus_k).unwrap(),
);
assert!(cancelling.c1().is_infinity());
assert!(private.decrypt_point(&cancelling).is_none());

// A nonce outside [1, n - 1] is refused.
assert!(public.encrypt_point_with_nonce(&m, &BigUint::zero()).is_none());
assert!(public.encrypt_point_with_nonce(&m, &curve.n).is_none());
```

## Twisted Edwards Curves

### Curve arithmetic and domain parameters

Source: `ec_edwards.rs`. Specification: [RFC 8032](pubs/rfc8032-eddsa.pdf)
§5.1 for the Ed25519 parameters and the point encoding.

```math
a x^2 + y^2 = 1 + d x^2 y^2 \pmod p
```

`TwistedEdwardsCurve` has the public fields `p`, `a`, `d`, `n`, `gx`, `gy` and
`coord_len`. It has no cofactor field. `EdwardsPoint` has the public fields
`x`, `y` and `neutral`. The only named curve is `ed25519()`: $p = 2^{255} - 19$,
$a = -1$, cofactor 8, `coord_len` 32. These three names are in
`cryptography::public_key::ec_edwards`, not in `vt`.

```text
ed25519() -> TwistedEdwardsCurve
TwistedEdwardsCurve::new(p, a, d, n, gx, gy: BigUint) -> Option<TwistedEdwardsCurve>
TwistedEdwardsCurve::from_explicit(p, a, d, n, gx, gy: BigUint) -> Option<TwistedEdwardsCurve>
TwistedEdwardsCurve::same_curve(&self, other: &TwistedEdwardsCurve) -> bool

TwistedEdwardsCurve::base_point(&self) -> EdwardsPoint
TwistedEdwardsCurve::add(&self, p: &EdwardsPoint, q: &EdwardsPoint) -> EdwardsPoint
TwistedEdwardsCurve::double(&self, p: &EdwardsPoint) -> EdwardsPoint
TwistedEdwardsCurve::negate(&self, point: &EdwardsPoint) -> EdwardsPoint
TwistedEdwardsCurve::scalar_mul(&self, point: &EdwardsPoint, k: &BigUint) -> EdwardsPoint
TwistedEdwardsCurve::scalar_mul_base(&self, k: &BigUint) -> EdwardsPoint
TwistedEdwardsCurve::diffie_hellman(&self, private_scalar: &BigUint, public_point: &EdwardsPoint) -> EdwardsPoint
TwistedEdwardsCurve::scalar_invert(&self, k: &BigUint) -> Option<BigUint>
TwistedEdwardsCurve::random_scalar<R: Csprng>(&self, rng: &mut R) -> BigUint
TwistedEdwardsCurve::generate_keypair<R: Csprng>(&self, rng: &mut R) -> (BigUint, EdwardsPoint)

TwistedEdwardsCurve::is_on_curve(&self, point: &EdwardsPoint) -> bool
TwistedEdwardsCurve::is_canonical_point(&self, point: &EdwardsPoint) -> bool
TwistedEdwardsCurve::is_in_prime_subgroup(&self, point: &EdwardsPoint) -> bool
TwistedEdwardsCurve::is_valid_public_point(&self, point: &EdwardsPoint) -> bool
TwistedEdwardsCurve::encode_point(&self, point: &EdwardsPoint) -> Vec<u8>
TwistedEdwardsCurve::decode_point(&self, bytes: &[u8]) -> Option<EdwardsPoint>

EdwardsPoint::new(x: BigUint, y: BigUint) -> EdwardsPoint      EdwardsPoint::neutral()      .is_neutral()
```

**The neutral element** is $(0, 1)$. `EdwardsPoint::new(0, 1)` returns it
flagged as neutral, and `is_neutral` also recognizes the coordinates in a
value assembled field by field. `is_valid_public_point` refuses it: a valid
public point is not neutral, has both coordinates below $p$, is on the curve,
and satisfies $nP = (0, 1)$. The EdDSA, Edwards-DH and Edwards-ElGamal
public-key decoders and `from_wire_bytes` validate through that predicate, so
a decoded key of those schemes is not the neutral element. Ed25519 follows RFC
8032 and accepts it.

**Explicit parameters.** `new` checks only $p > 1$, $n > 1$ and both odd.
`from_explicit` is for parameters from outside the process, and the key-blob,
PEM and XML decoders of EdDSA, Edwards DH and Edwards ElGamal use it. It
accepts the Ed25519 parameters by comparison. Any others must pass, in this
order:

1. $p$ of at most `MAX_EXPLICIT_FIELD_BITS` (1024) bits and $n$ of at most
   $\mathrm{bits}(p) + 1$ bits; $a$, $d$, $G_x$, $G_y$ below $p$; $a$ and $d$
   nonzero and different; $n \ne p$.
2. $p$ and $n$ odd primes by the hardened test.
3. $a$ a square and $d$ a non-square modulo $p$, the condition under which
   the addition law is complete (RFC 8032 §5.1.4).
4. $G$ on the curve and not the neutral element. A neutral base point would
   pass the order check with order 1, and every key over it would be neutral.
5. The cofactor $h = \lfloor (\sqrt{p} + 1)^2 / n \rfloor$ at most
   `MAX_EXPLICIT_COFACTOR` (8) and even.
6. $p^B \not\equiv 1 \pmod n$ for $1 \le B < 100$.
7. $nG$ is the neutral element.

These are the checks of SEC 1 §3.1.1.2.1 carried to the Edwards form. No
standard defines them for Edwards curves.

**Points** are encoded as RFC 8032 §5.1.2 encodes them: $y$ little-endian in
`coord_len` $= \lceil (\mathrm{bits}(p) + 1)/8 \rceil$ bytes, with the low bit
of $x$ in the top bit of the last byte. That is 32 bytes for Ed25519 and 57
for a 448-bit field. `decode_point` (§5.1.3) returns `None` for another
length, for $y \ge p$, for an $x^2 = (y^2 - 1)/(dy^2 - a)$ with no square
root, and for $x = 0$ with the sign bit set. A point therefore has one
encoding. `decode_point` does not check the order of the point.

**Implementation.** Points are in extended coordinates $(X : Y : Z : T)$ on
Montgomery residues. Addition is the unified formula of Hisil, Wong, Carter
and Dawson for $a = -1$ and the general-$a$ form otherwise; doubling is their
dedicated formula. `scalar_mul` is a fixed 4-bit window that builds its table
on each call. `scalar_mul_base` on the Ed25519 parameters uses an 8-bit
window table built once per process. The public key types of EdDSA, Edwards DH
and Edwards ElGamal hold an 8-bit window table for their point.

```rust
use cryptography::public_key::ec_edwards::{ed25519, EdwardsPoint, TwistedEdwardsCurve};
use cryptography::vt::{BigUint, EdDsaPublicKey};

let curve = ed25519();
assert_eq!(curve.coord_len, 32);
let point = curve.scalar_mul_base(&BigUint::from_u64(7));
let encoded = curve.encode_point(&point);
assert_eq!(curve.decode_point(&encoded), Some(point.clone()));
assert!(curve.is_valid_public_point(&point));

// The neutral element (0, 1) encodes as 01 00 .. 00. It decodes as a point
// and is refused as a public key.
let neutral = EdwardsPoint::new(BigUint::zero(), BigUint::one());
assert!(neutral.is_neutral());
let mut neutral_bytes = [0u8; 32];
neutral_bytes[0] = 1;
assert_eq!(curve.encode_point(&neutral), neutral_bytes);
assert!(curve.decode_point(&neutral_bytes).unwrap().is_neutral());
assert!(!curve.is_valid_public_point(&neutral));
assert!(EdDsaPublicKey::from_wire_bytes(ed25519(), &neutral_bytes).is_none());

// One encoding per point: y = p is the non-canonical form of y = 0.
let mut y_equals_p = [0xff_u8; 32];
y_equals_p[0] = 0xed;
y_equals_p[31] = 0x7f;
assert!(curve.decode_point(&y_equals_p).is_none());

// Explicit parameters: Ed25519 under the base point -G passes validation;
// the neutral element as base point does not.
let minus_g = curve.negate(&curve.base_point());
let explicit = |gx: BigUint, gy: BigUint| {
    TwistedEdwardsCurve::from_explicit(
        curve.p.clone(),
        curve.a.clone(),
        curve.d.clone(),
        curve.n.clone(),
        gx,
        gy,
    )
};
let renamed = explicit(minus_g.x.clone(), minus_g.y.clone()).expect("valid parameters");
assert!(!renamed.same_curve(&curve));
assert!(explicit(BigUint::zero(), BigUint::one()).is_none());
```

### Ed25519

Source: `ed25519.rs`, with the fixed-base comb in `ed25519_group.rs`, the
arithmetic modulo $L$ in `sc25519.rs` and the field in `fe25519.rs`.
Specification: [RFC 8032](pubs/rfc8032-eddsa.pdf) §5.1, pure Ed25519.
Ed25519ctx, Ed25519ph and Ed448 are not implemented.

```math
h = \mathrm{SHA\text{-}512}(\mathit{seed}),\qquad a = \mathrm{clamp}(h_{0..32}),\qquad A = aB
```

```math
r = \mathrm{SHA\text{-}512}(h_{32..64} \parallel M) \bmod L,\qquad R = rB,\qquad
k = \mathrm{SHA\text{-}512}(\underline{R} \parallel \underline{A} \parallel M) \bmod L,\qquad
S = (r + ka) \bmod L
```

```math
\text{verify: } [8][S]B = [8]R + [8][k]A
```

```text
Ed25519::generate<R: Csprng>(rng: &mut R) -> (Ed25519PublicKey, Ed25519PrivateKey)
Ed25519::from_seed(seed: [u8; 32]) -> (Ed25519PublicKey, Ed25519PrivateKey)

Ed25519PrivateKey::sign_message(&self, message: &[u8]) -> Ed25519Signature
Ed25519PrivateKey::sign_message_bytes(&self, message: &[u8]) -> Vec<u8>
Ed25519PublicKey::verify_message(&self, message: &[u8], signature: &Ed25519Signature) -> bool
Ed25519PublicKey::verify_message_bytes(&self, message: &[u8], signature: &[u8]) -> bool

Ed25519PublicKey::public_point(&self) -> &EdwardsPoint
Ed25519PrivateKey::seed(&self) -> &[u8; 32]
Ed25519PrivateKey::scalar(&self) -> &BigUint
Ed25519PrivateKey::to_public_key(&self) -> Ed25519PublicKey
Ed25519Signature::nonce_point(&self) -> EdwardsPoint
Ed25519Signature::response(&self) -> BigUint
Ed25519Signature::to_key_blob(&self) -> Vec<u8>
Ed25519Signature::from_key_blob(bytes: &[u8]) -> Option<Ed25519Signature>

Ed25519PublicKey:   to_raw_bytes  from_raw_bytes  to_key_blob  from_key_blob  to_pem  from_pem  to_xml  from_xml
                    to_spki_der  to_spki_pem  from_spki_der  from_spki_pem
Ed25519PrivateKey:  to_raw_bytes  from_raw_bytes  to_key_blob  from_key_blob  to_pem  from_pem  to_xml  from_xml
                    to_pkcs8_der  to_pkcs8_pem  from_pkcs8_der  from_pkcs8_ber  from_pkcs8_pem
```

| Object | Size | Encoding |
|---|---|---|
| private key | 32 | the seed (RFC 8032 §5.1.5) |
| public key | 32 | the encoded point $A$ |
| signature | 64 | $R \parallel S$, $S$ little-endian |
| `SubjectPublicKeyInfo` | 44 | RFC 8410 §4, `id-Ed25519`, parameters absent |
| PKCS #8 | 48 | RFC 8410 §7, version 1, the seed as `CurvePrivateKey`, no public key |

`to_raw_bytes` and `to_key_blob` return the same 32 bytes. Signing is
deterministic and cannot fail. The message is signed whole; there is no
prehash entry point.

**Decoding is RFC 8032 §5.1.3 and nothing more**, for keys and for the $R$ of
a signature. `from_raw_bytes` returns `None` for a length other than 32, for
$y \ge p$, for a $y$ with no $x$, and for $x = 0$ with the sign bit set.
`Ed25519Signature::from_key_blob` returns `None` for a length other than 64,
an $R$ that does not decode, and $S \ge L$. Points of small order decode.
Verification is the cofactored equation of §5.1.7, so a signature verifies
exactly when RFC 8032 says it is valid.

A public key of small order binds no secret: under it $[8][k]A$ is neutral,
and any $(R, S)$ with $[8][S]B = [8]R$ verifies for every message. A caller
that needs a key tied to a secret checks
`ed25519().is_valid_public_point(key.public_point())`.

A version 2 PKCS #8 `publicKey` must be the encoding of the key the seed
derives. The private-key decoders accept any 32-byte seed.

**Implementation.** `ed25519_group::scalar_mul_base` is a fixed-base comb:
the scalar's 64 nibbles each select one of sixteen precomputed multiples at
that position, and the selection reads every entry under a mask. `sc25519`
works modulo $L$ on four 64-bit limbs with Montgomery multiplication and a
final subtraction that is always performed and then selected by a mask.
`fe25519` is five 51-bit limbs. Key generation and signing use these.
Verification uses the variable-time arithmetic of `ec_edwards.rs` on the
signature, the public key and the message.

```rust
use cryptography::public_key::ec_edwards::ed25519;
use cryptography::vt::{Ed25519, Ed25519PrivateKey, Ed25519PublicKey, Ed25519Signature};

let (public, private) = Ed25519::from_seed([0x42; 32]);
let signature = private.sign_message(b"message");
assert!(public.verify_message(b"message", &signature));
assert!(!public.verify_message(b"changed", &signature));
assert_eq!(private.sign_message(b"message"), signature); // deterministic

// The RFC 8032 byte forms.
let public_bytes = public.to_raw_bytes();
let signature_bytes = signature.to_key_blob();
assert_eq!((private.to_raw_bytes().len(), public_bytes.len(), signature_bytes.len()), (32, 32, 64));
let received = Ed25519PublicKey::from_raw_bytes(&public_bytes).expect("a point");
assert!(received.verify_message_bytes(b"message", &signature_bytes));

// Refused: a truncated signature, a flipped bit, and S + L in place of S.
assert!(Ed25519Signature::from_key_blob(&signature_bytes[..63]).is_none());
let mut flipped = signature_bytes.clone();
flipped[40] ^= 1;
assert!(!received.verify_message_bytes(b"message", &flipped));
let mut non_canonical = signature_bytes.clone();
non_canonical[63] |= 0xf0; // S >= 2^252 > L
assert!(Ed25519Signature::from_key_blob(&non_canonical).is_none());

// RFC 8410 containers have fixed sizes.
let spki = public.to_spki_der();
let pkcs8 = private.to_pkcs8_der();
assert_eq!((spki.len(), pkcs8.len()), (44, 48));
assert_eq!(Ed25519PublicKey::from_spki_der(&spki), Some(public.clone()));
assert!(Ed25519PrivateKey::from_pkcs8_der(&pkcs8) == Some(private));
assert!(Ed25519PublicKey::from_spki_der(&spki[..43]).is_none());

// RFC 8032 accepts a small-order key, and such a key binds no secret:
// under the neutral point, R neutral and S = 0 verify for every message.
let mut neutral = [0u8; 32];
neutral[0] = 1;
let weak = Ed25519PublicKey::from_raw_bytes(&neutral).expect("decodes by section 5.1.3");
let mut forged = [0u8; 64];
forged[0] = 1;
assert!(weak.verify_message_bytes(b"any message", &forged));
assert!(!ed25519().is_valid_public_point(weak.public_point()));
assert!(ed25519().is_valid_public_point(public.public_point()));
```

### EdDSA over a generic Edwards curve

Source: `eddsa.rs`. This is a Schnorr signature over any
`TwistedEdwardsCurve`, defined by this crate. It is not RFC 8032 and does not
interoperate with Ed25519, even on the Ed25519 curve: the private key is a
scalar, not a seed; the nonce is random, not derived; and the challenge reads
the digest as a big-endian integer.

```math
R = kG,\qquad e = H(\underline{R} \parallel \underline{A} \parallel M) \bmod n,\qquad S = (k + ed) \bmod n,\qquad
\text{verify: } SG = R + eA
```

```text
EdDsa::generate<R: Csprng>(curve: TwistedEdwardsCurve, rng: &mut R) -> (EdDsaPublicKey, EdDsaPrivateKey)
EdDsa::from_secret_scalar(curve: TwistedEdwardsCurve, secret: &BigUint) -> Option<(EdDsaPublicKey, EdDsaPrivateKey)>

EdDsaPrivateKey::sign_message<H: Digest, R: Csprng>(&self, message: &[u8], rng: &mut R) -> Option<EdDsaSignature>
EdDsaPrivateKey::sign_message_with_nonce<H: Digest>(&self, message: &[u8], nonce: &BigUint) -> Option<EdDsaSignature>
EdDsaPrivateKey::sign_message_bytes<H: Digest, R: Csprng>(&self, message: &[u8], rng: &mut R) -> Option<Vec<u8>>
EdDsaPublicKey::verify_message<H: Digest>(&self, message: &[u8], signature: &EdDsaSignature) -> bool
EdDsaPublicKey::verify_message_bytes<H: Digest>(&self, message: &[u8], signature: &[u8]) -> bool

EdDsaPublicKey:   curve()  public_point()  to_wire_bytes()  from_wire_bytes(curve: TwistedEdwardsCurve, bytes: &[u8]) -> Option<Self>
EdDsaPrivateKey:  curve()  private_scalar()  public_point()  to_public_key()
EdDsaSignature:   nonce_point()  response()  to_key_blob()  from_key_blob(blob: &[u8], curve: &TwistedEdwardsCurve) -> Option<Self>
```

| Operation | Returns `None` or `false` when |
|---|---|
| `from_secret_scalar` | $d \notin [1, n-1]$, or $dG$ is not a valid public point |
| `sign_message_with_nonce` | $k \notin [1, n-1]$, or $kG$ is neutral |
| `sign_message` | 64 nonces in a row gave a neutral $kG$, which happens only on a curve whose base point does not have order $n$ |
| `verify_message` | $S \notin [1, n-1]$; $R$ neutral, unreduced or off the curve; the equation fails |
| `EdDsaSignature::from_key_blob` | not three integers, $S \notin [1, n-1]$, or an $R$ that is neutral, unreduced or off the curve |

The public key $A$ is validated into the subgroup of order $n$ on every import.
The order of $R$ is not tested separately: $SG$ and $eA$ are in the subgroup,
so the uncofactored equation holds only for an $R$ in it. The hash `H` is a
parameter of both operations and is not recorded in a key or signature.

```rust
use cryptography::public_key::ec_edwards::ed25519;
use cryptography::vt::{BigUint, EdDsa, EdDsaPrivateKey, EdDsaPublicKey, EdDsaSignature};
use cryptography::{CtrDrbgAes256, Sha512};

let mut rng = CtrDrbgAes256::new(&[0xbb; 48]);
let (public, private) = EdDsa::generate(ed25519(), &mut rng);

let signature = private.sign_message::<Sha512, _>(b"message", &mut rng).expect("signature");
assert!(public.verify_message::<Sha512>(b"message", &signature));
assert!(!public.verify_message::<Sha512>(b"changed", &signature));

// The signature blob [Rx, Ry, S] is decoded against a curve.
let blob = signature.to_key_blob();
assert_eq!(EdDsaSignature::from_key_blob(&blob, public.curve()), Some(signature));
assert!(public.verify_message_bytes::<Sha512>(b"message", &blob));
assert!(!public.verify_message_bytes::<Sha512>(b"message", &blob[..blob.len() - 1]));

// Keys: the compressed point, and the self-describing PEM form.
let wire = public.to_wire_bytes();
assert_eq!(wire.len(), 32);
assert_eq!(EdDsaPublicKey::from_wire_bytes(ed25519(), &wire), Some(public.clone()));
let restored = EdDsaPrivateKey::from_pem(&private.to_pem()).expect("validated curve and scalar");
assert!(restored == private);

// Refused: a nonce or a scalar outside [1, n - 1].
assert!(private.sign_message_with_nonce::<Sha512>(b"message", &BigUint::zero()).is_none());
assert!(EdDsa::from_secret_scalar(ed25519(), &ed25519().n).is_none());
```

### Edwards Diffie-Hellman

Source: `edwards_dh.rs`. Defined by this crate. It is not X25519.

```text
EdwardsDh::generate<R: Csprng>(curve: TwistedEdwardsCurve, rng: &mut R) -> (EdwardsDhPublicKey, EdwardsDhPrivateKey)
EdwardsDhPrivateKey::agree_compressed_point(&self, peer: &EdwardsDhPublicKey) -> Option<Vec<u8>>

EdwardsDhPublicKey:   curve()  public_point()  to_wire_bytes()  from_wire_bytes(curve: TwistedEdwardsCurve, bytes: &[u8]) -> Option<Self>
EdwardsDhPrivateKey:  curve()  private_scalar()  to_public_key()
```

`agree_compressed_point` computes $S = d \cdot Q_{\mathrm{peer}}$ and returns
the `coord_len`-byte encoding of $S$: 32 bytes on Ed25519. It returns `None`
when the peer is on another curve. It does not test $S$: a peer key is
validated into the subgroup of order $n$ when it is built and $d$ is in
$[1, n-1]$, so $S$ is not neutral. No KDF is applied. `EdwardsDh` has no
constructor from a scalar; a private key is imported with `from_key_blob`,
`from_pem` or `from_xml`.

### Edwards ElGamal

Source: `edwards_elgamal.rs`. ElGamal's map over an Edwards group, with the
ciphertext format defined by this crate.

```math
(C_1, C_2) = (kG,\ M + kQ),\qquad M = C_2 - d\,C_1
```

```text
EdwardsElGamal::generate<R: Csprng>(curve: TwistedEdwardsCurve, rng: &mut R) -> (EdwardsElGamalPublicKey, EdwardsElGamalPrivateKey)

EdwardsElGamalPublicKey::encrypt_point<R: Csprng>(&self, message: &EdwardsPoint, rng: &mut R) -> Option<EdwardsElGamalCiphertext>
EdwardsElGamalPublicKey::encrypt_point_with_nonce(&self, message: &EdwardsPoint, nonce: &BigUint) -> Option<EdwardsElGamalCiphertext>
EdwardsElGamalPublicKey::encrypt_int<R: Csprng>(&self, message: u64, rng: &mut R) -> EdwardsElGamalCiphertext
EdwardsElGamalPublicKey::add_ciphertexts(&self, lhs: &EdwardsElGamalCiphertext, rhs: &EdwardsElGamalCiphertext) -> EdwardsElGamalCiphertext
EdwardsElGamalPrivateKey::decrypt_point(&self, ciphertext: &EdwardsElGamalCiphertext) -> Option<EdwardsPoint>
EdwardsElGamalPrivateKey::decrypt_int(&self, ciphertext: &EdwardsElGamalCiphertext, bound: u64) -> Option<u64>
EdwardsElGamalPrivateKey::MAX_DECRYPT_INT_BOUND: u64 = 1 << 40

EdwardsElGamalCiphertext::from_key_blob(curve: &TwistedEdwardsCurve, blob: &[u8]) -> Option<Self>
EdwardsElGamalCiphertext::from_pem(curve: &TwistedEdwardsCurve, pem: &str) -> Option<Self>
EdwardsElGamalCiphertext::from_xml(curve: &TwistedEdwardsCurve, xml: &str) -> Option<Self>
EdwardsElGamalCiphertext:  c1()  c2()  to_key_blob()  to_pem()  to_xml()
```

It has a point layer and an integer layer and no byte layer. `decrypt_int`
follows the EC-ElGamal convention: the bound is exclusive and at most $2^{40}$.

A plaintext is the neutral element or a point of the subgroup of order $n$,
and a nonce is in $[1, n)$: `encrypt_point` and `encrypt_point_with_nonce`
return `None` for any other point or nonce. The ciphertext decoders take the
curve and validate: $C_1$ must be a valid public point, so a neutral $C_1$ is
refused, and $C_2$ must be a valid public point or the neutral element. A
neutral $C_2$ is the encryption of $M = -kQ$. A ciphertext value carries no
curve, so `decrypt_point` applies the same test against the key's curve
before the private scalar is used, and returns `None` when it fails.

The ciphertext blob is the four affine coordinates `[C1x, C1y, C2x, C2y]` as
integers, not two compressed points.

```rust
use cryptography::public_key::ec_edwards::{ed25519, EdwardsPoint};
use cryptography::vt::{
    BigUint, EdwardsDh, EdwardsDhPublicKey, EdwardsElGamal, EdwardsElGamalCiphertext,
};
use cryptography::CtrDrbgAes256;

let mut rng = CtrDrbgAes256::new(&[0xcc; 48]);
let curve = ed25519();

// Edwards DH: both sides compute the same encoded point.
let (alice_public, alice_private) = EdwardsDh::generate(ed25519(), &mut rng);
let (bob_public, bob_private) = EdwardsDh::generate(ed25519(), &mut rng);
let received = EdwardsDhPublicKey::from_wire_bytes(ed25519(), &bob_public.to_wire_bytes())
    .expect("in the subgroup of order n");
let shared = alice_private.agree_compressed_point(&received).expect("same curve");
assert_eq!(bob_private.agree_compressed_point(&alice_public), Some(shared.clone()));
assert_eq!(shared.len(), 32);
// The point (0, -1) has order 2: it decodes as a point and is refused as a key.
let mut order_two = [0xff_u8; 32];
order_two[0] = 0xec;
order_two[31] = 0x7f;
assert!(curve.decode_point(&order_two).is_some());
assert!(EdwardsDhPublicKey::from_wire_bytes(ed25519(), &order_two).is_none());

// Edwards ElGamal, integer layer.
let (public, private) = EdwardsElGamal::generate(ed25519(), &mut rng);
let sum = public.add_ciphertexts(&public.encrypt_int(20, &mut rng), &public.encrypt_int(22, &mut rng));
assert_eq!(private.decrypt_int(&sum, 64), Some(42));
assert_eq!(private.decrypt_int(&sum, 42), None);
let blob = sum.to_key_blob();
let restored = EdwardsElGamalCiphertext::from_key_blob(&curve, &blob).expect("valid points");
assert_eq!(private.decrypt_int(&restored, 64), Some(42));

// A neutral C2 is a ciphertext: the encryption of M = -kQ.
let k = BigUint::from_u64(12345);
let m = curve.negate(&curve.scalar_mul(public.public_point(), &k));
let ciphertext = public.encrypt_point_with_nonce(&m, &k).expect("M is in the subgroup");
assert!(ciphertext.c2().is_neutral());
let reread = EdwardsElGamalCiphertext::from_pem(&curve, &ciphertext.to_pem()).expect("accepted");
assert_eq!(private.decrypt_point(&reread), Some(m.clone()));

// A point outside the subgroup and a nonce outside [1, n) are refused.
let order_two = EdwardsPoint::new(BigUint::zero(), curve.p.sub(&BigUint::one()));
assert!(public.encrypt_point_with_nonce(&order_two, &k).is_none());
assert!(public.encrypt_point_with_nonce(&m, &BigUint::zero()).is_none());
assert!(public.encrypt_point_with_nonce(&m, &curve.n).is_none());

// Nonces k and n - k cancel in a sum, whose C1 is neutral. Decryption and
// every decoder refuse it.
let cancelling = public.add_ciphertexts(
    &public.encrypt_point_with_nonce(&m, &k).unwrap(),
    &public.encrypt_point_with_nonce(&m, &curve.n.sub(&k)).unwrap(),
);
assert!(cancelling.c1().is_neutral());
assert!(private.decrypt_point(&cancelling).is_none());
assert!(EdwardsElGamalCiphertext::from_key_blob(&curve, &cancelling.to_key_blob()).is_none());
assert!(EdwardsElGamalCiphertext::from_xml(&curve, &cancelling.to_xml()).is_none());
```

## X25519 and X448

Source: `x25519.rs`, `x448.rs`, with the shared ladder in
`montgomery_ladder.rs` and the Curve25519 field in `fe25519.rs`.
Specification: [RFC 7748](pubs/rfc7748.txt) §5 and §6.

```math
\text{Curve25519: } v^2 = u^3 + 486662\,u^2 + u \ \text{ over } \mathbb{F}_{2^{255}-19},\qquad
\text{Curve448: } v^2 = u^3 + 156326\,u^2 + u \ \text{ over } \mathbb{F}_{2^{448}-2^{224}-1}
```

```text
X25519::scalar_mult(scalar: &[u8; 32], u: &[u8; 32]) -> [u8; 32]
X25519::scalar_mult_base(scalar: &[u8; 32]) -> [u8; 32]
X25519::generate<R: Csprng>(rng: &mut R) -> (X25519PublicKey, X25519PrivateKey)

X25519PrivateKey::from_raw_bytes(bytes: &[u8; 32]) -> X25519PrivateKey
X25519PrivateKey::from_raw_bytes_wiping(bytes: &mut [u8; 32]) -> X25519PrivateKey
X25519PrivateKey::to_raw_bytes(&self) -> [u8; 32]
X25519PrivateKey::to_public_key(&self) -> X25519PublicKey
X25519PrivateKey::agree(&self, peer: &X25519PublicKey) -> Option<[u8; 32]>
X25519PublicKey::from_raw_bytes(bytes: &[u8; 32]) -> X25519PublicKey
X25519PublicKey::to_raw_bytes(&self) -> [u8; 32]

X25519PublicKey:   to_spki_der  to_spki_pem  from_spki_der  from_spki_pem
X25519PrivateKey:  to_pkcs8_der  to_pkcs8_pem  from_pkcs8_der  from_pkcs8_ber  from_pkcs8_pem
```

`X448`, `X448PublicKey` and `X448PrivateKey` have the same methods with
56-byte arrays.

| | X25519 | X448 |
|---|---|---|
| scalar, $u$-coordinate, shared secret | 32 | 56 |
| base point $u$ | 9 | 5 |
| clamp (RFC 7748 §5) | `k[0] &= 248; k[31] &= 127; k[31] \|= 64` | `k[0] &= 252; k[55] \|= 128` |
| ladder bits | 254 down to 0 | 447 down to 0 |
| field limbs | 5 of 51 bits | 8 of 56 bits |
| ladder constant $(A-2)/4$ | 121665 | 39081 |
| `SubjectPublicKeyInfo`, PKCS #8 | 44, 48 | 68, 72 |

- A private key is any 32 or 56 bytes. The key stores them unclamped and the
  ladder clamps a copy at each use, so `to_raw_bytes` returns what was given.
- A public key is any 32 or 56 bytes. `from_raw_bytes` performs no validation
  and stores the canonical $u$: for X25519 bit 255 is masked, and a value at
  or above $p$ is reduced. `to_raw_bytes`, the RFC 8410 encodings and `==`
  therefore work on canonical coordinates.
- `agree` returns `None` when the shared secret is all zero, the check RFC
  7748 §6.1 and §6.2 describe, which a low-order peer value causes. `scalar_mult` is
  the unconditional function and returns the zero string in that case.
- The RFC 8410 decoders require the parameters absent and the exact key
  length. A version 2 PKCS #8 `publicKey` must name the $u$-coordinate the
  scalar derives.
- No KDF is applied to the shared secret.

The ladder is the one of RFC 7748 §5: at each bit a conditional swap computed
with a mask over every limb, then a fixed sequence of field operations, and
one inversion at the end.

```rust
use cryptography::vt::{X25519PrivateKey, X25519PublicKey, X448, X25519};
use cryptography::CtrDrbgAes256;

let mut rng = CtrDrbgAes256::new(&[0xdd; 48]);
let (alice_public, alice_private) = X25519::generate(&mut rng);
let (bob_public, bob_private) = X25519::generate(&mut rng);

// Raw 32-byte public keys cross the wire.
let received = X25519PublicKey::from_raw_bytes(&bob_public.to_raw_bytes());
let shared = alice_private.agree(&received).expect("not a low-order point");
assert_eq!(bob_private.agree(&alice_public), Some(shared));

// agree is scalar_mult with the all-zero check.
assert_eq!(X25519::scalar_mult(&alice_private.to_raw_bytes(), &bob_public.to_raw_bytes()), shared);
assert_eq!(X25519::scalar_mult_base(&alice_private.to_raw_bytes()), alice_public.to_raw_bytes());

// u = 0 has low order: the shared secret is zero and agree refuses it.
let low_order = X25519PublicKey::from_raw_bytes(&[0; 32]);
assert!(alice_private.agree(&low_order).is_none());
assert_eq!(X25519::scalar_mult(&alice_private.to_raw_bytes(), &[0; 32]), [0; 32]);

// Bit 255 of a u-coordinate is ignored, and the key stores the canonical form.
let mut high_bit = bob_public.to_raw_bytes();
high_bit[31] |= 0x80;
assert_eq!(X25519PublicKey::from_raw_bytes(&high_bit), bob_public);

// RFC 8410 containers.
let spki = alice_public.to_spki_der();
let pkcs8 = alice_private.to_pkcs8_der();
assert_eq!((spki.len(), pkcs8.len()), (44, 48));
assert_eq!(X25519PublicKey::from_spki_der(&spki), Some(alice_public));
assert!(X25519PrivateKey::from_pkcs8_der(&pkcs8) == Some(alice_private));
assert!(X25519PublicKey::from_spki_der(&spki[1..]).is_none());

// X448 has the same shape with 56-byte values.
let (alice_public, alice_private) = X448::generate(&mut rng);
let (bob_public, bob_private) = X448::generate(&mut rng);
let shared = alice_private.agree(&bob_public).expect("not a low-order point");
assert_eq!(bob_private.agree(&alice_public), Some(shared));
assert_eq!((shared.len(), alice_public.to_spki_der().len()), (56, 68));
```

## HPKE

Source: `hpke.rs`. Specification: [RFC 9180](pubs/rfc9180.txt). Its known
answers are the file the RFC cites as \[TestVectors\], converted by
`scripts/gen_hpke_vectors.py` into `tests/vectors/rfc9180_test_vectors.txt`.

HPKE encrypts messages to a public key with associated data. A ciphersuite is
one KEM, one KDF and one AEAD, chosen at run time: `Hpke::new(kem, kdf, aead)`.
Every identifier RFC 9180 §7 registers is implemented, in every combination.

| Component | Values | Identifiers |
|---|---|---|
| KEM (Table 2) | `HpkeKem::P256HkdfSha256`, `P384HkdfSha384`, `P521HkdfSha512`, `X25519HkdfSha256`, `X448HkdfSha512` | `kem_id` 0x0010, 0x0011, 0x0012, 0x0020, 0x0021 |
| KDF (Table 3) | `HpkeKdf::HkdfSha256`, `HkdfSha384`, `HkdfSha512` | `kdf_id` 0x0001, 0x0002, 0x0003 |
| AEAD (Table 5) | `HpkeAead::Aes128Gcm`, `Aes256Gcm`, `ChaCha20Poly1305`, `ExportOnly` | `aead_id` 0x0001, 0x0002, 0x0003, 0xFFFF |
| Mode (Table 1) | `HpkeMode::Base`, `Psk`, `Auth`, `AuthPsk` | 0x00, 0x01, 0x02, 0x03 |

```text
Hpke::new(kem: HpkeKem, kdf: HpkeKdf, aead: HpkeAead) -> Hpke
Hpke::setup_sender<R: Csprng>(self, recipient: &HpkePublicKey, info: &[u8], mode: HpkeMode<'_, HpkePrivateKey>, rng: &mut R) -> Option<(Vec<u8>, HpkeContext)>
Hpke::setup_recipient(self, enc: &[u8], recipient: &HpkePrivateKey, info: &[u8], mode: HpkeMode<'_, HpkePublicKey>) -> Option<HpkeContext>
Hpke::seal<R: Csprng>(self, recipient: &HpkePublicKey, info: &[u8], aad: &[u8], plaintext: &[u8], mode: HpkeMode<'_, HpkePrivateKey>, rng: &mut R) -> Option<(Vec<u8>, Vec<u8>)>
Hpke::open(self, enc: &[u8], recipient: &HpkePrivateKey, info: &[u8], aad: &[u8], ciphertext: &[u8], mode: HpkeMode<'_, HpkePublicKey>) -> Option<Vec<u8>>
Hpke::send_export<R: Csprng>(self, recipient: &HpkePublicKey, info: &[u8], exporter_context: &[u8], len: usize, mode: HpkeMode<'_, HpkePrivateKey>, rng: &mut R) -> Option<(Vec<u8>, Vec<u8>)>
Hpke::receive_export(self, enc: &[u8], recipient: &HpkePrivateKey, info: &[u8], exporter_context: &[u8], len: usize, mode: HpkeMode<'_, HpkePublicKey>) -> Option<Vec<u8>>

HpkeContext::seal(&mut self, aad: &[u8], plaintext: &[u8]) -> Option<Vec<u8>>
HpkeContext::open(&mut self, aad: &[u8], ciphertext: &[u8]) -> Option<Vec<u8>>
HpkeContext::export(&self, exporter_context: &[u8], len: usize) -> Option<Vec<u8>>
HpkeContext::sequence(&self) -> u64

HpkeKem::generate_key_pair<R: Csprng>(self, rng: &mut R) -> (HpkePrivateKey, HpkePublicKey)
HpkeKem::derive_key_pair(self, ikm: &[u8]) -> Option<(HpkePrivateKey, HpkePublicKey)>
HpkePublicKey::deserialize(kem: HpkeKem, bytes: &[u8]) -> Option<HpkePublicKey>
HpkePublicKey::serialize(&self) -> Vec<u8>
HpkePrivateKey::deserialize(kem: HpkeKem, bytes: &[u8]) -> Option<HpkePrivateKey>
HpkePrivateKey::serialize(&self) -> Vec<u8>
HpkePrivateKey::to_public_key(&self) -> HpkePublicKey

enum HpkeMode<'a, K> { Base, Psk { psk: &'a [u8], psk_id: &'a [u8] }, Auth { sender: &'a K }, AuthPsk { psk: &'a [u8], psk_id: &'a [u8], sender: &'a K } }

Hpke:      kem()  kdf()  aead()
HpkeKem:   id()  from_id(id: u16) -> Option<Self>  shared_secret_len()  enc_len()  public_key_len()  private_key_len()
HpkeKdf:   id()  from_id(id: u16) -> Option<Self>  extract_len()
HpkeAead:  id()  from_id(id: u16) -> Option<Self>
HpkePublicKey, HpkePrivateKey:  kem()
```

| RFC 9180 | Here |
|---|---|
| `SetupBaseS`, `SetupPSKS`, `SetupAuthS`, `SetupAuthPSKS` (§5.1.1 to §5.1.4) | `Hpke::setup_sender` with the mode |
| `SetupBaseR`, `SetupPSKR`, `SetupAuthR`, `SetupAuthPSKR` | `Hpke::setup_recipient` with the mode |
| `ContextS.Seal`, `ContextR.Open` (§5.2), `Context.Export` (§5.3) | `HpkeContext::seal`, `open`, `export` |
| `Seal<MODE>`, `Open<MODE>` (§6.1) | `Hpke::seal`, `Hpke::open` |
| `SendExport<MODE>`, `ReceiveExport<MODE>` (§6.2) | `Hpke::send_export`, `Hpke::receive_export` |
| `GenerateKeyPair` (§4), `DeriveKeyPair` (§7.1.3) | `HpkeKem::generate_key_pair`, `derive_key_pair` |
| `SerializePublicKey`, `DeserializePublicKey` (§7.1.1) | `HpkePublicKey::serialize`, `deserialize` |
| `SerializePrivateKey`, `DeserializePrivateKey` (§7.1.2) | `HpkePrivateKey::serialize`, `deserialize` |
| `pk(skX)` (§3) | `HpkePrivateKey::to_public_key` |

`HpkeMode<'a, K>` carries what a mode adds to the recipient's key: the PSK and
its identifier, and the sender's key, which is an `HpkePrivateKey` in a
sender's setup and an `HpkePublicKey` in a recipient's.

| KEM | $N_{\mathrm{secret}}$ | $N_{\mathrm{enc}} = N_{\mathrm{pk}}$ | $N_{\mathrm{sk}}$ |
|---|---|---|---|
| DHKEM(P-256, HKDF-SHA256) | 32 | 65 | 32 |
| DHKEM(P-384, HKDF-SHA384) | 48 | 97 | 48 |
| DHKEM(P-521, HKDF-SHA512) | 64 | 133 | 66 |
| DHKEM(X25519, HKDF-SHA256) | 32 | 32 | 32 |
| DHKEM(X448, HKDF-SHA512) | 64 | 56 | 56 |

| KDF | $N_h$, the exporter secret | `export` output, at most $255\,N_h$ |
|---|---|---|
| HKDF-SHA256 | 32 | 8,160 |
| HKDF-SHA384 | 48 | 12,240 |
| HKDF-SHA512 | 64 | 16,320 |

| AEAD | key $N_k$ | nonce $N_n$ | tag $N_t$ |
|---|---|---|---|
| AES-128-GCM | 16 | 12 | 16 |
| AES-256-GCM | 32 | 12 | 16 |
| ChaCha20Poly1305 | 32 | 12 | 16 |
| Export-only | none | none | none |

A ciphertext is the plaintext and $N_t$ bytes. The KEM's own derivations use
the KDF in its name; the key schedule uses the ciphersuite's.

Keys:

- A key belongs to one KEM. `generate_key_pair` and `derive_key_pair` return
  `(private, public)`, the order of RFC 9180 §4. `generate_key_pair` is
  `DeriveKeyPair(random(Nsk))`: it draws $N_{\mathrm{sk}}$ bytes. A sender's
  setup draws the same number, for its ephemeral key pair, and nothing else.
- On P-256, P-384 and P-521 a public key is the uncompressed SEC 1 point and a
  private key is the scalar as $N_{\mathrm{sk}}$ big-endian bytes, in
  $[1, n-1]$. `DeriveKeyPair` is the rejection sampling of §7.1.3.
- On X25519 and X448 a public key is the $N_{\mathrm{pk}}$ bytes it was made
  from: §7.1.1 makes both conversions the identity, so two encodings of one
  $u$-coordinate are two keys with two entries in the KEM context of §4.1. A
  message sealed to a noncanonical encoding of a recipient's key does not
  open. A private key is clamped by `deserialize` and by `serialize`
  (§7.1.2).
- An `HpkePrivateKey` holds its public key, wipes its scalar when dropped and
  prints as `HpkePrivateKey(<redacted>)`.

Validation (§7.1.4). A P-256, P-384 or P-521 public key, an encapsulated key
included, passes the public-key validation of [ECDH](#ecdh): the partial
validation of SP 800-56A Rev. 3 §5.6.2.3.4 that §7.1.4 names and the check
$n \cdot Q = \mathcal{O}$, which refuses nothing more on a curve of cofactor 1.
An agreement that is the point at infinity is refused. On X25519 and X448
every $N_{\mathrm{pk}}$ bytes are a public key, and an agreement that is the
all-zero value is refused (RFC 7748 §6.1, §6.2), which refuses every key of
small order.

A context derives its key, base nonce and exporter secret from the KEM shared
secret, the mode, `info` and the PSK inputs (§5.1). Each message uses the base
nonce XORed with a 64-bit sequence number, so the two sides must process
messages in the same order. A sender's context seals and a recipient's opens
(§5.2); both export. Under `HpkeAead::ExportOnly` a context only exports
(§5.3).

| Operation | Returns `None` when |
|---|---|
| `HpkePublicKey::deserialize` | the length is not $N_{\mathrm{pk}}$; on a NIST curve, the bytes are not the uncompressed encoding of a point on the curve |
| `HpkePrivateKey::deserialize` | the length is not $N_{\mathrm{sk}}$; on a NIST curve, the integer is zero or at least the order $n$ |
| `HpkeKem::derive_key_pair` | on a NIST curve, 256 candidates in a row are outside $[1, n-1]$ (§7.1.3). One P-256 candidate is outside with probability below $2^{-31}$. `generate_key_pair` panics in that case |
| either setup | a key belongs to another KEM than the ciphersuite's; an agreement is refused by the validation above; a PSK mode is given an empty `psk` or `psk_id`. The length of a nonempty PSK is not checked |
| `Hpke::setup_recipient` | `enc` is not a public key of the KEM |
| `HpkeContext::seal` | the context is a recipient's; the AEAD is export-only; the context is spent |
| `HpkeContext::open` | the context is a sender's; the AEAD is export-only; the context is spent; the ciphertext is shorter than 16 bytes or the tag does not verify. The sequence number does not advance |
| `HpkeContext::export` | `len` exceeds $255\,N_h$ |
| `Hpke::seal`, `open`, `send_export`, `receive_export` | the setup or the context call it makes returns `None` |

A context is spent after $2^{64} - 1$ messages. A recipient's setup with the
wrong key, `info`, PSK or sender key succeeds and yields a context with
another key; the mismatch appears as `None` from `open`. Auth mode binds the
sender's public key into the shared secret.

Timing. The X25519 and X448 KEMs compute every public key and every agreement
on the Montgomery ladders of [X25519 and X448](#x25519-and-x448), the code
`scripts/ct_codegen.sh` reads. The P-256, P-384 and P-521 KEMs compute theirs
with the variable-time Weierstrass scalar multiplication of
[Timing and Secret Handling](#variable-time-operations): its running time and
memory access depend on the scalar, which here is a private key or the
ephemeral key of an encapsulation.

Tests. The vector file holds the 128 vectors of \[TestVectors\]: KEMs 0x0010,
0x0012, 0x0020 and 0x0021, KDFs 0x0001 and 0x0003, the four AEAD identifiers
and the four modes, each with its key derivations, encapsulation, key
schedule, three exports and, of its 257 encryptions, the six that RFC 9180
Appendix A prints. Every vector is replayed below the public API and through
it. RFC 9180 publishes no known answers for DHKEM(P-384, HKDF-SHA384) or for
HKDF-SHA384: its vector file has none and its Appendix A prints none. Those
two identifiers are checked by round trips in all four modes with every AEAD,
by the sizes of Tables 2 and 3, and by decapsulation refusing an encapsulated
key that is malformed or off the curve.

```rust
use cryptography::vt::{Hpke, HpkeAead, HpkeKdf, HpkeKem, HpkeMode};
use cryptography::CtrDrbgAes256;

let mut rng = CtrDrbgAes256::new(&[0xee; 48]);
let kem = HpkeKem::X25519HkdfSha256;
let suite = Hpke::new(kem, HpkeKdf::HkdfSha256, HpkeAead::ChaCha20Poly1305);
let (recipient_private, recipient_public) = kem.generate_key_pair(&mut rng);
let info = b"example protocol v1";

// Single shot, base mode.
let (enc, ciphertext) = suite
    .seal(&recipient_public, info, b"header", b"message", HpkeMode::Base, &mut rng)
    .expect("sealed");
assert_eq!((enc.len(), ciphertext.len()), (kem.enc_len(), 7 + 16));
let open = |enc: &[u8], info: &[u8], aad: &[u8]| {
    suite.open(enc, &recipient_private, info, aad, &ciphertext, HpkeMode::Base)
};
assert_eq!(open(&enc, info, b"header").as_deref(), Some(&b"message"[..]));
// Refused: other associated data, another info string, a changed encapsulation.
assert!(open(&enc, info, b"other").is_none());
assert!(open(&enc, b"v2", b"header").is_none());
let mut other_enc = enc.clone();
other_enc[0] ^= 1;
assert!(open(&other_enc, info, b"header").is_none());

// A context carries several messages, in order.
let (enc, mut sender) = suite
    .setup_sender(&recipient_public, info, HpkeMode::Base, &mut rng)
    .unwrap();
let first = sender.seal(b"", b"first").unwrap();
let second = sender.seal(b"", b"second").unwrap();
let mut recipient = suite
    .setup_recipient(&enc, &recipient_private, info, HpkeMode::Base)
    .unwrap();
assert!(recipient.open(b"", &second).is_none()); // out of order
assert_eq!(recipient.sequence(), 0); // a refusal does not advance
assert_eq!(recipient.open(b"", &first).as_deref(), Some(&b"first"[..]));
assert_eq!(recipient.open(b"", &second).as_deref(), Some(&b"second"[..]));
assert_eq!(sender.export(b"label", 32), recipient.export(b"label", 32));
assert!(sender.export(b"label", 255 * 32 + 1).is_none());
// A sender's context does not open and a recipient's does not seal.
assert!(sender.open(b"", &first).is_none());
assert!(recipient.seal(b"", b"reply").is_none());
```

Keys in their byte forms, the auth and PSK modes on P-256, and the export-only
AEAD on P-384 with HKDF-SHA384:

```rust
use cryptography::vt::{
    Hpke, HpkeAead, HpkeKdf, HpkeKem, HpkeMode, HpkePrivateKey, HpkePublicKey,
};
use cryptography::CtrDrbgAes256;

let mut rng = CtrDrbgAes256::new(&[0xef; 48]);
let kem = HpkeKem::P256HkdfSha256;
let suite = Hpke::new(kem, HpkeKdf::HkdfSha256, HpkeAead::Aes128Gcm);
let info = b"example protocol v1";
let (recipient_private, recipient_public) = kem.derive_key_pair(&[1; 32]).expect("a key pair");
let (sender_private, sender_public) = kem.generate_key_pair(&mut rng);
let (_, stranger_public) = kem.generate_key_pair(&mut rng);

// The public key is the uncompressed SEC 1 point, validated on arrival.
let wire = recipient_public.serialize();
assert_eq!((wire.len(), wire[0]), (kem.public_key_len(), 0x04));
let received = HpkePublicKey::deserialize(kem, &wire).expect("a point of P-256");
let mut off_curve = wire.clone();
off_curve[64] ^= 1;
assert!(HpkePublicKey::deserialize(kem, &off_curve).is_none());
assert!(HpkePublicKey::deserialize(kem, &wire[..33]).is_none());
// The private key is the scalar, in [1, n - 1].
let stored = recipient_private.serialize();
assert_eq!(stored.len(), kem.private_key_len());
let restored = HpkePrivateKey::deserialize(kem, &stored).expect("a scalar in range");
assert_eq!(restored.to_public_key().serialize(), wire);
assert!(HpkePrivateKey::deserialize(kem, &[0; 32]).is_none());

// Auth mode: the sender gives its private key, the recipient names the
// sender's public key.
let auth = HpkeMode::Auth { sender: &sender_private };
let (enc, mut sender) = suite.setup_sender(&received, info, auth, &mut rng).unwrap();
let sealed = sender.seal(b"", b"from the holder of the sender's key").unwrap();
let from = |sender| suite.setup_recipient(&enc, &restored, info, HpkeMode::Auth { sender });
assert!(from(&sender_public).unwrap().open(b"", &sealed).is_some());
assert!(from(&stranger_public).unwrap().open(b"", &sealed).is_none());

// PSK mode needs both the key and its identifier.
let psk = [7u8; 32];
let without_id = HpkeMode::Psk { psk: &psk, psk_id: b"" };
let with_id = HpkeMode::Psk { psk: &psk, psk_id: b"id" };
assert!(suite.setup_sender(&received, info, without_id, &mut rng).is_none());
assert!(suite.setup_sender(&received, info, with_id, &mut rng).is_some());

// A key of another KEM is refused.
let (_, x448_public) = HpkeKem::X448HkdfSha512.generate_key_pair(&mut rng);
assert!(suite.setup_sender(&x448_public, info, HpkeMode::Base, &mut rng).is_none());

// The export-only AEAD: a secret both sides derive, and no encryption.
let kem = HpkeKem::P384HkdfSha384;
let suite = Hpke::new(kem, HpkeKdf::HkdfSha384, HpkeAead::ExportOnly);
let (recipient_private, recipient_public) = kem.generate_key_pair(&mut rng);
let (enc, exported) = suite
    .send_export(&recipient_public, info, b"session key", 48, HpkeMode::Base, &mut rng)
    .expect("exported");
assert_eq!((enc.len(), exported.len()), (97, 48));
let received =
    suite.receive_export(&enc, &recipient_private, info, b"session key", 48, HpkeMode::Base);
assert_eq!(received, Some(exported));
assert!(suite
    .seal(&recipient_public, info, b"", b"message", HpkeMode::Base, &mut rng)
    .is_none());
```

## Public-Key Performance

Every number in this section was measured on December 1–2, 2026 at cryptography
`4faab92` (0.8.2), in one sweep on three hosts.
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
operation. Their timing has a long tail: they took 173 to 416 rounds to reach
the 10% target, where 113 to 129 of the 149 cases on each host stopped at the
minimum of 50. RSA encryption and verification use the public exponent 65537,
which has two set bits, and decryption and signing use the Chinese remainder
theorem with exponents as long as the primes: at 2048 bits the private
operation costs 29 to 33 times the public one.

### Finite-field public key (1024-bit)

| Operation | Cortex-A76 ms/op | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 ms/op | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 ms/op | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|
| rsa_keygen_1024 | 73.7 | 6.992 | 50 | 21.08 | 1.869 | 50 | 20.2 | 1.917 | 50 |
| rsa_encrypt_1024 | 0.0311 | 5.237e-05 | 50 | 0.008893 | 3.102e-05 | 50 | 0.007615 | 1.77e-05 | 50 |
| rsa_decrypt_1024 | 0.5177 | 0.001237 | 50 | 0.1273 | 0.0004259 | 50 | 0.139 | 0.0003591 | 50 |
| rsa_sign_1024 | 0.5171 | 0.001224 | 50 | 0.1271 | 0.0002663 | 50 | 0.1391 | 0.0003374 | 50 |
| rsa_verify_1024 | 0.03082 | 4.019e-05 | 50 | 0.008804 | 2.682e-05 | 52 | 0.00754 | 2.227e-05 | 50 |
| elgamal_keygen_1024 | 124.7 | 12.46 | 410 | 33.33 | 3.332 | 371 | 28.78 | 2.877 | 416 |
| elgamal_encrypt_1024 | 0.5699 | 0.0005186 | 110 | 0.1447 | 0.0002902 | 50 | 0.1313 | 0.0003317 | 50 |
| elgamal_decrypt_1024 | 0.5689 | 0.001582 | 67 | 0.1409 | 0.0004937 | 50 | 0.129 | 0.0004988 | 50 |
| dsa_keygen_1024 | 128.2 | 12.82 | 300 | 30.79 | 3.078 | 312 | 27.38 | 2.735 | 240 |
| dsa_sign_1024 | 0.2988 | 0.002259 | 50 | 0.07719 | 0.001136 | 50 | 0.07014 | 0.0008568 | 50 |
| dsa_verify_1024 | 0.5722 | 0.001988 | 50 | 0.1417 | 0.0007287 | 50 | 0.1301 | 0.000515 | 50 |
| paillier_keygen_1024 | 65.03 | 1.921 | 50 | 18.4 | 0.7049 | 50 | 17.49 | 0.7262 | 50 |
| paillier_encrypt_1024 | 8.201 | 0.01314 | 50 | 2.17 | 0.003398 | 50 | 1.834 | 0.003507 | 50 |
| paillier_decrypt_1024 | 6.455 | 0.01317 | 50 | 1.697 | 0.003544 | 50 | 1.432 | 0.002511 | 50 |
| paillier_rerandomize_1024 | 6.499 | 0.01117 | 57 | 1.722 | 0.003319 | 50 | 1.452 | 0.002345 | 50 |
| paillier_add_1024 | 0.02202 | 1.251e-05 | 58 | 0.005846 | 8.556e-06 | 50 | 0.004671 | 7.273e-06 | 50 |
| cocks_keygen_1024 | 59.89 | 2.439 | 56 | 16.52 | 0.6569 | 50 | 16.12 | 0.723 | 50 |
| cocks_encrypt_1024 | 1.716 | 0.003323 | 50 | 0.4248 | 0.0009914 | 50 | 0.394 | 0.001058 | 50 |
| cocks_decrypt_1024 | 0.2418 | 0.0006804 | 50 | 0.05723 | 0.0001783 | 50 | 0.06495 | 0.0003362 | 50 |
| rabin_keygen_1024 | 81.39 | 5.201 | 50 | 23.18 | 1.213 | 100 | 21.88 | 1.532 | 50 |
| rabin_encrypt_1024 | 0.003208 | 2.615e-05 | 50 | 0.001205 | 1.658e-05 | 50 | 0.0007931 | 8.845e-06 | 50 |
| rabin_decrypt_1024 | 0.5078 | 0.001328 | 50 | 0.1228 | 0.0003039 | 50 | 0.1362 | 0.0005767 | 50 |
| schmidt_samoa_keygen_1024 | 21.9 | 0.7074 | 50 | 6.689 | 0.2562 | 50 | 6.336 | 0.2119 | 50 |
| schmidt_samoa_encrypt_1024 | 1.713 | 0.002885 | 50 | 0.4237 | 0.0009484 | 50 | 0.3949 | 0.0007677 | 50 |
| schmidt_samoa_decrypt_1024 | 0.5616 | 0.001623 | 50 | 0.1337 | 0.0003048 | 90 | 0.1393 | 0.001529 | 50 |

### RSA (2048-bit)

| Operation | Cortex-A76 ms/op | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 ms/op | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 ms/op | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|
| rsa_keygen_2048 | 655.4 | 65.46 | 190 | 177.3 | 17.69 | 202 | 151.8 | 15.09 | 173 |
| rsa_encrypt_2048 | 0.1079 | 7.023e-05 | 50 | 0.03055 | 3.963e-05 | 50 | 0.02479 | 2.994e-05 | 50 |
| rsa_decrypt_2048 | 3.556 | 0.00447 | 50 | 0.899 | 0.001218 | 50 | 0.8166 | 0.000922 | 50 |
| rsa_sign_2048 | 3.557 | 0.004107 | 50 | 0.8992 | 0.001145 | 68 | 0.8171 | 0.001561 | 50 |
| rsa_verify_2048 | 0.1065 | 8.17e-05 | 50 | 0.03008 | 5.806e-05 | 50 | 0.02431 | 4.226e-05 | 50 |

### ECDSA / ECDH (P-256)

| Operation | Cortex-A76 ms/op | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 ms/op | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 ms/op | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|
| ecdsa_keygen | 1.447 | 0.01649 | 50 | 0.4725 | 0.003096 | 69 | 0.5529 | 0.001744 | 50 |
| ecdsa_sign | 1.452 | 0.005532 | 50 | 0.4666 | 0.003623 | 50 | 0.5529 | 0.002839 | 50 |
| ecdsa_verify | 2.917 | 0.007993 | 50 | 0.9384 | 0.00238 | 61 | 1.112 | 0.005944 | 50 |
| ecdh_keygen | 1.443 | 0.002309 | 50 | 0.4727 | 0.002666 | 50 | 0.556 | 0.002821 | 50 |
| ecdh_agree | 1.436 | 0.01612 | 50 | 0.4705 | 0.04153 | 52 | 0.5462 | 0.002786 | 50 |
| ecdh_serialize | 0.0002329 | 6.721e-06 | 50 | 7.724e-05 | 2.454e-07 | 50 | 6.548e-05 | 3.486e-07 | 50 |

### ECIES / EC ElGamal (P-256)

| Operation | Cortex-A76 ms/op | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 ms/op | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 ms/op | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|
| ecies_keygen | 1.448 | 0.0162 | 50 | 0.4728 | 0.003069 | 50 | 0.555 | 0.002014 | 50 |
| ecies_encrypt | 2.874 | 0.006078 | 50 | 0.9405 | 0.002086 | 50 | 1.105 | 0.003501 | 50 |
| ecies_decrypt | 1.448 | 0.01731 | 50 | 0.4618 | 0.002358 | 50 | 0.5492 | 0.003258 | 50 |
| ec_elgamal_keygen | 1.451 | 0.01682 | 50 | 0.4811 | 0.03171 | 50 | 0.5555 | 0.003215 | 50 |
| ec_elgamal_encrypt | 4.353 | 0.009562 | 50 | 1.447 | 0.09418 | 50 | 1.674 | 0.006087 | 50 |
| ec_elgamal_decrypt | 4.247 | 0.04928 | 50 | 1.365 | 0.003878 | 50 | 1.626 | 0.01036 | 50 |

### Ed25519 / Edwards DH / Edwards ElGamal

| Operation | Cortex-A76 ms/op | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 ms/op | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 ms/op | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|
| ed25519_keygen | 0.1433 | 4.581e-05 | 50 | 0.0233 | 0.0002334 | 50 | 0.02279 | 5.316e-05 | 50 |
| ed25519_sign | 0.113 | 4.235e-05 | 50 | 0.01875 | 2.7e-05 | 50 | 0.01884 | 7.114e-05 | 50 |
| ed25519_verify | 1.969 | 0.01518 | 57 | 0.6229 | 0.003057 | 50 | 0.7335 | 0.003616 | 50 |
| edwards_dh_keygen | 1.665 | 0.02723 | 50 | 0.5241 | 0.001583 | 50 | 0.6075 | 0.00385 | 64 |
| edwards_dh_agree | 0.8317 | 0.01299 | 50 | 0.2634 | 0.001664 | 50 | 0.3108 | 0.002615 | 50 |
| edwards_dh_serialize | 7.128e-05 | 1.092e-06 | 50 | 2.318e-05 | 1.84e-07 | 50 | 2.39e-05 | 3.213e-07 | 50 |
| edwards_elgamal_keygen | 1.657 | 0.01828 | 50 | 0.5452 | 0.0504 | 50 | 0.6056 | 0.002261 | 50 |
| edwards_elgamal_encrypt | 1.754 | 0.01582 | 50 | 0.5664 | 0.001113 | 50 | 0.6628 | 0.003088 | 50 |
| edwards_elgamal_decrypt | 1.381 | 0.01514 | 50 | 0.4431 | 0.04116 | 50 | 0.5082 | 0.002138 | 60 |

### X25519 / X448 (RFC 7748)

| Operation | Cortex-A76 ms/op | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 ms/op | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 ms/op | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|
| x25519_keygen | 0.2744 | 0.0002579 | 62 | 0.03773 | 4.879e-05 | 100 | 0.03606 | 1.463e-05 | 50 |
| x25519_agree | 0.2733 | 0.0003022 | 50 | 0.03735 | 7.396e-05 | 50 | 0.03561 | 1.824e-05 | 50 |
| x25519_scalar_mult_base | 0.2732 | 0.0003063 | 50 | 0.03736 | 8.568e-05 | 50 | 0.03563 | 1.855e-05 | 50 |
| x25519_scalar_mult | 0.2733 | 0.0003157 | 50 | 0.03747 | 0.0004803 | 50 | 0.03561 | 2.014e-05 | 50 |
| x448_keygen | 1.012 | 0.0002155 | 50 | 0.1688 | 0.0001821 | 50 | 0.1478 | 0.0001134 | 57 |
| x448_agree | 1.01 | 0.0001226 | 50 | 0.1681 | 0.0002088 | 50 | 0.1472 | 0.0001161 | 50 |
| x448_scalar_mult_base | 1.01 | 0.0001382 | 50 | 0.1684 | 0.0002211 | 50 | 0.1472 | 0.0001119 | 50 |
| x448_scalar_mult | 1.01 | 0.0001119 | 50 | 0.1684 | 0.0002317 | 50 | 0.1472 | 0.0001079 | 50 |

### ML-KEM (FIPS 203)

| Operation | Cortex-A76 ms/op | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 ms/op | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 ms/op | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|
| mlkem512_keygen | 0.1993 | 0.000187 | 50 | 0.06352 | 8.796e-05 | 150 | 0.07127 | 6.091e-05 | 102 |
| mlkem512_encaps | 0.0462 | 0.0001925 | 53 | 0.01338 | 0.0001448 | 56 | 0.0165 | 1.709e-05 | 50 |
| mlkem512_decaps | 0.06208 | 0.0002298 | 50 | 0.01732 | 0.000158 | 50 | 0.02154 | 0.0001142 | 50 |
| mlkem768_keygen | 0.3127 | 0.0003684 | 50 | 0.1033 | 0.0002662 | 53 | 0.1143 | 0.000176 | 51 |
| mlkem768_encaps | 0.06244 | 0.0003454 | 50 | 0.01786 | 0.0003577 | 50 | 0.0228 | 9.334e-05 | 50 |
| mlkem768_decaps | 0.08372 | 0.0003998 | 50 | 0.02321 | 0.000338 | 50 | 0.02953 | 5.775e-05 | 50 |
| mlkem1024_keygen | 0.4635 | 0.000454 | 68 | 0.1577 | 0.0002906 | 100 | 0.1728 | 0.0003308 | 50 |
| mlkem1024_encaps | 0.08212 | 0.0004063 | 50 | 0.02333 | 0.0004799 | 50 | 0.03055 | 0.0001746 | 50 |
| mlkem1024_decaps | 0.1087 | 0.000596 | 50 | 0.03019 | 0.0002911 | 53 | 0.03931 | 0.000273 | 50 |

### ML-DSA (FIPS 204)

| Operation | Cortex-A76 ms/op | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 ms/op | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 ms/op | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|
| mldsa44_keygen | 0.1366 | 0.0001718 | 100 | 0.03862 | 0.0002475 | 50 | 0.04948 | 0.0001607 | 79 |
| mldsa44_sign | 0.6038 | 0.02247 | 50 | 0.1532 | 0.005252 | 50 | 0.2088 | 0.0076 | 50 |
| mldsa44_verify | 0.06731 | 0.0003487 | 50 | 0.01655 | 0.0001796 | 50 | 0.02235 | 0.0001088 | 50 |
| mldsa65_keygen | 0.2379 | 0.0003996 | 70 | 0.07099 | 0.0004654 | 50 | 0.09162 | 0.0002818 | 50 |
| mldsa65_sign | 0.9991 | 0.05376 | 50 | 0.2323 | 0.008512 | 50 | 0.3341 | 0.01604 | 50 |
| mldsa65_verify | 0.0937 | 0.000534 | 50 | 0.02346 | 0.0003809 | 50 | 0.03167 | 0.0002679 | 50 |
| mldsa87_keygen | 0.356 | 0.0005955 | 50 | 0.1015 | 0.0006796 | 52 | 0.1319 | 0.0002451 | 108 |
| mldsa87_sign | 1.021 | 0.05284 | 50 | 0.2452 | 0.01292 | 50 | 0.3494 | 0.02107 | 50 |
| mldsa87_verify | 0.1325 | 0.0007314 | 50 | 0.03339 | 0.0006156 | 50 | 0.04544 | 0.0002741 | 50 |

### NTRU (NIST PQC round 3)

| Operation | Cortex-A76 ms/op | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 ms/op | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 ms/op | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|
| ntruhps509_keygen | 3.784 | 0.002828 | 50 | 1.175 | 0.0009342 | 50 | 0.9609 | 0.003923 | 76 |
| ntruhps509_encaps | 0.1444 | 0.0002892 | 50 | 0.04566 | 0.0002787 | 50 | 0.04052 | 0.0001421 | 50 |
| ntruhps509_decaps | 0.2579 | 0.0003199 | 50 | 0.07961 | 0.0002192 | 50 | 0.06565 | 0.000515 | 79 |
| ntruhps677_keygen | 3.462 | 0.0008579 | 50 | 1.042 | 0.001633 | 50 | 0.9127 | 0.003941 | 50 |
| ntruhps677_encaps | 0.1919 | 0.0002961 | 100 | 0.05806 | 0.0002426 | 71 | 0.05619 | 0.0002869 | 50 |
| ntruhps677_decaps | 0.2589 | 0.0003283 | 50 | 0.07729 | 0.0003742 | 50 | 0.06806 | 0.0004435 | 50 |
| ntruhps821_keygen | 6.185 | 0.003736 | 50 | 1.848 | 0.001307 | 50 | 1.72 | 0.004065 | 50 |
| ntruhps821_encaps | 0.2587 | 0.0003679 | 100 | 0.07879 | 0.0003358 | 69 | 0.07693 | 0.0004457 | 50 |
| ntruhps821_decaps | 0.4395 | 0.0005963 | 50 | 0.1309 | 0.0006585 | 50 | 0.1214 | 0.0003585 | 50 |
| ntruhrss701_keygen | 4.172 | 0.001935 | 77 | 1.264 | 0.0008827 | 50 | 1.076 | 0.004419 | 50 |
| ntruhrss701_encaps | 0.124 | 0.0003979 | 50 | 0.03994 | 0.0001821 | 50 | 0.03452 | 0.0002033 | 50 |
| ntruhrss701_decaps | 0.2967 | 0.0002576 | 50 | 0.08989 | 0.0003703 | 50 | 0.07707 | 0.0006675 | 51 |

### NTRUEncrypt (IEEE Std 1363.1-2008)

| Operation | Cortex-A76 ms/op | Cortex-A76 CI width (90%) | Cortex-A76 Runs | Cortex-X925 ms/op | Cortex-X925 CI width (90%) | Cortex-X925 Runs | Ryzen AI Max+ 395 ms/op | Ryzen AI Max+ 395 CI width (90%) | Ryzen AI Max+ 395 Runs |
|---|---|---|---|---|---|---|---|---|---|
| ntruees401ep1_keygen | 0.8553 | 0.00148 | 85 | 0.3368 | 0.0008126 | 100 | 0.3426 | 0.001422 | 50 |
| ntruees401ep1_encrypt | 0.2026 | 0.005103 | 50 | 0.05496 | 0.002023 | 50 | 0.05547 | 0.001632 | 50 |
| ntruees401ep1_decrypt | 0.3051 | 0.0009842 | 50 | 0.09578 | 0.0007464 | 52 | 0.1094 | 0.0007875 | 50 |
| ntruees443ep1_keygen | 0.8871 | 0.001064 | 50 | 0.3275 | 0.0008135 | 50 | 0.3191 | 0.0008706 | 50 |
| ntruees443ep1_encrypt | 0.04947 | 0.0005771 | 50 | 0.01698 | 0.0003619 | 50 | 0.0158 | 5.9e-05 | 50 |
| ntruees443ep1_decrypt | 0.08606 | 0.0006284 | 50 | 0.02571 | 0.0002216 | 100 | 0.02514 | 0.0002504 | 50 |
| ntruees449ep1_keygen | 1.065 | 0.002393 | 50 | 0.4142 | 0.001367 | 50 | 0.4058 | 0.001506 | 50 |
| ntruees449ep1_encrypt | 0.3018 | 0.01893 | 50 | 0.08293 | 0.004227 | 50 | 0.08372 | 0.004856 | 62 |
| ntruees449ep1_decrypt | 0.468 | 0.001741 | 50 | 0.1249 | 0.0002843 | 100 | 0.1417 | 0.0004804 | 100 |
| ntruees541ep1_keygen | 0.7787 | 0.001977 | 50 | 0.374 | 0.0006487 | 100 | 0.3607 | 0.001171 | 50 |
| ntruees541ep1_encrypt | 0.1178 | 0.0009588 | 50 | 0.03313 | 0.000415 | 100 | 0.0319 | 0.0001459 | 50 |
| ntruees541ep1_decrypt | 0.1979 | 0.001165 | 50 | 0.05686 | 0.0002682 | 150 | 0.0646 | 0.0006039 | 50 |
| ntruees677ep1_keygen | 1.457 | 0.002896 | 50 | 0.5625 | 0.001733 | 50 | 0.5546 | 0.001974 | 50 |
| ntruees677ep1_encrypt | 0.4087 | 0.006201 | 50 | 0.1117 | 0.000338 | 100 | 0.1082 | 0.0005359 | 50 |
| ntruees677ep1_decrypt | 0.7216 | 0.001731 | 50 | 0.2051 | 0.0006851 | 50 | 0.2118 | 0.0009666 | 50 |
| ntruees1087ep1_keygen | 1.827 | 0.003 | 50 | 0.8764 | 0.0019 | 50 | 0.8463 | 0.00192 | 50 |
| ntruees1087ep1_encrypt | 0.2616 | 0.0007035 | 110 | 0.07404 | 0.0004567 | 50 | 0.07356 | 0.001226 | 50 |
| ntruees1087ep1_decrypt | 0.4642 | 0.001582 | 50 | 0.1365 | 0.0005467 | 69 | 0.1553 | 0.0007341 | 50 |
| ntruees1087ep2_keygen | 1.921 | 0.003641 | 50 | 0.9214 | 0.003342 | 50 | 0.9018 | 0.001422 | 56 |
| ntruees1087ep2_encrypt | 0.4747 | 0.001112 | 100 | 0.1324 | 0.001053 | 50 | 0.1347 | 0.002707 | 50 |
| ntruees1087ep2_decrypt | 0.8578 | 0.002188 | 50 | 0.2506 | 0.001008 | 50 | 0.2889 | 0.0009843 | 50 |
| ntruees1171ep1_keygen | 2.292 | 0.005379 | 50 | 0.9831 | 0.003737 | 51 | 0.9315 | 0.002534 | 50 |
| ntruees1171ep1_encrypt | 0.4105 | 0.002295 | 50 | 0.1281 | 0.0009161 | 50 | 0.1456 | 0.001009 | 50 |
| ntruees1171ep1_decrypt | 0.8545 | 0.00253 | 50 | 0.2361 | 0.00175 | 50 | 0.2454 | 0.001358 | 50 |
| ntruees1499ep1_keygen | 4.297 | 0.004118 | 50 | 1.503 | 0.00197 | 81 | 1.395 | 0.007162 | 50 |
| ntruees1499ep1_encrypt | 0.4294 | 0.001258 | 50 | 0.127 | 0.0005481 | 63 | 0.1395 | 0.000998 | 50 |
| ntruees1499ep1_decrypt | 0.8046 | 0.00198 | 50 | 0.2275 | 0.001979 | 50 | 0.2349 | 0.001261 | 50 |


The radar charts plot representative cases of the tables above as operations
per second on a logarithmic radial axis; the outer ring is faster.

![RSA, DSA and elliptic-curve operations per second (Cortex-A76 / Cortex-X925 / Ryzen AI Max+ 395)](assets/sweep-2026-12-01-pk-rsa-ec-radar.svg)

![Post-quantum operations per second (Cortex-A76 / Cortex-X925 / Ryzen AI Max+ 395)](assets/sweep-2026-12-01-pk-pq-radar.svg)

The first chart covers RSA, DSA, ECDSA, ECDH, Ed25519, X25519 and X448. The
second takes representative axes from ML-KEM, ML-DSA and NTRU;
[POSTQUANTUM.md](POSTQUANTUM.md) has a chart for each of those schemes and the
HQC and UOV tables.

## Practical Guidance

| Need | Types | What they provide |
|---|---|---|
| Encrypt a message to a public key | `Hpke`; `RsaOaep`; `Ecies` | HPKE: an AEAD with associated data, any message length. OAEP: one message of at most $k - 2\,hLen - 2$ bytes. ECIES: a MAC over the ciphertext, with every option of SEC 1 explicit |
| Sign | `Ed25519`; `Ecdsa`; `RsaPss` | signatures in the encodings of RFC 8032, RFC 3279 and RFC 8017 |
| Verify a DSA signature | `Dsa` | FIPS 186-5 approves DSA for verification only |
| Agree on a secret | `X25519`, `X448`; `Ecdh`; `Dh` | the raw shared secret; `cryptography::Hkdf` derives keys from it |
| Add under encryption | `Paillier`; the integer layers of `EcElGamal` and `EdwardsElGamal` | additive homomorphism |
| Compute a published map directly | `ElGamal`, `Rabin`, `Cocks`, `SchmidtSamoa`, `encrypt_raw` and `decrypt_raw` of RSA | the arithmetic with no padding |

## References

[BIBLIOGRAPHY.md](BIBLIOGRAPHY.md) lists every file under `pubs/` and holds
the BibTeX entries.

| Document | Local copy |
|---|---|
| RFC 8017, PKCS #1 v2.2 | [rfc8017-pkcs1-v2_2.pdf](pubs/rfc8017-pkcs1-v2_2.pdf) |
| FIPS 186-4, FIPS 186-5 | [fips186-4.pdf](pubs/fips186-4.pdf), [fips186-5.pdf](pubs/fips186-5.pdf) |
| SP 800-56A Rev. 3 | [sp800-56a-r3.pdf](pubs/sp800-56a-r3.pdf) |
| RFC 6979 | [rfc6979-deterministic-dsa-ecdsa.pdf](pubs/rfc6979-deterministic-dsa-ecdsa.pdf) |
| SEC 1 v2.0, SEC 2 v2.0 | [sec1-v2-elliptic-curve-cryptography.pdf](pubs/sec1-v2-elliptic-curve-cryptography.pdf), [sec2-v2-recommended-elliptic-curve-domain-parameters.pdf](pubs/sec2-v2-recommended-elliptic-curve-domain-parameters.pdf) |
| GEC 2 v0.3, test vectors for SEC 1 | [gec2-v0.3-test-vectors-for-sec1.pdf](pubs/gec2-v0.3-test-vectors-for-sec1.pdf) |
| RFC 5903, RFC 7748, RFC 8032 | [rfc5903.txt](pubs/rfc5903.txt), [rfc7748.txt](pubs/rfc7748.txt), [rfc8032-eddsa.pdf](pubs/rfc8032-eddsa.pdf) |
| RFC 5208, RFC 5480, RFC 5915, RFC 5958, RFC 7468 | [rfc5208.txt](pubs/rfc5208.txt), [rfc5480.txt](pubs/rfc5480.txt), [rfc5915.txt](pubs/rfc5915.txt), [rfc5958.txt](pubs/rfc5958.txt), [rfc7468.txt](pubs/rfc7468.txt) |
| Rivest, Shamir, Adleman (1978) | [rsa-1978.pdf](pubs/rsa-1978.pdf) |
| ElGamal (1985) | [elgamal-1985.pdf](pubs/elgamal-1985.pdf) |
| Paillier (1999) | [paillier-1999.pdf](pubs/paillier-1999.pdf) |
| Rabin (1979) | [rabin-1979-digitalized-signatures-and-public-key-functions.pdf](pubs/rabin-1979-digitalized-signatures-and-public-key-functions.pdf) |
| Cocks (1973) | [cocks-1973-note-on-non-secret-encryption.pdf](pubs/cocks-1973-note-on-non-secret-encryption.pdf) |
| Schmidt-Samoa (2005) | [schmidt-samoa.pdf](pubs/schmidt-samoa.pdf) |

RFC 3279, RFC 5280, RFC 8410, RFC 9180 and X.690 are cited by number. The
repository holds no copy of them.
