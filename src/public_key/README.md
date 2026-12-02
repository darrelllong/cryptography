# public_key

Public-key cryptography written from the published specifications in pure
Rust: classical schemes over the integers, elliptic-curve schemes in
short-Weierstrass, twisted-Edwards and Montgomery form, lattice KEMs and
signatures, multivariate UOV signatures and code-based HQC. Shared encoding
modules provide standard containers where supported and crate-defined blobs.

Multiprecision arithmetic (`BigUint`, `BigInt`, Montgomery contexts and
residues, GF(2^m)) comes from the sibling
[rump](https://github.com/darrelllong/rump) crate; this directory holds only
the arithmetic that is specific to a scheme.

## From bytes to a protocol operation

A parser establishes the scheme's representation and mathematical requirements;
it does not authenticate who supplied a key. Follow the full chain:

1. Select the expected scheme and parameter set from the protocol, and bound
   incoming lengths before allocating.
2. Choose the format actually on the wire: raw scheme bytes, standard
   SPKI/PKCS #8, or the crate-defined key blob. These are not interchangeable.
3. Check the parser result and the operation's parameter compatibility. Never
   replace a rejected key with a default key or silently switch parameter sets.
4. Bind the peer identity and transcript in the surrounding protocol. For KEMs,
   use the shared secret in the protocol's KDF and authenticated next step.
5. Treat exported private-key bytes as another secret allocation owned by the
   application, even though the original key object wipes itself on drop.

A compact example of a public-key/signature wire boundary:

```rust
use cryptography::vt::{MlDsa, MlDsaParameterSet, MlDsaPublicKey, MlDsaSignature};

let params = MlDsaParameterSet::MlDsa44;
let (public, private) = MlDsa::keygen_from_seed(params, &[0x42; 32]); // fixture
let signature = MlDsa::sign_deterministic(&private, b"message").unwrap();
let public_bytes = public.to_wire_bytes();
let signature_bytes = signature.to_wire_bytes();
let received_key = MlDsaPublicKey::from_wire_bytes(params, &public_bytes).unwrap();
let received_sig = MlDsaSignature::from_wire_bytes(params, &signature_bytes).unwrap();
assert!(MlDsa::verify(&received_key, b"message", &received_sig));
assert!(!MlDsa::verify(&received_key, b"changed", &received_sig));
assert!(MlDsaSignature::from_wire_bytes(params, &signature_bytes[..10]).is_none());
```

This uses the empty ML-DSA context. The [manual](../../MANUAL.md#ml-dsa-contexts-are-signed-inputs)
shows nonempty contexts and their separate refusal semantics. For KEMs, a parsed
but invalid ciphertext can yield an implicit-rejection secret; a successful
`Option` return is not an authenticity decision. Raw RSA, ElGamal, curve ElGamal
and Paillier retain their mathematical message spaces and malleability; they do
not become authenticated byte-message encryption by adding a serializer.

## Timing

The `crate::vt` namespace re-exports the scheme types without changing their
implementations. Timing properties belong to the operations below.

Variable-time, and documented as such: RSA, DSA, Diffie-Hellman, ElGamal,
Paillier, Rabin, Cocks and Schmidt-Samoa run `rump` big-integer arithmetic
whose timing depends on the operands; generic Weierstrass and Edwards schemes
(ECDSA, ECDH, EC-ElGamal, ECIES, EdDSA, Edwards DH and ElGamal) run
curve arithmetic on the same numbers. NTRUEncrypt SVES-3 instead uses inline
`u16` polynomial arrays and sparse index lists. Its variable-time behavior comes
from rejection loops, secret-indexed sparse convolutions and recovered-length
hashing, as detailed in [ntru_ees_core.rs](ntru_ees_core.rs).

Fixed-width or masked implementations have more specific operation boundaries,
as stated in their module documentation:

- `x25519.rs` and `x448.rs`: fixed-radix limbs (5×51 and 8×56 bits) and a
  mask-driven conditional swap in the RFC 7748 Montgomery ladder.
- `ed25519.rs`: fixed-width comb and scalar arithmetic for key generation
  and signing; verification uses variable-time arithmetic.
- `uov.rs`: masked field arithmetic and elimination; signing retries a
  singular system with a new vinegar vector.
- `ml_kem.rs`: data-independent arithmetic on the secret polynomials, and
  decapsulation, including the implicit-rejection selection, by masks.
- `hqc.rs`: masked vector arithmetic, decoding, ciphertext comparison and
  shared-key selection. Decapsulation remains variable-time in the key
  because it regenerates the private vectors with rejection sampling.
- `ml_dsa.rs`: data-independent arithmetic on the secret values, masked
  rejection tests and hint counting, `sample_in_ball` by masked scans, and
  the same work on every signing attempt whichever rejection test fails; the
  rejection sampling FIPS 204 itself specifies with data-dependent loops
  stays as specified.
- The round-3 NTRU KEMs (`ntru_hps*.rs`, `ntru_hrss701.rs`): the
  constant-time sort of the specification's §1.10.5 and masked integer
  helpers.
- Private-key equality for ML-KEM, ML-DSA, round-3 NTRU, X25519, X448,
  Ed25519, EdDSA, HQC and UOV uses comparisons without an early exit.
  This comparison policy is separate from each operation's timing.

## PKIX layer

RSA, supported EC/FFC schemes, X25519/X448, Ed25519, ML-KEM and ML-DSA
use the standard containers below. Other families, including UOV and HQC,
use their documented wire and crate-defined blob formats.

| File | Contents |
|------|----------|
| `pkix.rs` | `AlgorithmIdentifier` (RFC 5280 §4.1.1.2), `SubjectPublicKeyInfo` (RFC 5280 §4.1.2.7), `OneAsymmetricKey` / PKCS #8 `PrivateKeyInfo` (RFC 5958 §2, RFC 5208 §5), compile-time `ObjectIdentifier`s, the RFC 7468 `PUBLIC KEY` and `PRIVATE KEY` text forms, and the BER receivers RFC 5958 §2 and RFC 7468 §10 and §13 require, which bring any BER encoding of a container to DER in front of the strict decoders |
| `io.rs` | The strict X.690 DER reader and encoders; the BER-to-DER converter; the RFC 7468 §2 text parser and RFC 4648 §4 base64; the crate-defined `SEQUENCE OF INTEGER` blob and flat XML form and the macros that derive `to_key_blob` / `from_key_blob` / `to_pem` / `from_pem` / `to_xml` / `from_xml` from a schema |
| `rsa_io.rs` | RSA in PKCS #1 (`RSAPublicKey`, `RSAPrivateKey`), PKCS #8 and `SubjectPublicKeyInfo` under `rsaEncryption` |
| `ec_pkix.rs` | Short-Weierstrass keys: `SubjectPublicKeyInfo` under `id-ecPublicKey` / `id-ecDH` with `namedCurve` (RFC 5480), RFC 5915 `ECPrivateKey` alone and inside `OneAsymmetricKey`, shared by ECDSA, ECDH and ECIES |
| `edwards_io.rs` | Shared twisted-Edwards key validation and blob, PEM, XML and point encodings |
| `ec_io.rs` | The crate-defined blob, PEM and XML encodings of short-Weierstrass keys, shared by ECDSA, ECDH, EC-ElGamal and ECIES |
| `ffc_pkix.rs` | DSA under `id-dsa` with `Dss-Parms`, Diffie-Hellman under `dhpublicnumber` with `DomainParameters` (RFC 3279 §2.3.2, §2.3.3), in `SubjectPublicKeyInfo` and `OneAsymmetricKey` |
| `curve_pkix.rs` | X25519, X448 and Ed25519 under RFC 8410: the key bytes themselves in the BIT STRING, `CurvePrivateKey` in the OCTET STRING, the optional version 2 public key |
| `ml_pkix.rs` | The private-key `CHOICE` (seed, expanded key, or both) of ML-KEM (RFC 9935 §6) and ML-DSA (RFC 9881 §6) |
| `rfc6979.rs` | Deterministic nonce derivation shared by DSA and ECDSA (RFC 6979 §3.2), with the `bits2int` rule of §2.3.2 |

Decoders named for DER accept strict DER only. Where a standard requires a
receiver to accept BER, a `*_ber` entry point or the text decoder converts
first and the DER decoder then reads the result, so BER support adds nothing
inside the strict parsers. Which key contents an algorithm's specification
itself requires in DER, and are therefore left alone by the converter, is
tabulated in `pkix.rs`.

## Arithmetic policy

| File | Purpose |
|------|---------|
| `curve_field.rs` | Montgomery residues and scratch shared by prime-field Weierstrass and Edwards formulas |
| `fe25519.rs` | Five-limb arithmetic modulo 2^255 − 19 for X25519 and Ed25519 |
| `sc25519.rs` | Fixed-width Ed25519 scalar arithmetic modulo L |
| `ed25519_group.rs` | Fixed-base comb used by Ed25519 key generation and signing |
| `montgomery_ladder.rs` | Shared fixed-width ladder schedule for X25519 and X448 |
| `primes.rs` | Cryptographic policy over `rump`'s number theory: the SHAKE256-hardened primality test for untrusted inputs, DSA-style group construction, and the CSPRNG bridge to `rump::random::RandomSource` |

## Classical schemes

| File | Scheme | Specification |
|------|--------|---------------|
| `rsa.rs` | RSA primitive with CRT decryption | RFC 8017 |
| `rsa_pkcs1.rs` | RSAES-OAEP, RSASSA-PSS, RSAES-PKCS1-v1_5 and RSASSA-PKCS1-v1_5 | RFC 8017 |
| `dh.rs` | Finite-field Diffie-Hellman over a prime-order subgroup | NIST SP 800-56A |
| `dsa.rs` | DSA with FIPS 186-4 Appendix A domain parameters | FIPS 186-4 |
| `elgamal.rs` | ElGamal encryption over a safe-prime full group or prime-order subgroup | ElGamal 1985 |
| `cocks.rs` | Cocks's non-secret encryption | Cocks 1973 |
| `paillier.rs` | Paillier additively homomorphic encryption | Paillier 1999 |
| `rabin.rs` | Rabin encryption | Rabin 1979 |
| `schmidt_samoa.rs` | Schmidt-Samoa encryption | Schmidt-Samoa 2005 |

## Short-Weierstrass curves

| File | Contents |
|------|----------|
| `ec.rs` | Prime-field and binary-field curve arithmetic, Jacobian ladders on Montgomery residues; NIST P-192/224/256/384/521, secp256k1, and the binary curves B-163…B-571 and K-163…K-571 |
| `ecdsa.rs` | ECDSA (FIPS 186-5), with RFC 6979 nonces |
| `ecdh.rs` | Elliptic-curve Diffie-Hellman |
| `ec_elgamal.rs` | ElGamal encryption over a curve group |
| `ecies.rs` | ECIES (SEC 1 v2.0 §5.1) |

## Twisted Edwards curves

| File | Contents |
|------|----------|
| `ec_edwards.rs` | Twisted Edwards arithmetic over prime fields, with the general-`a` addition law and fixed-base tables |
| `ed25519.rs` | Ed25519 (RFC 8032) |
| `eddsa.rs` | EdDSA-style signatures over any twisted Edwards curve |
| `edwards_dh.rs` | Diffie-Hellman over twisted Edwards curves |
| `edwards_elgamal.rs` | ElGamal encryption over twisted Edwards curves |

## Montgomery curves

| File | Contents |
|------|----------|
| `x25519.rs` | X25519 (RFC 7748 §5) |
| `x448.rs` | X448 (RFC 7748 §5) |

## Hybrid public-key encryption

| File | Contents |
|------|----------|
| `hpke.rs` | HPKE (RFC 9180): every KEM, KDF and AEAD identifier of its §7 in all four modes, with the single-shot functions and secret export. The X25519 and X448 KEMs run on the ladders of `x25519.rs` and `x448.rs`; the P-256, P-384 and P-521 KEMs run on the variable-time scalar multiplication of `ec.rs` |

## Lattice schemes

| File | Contents |
|------|----------|
| `ml_kem.rs` | ML-KEM-512/768/1024 (FIPS 203) |
| `ml_dsa.rs` | ML-DSA-44/65/87 (FIPS 204) |
| `ntru_pqc_shared.rs` | The round-3 NTRU KEM shared by its four parameter sets: sampling, packing, the constant-time sort, encapsulation and decapsulation |
| `ntru_poly_mul.rs` | Polynomial multiplication shared by the round-3 NTRU KEM and NTRUEncrypt |
| `ntru_hps509.rs`, `ntru_hps677.rs`, `ntru_hps821.rs`, `ntru_hrss701.rs` | ntruhps2048509, ntruhps2048677, ntruhps4096821, ntruhrss701 |
| `ntru_ees_core.rs` | NTRUEncrypt SVES-3 (IEEE Std 1363.1-2008, ANSI X9.98), shared by the nine parameter-set modules |
| `ntru_ees401ep1.rs`, `ntru_ees443ep1.rs`, `ntru_ees449ep1.rs`, `ntru_ees541ep1.rs`, `ntru_ees677ep1.rs`, `ntru_ees1087ep1.rs`, `ntru_ees1087ep2.rs`, `ntru_ees1171ep1.rs`, `ntru_ees1499ep1.rs` | One `define_ees_set!` invocation each, binding the parameter constants and the ring degree |

## Multivariate and code-based schemes

| File | Contents |
|---|---|
| `uov.rs` | UOV v3.0, four parameter sets and classic/pkc/pkc+skc forms; compressed verification streams public coefficients |
| `hqc.rs` | HQC v5.1, HQC-1/3/5; seed-based private keys, code decoding and implicit rejection |

## Naming conventions

- `*_with_nonce` — a deterministic entry point that takes its randomness
  from the caller.
- `to_wire_bytes` / `from_wire_bytes` — compact scheme encodings without
  algorithm parameters; the scheme documentation identifies a standard or
  crate-defined interoperability profile.
- `to_key_blob` / `from_key_blob`, `to_pem` / `from_pem`, `to_xml` /
  `from_xml` — the crate-defined encodings of `io.rs`, positional and
  schema-shaped; the PEM label and the XML root tag name the type.
- `to_spki_der` / `from_spki_der`, `to_pkcs8_der` / `from_pkcs8_der`,
  `from_pkcs8_ber`, `to_spki_pem` / `from_spki_pem`, `to_pkcs8_pem` /
  `from_pkcs8_pem` — the PKIX containers for the supported families listed
  above, with their specified algorithm identifiers.
- `to_sec1_der` / `from_sec1_der` / `from_sec1_ber` / `from_sec1_pem` and
  the PKCS #1 `to_pkcs1_*` / `from_pkcs1_*` — the bare key structures of
  RFC 5915 and RFC 8017.
