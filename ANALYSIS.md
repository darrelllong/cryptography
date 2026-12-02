# Implementation architecture and review boundaries

This is the maintainer's map of the 0.8.2 implementation: where shared code
belongs, which similarities are mathematical rather than interchangeable, and
what must remain true after a refactor. The [manual](MANUAL.md) describes API
use; [SPECIFICATIONS.md](SPECIFICATIONS.md) connects algorithms to independent
vectors; [VALIDATION.md](VALIDATION.md) describes the executable checks.

## Repository boundaries

```mermaid
flowchart BT
    cryptography[cryptography: schemes, encodings, deterministic generators] -->|enables wipe| rump[rump: integers, fields, number theory]
    entropy[entropy: OS sources, generator adapters, sampling, batteries] -->|optional cryptographic generators| cryptography
    factoring[factoring: factorization algorithms] --> rump
    factoring -->|default features disabled| entropy
```

The arrows are dependency direction, not a claim that every optional dependency
is active. `cryptography` declares `rust-mp` 0.4.0 at `../rump` and enables its
`wipe` feature. `entropy` can adapt the generators without reimplementing them.
Factoring's own dependency graph can omit cryptography and leave rump wiping
disabled. Cargo unifies features **within a resolved graph**; sibling directories
alone do not share feature activation. Inspect `cargo tree -e features` in the
consumer whose behavior matters before drawing a performance conclusion.

General integer operations, binary-field representation and number theory belong
in rump. Cryptographic requirements such as randomized prime testing policy,
valid key construction, protocol encodings and secret lifetime belong here.
Moving a helper into rump is justified when the abstraction is independently
useful arithmetic, not merely because two cryptographic schemes call it.
OS entropy acquisition, sampling distributions and statistical batteries belong
in entropy; a deterministic generator in this crate must not silently acquire an
OS dependency or choose its own seeding policy.

## Layers and their invariants

| Layer | Source entry points | Invariant to preserve |
|---|---|---|
| Primitive operations | [ciphers](src/ciphers/README.md), [hashes](src/hash/README.md) | Exact specified bytes, key sizes, word order, counter and buffering rules |
| Composition | [modes](src/modes/README.md), [HMAC](src/hash/hmac.rs), [HKDF](src/hash/hkdf.rs) | Mode bounds, independent key roles, authentication before plaintext release |
| Random generation | [cprng](src/cprng/README.md) | Seed interpretation and state changes at each Generate/reseed boundary |
| Scheme operations | [public_key](src/public_key/README.md) | Parameter compatibility, valid group elements, canonical encodings and specified rejection behavior |
| Shared low-level helpers | [ct.rs](src/ct.rs) | Width/polynomial/mask conventions, no accidental secret-indexed memory or early carry exits |
| Encoding | [io.rs](src/public_key/io.rs), [pkix.rs](src/public_key/pkix.rs) | Syntax validation followed by scheme-specific mathematical validation |
| Test infrastructure | [test_utils](src/test_utils/), [tests](tests/) | Independent expected results and valid observation of owned memory |

The optional `arm-sha3` path changes only Keccak's permutation implementation,
after runtime feature detection. The root library's AES implementations are
software. Architecture experiments under [fast](fast/) are separate crates.
This distinction matters when attributing benchmark gains to instructions or
claiming that a generic release build exercised a hardware path.

## Small binary fields: share the operation, retain its parameters

For GF(2^m), addition is XOR and multiplication reduces a carryless polynomial
product modulo a chosen irreducible polynomial. The helpers in `ct.rs` take
both `bits` and the low part of the reduction polynomial. The leading x^m term
is implicit. For example, multiplying 0x80 by x in the AES field produces
0x1b, because x^8 = x^4 + x^3 + x + 1 in that quotient.

| Consumer | Width | Low reduction polynomial | Representation / role |
|---|---|---|---|
| AES, HQC F_256, UOV F_256 | 8 | `0x1b` | Byte coefficients; the same field does not imply the same surrounding algorithm |
| UOV F_16 | 4 | `0x03` | Nibble coefficients, x^4 + x + 1 |
| Grasshopper | 8 | `0xc3` | Linear layer's byte field |
| SNOW 3G alpha multiplication | 8 | `0xa9` | Basis for its word-field linear operation |
| SNOW 3G S1 / S2 mixing | 8 | `0x1b` / `0x69` | Linear layers after byte substitution |
| Twofish MDS / RS | 8 | `0x69` / `0x4d` | Linear layer / key compressor |

`gf2_mul` and `gf2_mul_x` are const-evaluable. They build the public tables,
serve the table-driven cipher types at run time and multiply public values.
`gf2_mul_ct`, `gf2_mul_x_ct` and `gf2_inverse_ct` pass each mask through an
optimization barrier, and HQC and UOV use them for products of two secrets.
`gf2_mul_by_public_ct` multiplies a public constant by a secret: the
constant's multiples by the powers of x are built at compile time
(`gf2_multiples`), and one mask word computed from the secret selects among
them behind one barrier. The `Ct` types of Grasshopper, Twofish and SNOW 3G
take their matrix and α products that way. AES doubles the four bytes of a
column at once with `gf2_mul_x4_ct`, one barrier for the column, and SNOW 3G
doubles a byte with `gf2_mul_x_ct`. Key schedules are included. Without the
barrier the compiler may turn a mask into a branch on
the multiplier's bits: it did so in UOV back-substitution on
`aarch64-unknown-linux-gnu` and in Twofish's MDS product on
`x86_64-unknown-linux-gnu`. One macro in `ct.rs` generates both forms, and in
AES one macro generates `xtime`, MixColumns and InvMixColumns over each, so
the arithmetic is stated once. The barrier stores the mask and loads it back,
so a barrier product costs more than a const one. The emitted-code coverage of
the cipher callers is listed in the
[cipher guide](src/ciphers/README.md#naming-conventions).

UOV's packed multiplication accumulates several coefficients in word lanes;
that layout remains specialized because it processes whole vector words. Its
scalar partial products and vector lane masks are separate concepts. HQC's
binary cyclic ring multiplication and Reed–Solomon/Reed–Muller decoding are
also distinct from a byte-field multiply. GHASH/POLYVAL operate on 128-bit field
representations with their own bit conventions and reduction rules. Replacing
these with one byte-oriented interface would hide, rather than remove, the
important differences.

## Buffering is part of the algorithm's observable behavior

[block_buffer.rs](src/hash/block_buffer.rs) maintains a partial block and a
position strictly below the block length between calls. Filling it triggers the
compression callback, clears the block and resets the position. The shared
Merkle–Damgård core supplies padding and length accounting, parameterized by
word type, byte order, block length and length-field width. IVs and compression
functions stay with each hash. SHA-3 uses the same block dispatcher but its own
sponge padding and output phase.

[word_stream.rs](src/ciphers/word_stream.rs) gives SNOW 3G and ZUC the same
byte API over 32-bit keystream words. Byte calls consume a saved partial word
before generating another, with big endian word serialization. The explicit
word API discards pending byte leftovers before returning a fresh word. Sharing
this logic prevents chunk boundaries from changing encryption output; sharing
their state transitions would be incorrect because the ciphers differ.

Mode wrappers such as CTR store only a cipher and start afresh from the supplied
counter on every call. Stateful ChaCha20 preserves partially consumed blocks.
SP 800-90A generators instead update state after **every Generate request**, so
request splitting changes their output. FastKeyErasure preserves stream
continuity across requests. These four behaviors cannot be collapsed into a
single generic “fill buffer” contract.

## Public-key specialization and shared policy

The general curve APIs use rump big integers and cover named and explicit prime
or binary curves. Shared builders keep parameter validation and named tables
consistent. `curve_field.rs` abstracts the arithmetic needed by the general
curve layer; `ec_io.rs` and `edwards_io.rs` share serialization within each
curve family. `ffc_pkix.rs` shares the structural parts of DSA and DH containers,
while constructors retain their different parameter and key checks.

X25519 and Ed25519 use the specialized 5×51-bit field arithmetic in
[fe25519.rs](src/public_key/fe25519.rs). Ed25519 also uses fixed-width scalar
and group operations. X448 uses its 8×56-bit field. Their bounded limbs,
reduction schedules and masked selection are the reason they do not use the
general big-integer backend. A refactor must preserve those timing boundaries,
not just numerical agreement with a variable-time oracle.

NTRU families share [ntru_poly_mul.rs](src/public_key/ntru_poly_mul.rs) and
[ntru_pqc_shared.rs](src/public_key/ntru_pqc_shared.rs); the EES profiles share
[ntru_ees_core.rs](src/public_key/ntru_ees_core.rs). Sampling, coefficient
encodings, modulus and rejection policy remain parameter-specific. ML-KEM and
ML-DSA both use polynomial transforms, but differ in modulus, dimensions,
rounding, packing and proof obligations. Similar loops alone do not justify one
combined scheme engine.

## Parsing and failure are cryptographic policy

A successful DER or byte parser establishes a shape, not a valid key. The
scheme constructor must then check its scalar ranges, point membership,
identity/subgroup policy and cross-field consistency. Standard key containers
and the crate-defined key blobs are different formats even when both use DER.
BER compatibility entry points normalize allowed BER containers before strict
DER parsing; they do not relax the underlying mathematical requirements.

Different operations deliberately expose different failures:

- AEAD rejects a bad tag and preserves the caller's ciphertext. Invalid API
  preconditions, such as an empty GCM nonce, can still panic.
- A KEM with implicit rejection returns a fallback shared secret for an invalid
  ciphertext of the expected shape. Success of the Rust return type is not a
  ciphertext-authentication verdict.
- Signature verification returns a validity decision. Ed25519 uses its stated
  RFC 8032 cofactored verification policy; generic Edwards key import has its
  own identity rejection and must not be described as the same policy.
- UOV signing may retry a singular system; ML-DSA has specified rejection
  loops. HQC regenerates secret vectors with a key-dependent sampler. Masked
  arithmetic inside these operations does not erase the outer timing behavior.

These distinctions belong in API documentation and negative tests. Converting
all failures into one boolean, or assuming `Option::Some` always means
“authenticated,” changes a caller's security interpretation.

## Secret lifetime is more than a destructor

[ct.rs](src/ct.rs) provides volatile wiping for owned storage; rump's enabled
`wipe` feature clears allocated limbs. A destructor cannot clear a copy already
freed by a vector reallocation. UOV's vector encoder therefore writes only the
required bytes of its final word into an exactly sized destination, instead of
appending a full word and truncating. Its capacity regression checks a lifetime
property that output-byte KATs could not detect.

Test observers also need valid memory semantics. Rust typed moves can leave
padding uninitialized even when the destination was previously zero-filled.
The [drop probe](src/test_utils/drop_probe.rs) reads selected initialized field
ranges, or a concrete unpadded type with a documented layout argument. It never
reads a freed vector allocation. Miri checks the instrument and its exercised
layouts.

## Reviewing the next consolidation

A proposed shared helper should name the invariant it centralizes and the
parameters that remain different. Review it in this order:

1. Identify consumers and representations, including endianness, padding,
   modulus, call boundaries and ownership. Compare actual callers, not names.
2. Keep an independent oracle or published KAT. Tests that run the same new
   helper on both sides cannot detect a common arithmetic error.
3. Exercise boundaries: partial words/blocks, empty input, final counter,
   malformed encodings, failure without mutation and exact buffer capacity.
4. Inspect emitted code for secret branches and memory indices on each recorded
   compiler/target. A changed branch budget requires a reasoned classification.
5. Check the consumer feature graphs and downstream tests, especially factoring
   when changing rump or entropy. Attribute benchmark changes to the measured
   source and build, including code-generation settings.

[VALIDATION.md](VALIDATION.md) gives the commands and evidence requirements.
Published vectors establish byte agreement; round trips establish internal
consistency; assembly review and timing experiments address different leakage
questions. None substitutes for the others. Historical benchmark and audit
records remain dated observations rather than claims about an unmeasured head.
