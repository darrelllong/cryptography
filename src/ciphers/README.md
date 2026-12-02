# ciphers

Block and stream cipher primitive implementations.

Each file in this directory covers one cipher family: key schedule, encrypt,
decrypt, and the optional software constant-time (`Ct`) variant. Operating
modes, authenticated encryption and MACs live in `../modes/` and `../hash/`.

## Block ciphers

| File | Cipher | Key sizes | Block |
|------|--------|-----------|-------|
| `aes.rs` | AES (FIPS 197) | 128 / 192 / 256 bit | 128 bit |
| `camellia.rs` | Camellia (RFC 3713) | 128 / 192 / 256 bit | 128 bit |
| `cast128.rs` | CAST-128 / CAST5 (RFC 2144) | 40–128 bit | 64 bit |
| `des.rs` | DES and Triple-DES (FIPS 46-3) | 56 / 112 / 168 bit | 64 bit |
| `grasshopper.rs` | Grasshopper (RFC 7801 / GOST R 34.12-2015) | 256 bit | 128 bit |
| `magma.rs` | Magma (RFC 8891 / GOST R 34.12-2015) | 256 bit | 64 bit |
| `present.rs` | PRESENT (ISO/IEC 29192-2) | 80 / 128 bit | 64 bit |
| `seed.rs` | SEED (RFC 4269 / KS X 1213) | 128 bit | 128 bit |
| `serpent.rs` | Serpent (AES finalist) | 128 / 192 / 256 bit | 128 bit |
| `simon.rs` | SIMON (NSA, 10 variants) | varies | 32–128 bit |
| `sm4.rs` | SM4 / SMS4 (GM/T 0002-2012) | 128 bit | 128 bit |
| `speck.rs` | SPECK (NSA, 10 variants) | varies | 32–128 bit |
| `twofish.rs` | Twofish (AES finalist) | 128 / 192 / 256 bit | 128 bit |

## Stream ciphers

| File | Cipher | Standard |
|------|--------|----------|
| `chacha20.rs` | ChaCha20; XChaCha20 | RFC 8439; draft-irtf-cfrg-xchacha-03 |
| `rabbit.rs` | Rabbit | RFC 4503 |
| `salsa20.rs` | Salsa20 | eSTREAM |
| `snow3g.rs` | SNOW 3G | 3GPP TS 35.216 (ETSI/SAGE UEA2 & UIA2, Document 2) |
| `zuc.rs` | ZUC-128 | 3GPP TS 35.222 (ETSI/SAGE 128-EEA3 & 128-EIA3, Document 2) |

## Naming conventions

- Plain struct (e.g., `Aes128`): the fast implementation; may use
  table-driven paths that are not hardened against cache-timing attacks.
- `Ct` suffix (e.g., `Aes128Ct`): uses arithmetic or fixed scans in place of
  secret-indexed S-box lookups. Most evaluate their S-boxes in algebraic normal
  form with the helpers of
  `crate::ct`; AES uses a boolean circuit, and CAST-128 and Twofish scan the
  whole table for every lookup. Serpent's bitsliced rounds have no table to
  index, so its `Ct` names are aliases of the plain types.

DES and TDEA constructors branch when rejecting weak or repeated keys.
The [assembly checker](../../scripts/ct_codegen.sh) reads three operations of
every `Ct` block-cipher type at every key size, and of Serpent's three types:
the key schedule, `encrypt_block` and `decrypt_block`. `TripleDesCt` has a
key-schedule claim for each keying option. For `Snow3gCt` and `Zuc128Ct` it
reads initialisation and `fill`. In each it lists the conditional branches and
the loads that index constant data by a register. `new_wiping`, the `BlockCipher`
and `StreamCipher` trait methods and `next_word` have no claim of their own.

The aliases `Camellia`, `Serpent` and `Twofish` select their 128-bit-key types;
`Present` selects `Present80`, `Cast5` selects `Cast128`, and `Sms4` selects
`Sm4`. Their `Ct` aliases select the corresponding `Ct` types.

## Shared utilities

- `simon_speck_util.rs`: the word loads, stores and rotations `simon.rs` and
  `speck.rs` share.
- `word_stream.rs`: the byte interface over the 32-bit keystream words of
  `snow3g.rs` and `zuc.rs`, with its tests.
- `cast128_tables.rs`: RFC 2144 Appendix A S-box constants, kept in a separate
  file so `cast128.rs` shows the algorithm rather than the data tables.
- `mod.rs`: module declarations, the `impl_block_cipher!` macro that
  implements `BlockCipher` for every block cipher, and the `Ct` policy note
  enforced by `src/scrub.rs`.

## Primitive shape and stream position

`BlockCipher::encrypt` and `decrypt` transform exactly one block in place and
panic for a slice of another length. A key schedule can process many blocks;
that does not define a secure message mode. Use the
[mode layer](../modes/README.md) for its IV, padding and authentication rules.
The table above gives effective DES key bits; DES constructors take eight bytes
including parity bits, and key validation can reject weak keys. Concrete
constructors document variable key sizes and refusal rules. `Des::new` and
`DesCt::new` return `Result<_, DesKeyError>`. TDEA uses `new_2key` and
`new_3key`; `mode()` returns `TDesMode`. [des.rs](des.rs) also exposes the
`KeySchedule`, `key_schedule` and `is_weak_or_semi_weak_key` helpers.

`StreamCipher::fill` and `apply_keystream` XOR the next keystream bytes into
their destination. ChaCha20's separate `keystream` method overwrites
the destination. These byte APIs retain partial output across calls.
Recreating a cipher with the same key and nonce starts the stream again.

```rust
use cryptography::ChaCha20;

let key = [0x42; 32]; // fixture
let nonce = [0x24; 12];
let mut whole = ChaCha20::new(&key, &nonce);
let mut split = ChaCha20::new(&key, &nonce);
let mut a = [0xa5; 80];
let mut b = a;
whole.fill(&mut a);
split.fill(&mut b[..3]);
split.fill(&mut b[3..]);
assert_eq!(a, b);

let mut raw = [0xa5; 80];
ChaCha20::new(&key, &nonce).keystream(&mut raw);
let mut zeroed = [0u8; 80];
ChaCha20::new(&key, &nonce).fill(&mut zeroed);
assert_eq!(raw, zeroed);
```

| Family | Key bytes | Nonce / IV bytes | Position behavior |
|---|---|---|---|
| ChaCha20 | 32 | 12 | 32-bit block counter; panics on exhaustion instead of wrapping |
| XChaCha20 | 32 | 24 | HChaCha-derived subkey, then the same bounded ChaCha20 stream |
| Salsa20 | 16 or 32 | 8 | 64-bit block counter; caller controls positioning |
| Rabbit | 16 | 8, or explicit no-IV constructor | Byte buffer over its state evolution; no-IV restart repeats the stream |
| SNOW 3G, ZUC-128 | 16 | 16 | Byte calls share buffered big endian words; explicit word calls discard pending byte leftovers |

ChaCha20/XChaCha20 expose `keystream_remaining`; starting at counter 1 leaves
64 fewer bytes than starting at zero. `set_counter` clears the byte buffer and
can re-enter an already used range, so it is not a safe nonce allocator.
Neither these streams nor CTR authenticate their output. SNOW 3G and ZUC here
are cipher primitives, not complete telecom bearer/direction framing APIs.

## Reading or changing a cipher

Keep key scheduling separate from rounds when reading known-answer vectors;
a correct encryption/decryption round trip can hide a shared byte-order error.
The `Ct` variants must match the plain variants for every key size. The `Ct`
types of AES, Grasshopper, Twofish and SNOW 3G take every run-time field
product of a secret byte, key schedule included, through
`gf2_mul_by_public_ct`, `gf2_mul_x4_ct` and `gf2_mul_x_ct` in
[ct.rs](../ct.rs), whose masks pass an optimization barrier. The const forms `gf2_mul` and `gf2_mul_x` build tables and
serve the table-driven types. CAST-128, Camellia, Twofish, SNOW 3G and ZUC
compile the table-driven and `Ct` paths as separate instances of one generic
function, so a `Ct` type's machine code holds no table-driven arm. Run the
assembly checker on every target after changing these helpers or a `Ct` path. The
[architecture guide](../../ANALYSIS.md) explains why
GF(256) consumers retain their reduction polynomials and why packed arithmetic
remains specialized.

Schedules and buffered keystream are owned secrets and are wiped on drop.
Borrowed constructor inputs remain owned by the caller; use each concrete
`*_wiping` constructor when transferring a mutable secret buffer for erasure.
Review both an algorithm's KATs and its split-stream/counter-limit tests after
changing buffering, then use [VALIDATION.md](../../VALIDATION.md) for emitted-code
checks. Source-level branchlessness alone does not establish the timing of a
compiled binary.
