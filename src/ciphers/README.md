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

## Stream ciphers and PRNG-based ciphers

| File | Cipher | Standard |
|------|--------|----------|
| `chacha20.rs` | ChaCha20 and XChaCha20 | RFC 8439 |
| `rabbit.rs` | Rabbit | RFC 4503 |
| `salsa20.rs` | Salsa20 | eSTREAM |
| `snow3g.rs` | SNOW 3G | 3GPP TS 35.216 (ETSI/SAGE UEA2 & UIA2, Document 2) |
| `zuc.rs` | ZUC-128 | 3GPP TS 35.222 (ETSI/SAGE 128-EEA3 & 128-EIA3, Document 2) |

## Naming conventions

- Plain struct (e.g., `Aes128`): the fast implementation; may use
  table-driven paths that are not hardened against cache-timing attacks.
- `Ct` suffix (e.g., `Aes128Ct`): the software constant-time variant, whose
  branches and memory accesses do not depend on the key or the data. Most
  evaluate their S-boxes in algebraic normal form with the helpers of
  `crate::ct`; AES uses a boolean circuit, and CAST-128 and Twofish scan the
  whole table for every lookup. Serpent's bitsliced rounds have no table to
  index, so its `Ct` names are aliases of the plain types.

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
