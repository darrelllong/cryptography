# Work queue

Open work after 0.9.0. Completed changes are in [CHANGELOG.md](CHANGELOG.md).
[The September audit](AUDIT.md) links its findings to their resolutions.

## Timing

| Item | State | Evidence |
|---|---|---|
| X25519 and X448 on processors with `FEAT_DIT` | The Apple M4 Pro separates an all-zero scalar from a dense one, and two scalars by their swap counts, unless `PSTATE.DIT` is set. The library does not set it: that takes inline assembly, and production `unsafe` code is confined to volatile wiping and the optional SHA-3 path. | [RESULTS.md](scripts/ct_timing/RESULTS.md#x25519-on-the-m4-pro-is-the-processors-timing-mode) |
| RSA decryption's conversion to octets | A rump integer holds no leading zero limbs, so `I2OSP` of the recovered integer handles one 64-bit limb fewer for each leading zero limb of the encoded message. For `k ≡ 1 (mod 8)` that limb is OAEP's `Y` or the first octet of a PKCS #1 v1.5 block. Removing it needs a fixed-width integer in rump. | [ASYMMETRIC.md](ASYMMETRIC.md#variable-time-operations) |

## Validation coverage

- The load listing of [ct_codegen.sh](scripts/ct_codegen.sh) follows a table
  named by a symbol. A table on the stack or the heap, such as the window
  table of HQC's ring product and UOV's oil scalars, and a table passed to a
  function are outside it.
- RFC 9180 publishes no known answers for DHKEM(P-384, HKDF-SHA384) or
  HKDF-SHA384. An independent implementation's vectors for those two would
  add to the round trips and refusals in
  [kat_rfc9180_hpke.rs](tests/kat_rfc9180_hpke.rs).

## Packaging

The manifest requires `rust-mp` **0.4.0** through `../rump`, and crates.io has
0.3.0. Registry publication of this crate follows that of `rust-mp` 0.4.0. The
crate's tests pass against rump at its `v0.4.0` tag and at `87a6e46`. The
supported source-build layout is in [README.md](README.md#building).
