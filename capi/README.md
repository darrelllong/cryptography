# C and C++ interface

This crate exports the post-quantum schemes of
[`cryptography-rs`](../README.md) to C and C++: ML-KEM, HQC, ML-DSA and UOV.
It is a companion crate with its own manifest. The library itself still
contains no C and no FFI, and its `#![deny(unsafe_code)]` is unchanged; the
raw pointers a C boundary needs are confined to the helpers at the top of
[`src/lib.rs`](src/lib.rs).

| File | Content |
|---|---|
| [`include/cryptography.h`](include/cryptography.h) | the C interface, C99 |
| [`include/cryptography.hpp`](include/cryptography.hpp) | a header-only C++17 wrapper over it |
| [`src/lib.rs`](src/lib.rs) | the 70 exported functions |
| [`tests/c_api.rs`](tests/c_api.rs) | published known answers replayed through the exported functions |
| [`tests/smoke.c`](tests/smoke.c), [`tests/smoke.cpp`](tests/smoke.cpp) | a C and a C++ program compiled against the headers |
| [`test.sh`](test.sh) | builds the library and runs all three |

[POSTQUANTUM.md](../POSTQUANTUM.md) is the reference for the schemes: their
parameters, encodings, checks, failures and timing. Every function here is one
call of the Rust API described there.

## Building

Keep the `rump` checkout beside this repository, as the
[library's build](../README.md#building) requires.

```text
cd capi
cargo build --release
```

This writes `target/release/libcryptography_c.a` and the shared library
`libcryptography_c.dylib` or `libcryptography_c.so`. A C program compiles and
links as:

```text
cc -std=c99 -Icapi/include program.c capi/target/release/libcryptography_c.a
```

On Linux add `-lgcc_s -lutil -lrt -lpthread -lm -ldl -lc`, the libraries Rust's
standard library needs; `cargo rustc --release --lib --crate-type staticlib --
--print native-static-libs` reports the list for any target. A C++
program includes `cryptography.hpp` and links the same way with `-std=c++17`.

## Rules of the interface

**Keys are handles.** `cry_<scheme>_keygen` and the `_from_bytes` functions
return opaque pointers. A key is checked once, when it is built, and keeps
what the library caches for it, such as ML-KEM's expanded matrix. Each handle
is released with its `_free`; a private key wipes itself there, as it does
when dropped in Rust. `_free` accepts `NULL`. A handle may be used from
several threads at once.

**Everything else is a caller buffer.** Ciphertexts, signatures, shared
secrets and encoded keys are bytes the caller owns. An output buffer's length
must equal the length the scheme defines, which the `_len` functions return.
A call that does not return `CRY_OK` has written nothing and stored no handle.
A pointer may be `NULL` only where its length is 0.

**The caller supplies all randomness.** The library has no entropy source,
and this interface adds none. Seeds, encapsulation randomness and salts are
parameters. Draw each from the operating system (`getentropy`, `getrandom`,
`BCryptGenRandom`) and use it once. The entry points are the library's
derandomized ones:

| Function | Rust entry point | Random input |
|---|---|---|
| `cry_mlkem_keygen` | `MlKem::keygen_from_seed` | 64-byte seed $d \Vert z$ |
| `cry_mlkem_encaps` | `MlKem::encaps_with_randomness` | 32-byte $m$ |
| `cry_mlkem_private_key_from_bytes` | `MlKemPrivateKey::from_wire_bytes` | 32 bytes for the pair-wise consistency test |
| `cry_hqc_keygen` | `Hqc::keygen_from_seed` | 32-byte seed |
| `cry_hqc_encaps` | `Hqc::encaps_with_randomness` | $m$ of `cry_hqc_message_len` bytes and a 16-byte salt |
| `cry_mldsa_keygen` | `MlDsa::keygen_from_seed` | 32-byte seed $\xi$ |
| `cry_mldsa_sign` | `MlDsa::sign_with_randomness_and_context` | 32-byte `rnd`; 32 zero bytes select the deterministic variant |
| `cry_uov_keygen` | `Uov::keygen_from_seed` | 32-byte $\mathrm{seed}_{sk}$ |
| `cry_uov_sign` | `Uov::sign_with_salt` | 16-byte salt |

HQC's `message` is the secret random value of HQC-KEM.Encaps, not application
data. `cry_mlkem_keygen` is ML-KEM.KeyGen_internal and does not run the
pair-wise consistency test that `MlKem::keygen` runs on a new pair.

**Secrets in caller buffers are the caller's.** The interface wipes its own
temporary copies of shared secrets and encoded private keys. It cannot wipe
the seed, the shared secret or the encoded private key in the caller's
memory.

**Timing is the library's.** The [timing table](../README.md#timing-and-secret-handling)
applies unchanged: HQC decapsulation is variable-time in the key, ML-DSA
signing includes the specification's rejection sampling, and UOV signing
retries on a singular system.

## Status codes

| Code | Value | Meaning |
|---|---:|---|
| `CRY_OK` | 0 | success |
| `CRY_ERR_NULL` | 1 | a required pointer was `NULL` |
| `CRY_ERR_PARAMETER_SET` | 2 | unknown parameter set or UOV variant |
| `CRY_ERR_LENGTH` | 3 | a buffer's length is not the one the scheme defines |
| `CRY_ERR_ENCODING` | 4 | a key of the right length failed the scheme's checks |
| `CRY_ERR_VERIFY` | 5 | the signature does not verify, has the wrong length, or is malformed |
| `CRY_ERR_SIGN` | 6 | signing gave up as its specification allows: 814 rejected attempts in ML-DSA, 256 singular systems in UOV |
| `CRY_ERR_CONTEXT` | 7 | an ML-DSA context longer than 255 bytes |
| `CRY_ERR_INTERNAL` | 8 | a panic inside the library, caught at the boundary |

Decapsulating an invalid ciphertext of the right length is not an error. Both
KEMs return `CRY_OK` and the implicit-rejection secret.

## C

```c
#include <unistd.h>
#include "cryptography.h"

uint8_t seed[CRY_MLKEM_SEED_LEN], m[CRY_MLKEM_RANDOMNESS_LEN];
uint8_t ct[1088], ours[32], theirs[32];
cry_mlkem_public_key *pk = NULL;
cry_mlkem_private_key *sk = NULL;

if (getentropy(seed, sizeof seed) || getentropy(m, sizeof m)) abort();
if (cry_mlkem_keygen(CRY_MLKEM_768, seed, &pk, &sk) != CRY_OK) abort();
if (cry_mlkem_encaps(pk, m, ct, sizeof ct, theirs) != CRY_OK) abort();
if (cry_mlkem_decaps(sk, ct, sizeof ct, ours) != CRY_OK) abort();
/* ours == theirs */
cry_mlkem_public_key_free(pk);
cry_mlkem_private_key_free(sk);
```

## C++

Keys are move-only objects that release their handle in the destructor. A
failed call throws `cryptography::error`, whose `code()` is the status.
`verify` returns `bool`.

```cpp
#include "cryptography.hpp"
namespace c = cryptography;

c::seed32 seed, rnd;   // filled from the operating system
auto keys = c::mldsa::keygen(c::mldsa::set::mldsa65, seed);
c::bytes sig = keys.priv.sign("a message", rnd, "a context");
bool ok = keys.pub.verify("a message", sig, "a context");

c::mldsa::public_key peer(c::mldsa::set::mldsa65, keys.pub.to_bytes());
```

## Tests

```text
capi/test.sh
```

The script runs `cargo test --release`, then compiles `tests/smoke.c` as C99
and `tests/smoke.cpp` as C++17 with `-Wall -Wextra -Wpedantic -Werror`, links
each with the static library and runs it.

`tests/c_api.rs` calls the exported functions as a C program does and compares
their output with published answers from the vector files in
[`tests/vectors/`](../tests/vectors/), whose provenance is in
[POSTQUANTUM.md](../POSTQUANTUM.md#known-answer-vectors):

| Scheme | Answers compared | Sets |
|---|---|---|
| ML-KEM | both keys, ciphertext, shared secret and the implicit-rejection secret of the `pq-crystals/kyber` vectors | 512, 768, 1024 |
| ML-DSA | both keys and the three deterministic signatures of the `pq-crystals/dilithium` vectors | 44, 65, 87 |
| HQC | the seed, the digests of the encapsulation key and ciphertext, and the shared secret of record 0 of each v5.1.0 response file | HQC-1, HQC-3, HQC-5 |
| UOV | csk, the digests of cpk, epk and esk, and the signature of record 0 of each set of the round-3 reference KAT, signed under esk and csk and verified under cpk and epk | Ip, Is, III, V |

These are 13 records, enough to show that the boundary passes the right bytes
in the right order. The library's own tests replay the complete files. The
same test file checks that a refused key returns `CRY_ERR_ENCODING`, and that
a call with a null pointer or a wrong length returns its code and writes
nothing.

## Not covered

- The symmetric, classical public-key and NTRU parts of the library have no
  C interface.
- PKIX encodings (`SubjectPublicKeyInfo`, PKCS #8) and the crate-defined key
  blobs are not exported; keys cross the boundary in the scheme's own byte
  layout.
- No entry point draws randomness itself.
- The symbols carry no version. The interface is new in the unreleased tree
  and may change with the library's 0.x releases.
