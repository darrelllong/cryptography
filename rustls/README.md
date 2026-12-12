# rustls provider

This crate is a [rustls](https://docs.rs/rustls) `CryptoProvider` in which
every primitive comes from [`cryptography-rs`](../README.md). It is a
companion crate with its own manifest, because it depends on `rustls` and on
an entropy source, and the library depends on neither.

The provider speaks TLS 1.3 only.

| Part | What it offers | Library type |
|---|---|---|
| Cipher suites | `TLS_AES_256_GCM_SHA384`, `TLS_AES_128_GCM_SHA256`, `TLS_CHACHA20_POLY1305_SHA256` | `Gcm<Aes256Ct>`, `Gcm<Aes128Ct>`, `ChaCha20Poly1305`; `Sha256`, `Sha384`, `Hmac` |
| Key exchange | X25519MLKEM768 (`0x11EC`), X25519 | `X25519PrivateKey`, `MlKem` |
| Signing keys | Ed25519, ML-DSA-44, ML-DSA-65, ML-DSA-87, from PKCS #8 | `Ed25519PrivateKey`, `MlDsaPrivateKey` |
| Signatures verified | the four above; ECDSA on P-256, P-384 and P-521; RSA PKCS #1 v1.5 and RSA-PSS, 2048 to 8192 bits | `EcdsaPublicKey`, `RsaPkcs1v15Sign`, `RsaPss` |
| Randomness | `/dev/urandom`, or `ProcessPrng` on Windows | `entropy::rng::OsRng` |

## Using it

From crates.io:

```toml
[dependencies]
cryptography-rustls = "0.9.1"
rustls = { version = "0.23.49", default-features = false, features = ["std"] }
```

To build from source, keep the [`rump`](https://github.com/darrelllong/rump)
and [`entropy`](https://github.com/darrelllong/entropy) checkouts beside this
repository. The library has no entropy source by design; this crate takes the
operating system's from `entropy` (the `rng-entropy` package), built without
its test batteries.

```rust
use std::sync::Arc;

let config = rustls::ClientConfig::builder_with_provider(Arc::new(
    cryptography_rustls::provider(),
))
.with_safe_default_protocol_versions()?
.with_root_certificates(roots)
.with_no_client_auth();
```

A server is the same with `ServerConfig::builder_with_provider` and
`with_single_cert`, given an Ed25519 or ML-DSA certificate chain and its
PKCS #8 key. `CryptoProvider::install_default` makes the provider the
process default instead.

[`examples/https_get.rs`](examples/https_get.rs) is a client that checks a
public server's certificate against the Mozilla roots and reports what was
negotiated:

```text
$ cargo run --release --example https_get -- www.cloudflare.com github.com
www.cloudflare.com: TLS13_AES_256_GCM_SHA384, X25519MLKEM768, HTTP/1.1 200 OK
github.com: TLS13_AES_128_GCM_SHA256, X25519, HTTP/1.1 200 OK
```

## What is left out, and why

The provider leaves out what the library computes on variable-time big
integers with a long-term secret.

| Left out | Reason |
|---|---|
| RSA and ECDSA private keys | The library signs with them on variable-time big integers, and a server signs with its long-term key for every client that connects. `load_private_key` refuses them. |
| ECDH on P-256, P-384 and P-521 | The scalar multiplication is variable-time. |
| TLS 1.2 | It would need the two items above to be useful. |
| QUIC, HPKE (Encrypted Client Hello), stateless session tickets | Not implemented. Resumption and early data work from the server's session store. |

Verification handles only public values, so RSA and ECDSA signatures are
verified. A client built on this provider therefore connects to servers with
RSA and ECDSA certificates, as the example above does. A server built on it
needs an Ed25519 or ML-DSA certificate.

A protected record's five header bytes are authenticated as they arrive.
rustls's own providers rebuild that header from constants, so they do not
notice a changed version byte or outer type on a protected record; this one
refuses the record.

The record protection is the library's `Ct` AES, which has no table lookups
indexed by secrets, and its masked GHASH. They are slower than the
table-driven AES.

What is kept is not all constant-time. ML-DSA signing has the
specification's rejection loop, so its time varies from one signature to the
next. HQC decapsulation is variable-time in the key; the HQC hybrid uses each
key for one decapsulation.
[The library's timing section](../README.md#timing-and-secret-handling) and
[POSTQUANTUM.md](../POSTQUANTUM.md) state what is claimed for each primitive
and what is not; this crate adds no claim of its own. It has not been
audited, and it is not FIPS validated.

## HQC

`kx::X25519HQC1` is a hybrid of HQC-1 and X25519, laid out as X25519MLKEM768
is: the HQC encapsulation key or ciphertext first, the X25519 public key
second, and the two 32-byte secrets concatenated in that order.

HQC has no assigned TLS group. The crate uses `0xFE48`, in the range
RFC 8446 reserves for private use, so the group interoperates only with
another endpoint running this crate.

`provider_with_hqc()` offers the HQC hybrid and X25519, without
X25519MLKEM768. The ML-KEM hybrid has to go: a rustls server ranks any
codepoint it does not recognise below the ML-KEM hybrids, whatever order the
provider lists them in, so HQC is chosen only when one side does not offer
ML-KEM. Two endpoints built on `provider_with_hqc()` negotiate the HQC
hybrid. A standard peer negotiates plain X25519 with it, which is not
post-quantum. It is an experiment, not something to deploy.

## Tests

```text
cd rustls
cargo test --release --locked
```

[`tests/handshake.rs`](tests/handshake.rs) runs complete handshakes in memory
between this provider and stock rustls on
[aws-lc-rs](https://docs.rs/aws-lc-rs), in both directions, and between this
provider and itself. The certificates are generated when the tests run, by
`rcgen` on aws-lc-rs, so the keys this provider loads were encoded by another
implementation.

| Test | What it establishes |
|---|---|
| `every_suite_and_group_in_every_pairing` | 3 suites × 2 groups × 3 pairings; payloads from 0 to 100 000 bytes echoed in both directions |
| `defaults_negotiate_the_hybrid` | X25519MLKEM768 is chosen when both sides have it |
| `hybrid_client_falls_back_to_its_x25519_component`, `hello_retry_request_reaches_the_hybrid` | the hybrid's X25519 share serves an X25519-only server; a HelloRetryRequest moves a client to the hybrid |
| `ed25519_and_mldsa_server_certificates`, `client_authentication` | each stack signs with Ed25519 and each ML-DSA set, and the other verifies |
| `ecdsa_and_rsa_server_certificates_are_verified` | ECDSA P-256, P-384, P-521 and RSA certificates held by an aws-lc-rs server |
| `ecdsa_and_rsa_private_keys_are_refused`, `loaded_keys_match_their_certificates` | what the key loader takes and refuses |
| `a_certificate_from_another_root_is_refused`, `a_modified_record_is_refused` | failures are failures |
| `expired_and_misnamed_certificates_are_refused` | expired, not yet valid, and for another name |
| `key_update` | traffic keys rotate in both directions |
| `hqc_hybrid_with_itself`, `hqc_hybrid_does_not_break_standard_peers` | the private-use group |

[`tests/primitives.rs`](tests/primitives.rs) drives the adapters one at a
time through rustls's traits: SHA-256 and SHA-384 (FIPS 180-4), HMAC
(RFC 4231), HKDF (RFC 5869 Appendix A.1 to A.3), the first derivation of the
TLS 1.3 key schedule (RFC 8448 §3), and the refusals of the key exchange
groups: shares of the wrong length, X25519 points of small order, and an
ML-KEM encapsulation key with an unreduced coefficient.

[`tests/stress.rs`](tests/stress.rs) is the adversarial and volume testing.
It takes about a minute and a half with the ignored test, a quarter of a minute without.

| Test | What it establishes |
|---|---|
| `every_handshake_byte_is_authenticated` | one bit changed in every byte of every handshake flight, in every pairing: the handshake fails, or the connection cannot carry data. The exceptions are the version bytes of unprotected records, which TLS 1.3 says to ignore, and the header bytes an aws-lc-rs receiver does not check |
| `ecdsa_`, `rsa_`, `ed25519_`, `mldsa_verification_matches_aws_lc` | valid signatures and thousands of changed keys, messages and signatures get the same verdict from this provider and from aws-lc-rs |
| `signatures_cross_verify` | Ed25519 and ML-DSA signatures made here verify there, and the reverse |
| `random_verification_inputs`, `damaged_private_keys`, `random_key_shares`, `changed_ciphertexts_change_the_secret` | random and damaged inputs are refused or handled; nothing panics |
| `resumption_and_early_data` | resumed handshakes and 0-RTT data in every pairing |
| `one_byte_at_a_time`, `random_payload_lengths` | the wire delivered a byte at a time; payloads of random lengths |
| `bulk_transfer` | 64 MiB each way per suite, against aws-lc-rs |
| `keys_rotate_at_the_record_limit` | with the limit lowered to 50 records, the keys are replaced every 50 and the peer follows |
| `past_the_aes_gcm_record_limit` (ignored; 100 s) | 2²⁴ + 70 000 records each way, past the AES-GCM limit, with the real limit |
| `disturbed_records_deliver_only_a_true_prefix` | application records dropped, repeated, reordered, cut short, changed, replayed and invented, 4000 times: what is delivered is always a prefix of what was sent, and never all of it without an error |
| `disturbed_handshake_flights` | the same done to handshake flights, 3000 times: the handshake fails or stalls, or the disturbance was one TLS 1.3 ignores and the connection works |
| `concurrent_connections_over_tcp`, `concurrent_randomness` | 24 clients at once over sockets in every pairing; the randomness source from many threads |

[`tests/wycheproof.rs`](tests/wycheproof.rs) (ignored) runs
[Project Wycheproof](https://github.com/C2SP/wycheproof)'s vectors, which
are not in the repository:

```text
python3 interop/wycheproof.py /tmp/wycheproof
WYCHEPROOF_VECTORS=/tmp/wycheproof/vectors.txt \
    cargo test --release --test wycheproof -- --ignored --nocapture
```

That is 9562 vectors: ECDSA, RSA PKCS #1 v1.5, RSA-PSS, Ed25519 and ML-DSA
verification, X25519, ML-KEM-768, AES-GCM, ChaCha20-Poly1305, HKDF and HMAC.
Every valid vector is accepted and every invalid one refused. The signature
vectors also go through aws-lc-rs, and the two agree on all 7812, including
the ones Wycheproof marks as acceptable either way.

### Other implementations

[`interop/run.py`](interop/run.py) runs this provider against other TLS
stacks over local sockets, as a server and as a client:

```text
python3 interop/run.py          # add --quick for smaller transfers
```

It needs OpenSSL 3.5 or later (`OPENSSL` names the binary) and uses Go,
GnuTLS and an OpenSSL-backed curl where they are installed. OpenSSL
generates the certificates: Ed25519, ML-DSA-44, -65 and -87 with the private
key as a seed and expanded, RSA at 2048, 3072 and 4096 bits with
PKCS #1 v1.5 and PSS signatures, and ECDSA on P-256, P-384 and P-521.

| Direction | Cases |
|---|---|
| Server, to `openssl s_client` | every identity × group × suite; transfers to 5 MB; HelloRetryRequest; resumption; early data; KeyUpdate; refusal of TLS 1.2, of a P-256-only client and of a client that distrusts the root |
| Server, to Go, `gnutls-cli`, curl | the groups each has; transfers |
| Server, client certificates | OpenSSL and Go clients with each kind of certificate, the three RSA-PSS signature schemes; a missing or untrusted certificate refused |
| Client, to `openssl s_server` | every identity above, including the RSA and ECDSA ones; group × suite; client certificates; refusals |
| Client, to Go and `gnutls-serv` | the same, with the groups each has |
| HQC | the private-use group with itself, and its fallback with OpenSSL |

### Public servers

[`examples/sweep.rs`](examples/sweep.rs) connects to each host of a list
twice, with this provider and with aws-lc-rs given the same suites and
groups, sends an HTTP request, and compares what happened.
[`interop/hosts.txt`](interop/hosts.txt) holds 520 targets, among them
badssl.com's deliberately broken endpoints and eight connections that ask a
server for another site's name.

```text
cargo run --release --example sweep -- interop/hosts.txt
    [--suite AES256|AES128|CHACHA20] [--group X25519MLKEM768|X25519]
```

It sends each host its own name and a generic User-Agent, nothing else. A
host both refuse the same way counts as agreement. A host only one of them
reaches, after three retries, is a difference, and the exit status is 1.

### Results

The runs of 2026-12-12, before the crate was first committed:

| Run | Where | Result |
|---|---|---|
| `cargo test`, ignored tests included | macOS arm64; Linux x86-64 (four hosts) and arm64 (two), on Rust 1.93, 1.95 and 1.100; Rust 1.87 on macOS without the ignored ones | all pass |
| Wycheproof | the same seven hosts | 9562 vectors, none wrong, no disagreement with aws-lc-rs |
| `interop/run.py` | macOS arm64: OpenSSL 3.5.10, Go 1.27, GnuTLS 3.8.14 | 409 pass, 0 fail, curl skipped (not built on OpenSSL) |
| `interop/run.py` | Ubuntu 26.04 x86-64, three hosts: OpenSSL 3.5.5, Go 1.26, GnuTLS 3.8.12, curl | 421 pass, 0 fail, none skipped |
| `interop/run.py` | Debian 13 x86-64 and arm64: OpenSSL 3.5.10, Go 1.24, GnuTLS 3.8.9, curl | 421 pass, 0 fail, none skipped |
| `interop/run.py` | Ubuntu 24.04 arm64: OpenSSL 3.5.10 built from source, Go 1.26, GnuTLS 3.8.3 | 409 pass, 0 fail, curl skipped (built on OpenSSL 3.0) |
| Between machines, through ssh tunnels: the example server on one, the example client on the other, with this provider and with aws-lc-rs as the client; 2 certificates × 2 groups × 3 suites, 3 MB each | macOS arm64 with each of the four Linux hosts, both directions | 192 pass, 0 fail |
| `sweep interop/hosts.txt` | macOS and five Linux hosts, on two networks | 425 to 428 connect alike, 72 to 75 refused alike, 0 differences |
| the same | a sixth Linux host, 24 hosts at once | 324 to 400 connect alike; the rest reset at connect, as below; 0 differences |
| the same, `--workers 4` | that host | 426 connect alike, 72 refused alike |
| the same, ChaCha20 only; AES-128 with X25519 only; AES-256 with the hybrid only | macOS | 414, 420 and 359 connect alike; 0 differences |
| `sweep` over the first 15 000 names of the [Tranco](https://tranco-list.eu) list | macOS | 9782 connect alike (7541 with X25519MLKEM768), 1540 refused alike, 3678 not reached by either, 0 differences |

One name of the 15 000 was first reported as a difference, because the
reference's connection timed out; three repeats had both refused alike, and
it is counted so above. `fsf.org` was in the list for these runs and has
been taken out: it drops TCP connections at random, which twice showed as a
difference with a timeout on one side.

On the sixth host, connections to servers that answer when tried one at a
time were refused when 24 hosts were tried at once. A packet capture showed
the resets arriving with a TTL of 63 whatever the server, where the same
servers' own packets arrive with 54, 56 or 246: something one hop past the
router sends them. It happens before any TLS and to both providers alike.
`--workers` lowers the number tried at once, and `SWEEP_TRACE=1` prints each
address that refused.

The refusals are servers without TLS 1.3 or without X25519, and certificates
both providers reject. Most of the names not reached do not resolve.

The test dependencies need a C compiler, because aws-lc-rs is C. The crate
itself builds from Rust alone. `Cargo.lock` holds `rcgen` and `time` at
versions that build on Rust 1.87, the library's minimum.
