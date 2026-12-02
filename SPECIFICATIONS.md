# What each algorithm implements, and what checks it

Every scheme in this crate is written from a published specification. This file
says, for each one, which document and which part of it, where its known answers
come from, and which tests refuse malformed input. It separates three claims the
reviews ask to keep apart:

- **conformance to a specification**, which the specification's own published
  answers check;
- **interoperability**, which agreement with another implementation checks;
- **refusal**, which tests of malformed, out-of-range and degenerate input check.

Tests named without a file are unit tests in the named module; `tests/…` names
are integration tests. Most vector files live in `tests/vectors/`, with
provenance in their headers. The round-3 NTRU response files live in `kat/`;
[kat/README.md](kat/README.md) identifies their source and replay procedure.

## Block and stream ciphers

| Algorithm | Specification | Known answers | Refusals and limits |
|---|---|---|---|
| AES-128/192/256 | FIPS 197 | `fips197_appendix_c1_aes128`, `…c2_aes192`, `…c3_aes256`, `fips197_appendix_a1_key_expansion`; `aes_matches_openssl_ecb` | `block_cipher_trait_refuses_wrong_block_length` |
| Camellia-128/192/256 | RFC 3713 (ISO/IEC 18033-3) | `camellia128_kat`, `camellia192_kat`, `camellia256_kat`, and the `Ct` twins | `block_cipher_trait_refuses_wrong_block_length` |
| CAST-128 | RFC 2144 §A | `cast128_128bit_kat`, `cast128_80bit_kat`, `cast128_40bit_kat` | `key_length_below_range_rejected`, `key_length_above_range_rejected`, `empty_key_rejected` |
| DES, Triple-DES | FIPS 46-3, SP 800-67 Rev. 2 | `tdes_3key_sp800_67_appendix_b_kat`, CAVP `KAT_TDES` tables, `des_matches_openssl_ecb` | weak and semi-weak keys refused, repeated key components refused, `block_cipher_trait_refuses_short_block` |
| Kuznyechik | RFC 7801 (GOST R 34.12-2015) | `s_vectors`, `r_vectors`, `l_vectors`, `encrypt_decrypt_rfc` | `block_cipher_rejects_wrong_length` |
| Magma | RFC 8891 (GOST R 34.12-2015) | `t_vectors`, `g_vectors`, `key_schedule_vectors` | `block_cipher_rejects_wrong_length` |
| PRESENT-80/128 | Bogdanov et al., CHES 2007 (ISO/IEC 29192-2) | `present80_kats`, `present128_kats`, and the `Ct` twins | `block_cipher_rejects_wrong_length` |
| Rabbit | RFC 4503 | `rfc4503_appendix_a1_without_iv_setup`, `rfc4503_appendix_a2_with_iv_setup` | `new_wiping_zeroes_inputs_and_matches_new` |
| Salsa20 | Bernstein's Salsa20 specification; eSTREAM vectors | `salsa20_128bit_estream_set1_vector0`, `salsa20_256bit_estream_set1_vector0` | `counter_carries_across_the_32_bit_boundary` |
| SEED | RFC 4269 | `round_keys_match_rfc4269_appendix_b1`, `seed_kats`, `seed_matches_openssl_ecb` | `block_cipher_rejects_wrong_length` |
| Serpent-128/192/256 | AES submission (Anderson, Biham, Knudsen) | `serpent128_standard_byte_order_vector`, `submission_variable_key_vectors` | `block_cipher_rejects_wrong_length` |
| SIMON | Beaulieu et al., "The SIMON and SPECK Families of Lightweight Block Ciphers" | `simon32_64_kat`, `simon48_72_kat`, `simon64_128_kat`, … | `block_cipher_rejects_wrong_length` |
| SPECK | the same paper | `speck32_64_kat`, `speck48_72_kat`, `speck48_96_kat`, … | `block_cipher_rejects_wrong_length` |
| SM4 | GM/T 0002-2012 (GB/T 32907-2016) | `sm4_matches_openssl_ecb`, `sm4_and_sm4ct_match_random_vectors` | `block_cipher_rejects_wrong_length` |
| Twofish-128/192/256 | AES submission (Schneier et al.) | submission vectors in `twofish::tests` | `block_cipher_rejects_wrong_length` |
| ChaCha20, XChaCha20 | RFC 8439 §2.3; draft-irtf-cfrg-xchacha-03 | `chacha20_rfc8439_block1_vector`, `hchacha20_draft_vector`, `tests/kat_rfc8439.rs`, `tests/kat_xchacha20.rs` | `keystream_past_the_last_block_panics`, `xchacha20_past_the_last_block_panics` |
| SNOW 3G | ETSI/SAGE UEA2 & UIA2 specification | the specification's test sets in `snow3g::tests` | `next_word_discards_and_wipes_pending_bytes` |
| ZUC-128 | ETSI/SAGE 128-EEA3 & 128-EIA3 specification | the specification's test sets in `zuc::tests` | `next_word_discards_and_wipes_pending_bytes` |

## Hashes, MACs and key derivation

| Algorithm | Specification | Known answers | Refusals and limits |
|---|---|---|---|
| SHA-1, SHA-2 family | FIPS 180-4 | `tests/kat_hash.rs` (NIST "Examples with Intermediate Values"), padding-boundary checks against OpenSSL | — |
| SHA-3, SHAKE | FIPS 202 | `tests/kat_hash.rs`, padding-edge checks against OpenSSL; round constants, ρ and π recomputed from their definitions | — |
| MD5 | RFC 1321 | RFC 1321 §A.5 digests in `md5::tests` (`md5_empty`, `md5_streaming_abc`, `md5_known_vector`), `md5_matches_openssl`; the `T` table recomputed from `⌊2³² |sin i|⌋` | — |
| RIPEMD-160 | Dobbertin, Bosselaers, Preneel, "RIPEMD-160: A Strengthened Version of RIPEMD" | the paper's test suite in `ripemd160::tests` (`ripemd160_empty`, `ripemd160_abc`, `ripemd160_message_digest`, …) | — |
| HMAC | FIPS 198-1, RFC 2104 | `tests/kat_hmac_cmac.rs` (RFC 4231, RFC 2202) | `hmac_*_verify_refuses_every_wrong_tag` (every flipped bit, prefix, wrong key or message) |
| CMAC | SP 800-38B | `tests/kat_hmac_cmac.rs`, the SP 800-38B examples for AES-128/192/256 and TDEA (`cmac_aes128_example_3`, …) | 64-bit and 128-bit blocks only |
| HKDF | RFC 5869 | `rfc5869_case_1_sha256` through `rfc5869_case_7_sha1_no_salt` | `expand_rejects_overlong_output` (255·HashLen) |

## Modes and authenticated encryption

| Mode | Specification | Known answers | Refusals and limits |
|---|---|---|---|
| CTR, CBC, CFB, OFB, ECB | SP 800-38A | mode examples in `modes::tests`, cross-checked against OpenSSL | padding and length rules per mode |
| GCM, GMAC | SP 800-38D | `tests/kat_gcm.rs` (McGrew–Viega, the submission SP 800-38D cites) | payload and AAD bounds of §5.2.1.1, tag refusal on every perturbation |
| GCM-SIV | RFC 8452 | `tests/kat_rfc8452_gcm_siv.rs` (Appendix C) | nonce and length rules, tag refusal |
| CCM | SP 800-38C | `tests/kat_ccm.rs` (SP 800-38C and RFC 3610) | nonce 7–13 bytes, tag in {4,6,…,16}, refusal on perturbation |
| OCB3 | RFC 7253 | `tests/kat_rfc7253_ocb.rs` (Appendix A, every AES parameter set) | nonce at most 120 bits, tag lengths 128/96/64 |
| EAX | Bellare, Rogaway, Wagner, "A Conventional Authenticated-Encryption Mode" (ePrint 2003/069) | `eax_aes128_eprint_2003_069_known_vectors` | `eax_tamper_rejected`; 128-bit block ciphers only |
| SIV | RFC 5297 | `rfc5297_a1_deterministic_vector`, `rfc5297_a2_nonce_based_vector` | at most 126 associated-data components, 2³⁹−128 bit plaintext |
| XTS | SP 800-38E (IEEE Std 1619-2007) | `xts_aes128_ieee1619_annex_b_vectors` | data unit at least one block, at most 2²⁰ blocks |
| AES key wrap | RFC 3394 | `aes_key_wrap_rfc3394_4_1` through `…_4_6` | minimum wrapped lengths, integrity check on unwrap |
| Poly1305 | RFC 8439 §2.5 | `tests/kat_rfc8439.rs`, the §2.5.2 example | one-time key discipline documented; `verify` is constant-time |
| ChaCha20-Poly1305 | RFC 8439 §2.8 | `tests/kat_rfc8439.rs` (Appendix A) | 2³⁸−64 byte plaintext bound, tag refusal |
| GHASH, POLYVAL | SP 800-38D §6.3, RFC 8452 §3 | field vectors in `ghash::tests`, the GCM and GCM-SIV suites | masked selection over the multiples table; source-level timing claim |

## Deterministic generators

| Generator | Specification | Known answers | Refusals and limits |
|---|---|---|---|
| CTR_DRBG (AES-256, no df) | SP 800-90A Rev. 1 §10.2.1 | `tests/kat_ctr_drbg.rs` (CAVP, 120 trials, both AES paths) | request and reseed-interval bounds, additional input at most seedlen |
| Hash_DRBG (SHA-256) | SP 800-90A Rev. 1 §10.1.1 | `tests/kat_hash_hmac_drbg.rs` (CAVP, 120 trials) | `ReseedRequired`, `RequestTooLarge`, `InputTooShort`; one Generate per call |
| HMAC_DRBG (SHA-256) | SP 800-90A Rev. 1 §10.1.2 | `tests/kat_hash_hmac_drbg.rs` (CAVP, 120 trials) | the same three refusals |
| Fast key erasure | Bernstein, "Fast-key-erasure random-number generators" (2017) | `first_refills_match_openssl_chacha20` | served bytes erased, no process identity, reseed discards unserved bytes |

## Public-key schemes

| Scheme | Operations the known answers cover | Specification | Known answers | Refusals and limits |
|---|---|---|---|---|
| RSA primitive | keygen, encrypt, decrypt | Rivest–Shamir–Adleman (1978); RFC 8017 §3 key shapes | key derivation and CRT checks in `rsa::tests` | RFC 8017 exponent ranges, CRT fault check, blinding |
| RSAES-OAEP, RSASSA-PSS | encrypt, decrypt, sign, verify | RFC 8017 §7.1, §8.1 | NIST ACVP KTS-OAEP and CAVP PSS sigver vectors in `rsa_pkcs1::tests` | modulus floors, salt and label rules, decoding refusals |
| RSAES-PKCS1-v1_5, RSASSA-PKCS1-v1_5 | encrypt, decrypt, sign, verify | RFC 8017 §7.2, §8.2, §9.2 | RFC 8017 prints none. In `rsa_pkcs1::tests`: the encoded messages built by hand from §7.2.1 and §9.2 Note 1, and the installed `openssl` as oracle (`dgst -sign` and `-verify` for each hash function, `pkeyutl -encrypt` and `-decrypt`) | the `k - 11` message bound, modulus floors, one `None` for every decryption error, whole-block comparison on verify |
| DSA | keygen, sign, verify, domain-parameter validation | FIPS 186-4 | `tests/kat_fips186_dsa.rs` (CAVP key pairs, siggen, sigver), `tests/kat_rfc6979.rs`; CAVP domain parameters accepted and a wrong generator refused in `dsa::tests` | domain-parameter validation, nonce draw bound, refusal of `r` or `s` = 0 |
| Diffie-Hellman | keygen, agree | SP 800-56A Rev. 3 §5.7.1.1 | `tests/kat_kas_ffc.rs` (CAVP KAS FFC) | partial public-key validation, small-subgroup refusal |
| ECDSA | keygen, sign, verify | FIPS 186-5 (SEC 1 v2.0 arithmetic) | `tests/kat_rfc6979.rs` (deterministic vectors), CAVP-style checks in `ecdsa::tests` | identity and off-curve keys refused, high-`s` accepted on verify, strict and BER DER decoders |
| ECDH | keygen, agree | SP 800-56A Rev. 3, RFC 5903 | `tests/kat_rfc5903_ecdh.rs` (§8, three curves) | peer-curve mismatch, identity and invalid points refused |
| X25519, X448 | scalar mult, agree | RFC 7748 §5, §6 | §5.2 vectors and the 1- and 1000-iteration cases in `x25519::tests` and `x448::tests`, §6 agreement in `tests/kat_rfc7748.rs`; the million-iteration cases are `#[ignore]`-gated, run with `--release -- --ignored` | all-zero shared secret refused; fixed-width masked ladder, with input-class timing results in `scripts/ct_timing/RESULTS.md` |
| Ed25519 | keygen, sign, verify | RFC 8032 §5.1 | RFC 8032 §7.1 vectors in `ed25519::tests`; the fixed-base comb against the generic arithmetic in `ed25519_group::tests`, the arithmetic modulo `L` against big integers in `sc25519::tests` | decoding exactly per §5.1.3, cofactored verification, small-order keys accepted and documented; signing uses fixed-width masked arithmetic; emitted branches reviewed on three targets by `scripts/ct_codegen.sh` and timing measured in `scripts/ct_timing` |
| EdDSA (generic Edwards) | keygen, sign, verify | Schnorr/EdDSA construction over this crate's Edwards arithmetic | round-trip and cross-checks in `eddsa::tests` | curve and order validation, identity refusal |
| ECIES | encrypt, decrypt | SEC 1 v2.0 §5.1 | GEC 2 vectors in `tests/vectors/sec1_gec2_ecaes.txt`, NIST CAVP ECC CDH in `ecies::tests`, and `tests/vectors/cavp_ansx963_2001_kdf.rsp` | key-derivation and MAC rules, ciphertext refusal |
| HPKE | key derivation, encap, decap, key schedule, seal, open, export, and the single-shot forms | RFC 9180 §4–§7: every KEM, KDF and AEAD identifier of Tables 2, 3 and 5, in all four modes | `tests/vectors/rfc9180_test_vectors.txt` (the 128 vectors of the file the RFC cites as its test vectors: KEMs 0x0010, 0x0012, 0x0020 and 0x0021, KDFs 0x0001 and 0x0003, the four AEAD identifiers, all four modes; six of each vector's 257 encryptions), read by `tests/kat_rfc9180_hpke.rs` and the module's own tests. RFC 9180 publishes no known answers for DHKEM(P-384, HKDF-SHA384) or HKDF-SHA384; round trips in every mode with every AEAD, the sizes of Tables 2 and 3 and decapsulation refusals check them | VerifyPSKInputs; the key validation of §7.1.4 (points off the curve, the point at infinity, the all-zero shared secret); keys of another KEM; context roles; the export-only AEAD; sequence-number exhaustion; refusal on a changed encapsulation, info string, associated data or ciphertext |
| EC-ElGamal, Edwards ElGamal | keygen, encrypt, decrypt | ElGamal's map over curve groups (this crate's profile) | round-trip and homomorphism tests | non-neutral subgroup public keys required; point encryption accepts the identity and subgroup points and refuses other points and nonces outside [1, n); ciphertext decoders and point decryption require a valid C1 and accept a neutral C2 |
| ElGamal (finite field) | keygen, encrypt, decrypt | ElGamal (1985) | small-modulus vectors in `elgamal::tests` | safe-prime full group or FIPS 186-4 prime-order subgroup; degenerate nonce and secret refused |
| Paillier | keygen, encrypt, decrypt, add | Paillier (1999) | homomorphic identities in `paillier::tests` | modulus and base validation |
| Rabin | keygen, encrypt, decrypt | Rabin (1979), with a tag to select the root | round-trip and root-selection tests | four-root ambiguity resolved by tag; refusal on tampering |
| Schmidt-Samoa | keygen, encrypt, decrypt | Schmidt-Samoa (2005) | round-trip tests | prime and modulus validation |
| Cocks | keygen, encrypt, decrypt | Cocks, CESG memorandum (1973) | round-trip tests | prime validation, `pi` invertibility |
| ML-KEM | keygen, encaps, decaps | FIPS 203 | `tests/vectors/ml_kem_acvp_fips203.txt` (NIST ACVP), pq-crystals oracle vectors | §7.2 and §7.3 key checks, pair-wise test on seedless import, implicit rejection |
| ML-DSA | keygen, sign, verify | FIPS 204 | `tests/vectors/ml_dsa_fips204_subset.txt` (ACVP keyGen, sigGen, sigVer) | expanded-key consistency, range checks, hedged and deterministic paths |
| UOV | keygen, sign, verify, ExpandPK, ExpandSK | NIST additional signatures Round 3, "UOV: Algorithm Specifications and Supporting Documentation" v3.0 | `tests/vectors/uov_r3_kat.txt` (the submission's reference run through NIST's KAT harness; all four sets, all three variants) | esk import must equal its seed's expansion, constant-time elimination, signatures interoperable across variants |
| HQC | keygen, encaps, decaps | "Hamming Quasi-Cyclic (HQC)" specification v5.1 | `tests/vectors/hqc_kat.txt` (every record of the HQC team's published v5.1.0 KAT files), `tests/vectors/hqc_rs.txt` (its Reed-Solomon vectors), `tests/vectors/hqc_rejection.txt` (independent Python hashlib answers) | encapsulation keys with bits set from n on refused, constant-time decoding, implicit rejection |
| NTRU (round 3) | keygen, encaps, decaps | NIST round-3 submission, "NTRU: Algorithm Specifications and Supporting Documentation" | the four submission KAT files, 100 entries each (release-only) | zero polynomials refused, sampler bounds, implicit rejection |
| NTRUEncrypt SVES-3 | keygen, encrypt, decrypt | EESS #1 v3.1 (IEEE Std 1363.1-2008 / ANSI X9.98 sets) | `tests/vectors/ntru_ees_sves3_reference.txt` (interoperability with the standard authors' implementation) | step p refusal rates measured, `dm0` pinned two ways, canonical encoding enforced; parameter sources are tabulated in the `ntru_ees_core` module documentation |

### Which test checks which public-key operation

The table above names each scheme's known answers as a whole. This names the
test behind each operation, so a reader after one case — the signature
verification, say, rather than the signing — goes straight to it. A test that
covers two operations at once, because it signs and then verifies what it
signed, is listed once and said to do both.

| Scheme | Operation | Test |
|---|---|---|
| RSA primitive | keygen | `generate_keypair_roundtrip`, `generated_keys_have_exactly_the_requested_modulus_length` |
| RSA primitive | encrypt, decrypt | `exact_small_ciphertext_matches_reference` (known answer), `roundtrip_small_messages` |
| RSA primitive | decrypt, CRT path | `blinded_decrypt_matches_unblinded` |
| RSAES-OAEP | encrypt, decrypt | `oaep_roundtrip`; `nist_acvp_kts_oaep_sha512_decrypt_vector_matches_plaintext` (known answer) |
| RSAES-OAEP | decrypt refusals | `oaep_decrypt_rejects_each_step_3g_condition`, `oaep_rejects_wrong_label` |
| RSASSA-PSS | sign, verify | `pss_sign_and_verify`; `nist_cavp_pss_sigver_sha1_vector_passes` (known answer) |
| RSASSA-PSS | verify refusals | `pss_verify_rejects_trailer_top_bits_and_separator_tampering` |
| RSAES-PKCS1-v1_5 | encrypt, decrypt | `pkcs1v15_ciphertext_carries_the_section_7_2_1_block_built_by_hand`, `pkcs1v15_encrypt_and_decrypt_round_trip_at_1024_and_2048_bits`; `pkcs1v15_encryption_interoperates_with_openssl_pkeyutl` (oracle) |
| RSAES-PKCS1-v1_5 | encrypt refusals, padding | `pkcs1v15_encrypt_accepts_k_minus_11_octets_and_refuses_one_more`, `pkcs1v15_encrypt_refuses_padding_of_another_length_or_with_a_zero_octet`, `pkcs1v15_encrypt_rng_draws_a_zero_padding_octet_again`, `pkcs1v15_encrypt_rng_reports_a_source_stuck_at_zero` |
| RSAES-PKCS1-v1_5 | decrypt refusals | `pkcs1v15_decrypt_rejects_each_step_3_condition_with_the_same_none`, `pkcs1v15_decrypt_rejects_a_ciphertext_of_the_wrong_length_or_out_of_range`, `pkcs1v15_modulus_of_eleven_octets_is_the_smallest_that_encrypts` |
| RSASSA-PKCS1-v1_5 | sign, verify | `pkcs1v15_signature_carries_the_section_9_2_block_built_by_hand`, `pkcs1v15_digest_info_prefixes_are_note_1_and_the_der_of_appendix_a_2_4`, `pkcs1v15_sign_and_verify_round_trip_at_1024_and_2048_bits`; `pkcs1v15_md5_signature_matches_openssl` … `pkcs1v15_sha512_256_signature_matches_openssl` (oracle, one test for each of the eight hash functions) |
| RSASSA-PKCS1-v1_5 | verify refusals | `pkcs1v15_verify_rejects_every_changed_octet_of_the_encoded_message`, `pkcs1v15_verify_rejects_other_encodings_of_the_same_hash`, `pkcs1v15_verify_rejects_a_signature_made_with_another_hash`, `pkcs1v15_verify_rejects_a_signature_that_is_not_k_octets`, `pkcs1v15_verify_rejects_a_representative_at_or_above_the_modulus`, `pkcs1v15_refuses_a_modulus_too_short_for_the_hash` |
| DSA | keygen | `keypair_1024_160`, `keypair_every_size` |
| DSA | sign | `siggen_every_group_every_record`, `a2_1_dsa_1024` and `a2_2_dsa_2048` (RFC 6979) |
| DSA | verify | `sigver_every_group_every_record` |
| DSA | domain parameters | `seeded_params_round_trip_and_sign_in_their_group`, `new_rejects_degenerate_groups` |
| Diffie-Hellman | agree | `dhephem_zz_only_initiator_fb_and_fc` (CAVP), `agreement_toy_params` |
| Diffie-Hellman | keygen | `to_public_key_matches`, `from_public_component_applies_full_public_key_validation` |
| ECDSA | keygen | `to_public_key_matches_generated`, `from_secret_scalar_rejects_out_of_range` |
| ECDSA | sign | `rfc6979_ecdsa_p256_sha256_sample_vector_signs_exactly`, `a2_3_ecdsa_p192` … `a2_17_ecdsa_b571` |
| ECDSA | verify | `rfc6979_ecdsa_p256_sha256_sample_vector_verifies_as_published`, `both_s_and_n_minus_s_verify`, `openssl_p256_sha256_interop` |
| ECDH | agree | `section_8_1_p256`, `section_8_2_p384`, `section_8_3_p521` (RFC 5903) |
| ECDH | keygen | `from_secret_scalar_accepts_exactly_one_through_n_minus_one`, `to_public_key_consistent` |
| X25519, X448 | scalar mult | `rfc7748_section5_2_vector_1`, `…_vector_2`, `…_iter_1`, `…_iter_1000` in each module; `rfc7748_section5_2_iter_1m_x25519` and `…_x448` are `#[ignore]`-gated |
| X25519, X448 | agree | `section_6_1_x25519`, `section_6_2_x448`; refusal in `agree_rejects_low_order_zero_output` |
| Ed25519 | keygen, sign, verify | `rfc8032_test_vectors` (§7.1: derives the key, signs, verifies) |
| Ed25519 | verify, cofactored | `mixed_order_key_and_nonce_verify_by_the_cofactored_equation`, `small_order_keys_decode_and_verify_as_section_5_1_7_defines` |
| Ed25519 | interoperability | `openssl_ed25519_keys_and_signatures_interoperate` |
| EdDSA (generic) | keygen, sign, verify | `roundtrip_sign_verify_ed25519`, `sign_with_explicit_nonce_roundtrip` |
| EdDSA (generic) | key validation | `key_import_refuses_a_composite_order`, `public_blob_rejects_non_canonical_coordinates` |
| ECIES | encrypt, decrypt | `gec2_3_1_secp160r1`, `gec2_3_2_sect163k1_standard_diffie_hellman`, `gec2_3_3_sect163k1_cofactor_diffie_hellman` (known answers) |
| ECIES | decrypt refusals | `step_8_rejects_a_changed_tag_em_or_length`, `step_3_standard_primitive_rejects_r_outside_the_subgroup` |
| HPKE | identifiers and sizes | `identifiers_and_sizes_are_those_of_tables_2_3_and_5`, `nist_curve_constants_are_those_of_section_7_1_3` |
| HPKE | key derivation, encap, decap | `derive_key_pair_encap_and_decap_match_the_vectors` |
| HPKE | key schedule, nonces | `key_schedule_matches_the_vectors`, `nonces_and_ciphertexts_match_the_vectors` |
| HPKE | setup, seal, open, export and the single-shot forms, through the API | `rfc9180_vectors_replay_for_dhkem_p256`, `rfc9180_vectors_replay_for_dhkem_p521`, `rfc9180_vectors_replay_for_dhkem_x25519`, `rfc9180_vectors_replay_for_dhkem_x448` |
| HPKE | DHKEM(P-384, HKDF-SHA384) and HKDF-SHA384, for which RFC 9180 publishes no vectors | `suites_without_published_vectors_round_trip_in_every_mode`, `nist_decapsulation_refuses_an_invalid_encapsulated_key`, `identifiers_and_sizes_are_those_of_tables_2_3_and_5` |
| HPKE | key byte forms | `nist_key_deserialization_refuses_invalid_points_and_scalars`, `x25519_and_x448_keys_have_the_byte_forms_of_section_7_1`, `an_x25519_public_key_is_the_octets_given` |
| HPKE | refusals | `a_changed_ciphertext_or_aad_is_refused_and_does_not_advance_the_sequence`, `a_wrong_key_info_enc_psk_or_mode_cannot_open`, `psk_modes_require_a_psk_and_its_identifier`, `x25519_and_x448_refuse_keys_of_small_order`, `a_key_of_another_kem_is_refused`, `the_export_only_aead_exports_and_neither_seals_nor_opens`, `a_context_seals_or_opens_according_to_its_role`, `export_gives_at_most_255_hash_lengths`, `a_spent_context_seals_and_opens_nothing_further` |
| EC-ElGamal | keygen | `to_public_key_matches`, `private_key_whose_public_point_is_the_identity_is_refused` |
| EC-ElGamal | encrypt, decrypt | `bytes_roundtrip_p256`, `point_roundtrip_p256`, `bytes_at_the_koblitz_capacity_round_trip_and_one_more_is_refused` |
| EC-ElGamal | homomorphism | `add_ciphertexts_homomorphic` |
| Edwards ElGamal | keygen | `generated_pairs_are_consistent` |
| Edwards ElGamal | encrypt, decrypt | `integer_roundtrip_ed25519`, `small_multiples_fixture_matches_the_regression_encodings_of_11g_and_82g` (known answer) |
| ElGamal (finite field) | keygen | `derive_small_reference_key`, `fips_group_keypair_round_trips` |
| ElGamal (finite field) | encrypt, decrypt | `exact_small_ciphertext_matches_reference` (known answer), `roundtrip_small_messages` |
| Paillier | keygen | `derive_small_reference_key`, `rejects_invalid_parameters` |
| Paillier | encrypt, decrypt, add | `exact_small_ciphertext_matches_reference`, `raw_paillier_is_additively_homomorphic` |
| Rabin | keygen | `derive_reference_key`, `public_key_parse_rejects_non_blum_modulus` |
| Rabin | encrypt, decrypt | `exact_small_ciphertext_matches_reference`, `decrypt_rejects_a_payload_with_the_wrong_tag` (root selection) |
| Schmidt-Samoa | keygen | `derive_small_reference_key`, `generate_rejects_too_few_bits` |
| Schmidt-Samoa | encrypt, decrypt | `exact_small_ciphertext_matches_reference`, `roundtrip_small_messages` |
| Cocks | keygen | `derive_small_reference_key`, `rejects_non_invertible_choice` |
| Cocks | encrypt, decrypt | `exact_small_ciphertext_known_answer`, `roundtrip_small_messages` |
| ML-KEM | keygen | `ml_kem_keygen_matches_nist_acvp_for_every_parameter_set`, `keygen_runs_the_pair_wise_consistency_test_on_the_new_pair` |
| ML-KEM | encaps | `ml_kem_encapsulation_matches_nist_acvp_for_every_parameter_set` |
| ML-KEM | decaps | `ml_kem_decapsulation_matches_nist_acvp_for_every_parameter_set`; implicit rejection in `ml_kem_implicit_rejection_matches_reference_kat_for_every_parameter_set` |
| ML-KEM | key checks | `ml_kem_key_checks_refuse_nist_acvp_invalid_keys`, `pair_wise_consistency_tells_a_matched_pair_from_a_mismatched_one` |
| ML-DSA | keygen | `acvp_keygen_vectors_match_for_every_parameter_set` |
| ML-DSA | sign | `acvp_siggen_vectors_match_for_every_parameter_set_and_both_variants` |
| ML-DSA | verify | `acvp_sigver_vectors_get_nists_verdict_for_every_parameter_set`, `verify_refuses_reference_signature_with_one_flipped_bit_at_every_offset` |
| UOV | keygen, sign, verify | `reference_kat` and `reference_kat_full` (the latter `#[ignore]`-gated), every parameter set and variant |
| UOV | key forms, encodings and allocation | `variants_store_one_key_pair`, `wire_and_blob_round_trips`, `sizes_match_table_4`, `encoding_does_not_reallocate_an_exactly_sized_secret_buffer` |
| HQC | keygen, encaps, decaps | `reference_kat` and `reference_kat_full` (the latter `#[ignore]`-gated), every parameter set |
| HQC | codes and arithmetic | `reed_solomon_matches_published_vectors`, `generator_polynomials_match_section_3_5_2`, `rm_generator_matches_section_3_5_3`, `reed_muller_decodes_within_its_distance`, `ring_product_matches_its_definition`, `candidate_reduction_matches_division` |
| HQC | encodings and rejection | `sizes_match_table_9`, `derived_constants_match_tables_4_and_7`, `wire_round_trips_and_framing_boundaries`, `rejection_matches_independent_hashlib_answers` |
| NTRU (round 3) | keygen, encaps, decaps | `nist_kat` and `nist_kat_full` (the latter `#[ignore]`-gated), once per parameter set |
| NTRU (round 3) | sampler bounds | `keygen_never_uses_zero_f`, `encaps_never_uses_zero_r`, `sample_fg_refuses_exactly_the_zero_polynomials` |
| NTRUEncrypt SVES-3 | keygen | `public_key_plausibility_test`, `crate_vector_blocks_are_reproduced` |
| NTRUEncrypt SVES-3 | encrypt, decrypt | `reference_implementation_vectors`, `round_trip_empty_and_full_messages` |
| NTRUEncrypt SVES-3 | decryption rules | `step_p_refusal_rates_by_parameter_set`, `each_decryption_failure_rule_rejects_on_its_own` |


## Replay scope and independent evidence

The quick suite and full replay are different scopes. Record the selected tests
and build profile when claiming coverage; `cargo test name` that matches zero
tests does not count. The release commands are in [VALIDATION.md](VALIDATION.md).

| Family | Fixture and full replay | What it establishes / does not establish |
|---|---|---|
| HQC | 300 published KAT records across HQC-1/3/5; 120 published Reed–Solomon records; 32 independent rejection answers | Full keygen/encaps/decaps bytes, code behavior and fallback-secret transcript; the private-vector sampler still prevents a complete-operation constant-time claim |
| UOV | Forty retained records (first ten per parameter set), checked across all three key variants; `reference_kat_full` replays the full retained fixture | Exact keys/signatures and cross-variant behavior; the separate encoder-capacity regression checks secret lifetime, which matching bytes cannot prove |
| Round-3 NTRU | Four sets with 100 submission KAT records each; `nist_kat_full` | KEM byte agreement, not NTRUEncrypt/EES profile equivalence |
| RFC 7748 | Published individual, 1-iteration and 1,000-iteration vectors; separately ignored 1,000,000-iteration vectors | Scalar multiplication and long repeated composition; different from a timing test |
| ML-KEM / ML-DSA | ACVP fixtures and separately identified reference-oracle fixtures | Only the cases captured in each fixture; not a claim to have executed the entire ACVP service corpus |

HQC's rejection file is generated by [rejection.py](scripts/hqc_vectors/rejection.py)
using Python's independent hash implementation. Its source and fixture header
specify the transcript and deterministic case generation. This supplements the
valid-ciphertext KATs: a round trip alone would never check the fallback secret.
Do not regenerate expected answers by calling the Rust implementation being
verified. Keep the origin, source version, generator command and expected record
counts with every new fixture.

The exact function names in the operation table are checked for continued
existence by `python3 scripts/check_docs.py`. Abbreviated ranges and ellipses are
reading aids, not executable selectors. Rust examples in the maintained guides
are separate doctests; they check API contracts and examples, not independent
algorithm conformance. The bibliography's [source register](BIBLIOGRAPHY.md)
keeps normative documents, test vectors, interoperability sources and analysis
papers distinct.

## Key encodings

| Encoding | Specification | Known answers | Refusals and limits |
|---|---|---|---|
| `SubjectPublicKeyInfo`, `OneAsymmetricKey` | RFC 5280 §4.1, RFC 5958 | OpenSSL cross-checks in `pkix::tests` | strict DER entry points, BER receivers beside them |
| PEM | RFC 7468 | round-trip and OpenSSL checks | label and line rules; BER contents accepted per §13 |
| RSA keys | RFC 8017 Appendix A, RFC 3279 §2.3.1 | OpenSSL cross-checks in `rsa_io::tests` | `NULL` parameters required, φ-reduced `d` accepted |
| EC keys | RFC 5480, RFC 5915 | OpenSSL cross-checks in `ec_pkix::tests` | named curves only on import, explicit parameters validated per SEC 1 §3.1.1.2.1 |
| DSA and DH keys | RFC 3279 §2.3.2, §2.3.3 | OpenSSL cross-checks in `ffc_pkix::tests` | domain-parameter validation |
| X25519, X448, Ed25519 keys | RFC 8410 | RFC 8410 §10 examples | fixed lengths, absent parameters required |
| ML-KEM, ML-DSA keys | RFC 9935 §6, RFC 9881 §6 | the RFCs' Appendix C examples | seed and expanded-key forms, consistency checks |
| Crate-defined blobs, PEM and XML | this crate | round-trip tests per scheme | field count and range checks before any arithmetic |
