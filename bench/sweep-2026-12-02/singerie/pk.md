
### Finite-field public key (1024-bit)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| rsa_keygen_1024                  |      19.34 |      1.554 |    50 |
| rsa_encrypt_1024                 |    0.00767 |  2.074e-05 |    51 |
| rsa_decrypt_1024                 |     0.1382 |  0.0004688 |    50 |
| rsa_sign_1024                    |     0.1379 |  0.0004488 |    50 |
| rsa_verify_1024                  |   0.007576 |  2.236e-05 |    50 |
| elgamal_keygen_1024              |      26.87 |      2.684 |   419 |
| elgamal_encrypt_1024             |     0.1306 |  0.0003959 |    62 |
| elgamal_decrypt_1024             |     0.1287 |  0.0005106 |    50 |
| dsa_keygen_1024                  |       27.3 |      2.729 |   221 |
| dsa_sign_1024                    |    0.06988 |    0.00171 |    50 |
| dsa_verify_1024                  |     0.1295 |  0.0005169 |    50 |
| paillier_keygen_1024             |      17.14 |     0.6084 |    50 |
| paillier_encrypt_1024            |      1.822 |   0.002334 |    50 |
| paillier_decrypt_1024            |      1.424 |   0.002756 |    50 |
| paillier_rerandomize_1024        |      1.445 |   0.002348 |    75 |
| paillier_add_1024                |   0.004686 |   9.12e-06 |    50 |
| cocks_keygen_1024                |      15.75 |     0.5899 |    50 |
| cocks_encrypt_1024               |     0.3912 |  0.0009432 |    50 |
| cocks_decrypt_1024               |    0.06464 |   0.000306 |    50 |
| rabin_keygen_1024                |      20.98 |      1.418 |    50 |
| rabin_encrypt_1024               |  0.0007988 |  1.061e-05 |    50 |
| rabin_decrypt_1024               |      0.135 |  0.0005323 |    51 |
| schmidt_samoa_keygen_1024        |       6.19 |     0.1764 |    50 |
| schmidt_samoa_encrypt_1024       |     0.3919 |   0.001247 |    50 |
| schmidt_samoa_decrypt_1024       |     0.1374 |  0.0004145 |    76 |

### RSA (2048-bit)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| rsa_keygen_2048                  |      154.5 |      15.41 |   172 |
| rsa_encrypt_2048                 |     0.0248 |   3.32e-05 |    50 |
| rsa_decrypt_2048                 |     0.8108 |   0.001007 |    50 |
| rsa_sign_2048                    |     0.8109 |   0.001292 |    50 |
| rsa_verify_2048                  |    0.02435 |  2.308e-05 |   144 |

### ECDSA / ECDH (P-256)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ecdsa_keygen                     |     0.5524 |   0.002274 |    50 |
| ecdsa_sign                       |     0.5532 |    0.00326 |    50 |
| ecdsa_verify                     |      1.113 |   0.005627 |    50 |
| ecdh_keygen                      |     0.5529 |   0.003073 |    50 |
| ecdh_agree                       |     0.5453 |   0.003693 |    50 |
| ecdh_serialize                   |   6.55e-05 |   2.58e-07 |    50 |

### ECIES / EC ElGamal (P-256)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ecies_keygen                     |     0.5534 |    0.00181 |    50 |
| ecies_encrypt                    |      1.108 |     0.0146 |    50 |
| ecies_decrypt                    |       0.55 |   0.002924 |    51 |
| ec_elgamal_keygen                |     0.5557 |   0.005009 |    83 |
| ec_elgamal_encrypt               |      1.676 |    0.01527 |    50 |
| ec_elgamal_decrypt               |      1.628 |   0.008361 |    50 |

### Ed25519 / Edwards DH / Edwards ElGamal

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ed25519_keygen                   |    0.02087 |  2.241e-05 |    50 |
| ed25519_sign                     |    0.01687 |  2.662e-05 |    50 |
| ed25519_verify                   |     0.7328 |    0.00258 |    50 |
| edwards_dh_keygen                |     0.6055 |     0.0021 |    50 |
| edwards_dh_agree                 |     0.3111 |   0.001832 |    50 |
| edwards_dh_serialize             |    2.4e-05 |   3.03e-07 |    50 |
| edwards_elgamal_keygen           |     0.6058 |   0.001929 |    50 |
| edwards_elgamal_encrypt          |     0.6668 |   0.007896 |    50 |
| edwards_elgamal_decrypt          |      1.223 |   0.005217 |    50 |

### X25519 / X448 (RFC 7748)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| x25519_keygen                    |    0.02815 |  6.984e-06 |    50 |
| x25519_agree                     |    0.02763 |  9.404e-06 |    50 |
| x25519_scalar_mult_base          |    0.02763 |  8.037e-06 |    50 |
| x25519_scalar_mult               |    0.02764 |  8.462e-06 |    50 |
| x448_keygen                      |     0.1479 |  0.0001188 |    50 |
| x448_agree                       |     0.1472 |  9.826e-05 |    50 |
| x448_scalar_mult_base            |     0.1472 |   0.000123 |    50 |
| x448_scalar_mult                 |     0.1472 |  0.0001087 |    50 |

### ML-KEM (FIPS 203)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| mlkem512_keygen                  |    0.07066 |  7.948e-05 |    50 |
| mlkem512_encaps                  |     0.0166 |  0.0001129 |    50 |
| mlkem512_decaps                  |    0.02161 |  0.0001582 |    50 |
| mlkem768_keygen                  |     0.1128 |   0.000238 |    50 |
| mlkem768_encaps                  |    0.02279 |  6.113e-05 |    50 |
| mlkem768_decaps                  |    0.02961 |  0.0001239 |    50 |
| mlkem1024_keygen                 |     0.1699 |  0.0002078 |    94 |
| mlkem1024_encaps                 |     0.0306 |  0.0001763 |    50 |
| mlkem1024_decaps                 |    0.03955 |  0.0003187 |    50 |

### ML-DSA (FIPS 204)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| mldsa44_keygen                   |     0.0496 |  0.0002305 |    50 |
| mldsa44_sign                     |     0.2105 |   0.008173 |    50 |
| mldsa44_verify                   |    0.02228 |  0.0001216 |    50 |
| mldsa65_keygen                   |    0.09187 |  0.0001977 |   100 |
| mldsa65_sign                     |     0.3333 |    0.01317 |    50 |
| mldsa65_verify                   |    0.03156 |  0.0001004 |    50 |
| mldsa87_keygen                   |     0.1324 |  0.0002457 |   102 |
| mldsa87_sign                     |     0.3505 |    0.01187 |   100 |
| mldsa87_verify                   |     0.0452 |  0.0001945 |    50 |

### NTRU (NIST PQC round 3)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ntruhps509_keygen                |     0.9345 |  0.0007582 |    50 |
| ntruhps509_encaps                |    0.04003 |  0.0001275 |    50 |
| ntruhps509_decaps                |    0.06374 |  0.0002029 |    50 |
| ntruhps677_keygen                |     0.8985 |  0.0005854 |    50 |
| ntruhps677_encaps                |    0.05553 |  0.0002472 |    50 |
| ntruhps677_decaps                |    0.06701 |  0.0004028 |    50 |
| ntruhps821_keygen                |      1.619 |   0.002678 |    50 |
| ntruhps821_encaps                |    0.07356 |  0.0003044 |    50 |
| ntruhps821_decaps                |     0.1146 |  0.0003831 |    50 |
| ntruhrss701_keygen               |       1.06 |   0.002203 |    50 |
| ntruhrss701_encaps               |    0.03426 |  5.857e-05 |    50 |
| ntruhrss701_decaps               |    0.07588 |  0.0002023 |   100 |

### HQC (code-based KEM)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| hqc_1_keygen                     |     0.1682 |  0.0002746 |    50 |
| hqc_1_encaps                     |     0.3282 |   0.000452 |    50 |
| hqc_1_decaps                     |     0.6795 |  0.0003606 |    50 |
| hqc_3_keygen                     |     0.4938 |   0.000362 |   129 |
| hqc_3_encaps                     |     0.9618 |   0.001431 |    50 |
| hqc_3_decaps                     |      1.931 |   0.001067 |    50 |
| hqc_5_keygen                     |       1.16 |  0.0006567 |    50 |
| hqc_5_encaps                     |      2.279 |  0.0007567 |    50 |
| hqc_5_decaps                     |      4.567 |   0.001518 |    50 |

### UOV (NIST additional signatures, round 3)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| uov_ip_classic_keygen            |      2.721 |     0.0034 |    50 |
| uov_ip_classic_sign              |    0.08381 |  0.0002311 |    50 |
| uov_ip_classic_verify            |    0.06297 |  0.0001903 |   100 |
| uov_ip_pkc_verify                |     0.6418 |   0.003049 |    50 |
| uov_ip_pkcskc_keygen             |      2.081 |   0.002664 |    50 |
| uov_ip_pkcskc_sign               |     0.7561 |   0.004345 |    50 |
| uov_is_classic_keygen            |      2.892 |   0.004263 |    50 |
| uov_is_classic_sign              |    0.07355 |  0.0008593 |    50 |
| uov_is_classic_verify            |    0.08349 |  4.167e-05 |    50 |
| uov_is_pkc_verify                |     0.8271 |   0.008327 |    50 |
| uov_is_pkcskc_keygen             |      2.237 |   0.002484 |   220 |
| uov_is_pkcskc_sign               |     0.9216 |   0.004036 |    51 |
| uov_iii_classic_keygen           |      15.41 |    0.02265 |    50 |
| uov_iii_classic_sign             |     0.2705 |   0.001113 |    50 |
| uov_iii_classic_verify           |     0.1631 |  0.0005347 |    50 |
| uov_iii_pkc_verify               |      2.518 |     0.0119 |    50 |
| uov_iii_pkcskc_keygen            |       11.4 |    0.02297 |    50 |
| uov_iii_pkcskc_sign              |      2.964 |    0.01018 |    50 |
| uov_v_classic_keygen             |      46.83 |    0.06813 |    50 |
| uov_v_classic_sign               |     0.6575 |   0.005075 |   100 |
| uov_v_classic_verify             |     0.2898 |   0.001748 |    50 |
| uov_v_pkc_verify                 |      5.881 |    0.03564 |    50 |
| uov_v_pkcskc_keygen              |         34 |     0.0544 |    50 |
| uov_v_pkcskc_sign                |      7.122 |    0.04465 |    50 |

### NTRUEncrypt (IEEE Std 1363.1-2008)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ntruees401ep1_keygen             |      0.335 |   0.001595 |    50 |
| ntruees401ep1_encrypt            |    0.06045 |   0.001608 |    50 |
| ntruees401ep1_decrypt            |     0.0948 |  0.0004826 |    50 |
| ntruees443ep1_keygen             |     0.3118 |  0.0006247 |    53 |
| ntruees443ep1_encrypt            |    0.01596 |  0.0001931 |    50 |
| ntruees443ep1_decrypt            |     0.0238 |   0.000103 |    50 |
| ntruees449ep1_keygen             |     0.3992 |   0.002102 |    50 |
| ntruees449ep1_encrypt            |    0.08117 |   0.003968 |    50 |
| ntruees449ep1_decrypt            |     0.1231 |  0.0006673 |    50 |
| ntruees541ep1_keygen             |     0.3599 |   0.001218 |    50 |
| ntruees541ep1_encrypt            |    0.03636 |  0.0005231 |    50 |
| ntruees541ep1_decrypt            |    0.05623 |  0.0004158 |    50 |
| ntruees677ep1_keygen             |     0.5558 |   0.003886 |    50 |
| ntruees677ep1_encrypt            |     0.1238 |   0.001733 |    50 |
| ntruees677ep1_decrypt            |     0.2037 |  0.0006728 |    50 |
| ntruees1087ep1_keygen            |     0.8448 |   0.001417 |    50 |
| ntruees1087ep1_encrypt           |    0.07237 |  0.0004455 |    50 |
| ntruees1087ep1_decrypt           |      0.135 |   0.001536 |    50 |
| ntruees1087ep2_keygen            |     0.9004 |   0.002144 |    50 |
| ntruees1087ep2_encrypt           |     0.1303 |  0.0008949 |    50 |
| ntruees1087ep2_decrypt           |     0.2473 |  0.0009717 |    50 |
| ntruees1171ep1_keygen            |     0.9317 |   0.003014 |    50 |
| ntruees1171ep1_encrypt           |      0.124 |  0.0008651 |    50 |
| ntruees1171ep1_decrypt           |     0.2658 |   0.001255 |    50 |
| ntruees1499ep1_keygen            |      1.383 |   0.002991 |    50 |
| ntruees1499ep1_encrypt           |     0.1183 |  0.0006319 |    50 |
| ntruees1499ep1_decrypt           |     0.2241 |   0.001011 |    50 |

