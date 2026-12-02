
### Finite-field public key (1024-bit)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| rsa_keygen_1024                  |      20.96 |      1.429 |    59 |
| rsa_encrypt_1024                 |   0.008865 |  2.903e-05 |    50 |
| rsa_decrypt_1024                 |     0.1262 |  0.0003365 |    77 |
| rsa_sign_1024                    |      0.126 |   0.000277 |    50 |
| rsa_verify_1024                  |   0.008773 |   1.95e-05 |    50 |
| elgamal_keygen_1024              |      31.13 |      3.109 |   379 |
| elgamal_encrypt_1024             |     0.1442 |  0.0002801 |    50 |
| elgamal_decrypt_1024             |     0.1407 |   0.000469 |    50 |
| dsa_keygen_1024                  |      32.95 |      3.289 |   303 |
| dsa_sign_1024                    |     0.0771 |   0.001324 |    50 |
| dsa_verify_1024                  |     0.1413 |  0.0005525 |    54 |
| paillier_keygen_1024             |      17.94 |     0.6133 |    59 |
| paillier_encrypt_1024            |      2.168 |   0.003885 |    50 |
| paillier_decrypt_1024            |      1.695 |   0.003425 |    50 |
| paillier_rerandomize_1024        |      1.718 |   0.003515 |    50 |
| paillier_add_1024                |   0.005846 |  9.774e-06 |    50 |
| cocks_keygen_1024                |      16.57 |     0.7143 |    58 |
| cocks_encrypt_1024               |     0.4239 |   0.000857 |    51 |
| cocks_decrypt_1024               |    0.05671 |  0.0001579 |    50 |
| rabin_keygen_1024                |      22.66 |      1.752 |    50 |
| rabin_encrypt_1024               |   0.001205 |  1.272e-05 |    50 |
| rabin_decrypt_1024               |      0.122 |  0.0002472 |    50 |
| schmidt_samoa_keygen_1024        |      6.727 |     0.2493 |    50 |
| schmidt_samoa_encrypt_1024       |     0.4231 |  0.0008458 |    50 |
| schmidt_samoa_decrypt_1024       |     0.1331 |  0.0004066 |    50 |

### RSA (2048-bit)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| rsa_keygen_2048                  |      172.9 |      17.21 |   177 |
| rsa_encrypt_2048                 |    0.03054 |  4.383e-05 |    50 |
| rsa_decrypt_2048                 |     0.8982 |    0.00128 |    50 |
| rsa_sign_2048                    |     0.8981 |   0.001196 |    50 |
| rsa_verify_2048                  |    0.03007 |  5.374e-05 |    58 |

### ECDSA / ECDH (P-256)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ecdsa_keygen                     |     0.4729 |  0.0008524 |    50 |
| ecdsa_sign                       |      0.468 |   0.002815 |    50 |
| ecdsa_verify                     |     0.9614 |    0.06945 |    50 |
| ecdh_keygen                      |     0.4837 |    0.03498 |    50 |
| ecdh_agree                       |     0.4613 |   0.004485 |    50 |
| ecdh_serialize                   |  7.682e-05 |  2.107e-06 |    50 |

### ECIES / EC ElGamal (P-256)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ecies_keygen                     |     0.4737 |   0.001679 |    97 |
| ecies_encrypt                    |      0.944 |   0.003868 |    50 |
| ecies_decrypt                    |      0.476 |    0.03778 |    50 |
| ec_elgamal_keygen                |     0.4885 |    0.04855 |    65 |
| ec_elgamal_encrypt               |      1.442 |    0.06734 |    50 |
| ec_elgamal_decrypt               |      1.395 |    0.07052 |    50 |

### Ed25519 / Edwards DH / Edwards ElGamal

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ed25519_keygen                   |     0.0233 |  0.0001653 |    50 |
| ed25519_sign                     |    0.01883 |  0.0002109 |    50 |
| ed25519_verify                   |     0.6385 |    0.06322 |    51 |
| edwards_dh_keygen                |     0.5234 |  0.0009812 |    50 |
| edwards_dh_agree                 |     0.2625 |   0.001258 |    50 |
| edwards_dh_serialize             |  2.352e-05 |  1.983e-06 |    50 |
| edwards_elgamal_keygen           |     0.5236 |   0.001151 |    50 |
| edwards_elgamal_encrypt          |      0.566 |   0.001368 |    50 |
| edwards_elgamal_decrypt          |     0.4297 |  0.0009058 |    50 |

### X25519 / X448 (RFC 7748)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| x25519_keygen                    |    0.03773 |  5.246e-05 |    50 |
| x25519_agree                     |    0.03747 |  0.0005826 |    50 |
| x25519_scalar_mult_base          |    0.03763 |  0.0008069 |    50 |
| x25519_scalar_mult               |    0.03727 |  4.991e-05 |    50 |
| x448_keygen                      |     0.1688 |  0.0001133 |   106 |
| x448_agree                       |     0.1681 |  0.0001821 |    50 |
| x448_scalar_mult_base            |     0.1682 |  0.0001754 |    50 |
| x448_scalar_mult                 |     0.1683 |  0.0002275 |    50 |

### ML-KEM (FIPS 203)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| mlkem512_keygen                  |    0.06377 |  0.0001142 |    85 |
| mlkem512_encaps                  |    0.01342 |  0.0001793 |    50 |
| mlkem512_decaps                  |    0.01738 |  0.0002153 |    50 |
| mlkem768_keygen                  |     0.1036 |  0.0002974 |    50 |
| mlkem768_encaps                  |    0.01789 |  0.0003979 |    50 |
| mlkem768_decaps                  |    0.02321 |  0.0003508 |    51 |
| mlkem1024_keygen                 |     0.1586 |  0.0004031 |    70 |
| mlkem1024_encaps                 |    0.02301 |  0.0002031 |    50 |
| mlkem1024_decaps                 |    0.03027 |  0.0004597 |    50 |

### ML-DSA (FIPS 204)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| mldsa44_keygen                   |    0.03867 |  0.0002328 |   100 |
| mldsa44_sign                     |     0.1487 |   0.004513 |    50 |
| mldsa44_verify                   |    0.01666 |  0.0002637 |    50 |
| mldsa65_keygen                   |    0.07123 |  0.0003609 |    50 |
| mldsa65_sign                     |     0.2428 |    0.01165 |    50 |
| mldsa65_verify                   |    0.02346 |  0.0004045 |    50 |
| mldsa87_keygen                   |     0.1014 |  0.0003828 |   100 |
| mldsa87_sign                     |     0.2469 |    0.01076 |    50 |
| mldsa87_verify                   |    0.03324 |  0.0005586 |    50 |

### NTRU (NIST PQC round 3)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ntruhps509_keygen                |      1.174 |    0.00068 |    50 |
| ntruhps509_encaps                |    0.04625 |  0.0001982 |    50 |
| ntruhps509_decaps                |    0.07952 |   0.000266 |    50 |
| ntruhps677_keygen                |      1.042 |  0.0005503 |    65 |
| ntruhps677_encaps                |    0.05877 |  0.0002077 |    50 |
| ntruhps677_decaps                |    0.07722 |  0.0005252 |    50 |
| ntruhps821_keygen                |      1.857 |   0.001025 |    50 |
| ntruhps821_encaps                |    0.08024 |  0.0003134 |   106 |
| ntruhps821_decaps                |     0.1311 |  0.0002726 |   453 |
| ntruhrss701_keygen               |      1.263 |  0.0007056 |    50 |
| ntruhrss701_encaps               |    0.04034 |  0.0001818 |    61 |
| ntruhrss701_decaps               |    0.08973 |  0.0003301 |    55 |

### HQC (code-based KEM)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| hqc_1_keygen                     |     0.1649 |  0.0002482 |    50 |
| hqc_1_encaps                     |     0.3537 |  0.0003429 |    50 |
| hqc_1_decaps                     |     0.6938 |  0.0005225 |    50 |
| hqc_3_keygen                     |     0.5021 |  0.0008977 |    50 |
| hqc_3_encaps                     |      1.047 |  0.0009289 |    51 |
| hqc_3_decaps                     |      1.964 |   0.001467 |    50 |
| hqc_5_keygen                     |      1.164 |   0.001042 |    52 |
| hqc_5_encaps                     |      2.382 |   0.002634 |    50 |
| hqc_5_decaps                     |      4.513 |   0.001994 |    50 |

### UOV (NIST additional signatures, round 3)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| uov_ip_classic_keygen            |      2.701 |   0.002202 |    50 |
| uov_ip_classic_sign              |     0.1153 |  0.0002965 |    50 |
| uov_ip_classic_verify            |     0.0681 |  0.0006629 |    50 |
| uov_ip_pkc_verify                |      0.834 |    0.00327 |    50 |
| uov_ip_pkcskc_keygen             |      2.103 |   0.002317 |    50 |
| uov_ip_pkcskc_sign               |      1.019 |    0.00186 |    50 |
| uov_is_classic_keygen            |      3.326 |   0.003768 |    50 |
| uov_is_classic_sign              |     0.1003 |    0.00146 |    50 |
| uov_is_classic_verify            |     0.0586 |  0.0004342 |    50 |
| uov_is_pkc_verify                |     0.9677 |   0.006866 |    50 |
| uov_is_pkcskc_keygen             |      2.627 |   0.003885 |    50 |
| uov_is_pkcskc_sign               |      1.199 |   0.002447 |   147 |
| uov_iii_classic_keygen           |      14.24 |    0.01345 |    50 |
| uov_iii_classic_sign             |     0.4013 |   0.001689 |    50 |
| uov_iii_classic_verify           |     0.1737 |   0.002253 |    52 |
| uov_iii_pkc_verify               |      3.253 |   0.006789 |    50 |
| uov_iii_pkcskc_keygen            |      10.77 |    0.01326 |    50 |
| uov_iii_pkcskc_sign              |      3.843 |   0.009354 |    50 |
| uov_v_classic_keygen             |       42.1 |     0.0664 |    50 |
| uov_v_classic_sign               |     0.9059 |    0.00815 |    50 |
| uov_v_classic_verify             |     0.3031 |   0.004409 |    50 |
| uov_v_pkc_verify                 |      7.664 |    0.02656 |    50 |
| uov_v_pkcskc_keygen              |      31.23 |    0.06797 |    50 |
| uov_v_pkcskc_sign                |      9.162 |    0.03244 |    50 |

### NTRUEncrypt (IEEE Std 1363.1-2008)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ntruees401ep1_keygen             |     0.3489 |  0.0008881 |   115 |
| ntruees401ep1_encrypt            |    0.05419 |   0.001796 |    50 |
| ntruees401ep1_decrypt            |    0.09547 |  0.0006056 |    50 |
| ntruees443ep1_keygen             |     0.3364 |  0.0005587 |   100 |
| ntruees443ep1_encrypt            |    0.01696 |  0.0003578 |    50 |
| ntruees443ep1_decrypt            |    0.02563 |  0.0002361 |    93 |
| ntruees449ep1_keygen             |     0.4277 |   0.001246 |    72 |
| ntruees449ep1_encrypt            |    0.08654 |   0.005536 |    50 |
| ntruees449ep1_decrypt            |      0.123 |  0.0003674 |   100 |
| ntruees541ep1_keygen             |     0.3851 |   0.001215 |    77 |
| ntruees541ep1_encrypt            |    0.03288 |  0.0005298 |    50 |
| ntruees541ep1_decrypt            |    0.05694 |   0.001228 |    50 |
| ntruees677ep1_keygen             |     0.5813 |   0.001836 |    50 |
| ntruees677ep1_encrypt            |     0.1112 |  0.0004475 |    50 |
| ntruees677ep1_decrypt            |     0.2053 |  0.0008744 |    50 |
| ntruees1087ep1_keygen            |     0.8971 |   0.000808 |   137 |
| ntruees1087ep1_encrypt           |    0.07379 |  0.0002981 |    50 |
| ntruees1087ep1_decrypt           |     0.1351 |  0.0006697 |    50 |
| ntruees1087ep2_keygen            |     0.9445 |   0.001954 |    58 |
| ntruees1087ep2_encrypt           |     0.1316 |  0.0007618 |    50 |
| ntruees1087ep2_decrypt           |     0.2487 |   0.001297 |    50 |
| ntruees1171ep1_keygen            |      1.006 |   0.003207 |    50 |
| ntruees1171ep1_encrypt           |     0.1276 |  0.0007061 |    50 |
| ntruees1171ep1_decrypt           |     0.2406 |   0.001394 |    50 |
| ntruees1499ep1_keygen            |      1.531 |    0.00224 |   100 |
| ntruees1499ep1_encrypt           |     0.1273 |   0.001515 |    50 |
| ntruees1499ep1_decrypt           |     0.2278 |   0.000842 |   107 |

