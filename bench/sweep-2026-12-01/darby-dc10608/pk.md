
### Finite-field public key (1024-bit)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| rsa_keygen_1024                  |      70.37 |      5.029 |    50 |
| rsa_encrypt_1024                 |    0.03109 |  4.101e-05 |    50 |
| rsa_decrypt_1024                 |      0.514 |  0.0009358 |    50 |
| rsa_sign_1024                    |     0.5132 |  0.0007985 |    50 |
| rsa_verify_1024                  |    0.03081 |  4.869e-05 |    50 |
| elgamal_keygen_1024              |      120.5 |      12.03 |   424 |
| elgamal_encrypt_1024             |     0.5676 |  0.0006178 |    50 |
| elgamal_decrypt_1024             |      0.565 |   0.001972 |    54 |
| dsa_keygen_1024                  |        112 |      11.19 |   243 |
| dsa_sign_1024                    |     0.2975 |   0.002577 |    50 |
| dsa_verify_1024                  |     0.5673 |   0.002647 |    50 |
| paillier_keygen_1024             |      65.17 |       2.39 |    50 |
| paillier_encrypt_1024            |      8.179 |   0.007489 |   100 |
| paillier_decrypt_1024            |      6.436 |    0.01497 |    50 |
| paillier_rerandomize_1024        |      6.484 |   0.009214 |    58 |
| paillier_add_1024                |      0.022 |  1.711e-05 |    50 |
| cocks_keygen_1024                |      57.88 |      2.518 |    50 |
| cocks_encrypt_1024               |      1.709 |   0.002948 |    50 |
| cocks_decrypt_1024               |     0.2394 |  0.0007295 |    50 |
| rabin_keygen_1024                |      81.16 |      5.052 |    66 |
| rabin_encrypt_1024               |   0.003209 |  3.156e-05 |    50 |
| rabin_decrypt_1024               |      0.503 |   0.001001 |    50 |
| schmidt_samoa_keygen_1024        |      21.78 |     0.8636 |    50 |
| schmidt_samoa_encrypt_1024       |      1.705 |   0.003502 |    50 |
| schmidt_samoa_decrypt_1024       |     0.5592 |   0.001497 |    50 |

### RSA (2048-bit)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| rsa_keygen_2048                  |      716.6 |      71.65 |   177 |
| rsa_encrypt_2048                 |     0.1079 |   7.44e-05 |    50 |
| rsa_decrypt_2048                 |      3.543 |    0.00474 |    50 |
| rsa_sign_2048                    |      3.539 |   0.004711 |    50 |
| rsa_verify_2048                  |     0.1065 |  6.539e-05 |    50 |

### ECDSA / ECDH (P-256)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ecdsa_keygen                     |      1.454 |    0.00944 |    50 |
| ecdsa_sign                       |      1.465 |     0.0193 |    50 |
| ecdsa_verify                     |      2.938 |    0.03577 |    50 |
| ecdh_keygen                      |       1.45 |   0.003626 |    50 |
| ecdh_agree                       |       1.44 |      0.004 |    50 |
| ecdh_serialize                   |  0.0002222 |  6.502e-06 |    50 |

### ECIES / EC ElGamal (P-256)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ecies_keygen                     |      1.452 |   0.007236 |    50 |
| ecies_encrypt                    |      2.907 |    0.04703 |    50 |
| ecies_decrypt                    |      1.465 |    0.02366 |    50 |
| ec_elgamal_keygen                |      1.451 |   0.004427 |    50 |
| ec_elgamal_encrypt               |      4.371 |    0.01255 |    50 |
| ec_elgamal_decrypt               |       4.27 |    0.03726 |    50 |

### Ed25519 / Edwards DH / Edwards ElGamal

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ed25519_keygen                   |     0.1434 |  5.339e-05 |    50 |
| ed25519_sign                     |     0.1131 |  4.922e-05 |   350 |
| ed25519_verify                   |      1.978 |   0.007773 |    63 |
| edwards_dh_keygen                |      1.666 |    0.01648 |    50 |
| edwards_dh_agree                 |     0.8355 |   0.008844 |    50 |
| edwards_dh_serialize             |  6.428e-05 |  1.162e-06 |    50 |
| edwards_elgamal_keygen           |      1.663 |   0.007968 |    50 |
| edwards_elgamal_encrypt          |      1.778 |    0.02148 |    50 |
| edwards_elgamal_decrypt          |      1.386 |    0.01523 |    50 |

### X25519 / X448 (RFC 7748)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| x25519_keygen                    |     0.2196 |  4.112e-05 |   240 |
| x25519_agree                     |     0.2187 |  2.156e-05 |    50 |
| x25519_scalar_mult_base          |     0.2187 |  1.854e-05 |    50 |
| x25519_scalar_mult               |     0.2187 |  4.539e-05 |   100 |
| x448_keygen                      |      1.011 |  0.0001524 |    50 |
| x448_agree                       |       1.01 |   0.000106 |    75 |
| x448_scalar_mult_base            |       1.01 |  0.0002533 |    50 |
| x448_scalar_mult                 |       1.01 |  0.0001513 |    50 |

### ML-KEM (FIPS 203)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| mlkem512_keygen                  |     0.2039 |  0.0001916 |    50 |
| mlkem512_encaps                  |    0.04835 |  0.0003819 |    50 |
| mlkem512_decaps                  |    0.06254 |  0.0001648 |    50 |
| mlkem768_keygen                  |     0.3214 |  0.0003264 |    50 |
| mlkem768_encaps                  |    0.06527 |  0.0003611 |    50 |
| mlkem768_decaps                  |    0.08464 |   0.000365 |    50 |
| mlkem1024_keygen                 |     0.4778 |  0.0006132 |    50 |
| mlkem1024_encaps                 |    0.08608 |  0.0005047 |    50 |
| mlkem1024_decaps                 |     0.1109 |  0.0002963 |   200 |

### ML-DSA (FIPS 204)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| mldsa44_keygen                   |     0.1342 |  0.0002483 |    66 |
| mldsa44_sign                     |     0.6269 |     0.0177 |    50 |
| mldsa44_verify                   |    0.06621 |   0.000311 |    50 |
| mldsa65_keygen                   |     0.2356 |  0.0006619 |    50 |
| mldsa65_sign                     |      1.002 |     0.0492 |    50 |
| mldsa65_verify                   |    0.09211 |  0.0005016 |    50 |
| mldsa87_keygen                   |      0.352 |   0.000684 |    50 |
| mldsa87_sign                     |       1.02 |    0.05004 |    50 |
| mldsa87_verify                   |     0.1307 |  0.0007064 |    50 |

### NTRU (NIST PQC round 3)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ntruhps509_keygen                |      3.692 |   0.001035 |    50 |
| ntruhps509_encaps                |     0.1424 |  0.0004092 |    50 |
| ntruhps509_decaps                |     0.2527 |  0.0004757 |    50 |
| ntruhps677_keygen                |      3.352 |   0.001081 |    50 |
| ntruhps677_encaps                |     0.1893 |  0.0003173 |    50 |
| ntruhps677_decaps                |     0.2511 |  0.0003146 |    75 |
| ntruhps821_keygen                |      6.535 |   0.003409 |    50 |
| ntruhps821_encaps                |     0.2669 |  0.0005866 |    50 |
| ntruhps821_decaps                |     0.4627 |  0.0003158 |   122 |
| ntruhrss701_keygen               |      4.046 |  0.0008695 |    50 |
| ntruhrss701_encaps               |     0.1212 |  0.0002441 |    81 |
| ntruhrss701_decaps               |     0.2907 |  0.0005952 |    50 |

### HQC (code-based KEM)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| hqc_1_keygen                     |     0.4462 |  0.0004731 |    50 |
| hqc_1_encaps                     |     0.9053 |  0.0002122 |    50 |
| hqc_1_decaps                     |      1.858 |  0.0004011 |    50 |
| hqc_3_keygen                     |      1.328 |  0.0007053 |    50 |
| hqc_3_encaps                     |      2.664 |   0.003673 |    50 |
| hqc_3_decaps                     |      5.256 |   0.001227 |    50 |
| hqc_5_keygen                     |      3.092 |   0.000981 |    50 |
| hqc_5_encaps                     |      6.194 |   0.003816 |    50 |
| hqc_5_decaps                     |      12.25 |   0.002626 |    50 |

### UOV (NIST additional signatures, round 3)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| uov_ip_classic_keygen            |      8.892 |    0.02151 |   150 |
| uov_ip_classic_sign              |     0.3994 |   0.001306 |    50 |
| uov_ip_classic_verify            |     0.2036 |   0.001783 |    50 |
| uov_ip_pkc_verify                |      1.745 |    0.00586 |    66 |
| uov_ip_pkcskc_keygen             |      6.643 |   0.003878 |    50 |
| uov_ip_pkcskc_sign               |      2.312 |    0.00409 |    50 |
| uov_is_classic_keygen            |      10.56 |   0.003307 |   250 |
| uov_is_classic_sign              |     0.3311 |    0.00352 |    50 |
| uov_is_classic_verify            |     0.1993 |  0.0004695 |    50 |
| uov_is_pkc_verify                |      2.054 |    0.01526 |    50 |
| uov_is_pkcskc_keygen             |      8.012 |   0.006386 |    50 |
| uov_is_pkcskc_sign               |      2.609 |   0.007853 |    50 |
| uov_iii_classic_keygen           |      49.68 |    0.06264 |    50 |
| uov_iii_classic_sign             |      1.451 |   0.005286 |    50 |
| uov_iii_classic_verify           |     0.5318 |   0.003706 |    95 |
| uov_iii_pkc_verify               |      6.737 |    0.01608 |    50 |
| uov_iii_pkcskc_keygen            |      36.21 |    0.06661 |    55 |
| uov_iii_pkcskc_sign              |      9.022 |    0.01287 |    50 |
| uov_v_classic_keygen             |      151.1 |     0.1843 |    50 |
| uov_v_classic_sign               |      3.348 |    0.02303 |    50 |
| uov_v_classic_verify             |     0.9504 |   0.009188 |    50 |
| uov_v_pkc_verify                 |      15.74 |    0.05388 |    50 |
| uov_v_pkcskc_keygen              |      109.4 |     0.1902 |    50 |
| uov_v_pkcskc_sign                |      21.52 |    0.05604 |    50 |

### NTRUEncrypt (IEEE Std 1363.1-2008)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ntruees401ep1_keygen             |     0.8522 |   0.002272 |    50 |
| ntruees401ep1_encrypt            |     0.1721 |   0.004435 |    50 |
| ntruees401ep1_decrypt            |     0.3054 |   0.001237 |    54 |
| ntruees443ep1_keygen             |     0.8729 |   0.001222 |    50 |
| ntruees443ep1_encrypt            |    0.04912 |  0.0004467 |    50 |
| ntruees443ep1_decrypt            |    0.08519 |  0.0004404 |    88 |
| ntruees449ep1_keygen             |      1.051 |   0.002174 |    50 |
| ntruees449ep1_encrypt            |     0.3043 |    0.01525 |    50 |
| ntruees449ep1_decrypt            |     0.4666 |   0.001511 |    50 |
| ntruees541ep1_keygen             |     0.7609 |  0.0009286 |   138 |
| ntruees541ep1_encrypt            |     0.1175 |  0.0009741 |    50 |
| ntruees541ep1_decrypt            |     0.1975 |  0.0009537 |    51 |
| ntruees677ep1_keygen             |      1.437 |   0.002669 |    50 |
| ntruees677ep1_encrypt            |     0.4034 |  0.0007507 |   100 |
| ntruees677ep1_decrypt            |     0.7205 |  0.0008853 |    79 |
| ntruees1087ep1_keygen            |      1.794 |   0.002992 |    50 |
| ntruees1087ep1_encrypt           |     0.2599 |   0.001154 |    50 |
| ntruees1087ep1_decrypt           |     0.4644 |   0.001515 |    50 |
| ntruees1087ep2_keygen            |      1.887 |   0.002348 |    90 |
| ntruees1087ep2_encrypt           |     0.4705 |   0.001202 |   100 |
| ntruees1087ep2_decrypt           |     0.8567 |   0.002288 |    50 |
| ntruees1171ep1_keygen            |       2.56 |    0.00802 |    50 |
| ntruees1171ep1_encrypt           |     0.4088 |   0.001088 |   100 |
| ntruees1171ep1_decrypt           |     0.8542 |   0.002352 |    50 |
| ntruees1499ep1_keygen            |      4.248 |   0.004647 |    50 |
| ntruees1499ep1_encrypt           |     0.4285 |   0.001222 |    50 |
| ntruees1499ep1_decrypt           |     0.8055 |   0.002396 |    52 |

