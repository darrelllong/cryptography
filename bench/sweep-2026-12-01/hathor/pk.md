
### Finite-field public key (1024-bit)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| rsa_keygen_1024                  |      21.25 |      1.184 |   100 |
| rsa_encrypt_1024                 |   0.008885 |   2.31e-05 |    50 |
| rsa_decrypt_1024                 |     0.1273 |  0.0003204 |    50 |
| rsa_sign_1024                    |     0.1274 |  0.0002187 |    50 |
| rsa_verify_1024                  |   0.008803 |  2.302e-05 |    50 |
| elgamal_keygen_1024              |      33.65 |      3.357 |   414 |
| elgamal_encrypt_1024             |     0.1447 |   0.000194 |    50 |
| elgamal_decrypt_1024             |     0.1412 |  0.0004624 |    50 |
| dsa_keygen_1024                  |      31.94 |      3.183 |   293 |
| dsa_sign_1024                    |    0.07719 |  0.0008061 |    93 |
| dsa_verify_1024                  |     0.1414 |  0.0006061 |    50 |
| paillier_keygen_1024             |      18.02 |     0.8467 |    50 |
| paillier_encrypt_1024            |       2.17 |   0.003435 |    50 |
| paillier_decrypt_1024            |      1.696 |   0.003515 |    50 |
| paillier_rerandomize_1024        |      1.722 |   0.003119 |    78 |
| paillier_add_1024                |   0.005858 |   9.09e-06 |    50 |
| cocks_keygen_1024                |      16.02 |     0.5715 |    50 |
| cocks_encrypt_1024               |      0.425 |  0.0009795 |    50 |
| cocks_decrypt_1024               |    0.05731 |  0.0002195 |    50 |
| rabin_keygen_1024                |      23.45 |      2.091 |    50 |
| rabin_encrypt_1024               |   0.001206 |  1.568e-05 |    50 |
| rabin_decrypt_1024               |     0.1236 |  0.0004149 |    61 |
| schmidt_samoa_keygen_1024        |      6.742 |     0.2442 |    50 |
| schmidt_samoa_encrypt_1024       |     0.4233 |  0.0008013 |    50 |
| schmidt_samoa_decrypt_1024       |     0.1335 |  0.0003983 |    50 |

### RSA (2048-bit)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| rsa_keygen_2048                  |      182.2 |       18.2 |   170 |
| rsa_encrypt_2048                 |    0.03058 |  3.409e-05 |    72 |
| rsa_decrypt_2048                 |     0.8998 |  0.0009909 |    69 |
| rsa_sign_2048                    |     0.8997 |   0.001223 |    50 |
| rsa_verify_2048                  |    0.03007 |  3.771e-05 |    50 |

### ECDSA / ECDH (P-256)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ecdsa_keygen                     |     0.5042 |    0.05008 |    84 |
| ecdsa_sign                       |     0.4686 |   0.003121 |    50 |
| ecdsa_verify                     |     0.9416 |   0.001892 |    50 |
| ecdh_keygen                      |      0.474 |   0.001037 |    50 |
| ecdh_agree                       |     0.4611 |   0.004053 |    50 |
| ecdh_serialize                   |  7.674e-05 |  1.774e-06 |    50 |

### ECIES / EC ElGamal (P-256)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ecies_keygen                     |     0.4849 |    0.03517 |    50 |
| ecies_encrypt                    |     0.9461 |   0.003306 |    50 |
| ecies_decrypt                    |     0.4636 |   0.001584 |    50 |
| ec_elgamal_keygen                |     0.4741 |   0.000794 |    50 |
| ec_elgamal_encrypt               |      1.436 |    0.03525 |    50 |
| ec_elgamal_decrypt               |      1.377 |   0.005269 |    50 |

### Ed25519 / Edwards DH / Edwards ElGamal

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ed25519_keygen                   |     0.0233 |  0.0001993 |    50 |
| ed25519_sign                     |    0.01879 |  2.008e-05 |    50 |
| ed25519_verify                   |     0.6406 |    0.06358 |    64 |
| edwards_dh_keygen                |     0.5264 |   0.004171 |    85 |
| edwards_dh_agree                 |     0.2634 |   0.001002 |    50 |
| edwards_dh_serialize             |  2.266e-05 |  3.264e-07 |    50 |
| edwards_elgamal_keygen           |     0.5247 |   0.001319 |    50 |
| edwards_elgamal_encrypt          |     0.5667 |  0.0005974 |    50 |
| edwards_elgamal_decrypt          |     0.4307 |   0.000877 |    50 |

### X25519 / X448 (RFC 7748)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| x25519_keygen                    |     0.0285 |  1.527e-05 |    50 |
| x25519_agree                     |    0.02807 |  1.845e-05 |    52 |
| x25519_scalar_mult_base          |    0.02807 |  1.098e-05 |   100 |
| x25519_scalar_mult               |    0.02807 |  2.169e-05 |    50 |
| x448_keygen                      |     0.1689 |  0.0001699 |    50 |
| x448_agree                       |     0.1683 |   0.000184 |    50 |
| x448_scalar_mult_base            |     0.1684 |  0.0001917 |    50 |
| x448_scalar_mult                 |     0.1683 |  0.0001652 |    50 |

### ML-KEM (FIPS 203)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| mlkem512_keygen                  |    0.06355 |  7.154e-05 |   200 |
| mlkem512_encaps                  |    0.01337 |  0.0001401 |    50 |
| mlkem512_decaps                  |    0.01732 |   5.67e-05 |   150 |
| mlkem768_keygen                  |     0.1032 |  0.0001283 |   150 |
| mlkem768_encaps                  |    0.01777 |   0.000242 |    50 |
| mlkem768_decaps                  |    0.02316 |  0.0001555 |   100 |
| mlkem1024_keygen                 |      0.158 |  0.0002815 |   100 |
| mlkem1024_encaps                 |    0.02325 |  0.0003156 |    67 |
| mlkem1024_decaps                 |    0.03019 |  0.0002528 |    75 |

### ML-DSA (FIPS 204)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| mldsa44_keygen                   |    0.03905 |   0.000178 |    79 |
| mldsa44_sign                     |     0.1555 |   0.005942 |    50 |
| mldsa44_verify                   |    0.01658 |  0.0001553 |    50 |
| mldsa65_keygen                   |    0.07223 |  0.0001699 |   150 |
| mldsa65_sign                     |     0.2402 |    0.01033 |    50 |
| mldsa65_verify                   |    0.02349 |  0.0003667 |    50 |
| mldsa87_keygen                   |      0.103 |  0.0002212 |   150 |
| mldsa87_sign                     |     0.2485 |    0.01106 |    50 |
| mldsa87_verify                   |    0.03338 |  0.0003459 |    59 |

### NTRU (NIST PQC round 3)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ntruhps509_keygen                |      1.175 |  0.0007499 |    50 |
| ntruhps509_encaps                |    0.04608 |  0.0001803 |    66 |
| ntruhps509_decaps                |    0.07954 |  0.0002319 |    50 |
| ntruhps677_keygen                |      1.045 |  0.0005544 |    50 |
| ntruhps677_encaps                |    0.05876 |  0.0002882 |    50 |
| ntruhps677_decaps                |    0.07739 |  0.0002443 |    50 |
| ntruhps821_keygen                |      1.853 |   0.001121 |    50 |
| ntruhps821_encaps                |    0.07962 |  0.0003962 |    50 |
| ntruhps821_decaps                |     0.1306 |  0.0002041 |   550 |
| ntruhrss701_keygen               |      1.266 |   0.000578 |    50 |
| ntruhrss701_encaps               |    0.04008 |  0.0001418 |   100 |
| ntruhrss701_decaps               |    0.08995 |  0.0003692 |    50 |

### HQC (code-based KEM)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| hqc_1_keygen                     |     0.1638 |  0.0001041 |    85 |
| hqc_1_encaps                     |     0.3515 |  0.0004149 |    50 |
| hqc_1_decaps                     |     0.6904 |  0.0003516 |   100 |
| hqc_3_keygen                     |     0.4996 |  0.0004644 |    50 |
| hqc_3_encaps                     |      1.038 |  0.0008094 |    50 |
| hqc_3_decaps                     |      1.951 |  0.0009229 |    50 |
| hqc_5_keygen                     |      1.157 |  0.0007481 |    60 |
| hqc_5_encaps                     |      2.365 |   0.001359 |    50 |
| hqc_5_decaps                     |      4.481 |   0.001883 |    50 |

### UOV (NIST additional signatures, round 3)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| uov_ip_classic_keygen            |      2.572 |   0.002876 |    50 |
| uov_ip_classic_sign              |     0.1156 |   0.000341 |    50 |
| uov_ip_classic_verify            |     0.0682 |  0.0006602 |    50 |
| uov_ip_pkc_verify                |     0.7029 |   0.002429 |    50 |
| uov_ip_pkcskc_keygen             |      1.973 |   0.002339 |    80 |
| uov_ip_pkcskc_sign               |     0.8892 |   0.001385 |    50 |
| uov_is_classic_keygen            |      3.167 |    0.00283 |    50 |
| uov_is_classic_sign              |    0.09998 |   0.001338 |    50 |
| uov_is_classic_verify            |    0.05861 |   0.000369 |    50 |
| uov_is_pkc_verify                |     0.8125 |   0.006293 |    54 |
| uov_is_pkcskc_keygen             |      2.466 |   0.003223 |    50 |
| uov_is_pkcskc_sign               |      1.035 |   0.001865 |    50 |
| uov_iii_classic_keygen           |      13.71 |    0.01655 |    50 |
| uov_iii_classic_sign             |     0.4024 |   0.001861 |    50 |
| uov_iii_classic_verify           |      0.173 |   0.002077 |    50 |
| uov_iii_pkc_verify               |      2.721 |    0.01772 |    50 |
| uov_iii_pkcskc_keygen            |      10.24 |    0.01214 |    50 |
| uov_iii_pkcskc_sign              |      3.304 |   0.008051 |    50 |
| uov_v_classic_keygen             |      40.82 |    0.06963 |    50 |
| uov_v_classic_sign               |     0.9123 |    0.01124 |    50 |
| uov_v_classic_verify             |     0.3029 |   0.003605 |    50 |
| uov_v_pkc_verify                 |      6.378 |    0.02437 |    50 |
| uov_v_pkcskc_keygen              |       29.9 |    0.06352 |    50 |
| uov_v_pkcskc_sign                |      7.871 |    0.02222 |    50 |

### NTRUEncrypt (IEEE Std 1363.1-2008)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ntruees401ep1_keygen             |     0.3363 |  0.0007767 |   100 |
| ntruees401ep1_encrypt            |    0.05418 |   0.001672 |    50 |
| ntruees401ep1_decrypt            |    0.09514 |  0.0004776 |    50 |
| ntruees443ep1_keygen             |     0.3279 |   0.001261 |    50 |
| ntruees443ep1_encrypt            |    0.01671 |  0.0001497 |    50 |
| ntruees443ep1_decrypt            |    0.02566 |  0.0002026 |   100 |
| ntruees449ep1_keygen             |     0.4128 |   0.001269 |    50 |
| ntruees449ep1_encrypt            |    0.08531 |   0.003642 |   100 |
| ntruees449ep1_decrypt            |     0.1249 |  0.0007191 |    50 |
| ntruees541ep1_keygen             |     0.3735 |  0.0005937 |   150 |
| ntruees541ep1_encrypt            |    0.03318 |  0.0007396 |    56 |
| ntruees541ep1_decrypt            |     0.0569 |  0.0006537 |    50 |
| ntruees677ep1_keygen             |     0.5629 |   0.001955 |    50 |
| ntruees677ep1_encrypt            |     0.1117 |  0.0003359 |   100 |
| ntruees677ep1_decrypt            |     0.2048 |  0.0006781 |   100 |
| ntruees1087ep1_keygen            |     0.8749 |   0.001632 |    55 |
| ntruees1087ep1_encrypt           |    0.07402 |  0.0004437 |    50 |
| ntruees1087ep1_decrypt           |     0.1368 |   0.001018 |    50 |
| ntruees1087ep2_keygen            |     0.9192 |   0.001041 |   150 |
| ntruees1087ep2_encrypt           |     0.1321 |  0.0009539 |    50 |
| ntruees1087ep2_decrypt           |     0.2505 |  0.0009208 |    50 |
| ntruees1171ep1_keygen            |     0.9815 |   0.003587 |    50 |
| ntruees1171ep1_encrypt           |     0.1279 |  0.0009228 |    50 |
| ntruees1171ep1_decrypt           |     0.2359 |   0.001389 |    50 |
| ntruees1499ep1_keygen            |      1.503 |   0.002142 |   200 |
| ntruees1499ep1_encrypt           |     0.1272 |  0.0007795 |    81 |
| ntruees1499ep1_decrypt           |     0.2273 |   0.000996 |    50 |

