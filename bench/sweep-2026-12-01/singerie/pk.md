
### Finite-field public key (1024-bit)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| rsa_keygen_1024                  |       20.2 |      1.917 |    50 |
| rsa_encrypt_1024                 |   0.007615 |   1.77e-05 |    50 |
| rsa_decrypt_1024                 |      0.139 |  0.0003591 |    50 |
| rsa_sign_1024                    |     0.1391 |  0.0003374 |    50 |
| rsa_verify_1024                  |    0.00754 |  2.227e-05 |    50 |
| elgamal_keygen_1024              |      28.78 |      2.877 |   416 |
| elgamal_encrypt_1024             |     0.1313 |  0.0003317 |    50 |
| elgamal_decrypt_1024             |      0.129 |  0.0004988 |    50 |
| dsa_keygen_1024                  |      27.38 |      2.735 |   240 |
| dsa_sign_1024                    |    0.07014 |  0.0008568 |    50 |
| dsa_verify_1024                  |     0.1301 |   0.000515 |    50 |
| paillier_keygen_1024             |      17.49 |     0.7262 |    50 |
| paillier_encrypt_1024            |      1.834 |   0.003507 |    50 |
| paillier_decrypt_1024            |      1.432 |   0.002511 |    50 |
| paillier_rerandomize_1024        |      1.452 |   0.002345 |    50 |
| paillier_add_1024                |   0.004671 |  7.273e-06 |    50 |
| cocks_keygen_1024                |      16.12 |      0.723 |    50 |
| cocks_encrypt_1024               |      0.394 |   0.001058 |    50 |
| cocks_decrypt_1024               |    0.06495 |  0.0003362 |    50 |
| rabin_keygen_1024                |      21.88 |      1.532 |    50 |
| rabin_encrypt_1024               |  0.0007931 |  8.845e-06 |    50 |
| rabin_decrypt_1024               |     0.1362 |  0.0005767 |    50 |
| schmidt_samoa_keygen_1024        |      6.336 |     0.2119 |    50 |
| schmidt_samoa_encrypt_1024       |     0.3949 |  0.0007677 |    50 |
| schmidt_samoa_decrypt_1024       |     0.1393 |   0.001529 |    50 |

### RSA (2048-bit)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| rsa_keygen_2048                  |      151.8 |      15.09 |   173 |
| rsa_encrypt_2048                 |    0.02479 |  2.994e-05 |    50 |
| rsa_decrypt_2048                 |     0.8166 |   0.000922 |    50 |
| rsa_sign_2048                    |     0.8171 |   0.001561 |    50 |
| rsa_verify_2048                  |    0.02431 |  4.226e-05 |    50 |

### ECDSA / ECDH (P-256)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ecdsa_keygen                     |     0.5529 |   0.001744 |    50 |
| ecdsa_sign                       |     0.5529 |   0.002839 |    50 |
| ecdsa_verify                     |      1.112 |   0.005944 |    50 |
| ecdh_keygen                      |      0.556 |   0.002821 |    50 |
| ecdh_agree                       |     0.5462 |   0.002786 |    50 |
| ecdh_serialize                   |  6.548e-05 |  3.486e-07 |    50 |

### ECIES / EC ElGamal (P-256)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ecies_keygen                     |      0.555 |   0.002014 |    50 |
| ecies_encrypt                    |      1.105 |   0.003501 |    50 |
| ecies_decrypt                    |     0.5492 |   0.003258 |    50 |
| ec_elgamal_keygen                |     0.5555 |   0.003215 |    50 |
| ec_elgamal_encrypt               |      1.674 |   0.006087 |    50 |
| ec_elgamal_decrypt               |      1.626 |    0.01036 |    50 |

### Ed25519 / Edwards DH / Edwards ElGamal

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ed25519_keygen                   |    0.02279 |  5.316e-05 |    50 |
| ed25519_sign                     |    0.01884 |  7.114e-05 |    50 |
| ed25519_verify                   |     0.7335 |   0.003616 |    50 |
| edwards_dh_keygen                |     0.6075 |    0.00385 |    64 |
| edwards_dh_agree                 |     0.3108 |   0.002615 |    50 |
| edwards_dh_serialize             |   2.39e-05 |  3.213e-07 |    50 |
| edwards_elgamal_keygen           |     0.6056 |   0.002261 |    50 |
| edwards_elgamal_encrypt          |     0.6628 |   0.003088 |    50 |
| edwards_elgamal_decrypt          |     0.5082 |   0.002138 |    60 |

### X25519 / X448 (RFC 7748)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| x25519_keygen                    |    0.03606 |  1.463e-05 |    50 |
| x25519_agree                     |    0.03561 |  1.824e-05 |    50 |
| x25519_scalar_mult_base          |    0.03563 |  1.855e-05 |    50 |
| x25519_scalar_mult               |    0.03561 |  2.014e-05 |    50 |
| x448_keygen                      |     0.1478 |  0.0001134 |    57 |
| x448_agree                       |     0.1472 |  0.0001161 |    50 |
| x448_scalar_mult_base            |     0.1472 |  0.0001119 |    50 |
| x448_scalar_mult                 |     0.1472 |  0.0001079 |    50 |

### ML-KEM (FIPS 203)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| mlkem512_keygen                  |    0.07127 |  6.091e-05 |   102 |
| mlkem512_encaps                  |     0.0165 |  1.709e-05 |    50 |
| mlkem512_decaps                  |    0.02154 |  0.0001142 |    50 |
| mlkem768_keygen                  |     0.1143 |   0.000176 |    51 |
| mlkem768_encaps                  |     0.0228 |  9.334e-05 |    50 |
| mlkem768_decaps                  |    0.02953 |  5.775e-05 |    50 |
| mlkem1024_keygen                 |     0.1728 |  0.0003308 |    50 |
| mlkem1024_encaps                 |    0.03055 |  0.0001746 |    50 |
| mlkem1024_decaps                 |    0.03931 |   0.000273 |    50 |

### ML-DSA (FIPS 204)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| mldsa44_keygen                   |    0.04948 |  0.0001607 |    79 |
| mldsa44_sign                     |     0.2088 |     0.0076 |    50 |
| mldsa44_verify                   |    0.02235 |  0.0001088 |    50 |
| mldsa65_keygen                   |    0.09162 |  0.0002818 |    50 |
| mldsa65_sign                     |     0.3341 |    0.01604 |    50 |
| mldsa65_verify                   |    0.03167 |  0.0002679 |    50 |
| mldsa87_keygen                   |     0.1319 |  0.0002451 |   108 |
| mldsa87_sign                     |     0.3494 |    0.02107 |    50 |
| mldsa87_verify                   |    0.04544 |  0.0002741 |    50 |

### NTRU (NIST PQC round 3)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ntruhps509_keygen                |     0.9609 |   0.003923 |    76 |
| ntruhps509_encaps                |    0.04052 |  0.0001421 |    50 |
| ntruhps509_decaps                |    0.06565 |   0.000515 |    79 |
| ntruhps677_keygen                |     0.9127 |   0.003941 |    50 |
| ntruhps677_encaps                |    0.05619 |  0.0002869 |    50 |
| ntruhps677_decaps                |    0.06806 |  0.0004435 |    50 |
| ntruhps821_keygen                |       1.72 |   0.004065 |    50 |
| ntruhps821_encaps                |    0.07693 |  0.0004457 |    50 |
| ntruhps821_decaps                |     0.1214 |  0.0003585 |    50 |
| ntruhrss701_keygen               |      1.076 |   0.004419 |    50 |
| ntruhrss701_encaps               |    0.03452 |  0.0002033 |    50 |
| ntruhrss701_decaps               |    0.07707 |  0.0006675 |    51 |

### HQC (code-based KEM)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| hqc_1_keygen                     |     0.1683 |  0.0001735 |    50 |
| hqc_1_encaps                     |     0.3291 |  0.0002831 |    50 |
| hqc_1_decaps                     |     0.6802 |  0.0004419 |    50 |
| hqc_3_keygen                     |     0.4942 |  0.0004981 |    50 |
| hqc_3_encaps                     |     0.9648 |   0.001575 |    50 |
| hqc_3_decaps                     |      1.935 |   0.002138 |    50 |
| hqc_5_keygen                     |       1.16 |  0.0009245 |    76 |
| hqc_5_encaps                     |      2.279 |  0.0008921 |    60 |
| hqc_5_decaps                     |      4.566 |   0.001441 |    50 |

### UOV (NIST additional signatures, round 3)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| uov_ip_classic_keygen            |      2.338 |    0.00192 |    50 |
| uov_ip_classic_sign              |    0.08368 |   0.000193 |    50 |
| uov_ip_classic_verify            |    0.06284 |  0.0001892 |    50 |
| uov_ip_pkc_verify                |     0.6402 |    0.00374 |    50 |
| uov_ip_pkcskc_keygen             |      1.808 |   0.003108 |    50 |
| uov_ip_pkcskc_sign               |     0.7562 |   0.003204 |    76 |
| uov_is_classic_keygen            |      2.855 |   0.002906 |    50 |
| uov_is_classic_sign              |    0.07306 |  0.0009621 |    50 |
| uov_is_classic_verify            |    0.08336 |  3.491e-05 |    50 |
| uov_is_pkc_verify                |     0.8249 |   0.008093 |    50 |
| uov_is_pkcskc_keygen             |      2.236 |    0.00317 |    50 |
| uov_is_pkcskc_sign               |     0.9187 |   0.004537 |    50 |
| uov_iii_classic_keygen           |      12.69 |    0.01538 |    50 |
| uov_iii_classic_sign             |     0.2708 |    0.00139 |    50 |
| uov_iii_classic_verify           |     0.1631 |  0.0009932 |    50 |
| uov_iii_pkc_verify               |      2.514 |    0.01135 |    50 |
| uov_iii_pkcskc_keygen            |      9.502 |    0.02048 |    50 |
| uov_iii_pkcskc_sign              |      2.961 |    0.01002 |    50 |
| uov_v_classic_keygen             |       37.8 |    0.04271 |    50 |
| uov_v_classic_sign               |     0.6579 |   0.004082 |    50 |
| uov_v_classic_verify             |     0.2896 |   0.002122 |    50 |
| uov_v_pkc_verify                 |       5.86 |    0.02448 |    76 |
| uov_v_pkcskc_keygen              |      27.73 |    0.02661 |    50 |
| uov_v_pkcskc_sign                |      7.123 |    0.02908 |    50 |

### NTRUEncrypt (IEEE Std 1363.1-2008)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ntruees401ep1_keygen             |     0.3426 |   0.001422 |    50 |
| ntruees401ep1_encrypt            |    0.05547 |   0.001632 |    50 |
| ntruees401ep1_decrypt            |     0.1094 |  0.0007875 |    50 |
| ntruees443ep1_keygen             |     0.3191 |  0.0008706 |    50 |
| ntruees443ep1_encrypt            |     0.0158 |    5.9e-05 |    50 |
| ntruees443ep1_decrypt            |    0.02514 |  0.0002504 |    50 |
| ntruees449ep1_keygen             |     0.4058 |   0.001506 |    50 |
| ntruees449ep1_encrypt            |    0.08372 |   0.004856 |    62 |
| ntruees449ep1_decrypt            |     0.1417 |  0.0004804 |   100 |
| ntruees541ep1_keygen             |     0.3607 |   0.001171 |    50 |
| ntruees541ep1_encrypt            |     0.0319 |  0.0001459 |    50 |
| ntruees541ep1_decrypt            |     0.0646 |  0.0006039 |    50 |
| ntruees677ep1_keygen             |     0.5546 |   0.001974 |    50 |
| ntruees677ep1_encrypt            |     0.1082 |  0.0005359 |    50 |
| ntruees677ep1_decrypt            |     0.2118 |  0.0009666 |    50 |
| ntruees1087ep1_keygen            |     0.8463 |    0.00192 |    50 |
| ntruees1087ep1_encrypt           |    0.07356 |   0.001226 |    50 |
| ntruees1087ep1_decrypt           |     0.1553 |  0.0007341 |    50 |
| ntruees1087ep2_keygen            |     0.9018 |   0.001422 |    56 |
| ntruees1087ep2_encrypt           |     0.1347 |   0.002707 |    50 |
| ntruees1087ep2_decrypt           |     0.2889 |  0.0009843 |    50 |
| ntruees1171ep1_keygen            |     0.9315 |   0.002534 |    50 |
| ntruees1171ep1_encrypt           |     0.1456 |   0.001009 |    50 |
| ntruees1171ep1_decrypt           |     0.2454 |   0.001358 |    50 |
| ntruees1499ep1_keygen            |      1.395 |   0.007162 |    50 |
| ntruees1499ep1_encrypt           |     0.1395 |   0.000998 |    50 |
| ntruees1499ep1_decrypt           |     0.2349 |   0.001261 |    50 |

