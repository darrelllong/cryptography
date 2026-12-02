
### Finite-field public key (1024-bit)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| rsa_keygen_1024                  |      19.36 |      1.732 |    50 |
| rsa_encrypt_1024                 |   0.007665 |  1.832e-05 |    79 |
| rsa_decrypt_1024                 |     0.1379 |  0.0007405 |    50 |
| rsa_sign_1024                    |     0.1377 |  0.0003544 |    50 |
| rsa_verify_1024                  |   0.007644 |  2.067e-05 |    50 |
| elgamal_keygen_1024              |      26.83 |      2.676 |   376 |
| elgamal_encrypt_1024             |     0.1303 |  0.0003143 |    53 |
| elgamal_decrypt_1024             |     0.1285 |  0.0003787 |    96 |
| dsa_keygen_1024                  |      26.58 |       2.65 |   311 |
| dsa_sign_1024                    |     0.0701 |  0.0006635 |   110 |
| dsa_verify_1024                  |     0.1296 |  0.0004919 |    50 |
| paillier_keygen_1024             |      17.08 |     0.5703 |    50 |
| paillier_encrypt_1024            |      1.823 |   0.003059 |    51 |
| paillier_decrypt_1024            |      1.423 |   0.002733 |    50 |
| paillier_rerandomize_1024        |      1.445 |    0.00287 |    50 |
| paillier_add_1024                |   0.004671 |   8.29e-06 |    50 |
| cocks_keygen_1024                |      15.77 |     0.5753 |    50 |
| cocks_encrypt_1024               |     0.3914 |  0.0009803 |    50 |
| cocks_decrypt_1024               |    0.06451 |  0.0002464 |    50 |
| rabin_keygen_1024                |      20.97 |       1.68 |    50 |
| rabin_encrypt_1024               |   0.001852 |  1.102e-05 |    50 |
| rabin_decrypt_1024               |     0.1352 |  0.0006557 |    50 |
| schmidt_samoa_keygen_1024        |      6.287 |     0.2014 |    50 |
| schmidt_samoa_encrypt_1024       |     0.3917 |  0.0009264 |    50 |
| schmidt_samoa_decrypt_1024       |     0.1373 |  0.0004429 |    50 |

### RSA (2048-bit)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| rsa_keygen_2048                  |      146.9 |      14.66 |   150 |
| rsa_encrypt_2048                 |    0.02487 |  3.193e-05 |    50 |
| rsa_decrypt_2048                 |     0.8094 |   0.001144 |    50 |
| rsa_sign_2048                    |     0.8096 |   0.001081 |    60 |
| rsa_verify_2048                  |    0.02453 |   3.97e-05 |    50 |

### ECDSA / ECDH (P-256)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ecdsa_keygen                     |     0.5557 |   0.002532 |    50 |
| ecdsa_sign                       |      0.553 |   0.002946 |    50 |
| ecdsa_verify                     |      1.117 |   0.004041 |    50 |
| ecdh_keygen                      |     0.5551 |   0.002017 |    50 |
| ecdh_agree                       |     0.5473 |    0.00294 |    50 |
| ecdh_serialize                   |  6.804e-05 |  2.325e-06 |    50 |

### ECIES / EC ElGamal (P-256)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ecies_keygen                     |     0.5553 |   0.001581 |    50 |
| ecies_encrypt                    |      1.108 |   0.005314 |    50 |
| ecies_decrypt                    |     0.5509 |   0.002445 |    50 |
| ec_elgamal_keygen                |     0.5568 |    0.00248 |    50 |
| ec_elgamal_encrypt               |      1.677 |   0.006015 |    50 |
| ec_elgamal_decrypt               |      1.625 |   0.006851 |    50 |

### Ed25519 / Edwards DH / Edwards ElGamal

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ed25519_keygen                   |    0.02286 |  7.267e-05 |    50 |
| ed25519_sign                     |     0.0188 |  4.945e-05 |    50 |
| ed25519_verify                   |     0.7374 |   0.002785 |    50 |
| edwards_dh_keygen                |     0.6014 |   0.003831 |    50 |
| edwards_dh_agree                 |     0.3091 |   0.001553 |    57 |
| edwards_dh_serialize             |  2.378e-05 |  2.082e-07 |    94 |
| edwards_elgamal_keygen           |     0.6011 |   0.002206 |    50 |
| edwards_elgamal_encrypt          |     0.6608 |   0.002587 |    50 |
| edwards_elgamal_decrypt          |     0.5062 |   0.002273 |    50 |

### X25519 / X448 (RFC 7748)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| x25519_keygen                    |    0.03609 |  8.147e-06 |    50 |
| x25519_agree                     |    0.03562 |  8.572e-06 |    50 |
| x25519_scalar_mult_base          |    0.03562 |  8.739e-06 |    50 |
| x25519_scalar_mult               |    0.03562 |  7.609e-06 |    50 |
| x448_keygen                      |     0.1493 |  0.0001735 |   100 |
| x448_agree                       |     0.1488 |  0.0002362 |    66 |
| x448_scalar_mult_base            |     0.1488 |  0.0002469 |    50 |
| x448_scalar_mult                 |     0.1489 |  0.0002465 |    55 |

### ML-KEM (FIPS 203)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| mlkem512_keygen                  |     0.0711 |  5.018e-05 |    50 |
| mlkem512_encaps                  |    0.01655 |  7.657e-05 |    50 |
| mlkem512_decaps                  |    0.02173 |  0.0001132 |    61 |
| mlkem768_keygen                  |     0.1143 |  0.0001765 |    50 |
| mlkem768_encaps                  |    0.02285 |   0.000177 |    50 |
| mlkem768_decaps                  |    0.02973 |  0.0001463 |    50 |
| mlkem1024_keygen                 |     0.1728 |    0.00031 |    50 |
| mlkem1024_encaps                 |    0.03056 |  0.0002419 |    50 |
| mlkem1024_decaps                 |    0.03961 |  0.0003393 |    50 |

### ML-DSA (FIPS 204)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| mldsa44_keygen                   |    0.05111 |  0.0002669 |    50 |
| mldsa44_sign                     |     0.2092 |   0.006848 |    50 |
| mldsa44_verify                   |    0.02241 |  0.0001483 |    50 |
| mldsa65_keygen                   |    0.09492 |  0.0004455 |    51 |
| mldsa65_sign                     |     0.3387 |    0.01649 |    50 |
| mldsa65_verify                   |     0.0317 |  7.792e-05 |    50 |
| mldsa87_keygen                   |     0.1365 |  0.0007798 |    50 |
| mldsa87_sign                     |     0.3443 |    0.01867 |    51 |
| mldsa87_verify                   |    0.04577 |  0.0002422 |    50 |

### NTRU (NIST PQC round 3)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ntruhps509_keygen                |     0.9499 |   0.002484 |    50 |
| ntruhps509_encaps                |    0.04066 |  0.0002109 |    50 |
| ntruhps509_decaps                |    0.06502 |  0.0003667 |    50 |
| ntruhps677_keygen                |     0.9068 |    0.00536 |    50 |
| ntruhps677_encaps                |    0.05594 |  0.0002421 |    63 |
| ntruhps677_decaps                |    0.06766 |  0.0007255 |    50 |
| ntruhps821_keygen                |      1.698 |    0.00344 |    50 |
| ntruhps821_encaps                |    0.07679 |  0.0004222 |    50 |
| ntruhps821_decaps                |     0.1197 |  0.0003404 |    50 |
| ntruhrss701_keygen               |      1.079 |   0.008618 |    50 |
| ntruhrss701_encaps               |    0.03465 |  0.0001956 |    50 |
| ntruhrss701_decaps               |    0.07703 |  0.0009332 |    50 |

### HQC (code-based KEM)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| hqc_1_keygen                     |     0.1683 |  0.0003323 |    50 |
| hqc_1_encaps                     |     0.3267 |  0.0006878 |    50 |
| hqc_1_decaps                     |     0.6797 |  0.0004611 |    50 |
| hqc_3_keygen                     |     0.4937 |  0.0004161 |    50 |
| hqc_3_encaps                     |      0.964 |   0.001494 |    50 |
| hqc_3_decaps                     |      1.934 |   0.001072 |    59 |
| hqc_5_keygen                     |      1.159 |   0.000847 |    50 |
| hqc_5_encaps                     |      2.278 |   0.001176 |    67 |
| hqc_5_decaps                     |      4.566 |    0.00136 |    55 |

### UOV (NIST additional signatures, round 3)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| uov_ip_classic_keygen            |      2.465 |   0.002215 |    50 |
| uov_ip_classic_sign              |    0.08364 |  0.0002376 |    50 |
| uov_ip_classic_verify            |    0.06286 |  0.0003351 |    50 |
| uov_ip_pkc_verify                |     0.7743 |   0.002923 |    50 |
| uov_ip_pkcskc_keygen             |      1.933 |   0.001894 |    50 |
| uov_ip_pkcskc_sign               |     0.8888 |   0.002055 |    50 |
| uov_is_classic_keygen            |      3.021 |   0.002941 |    60 |
| uov_is_classic_sign              |    0.07275 |  0.0008005 |    50 |
| uov_is_classic_verify            |    0.08369 |  4.022e-05 |    50 |
| uov_is_pkc_verify                |      0.987 |    0.00798 |    50 |
| uov_is_pkcskc_keygen             |      2.403 |   0.002178 |    50 |
| uov_is_pkcskc_sign               |      1.089 |   0.004298 |    50 |
| uov_iii_classic_keygen           |      13.23 |    0.01343 |    50 |
| uov_iii_classic_sign             |     0.2705 |   0.001327 |    50 |
| uov_iii_classic_verify           |     0.1635 |  0.0003093 |    50 |
| uov_iii_pkc_verify               |       3.07 |    0.01073 |   100 |
| uov_iii_pkcskc_keygen            |      10.05 |    0.01183 |    50 |
| uov_iii_pkcskc_sign              |      3.519 |    0.01083 |    50 |
| uov_v_classic_keygen             |      39.12 |    0.04104 |    53 |
| uov_v_classic_sign               |     0.6563 |   0.004244 |    50 |
| uov_v_classic_verify             |     0.2903 |   0.001963 |    50 |
| uov_v_pkc_verify                 |      7.181 |    0.02276 |    50 |
| uov_v_pkcskc_keygen              |      29.04 |    0.03653 |    50 |
| uov_v_pkcskc_sign                |      8.464 |    0.03471 |    50 |

### NTRUEncrypt (IEEE Std 1363.1-2008)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ntruees401ep1_keygen             |     0.3369 |   0.001326 |    50 |
| ntruees401ep1_encrypt            |    0.05621 |   0.001669 |    50 |
| ntruees401ep1_decrypt            |     0.1046 |  0.0006186 |    50 |
| ntruees443ep1_keygen             |     0.3159 |  0.0006079 |    50 |
| ntruees443ep1_encrypt            |    0.01686 |  0.0002583 |    50 |
| ntruees443ep1_decrypt            |    0.02539 |  0.0002305 |    50 |
| ntruees449ep1_keygen             |     0.4007 |  0.0007165 |   108 |
| ntruees449ep1_encrypt            |      0.078 |     0.0039 |    50 |
| ntruees449ep1_decrypt            |     0.1286 |  0.0009366 |    50 |
| ntruees541ep1_keygen             |     0.3575 |   0.001421 |    50 |
| ntruees541ep1_encrypt            |    0.03196 |  0.0003146 |    50 |
| ntruees541ep1_decrypt            |    0.05831 |  0.0007332 |    50 |
| ntruees677ep1_keygen             |     0.5493 |  0.0008448 |   100 |
| ntruees677ep1_encrypt            |      0.109 |  0.0006764 |    51 |
| ntruees677ep1_decrypt            |     0.2288 |  0.0009331 |    50 |
| ntruees1087ep1_keygen            |     0.8401 |   0.001399 |    50 |
| ntruees1087ep1_encrypt           |    0.07226 |  0.0004412 |    50 |
| ntruees1087ep1_decrypt           |     0.1392 |  0.0007856 |    50 |
| ntruees1087ep2_keygen            |     0.8943 |   0.001952 |    50 |
| ntruees1087ep2_encrypt           |     0.1303 |  0.0007417 |    82 |
| ntruees1087ep2_decrypt           |      0.258 |   0.001497 |    50 |
| ntruees1171ep1_keygen            |     0.9256 |   0.002644 |    50 |
| ntruees1171ep1_encrypt           |     0.1272 |    0.00203 |    50 |
| ntruees1171ep1_decrypt           |     0.2493 |   0.002354 |    50 |
| ntruees1499ep1_keygen            |      1.385 |   0.008005 |    50 |
| ntruees1499ep1_encrypt           |     0.1213 |    0.00174 |    63 |
| ntruees1499ep1_decrypt           |     0.2528 |   0.001045 |    50 |

