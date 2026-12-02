
### Finite-field public key (1024-bit)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| rsa_keygen_1024                  |      21.08 |      1.869 |    50 |
| rsa_encrypt_1024                 |   0.008893 |  3.102e-05 |    50 |
| rsa_decrypt_1024                 |     0.1273 |  0.0004259 |    50 |
| rsa_sign_1024                    |     0.1271 |  0.0002663 |    50 |
| rsa_verify_1024                  |   0.008804 |  2.682e-05 |    52 |
| elgamal_keygen_1024              |      33.33 |      3.332 |   371 |
| elgamal_encrypt_1024             |     0.1447 |  0.0002902 |    50 |
| elgamal_decrypt_1024             |     0.1409 |  0.0004937 |    50 |
| dsa_keygen_1024                  |      30.79 |      3.078 |   312 |
| dsa_sign_1024                    |    0.07719 |   0.001136 |    50 |
| dsa_verify_1024                  |     0.1417 |  0.0007287 |    50 |
| paillier_keygen_1024             |       18.4 |     0.7049 |    50 |
| paillier_encrypt_1024            |       2.17 |   0.003398 |    50 |
| paillier_decrypt_1024            |      1.697 |   0.003544 |    50 |
| paillier_rerandomize_1024        |      1.722 |   0.003319 |    50 |
| paillier_add_1024                |   0.005846 |  8.556e-06 |    50 |
| cocks_keygen_1024                |      16.52 |     0.6569 |    50 |
| cocks_encrypt_1024               |     0.4248 |  0.0009914 |    50 |
| cocks_decrypt_1024               |    0.05723 |  0.0001783 |    50 |
| rabin_keygen_1024                |      23.18 |      1.213 |   100 |
| rabin_encrypt_1024               |   0.001205 |  1.658e-05 |    50 |
| rabin_decrypt_1024               |     0.1228 |  0.0003039 |    50 |
| schmidt_samoa_keygen_1024        |      6.689 |     0.2562 |    50 |
| schmidt_samoa_encrypt_1024       |     0.4237 |  0.0009484 |    50 |
| schmidt_samoa_decrypt_1024       |     0.1337 |  0.0003048 |    90 |

### RSA (2048-bit)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| rsa_keygen_2048                  |      177.3 |      17.69 |   202 |
| rsa_encrypt_2048                 |    0.03055 |  3.963e-05 |    50 |
| rsa_decrypt_2048                 |      0.899 |   0.001218 |    50 |
| rsa_sign_2048                    |     0.8992 |   0.001145 |    68 |
| rsa_verify_2048                  |    0.03008 |  5.806e-05 |    50 |

### ECDSA / ECDH (P-256)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ecdsa_keygen                     |     0.4725 |   0.003096 |    69 |
| ecdsa_sign                       |     0.4666 |   0.003623 |    50 |
| ecdsa_verify                     |     0.9384 |    0.00238 |    61 |
| ecdh_keygen                      |     0.4727 |   0.002666 |    50 |
| ecdh_agree                       |     0.4705 |    0.04153 |    52 |
| ecdh_serialize                   |  7.724e-05 |  2.454e-07 |    50 |

### ECIES / EC ElGamal (P-256)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ecies_keygen                     |     0.4728 |   0.003069 |    50 |
| ecies_encrypt                    |     0.9405 |   0.002086 |    50 |
| ecies_decrypt                    |     0.4618 |   0.002358 |    50 |
| ec_elgamal_keygen                |     0.4811 |    0.03171 |    50 |
| ec_elgamal_encrypt               |      1.447 |    0.09418 |    50 |
| ec_elgamal_decrypt               |      1.365 |   0.003878 |    50 |

### Ed25519 / Edwards DH / Edwards ElGamal

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ed25519_keygen                   |     0.0233 |  0.0002334 |    50 |
| ed25519_sign                     |    0.01875 |    2.7e-05 |    50 |
| ed25519_verify                   |     0.6229 |   0.003057 |    50 |
| edwards_dh_keygen                |     0.5241 |   0.001583 |    50 |
| edwards_dh_agree                 |     0.2634 |   0.001664 |    50 |
| edwards_dh_serialize             |  2.318e-05 |   1.84e-07 |    50 |
| edwards_elgamal_keygen           |     0.5452 |     0.0504 |    50 |
| edwards_elgamal_encrypt          |     0.5664 |   0.001113 |    50 |
| edwards_elgamal_decrypt          |     0.4431 |    0.04116 |    50 |

### X25519 / X448 (RFC 7748)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| x25519_keygen                    |    0.03773 |  4.879e-05 |   100 |
| x25519_agree                     |    0.03735 |  7.396e-05 |    50 |
| x25519_scalar_mult_base          |    0.03736 |  8.568e-05 |    50 |
| x25519_scalar_mult               |    0.03747 |  0.0004803 |    50 |
| x448_keygen                      |     0.1688 |  0.0001821 |    50 |
| x448_agree                       |     0.1681 |  0.0002088 |    50 |
| x448_scalar_mult_base            |     0.1684 |  0.0002211 |    50 |
| x448_scalar_mult                 |     0.1684 |  0.0002317 |    50 |

### ML-KEM (FIPS 203)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| mlkem512_keygen                  |    0.06352 |  8.796e-05 |   150 |
| mlkem512_encaps                  |    0.01338 |  0.0001448 |    56 |
| mlkem512_decaps                  |    0.01732 |   0.000158 |    50 |
| mlkem768_keygen                  |     0.1033 |  0.0002662 |    53 |
| mlkem768_encaps                  |    0.01786 |  0.0003577 |    50 |
| mlkem768_decaps                  |    0.02321 |   0.000338 |    50 |
| mlkem1024_keygen                 |     0.1577 |  0.0002906 |   100 |
| mlkem1024_encaps                 |    0.02333 |  0.0004799 |    50 |
| mlkem1024_decaps                 |    0.03019 |  0.0002911 |    53 |

### ML-DSA (FIPS 204)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| mldsa44_keygen                   |    0.03862 |  0.0002475 |    50 |
| mldsa44_sign                     |     0.1532 |   0.005252 |    50 |
| mldsa44_verify                   |    0.01655 |  0.0001796 |    50 |
| mldsa65_keygen                   |    0.07099 |  0.0004654 |    50 |
| mldsa65_sign                     |     0.2323 |   0.008512 |    50 |
| mldsa65_verify                   |    0.02346 |  0.0003809 |    50 |
| mldsa87_keygen                   |     0.1015 |  0.0006796 |    52 |
| mldsa87_sign                     |     0.2452 |    0.01292 |    50 |
| mldsa87_verify                   |    0.03339 |  0.0006156 |    50 |

### NTRU (NIST PQC round 3)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ntruhps509_keygen                |      1.175 |  0.0009342 |    50 |
| ntruhps509_encaps                |    0.04566 |  0.0002787 |    50 |
| ntruhps509_decaps                |    0.07961 |  0.0002192 |    50 |
| ntruhps677_keygen                |      1.042 |   0.001633 |    50 |
| ntruhps677_encaps                |    0.05806 |  0.0002426 |    71 |
| ntruhps677_decaps                |    0.07729 |  0.0003742 |    50 |
| ntruhps821_keygen                |      1.848 |   0.001307 |    50 |
| ntruhps821_encaps                |    0.07879 |  0.0003358 |    69 |
| ntruhps821_decaps                |     0.1309 |  0.0006585 |    50 |
| ntruhrss701_keygen               |      1.264 |  0.0008827 |    50 |
| ntruhrss701_encaps               |    0.03994 |  0.0001821 |    50 |
| ntruhrss701_decaps               |    0.08989 |  0.0003703 |    50 |

### HQC (code-based KEM)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| hqc_1_keygen                     |     0.1634 |  0.0002703 |    50 |
| hqc_1_encaps                     |       0.35 |  0.0002841 |    50 |
| hqc_1_decaps                     |     0.6886 |   0.002574 |    50 |
| hqc_3_keygen                     |     0.4976 |  0.0002936 |    84 |
| hqc_3_encaps                     |      1.035 |   0.001796 |   318 |
| hqc_3_decaps                     |      1.945 |  0.0009328 |    50 |
| hqc_5_keygen                     |      1.154 |  0.0008714 |    50 |
| hqc_5_encaps                     |       2.36 |   0.001329 |    50 |
| hqc_5_decaps                     |       4.47 |   0.001309 |    84 |

### UOV (NIST additional signatures, round 3)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| uov_ip_classic_keygen            |      2.511 |   0.002288 |    50 |
| uov_ip_classic_sign              |     0.1154 |  0.0003427 |    50 |
| uov_ip_classic_verify            |    0.06878 |   0.000948 |    51 |
| uov_ip_pkc_verify                |     0.7061 |   0.002799 |    50 |
| uov_ip_pkcskc_keygen             |      1.937 |   0.003003 |    50 |
| uov_ip_pkcskc_sign               |     0.8904 |   0.002355 |    51 |
| uov_is_classic_keygen            |      3.171 |   0.003934 |    50 |
| uov_is_classic_sign              |     0.1007 |    0.00139 |    50 |
| uov_is_classic_verify            |    0.06374 |   0.002193 |    50 |
| uov_is_pkc_verify                |     0.8111 |   0.006379 |    50 |
| uov_is_pkcskc_keygen             |      2.468 |   0.003183 |    50 |
| uov_is_pkcskc_sign               |      1.039 |   0.003161 |    50 |
| uov_iii_classic_keygen           |       13.5 |    0.01686 |    50 |
| uov_iii_classic_sign             |     0.4027 |   0.001661 |    50 |
| uov_iii_classic_verify           |     0.1712 |   0.001539 |    50 |
| uov_iii_pkc_verify               |      2.724 |    0.00582 |    50 |
| uov_iii_pkcskc_keygen            |      10.11 |    0.01328 |    50 |
| uov_iii_pkcskc_sign              |      3.308 |   0.007099 |    50 |
| uov_v_classic_keygen             |      39.68 |    0.06609 |    50 |
| uov_v_classic_sign               |     0.9107 |   0.009889 |    50 |
| uov_v_classic_verify             |      0.308 |    0.00453 |    50 |
| uov_v_pkc_verify                 |      6.395 |    0.04185 |    50 |
| uov_v_pkcskc_keygen              |      29.33 |    0.05067 |    50 |
| uov_v_pkcskc_sign                |      7.878 |    0.01312 |    50 |

### NTRUEncrypt (IEEE Std 1363.1-2008)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ntruees401ep1_keygen             |     0.3368 |  0.0008126 |   100 |
| ntruees401ep1_encrypt            |    0.05496 |   0.002023 |    50 |
| ntruees401ep1_decrypt            |    0.09578 |  0.0007464 |    52 |
| ntruees443ep1_keygen             |     0.3275 |  0.0008135 |    50 |
| ntruees443ep1_encrypt            |    0.01698 |  0.0003619 |    50 |
| ntruees443ep1_decrypt            |    0.02571 |  0.0002216 |   100 |
| ntruees449ep1_keygen             |     0.4142 |   0.001367 |    50 |
| ntruees449ep1_encrypt            |    0.08293 |   0.004227 |    50 |
| ntruees449ep1_decrypt            |     0.1249 |  0.0002843 |   100 |
| ntruees541ep1_keygen             |      0.374 |  0.0006487 |   100 |
| ntruees541ep1_encrypt            |    0.03313 |   0.000415 |   100 |
| ntruees541ep1_decrypt            |    0.05686 |  0.0002682 |   150 |
| ntruees677ep1_keygen             |     0.5625 |   0.001733 |    50 |
| ntruees677ep1_encrypt            |     0.1117 |   0.000338 |   100 |
| ntruees677ep1_decrypt            |     0.2051 |  0.0006851 |    50 |
| ntruees1087ep1_keygen            |     0.8764 |     0.0019 |    50 |
| ntruees1087ep1_encrypt           |    0.07404 |  0.0004567 |    50 |
| ntruees1087ep1_decrypt           |     0.1365 |  0.0005467 |    69 |
| ntruees1087ep2_keygen            |     0.9214 |   0.003342 |    50 |
| ntruees1087ep2_encrypt           |     0.1324 |   0.001053 |    50 |
| ntruees1087ep2_decrypt           |     0.2506 |   0.001008 |    50 |
| ntruees1171ep1_keygen            |     0.9831 |   0.003737 |    51 |
| ntruees1171ep1_encrypt           |     0.1281 |  0.0009161 |    50 |
| ntruees1171ep1_decrypt           |     0.2361 |    0.00175 |    50 |
| ntruees1499ep1_keygen            |      1.503 |    0.00197 |    81 |
| ntruees1499ep1_encrypt           |      0.127 |  0.0005481 |    63 |
| ntruees1499ep1_decrypt           |     0.2275 |   0.001979 |    50 |

