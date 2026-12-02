
### Finite-field public key (1024-bit)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| rsa_keygen_1024                  |      20.05 |      1.361 |    50 |
| rsa_encrypt_1024                 |    0.00759 |  1.619e-05 |    66 |
| rsa_decrypt_1024                 |     0.1351 |   0.000298 |    64 |
| rsa_sign_1024                    |     0.1354 |   0.000509 |    50 |
| rsa_verify_1024                  |    0.00751 |  1.682e-05 |    50 |
| elgamal_keygen_1024              |      29.12 |       2.91 |   405 |
| elgamal_encrypt_1024             |      0.132 |  0.0004124 |    50 |
| elgamal_decrypt_1024             |     0.1267 |  0.0003719 |    61 |
| dsa_keygen_1024                  |      27.52 |      2.746 |   288 |
| dsa_sign_1024                    |    0.06956 |   0.001332 |    50 |
| dsa_verify_1024                  |     0.1272 |   0.000419 |    57 |
| paillier_keygen_1024             |      17.12 |     0.5798 |    50 |
| paillier_encrypt_1024            |      1.865 |    0.01291 |    50 |
| paillier_decrypt_1024            |      1.434 |   0.003105 |    50 |
| paillier_rerandomize_1024        |      1.474 |   0.002751 |    50 |
| paillier_add_1024                |   0.004983 |  8.586e-06 |    50 |
| cocks_keygen_1024                |      16.15 |     0.6297 |    50 |
| cocks_encrypt_1024               |     0.3841 |   0.000903 |    50 |
| cocks_decrypt_1024               |    0.06238 |  0.0002679 |    50 |
| rabin_keygen_1024                |      21.58 |      1.647 |    50 |
| rabin_encrypt_1024               |  0.0008053 |  7.445e-06 |    50 |
| rabin_decrypt_1024               |     0.1326 |  0.0005462 |    50 |
| schmidt_samoa_keygen_1024        |      6.314 |     0.1398 |    94 |
| schmidt_samoa_encrypt_1024       |     0.3845 |  0.0009594 |    50 |
| schmidt_samoa_decrypt_1024       |     0.1371 |  0.0004044 |    50 |

### RSA (2048-bit)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| rsa_keygen_2048                  |      151.7 |      15.16 |   179 |
| rsa_encrypt_2048                 |    0.02494 |  3.087e-05 |    50 |
| rsa_decrypt_2048                 |     0.8084 |   0.001258 |    50 |
| rsa_sign_2048                    |     0.8092 |   0.001208 |    50 |
| rsa_verify_2048                  |    0.02448 |  4.099e-05 |    50 |

### ECDSA / ECDH (P-256)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ecdsa_keygen                     |     0.5511 |   0.002807 |    50 |
| ecdsa_sign                       |     0.5486 |   0.003279 |    70 |
| ecdsa_verify                     |      1.112 |   0.006065 |    50 |
| ecdh_keygen                      |     0.5535 |   0.003395 |    50 |
| ecdh_agree                       |     0.5429 |   0.002728 |    50 |
| ecdh_serialize                   |  6.706e-05 |  1.107e-06 |    50 |

### ECIES / EC ElGamal (P-256)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ecies_keygen                     |      0.552 |    0.00198 |    50 |
| ecies_encrypt                    |      1.098 |   0.003526 |    50 |
| ecies_decrypt                    |     0.5469 |    0.00412 |    50 |
| ec_elgamal_keygen                |     0.5512 |   0.002409 |    50 |
| ec_elgamal_encrypt               |       1.66 |     0.0073 |    50 |
| ec_elgamal_decrypt               |      1.618 |      0.008 |    50 |

### Ed25519 / Edwards DH / Edwards ElGamal

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ed25519_keygen                   |    0.02286 |   5.39e-05 |    50 |
| ed25519_sign                     |    0.01887 |  5.624e-05 |    50 |
| ed25519_verify                   |     0.7134 |   0.003307 |    50 |
| edwards_dh_keygen                |     0.5908 |   0.002101 |    50 |
| edwards_dh_agree                 |     0.3019 |   0.001225 |    50 |
| edwards_dh_serialize             |  2.326e-05 |   3.15e-07 |    50 |
| edwards_elgamal_keygen           |     0.5912 |   0.001894 |    50 |
| edwards_elgamal_encrypt          |     0.6461 |   0.002923 |    50 |
| edwards_elgamal_decrypt          |     0.4953 |    0.00256 |    50 |

### X25519 / X448 (RFC 7748)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| x25519_keygen                    |    0.02823 |  1.178e-05 |    50 |
| x25519_agree                     |    0.02776 |  9.206e-06 |    50 |
| x25519_scalar_mult_base          |    0.02777 |   1.19e-05 |    50 |
| x25519_scalar_mult               |    0.02775 |  8.274e-06 |    50 |
| x448_keygen                      |     0.1481 |  0.0001517 |    50 |
| x448_agree                       |     0.1475 |  0.0001771 |    50 |
| x448_scalar_mult_base            |     0.1475 |  0.0001812 |    50 |
| x448_scalar_mult                 |     0.1475 |  0.0001369 |    50 |

### ML-KEM (FIPS 203)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| mlkem512_keygen                  |    0.07113 |  3.293e-05 |   150 |
| mlkem512_encaps                  |    0.01659 |  0.0001236 |    50 |
| mlkem512_decaps                  |     0.0215 |  2.957e-05 |   250 |
| mlkem768_keygen                  |     0.1142 |  0.0001794 |    50 |
| mlkem768_encaps                  |    0.02282 |  0.0001874 |    50 |
| mlkem768_decaps                  |    0.02964 |  0.0002572 |    50 |
| mlkem1024_keygen                 |     0.1727 |  0.0003128 |    50 |
| mlkem1024_encaps                 |    0.03048 |  0.0001165 |    50 |
| mlkem1024_decaps                 |    0.03931 |  0.0002931 |    50 |

### ML-DSA (FIPS 204)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| mldsa44_keygen                   |    0.04968 |  0.0002499 |    50 |
| mldsa44_sign                     |     0.2096 |   0.007957 |    50 |
| mldsa44_verify                   |    0.02245 |  0.0001704 |    50 |
| mldsa65_keygen                   |    0.09258 |  0.0001772 |   100 |
| mldsa65_sign                     |     0.3386 |    0.01751 |    50 |
| mldsa65_verify                   |    0.03165 |  0.0001141 |    52 |
| mldsa87_keygen                   |     0.1323 |  0.0002374 |   108 |
| mldsa87_sign                     |      0.344 |    0.02093 |    50 |
| mldsa87_verify                   |    0.04557 |  0.0002741 |    50 |

### NTRU (NIST PQC round 3)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ntruhps509_keygen                |      1.034 |   0.001263 |    50 |
| ntruhps509_encaps                |    0.04227 |  0.0001606 |    50 |
| ntruhps509_decaps                |    0.07081 |  0.0002781 |    50 |
| ntruhps677_keygen                |     0.9823 |   0.001631 |    78 |
| ntruhps677_encaps                |    0.05681 |  0.0001939 |    50 |
| ntruhps677_decaps                |    0.07389 |  0.0004222 |    52 |
| ntruhps821_keygen                |      1.703 |   0.004441 |    50 |
| ntruhps821_encaps                |     0.0757 |  0.0002217 |    66 |
| ntruhps821_decaps                |     0.1208 |  0.0005116 |    50 |
| ntruhrss701_keygen               |      1.181 |   0.002314 |    50 |
| ntruhrss701_encaps               |    0.03674 |  0.0001759 |    50 |
| ntruhrss701_decaps               |     0.0837 |  0.0003986 |    50 |

### HQC (code-based KEM)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| hqc_1_keygen                     |     0.1686 |  0.0002717 |    50 |
| hqc_1_encaps                     |     0.3288 |  0.0003035 |    50 |
| hqc_1_decaps                     |     0.6806 |  0.0003915 |    50 |
| hqc_3_keygen                     |      0.495 |  0.0003624 |    50 |
| hqc_3_encaps                     |     0.9715 |    0.01001 |    50 |
| hqc_3_decaps                     |       1.94 |   0.001004 |    62 |
| hqc_5_keygen                     |       1.16 |  0.0008523 |    50 |
| hqc_5_encaps                     |      2.254 |    0.00157 |    85 |
| hqc_5_decaps                     |      4.543 |   0.001662 |    50 |

### UOV (NIST additional signatures, round 3)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| uov_ip_classic_keygen            |      2.724 |     0.0025 |    50 |
| uov_ip_classic_sign              |    0.08385 |  0.0002538 |    50 |
| uov_ip_classic_verify            |    0.06304 |    0.00042 |    50 |
| uov_ip_pkc_verify                |       0.64 |    0.00331 |    50 |
| uov_ip_pkcskc_keygen             |      2.083 |   0.002934 |    50 |
| uov_ip_pkcskc_sign               |     0.7574 |   0.002995 |    50 |
| uov_is_classic_keygen            |      2.898 |   0.003655 |    50 |
| uov_is_classic_sign              |    0.07323 |  0.0008846 |    50 |
| uov_is_classic_verify            |    0.08356 |  4.169e-05 |    50 |
| uov_is_pkc_verify                |     0.8233 |   0.008611 |    50 |
| uov_is_pkcskc_keygen             |      2.238 |   0.003345 |    50 |
| uov_is_pkcskc_sign               |      0.922 |   0.003287 |    50 |
| uov_iii_classic_keygen           |      15.43 |    0.03313 |    50 |
| uov_iii_classic_sign             |     0.2709 |   0.001321 |    50 |
| uov_iii_classic_verify           |     0.1636 |  0.0009075 |    50 |
| uov_iii_pkc_verify               |      2.513 |    0.01429 |    50 |
| uov_iii_pkcskc_keygen            |      11.41 |    0.02142 |    50 |
| uov_iii_pkcskc_sign              |      2.964 |    0.00984 |    50 |
| uov_v_classic_keygen             |      46.91 |    0.06235 |    77 |
| uov_v_classic_sign               |     0.6563 |  0.0005672 |    52 |
| uov_v_classic_verify             |     0.2887 |   0.000728 |    50 |
| uov_v_pkc_verify                 |      5.871 |     0.0269 |    50 |
| uov_v_pkcskc_keygen              |      34.06 |    0.07623 |    69 |
| uov_v_pkcskc_sign                |      7.143 |    0.04019 |    55 |

### NTRUEncrypt (IEEE Std 1363.1-2008)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ntruees401ep1_keygen             |     0.3399 |   0.001277 |    61 |
| ntruees401ep1_encrypt            |    0.05535 |   0.001496 |    50 |
| ntruees401ep1_decrypt            |     0.1093 |  0.0006612 |    50 |
| ntruees443ep1_keygen             |     0.3233 |  0.0005445 |    73 |
| ntruees443ep1_encrypt            |    0.01683 |  0.0002152 |    54 |
| ntruees443ep1_decrypt            |    0.02517 |   0.000325 |    50 |
| ntruees449ep1_keygen             |      0.408 |   0.001073 |    50 |
| ntruees449ep1_encrypt            |    0.08031 |   0.004301 |    50 |
| ntruees449ep1_decrypt            |      0.142 |  0.0006503 |    61 |
| ntruees541ep1_keygen             |     0.3599 |   0.001096 |    55 |
| ntruees541ep1_encrypt            |      0.032 |  0.0003601 |    61 |
| ntruees541ep1_decrypt            |    0.06449 |  0.0005851 |    50 |
| ntruees677ep1_keygen             |     0.5699 |     0.0013 |    65 |
| ntruees677ep1_encrypt            |     0.1086 |  0.0005811 |    50 |
| ntruees677ep1_decrypt            |     0.2126 |    0.00098 |    50 |
| ntruees1087ep1_keygen            |     0.8455 |   0.001455 |    50 |
| ntruees1087ep1_encrypt           |    0.07224 |   0.000412 |    50 |
| ntruees1087ep1_decrypt           |     0.1553 |   0.000609 |    50 |
| ntruees1087ep2_keygen            |     0.9012 |   0.001944 |    50 |
| ntruees1087ep2_encrypt           |     0.1301 |  0.0005359 |   100 |
| ntruees1087ep2_decrypt           |     0.2893 |   0.001573 |    50 |
| ntruees1171ep1_keygen            |     0.9305 |   0.002532 |    65 |
| ntruees1171ep1_encrypt           |     0.1276 |   0.002304 |    50 |
| ntruees1171ep1_decrypt           |     0.2456 |   0.001379 |    50 |
| ntruees1499ep1_keygen            |      1.487 |   0.003941 |    50 |
| ntruees1499ep1_encrypt           |     0.1212 |    0.00213 |    50 |
| ntruees1499ep1_decrypt           |     0.2348 |   0.001562 |    50 |

