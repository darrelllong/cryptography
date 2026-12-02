
### Finite-field public key (1024-bit)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| rsa_keygen_1024                  |       20.2 |      1.998 |    53 |
| rsa_encrypt_1024                 |   0.007704 |  1.939e-05 |    50 |
| rsa_decrypt_1024                 |      0.138 |  0.0004274 |    50 |
| rsa_sign_1024                    |      0.138 |  0.0003984 |    50 |
| rsa_verify_1024                  |   0.007696 |  2.119e-05 |    50 |
| elgamal_keygen_1024              |       27.8 |      2.776 |   426 |
| elgamal_encrypt_1024             |     0.1304 |   0.000431 |    50 |
| elgamal_decrypt_1024             |     0.1288 |  0.0005437 |    50 |
| dsa_keygen_1024                  |      28.22 |      2.819 |   299 |
| dsa_sign_1024                    |    0.07106 |    0.00163 |    50 |
| dsa_verify_1024                  |     0.1298 |  0.0004873 |    50 |
| paillier_keygen_1024             |      17.08 |     0.6723 |    50 |
| paillier_encrypt_1024            |      1.825 |   0.003306 |    50 |
| paillier_decrypt_1024            |      1.424 |   0.003148 |    50 |
| paillier_rerandomize_1024        |      1.444 |   0.002215 |    64 |
| paillier_add_1024                |    0.00467 |  5.974e-06 |    91 |
| cocks_keygen_1024                |      15.95 |     0.7279 |    50 |
| cocks_encrypt_1024               |     0.3912 |  0.0009603 |    50 |
| cocks_decrypt_1024               |    0.06456 |  0.0002874 |    50 |
| rabin_keygen_1024                |      20.66 |       1.13 |    50 |
| rabin_encrypt_1024               |   0.001878 |  9.842e-06 |    50 |
| rabin_decrypt_1024               |     0.1351 |  0.0005858 |    50 |
| schmidt_samoa_keygen_1024        |      6.191 |     0.1948 |    50 |
| schmidt_samoa_encrypt_1024       |      0.392 |  0.0009598 |    50 |
| schmidt_samoa_decrypt_1024       |     0.1371 |    0.00044 |    50 |

### RSA (2048-bit)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| rsa_keygen_2048                  |      153.6 |      15.31 |   205 |
| rsa_encrypt_2048                 |    0.02493 |  3.169e-05 |    50 |
| rsa_decrypt_2048                 |     0.8096 |   0.001381 |    50 |
| rsa_sign_2048                    |     0.8099 |   0.001105 |    50 |
| rsa_verify_2048                  |     0.0246 |  3.067e-05 |    76 |

### ECDSA / ECDH (P-256)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ecdsa_keygen                     |     0.5592 |   0.002977 |    50 |
| ecdsa_sign                       |     0.5559 |   0.002086 |    78 |
| ecdsa_verify                     |      1.118 |   0.004295 |    50 |
| ecdh_keygen                      |     0.5576 |   0.001505 |    50 |
| ecdh_agree                       |     0.5496 |   0.002992 |    50 |
| ecdh_serialize                   |   6.75e-05 |  1.798e-06 |    50 |

### ECIES / EC ElGamal (P-256)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ecies_keygen                     |      0.559 |   0.003129 |    50 |
| ecies_encrypt                    |      1.113 |   0.004453 |    50 |
| ecies_decrypt                    |     0.5529 |    0.00266 |    50 |
| ec_elgamal_keygen                |     0.5582 |   0.002556 |    50 |
| ec_elgamal_encrypt               |      1.678 |   0.007489 |    50 |
| ec_elgamal_decrypt               |      1.631 |   0.006526 |    50 |

### Ed25519 / Edwards DH / Edwards ElGamal

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ed25519_keygen                   |    0.02278 |  4.633e-05 |    50 |
| ed25519_sign                     |    0.01878 |  3.513e-05 |    50 |
| ed25519_verify                   |     0.7387 |   0.002426 |    50 |
| edwards_dh_keygen                |     0.6109 |      0.002 |    53 |
| edwards_dh_agree                 |     0.3091 |   0.001497 |    91 |
| edwards_dh_serialize             |  2.382e-05 |  2.075e-07 |    50 |
| edwards_elgamal_keygen           |     0.6105 |   0.002182 |    50 |
| edwards_elgamal_encrypt          |      0.662 |   0.001997 |    50 |
| edwards_elgamal_decrypt          |     0.5073 |   0.001737 |    75 |

### X25519 / X448 (RFC 7748)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| x25519_keygen                    |     0.0361 |  6.929e-06 |    84 |
| x25519_agree                     |    0.03562 |  6.597e-06 |    85 |
| x25519_scalar_mult_base          |    0.03562 |   1.14e-05 |    50 |
| x25519_scalar_mult               |    0.03562 |  9.245e-06 |    50 |
| x448_keygen                      |     0.1494 |  0.0002825 |    50 |
| x448_agree                       |     0.1489 |  0.0002459 |    50 |
| x448_scalar_mult_base            |     0.1489 |  0.0002493 |    50 |
| x448_scalar_mult                 |     0.1489 |  0.0002578 |    50 |

### ML-KEM (FIPS 203)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| mlkem512_keygen                  |    0.07124 |  8.452e-05 |    50 |
| mlkem512_encaps                  |     0.0165 |  6.145e-05 |    50 |
| mlkem512_decaps                  |    0.02174 |  9.873e-05 |    82 |
| mlkem768_keygen                  |     0.1142 |  0.0001455 |    61 |
| mlkem768_encaps                  |     0.0228 |  0.0001327 |    50 |
| mlkem768_decaps                  |    0.02966 |  3.899e-05 |    50 |
| mlkem1024_keygen                 |     0.1727 |  0.0003604 |    50 |
| mlkem1024_encaps                 |    0.03056 |  0.0001879 |    50 |
| mlkem1024_decaps                 |    0.03954 |  0.0002363 |    50 |

### ML-DSA (FIPS 204)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| mldsa44_keygen                   |    0.05117 |  0.0002618 |    50 |
| mldsa44_sign                     |     0.2131 |   0.007798 |    50 |
| mldsa44_verify                   |    0.02235 |   5.57e-05 |    50 |
| mldsa65_keygen                   |    0.09483 |  0.0002198 |   100 |
| mldsa65_sign                     |     0.3308 |    0.01388 |    50 |
| mldsa65_verify                   |    0.03177 |  0.0002265 |    50 |
| mldsa87_keygen                   |     0.1363 |  0.0007643 |    50 |
| mldsa87_sign                     |     0.3416 |    0.01793 |    54 |
| mldsa87_verify                   |    0.04574 |  0.0002452 |    50 |

### NTRU (NIST PQC round 3)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ntruhps509_keygen                |     0.9501 |   0.002823 |    50 |
| ntruhps509_encaps                |    0.04065 |  0.0001722 |    50 |
| ntruhps509_decaps                |    0.06519 |  0.0002055 |   100 |
| ntruhps677_keygen                |     0.9081 |   0.005524 |    50 |
| ntruhps677_encaps                |    0.05589 |  0.0002173 |    50 |
| ntruhps677_decaps                |    0.06721 |  0.0004989 |    50 |
| ntruhps821_keygen                |      1.698 |   0.002869 |    69 |
| ntruhps821_encaps                |    0.07678 |  0.0002663 |    50 |
| ntruhps821_decaps                |     0.1198 |  0.0004215 |    50 |
| ntruhrss701_keygen               |      1.076 |    0.00573 |    50 |
| ntruhrss701_encaps               |    0.03474 |  0.0002452 |    50 |
| ntruhrss701_decaps               |    0.07725 |  0.0009575 |    50 |

### HQC (code-based KEM)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| hqc_1_keygen                     |     0.1683 |  0.0001846 |    50 |
| hqc_1_encaps                     |     0.3268 |  0.0006373 |    50 |
| hqc_1_decaps                     |     0.6797 |  0.0006503 |    50 |
| hqc_3_keygen                     |     0.4944 |  0.0007326 |    50 |
| hqc_3_encaps                     |     0.9645 |   0.001037 |    50 |
| hqc_3_decaps                     |      1.933 |   0.001264 |    50 |
| hqc_5_keygen                     |      1.159 |  0.0005643 |    72 |
| hqc_5_encaps                     |      2.279 |   0.001413 |    50 |
| hqc_5_decaps                     |      4.567 |   0.001788 |    50 |

### UOV (NIST additional signatures, round 3)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| uov_ip_classic_keygen            |      2.467 |   0.001975 |    50 |
| uov_ip_classic_sign              |    0.08383 |  0.0002453 |    50 |
| uov_ip_classic_verify            |    0.06288 |  0.0001144 |    50 |
| uov_ip_pkc_verify                |     0.7736 |   0.003437 |    50 |
| uov_ip_pkcskc_keygen             |      1.933 |   0.001921 |    50 |
| uov_ip_pkcskc_sign               |     0.8893 |   0.001715 |    77 |
| uov_is_classic_keygen            |       3.02 |   0.002946 |    50 |
| uov_is_classic_sign              |    0.07328 |  0.0008939 |    50 |
| uov_is_classic_verify            |    0.08373 |  3.694e-05 |    50 |
| uov_is_pkc_verify                |     0.9862 |    0.01031 |    50 |
| uov_is_pkcskc_keygen             |      2.404 |   0.003519 |    50 |
| uov_is_pkcskc_sign               |      1.087 |   0.004071 |    50 |
| uov_iii_classic_keygen           |      13.22 |    0.00999 |    50 |
| uov_iii_classic_sign             |       0.27 |  0.0009569 |    50 |
| uov_iii_classic_verify           |     0.1631 |  0.0009189 |    50 |
| uov_iii_pkc_verify               |       3.07 |    0.01228 |    50 |
| uov_iii_pkcskc_keygen            |      10.04 |    0.01121 |    50 |
| uov_iii_pkcskc_sign              |      3.521 |    0.01173 |    50 |
| uov_v_classic_keygen             |       39.1 |     0.0439 |    50 |
| uov_v_classic_sign               |     0.6565 |   0.004237 |    50 |
| uov_v_classic_verify             |     0.2888 |   0.001392 |    50 |
| uov_v_pkc_verify                 |      7.185 |    0.03501 |    50 |
| uov_v_pkcskc_keygen              |      29.05 |    0.02826 |    54 |
| uov_v_pkcskc_sign                |      8.473 |    0.02762 |    50 |

### NTRUEncrypt (IEEE Std 1363.1-2008)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ntruees401ep1_keygen             |     0.3388 |   0.001339 |    50 |
| ntruees401ep1_encrypt            |    0.05613 |   0.001719 |    55 |
| ntruees401ep1_decrypt            |     0.1051 |   0.000708 |    50 |
| ntruees443ep1_keygen             |     0.3172 |  0.0006182 |    58 |
| ntruees443ep1_encrypt            |    0.01689 |  0.0002358 |    50 |
| ntruees443ep1_decrypt            |     0.0254 |  0.0003749 |    50 |
| ntruees449ep1_keygen             |     0.4029 |   0.001392 |    50 |
| ntruees449ep1_encrypt            |    0.07865 |   0.004155 |    50 |
| ntruees449ep1_decrypt            |     0.1284 |   0.000776 |    50 |
| ntruees541ep1_keygen             |     0.3595 |  0.0006669 |   100 |
| ntruees541ep1_encrypt            |    0.03181 |  6.116e-05 |    50 |
| ntruees541ep1_decrypt            |     0.0581 |  0.0004484 |    50 |
| ntruees677ep1_keygen             |     0.5525 |   0.001942 |    50 |
| ntruees677ep1_encrypt            |     0.1093 |  0.0009132 |    50 |
| ntruees677ep1_decrypt            |     0.2277 |   0.001461 |    50 |
| ntruees1087ep1_keygen            |      0.844 |   0.001157 |    75 |
| ntruees1087ep1_encrypt           |    0.07223 |  0.0005026 |    50 |
| ntruees1087ep1_decrypt           |     0.1396 |  0.0008542 |    50 |
| ntruees1087ep2_keygen            |     0.8983 |   0.002138 |    50 |
| ntruees1087ep2_encrypt           |     0.1293 |  5.923e-05 |   100 |
| ntruees1087ep2_decrypt           |     0.2579 |   0.001144 |    50 |
| ntruees1171ep1_keygen            |       0.93 |  0.0008645 |   212 |
| ntruees1171ep1_encrypt           |     0.1281 |   0.002353 |    50 |
| ntruees1171ep1_decrypt           |     0.2481 |   0.002158 |    50 |
| ntruees1499ep1_keygen            |      1.385 |   0.005802 |    61 |
| ntruees1499ep1_encrypt           |     0.1209 |   0.001397 |    50 |
| ntruees1499ep1_decrypt           |     0.2528 |   0.001132 |    50 |

