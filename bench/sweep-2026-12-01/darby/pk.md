
### Finite-field public key (1024-bit)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| rsa_keygen_1024                  |       73.7 |      6.992 |    50 |
| rsa_encrypt_1024                 |     0.0311 |  5.237e-05 |    50 |
| rsa_decrypt_1024                 |     0.5177 |   0.001237 |    50 |
| rsa_sign_1024                    |     0.5171 |   0.001224 |    50 |
| rsa_verify_1024                  |    0.03082 |  4.019e-05 |    50 |
| elgamal_keygen_1024              |      124.7 |      12.46 |   410 |
| elgamal_encrypt_1024             |     0.5699 |  0.0005186 |   110 |
| elgamal_decrypt_1024             |     0.5689 |   0.001582 |    67 |
| dsa_keygen_1024                  |      128.2 |      12.82 |   300 |
| dsa_sign_1024                    |     0.2988 |   0.002259 |    50 |
| dsa_verify_1024                  |     0.5722 |   0.001988 |    50 |
| paillier_keygen_1024             |      65.03 |      1.921 |    50 |
| paillier_encrypt_1024            |      8.201 |    0.01314 |    50 |
| paillier_decrypt_1024            |      6.455 |    0.01317 |    50 |
| paillier_rerandomize_1024        |      6.499 |    0.01117 |    57 |
| paillier_add_1024                |    0.02202 |  1.251e-05 |    58 |
| cocks_keygen_1024                |      59.89 |      2.439 |    56 |
| cocks_encrypt_1024               |      1.716 |   0.003323 |    50 |
| cocks_decrypt_1024               |     0.2418 |  0.0006804 |    50 |
| rabin_keygen_1024                |      81.39 |      5.201 |    50 |
| rabin_encrypt_1024               |   0.003208 |  2.615e-05 |    50 |
| rabin_decrypt_1024               |     0.5078 |   0.001328 |    50 |
| schmidt_samoa_keygen_1024        |       21.9 |     0.7074 |    50 |
| schmidt_samoa_encrypt_1024       |      1.713 |   0.002885 |    50 |
| schmidt_samoa_decrypt_1024       |     0.5616 |   0.001623 |    50 |

### RSA (2048-bit)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| rsa_keygen_2048                  |      655.4 |      65.46 |   190 |
| rsa_encrypt_2048                 |     0.1079 |  7.023e-05 |    50 |
| rsa_decrypt_2048                 |      3.556 |    0.00447 |    50 |
| rsa_sign_2048                    |      3.557 |   0.004107 |    50 |
| rsa_verify_2048                  |     0.1065 |   8.17e-05 |    50 |

### ECDSA / ECDH (P-256)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ecdsa_keygen                     |      1.447 |    0.01649 |    50 |
| ecdsa_sign                       |      1.452 |   0.005532 |    50 |
| ecdsa_verify                     |      2.917 |   0.007993 |    50 |
| ecdh_keygen                      |      1.443 |   0.002309 |    50 |
| ecdh_agree                       |      1.436 |    0.01612 |    50 |
| ecdh_serialize                   |  0.0002329 |  6.721e-06 |    50 |

### ECIES / EC ElGamal (P-256)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ecies_keygen                     |      1.448 |     0.0162 |    50 |
| ecies_encrypt                    |      2.874 |   0.006078 |    50 |
| ecies_decrypt                    |      1.448 |    0.01731 |    50 |
| ec_elgamal_keygen                |      1.451 |    0.01682 |    50 |
| ec_elgamal_encrypt               |      4.353 |   0.009562 |    50 |
| ec_elgamal_decrypt               |      4.247 |    0.04928 |    50 |

### Ed25519 / Edwards DH / Edwards ElGamal

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ed25519_keygen                   |     0.1433 |  4.581e-05 |    50 |
| ed25519_sign                     |      0.113 |  4.235e-05 |    50 |
| ed25519_verify                   |      1.969 |    0.01518 |    57 |
| edwards_dh_keygen                |      1.665 |    0.02723 |    50 |
| edwards_dh_agree                 |     0.8317 |    0.01299 |    50 |
| edwards_dh_serialize             |  7.128e-05 |  1.092e-06 |    50 |
| edwards_elgamal_keygen           |      1.657 |    0.01828 |    50 |
| edwards_elgamal_encrypt          |      1.754 |    0.01582 |    50 |
| edwards_elgamal_decrypt          |      1.381 |    0.01514 |    50 |

### X25519 / X448 (RFC 7748)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| x25519_keygen                    |     0.2744 |  0.0002579 |    62 |
| x25519_agree                     |     0.2733 |  0.0003022 |    50 |
| x25519_scalar_mult_base          |     0.2732 |  0.0003063 |    50 |
| x25519_scalar_mult               |     0.2733 |  0.0003157 |    50 |
| x448_keygen                      |      1.012 |  0.0002155 |    50 |
| x448_agree                       |       1.01 |  0.0001226 |    50 |
| x448_scalar_mult_base            |       1.01 |  0.0001382 |    50 |
| x448_scalar_mult                 |       1.01 |  0.0001119 |    50 |

### ML-KEM (FIPS 203)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| mlkem512_keygen                  |     0.1993 |   0.000187 |    50 |
| mlkem512_encaps                  |     0.0462 |  0.0001925 |    53 |
| mlkem512_decaps                  |    0.06208 |  0.0002298 |    50 |
| mlkem768_keygen                  |     0.3127 |  0.0003684 |    50 |
| mlkem768_encaps                  |    0.06244 |  0.0003454 |    50 |
| mlkem768_decaps                  |    0.08372 |  0.0003998 |    50 |
| mlkem1024_keygen                 |     0.4635 |   0.000454 |    68 |
| mlkem1024_encaps                 |    0.08212 |  0.0004063 |    50 |
| mlkem1024_decaps                 |     0.1087 |   0.000596 |    50 |

### ML-DSA (FIPS 204)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| mldsa44_keygen                   |     0.1366 |  0.0001718 |   100 |
| mldsa44_sign                     |     0.6038 |    0.02247 |    50 |
| mldsa44_verify                   |    0.06731 |  0.0003487 |    50 |
| mldsa65_keygen                   |     0.2379 |  0.0003996 |    70 |
| mldsa65_sign                     |     0.9991 |    0.05376 |    50 |
| mldsa65_verify                   |     0.0937 |   0.000534 |    50 |
| mldsa87_keygen                   |      0.356 |  0.0005955 |    50 |
| mldsa87_sign                     |      1.021 |    0.05284 |    50 |
| mldsa87_verify                   |     0.1325 |  0.0007314 |    50 |

### NTRU (NIST PQC round 3)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ntruhps509_keygen                |      3.784 |   0.002828 |    50 |
| ntruhps509_encaps                |     0.1444 |  0.0002892 |    50 |
| ntruhps509_decaps                |     0.2579 |  0.0003199 |    50 |
| ntruhps677_keygen                |      3.462 |  0.0008579 |    50 |
| ntruhps677_encaps                |     0.1919 |  0.0002961 |   100 |
| ntruhps677_decaps                |     0.2589 |  0.0003283 |    50 |
| ntruhps821_keygen                |      6.185 |   0.003736 |    50 |
| ntruhps821_encaps                |     0.2587 |  0.0003679 |   100 |
| ntruhps821_decaps                |     0.4395 |  0.0005963 |    50 |
| ntruhrss701_keygen               |      4.172 |   0.001935 |    77 |
| ntruhrss701_encaps               |      0.124 |  0.0003979 |    50 |
| ntruhrss701_decaps               |     0.2967 |  0.0002576 |    50 |

### HQC (code-based KEM)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| hqc_1_keygen                     |     0.4464 |  0.0006332 |    50 |
| hqc_1_encaps                     |      0.906 |  0.0002548 |    50 |
| hqc_1_decaps                     |      1.858 |  0.0005616 |    50 |
| hqc_3_keygen                     |      1.329 |  0.0005564 |    50 |
| hqc_3_encaps                     |      2.669 |   0.001468 |    50 |
| hqc_3_decaps                     |      5.262 |   0.006037 |    50 |
| hqc_5_keygen                     |      3.096 |   0.004558 |   100 |
| hqc_5_encaps                     |      6.201 |   0.001855 |    50 |
| hqc_5_decaps                     |      12.26 |   0.003935 |    50 |

### UOV (NIST additional signatures, round 3)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| uov_ip_classic_keygen            |      8.906 |   0.004678 |    50 |
| uov_ip_classic_sign              |     0.3997 |   0.001038 |    50 |
| uov_ip_classic_verify            |     0.2063 |    0.00358 |    50 |
| uov_ip_pkc_verify                |      1.743 |   0.006861 |    50 |
| uov_ip_pkcskc_keygen             |      6.651 |   0.003341 |    50 |
| uov_ip_pkcskc_sign               |      2.304 |    0.00391 |    50 |
| uov_is_classic_keygen            |      10.55 |   0.008629 |    50 |
| uov_is_classic_sign              |     0.3291 |   0.004296 |    50 |
| uov_is_classic_verify            |      0.201 |  0.0002808 |    86 |
| uov_is_pkc_verify                |       2.05 |    0.01739 |    50 |
| uov_is_pkcskc_keygen             |      7.993 |   0.005009 |    50 |
| uov_is_pkcskc_sign               |      2.593 |   0.007173 |    50 |
| uov_iii_classic_keygen           |      49.71 |     0.1677 |    50 |
| uov_iii_classic_sign             |      1.456 |   0.006179 |    50 |
| uov_iii_classic_verify           |     0.5328 |   0.005001 |    50 |
| uov_iii_pkc_verify               |        6.7 |    0.02032 |    50 |
| uov_iii_pkcskc_keygen            |      36.12 |     0.0557 |    50 |
| uov_iii_pkcskc_sign              |          9 |    0.01419 |    81 |
| uov_v_classic_keygen             |      151.7 |     0.7535 |    50 |
| uov_v_classic_sign               |      3.357 |    0.03656 |    50 |
| uov_v_classic_verify             |     0.9522 |   0.007227 |    86 |
| uov_v_pkc_verify                 |      15.68 |    0.06484 |    51 |
| uov_v_pkcskc_keygen              |      109.4 |     0.1443 |   142 |
| uov_v_pkcskc_sign                |      21.42 |    0.04408 |    50 |

### NTRUEncrypt (IEEE Std 1363.1-2008)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ntruees401ep1_keygen             |     0.8553 |    0.00148 |    85 |
| ntruees401ep1_encrypt            |     0.2026 |   0.005103 |    50 |
| ntruees401ep1_decrypt            |     0.3051 |  0.0009842 |    50 |
| ntruees443ep1_keygen             |     0.8871 |   0.001064 |    50 |
| ntruees443ep1_encrypt            |    0.04947 |  0.0005771 |    50 |
| ntruees443ep1_decrypt            |    0.08606 |  0.0006284 |    50 |
| ntruees449ep1_keygen             |      1.065 |   0.002393 |    50 |
| ntruees449ep1_encrypt            |     0.3018 |    0.01893 |    50 |
| ntruees449ep1_decrypt            |      0.468 |   0.001741 |    50 |
| ntruees541ep1_keygen             |     0.7787 |   0.001977 |    50 |
| ntruees541ep1_encrypt            |     0.1178 |  0.0009588 |    50 |
| ntruees541ep1_decrypt            |     0.1979 |   0.001165 |    50 |
| ntruees677ep1_keygen             |      1.457 |   0.002896 |    50 |
| ntruees677ep1_encrypt            |     0.4087 |   0.006201 |    50 |
| ntruees677ep1_decrypt            |     0.7216 |   0.001731 |    50 |
| ntruees1087ep1_keygen            |      1.827 |      0.003 |    50 |
| ntruees1087ep1_encrypt           |     0.2616 |  0.0007035 |   110 |
| ntruees1087ep1_decrypt           |     0.4642 |   0.001582 |    50 |
| ntruees1087ep2_keygen            |      1.921 |   0.003641 |    50 |
| ntruees1087ep2_encrypt           |     0.4747 |   0.001112 |   100 |
| ntruees1087ep2_decrypt           |     0.8578 |   0.002188 |    50 |
| ntruees1171ep1_keygen            |      2.292 |   0.005379 |    50 |
| ntruees1171ep1_encrypt           |     0.4105 |   0.002295 |    50 |
| ntruees1171ep1_decrypt           |     0.8545 |    0.00253 |    50 |
| ntruees1499ep1_keygen            |      4.297 |   0.004118 |    50 |
| ntruees1499ep1_encrypt           |     0.4294 |   0.001258 |    50 |
| ntruees1499ep1_decrypt           |     0.8046 |    0.00198 |    50 |

