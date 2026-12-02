
### Finite-field public key (1024-bit)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| rsa_keygen_1024                  |      19.98 |      1.668 |    50 |
| rsa_encrypt_1024                 |   0.007595 |  2.115e-05 |    50 |
| rsa_decrypt_1024                 |     0.1349 |  0.0003742 |    50 |
| rsa_sign_1024                    |     0.1354 |   0.000388 |    50 |
| rsa_verify_1024                  |   0.007531 |  2.116e-05 |    50 |
| elgamal_keygen_1024              |      26.84 |      2.683 |   359 |
| elgamal_encrypt_1024             |     0.1321 |  0.0004174 |    50 |
| elgamal_decrypt_1024             |     0.1269 |  0.0005049 |    50 |
| dsa_keygen_1024                  |      27.74 |      2.772 |   261 |
| dsa_sign_1024                    |     0.0692 |   0.001066 |    50 |
| dsa_verify_1024                  |     0.1272 |  0.0004954 |    50 |
| paillier_keygen_1024             |      17.42 |     0.6649 |    50 |
| paillier_encrypt_1024            |      1.861 |   0.002358 |    50 |
| paillier_decrypt_1024            |      1.435 |   0.003508 |    50 |
| paillier_rerandomize_1024        |      1.475 |    0.00343 |    50 |
| paillier_add_1024                |   0.004983 |  9.044e-06 |    50 |
| cocks_keygen_1024                |      16.29 |     0.6985 |    50 |
| cocks_encrypt_1024               |     0.3843 |   0.001005 |    50 |
| cocks_decrypt_1024               |    0.06221 |  0.0002184 |    50 |
| rabin_keygen_1024                |      20.95 |       1.35 |    50 |
| rabin_encrypt_1024               |  0.0008058 |  8.157e-06 |    50 |
| rabin_decrypt_1024               |     0.1326 |  0.0006421 |    50 |
| schmidt_samoa_keygen_1024        |      6.254 |      0.188 |    50 |
| schmidt_samoa_encrypt_1024       |     0.3848 |  0.0009084 |    50 |
| schmidt_samoa_decrypt_1024       |     0.1369 |  0.0004425 |    50 |

### RSA (2048-bit)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| rsa_keygen_2048                  |      155.3 |      15.48 |   147 |
| rsa_encrypt_2048                 |    0.02494 |  3.073e-05 |    50 |
| rsa_decrypt_2048                 |     0.8076 |   0.001372 |    50 |
| rsa_sign_2048                    |     0.8082 |   0.001256 |    50 |
| rsa_verify_2048                  |    0.02448 |    4.7e-05 |    50 |

### ECDSA / ECDH (P-256)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ecdsa_keygen                     |       0.55 |   0.002671 |    50 |
| ecdsa_sign                       |     0.5455 |   0.002504 |    50 |
| ecdsa_verify                     |      1.107 |   0.005321 |    50 |
| ecdh_keygen                      |     0.5502 |   0.002168 |    50 |
| ecdh_agree                       |     0.5409 |    0.00217 |    50 |
| ecdh_serialize                   |  6.732e-05 |  2.049e-06 |    50 |

### ECIES / EC ElGamal (P-256)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ecies_keygen                     |     0.5495 |   0.001494 |    50 |
| ecies_encrypt                    |        1.1 |   0.008033 |    50 |
| ecies_decrypt                    |     0.5441 |   0.003059 |    50 |
| ec_elgamal_keygen                |     0.5498 |   0.001978 |    50 |
| ec_elgamal_encrypt               |      1.659 |    0.00673 |    50 |
| ec_elgamal_decrypt               |      1.611 |   0.007588 |    50 |

### Ed25519 / Edwards DH / Edwards ElGamal

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ed25519_keygen                   |     0.0228 |  5.779e-05 |    50 |
| ed25519_sign                     |    0.01878 |  5.285e-05 |    50 |
| ed25519_verify                   |     0.7139 |   0.003278 |    50 |
| edwards_dh_keygen                |     0.5908 |   0.002523 |    50 |
| edwards_dh_agree                 |     0.3037 |   0.001552 |    50 |
| edwards_dh_serialize             |  2.318e-05 |  2.478e-07 |    50 |
| edwards_elgamal_keygen           |     0.5909 |   0.003168 |    50 |
| edwards_elgamal_encrypt          |     0.6506 |   0.002856 |    50 |
| edwards_elgamal_decrypt          |     0.4937 |   0.001166 |    50 |

### X25519 / X448 (RFC 7748)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| x25519_keygen                    |     0.0282 |   9.18e-06 |    50 |
| x25519_agree                     |    0.02775 |  8.412e-06 |    50 |
| x25519_scalar_mult_base          |    0.02775 |  8.935e-06 |    50 |
| x25519_scalar_mult               |    0.02775 |  8.175e-06 |    59 |
| x448_keygen                      |     0.1479 |  0.0001844 |    50 |
| x448_agree                       |     0.1474 |  0.0001533 |    50 |
| x448_scalar_mult_base            |     0.1473 |  0.0001241 |    50 |
| x448_scalar_mult                 |     0.1473 |  0.0001471 |    50 |

### ML-KEM (FIPS 203)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| mlkem512_keygen                  |    0.07106 |  3.897e-05 |   100 |
| mlkem512_encaps                  |    0.01648 |  3.138e-05 |    50 |
| mlkem512_decaps                  |    0.02149 |  6.932e-05 |   100 |
| mlkem768_keygen                  |      0.114 |  0.0001944 |    50 |
| mlkem768_encaps                  |    0.02275 |  0.0001195 |    50 |
| mlkem768_decaps                  |    0.02958 |  0.0002198 |    50 |
| mlkem1024_keygen                 |     0.1725 |  0.0002461 |    50 |
| mlkem1024_encaps                 |    0.03049 |  0.0001748 |    50 |
| mlkem1024_decaps                 |    0.03931 |  0.0002975 |    50 |

### ML-DSA (FIPS 204)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| mldsa44_keygen                   |    0.04962 |  0.0002034 |    50 |
| mldsa44_sign                     |     0.2139 |   0.007717 |    50 |
| mldsa44_verify                   |    0.02242 |  0.0001338 |    50 |
| mldsa65_keygen                   |    0.09245 |  0.0002083 |    50 |
| mldsa65_sign                     |     0.3438 |    0.01424 |    50 |
| mldsa65_verify                   |    0.03177 |  0.0002718 |    50 |
| mldsa87_keygen                   |     0.1322 |  0.0004023 |    50 |
| mldsa87_sign                     |     0.3566 |    0.01898 |    50 |
| mldsa87_verify                   |    0.04559 |  0.0003045 |    50 |

### NTRU (NIST PQC round 3)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ntruhps509_keygen                |      1.034 |   0.001415 |    50 |
| ntruhps509_encaps                |    0.04224 |  0.0001972 |    62 |
| ntruhps509_decaps                |    0.07077 |  0.0002866 |    50 |
| ntruhps677_keygen                |     0.9807 |   0.001631 |    50 |
| ntruhps677_encaps                |    0.05681 |  0.0002511 |    50 |
| ntruhps677_decaps                |    0.07383 |  0.0004324 |    50 |
| ntruhps821_keygen                |        1.7 |   0.002569 |    92 |
| ntruhps821_encaps                |    0.07558 |  0.0002224 |    50 |
| ntruhps821_decaps                |     0.1206 |  0.0004908 |    61 |
| ntruhrss701_keygen               |       1.18 |    0.00238 |    51 |
| ntruhrss701_encaps               |    0.03673 |  0.0002597 |    50 |
| ntruhrss701_decaps               |    0.08367 |  0.0003943 |    51 |

### HQC (code-based KEM)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| hqc_1_keygen                     |     0.1688 |  0.0002487 |    50 |
| hqc_1_encaps                     |     0.3289 |  0.0003051 |    50 |
| hqc_1_decaps                     |       0.69 |  0.0003342 |    78 |
| hqc_3_keygen                     |     0.4953 |  0.0006147 |    50 |
| hqc_3_encaps                     |     0.9679 |   0.001056 |    50 |
| hqc_3_decaps                     |      1.952 |  0.0009272 |    50 |
| hqc_5_keygen                     |       1.16 |  0.0008005 |    50 |
| hqc_5_encaps                     |      2.253 |   0.001776 |    50 |
| hqc_5_decaps                     |      4.562 |    0.00195 |    50 |

### UOV (NIST additional signatures, round 3)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| uov_ip_classic_keygen            |      2.718 |    0.00351 |    51 |
| uov_ip_classic_sign              |    0.08383 |  0.0002415 |    50 |
| uov_ip_classic_verify            |    0.06286 |  0.0003149 |    50 |
| uov_ip_pkc_verify                |     0.6382 |   0.004051 |    50 |
| uov_ip_pkcskc_keygen             |      2.078 |   0.002929 |    50 |
| uov_ip_pkcskc_sign               |      0.755 |   0.002786 |    50 |
| uov_is_classic_keygen            |      2.886 |   0.003144 |    50 |
| uov_is_classic_sign              |    0.07355 |   0.001067 |    50 |
| uov_is_classic_verify            |    0.08339 |  5.218e-05 |    50 |
| uov_is_pkc_verify                |     0.8214 |   0.006838 |    50 |
| uov_is_pkcskc_keygen             |       2.23 |   0.004589 |    50 |
| uov_is_pkcskc_sign               |     0.9193 |   0.006442 |    50 |
| uov_iii_classic_keygen           |       15.4 |    0.02997 |    50 |
| uov_iii_classic_sign             |     0.2712 |   0.001674 |    50 |
| uov_iii_classic_verify           |     0.1626 |  0.0003464 |    50 |
| uov_iii_pkc_verify               |      2.514 |    0.02001 |    50 |
| uov_iii_pkcskc_keygen            |      11.39 |    0.02361 |    50 |
| uov_iii_pkcskc_sign              |      2.949 |    0.01048 |    50 |
| uov_v_classic_keygen             |      46.75 |    0.08949 |    50 |
| uov_v_classic_sign               |     0.6548 |   0.000586 |    50 |
| uov_v_classic_verify             |     0.2879 |   0.001236 |    50 |
| uov_v_pkc_verify                 |      5.862 |    0.03827 |    50 |
| uov_v_pkcskc_keygen              |      33.92 |    0.06724 |    50 |
| uov_v_pkcskc_sign                |      7.101 |    0.02478 |    50 |

### NTRUEncrypt (IEEE Std 1363.1-2008)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ntruees401ep1_keygen             |     0.3419 |  0.0006975 |   104 |
| ntruees401ep1_encrypt            |    0.05658 |   0.001988 |    50 |
| ntruees401ep1_decrypt            |     0.1093 |   0.000878 |    50 |
| ntruees443ep1_keygen             |     0.3246 |  0.0007612 |    50 |
| ntruees443ep1_encrypt            |    0.01688 |  0.0002374 |    50 |
| ntruees443ep1_decrypt            |    0.02513 |  0.0002856 |    50 |
| ntruees449ep1_keygen             |     0.4108 |   0.001521 |    50 |
| ntruees449ep1_encrypt            |    0.08041 |   0.003814 |    50 |
| ntruees449ep1_decrypt            |     0.1416 |  0.0008879 |    50 |
| ntruees541ep1_keygen             |     0.3616 |   0.001273 |    50 |
| ntruees541ep1_encrypt            |     0.0321 |    0.00048 |    50 |
| ntruees541ep1_decrypt            |    0.06446 |  0.0005228 |    50 |
| ntruees677ep1_keygen             |     0.5739 |   0.002287 |    50 |
| ntruees677ep1_encrypt            |     0.1087 |  0.0005719 |    50 |
| ntruees677ep1_decrypt            |     0.2123 |  0.0007213 |    50 |
| ntruees1087ep1_keygen            |     0.8488 |   0.001647 |    50 |
| ntruees1087ep1_encrypt           |    0.07216 |  0.0004491 |    50 |
| ntruees1087ep1_decrypt           |     0.1565 |  0.0008891 |    50 |
| ntruees1087ep2_keygen            |     0.9052 |   0.002304 |    50 |
| ntruees1087ep2_encrypt           |     0.1291 |   9.03e-05 |    50 |
| ntruees1087ep2_decrypt           |     0.2893 |   0.001085 |    50 |
| ntruees1171ep1_keygen            |      0.934 |   0.003461 |    50 |
| ntruees1171ep1_encrypt           |     0.1262 |   0.001715 |    50 |
| ntruees1171ep1_decrypt           |     0.2455 |   0.001774 |    50 |
| ntruees1499ep1_keygen            |       1.49 |   0.004266 |    50 |
| ntruees1499ep1_encrypt           |     0.1213 |   0.002273 |    50 |
| ntruees1499ep1_decrypt           |     0.2358 |   0.002269 |    57 |

