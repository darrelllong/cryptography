
### Finite-field public key (1024-bit)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| rsa_keygen_1024                  |      20.04 |      1.738 |    50 |
| rsa_encrypt_1024                 |   0.007577 |  1.751e-05 |    50 |
| rsa_decrypt_1024                 |      0.133 |  0.0004079 |    50 |
| rsa_sign_1024                    |     0.1329 |  0.0004516 |    50 |
| rsa_verify_1024                  |   0.007488 |  2.071e-05 |    50 |
| elgamal_keygen_1024              |      25.73 |      2.573 |   392 |
| elgamal_encrypt_1024             |     0.1297 |  0.0003486 |    50 |
| elgamal_decrypt_1024             |     0.1229 |  0.0005107 |    50 |
| dsa_keygen_1024                  |      28.39 |      2.833 |   278 |
| dsa_sign_1024                    |     0.0672 |  0.0006559 |    50 |
| dsa_verify_1024                  |     0.1237 |  0.0005504 |    50 |
| paillier_keygen_1024             |      16.96 |     0.5013 |    50 |
| paillier_encrypt_1024            |      1.803 |   0.004488 |    59 |
| paillier_decrypt_1024            |      1.392 |   0.003183 |    50 |
| paillier_rerandomize_1024        |      1.426 |   0.002124 |    50 |
| paillier_add_1024                |   0.004664 |  8.219e-06 |    50 |
| cocks_keygen_1024                |      15.71 |     0.6779 |    50 |
| cocks_encrypt_1024               |     0.3733 |   0.001422 |    50 |
| cocks_decrypt_1024               |    0.06046 |  0.0003025 |    50 |
| rabin_keygen_1024                |      21.38 |      1.581 |    50 |
| rabin_encrypt_1024               |  0.0007852 |  5.687e-06 |    50 |
| rabin_decrypt_1024               |     0.1292 |  0.0007481 |    50 |
| schmidt_samoa_keygen_1024        |      6.195 |     0.2078 |    50 |
| schmidt_samoa_encrypt_1024       |     0.3723 |   0.000787 |    50 |
| schmidt_samoa_decrypt_1024       |     0.1349 |  0.0004465 |    50 |

### RSA (2048-bit)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| rsa_keygen_2048                  |      157.4 |      15.72 |   188 |
| rsa_encrypt_2048                 |    0.02464 |  2.771e-05 |    50 |
| rsa_decrypt_2048                 |     0.7951 |   0.001836 |    50 |
| rsa_sign_2048                    |     0.7955 |   0.001322 |    50 |
| rsa_verify_2048                  |    0.02416 |  2.783e-05 |    50 |

### ECDSA / ECDH (P-256)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ecdsa_keygen                     |     0.5519 |   0.001995 |    50 |
| ecdsa_sign                       |     0.5486 |    0.00269 |    50 |
| ecdsa_verify                     |      1.107 |   0.005294 |    52 |
| ecdh_keygen                      |      0.552 |   0.001576 |    50 |
| ecdh_agree                       |     0.5409 |   0.002339 |    50 |
| ecdh_serialize                   |  6.817e-05 |  6.814e-06 |   125 |

### ECIES / EC ElGamal (P-256)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ecies_keygen                     |      0.552 |   0.001943 |    50 |
| ecies_encrypt                    |      1.103 |   0.005096 |    50 |
| ecies_decrypt                    |      0.547 |   0.002915 |    50 |
| ec_elgamal_keygen                |     0.5531 |   0.002603 |    50 |
| ec_elgamal_encrypt               |      1.666 |   0.007264 |    50 |
| ec_elgamal_decrypt               |      1.618 |    0.01066 |    50 |

### Ed25519 / Edwards DH / Edwards ElGamal

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ed25519_keygen                   |    0.02226 |  4.236e-05 |    50 |
| ed25519_sign                     |    0.01851 |  3.823e-05 |    50 |
| ed25519_verify                   |     0.7245 |    0.00294 |    50 |
| edwards_dh_keygen                |     0.6034 |   0.002638 |    50 |
| edwards_dh_agree                 |     0.3085 |   0.002314 |    50 |
| edwards_dh_serialize             |  2.316e-05 |  2.599e-07 |    50 |
| edwards_elgamal_keygen           |     0.6045 |   0.001993 |    50 |
| edwards_elgamal_encrypt          |     0.6608 |   0.001749 |    50 |
| edwards_elgamal_decrypt          |      0.499 |   0.002033 |    50 |

### X25519 / X448 (RFC 7748)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| x25519_keygen                    |    0.02855 |  1.271e-05 |    50 |
| x25519_agree                     |    0.02814 |  0.0001008 |    50 |
| x25519_scalar_mult_base          |    0.02812 |  1.583e-05 |    50 |
| x25519_scalar_mult               |    0.02811 |  1.367e-05 |    50 |
| x448_keygen                      |     0.1491 |   0.000151 |    50 |
| x448_agree                       |     0.1486 |  0.0001387 |    50 |
| x448_scalar_mult_base            |     0.1485 |  0.0001042 |    50 |
| x448_scalar_mult                 |     0.1486 |  0.0001537 |    50 |

### ML-KEM (FIPS 203)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| mlkem512_keygen                  |    0.07233 |   8.23e-05 |    50 |
| mlkem512_encaps                  |    0.01685 |    0.00012 |    50 |
| mlkem512_decaps                  |    0.02191 |  0.0001184 |    50 |
| mlkem768_keygen                  |      0.116 |  0.0002285 |    50 |
| mlkem768_encaps                  |    0.02319 |  0.0001587 |    50 |
| mlkem768_decaps                  |    0.03016 |   0.000261 |    50 |
| mlkem1024_keygen                 |     0.1754 |  0.0002568 |    68 |
| mlkem1024_encaps                 |    0.03103 |  6.921e-05 |    50 |
| mlkem1024_decaps                 |    0.04011 |  0.0003574 |    50 |

### ML-DSA (FIPS 204)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| mldsa44_keygen                   |    0.05209 |  0.0002401 |    50 |
| mldsa44_sign                     |     0.2161 |   0.008928 |    50 |
| mldsa44_verify                   |    0.02271 |  9.667e-05 |    50 |
| mldsa65_keygen                   |    0.09643 |  0.0003078 |    50 |
| mldsa65_sign                     |     0.3383 |    0.01561 |    50 |
| mldsa65_verify                   |    0.03213 |  0.0001727 |    50 |
| mldsa87_keygen                   |     0.1397 |  0.0004534 |    50 |
| mldsa87_sign                     |     0.3405 |     0.0174 |    50 |
| mldsa87_verify                   |    0.04626 |  0.0002301 |    50 |

### NTRU (NIST PQC round 3)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ntruhps509_keygen                |      1.033 |  0.0009784 |    50 |
| ntruhps509_encaps                |     0.0423 |  8.593e-05 |    50 |
| ntruhps509_decaps                |    0.07128 |  0.0002631 |    78 |
| ntruhps677_keygen                |     0.9819 |   0.001285 |    56 |
| ntruhps677_encaps                |    0.05734 |  0.0002105 |    54 |
| ntruhps677_decaps                |    0.07353 |  0.0002953 |    68 |
| ntruhps821_keygen                |      1.697 |   0.002093 |    50 |
| ntruhps821_encaps                |    0.07571 |  0.0003396 |    50 |
| ntruhps821_decaps                |      0.121 |  0.0005352 |    50 |
| ntruhrss701_keygen               |      1.175 |   0.001167 |    50 |
| ntruhrss701_encaps               |    0.03666 |  0.0002513 |    50 |
| ntruhrss701_decaps               |     0.0844 |  0.0003989 |    50 |

### HQC (code-based KEM)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| hqc_1_keygen                     |     0.1686 |  0.0001856 |    50 |
| hqc_1_encaps                     |     0.3271 |  0.0003717 |    50 |
| hqc_1_decaps                     |     0.6789 |  0.0004922 |    50 |
| hqc_3_keygen                     |     0.4941 |  0.0004263 |    50 |
| hqc_3_encaps                     |     0.9625 |   0.001182 |    50 |
| hqc_3_decaps                     |      1.933 |   0.001032 |    50 |
| hqc_5_keygen                     |      1.143 |   0.001393 |    50 |
| hqc_5_encaps                     |       2.26 |   0.001454 |    50 |
| hqc_5_decaps                     |      4.533 |   0.001499 |    50 |

### UOV (NIST additional signatures, round 3)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| uov_ip_classic_keygen            |      2.501 |   0.002995 |    50 |
| uov_ip_classic_sign              |    0.08691 |  0.0002796 |    50 |
| uov_ip_classic_verify            |    0.05894 |  0.0001612 |    50 |
| uov_ip_pkc_verify                |     0.6423 |   0.003949 |    50 |
| uov_ip_pkcskc_keygen             |       1.97 |   0.002646 |    50 |
| uov_ip_pkcskc_sign               |      0.753 |   0.004958 |    50 |
| uov_is_classic_keygen            |      2.868 |   0.007209 |    50 |
| uov_is_classic_sign              |    0.07577 |  0.0009999 |    50 |
| uov_is_classic_verify            |    0.08127 |  4.073e-05 |    50 |
| uov_is_pkc_verify                |     0.8226 |   0.008728 |    50 |
| uov_is_pkcskc_keygen             |      2.244 |   0.004181 |    50 |
| uov_is_pkcskc_sign               |     0.9245 |   0.003382 |    51 |
| uov_iii_classic_keygen           |      13.74 |   0.008802 |    50 |
| uov_iii_classic_sign             |     0.2811 |   0.001336 |    50 |
| uov_iii_classic_verify           |     0.1564 |   0.003722 |    50 |
| uov_iii_pkc_verify               |      2.515 |    0.01712 |    50 |
| uov_iii_pkcskc_keygen            |      10.57 |    0.01284 |    50 |
| uov_iii_pkcskc_sign              |      2.942 |    0.01165 |    50 |
| uov_v_classic_keygen             |      41.29 |    0.04143 |    50 |
| uov_v_classic_sign               |     0.6733 |  0.0005551 |    50 |
| uov_v_classic_verify             |     0.2815 |   0.001816 |    50 |
| uov_v_pkc_verify                 |      5.861 |    0.02523 |    50 |
| uov_v_pkcskc_keygen              |       31.3 |    0.04372 |    50 |
| uov_v_pkcskc_sign                |      7.077 |    0.03664 |    50 |

### NTRUEncrypt (IEEE Std 1363.1-2008)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ntruees401ep1_keygen             |     0.3168 |   0.001367 |    53 |
| ntruees401ep1_encrypt            |    0.05954 |    0.00149 |    50 |
| ntruees401ep1_decrypt            |    0.09775 |  0.0008402 |    78 |
| ntruees443ep1_keygen             |     0.3064 |  0.0005642 |    50 |
| ntruees443ep1_encrypt            |    0.01677 |  7.242e-05 |    50 |
| ntruees443ep1_decrypt            |     0.0241 |  0.0003131 |    50 |
| ntruees449ep1_keygen             |     0.3821 |   0.001072 |    57 |
| ntruees449ep1_encrypt            |     0.0836 |   0.004925 |    50 |
| ntruees449ep1_decrypt            |      0.126 |   0.001663 |    50 |
| ntruees541ep1_keygen             |      0.339 |   0.001213 |    52 |
| ntruees541ep1_encrypt            |    0.03307 |  0.0002639 |    50 |
| ntruees541ep1_decrypt            |    0.05847 |  0.0004981 |    50 |
| ntruees677ep1_keygen             |     0.5343 |   0.002025 |    50 |
| ntruees677ep1_encrypt            |     0.1207 |   0.001404 |    56 |
| ntruees677ep1_decrypt            |     0.2121 |   0.001689 |    50 |
| ntruees1087ep1_keygen            |      0.805 |    0.00124 |    50 |
| ntruees1087ep1_encrypt           |    0.07226 |  0.0004939 |    50 |
| ntruees1087ep1_decrypt           |     0.1285 |  0.0007729 |    50 |
| ntruees1087ep2_keygen            |      0.855 |    0.00199 |    54 |
| ntruees1087ep2_encrypt           |     0.1292 |  0.0004827 |    50 |
| ntruees1087ep2_decrypt           |     0.2363 |  0.0005303 |    50 |
| ntruees1171ep1_keygen            |     0.8843 |    0.00232 |    50 |
| ntruees1171ep1_encrypt           |     0.1298 |  0.0009857 |    50 |
| ntruees1171ep1_decrypt           |     0.2257 |   0.001272 |    50 |
| ntruees1499ep1_keygen            |      1.429 |   0.003225 |    50 |
| ntruees1499ep1_encrypt           |     0.1247 |  0.0009639 |    50 |
| ntruees1499ep1_decrypt           |     0.2373 |   0.001559 |    50 |

