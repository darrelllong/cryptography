
### Finite-field public key (1024-bit)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| rsa_keygen_1024                  |      19.93 |      1.346 |    50 |
| rsa_encrypt_1024                 |   0.007617 |   1.99e-05 |    50 |
| rsa_decrypt_1024                 |     0.1374 |  0.0003324 |    50 |
| rsa_sign_1024                    |     0.1378 |  0.0002152 |   100 |
| rsa_verify_1024                  |   0.007543 |  2.466e-05 |    50 |
| elgamal_keygen_1024              |      26.89 |      2.687 |   391 |
| elgamal_encrypt_1024             |     0.1304 |  0.0002532 |    50 |
| elgamal_decrypt_1024             |     0.1283 |  0.0005596 |    50 |
| dsa_keygen_1024                  |      27.46 |      2.744 |   324 |
| dsa_sign_1024                    |    0.07029 |   0.001451 |    50 |
| dsa_verify_1024                  |     0.1293 |  0.0004832 |    72 |
| paillier_keygen_1024             |      17.59 |     0.7239 |    50 |
| paillier_encrypt_1024            |      1.823 |   0.002634 |    50 |
| paillier_decrypt_1024            |      1.424 |    0.00346 |    50 |
| paillier_rerandomize_1024        |      1.444 |   0.002543 |    59 |
| paillier_add_1024                |   0.004668 |  6.315e-06 |    50 |
| cocks_keygen_1024                |      15.64 |     0.5015 |    70 |
| cocks_encrypt_1024               |     0.3911 |  0.0008945 |    50 |
| cocks_decrypt_1024               |     0.0644 |  0.0002484 |    50 |
| rabin_keygen_1024                |      20.78 |      1.371 |    50 |
| rabin_encrypt_1024               |  0.0008176 |  1.028e-05 |    50 |
| rabin_decrypt_1024               |     0.1348 |   0.000683 |    50 |
| schmidt_samoa_keygen_1024        |      6.219 |     0.2086 |    50 |
| schmidt_samoa_encrypt_1024       |     0.3921 |  0.0008595 |    50 |
| schmidt_samoa_decrypt_1024       |      0.137 |  0.0005325 |    50 |

### RSA (2048-bit)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| rsa_keygen_2048                  |      148.8 |      14.85 |   113 |
| rsa_encrypt_2048                 |    0.02478 |    3.6e-05 |    50 |
| rsa_decrypt_2048                 |     0.8096 |   0.001019 |    54 |
| rsa_sign_2048                    |     0.8101 |  0.0009785 |    50 |
| rsa_verify_2048                  |     0.0243 |  2.727e-05 |    50 |

### ECDSA / ECDH (P-256)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ecdsa_keygen                     |     0.5508 |    0.00219 |    50 |
| ecdsa_sign                       |     0.5505 |     0.0024 |    50 |
| ecdsa_verify                     |      1.111 |   0.004792 |    50 |
| ecdh_keygen                      |      0.553 |   0.002265 |    50 |
| ecdh_agree                       |      0.544 |   0.003983 |    50 |
| ecdh_serialize                   |  6.614e-05 |  1.589e-06 |    50 |

### ECIES / EC ElGamal (P-256)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ecies_keygen                     |     0.5518 |   0.001722 |   150 |
| ecies_encrypt                    |      1.102 |   0.003383 |    50 |
| ecies_decrypt                    |     0.5467 |   0.002265 |    50 |
| ec_elgamal_keygen                |     0.5529 |   0.002996 |    50 |
| ec_elgamal_encrypt               |      1.666 |   0.006138 |    50 |
| ec_elgamal_decrypt               |      1.615 |   0.007743 |    50 |

### Ed25519 / Edwards DH / Edwards ElGamal

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ed25519_keygen                   |    0.02283 |  4.482e-05 |    50 |
| ed25519_sign                     |     0.0188 |  7.213e-05 |    56 |
| ed25519_verify                   |      0.728 |   0.003836 |    50 |
| edwards_dh_keygen                |     0.6113 |   0.001846 |    50 |
| edwards_dh_agree                 |     0.3082 |   0.001878 |    50 |
| edwards_dh_serialize             |  2.372e-05 |  2.716e-07 |    50 |
| edwards_elgamal_keygen           |      0.611 |   0.001475 |   100 |
| edwards_elgamal_encrypt          |     0.6581 |   0.001939 |    50 |
| edwards_elgamal_decrypt          |     0.5056 |    0.00135 |    50 |

### X25519 / X448 (RFC 7748)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| x25519_keygen                    |    0.03633 |  1.451e-05 |    50 |
| x25519_agree                     |    0.03583 |  1.542e-05 |    50 |
| x25519_scalar_mult_base          |    0.03584 |  1.451e-05 |    50 |
| x25519_scalar_mult               |    0.03583 |  1.307e-05 |    50 |
| x448_keygen                      |     0.1479 |   0.000128 |    50 |
| x448_agree                       |     0.1473 |  0.0001313 |    50 |
| x448_scalar_mult_base            |     0.1473 |  9.495e-05 |    50 |
| x448_scalar_mult                 |     0.1473 |  0.0001159 |    50 |

### ML-KEM (FIPS 203)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| mlkem512_keygen                  |    0.07118 |   0.000373 |    88 |
| mlkem512_encaps                  |    0.01655 |  0.0001335 |    50 |
| mlkem512_decaps                  |    0.02139 |  9.327e-05 |    50 |
| mlkem768_keygen                  |     0.1141 |  0.0001834 |    50 |
| mlkem768_encaps                  |    0.02273 |  0.0001263 |    50 |
| mlkem768_decaps                  |    0.02952 |  0.0002202 |    50 |
| mlkem1024_keygen                 |     0.1724 |  0.0002538 |    50 |
| mlkem1024_encaps                 |    0.03052 |  0.0002403 |    50 |
| mlkem1024_decaps                 |    0.03917 |  0.0002212 |    50 |

### ML-DSA (FIPS 204)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| mldsa44_keygen                   |     0.0496 |  0.0001166 |   100 |
| mldsa44_sign                     |     0.2103 |   0.008654 |    50 |
| mldsa44_verify                   |    0.02236 |  0.0001425 |    50 |
| mldsa65_keygen                   |    0.09278 |  0.0003184 |    50 |
| mldsa65_sign                     |     0.3416 |    0.01625 |    50 |
| mldsa65_verify                   |    0.03162 |  0.0002792 |    50 |
| mldsa87_keygen                   |     0.1322 |  0.0002378 |   104 |
| mldsa87_sign                     |     0.3448 |     0.0154 |    50 |
| mldsa87_verify                   |    0.04523 |    0.00016 |    70 |

### NTRU (NIST PQC round 3)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ntruhps509_keygen                |     0.9617 |   0.006602 |    50 |
| ntruhps509_encaps                |    0.04112 |  0.0001382 |    50 |
| ntruhps509_decaps                |    0.06512 |  0.0005964 |    50 |
| ntruhps677_keygen                |     0.9006 |   0.001078 |    55 |
| ntruhps677_encaps                |    0.05619 |   0.000256 |    50 |
| ntruhps677_decaps                |    0.06781 |  0.0004755 |    50 |
| ntruhps821_keygen                |      1.702 |    0.00311 |    50 |
| ntruhps821_encaps                |    0.07649 |  0.0003407 |    60 |
| ntruhps821_decaps                |     0.1202 |  0.0005199 |    50 |
| ntruhrss701_keygen               |      1.079 |   0.004729 |    50 |
| ntruhrss701_encaps               |     0.0355 |  0.0003977 |    50 |
| ntruhrss701_decaps               |    0.07715 |  0.0004322 |    50 |

### HQC (code-based KEM)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| hqc_1_keygen                     |     0.1683 |  0.0002047 |    50 |
| hqc_1_encaps                     |     0.3288 |   0.000363 |    50 |
| hqc_1_decaps                     |     0.6798 |   0.000562 |    50 |
| hqc_3_keygen                     |     0.4941 |  0.0005355 |    50 |
| hqc_3_encaps                     |     0.9638 |   0.001382 |    50 |
| hqc_3_decaps                     |      1.933 |   0.001231 |    50 |
| hqc_5_keygen                     |       1.16 |  0.0009191 |    50 |
| hqc_5_encaps                     |      2.278 |   0.001104 |    50 |
| hqc_5_decaps                     |      4.568 |   0.002175 |    50 |

### UOV (NIST additional signatures, round 3)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| uov_ip_classic_keygen            |      2.504 |    0.00198 |    50 |
| uov_ip_classic_sign              |    0.08378 |  0.0001409 |   108 |
| uov_ip_classic_verify            |    0.06303 |  0.0002802 |    50 |
| uov_ip_pkc_verify                |     0.8066 |   0.002881 |    50 |
| uov_ip_pkcskc_keygen             |      1.969 |   0.001827 |    50 |
| uov_ip_pkcskc_sign               |     0.9258 |    0.00342 |    50 |
| uov_is_classic_keygen            |      3.068 |   0.002686 |    50 |
| uov_is_classic_sign              |    0.07332 |   0.001024 |    50 |
| uov_is_classic_verify            |    0.08336 |  3.021e-05 |    56 |
| uov_is_pkc_verify                |       1.03 |    0.01053 |    50 |
| uov_is_pkcskc_keygen             |      2.447 |   0.002388 |    54 |
| uov_is_pkcskc_sign               |      1.132 |   0.002904 |    50 |
| uov_iii_classic_keygen           |      13.37 |   0.008899 |    63 |
| uov_iii_classic_sign             |     0.2709 |   0.001108 |    50 |
| uov_iii_classic_verify           |      0.164 |  0.0008875 |    50 |
| uov_iii_pkc_verify               |      3.218 |    0.01576 |    50 |
| uov_iii_pkcskc_keygen            |      10.18 |   0.008191 |    50 |
| uov_iii_pkcskc_sign              |      3.662 |   0.007627 |    50 |
| uov_v_classic_keygen             |      39.44 |    0.03051 |    50 |
| uov_v_classic_sign               |     0.6579 |   0.005866 |    50 |
| uov_v_classic_verify             |     0.2901 |   0.001201 |   216 |
| uov_v_pkc_verify                 |      7.546 |    0.03796 |    50 |
| uov_v_pkcskc_keygen              |      29.42 |    0.03055 |    50 |
| uov_v_pkcskc_sign                |      8.817 |    0.02523 |    50 |

### NTRUEncrypt (IEEE Std 1363.1-2008)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ntruees401ep1_keygen             |     0.3578 |  0.0006561 |   100 |
| ntruees401ep1_encrypt            |    0.06151 |   0.002466 |    50 |
| ntruees401ep1_decrypt            |    0.09968 |  0.0007724 |    50 |
| ntruees443ep1_keygen             |     0.3291 |   0.000833 |    50 |
| ntruees443ep1_encrypt            |    0.01597 |  0.0002844 |    50 |
| ntruees443ep1_decrypt            |    0.02529 |  0.0003701 |    50 |
| ntruees449ep1_keygen             |      0.425 |   0.001616 |    50 |
| ntruees449ep1_encrypt            |    0.07858 |   0.004311 |    50 |
| ntruees449ep1_decrypt            |     0.1279 |   0.000621 |    50 |
| ntruees541ep1_keygen             |     0.3768 |  0.0008099 |   100 |
| ntruees541ep1_encrypt            |    0.03624 |  0.0003972 |    50 |
| ntruees541ep1_decrypt            |    0.05823 |  0.0005543 |    50 |
| ntruees677ep1_keygen             |     0.5819 |   0.001401 |    60 |
| ntruees677ep1_encrypt            |     0.1238 |   0.001465 |    50 |
| ntruees677ep1_decrypt            |     0.2128 |   0.001113 |    50 |
| ntruees1087ep1_keygen            |     0.8759 |    0.00193 |    50 |
| ntruees1087ep1_encrypt           |    0.07267 |  0.0006406 |    50 |
| ntruees1087ep1_decrypt           |     0.1398 |  0.0005467 |    50 |
| ntruees1087ep2_keygen            |     0.9338 |   0.002214 |    50 |
| ntruees1087ep2_encrypt           |     0.1304 |  0.0009023 |    50 |
| ntruees1087ep2_decrypt           |     0.2585 |   0.001275 |    50 |
| ntruees1171ep1_keygen            |     0.9644 |   0.002743 |    50 |
| ntruees1171ep1_encrypt           |     0.1237 |  0.0002725 |    50 |
| ntruees1171ep1_decrypt           |      0.249 |   0.003142 |    50 |
| ntruees1499ep1_keygen            |      1.428 |    0.00601 |    58 |
| ntruees1499ep1_encrypt           |     0.1183 |  0.0006258 |    50 |
| ntruees1499ep1_decrypt           |     0.2352 |   0.001078 |    50 |

