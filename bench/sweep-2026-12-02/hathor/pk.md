
### Finite-field public key (1024-bit)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| rsa_keygen_1024                  |      20.91 |      1.971 |    50 |
| rsa_encrypt_1024                 |   0.008911 |  3.734e-05 |    50 |
| rsa_decrypt_1024                 |     0.1282 |  0.0002456 |    50 |
| rsa_sign_1024                    |     0.1281 |  0.0002785 |    50 |
| rsa_verify_1024                  |   0.008806 |   2.86e-05 |    50 |
| elgamal_keygen_1024              |      33.03 |        3.3 |   405 |
| elgamal_encrypt_1024             |     0.1449 |  0.0003235 |    50 |
| elgamal_decrypt_1024             |     0.1411 |  0.0004842 |    50 |
| dsa_keygen_1024                  |      32.97 |      3.291 |   306 |
| dsa_sign_1024                    |    0.07672 |  0.0006237 |    50 |
| dsa_verify_1024                  |     0.1415 |  0.0006128 |    50 |
| paillier_keygen_1024             |      18.03 |     0.6367 |    50 |
| paillier_encrypt_1024            |      2.173 |   0.004046 |    50 |
| paillier_decrypt_1024            |      1.694 |   0.003697 |    50 |
| paillier_rerandomize_1024        |      1.725 |    0.00289 |    50 |
| paillier_add_1024                |   0.005866 |  9.681e-06 |    50 |
| cocks_keygen_1024                |      16.64 |     0.8506 |    50 |
| cocks_encrypt_1024               |     0.4254 |  0.0006798 |    50 |
| cocks_decrypt_1024               |    0.05714 |  0.0001672 |    50 |
| rabin_keygen_1024                |      23.64 |      1.745 |    50 |
| rabin_encrypt_1024               |   0.001204 |  1.453e-05 |    50 |
| rabin_decrypt_1024               |      0.124 |  0.0002356 |    76 |
| schmidt_samoa_keygen_1024        |      6.634 |     0.2424 |    50 |
| schmidt_samoa_encrypt_1024       |      0.424 |   0.001023 |    50 |
| schmidt_samoa_decrypt_1024       |     0.1339 |  0.0006184 |    50 |

### RSA (2048-bit)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| rsa_keygen_2048                  |      181.9 |      18.17 |   188 |
| rsa_encrypt_2048                 |    0.03059 |  3.809e-05 |    50 |
| rsa_decrypt_2048                 |     0.8996 |   0.001313 |    50 |
| rsa_sign_2048                    |     0.9008 |   0.001728 |    50 |
| rsa_verify_2048                  |    0.03014 |  6.587e-05 |    50 |

### ECDSA / ECDH (P-256)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ecdsa_keygen                     |     0.4735 |  0.0009909 |    50 |
| ecdsa_sign                       |       0.47 |   0.003806 |    50 |
| ecdsa_verify                     |     0.9406 |   0.002859 |    50 |
| ecdh_keygen                      |     0.4887 |    0.04843 |    63 |
| ecdh_agree                       |     0.4755 |    0.04736 |    64 |
| ecdh_serialize                   |  7.602e-05 |  2.202e-06 |    50 |

### ECIES / EC ElGamal (P-256)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ecies_keygen                     |     0.4743 |   0.002739 |    50 |
| ecies_encrypt                    |     0.9449 |   0.005108 |    50 |
| ecies_decrypt                    |     0.4644 |   0.003145 |    50 |
| ec_elgamal_keygen                |     0.4741 |   0.001775 |    50 |
| ec_elgamal_encrypt               |      1.441 |    0.06302 |    50 |
| ec_elgamal_decrypt               |      1.374 |   0.006526 |    50 |

### Ed25519 / Edwards DH / Edwards ElGamal

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ed25519_keygen                   |     0.0208 |  3.071e-05 |    50 |
| ed25519_sign                     |    0.01654 |  3.545e-05 |    50 |
| ed25519_verify                   |      0.625 |   0.004471 |    50 |
| edwards_dh_keygen                |     0.5249 |   0.001168 |    50 |
| edwards_dh_agree                 |     0.2715 |    0.02678 |    62 |
| edwards_dh_serialize             |  2.538e-05 |  3.697e-07 |    50 |
| edwards_elgamal_keygen           |     0.5352 |    0.03274 |    50 |
| edwards_elgamal_encrypt          |     0.5677 |   0.001383 |    50 |
| edwards_elgamal_decrypt          |      1.091 |     0.1076 |    57 |

### X25519 / X448 (RFC 7748)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| x25519_keygen                    |    0.02828 |  2.559e-05 |    50 |
| x25519_agree                     |    0.02785 |  1.672e-05 |    68 |
| x25519_scalar_mult_base          |    0.02786 |  2.425e-05 |    50 |
| x25519_scalar_mult               |    0.02785 |  1.401e-05 |    90 |
| x448_keygen                      |     0.1709 |  0.0002001 |    50 |
| x448_agree                       |     0.1704 |   0.000225 |    50 |
| x448_scalar_mult_base            |     0.1703 |  0.0001205 |    50 |
| x448_scalar_mult                 |     0.1704 |  0.0002296 |   100 |

### ML-KEM (FIPS 203)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| mlkem512_keygen                  |    0.06332 |  0.0001242 |    50 |
| mlkem512_encaps                  |    0.01348 |   0.000199 |    59 |
| mlkem512_decaps                  |    0.01736 |  0.0001982 |    50 |
| mlkem768_keygen                  |     0.1027 |  0.0001858 |   150 |
| mlkem768_encaps                  |    0.01778 |  0.0002483 |    50 |
| mlkem768_decaps                  |     0.0232 |  0.0002806 |    57 |
| mlkem1024_keygen                 |     0.1571 |  0.0003394 |   150 |
| mlkem1024_encaps                 |    0.02367 |   0.000605 |    50 |
| mlkem1024_decaps                 |    0.03039 |   0.000474 |    50 |

### ML-DSA (FIPS 204)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| mldsa44_keygen                   |    0.03816 |  0.0002777 |    50 |
| mldsa44_sign                     |     0.1506 |    0.00503 |    50 |
| mldsa44_verify                   |    0.01659 |   0.000252 |    50 |
| mldsa65_keygen                   |       0.07 |  0.0001698 |   156 |
| mldsa65_sign                     |     0.2377 |    0.01183 |    50 |
| mldsa65_verify                   |    0.02325 |  0.0002218 |    50 |
| mldsa87_keygen                   |     0.1001 |  0.0006974 |    50 |
| mldsa87_sign                     |     0.2486 |    0.01205 |    50 |
| mldsa87_verify                   |    0.03319 |  0.0006613 |    50 |

### NTRU (NIST PQC round 3)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ntruhps509_keygen                |      1.174 |   0.000858 |    50 |
| ntruhps509_encaps                |    0.04561 |  0.0002361 |    50 |
| ntruhps509_decaps                |    0.07961 |  0.0002981 |    50 |
| ntruhps677_keygen                |      1.041 |  0.0006519 |    50 |
| ntruhps677_encaps                |     0.0578 |  0.0003273 |    50 |
| ntruhps677_decaps                |    0.07718 |  0.0003805 |    50 |
| ntruhps821_keygen                |      1.865 |    0.02628 |    50 |
| ntruhps821_encaps                |    0.07908 |  0.0004761 |    50 |
| ntruhps821_decaps                |     0.1311 |  0.0002525 |   350 |
| ntruhrss701_keygen               |      1.263 |   0.000895 |    50 |
| ntruhrss701_encaps               |    0.04002 |  0.0001856 |   100 |
| ntruhrss701_decaps               |    0.08962 |  0.0002702 |    50 |

### HQC (code-based KEM)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| hqc_1_keygen                     |     0.1636 |  0.0001875 |    50 |
| hqc_1_encaps                     |     0.3512 |  0.0003037 |    50 |
| hqc_1_decaps                     |     0.6894 |  0.0003862 |    50 |
| hqc_3_keygen                     |     0.4988 |  0.0004759 |    50 |
| hqc_3_encaps                     |      1.037 |   0.000771 |    50 |
| hqc_3_decaps                     |      1.949 |   0.001109 |    50 |
| hqc_5_keygen                     |      1.157 |  0.0008755 |    50 |
| hqc_5_encaps                     |      2.368 |   0.001379 |    50 |
| hqc_5_decaps                     |      4.484 |   0.002705 |    50 |

### UOV (NIST additional signatures, round 3)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| uov_ip_classic_keygen            |      2.509 |   0.002705 |    50 |
| uov_ip_classic_sign              |     0.1154 |  0.0003773 |    50 |
| uov_ip_classic_verify            |    0.06838 |  0.0007456 |    50 |
| uov_ip_pkc_verify                |     0.7065 |   0.004039 |    50 |
| uov_ip_pkcskc_keygen             |      1.936 |   0.002837 |    50 |
| uov_ip_pkcskc_sign               |     0.8919 |    0.00214 |    50 |
| uov_is_classic_keygen            |      3.168 |   0.004045 |    50 |
| uov_is_classic_sign              |     0.1013 |   0.001272 |    50 |
| uov_is_classic_verify            |       0.06 |  0.0007592 |    89 |
| uov_is_pkc_verify                |     0.8128 |   0.006543 |    50 |
| uov_is_pkcskc_keygen             |       2.47 |    0.00439 |    50 |
| uov_is_pkcskc_sign               |       1.04 |   0.002425 |    50 |
| uov_iii_classic_keygen           |       13.5 |    0.01518 |    50 |
| uov_iii_classic_sign             |      0.404 |   0.002726 |    54 |
| uov_iii_classic_verify           |     0.1712 |   0.001873 |    50 |
| uov_iii_pkc_verify               |      2.728 |   0.006768 |    50 |
| uov_iii_pkcskc_keygen            |      10.12 |    0.01755 |    50 |
| uov_iii_pkcskc_sign              |      3.315 |   0.003591 |    50 |
| uov_v_classic_keygen             |      39.74 |    0.07389 |    50 |
| uov_v_classic_sign               |       0.91 |   0.009803 |    50 |
| uov_v_classic_verify             |     0.3058 |   0.004923 |    50 |
| uov_v_pkc_verify                 |      6.412 |    0.02773 |    50 |
| uov_v_pkcskc_keygen              |      29.39 |    0.06288 |    50 |
| uov_v_pkcskc_sign                |      7.886 |   0.005202 |    50 |

### NTRUEncrypt (IEEE Std 1363.1-2008)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ntruees401ep1_keygen             |     0.3361 |   0.000724 |   100 |
| ntruees401ep1_encrypt            |    0.05408 |   0.001798 |    50 |
| ntruees401ep1_decrypt            |    0.09499 |  0.0002878 |   100 |
| ntruees443ep1_keygen             |      0.327 |  0.0005604 |   100 |
| ntruees443ep1_encrypt            |    0.01683 |  0.0002646 |    50 |
| ntruees443ep1_decrypt            |    0.02557 |  0.0002054 |   100 |
| ntruees449ep1_keygen             |     0.4134 |    0.00149 |    50 |
| ntruees449ep1_encrypt            |    0.08671 |   0.005438 |    50 |
| ntruees449ep1_decrypt            |     0.1219 |  0.0004558 |    86 |
| ntruees541ep1_keygen             |     0.3739 |   0.001387 |    50 |
| ntruees541ep1_encrypt            |    0.03278 |  0.0004199 |    50 |
| ntruees541ep1_decrypt            |    0.05719 |   0.000362 |   100 |
| ntruees677ep1_keygen             |     0.5622 |   0.002313 |    50 |
| ntruees677ep1_encrypt            |     0.1114 |  0.0002599 |   150 |
| ntruees677ep1_decrypt            |     0.2067 |  0.0008699 |    51 |
| ntruees1087ep1_keygen            |     0.8731 |  0.0008301 |   122 |
| ntruees1087ep1_encrypt           |    0.07398 |  0.0004644 |    50 |
| ntruees1087ep1_decrypt           |     0.1363 |  0.0006527 |    50 |
| ntruees1087ep2_keygen            |     0.9185 |   0.002186 |    50 |
| ntruees1087ep2_encrypt           |     0.1323 |   0.001075 |    50 |
| ntruees1087ep2_decrypt           |     0.2502 |    0.00111 |    50 |
| ntruees1171ep1_keygen            |     0.9798 |   0.003278 |    50 |
| ntruees1171ep1_encrypt           |     0.1281 |    0.00116 |    50 |
| ntruees1171ep1_decrypt           |     0.2411 |   0.001203 |    50 |
| ntruees1499ep1_keygen            |      1.499 |   0.002373 |    69 |
| ntruees1499ep1_encrypt           |     0.1269 |  0.0008705 |    50 |
| ntruees1499ep1_decrypt           |     0.2279 |  0.0008201 |    50 |

