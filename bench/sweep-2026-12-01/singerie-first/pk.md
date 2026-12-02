
### Finite-field public key (1024-bit)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| rsa_keygen_1024                  |      20.79 |      1.541 |    50 |
| rsa_encrypt_1024                 |   0.007582 |  1.864e-05 |    50 |
| rsa_decrypt_1024                 |      0.135 |  0.0003267 |    50 |
| rsa_sign_1024                    |     0.1354 |  0.0003741 |    50 |
| rsa_verify_1024                  |   0.007526 |  1.785e-05 |    50 |
| elgamal_keygen_1024              |      27.67 |      2.763 |   392 |
| elgamal_encrypt_1024             |     0.1323 |  0.0003775 |    50 |
| elgamal_decrypt_1024             |     0.1267 |  0.0004983 |    50 |
| dsa_keygen_1024                  |      26.37 |      2.628 |   255 |
| dsa_sign_1024                    |    0.06933 |  0.0009841 |    50 |
| dsa_verify_1024                  |      0.127 |  0.0006376 |    50 |
| paillier_keygen_1024             |      17.62 |     0.6867 |    50 |
| paillier_encrypt_1024            |       1.86 |   0.004159 |    50 |
| paillier_decrypt_1024            |      1.436 |   0.003561 |    50 |
| paillier_rerandomize_1024        |      1.475 |   0.002143 |    76 |
| paillier_add_1024                |   0.004981 |  7.615e-06 |    52 |
| cocks_keygen_1024                |      15.91 |      0.609 |    50 |
| cocks_encrypt_1024               |     0.3843 |  0.0008384 |    50 |
| cocks_decrypt_1024               |    0.06246 |   0.000258 |    50 |
| rabin_keygen_1024                |      21.33 |      1.595 |    50 |
| rabin_encrypt_1024               |  0.0008084 |  8.477e-06 |    50 |
| rabin_decrypt_1024               |     0.1329 |  0.0004851 |    59 |
| schmidt_samoa_keygen_1024        |      6.311 |     0.1747 |    50 |
| schmidt_samoa_encrypt_1024       |     0.3852 |   0.001023 |    50 |
| schmidt_samoa_decrypt_1024       |     0.1374 |  0.0005232 |    50 |

### RSA (2048-bit)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| rsa_keygen_2048                  |      158.7 |      15.79 |   149 |
| rsa_encrypt_2048                 |    0.02491 |  3.999e-05 |    50 |
| rsa_decrypt_2048                 |     0.8086 |   0.001675 |    50 |
| rsa_sign_2048                    |     0.8104 |   0.003709 |    50 |
| rsa_verify_2048                  |    0.02447 |  3.887e-05 |    50 |

### ECDSA / ECDH (P-256)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ecdsa_keygen                     |      0.555 |   0.001816 |    50 |
| ecdsa_sign                       |     0.5517 |   0.002061 |    67 |
| ecdsa_verify                     |      1.113 |   0.006293 |    50 |
| ecdh_keygen                      |     0.5535 |   0.001989 |    50 |
| ecdh_agree                       |     0.5465 |    0.00341 |    50 |
| ecdh_serialize                   |  6.889e-05 |  6.864e-06 |    81 |

### ECIES / EC ElGamal (P-256)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ecies_keygen                     |     0.5548 |   0.003028 |    50 |
| ecies_encrypt                    |      1.106 |   0.003815 |    50 |
| ecies_decrypt                    |     0.5493 |   0.003898 |    50 |
| ec_elgamal_keygen                |      0.555 |    0.00322 |    50 |
| ec_elgamal_encrypt               |      1.671 |   0.005176 |    50 |
| ec_elgamal_decrypt               |      1.622 |   0.006601 |    50 |

### Ed25519 / Edwards DH / Edwards ElGamal

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ed25519_keygen                   |    0.02281 |  5.734e-05 |    50 |
| ed25519_sign                     |    0.01881 |  5.599e-05 |    50 |
| ed25519_verify                   |     0.7158 |   0.002514 |    59 |
| edwards_dh_keygen                |      0.593 |   0.003891 |    50 |
| edwards_dh_agree                 |     0.3033 |   0.001519 |    50 |
| edwards_dh_serialize             |  2.314e-05 |  1.662e-07 |    50 |
| edwards_elgamal_keygen           |     0.5904 |    0.00247 |    50 |
| edwards_elgamal_encrypt          |      0.651 |   0.001842 |    50 |
| edwards_elgamal_decrypt          |     0.4957 |   0.001414 |    50 |

### X25519 / X448 (RFC 7748)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| x25519_keygen                    |    0.02821 |  1.071e-05 |    50 |
| x25519_agree                     |    0.02775 |  1.044e-05 |    58 |
| x25519_scalar_mult_base          |    0.02775 |  8.992e-06 |    50 |
| x25519_scalar_mult               |    0.02775 |  8.327e-06 |    50 |
| x448_keygen                      |     0.1484 |  0.0002042 |    50 |
| x448_agree                       |     0.1477 |  0.0001634 |    71 |
| x448_scalar_mult_base            |     0.1477 |  0.0001581 |    50 |
| x448_scalar_mult                 |     0.1477 |  0.0001804 |    50 |

### ML-KEM (FIPS 203)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| mlkem512_keygen                  |    0.07107 |  7.264e-05 |    50 |
| mlkem512_encaps                  |     0.0165 |  3.118e-05 |    50 |
| mlkem512_decaps                  |    0.02147 |  0.0001068 |    50 |
| mlkem768_keygen                  |     0.1141 |  0.0001496 |    50 |
| mlkem768_encaps                  |    0.02274 |  0.0001061 |    50 |
| mlkem768_decaps                  |    0.02955 |  0.0001673 |    50 |
| mlkem1024_keygen                 |     0.1726 |  0.0003074 |    50 |
| mlkem1024_encaps                 |    0.03048 |   0.000133 |    50 |
| mlkem1024_decaps                 |    0.03928 |  0.0003048 |    50 |

### ML-DSA (FIPS 204)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| mldsa44_keygen                   |    0.04963 |  0.0002274 |    50 |
| mldsa44_sign                     |     0.2117 |   0.009084 |    50 |
| mldsa44_verify                   |    0.02242 |  0.0001556 |    50 |
| mldsa65_keygen                   |    0.09277 |  0.0003638 |    50 |
| mldsa65_sign                     |     0.3299 |    0.01353 |    50 |
| mldsa65_verify                   |    0.03162 |  6.534e-05 |    50 |
| mldsa87_keygen                   |     0.1324 |  0.0005133 |    50 |
| mldsa87_sign                     |     0.3483 |    0.01773 |    50 |
| mldsa87_verify                   |    0.04553 |  0.0002673 |    50 |

### NTRU (NIST PQC round 3)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ntruhps509_keygen                |      1.035 |    0.00151 |    50 |
| ntruhps509_encaps                |    0.04227 |  0.0001959 |    50 |
| ntruhps509_decaps                |    0.07081 |  0.0002247 |    50 |
| ntruhps677_keygen                |     0.9808 |    0.00175 |    50 |
| ntruhps677_encaps                |    0.05686 |  0.0002103 |    50 |
| ntruhps677_decaps                |     0.0738 |  0.0004073 |    50 |
| ntruhps821_keygen                |        1.7 |   0.002662 |    79 |
| ntruhps821_encaps                |    0.07567 |  0.0002147 |    51 |
| ntruhps821_decaps                |     0.1205 |  0.0003769 |    50 |
| ntruhrss701_keygen               |      1.182 |   0.002218 |    50 |
| ntruhrss701_encaps               |    0.03674 |  0.0002006 |    50 |
| ntruhrss701_decaps               |    0.08379 |  0.0004242 |    50 |

### HQC (code-based KEM)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| hqc_1_keygen                     |     0.1689 |  0.0001453 |    50 |
| hqc_1_encaps                     |     0.3294 |  0.0001711 |    64 |
| hqc_1_decaps                     |     0.6819 |  0.0003796 |    50 |
| hqc_3_keygen                     |     0.4958 |  0.0003169 |    59 |
| hqc_3_encaps                     |     0.9694 |   0.001263 |    50 |
| hqc_3_decaps                     |      1.943 |   0.001059 |    50 |
| hqc_5_keygen                     |       1.16 |  0.0008474 |    50 |
| hqc_5_encaps                     |      2.253 |   0.001066 |    50 |
| hqc_5_decaps                     |      4.544 |   0.001946 |    50 |

### UOV (NIST additional signatures, round 3)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| uov_ip_classic_keygen            |       2.72 |   0.002682 |    50 |
| uov_ip_classic_sign              |    0.08386 |   0.000229 |    50 |
| uov_ip_classic_verify            |    0.06292 |  0.0003505 |    50 |
| uov_ip_pkc_verify                |     0.6398 |   0.003704 |    50 |
| uov_ip_pkcskc_keygen             |      2.079 |   0.001917 |   100 |
| uov_ip_pkcskc_sign               |     0.7539 |   0.002638 |    50 |
| uov_is_classic_keygen            |      2.888 |   0.002663 |    50 |
| uov_is_classic_sign              |    0.07334 |  0.0007467 |    50 |
| uov_is_classic_verify            |    0.08347 |  3.628e-05 |    57 |
| uov_is_pkc_verify                |     0.8177 |   0.007857 |    50 |
| uov_is_pkcskc_keygen             |      2.234 |   0.003793 |    50 |
| uov_is_pkcskc_sign               |     0.9211 |   0.004605 |    50 |
| uov_iii_classic_keygen           |       15.4 |    0.02523 |    50 |
| uov_iii_classic_sign             |     0.2705 |   0.001214 |    50 |
| uov_iii_classic_verify           |     0.1632 |   0.001004 |    50 |
| uov_iii_pkc_verify               |      2.516 |    0.01906 |    50 |
| uov_iii_pkcskc_keygen            |      11.39 |    0.02712 |    50 |
| uov_iii_pkcskc_sign              |      2.961 |    0.01208 |    50 |
| uov_v_classic_keygen             |      46.77 |    0.06966 |    50 |
| uov_v_classic_sign               |     0.6587 |   0.007001 |    50 |
| uov_v_classic_verify             |     0.2895 |   0.001341 |    50 |
| uov_v_pkc_verify                 |       5.86 |    0.04643 |    50 |
| uov_v_pkcskc_keygen              |      33.96 |    0.04463 |    74 |
| uov_v_pkcskc_sign                |      7.117 |    0.04032 |    50 |

### NTRUEncrypt (IEEE Std 1363.1-2008)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ntruees401ep1_keygen             |     0.3423 |   0.000939 |    81 |
| ntruees401ep1_encrypt            |    0.05539 |   0.001488 |    50 |
| ntruees401ep1_decrypt            |     0.1092 |  0.0005899 |    85 |
| ntruees443ep1_keygen             |     0.3245 |  0.0009015 |    50 |
| ntruees443ep1_encrypt            |     0.0168 |  0.0001351 |    50 |
| ntruees443ep1_decrypt            |    0.02512 |  0.0003235 |    50 |
| ntruees449ep1_keygen             |     0.4109 |  0.0009397 |    80 |
| ntruees449ep1_encrypt            |    0.08181 |   0.004132 |    50 |
| ntruees449ep1_decrypt            |     0.1418 |   0.001022 |    50 |
| ntruees541ep1_keygen             |     0.3613 |   0.001107 |    50 |
| ntruees541ep1_encrypt            |    0.03212 |  0.0004887 |    50 |
| ntruees541ep1_decrypt            |    0.06437 |  0.0005724 |    50 |
| ntruees677ep1_keygen             |     0.5731 |   0.001741 |    50 |
| ntruees677ep1_encrypt            |     0.1089 |  0.0006953 |    50 |
| ntruees677ep1_decrypt            |     0.2132 |    0.00199 |    50 |
| ntruees1087ep1_keygen            |     0.8498 |   0.001748 |    50 |
| ntruees1087ep1_encrypt           |    0.07218 |  0.0003887 |    50 |
| ntruees1087ep1_decrypt           |      0.156 |  0.0005044 |   100 |
| ntruees1087ep2_keygen            |     0.9052 |   0.002015 |    50 |
| ntruees1087ep2_encrypt           |     0.1291 |  5.386e-05 |   100 |
| ntruees1087ep2_decrypt           |     0.2893 |   0.001317 |    50 |
| ntruees1171ep1_keygen            |     0.9343 |   0.002619 |    50 |
| ntruees1171ep1_encrypt           |     0.1261 |   0.001658 |    50 |
| ntruees1171ep1_decrypt           |     0.2451 |    0.00089 |    50 |
| ntruees1499ep1_keygen            |       1.49 |    0.00328 |    50 |
| ntruees1499ep1_encrypt           |      0.121 |   0.001877 |    50 |
| ntruees1499ep1_decrypt           |     0.2357 |   0.001907 |    50 |

