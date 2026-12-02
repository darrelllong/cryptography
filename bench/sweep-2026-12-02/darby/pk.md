
### Finite-field public key (1024-bit)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| rsa_keygen_1024                  |      79.06 |      6.157 |    50 |
| rsa_encrypt_1024                 |    0.03122 |   4.24e-05 |    50 |
| rsa_decrypt_1024                 |     0.5371 |   0.001172 |    50 |
| rsa_sign_1024                    |     0.5374 |   0.001231 |    50 |
| rsa_verify_1024                  |    0.03094 |   4.39e-05 |    50 |
| elgamal_keygen_1024              |      121.7 |      12.17 |   435 |
| elgamal_encrypt_1024             |     0.5828 |  0.0007207 |    50 |
| elgamal_decrypt_1024             |     0.5817 |   0.001921 |    50 |
| dsa_keygen_1024                  |      119.1 |       11.9 |   320 |
| dsa_sign_1024                    |      0.303 |   0.002271 |    50 |
| dsa_verify_1024                  |     0.5838 |   0.001418 |    93 |
| paillier_keygen_1024             |       66.5 |      2.126 |    50 |
| paillier_encrypt_1024            |        8.3 |    0.00832 |    74 |
| paillier_decrypt_1024            |      6.535 |     0.0123 |    50 |
| paillier_rerandomize_1024        |      6.578 |   0.009579 |    75 |
| paillier_add_1024                |    0.02202 |  1.525e-05 |    50 |
| cocks_keygen_1024                |      60.62 |      2.758 |    50 |
| cocks_encrypt_1024               |      1.759 |   0.003145 |    50 |
| cocks_decrypt_1024               |     0.2513 |  0.0008335 |    50 |
| rabin_keygen_1024                |      83.67 |      6.084 |    50 |
| rabin_encrypt_1024               |   0.003255 |  3.122e-05 |    50 |
| rabin_decrypt_1024               |     0.5281 |   0.001498 |    50 |
| schmidt_samoa_keygen_1024        |       22.5 |     0.7209 |    56 |
| schmidt_samoa_encrypt_1024       |      1.756 |   0.002349 |    70 |
| schmidt_samoa_decrypt_1024       |     0.5799 |   0.001382 |    50 |

### RSA (2048-bit)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| rsa_keygen_2048                  |      695.3 |       69.2 |   161 |
| rsa_encrypt_2048                 |     0.1082 |  7.858e-05 |    51 |
| rsa_decrypt_2048                 |      3.638 |   0.004483 |    50 |
| rsa_sign_2048                    |      3.639 |    0.00504 |    50 |
| rsa_verify_2048                  |      0.107 |  7.794e-05 |    50 |

### ECDSA / ECDH (P-256)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ecdsa_keygen                     |      1.452 |    0.02342 |    50 |
| ecdsa_sign                       |      1.445 |   0.007553 |    50 |
| ecdsa_verify                     |       2.91 |    0.00734 |    50 |
| ecdh_keygen                      |      1.441 |   0.007303 |    69 |
| ecdh_agree                       |      1.432 |     0.0142 |    50 |
| ecdh_serialize                   |  0.0002199 |  3.637e-07 |    50 |

### ECIES / EC ElGamal (P-256)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ecies_keygen                     |       1.44 |    0.01203 |    50 |
| ecies_encrypt                    |      2.885 |    0.04605 |    50 |
| ecies_decrypt                    |      1.442 |   0.009888 |    50 |
| ec_elgamal_keygen                |      1.443 |    0.01332 |    50 |
| ec_elgamal_encrypt               |      4.357 |    0.05113 |    50 |
| ec_elgamal_decrypt               |      4.236 |    0.05248 |    50 |

### Ed25519 / Edwards DH / Edwards ElGamal

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ed25519_keygen                   |      0.128 |  7.002e-05 |    50 |
| ed25519_sign                     |    0.09875 |  3.049e-05 |    50 |
| ed25519_verify                   |      1.981 |    0.01682 |    50 |
| edwards_dh_keygen                |      1.659 |    0.02108 |    50 |
| edwards_dh_agree                 |      0.825 |   0.002537 |    50 |
| edwards_dh_serialize             |   7.15e-05 |  7.312e-07 |    50 |
| edwards_elgamal_keygen           |      1.655 |    0.01577 |    50 |
| edwards_elgamal_encrypt          |      1.756 |    0.01564 |    50 |
| edwards_elgamal_decrypt          |      3.251 |     0.0104 |    50 |

### X25519 / X448 (RFC 7748)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| x25519_keygen                    |     0.2198 |  0.0001952 |    50 |
| x25519_agree                     |     0.2188 |  1.927e-05 |    58 |
| x25519_scalar_mult_base          |     0.2189 |  0.0001211 |    50 |
| x25519_scalar_mult               |     0.2188 |  1.825e-05 |    51 |
| x448_keygen                      |      1.016 |  0.0001409 |    50 |
| x448_agree                       |      1.015 |  0.0003669 |    50 |
| x448_scalar_mult_base            |      1.015 |  0.0001891 |    50 |
| x448_scalar_mult                 |      1.015 |  0.0003825 |    50 |

### ML-KEM (FIPS 203)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| mlkem512_keygen                  |     0.1983 |  0.0002802 |    50 |
| mlkem512_encaps                  |    0.04619 |  0.0001013 |   350 |
| mlkem512_decaps                  |     0.0615 |  0.0002231 |    50 |
| mlkem768_keygen                  |     0.3109 |  0.0004777 |    50 |
| mlkem768_encaps                  |    0.06246 |  0.0003676 |    50 |
| mlkem768_decaps                  |    0.08319 |  0.0003875 |    50 |
| mlkem1024_keygen                 |     0.4614 |   0.000979 |    50 |
| mlkem1024_encaps                 |    0.08225 |  0.0004456 |    65 |
| mlkem1024_decaps                 |     0.1089 |  0.0005852 |    50 |

### ML-DSA (FIPS 204)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| mldsa44_keygen                   |     0.1337 |  0.0003125 |    50 |
| mldsa44_sign                     |     0.6143 |    0.02087 |    50 |
| mldsa44_verify                   |    0.06606 |  0.0003742 |    50 |
| mldsa65_keygen                   |     0.2347 |  0.0003755 |    79 |
| mldsa65_sign                     |     0.9798 |    0.05241 |    50 |
| mldsa65_verify                   |    0.09322 |  0.0005076 |    50 |
| mldsa87_keygen                   |       0.35 |  0.0003386 |   100 |
| mldsa87_sign                     |      1.028 |    0.06122 |    50 |
| mldsa87_verify                   |     0.1314 |  0.0006565 |    50 |

### NTRU (NIST PQC round 3)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ntruhps509_keygen                |      3.698 |   0.006544 |    50 |
| ntruhps509_encaps                |     0.1423 |  0.0003014 |    50 |
| ntruhps509_decaps                |     0.2529 |  0.0003158 |    50 |
| ntruhps677_keygen                |      3.352 |   0.001013 |    50 |
| ntruhps677_encaps                |     0.1899 |  0.0004513 |    50 |
| ntruhps677_decaps                |     0.2509 |  0.0002925 |    76 |
| ntruhps821_keygen                |      6.518 |    0.01636 |    50 |
| ntruhps821_encaps                |     0.2664 |  0.0002712 |    50 |
| ntruhps821_decaps                |     0.4622 |  0.0004885 |    50 |
| ntruhrss701_keygen               |      4.047 |  0.0009785 |    50 |
| ntruhrss701_encaps               |     0.1212 |  0.0004454 |    50 |
| ntruhrss701_decaps               |     0.2904 |  0.0005199 |    50 |

### HQC (code-based KEM)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| hqc_1_keygen                     |     0.4456 |   0.001132 |    50 |
| hqc_1_encaps                     |     0.9055 |  0.0002494 |    50 |
| hqc_1_decaps                     |      1.854 |  0.0007559 |    50 |
| hqc_3_keygen                     |      1.326 |  0.0004841 |    50 |
| hqc_3_encaps                     |      2.669 |    0.00175 |   100 |
| hqc_3_decaps                     |      5.251 |   0.001057 |    50 |
| hqc_5_keygen                     |      3.087 |   0.002598 |    50 |
| hqc_5_encaps                     |      6.205 |   0.007222 |    50 |
| hqc_5_decaps                     |      12.24 |   0.001564 |    50 |

### UOV (NIST additional signatures, round 3)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| uov_ip_classic_keygen            |      8.888 |   0.004571 |    50 |
| uov_ip_classic_sign              |     0.3999 |    0.00115 |    50 |
| uov_ip_classic_verify            |     0.2048 |   0.001812 |    50 |
| uov_ip_pkc_verify                |      1.744 |     0.0054 |    50 |
| uov_ip_pkcskc_keygen             |      6.648 |    0.01674 |   150 |
| uov_ip_pkcskc_sign               |      2.306 |   0.003295 |    50 |
| uov_is_classic_keygen            |      10.57 |    0.01908 |   128 |
| uov_is_classic_sign              |     0.3317 |   0.004095 |    50 |
| uov_is_classic_verify            |     0.1998 |  0.0004324 |    50 |
| uov_is_pkc_verify                |      2.047 |    0.01668 |    50 |
| uov_is_pkcskc_keygen             |      8.003 |    0.01588 |   153 |
| uov_is_pkcskc_sign               |      2.591 |   0.007803 |    50 |
| uov_iii_classic_keygen           |      49.73 |    0.06177 |    50 |
| uov_iii_classic_sign             |       1.46 |   0.008943 |    50 |
| uov_iii_classic_verify           |     0.5329 |   0.005207 |    50 |
| uov_iii_pkc_verify               |      6.705 |    0.01763 |    50 |
| uov_iii_pkcskc_keygen            |      36.21 |    0.06357 |    50 |
| uov_iii_pkcskc_sign              |      9.013 |    0.01919 |    50 |
| uov_v_classic_keygen             |      151.2 |     0.2109 |    50 |
| uov_v_classic_sign               |      3.346 |    0.02163 |    50 |
| uov_v_classic_verify             |     0.9497 |   0.009853 |    50 |
| uov_v_pkc_verify                 |      15.69 |    0.02804 |    94 |
| uov_v_pkcskc_keygen              |      109.5 |     0.3519 |    50 |
| uov_v_pkcskc_sign                |      21.46 |    0.06735 |    50 |

### NTRUEncrypt (IEEE Std 1363.1-2008)

| Operation                        |   ms/op    | CI width (90%)  | Runs  |
|----------------------------------|------------|------------|-------|
| ntruees401ep1_keygen             |     0.8487 |   0.001238 |   100 |
| ntruees401ep1_encrypt            |     0.1698 |   0.003858 |    50 |
| ntruees401ep1_decrypt            |     0.3292 |   0.001213 |    50 |
| ntruees443ep1_keygen             |     0.8706 |  0.0008188 |    50 |
| ntruees443ep1_encrypt            |    0.04915 |  0.0004357 |    50 |
| ntruees443ep1_decrypt            |    0.08889 |  0.0005433 |    51 |
| ntruees449ep1_keygen             |      1.048 |   0.002563 |    50 |
| ntruees449ep1_encrypt            |     0.3024 |    0.01404 |    51 |
| ntruees449ep1_decrypt            |     0.3959 |   0.001078 |    50 |
| ntruees541ep1_keygen             |     0.7601 |   0.001049 |   146 |
| ntruees541ep1_encrypt            |     0.1174 |   0.001101 |    50 |
| ntruees541ep1_decrypt            |      0.182 |  0.0007765 |    50 |
| ntruees677ep1_keygen             |      1.433 |   0.002345 |    50 |
| ntruees677ep1_encrypt            |     0.4031 |  0.0007629 |    80 |
| ntruees677ep1_decrypt            |     0.7618 |   0.001687 |    50 |
| ntruees1087ep1_keygen            |      1.789 |    0.00287 |    50 |
| ntruees1087ep1_encrypt           |     0.2596 |  0.0009239 |    50 |
| ntruees1087ep1_decrypt           |      0.462 |   0.001275 |    50 |
| ntruees1087ep2_keygen            |      1.882 |   0.003614 |    50 |
| ntruees1087ep2_encrypt           |     0.4698 |   0.000953 |   100 |
| ntruees1087ep2_decrypt           |     0.8518 |   0.001663 |    50 |
| ntruees1171ep1_keygen            |      2.315 |   0.005127 |    50 |
| ntruees1171ep1_encrypt           |     0.4098 |   0.001646 |    53 |
| ntruees1171ep1_decrypt           |     0.8574 |   0.002361 |    50 |
| ntruees1499ep1_keygen            |      4.246 |   0.004893 |    50 |
| ntruees1499ep1_encrypt           |     0.4296 |   0.002016 |    83 |
| ntruees1499ep1_decrypt           |     0.7763 |   0.001922 |    68 |

