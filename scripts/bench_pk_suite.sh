#!/usr/bin/env bash
# Shared public-key cases and table layout; PK_SUITE selects short or full.

measure() {
    local name=$1
    pilot_measure "$name" "ms/op,0,0,1" "$PK"
    printf "| %-32s | %10s | %10s | %5s%s |\n" \
           "$name" "$PILOT_MEAN" "$PILOT_CI" "$PILOT_ROUNDS" "$PILOT_MARK"
}

sep() { echo "|----------------------------------|------------|------------|-------|"; }

hdr() {
    echo ""
    echo "### $1"
    echo ""
    echo "| Operation                        |   ms/op    | CI width (${CI_PCT}%)  | Runs  |"
    sep
}

if [[ "$PK_SUITE" == full ]]; then
hdr "Finite-field public key (1024-bit)"
measure rsa_keygen_1024
measure rsa_encrypt_1024
measure rsa_decrypt_1024
measure rsa_sign_1024
measure rsa_verify_1024
measure elgamal_keygen_1024
measure elgamal_encrypt_1024
measure elgamal_decrypt_1024
measure dsa_keygen_1024
measure dsa_sign_1024
measure dsa_verify_1024
measure paillier_keygen_1024
measure paillier_encrypt_1024
measure paillier_decrypt_1024
measure paillier_rerandomize_1024
measure paillier_add_1024
measure cocks_keygen_1024
measure cocks_encrypt_1024
measure cocks_decrypt_1024
measure rabin_keygen_1024
measure rabin_encrypt_1024
measure rabin_decrypt_1024
measure schmidt_samoa_keygen_1024
measure schmidt_samoa_encrypt_1024
measure schmidt_samoa_decrypt_1024

hdr "RSA (2048-bit)"
measure rsa_keygen_2048
measure rsa_encrypt_2048
measure rsa_decrypt_2048
measure rsa_sign_2048
measure rsa_verify_2048

fi

hdr "ECDSA / ECDH (P-256)"
measure ecdsa_keygen
measure ecdsa_sign
measure ecdsa_verify
measure ecdh_keygen
measure ecdh_agree
measure ecdh_serialize

hdr "ECIES / EC ElGamal (P-256)"
measure ecies_keygen
measure ecies_encrypt
measure ecies_decrypt
measure ec_elgamal_keygen
measure ec_elgamal_encrypt
measure ec_elgamal_decrypt

hdr "Ed25519 / Edwards DH / Edwards ElGamal"
measure ed25519_keygen
measure ed25519_sign
measure ed25519_verify
measure edwards_dh_keygen
measure edwards_dh_agree
measure edwards_dh_serialize
measure edwards_elgamal_keygen
measure edwards_elgamal_encrypt
measure edwards_elgamal_decrypt

if [[ "$PK_SUITE" == full ]]; then
hdr "X25519 / X448 (RFC 7748)"
measure x25519_keygen
measure x25519_agree
measure x25519_scalar_mult_base
measure x25519_scalar_mult
measure x448_keygen
measure x448_agree
measure x448_scalar_mult_base
measure x448_scalar_mult

fi

if [[ "$PK_SUITE" == full ]]; then hdr "ML-KEM (FIPS 203)"; else hdr "ML-KEM (Kyber)"; fi
measure mlkem512_keygen
measure mlkem512_encaps
measure mlkem512_decaps
measure mlkem768_keygen
measure mlkem768_encaps
measure mlkem768_decaps
measure mlkem1024_keygen
measure mlkem1024_encaps
measure mlkem1024_decaps

if [[ "$PK_SUITE" == full ]]; then hdr "ML-DSA (FIPS 204)"; else hdr "ML-DSA (Dilithium)"; fi
measure mldsa44_keygen
measure mldsa44_sign
measure mldsa44_verify
measure mldsa65_keygen
measure mldsa65_sign
measure mldsa65_verify
measure mldsa87_keygen
measure mldsa87_sign
measure mldsa87_verify

hdr "NTRU (NIST PQC round 3)"
measure ntruhps509_keygen
measure ntruhps509_encaps
measure ntruhps509_decaps
measure ntruhps677_keygen
measure ntruhps677_encaps
measure ntruhps677_decaps
measure ntruhps821_keygen
measure ntruhps821_encaps
measure ntruhps821_decaps
measure ntruhrss701_keygen
measure ntruhrss701_encaps
measure ntruhrss701_decaps

hdr "HQC (code-based KEM)"
measure hqc_1_keygen
measure hqc_1_encaps
measure hqc_1_decaps
measure hqc_3_keygen
measure hqc_3_encaps
measure hqc_3_decaps
measure hqc_5_keygen
measure hqc_5_encaps
measure hqc_5_decaps

hdr "UOV (NIST additional signatures, round 3)"
measure uov_ip_classic_keygen
measure uov_ip_classic_sign
measure uov_ip_classic_verify
measure uov_ip_pkc_verify
measure uov_ip_pkcskc_keygen
measure uov_ip_pkcskc_sign
measure uov_is_classic_keygen
measure uov_is_classic_sign
measure uov_is_classic_verify
measure uov_is_pkc_verify
measure uov_is_pkcskc_keygen
measure uov_is_pkcskc_sign
measure uov_iii_classic_keygen
measure uov_iii_classic_sign
measure uov_iii_classic_verify
measure uov_iii_pkc_verify
measure uov_iii_pkcskc_keygen
measure uov_iii_pkcskc_sign
measure uov_v_classic_keygen
measure uov_v_classic_sign
measure uov_v_classic_verify
measure uov_v_pkc_verify
measure uov_v_pkcskc_keygen
measure uov_v_pkcskc_sign

if [[ "$PK_SUITE" == full ]]; then
hdr "NTRUEncrypt (IEEE Std 1363.1-2008)"
measure ntruees401ep1_keygen
measure ntruees401ep1_encrypt
measure ntruees401ep1_decrypt
measure ntruees443ep1_keygen
measure ntruees443ep1_encrypt
measure ntruees443ep1_decrypt
measure ntruees449ep1_keygen
measure ntruees449ep1_encrypt
measure ntruees449ep1_decrypt
measure ntruees541ep1_keygen
measure ntruees541ep1_encrypt
measure ntruees541ep1_decrypt
measure ntruees677ep1_keygen
measure ntruees677ep1_encrypt
measure ntruees677ep1_decrypt
measure ntruees1087ep1_keygen
measure ntruees1087ep1_encrypt
measure ntruees1087ep1_decrypt
measure ntruees1087ep2_keygen
measure ntruees1087ep2_encrypt
measure ntruees1087ep2_decrypt
measure ntruees1171ep1_keygen
measure ntruees1171ep1_encrypt
measure ntruees1171ep1_decrypt
measure ntruees1499ep1_keygen
measure ntruees1499ep1_encrypt
measure ntruees1499ep1_decrypt

fi

echo ""
