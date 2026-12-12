/*
 * A C program against cryptography.h: one KEM exchange and one signature
 * per scheme, with the misuse a C caller is likely to commit. The known
 * answers are replayed by tests/c_api.rs; this file shows that the header
 * compiles as C99, that it matches the library, and how the calls read.
 *
 * Random inputs here are fixed so that the test repeats. A real caller
 * draws every one of them from the operating system.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cryptography.h"

#define CHECK(cond)                                                     \
    do {                                                                \
        if (!(cond)) {                                                  \
            fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #cond);  \
            exit(1);                                                    \
        }                                                               \
    } while (0)

static void fill(uint8_t *out, size_t len, uint8_t start) {
    for (size_t i = 0; i < len; i++) out[i] = (uint8_t)(start + i);
}

static void mlkem(int set) {
    uint8_t seed[CRY_MLKEM_SEED_LEN], m[CRY_MLKEM_RANDOMNESS_LEN];
    uint8_t ss_a[CRY_MLKEM_SHARED_SECRET_LEN], ss_b[CRY_MLKEM_SHARED_SECRET_LEN];
    cry_mlkem_public_key *pk = NULL, *peer = NULL;
    cry_mlkem_private_key *sk = NULL;
    fill(seed, sizeof seed, 1);
    fill(m, sizeof m, 2);

    CHECK(cry_mlkem_keygen(set, seed, &pk, &sk) == CRY_OK);

    /* The public key crosses the wire as bytes. */
    size_t pk_len = cry_mlkem_public_key_len(set);
    uint8_t *pk_bytes = malloc(pk_len);
    CHECK(pk_bytes && cry_mlkem_public_key_to_bytes(pk, pk_bytes, pk_len) == CRY_OK);
    CHECK(cry_mlkem_public_key_from_bytes(set, pk_bytes, pk_len, &peer) == CRY_OK);
    CHECK(cry_mlkem_public_key_set(peer) == set);

    size_t ct_len = cry_mlkem_ciphertext_len(set);
    uint8_t *ct = malloc(ct_len);
    CHECK(ct && cry_mlkem_encaps(peer, m, ct, ct_len, ss_a) == CRY_OK);
    CHECK(cry_mlkem_decaps(sk, ct, ct_len, ss_b) == CRY_OK);
    CHECK(memcmp(ss_a, ss_b, sizeof ss_a) == 0);

    /* Implicit rejection: success, and a different secret. */
    ct[0] ^= 1;
    CHECK(cry_mlkem_decaps(sk, ct, ct_len, ss_b) == CRY_OK);
    CHECK(memcmp(ss_a, ss_b, sizeof ss_a) != 0);

    CHECK(cry_mlkem_decaps(sk, ct, ct_len - 1, ss_b) == CRY_ERR_LENGTH);
    CHECK(cry_mlkem_encaps(NULL, m, ct, ct_len, ss_a) == CRY_ERR_NULL);

    free(ct);
    free(pk_bytes);
    cry_mlkem_public_key_free(pk);
    cry_mlkem_public_key_free(peer);
    cry_mlkem_private_key_free(sk);
}

static void hqc(int set) {
    uint8_t seed[CRY_HQC_SEED_LEN], m[32], salt[CRY_HQC_SALT_LEN];
    uint8_t ss_a[CRY_HQC_SHARED_SECRET_LEN], ss_b[CRY_HQC_SHARED_SECRET_LEN];
    cry_hqc_public_key *pk = NULL;
    cry_hqc_private_key *sk = NULL, *stored = NULL;
    size_t m_len = cry_hqc_message_len(set);
    fill(seed, sizeof seed, 3);
    fill(m, sizeof m, 4);
    fill(salt, sizeof salt, 5);
    CHECK(m_len != 0 && m_len <= sizeof m);

    CHECK(cry_hqc_keygen(set, seed, &pk, &sk) == CRY_OK);
    size_t ct_len = cry_hqc_ciphertext_len(set);
    uint8_t *ct = malloc(ct_len);
    CHECK(ct && cry_hqc_encaps(pk, m, m_len, salt, ct, ct_len, ss_a) == CRY_OK);

    /* The private key is its 32-byte seed. */
    CHECK(cry_hqc_private_key_from_bytes(set, seed, sizeof seed, &stored) == CRY_OK);
    CHECK(cry_hqc_decaps(stored, ct, ct_len, ss_b) == CRY_OK);
    CHECK(memcmp(ss_a, ss_b, sizeof ss_a) == 0);
    CHECK(cry_hqc_encaps(pk, m, m_len + 1, salt, ct, ct_len, ss_a) == CRY_ERR_LENGTH);

    free(ct);
    cry_hqc_public_key_free(pk);
    cry_hqc_private_key_free(sk);
    cry_hqc_private_key_free(stored);
}

static void mldsa(int set) {
    static const uint8_t msg[] = "a message";
    static const uint8_t ctx[] = "smoke.c";
    uint8_t seed[CRY_MLDSA_SEED_LEN], rnd[CRY_MLDSA_RANDOMNESS_LEN];
    cry_mldsa_public_key *pk = NULL;
    cry_mldsa_private_key *sk = NULL;
    fill(seed, sizeof seed, 6);
    fill(rnd, sizeof rnd, 7);

    CHECK(cry_mldsa_keygen(set, seed, &pk, &sk) == CRY_OK);
    size_t sig_len = cry_mldsa_signature_len(set);
    uint8_t *sig = malloc(sig_len);
    CHECK(sig && cry_mldsa_sign(sk, msg, sizeof msg, ctx, sizeof ctx, rnd, sig, sig_len) == CRY_OK);
    CHECK(cry_mldsa_verify(pk, msg, sizeof msg, ctx, sizeof ctx, sig, sig_len) == CRY_OK);
    /* The context is signed; the empty one does not verify. */
    CHECK(cry_mldsa_verify(pk, msg, sizeof msg, NULL, 0, sig, sig_len) == CRY_ERR_VERIFY);
    CHECK(cry_mldsa_verify(pk, msg, sizeof msg - 1, ctx, sizeof ctx, sig, sig_len) == CRY_ERR_VERIFY);
    CHECK(cry_mldsa_sign(sk, msg, sizeof msg, ctx, sizeof ctx, rnd, sig, sig_len - 1) == CRY_ERR_LENGTH);

    free(sig);
    cry_mldsa_public_key_free(pk);
    cry_mldsa_private_key_free(sk);
}

static void uov(int set, int variant) {
    static const uint8_t msg[] = "a message";
    uint8_t seed[CRY_UOV_SEED_LEN], salt[CRY_UOV_SALT_LEN];
    cry_uov_public_key *pk = NULL;
    cry_uov_private_key *sk = NULL;
    fill(seed, sizeof seed, 8);
    fill(salt, sizeof salt, 9);

    CHECK(cry_uov_keygen(set, variant, seed, &pk, &sk) == CRY_OK);
    CHECK(cry_uov_public_key_encoded_len(pk) == cry_uov_public_key_len(set, variant));
    CHECK(cry_uov_private_key_encoded_len(sk) == cry_uov_private_key_len(set, variant));
    size_t sig_len = cry_uov_signature_len(set);
    uint8_t *sig = malloc(sig_len);
    CHECK(sig && cry_uov_sign(sk, msg, sizeof msg, salt, sig, sig_len) == CRY_OK);
    CHECK(cry_uov_verify(pk, msg, sizeof msg, sig, sig_len) == CRY_OK);
    sig[0] ^= 1;
    CHECK(cry_uov_verify(pk, msg, sizeof msg, sig, sig_len) == CRY_ERR_VERIFY);

    free(sig);
    cry_uov_public_key_free(pk);
    cry_uov_private_key_free(sk);
}

int main(void) {
    static const int mlkem_sets[] = {CRY_MLKEM_512, CRY_MLKEM_768, CRY_MLKEM_1024};
    static const int hqc_sets[] = {CRY_HQC_1, CRY_HQC_3, CRY_HQC_5};
    static const int mldsa_sets[] = {CRY_MLDSA_44, CRY_MLDSA_65, CRY_MLDSA_87};
    static const int uov_sets[] = {CRY_UOV_IP, CRY_UOV_IS, CRY_UOV_III, CRY_UOV_V};

    for (size_t i = 0; i < 3; i++) mlkem(mlkem_sets[i]);
    for (size_t i = 0; i < 3; i++) hqc(hqc_sets[i]);
    for (size_t i = 0; i < 3; i++) mldsa(mldsa_sets[i]);
    for (size_t i = 0; i < 4; i++)
        for (int variant = CRY_UOV_CLASSIC; variant <= CRY_UOV_PKC_SKC; variant++)
            uov(uov_sets[i], variant);

    CHECK(cry_mlkem_public_key_len(7) == 0);
    printf("smoke.c: ok (cryptography-rs %s)\n", cry_version());
    return 0;
}
