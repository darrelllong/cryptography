/*
 * cryptography.h: C interface to the post-quantum schemes of cryptography-rs.
 *
 *   ML-KEM  FIPS 203                      key encapsulation
 *   HQC     specification v5.1            key encapsulation
 *   ML-DSA  FIPS 204                      signatures
 *   UOV     round-3 specification v3.0    signatures
 *
 * Link with libcryptography_c.a or the shared library built from capi/.
 *
 * Keys are opaque handles: a key is checked once, when it is built, and a
 * private key wipes itself in its _free. Ciphertexts, signatures, shared
 * secrets and encoded keys are caller buffers. An output buffer's length
 * must equal the length the scheme defines (the _len functions give it), and
 * nothing is written unless the call returns CRY_OK. A pointer may be NULL
 * only where its length is 0.
 *
 * The library has no entropy source. Every random input is a parameter;
 * draw it from the operating system (getentropy, getrandom, BCryptGenRandom)
 * and never reuse it. Wipe seeds, shared secrets and encoded private keys
 * when you are done with them: those buffers are yours.
 *
 * A handle may be used from several threads at once. Releasing it while
 * another thread uses it is an error.
 */
#ifndef CRYPTOGRAPHY_H
#define CRYPTOGRAPHY_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Every function that can fail returns one of these. */
enum {
    CRY_OK = 0,
    CRY_ERR_NULL = 1,          /* a required pointer was NULL */
    CRY_ERR_PARAMETER_SET = 2, /* unknown parameter set or variant */
    CRY_ERR_LENGTH = 3,        /* a buffer's length is not the scheme's */
    CRY_ERR_ENCODING = 4,      /* a key of the right length was refused */
    CRY_ERR_VERIFY = 5,        /* the signature does not verify */
    CRY_ERR_SIGN = 6,          /* signing gave up; no signature was made */
    CRY_ERR_CONTEXT = 7,       /* an ML-DSA context longer than 255 bytes */
    CRY_ERR_INTERNAL = 8       /* a fault inside the library */
};

/* The version of cryptography-rs this was built from; a static string. */
const char *cry_version(void);

/* ------------------------------------------------------------------ ML-KEM */

enum { CRY_MLKEM_512 = 512, CRY_MLKEM_768 = 768, CRY_MLKEM_1024 = 1024 };

#define CRY_MLKEM_SEED_LEN 64          /* d || z */
#define CRY_MLKEM_RANDOMNESS_LEN 32    /* m */
#define CRY_MLKEM_SHARED_SECRET_LEN 32

typedef struct cry_mlkem_public_key cry_mlkem_public_key;
typedef struct cry_mlkem_private_key cry_mlkem_private_key;

/* Lengths in bytes; 0 for an unknown set. */
size_t cry_mlkem_public_key_len(int set);
size_t cry_mlkem_private_key_len(int set);
size_t cry_mlkem_ciphertext_len(int set);

/* ML-KEM.KeyGen_internal (Algorithm 16) on a 64-byte random seed. */
int cry_mlkem_keygen(int set, const uint8_t seed[CRY_MLKEM_SEED_LEN],
                     cry_mlkem_public_key **public_key,
                     cry_mlkem_private_key **private_key);

/* The checks of FIPS 203 section 7.2. */
int cry_mlkem_public_key_from_bytes(int set, const uint8_t *bytes, size_t len,
                                    cry_mlkem_public_key **out);
/* The checks of sections 7.3 and 7.1. check_randomness is 32 fresh random
 * bytes, the message the pair-wise consistency test encapsulates. */
int cry_mlkem_private_key_from_bytes(int set, const uint8_t *bytes, size_t len,
                                     const uint8_t check_randomness[32],
                                     cry_mlkem_private_key **out);

int cry_mlkem_public_key_set(const cry_mlkem_public_key *key);
size_t cry_mlkem_public_key_encoded_len(const cry_mlkem_public_key *key);
int cry_mlkem_public_key_to_bytes(const cry_mlkem_public_key *key,
                                  uint8_t *out, size_t out_len);
void cry_mlkem_public_key_free(cry_mlkem_public_key *key);

int cry_mlkem_private_key_set(const cry_mlkem_private_key *key);
size_t cry_mlkem_private_key_encoded_len(const cry_mlkem_private_key *key);
int cry_mlkem_private_key_to_bytes(const cry_mlkem_private_key *key,
                                   uint8_t *out, size_t out_len);
void cry_mlkem_private_key_free(cry_mlkem_private_key *key);

/* ML-KEM.Encaps_internal (Algorithm 17); randomness is 32 fresh random
 * bytes. */
int cry_mlkem_encaps(const cry_mlkem_public_key *public_key,
                     const uint8_t randomness[CRY_MLKEM_RANDOMNESS_LEN],
                     uint8_t *ciphertext, size_t ciphertext_len,
                     uint8_t shared_secret[CRY_MLKEM_SHARED_SECRET_LEN]);
/* ML-KEM.Decaps (Algorithm 21). An invalid ciphertext of the right length
 * yields the implicit-rejection secret, not an error. */
int cry_mlkem_decaps(const cry_mlkem_private_key *private_key,
                     const uint8_t *ciphertext, size_t ciphertext_len,
                     uint8_t shared_secret[CRY_MLKEM_SHARED_SECRET_LEN]);

/* --------------------------------------------------------------------- HQC */

enum { CRY_HQC_1 = 1, CRY_HQC_3 = 3, CRY_HQC_5 = 5 };

#define CRY_HQC_SEED_LEN 32            /* also the decapsulation key */
#define CRY_HQC_SALT_LEN 16
#define CRY_HQC_SHARED_SECRET_LEN 32

typedef struct cry_hqc_public_key cry_hqc_public_key;
typedef struct cry_hqc_private_key cry_hqc_private_key;

size_t cry_hqc_public_key_len(int set);
size_t cry_hqc_private_key_len(int set);
size_t cry_hqc_ciphertext_len(int set);
size_t cry_hqc_message_len(int set); /* 16, 24 or 32 */

int cry_hqc_keygen(int set, const uint8_t seed[CRY_HQC_SEED_LEN],
                   cry_hqc_public_key **public_key,
                   cry_hqc_private_key **private_key);

int cry_hqc_public_key_from_bytes(int set, const uint8_t *bytes, size_t len,
                                  cry_hqc_public_key **out);
int cry_hqc_private_key_from_bytes(int set, const uint8_t *bytes, size_t len,
                                   cry_hqc_private_key **out);
/* The encapsulation key of a decapsulation key, as a new handle. */
int cry_hqc_private_key_public_key(const cry_hqc_private_key *private_key,
                                   cry_hqc_public_key **out);

int cry_hqc_public_key_set(const cry_hqc_public_key *key);
size_t cry_hqc_public_key_encoded_len(const cry_hqc_public_key *key);
int cry_hqc_public_key_to_bytes(const cry_hqc_public_key *key,
                                uint8_t *out, size_t out_len);
void cry_hqc_public_key_free(cry_hqc_public_key *key);

int cry_hqc_private_key_set(const cry_hqc_private_key *key);
size_t cry_hqc_private_key_encoded_len(const cry_hqc_private_key *key);
int cry_hqc_private_key_to_bytes(const cry_hqc_private_key *key,
                                 uint8_t *out, size_t out_len);
void cry_hqc_private_key_free(cry_hqc_private_key *key);

/* HQC-KEM.Encaps. message is the secret random value m of
 * cry_hqc_message_len(set) bytes, NOT application data; it and the salt
 * must be fresh and uniformly random for every call. */
int cry_hqc_encaps(const cry_hqc_public_key *public_key,
                   const uint8_t *message, size_t message_len,
                   const uint8_t salt[CRY_HQC_SALT_LEN],
                   uint8_t *ciphertext, size_t ciphertext_len,
                   uint8_t shared_secret[CRY_HQC_SHARED_SECRET_LEN]);
/* HQC-KEM.Decaps, with implicit rejection as for ML-KEM. The complete
 * operation is variable-time in the key; see POSTQUANTUM.md. */
int cry_hqc_decaps(const cry_hqc_private_key *private_key,
                   const uint8_t *ciphertext, size_t ciphertext_len,
                   uint8_t shared_secret[CRY_HQC_SHARED_SECRET_LEN]);

/* ------------------------------------------------------------------ ML-DSA */

enum { CRY_MLDSA_44 = 44, CRY_MLDSA_65 = 65, CRY_MLDSA_87 = 87 };

#define CRY_MLDSA_SEED_LEN 32
#define CRY_MLDSA_RANDOMNESS_LEN 32
#define CRY_MLDSA_CONTEXT_MAX 255

typedef struct cry_mldsa_public_key cry_mldsa_public_key;
typedef struct cry_mldsa_private_key cry_mldsa_private_key;

size_t cry_mldsa_public_key_len(int set);
size_t cry_mldsa_private_key_len(int set);
size_t cry_mldsa_signature_len(int set);

/* ML-DSA.KeyGen_internal (Algorithm 6) on a 32-byte random seed. */
int cry_mldsa_keygen(int set, const uint8_t seed[CRY_MLDSA_SEED_LEN],
                     cry_mldsa_public_key **public_key,
                     cry_mldsa_private_key **private_key);

int cry_mldsa_public_key_from_bytes(int set, const uint8_t *bytes, size_t len,
                                    cry_mldsa_public_key **out);
int cry_mldsa_private_key_from_bytes(int set, const uint8_t *bytes, size_t len,
                                     cry_mldsa_private_key **out);

int cry_mldsa_public_key_set(const cry_mldsa_public_key *key);
size_t cry_mldsa_public_key_encoded_len(const cry_mldsa_public_key *key);
int cry_mldsa_public_key_to_bytes(const cry_mldsa_public_key *key,
                                  uint8_t *out, size_t out_len);
void cry_mldsa_public_key_free(cry_mldsa_public_key *key);

int cry_mldsa_private_key_set(const cry_mldsa_private_key *key);
size_t cry_mldsa_private_key_encoded_len(const cry_mldsa_private_key *key);
int cry_mldsa_private_key_to_bytes(const cry_mldsa_private_key *key,
                                   uint8_t *out, size_t out_len);
void cry_mldsa_private_key_free(cry_mldsa_private_key *key);

/* ML-DSA.Sign (Algorithm 2). randomness is 32 bytes: fresh random bytes give
 * the hedged variant, 32 zero bytes the deterministic one. The context may
 * be empty (NULL, 0). */
int cry_mldsa_sign(const cry_mldsa_private_key *private_key,
                   const uint8_t *message, size_t message_len,
                   const uint8_t *context, size_t context_len,
                   const uint8_t randomness[CRY_MLDSA_RANDOMNESS_LEN],
                   uint8_t *signature, size_t signature_len);
/* ML-DSA.Verify (Algorithm 3): CRY_OK, or CRY_ERR_VERIFY for a signature of
 * the wrong length, a malformed one, or one that does not verify. */
int cry_mldsa_verify(const cry_mldsa_public_key *public_key,
                     const uint8_t *message, size_t message_len,
                     const uint8_t *context, size_t context_len,
                     const uint8_t *signature, size_t signature_len);

/* --------------------------------------------------------------------- UOV */

enum { CRY_UOV_IP = 1, CRY_UOV_IS = 2, CRY_UOV_III = 3, CRY_UOV_V = 5 };

/* Which forms one key pair is stored in (specification section 3.2.4). */
enum {
    CRY_UOV_CLASSIC = 0, /* expanded public key, expanded secret key */
    CRY_UOV_PKC = 1,     /* compressed public key, expanded secret key */
    CRY_UOV_PKC_SKC = 2  /* compressed public key, 32-byte secret key */
};

#define CRY_UOV_SEED_LEN 32
#define CRY_UOV_SALT_LEN 16

typedef struct cry_uov_public_key cry_uov_public_key;
typedef struct cry_uov_private_key cry_uov_private_key;

size_t cry_uov_public_key_len(int set, int variant);
size_t cry_uov_private_key_len(int set, int variant);
size_t cry_uov_signature_len(int set);

int cry_uov_keygen(int set, int variant, const uint8_t seed[CRY_UOV_SEED_LEN],
                   cry_uov_public_key **public_key,
                   cry_uov_private_key **private_key);

/* Either form of the key; the length says which. */
int cry_uov_public_key_from_bytes(int set, const uint8_t *bytes, size_t len,
                                  cry_uov_public_key **out);
int cry_uov_private_key_from_bytes(int set, const uint8_t *bytes, size_t len,
                                   cry_uov_private_key **out);

/* New handles in another form; the argument is unchanged. */
int cry_uov_public_key_expand(const cry_uov_public_key *public_key,
                              cry_uov_public_key **out);
int cry_uov_private_key_expand(const cry_uov_private_key *private_key,
                               cry_uov_private_key **out);
int cry_uov_private_key_compact(const cry_uov_private_key *private_key,
                                cry_uov_private_key **out);

int cry_uov_public_key_set(const cry_uov_public_key *key);
size_t cry_uov_public_key_encoded_len(const cry_uov_public_key *key);
int cry_uov_public_key_to_bytes(const cry_uov_public_key *key,
                                uint8_t *out, size_t out_len);
void cry_uov_public_key_free(cry_uov_public_key *key);

int cry_uov_private_key_set(const cry_uov_private_key *key);
size_t cry_uov_private_key_encoded_len(const cry_uov_private_key *key);
int cry_uov_private_key_to_bytes(const cry_uov_private_key *key,
                                 uint8_t *out, size_t out_len);
void cry_uov_private_key_free(cry_uov_private_key *key);

/* UOV.Sign; the 16-byte salt must be fresh and uniformly random for every
 * signature. */
int cry_uov_sign(const cry_uov_private_key *private_key,
                 const uint8_t *message, size_t message_len,
                 const uint8_t salt[CRY_UOV_SALT_LEN],
                 uint8_t *signature, size_t signature_len);
/* UOV.Verify: CRY_OK or CRY_ERR_VERIFY. */
int cry_uov_verify(const cry_uov_public_key *public_key,
                   const uint8_t *message, size_t message_len,
                   const uint8_t *signature, size_t signature_len);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* CRYPTOGRAPHY_H */
