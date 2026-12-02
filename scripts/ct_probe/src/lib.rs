//! The crate's constant-time claims, each behind a symbol of its own.
//!
//! `scripts/ct_codegen.sh` reads the release assembly of these functions and
//! lists the conditional branches in each and the loads that index constant
//! data by a register. Outside the result/refusal and sampling exceptions
//! documented in that script, branches and indices must depend only on public
//! values such as lengths and loop counts. In particular, HQC's
//! private-vector sampling remains key-dependent; a passing budget does not
//! make the complete operation constant time.

use cryptography::modes::chacha20_poly1305::ChaCha20Poly1305;
use cryptography::vt::{
    Ed25519, Ed25519PrivateKey, Ed25519PublicKey, Ed25519Signature, Hqc, HqcCiphertext,
    HqcPrivateKey, HqcSharedSecret, MlKem, MlKemCiphertext, MlKemPrivateKey, MlKemSharedSecret,
    NtruHps509, NtruHps509Ciphertext, NtruHps509PrivateKey, NtruHps509SharedSecret, Uov,
    UovPrivateKey, UovSignature, X25519PrivateKey, X25519PublicKey, X448PrivateKey, X448PublicKey,
    X25519, X448,
};
use cryptography::{
    Aes128Ct, Aes192Ct, Aes256Ct, Camellia128Ct, Camellia192Ct, Camellia256Ct, Cast128Ct, ChaCha20,
    Csprng, DesCt, DesKeyError, GrasshopperCt, Hmac, MagmaCt, Present128Ct, Present80Ct, SeedCt,
    Serpent128, Serpent192, Serpent256, Sha256, Sm4Ct, Snow3gCt, TripleDesCt, Twofish128Ct,
    Twofish192Ct, Twofish256Ct, Zuc128Ct,
};

/// Verify `tag` over `data` under `key`: the shortest public path to
/// `ct::constant_time_eq_mask`, which every MAC and AEAD tag check uses.
#[inline(never)]
#[no_mangle]
pub extern "Rust" fn verify_tag(key: &[u8], data: &[u8], tag: &[u8]) -> bool {
    Hmac::<Sha256>::verify(key, data, tag)
}

/// X25519 over a secret scalar: RFC 7748's Montgomery ladder, whose claim is a
/// fixed schedule with mask-driven swaps.
#[inline(never)]
#[no_mangle]
pub extern "Rust" fn x25519_scalar_mult(scalar: &[u8; 32], point: &[u8; 32]) -> [u8; 32] {
    X25519::scalar_mult(scalar, point)
}

/// X448 over a secret scalar, the same claim on Curve448.
#[inline(never)]
#[no_mangle]
pub extern "Rust" fn x448_scalar_mult(scalar: &[u8; 56], point: &[u8; 56]) -> [u8; 56] {
    X448::scalar_mult(scalar, point)
}

/// Open an RFC 8439 AEAD message: a complete operation, whose claim is that
/// only the authentication result, the value it returns, decides anything.
#[inline(never)]
#[no_mangle]
pub extern "Rust" fn chacha20poly1305_open(
    aead: &ChaCha20Poly1305,
    nonce: &[u8; 12],
    aad: &[u8],
    data: &mut [u8],
    tag: &[u8; 16],
) -> bool {
    aead.decrypt_in_place(nonce, aad, data, tag)
}

/// A complete X25519 key agreement: the ladder, and RFC 7748 §6.1's refusal of
/// an all-zero shared secret, whose outcome this function returns.
#[inline(never)]
#[no_mangle]
pub extern "Rust" fn x25519_agree(
    secret: &X25519PrivateKey,
    peer: &X25519PublicKey,
) -> Option<[u8; 32]> {
    secret.agree(peer)
}

/// A complete X448 key agreement: the ladder, and the refusal of an all-zero
/// shared secret (RFC 7748 §6.2), whose outcome this function returns.
#[inline(never)]
#[no_mangle]
pub extern "Rust" fn x448_agree(secret: &X448PrivateKey, peer: &X448PublicKey) -> Option<[u8; 56]> {
    secret.agree(peer)
}

/// An Ed25519 signature: the nonce derivation, the fixed-base comb over the
/// secret nonce, and the response modulo `L`. The claim is that no branch and
/// no memory index depends on the nonce or the private scalar; the message
/// length, which the hashes take, is public.
#[inline(never)]
#[no_mangle]
pub extern "Rust" fn ed25519_sign(key: &Ed25519PrivateKey, message: &[u8]) -> Ed25519Signature {
    key.sign_message(message)
}

/// Ed25519 key derivation from a seed (RFC 8032 §5.1.5): SHA-512 of the seed,
/// the clamped scalar and the fixed-base comb over it. The claim is that no
/// branch and no memory index depends on the seed or the scalar; the public
/// key, which the function returns, is public.
#[inline(never)]
#[no_mangle]
pub extern "Rust" fn ed25519_from_seed(seed: [u8; 32]) -> (Ed25519PublicKey, Ed25519PrivateKey) {
    Ed25519::from_seed(seed)
}

/// The generator `ed25519_generate` draws its seed from: it copies the
/// caller's 32 bytes out, so the claim reads key generation and not a DRBG.
pub struct SeedSource<'a>(pub &'a [u8; 32]);

impl Csprng for SeedSource<'_> {
    fn fill_bytes(&mut self, out: &mut [u8]) {
        out.copy_from_slice(self.0);
    }
}

/// Ed25519 key generation: a seed drawn from the generator, then the
/// derivation of `ed25519_from_seed`, with the same claim.
#[inline(never)]
#[no_mangle]
pub extern "Rust" fn ed25519_generate(
    rng: &mut SeedSource<'_>,
) -> (Ed25519PublicKey, Ed25519PrivateKey) {
    Ed25519::generate(rng)
}

// The block ciphers' constant-time types. Each has three claims: the key
// schedule, with the key secret, and one block in each direction under a keyed
// instance, with the schedule and the block secret. No branch and no index
// into constant data depends on a secret in any of them, apart from the key
// refusals of DES and TDEA named below.

/// The key-schedule probe of a type whose `new` takes a fixed-length key and
/// cannot fail.
macro_rules! key_schedule_probe {
    ($Cipher:ty, $key_bytes:literal, $new:ident) => {
        #[inline(never)]
        #[no_mangle]
        pub extern "Rust" fn $new(key: &[u8; $key_bytes]) -> $Cipher {
            <$Cipher>::new(key)
        }
    };
}

/// The two block probes of a type, under an instance that is already keyed.
macro_rules! block_probes {
    ($Cipher:ty, $block_bytes:literal, $encrypt:ident, $decrypt:ident) => {
        #[inline(never)]
        #[no_mangle]
        pub extern "Rust" fn $encrypt(
            cipher: &$Cipher,
            block: &[u8; $block_bytes],
        ) -> [u8; $block_bytes] {
            cipher.encrypt_block(block)
        }

        #[inline(never)]
        #[no_mangle]
        pub extern "Rust" fn $decrypt(
            cipher: &$Cipher,
            block: &[u8; $block_bytes],
        ) -> [u8; $block_bytes] {
            cipher.decrypt_block(block)
        }
    };
}

key_schedule_probe!(Aes128Ct, 16, aes128_ct_new);
block_probes!(
    Aes128Ct,
    16,
    aes128_ct_encrypt_block,
    aes128_ct_decrypt_block
);
key_schedule_probe!(Aes192Ct, 24, aes192_ct_new);
block_probes!(
    Aes192Ct,
    16,
    aes192_ct_encrypt_block,
    aes192_ct_decrypt_block
);
key_schedule_probe!(Aes256Ct, 32, aes256_ct_new);
block_probes!(
    Aes256Ct,
    16,
    aes256_ct_encrypt_block,
    aes256_ct_decrypt_block
);

key_schedule_probe!(Camellia128Ct, 16, camellia128_ct_new);
block_probes!(
    Camellia128Ct,
    16,
    camellia128_ct_encrypt_block,
    camellia128_ct_decrypt_block
);
key_schedule_probe!(Camellia192Ct, 24, camellia192_ct_new);
block_probes!(
    Camellia192Ct,
    16,
    camellia192_ct_encrypt_block,
    camellia192_ct_decrypt_block
);
key_schedule_probe!(Camellia256Ct, 32, camellia256_ct_new);
block_probes!(
    Camellia256Ct,
    16,
    camellia256_ct_encrypt_block,
    camellia256_ct_decrypt_block
);

/// CAST-128's key schedule at every key length of RFC 2144 §2.5, 5 to 16
/// bytes: the length is public and selects 12 or 16 rounds.
#[inline(never)]
#[no_mangle]
pub extern "Rust" fn cast128_ct_new(key: &[u8]) -> Cast128Ct {
    Cast128Ct::with_key_bytes(key)
}
block_probes!(
    Cast128Ct,
    8,
    cast128_ct_encrypt_block,
    cast128_ct_decrypt_block
);

/// DES's key schedule. The constructor refuses a weak or semi-weak key
/// (SP 800-67 Rev. 2 §3.3.2), so the probe carries that refusal's branch: an
/// exception to the claim, whose outcome the constructor returns.
#[inline(never)]
#[no_mangle]
pub extern "Rust" fn des_ct_new(key: &[u8; 8]) -> Result<DesCt, DesKeyError> {
    DesCt::new(key)
}
block_probes!(DesCt, 8, des_ct_encrypt_block, des_ct_decrypt_block);

/// TDEA's key schedule under keying option 1. The constructor refuses a weak
/// or semi-weak component and two equal components (SP 800-67 Rev. 2 §3.1,
/// §3.3.2): the same exception as `des_ct_new`.
#[inline(never)]
#[no_mangle]
pub extern "Rust" fn tdea3_ct_new(key: &[u8; 24]) -> Result<TripleDesCt, DesKeyError> {
    TripleDesCt::new_3key(key)
}

/// TDEA's key schedule under keying option 2, with the refusals of
/// `tdea3_ct_new`.
#[inline(never)]
#[no_mangle]
pub extern "Rust" fn tdea2_ct_new(key: &[u8; 16]) -> Result<TripleDesCt, DesKeyError> {
    TripleDesCt::new_2key(key)
}
block_probes!(TripleDesCt, 8, tdea_ct_encrypt_block, tdea_ct_decrypt_block);

key_schedule_probe!(GrasshopperCt, 32, grasshopper_ct_new);
block_probes!(
    GrasshopperCt,
    16,
    grasshopper_ct_encrypt_block,
    grasshopper_ct_decrypt_block
);

key_schedule_probe!(MagmaCt, 32, magma_ct_new);
block_probes!(MagmaCt, 8, magma_ct_encrypt_block, magma_ct_decrypt_block);

key_schedule_probe!(Present80Ct, 10, present80_ct_new);
block_probes!(
    Present80Ct,
    8,
    present80_ct_encrypt_block,
    present80_ct_decrypt_block
);
key_schedule_probe!(Present128Ct, 16, present128_ct_new);
block_probes!(
    Present128Ct,
    8,
    present128_ct_encrypt_block,
    present128_ct_decrypt_block
);

key_schedule_probe!(SeedCt, 16, seed_ct_new);
block_probes!(SeedCt, 16, seed_ct_encrypt_block, seed_ct_decrypt_block);

key_schedule_probe!(Sm4Ct, 16, sm4_ct_new);
block_probes!(Sm4Ct, 16, sm4_ct_encrypt_block, sm4_ct_decrypt_block);

key_schedule_probe!(Twofish128Ct, 16, twofish128_ct_new);
block_probes!(
    Twofish128Ct,
    16,
    twofish128_ct_encrypt_block,
    twofish128_ct_decrypt_block
);
key_schedule_probe!(Twofish192Ct, 24, twofish192_ct_new);
block_probes!(
    Twofish192Ct,
    16,
    twofish192_ct_encrypt_block,
    twofish192_ct_decrypt_block
);
key_schedule_probe!(Twofish256Ct, 32, twofish256_ct_new);
block_probes!(
    Twofish256Ct,
    16,
    twofish256_ct_encrypt_block,
    twofish256_ct_decrypt_block
);

// Serpent's bitsliced rounds index no table, so its `Ct` names are aliases of
// these types.
key_schedule_probe!(Serpent128, 16, serpent128_new);
block_probes!(
    Serpent128,
    16,
    serpent128_encrypt_block,
    serpent128_decrypt_block
);
key_schedule_probe!(Serpent192, 24, serpent192_new);
block_probes!(
    Serpent192,
    16,
    serpent192_encrypt_block,
    serpent192_decrypt_block
);
key_schedule_probe!(Serpent256, 32, serpent256_new);
block_probes!(
    Serpent256,
    16,
    serpent256_encrypt_block,
    serpent256_decrypt_block
);

// The word-oriented stream ciphers' constant-time types. Each has two claims:
// initialisation, with the key and the IV secret, and keystream generation
// over a caller's buffer, with the state secret and the length public.

macro_rules! stream_cipher_probes {
    ($Cipher:ty, $new:ident, $fill:ident) => {
        #[inline(never)]
        #[no_mangle]
        pub extern "Rust" fn $new(key: &[u8; 16], iv: &[u8; 16]) -> $Cipher {
            <$Cipher>::new(key, iv)
        }

        #[inline(never)]
        #[no_mangle]
        pub extern "Rust" fn $fill(cipher: &mut $Cipher, data: &mut [u8]) {
            cipher.fill(data);
        }
    };
}

stream_cipher_probes!(Snow3gCt, snow3g_ct_new, snow3g_ct_fill);
stream_cipher_probes!(Zuc128Ct, zuc128_ct_new, zuc128_ct_fill);

/// The ChaCha20 keystream over a caller's buffer, whose claim is that only
/// lengths decide anything. The AEAD's other half, the Poly1305 MAC, makes
/// the same claim; `scripts/ct_codegen.sh` reads it from the library's own
/// `poly1305_mac` symbol, so it has no wrapper here.
#[inline(never)]
#[no_mangle]
pub extern "Rust" fn chacha20_keystream(key: &[u8; 32], nonce: &[u8; 12], data: &mut [u8]) {
    ChaCha20::new(key, nonce).apply_keystream(data);
}

/// ML-KEM decapsulation, including the implicit rejection of FIPS 203
/// Algorithm 18, lines 9–11: the shared secret is selected under a mask, and
/// the selection must not become a branch on whether the ciphertext was well
/// formed.
#[inline(never)]
#[no_mangle]
pub extern "Rust" fn ml_kem_decaps(
    key: &MlKemPrivateKey,
    ciphertext: &MlKemCiphertext,
) -> Option<MlKemSharedSecret> {
    MlKem::decaps(key, ciphertext)
}

/// An NTRU round-3 KEM decapsulation: like ML-KEM's, its implicit rejection
/// selects the shared secret under a mask.
#[inline(never)]
#[no_mangle]
pub extern "Rust" fn ntru_hps509_decaps(
    key: &NtruHps509PrivateKey,
    ciphertext: &NtruHps509Ciphertext,
) -> NtruHps509SharedSecret {
    NtruHps509::decaps(key, ciphertext)
}

/// UOV signing: the vinegar vector, the linear system [L | t − y] and its
/// elimination, whose claim is that only lengths, loop counts, the key's form
/// and parameter set, and whether the system was singular decide anything.
#[inline(never)]
#[no_mangle]
pub extern "Rust" fn uov_sign(
    key: &UovPrivateKey,
    message: &[u8],
    salt: &[u8; 16],
) -> Option<UovSignature> {
    Uov::sign_with_salt(key, message, salt)
}

/// HQC decapsulation: the decapsulation key's x and y, the product u·y, both
/// decoders of §3.5, the re-encryption, and the choice of K′ or K̄, whose
/// claim is that only lengths, loop counts and the documented rejections of
/// SampleSupport1 decide anything.
#[inline(never)]
#[no_mangle]
pub extern "Rust" fn hqc_decaps(
    key: &HqcPrivateKey,
    ciphertext: &HqcCiphertext,
) -> Option<HqcSharedSecret> {
    Hqc::decaps(key, ciphertext)
}
