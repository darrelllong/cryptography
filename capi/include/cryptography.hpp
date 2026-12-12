// cryptography.hpp: C++17 wrapper over cryptography.h. Header-only.
//
// Keys are move-only objects that release their handle in the destructor.
// Byte strings are std::vector<std::uint8_t>; fixed-length random inputs and
// shared secrets are std::array. A failed call throws cryptography::error,
// which carries the CRY_ERR_* code. verify() alone returns bool, and throws
// only for a misuse such as an overlong context.
//
// As in the C interface, every random input is the caller's, drawn fresh
// from the operating system, and the buffers returned (shared secrets,
// encoded private keys) are the caller's to wipe.
#ifndef CRYPTOGRAPHY_HPP
#define CRYPTOGRAPHY_HPP

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "cryptography.h"

namespace cryptography {

using bytes = std::vector<std::uint8_t>;
using seed32 = std::array<std::uint8_t, 32>;
using seed64 = std::array<std::uint8_t, 64>;
using salt16 = std::array<std::uint8_t, 16>;
using shared_secret = std::array<std::uint8_t, 32>;

// A borrowed byte string: any vector, array, string or pointer and length.
class view {
public:
    view() = default;
    view(const std::uint8_t *data, std::size_t size) : data_(data), size_(size) {}
    view(const bytes &b) : data_(b.data()), size_(b.size()) {}
    template <std::size_t N>
    view(const std::array<std::uint8_t, N> &a) : data_(a.data()), size_(N) {}
    view(std::string_view s)
        : data_(reinterpret_cast<const std::uint8_t *>(s.data())), size_(s.size()) {}
    view(const char *s) : view(std::string_view(s)) {}
    const std::uint8_t *data() const { return data_; }
    std::size_t size() const { return size_; }

private:
    const std::uint8_t *data_ = nullptr;
    std::size_t size_ = 0;
};

class error : public std::runtime_error {
public:
    explicit error(int code) : std::runtime_error(describe(code)), code_(code) {}
    int code() const { return code_; }

    static const char *describe(int code) {
        switch (code) {
        case CRY_OK: return "cryptography: success";
        case CRY_ERR_NULL: return "cryptography: null pointer";
        case CRY_ERR_PARAMETER_SET: return "cryptography: unknown parameter set";
        case CRY_ERR_LENGTH: return "cryptography: wrong length";
        case CRY_ERR_ENCODING: return "cryptography: key refused";
        case CRY_ERR_VERIFY: return "cryptography: signature does not verify";
        case CRY_ERR_SIGN: return "cryptography: signing gave up";
        case CRY_ERR_CONTEXT: return "cryptography: context longer than 255 bytes";
        default: return "cryptography: internal fault";
        }
    }

private:
    int code_;
};

inline std::string version() { return cry_version(); }

namespace detail {

inline void check(int code) {
    if (code != CRY_OK) throw error(code);
}

// A handle of C type T released by Free.
template <typename T, void (*Free)(T *)>
class handle {
public:
    handle() = default;
    explicit handle(T *raw) : raw_(raw) {}
    T *get() const {
        if (!raw_) throw error(CRY_ERR_NULL);
        return raw_.get();
    }
    explicit operator bool() const { return static_cast<bool>(raw_); }

private:
    struct deleter {
        void operator()(T *p) const { Free(p); }
    };
    std::unique_ptr<T, deleter> raw_;
};

template <typename T, typename Len, typename To>
bytes encode(const T *key, Len len, To to) {
    bytes out(len(key));
    check(to(key, out.data(), out.size()));
    return out;
}

} // namespace detail

// ------------------------------------------------------------------ ML-KEM

namespace mlkem {

enum class set : int { mlkem512 = CRY_MLKEM_512, mlkem768 = CRY_MLKEM_768, mlkem1024 = CRY_MLKEM_1024 };

struct encapsulation {
    bytes ciphertext;
    shared_secret secret;
};

class public_key {
public:
    public_key() = default;
    public_key(set s, view encoded) {
        cry_mlkem_public_key *raw = nullptr;
        detail::check(cry_mlkem_public_key_from_bytes(static_cast<int>(s), encoded.data(),
                                                      encoded.size(), &raw));
        h_ = handle_type(raw);
    }
    set parameter_set() const { return static_cast<set>(cry_mlkem_public_key_set(h_.get())); }
    bytes to_bytes() const {
        return detail::encode(h_.get(), cry_mlkem_public_key_encoded_len,
                              cry_mlkem_public_key_to_bytes);
    }
    // randomness: 32 fresh random bytes.
    encapsulation encaps(const seed32 &randomness) const {
        encapsulation out;
        out.ciphertext.resize(cry_mlkem_ciphertext_len(static_cast<int>(parameter_set())));
        detail::check(cry_mlkem_encaps(h_.get(), randomness.data(), out.ciphertext.data(),
                                       out.ciphertext.size(), out.secret.data()));
        return out;
    }

private:
    using handle_type = detail::handle<cry_mlkem_public_key, cry_mlkem_public_key_free>;
    explicit public_key(cry_mlkem_public_key *raw) : h_(raw) {}
    handle_type h_;
    friend struct key_pair;
    friend struct key_pair keygen(set, const seed64 &);
};

class private_key {
public:
    private_key() = default;
    // check_randomness: 32 fresh random bytes for the consistency test.
    private_key(set s, view encoded, const seed32 &check_randomness) {
        cry_mlkem_private_key *raw = nullptr;
        detail::check(cry_mlkem_private_key_from_bytes(static_cast<int>(s), encoded.data(),
                                                       encoded.size(), check_randomness.data(),
                                                       &raw));
        h_ = handle_type(raw);
    }
    set parameter_set() const { return static_cast<set>(cry_mlkem_private_key_set(h_.get())); }
    bytes to_bytes() const {
        return detail::encode(h_.get(), cry_mlkem_private_key_encoded_len,
                              cry_mlkem_private_key_to_bytes);
    }
    shared_secret decaps(view ciphertext) const {
        shared_secret out;
        detail::check(cry_mlkem_decaps(h_.get(), ciphertext.data(), ciphertext.size(), out.data()));
        return out;
    }

private:
    using handle_type = detail::handle<cry_mlkem_private_key, cry_mlkem_private_key_free>;
    explicit private_key(cry_mlkem_private_key *raw) : h_(raw) {}
    handle_type h_;
    friend struct key_pair keygen(set, const seed64 &);
};

struct key_pair {
    public_key pub;
    private_key priv;
};

// seed: 64 fresh random bytes.
inline key_pair keygen(set s, const seed64 &seed) {
    cry_mlkem_public_key *pk = nullptr;
    cry_mlkem_private_key *sk = nullptr;
    detail::check(cry_mlkem_keygen(static_cast<int>(s), seed.data(), &pk, &sk));
    return key_pair{public_key(pk), private_key(sk)};
}

} // namespace mlkem

// --------------------------------------------------------------------- HQC

namespace hqc {

enum class set : int { hqc1 = CRY_HQC_1, hqc3 = CRY_HQC_3, hqc5 = CRY_HQC_5 };

struct encapsulation {
    bytes ciphertext;
    shared_secret secret;
};

inline std::size_t message_len(set s) { return cry_hqc_message_len(static_cast<int>(s)); }

class public_key {
public:
    public_key() = default;
    public_key(set s, view encoded) {
        cry_hqc_public_key *raw = nullptr;
        detail::check(cry_hqc_public_key_from_bytes(static_cast<int>(s), encoded.data(),
                                                    encoded.size(), &raw));
        h_ = handle_type(raw);
    }
    set parameter_set() const { return static_cast<set>(cry_hqc_public_key_set(h_.get())); }
    bytes to_bytes() const {
        return detail::encode(h_.get(), cry_hqc_public_key_encoded_len,
                              cry_hqc_public_key_to_bytes);
    }
    // message: message_len(set) fresh secret random bytes, not application
    // data. salt: 16 fresh random bytes.
    encapsulation encaps(view message, const salt16 &salt) const {
        encapsulation out;
        out.ciphertext.resize(cry_hqc_ciphertext_len(static_cast<int>(parameter_set())));
        detail::check(cry_hqc_encaps(h_.get(), message.data(), message.size(), salt.data(),
                                     out.ciphertext.data(), out.ciphertext.size(),
                                     out.secret.data()));
        return out;
    }

private:
    using handle_type = detail::handle<cry_hqc_public_key, cry_hqc_public_key_free>;
    explicit public_key(cry_hqc_public_key *raw) : h_(raw) {}
    handle_type h_;
    friend class private_key;
    friend struct key_pair keygen(set, const seed32 &);
};

class private_key {
public:
    private_key() = default;
    private_key(set s, view encoded) {
        cry_hqc_private_key *raw = nullptr;
        detail::check(cry_hqc_private_key_from_bytes(static_cast<int>(s), encoded.data(),
                                                     encoded.size(), &raw));
        h_ = handle_type(raw);
    }
    set parameter_set() const { return static_cast<set>(cry_hqc_private_key_set(h_.get())); }
    bytes to_bytes() const {
        return detail::encode(h_.get(), cry_hqc_private_key_encoded_len,
                              cry_hqc_private_key_to_bytes);
    }
    hqc::public_key public_key() const {
        cry_hqc_public_key *raw = nullptr;
        detail::check(cry_hqc_private_key_public_key(h_.get(), &raw));
        return hqc::public_key(raw);
    }
    shared_secret decaps(view ciphertext) const {
        shared_secret out;
        detail::check(cry_hqc_decaps(h_.get(), ciphertext.data(), ciphertext.size(), out.data()));
        return out;
    }

private:
    using handle_type = detail::handle<cry_hqc_private_key, cry_hqc_private_key_free>;
    explicit private_key(cry_hqc_private_key *raw) : h_(raw) {}
    handle_type h_;
    friend struct key_pair keygen(set, const seed32 &);
};

struct key_pair {
    public_key pub;
    private_key priv;
};

// seed: 32 fresh random bytes; it is also the decapsulation key.
inline key_pair keygen(set s, const seed32 &seed) {
    cry_hqc_public_key *pk = nullptr;
    cry_hqc_private_key *sk = nullptr;
    detail::check(cry_hqc_keygen(static_cast<int>(s), seed.data(), &pk, &sk));
    return key_pair{public_key(pk), private_key(sk)};
}

} // namespace hqc

// ------------------------------------------------------------------ ML-DSA

namespace mldsa {

enum class set : int { mldsa44 = CRY_MLDSA_44, mldsa65 = CRY_MLDSA_65, mldsa87 = CRY_MLDSA_87 };

class public_key {
public:
    public_key() = default;
    public_key(set s, view encoded) {
        cry_mldsa_public_key *raw = nullptr;
        detail::check(cry_mldsa_public_key_from_bytes(static_cast<int>(s), encoded.data(),
                                                      encoded.size(), &raw));
        h_ = handle_type(raw);
    }
    set parameter_set() const { return static_cast<set>(cry_mldsa_public_key_set(h_.get())); }
    bytes to_bytes() const {
        return detail::encode(h_.get(), cry_mldsa_public_key_encoded_len,
                              cry_mldsa_public_key_to_bytes);
    }
    bool verify(view message, view signature, view context = {}) const {
        int code = cry_mldsa_verify(h_.get(), message.data(), message.size(), context.data(),
                                    context.size(), signature.data(), signature.size());
        if (code == CRY_ERR_VERIFY) return false;
        detail::check(code);
        return true;
    }

private:
    using handle_type = detail::handle<cry_mldsa_public_key, cry_mldsa_public_key_free>;
    explicit public_key(cry_mldsa_public_key *raw) : h_(raw) {}
    handle_type h_;
    friend struct key_pair keygen(set, const seed32 &);
};

class private_key {
public:
    private_key() = default;
    private_key(set s, view encoded) {
        cry_mldsa_private_key *raw = nullptr;
        detail::check(cry_mldsa_private_key_from_bytes(static_cast<int>(s), encoded.data(),
                                                       encoded.size(), &raw));
        h_ = handle_type(raw);
    }
    set parameter_set() const { return static_cast<set>(cry_mldsa_private_key_set(h_.get())); }
    bytes to_bytes() const {
        return detail::encode(h_.get(), cry_mldsa_private_key_encoded_len,
                              cry_mldsa_private_key_to_bytes);
    }
    // randomness: 32 fresh random bytes (hedged) or 32 zero bytes
    // (deterministic).
    bytes sign(view message, const seed32 &randomness, view context = {}) const {
        bytes out(cry_mldsa_signature_len(static_cast<int>(parameter_set())));
        detail::check(cry_mldsa_sign(h_.get(), message.data(), message.size(), context.data(),
                                     context.size(), randomness.data(), out.data(), out.size()));
        return out;
    }

private:
    using handle_type = detail::handle<cry_mldsa_private_key, cry_mldsa_private_key_free>;
    explicit private_key(cry_mldsa_private_key *raw) : h_(raw) {}
    handle_type h_;
    friend struct key_pair keygen(set, const seed32 &);
};

struct key_pair {
    public_key pub;
    private_key priv;
};

// seed: 32 fresh random bytes.
inline key_pair keygen(set s, const seed32 &seed) {
    cry_mldsa_public_key *pk = nullptr;
    cry_mldsa_private_key *sk = nullptr;
    detail::check(cry_mldsa_keygen(static_cast<int>(s), seed.data(), &pk, &sk));
    return key_pair{public_key(pk), private_key(sk)};
}

} // namespace mldsa

// --------------------------------------------------------------------- UOV

namespace uov {

enum class set : int { ip = CRY_UOV_IP, is = CRY_UOV_IS, iii = CRY_UOV_III, v = CRY_UOV_V };
enum class variant : int { classic = CRY_UOV_CLASSIC, pkc = CRY_UOV_PKC, pkc_skc = CRY_UOV_PKC_SKC };

class public_key {
public:
    public_key() = default;
    public_key(set s, view encoded) {
        cry_uov_public_key *raw = nullptr;
        detail::check(cry_uov_public_key_from_bytes(static_cast<int>(s), encoded.data(),
                                                    encoded.size(), &raw));
        h_ = handle_type(raw);
    }
    set parameter_set() const { return static_cast<set>(cry_uov_public_key_set(h_.get())); }
    bytes to_bytes() const {
        return detail::encode(h_.get(), cry_uov_public_key_encoded_len,
                              cry_uov_public_key_to_bytes);
    }
    public_key expand() const {
        cry_uov_public_key *raw = nullptr;
        detail::check(cry_uov_public_key_expand(h_.get(), &raw));
        return public_key(raw);
    }
    bool verify(view message, view signature) const {
        int code = cry_uov_verify(h_.get(), message.data(), message.size(), signature.data(),
                                  signature.size());
        if (code == CRY_ERR_VERIFY) return false;
        detail::check(code);
        return true;
    }

private:
    using handle_type = detail::handle<cry_uov_public_key, cry_uov_public_key_free>;
    explicit public_key(cry_uov_public_key *raw) : h_(raw) {}
    handle_type h_;
    friend struct key_pair keygen(set, variant, const seed32 &);
};

class private_key {
public:
    private_key() = default;
    private_key(set s, view encoded) {
        cry_uov_private_key *raw = nullptr;
        detail::check(cry_uov_private_key_from_bytes(static_cast<int>(s), encoded.data(),
                                                     encoded.size(), &raw));
        h_ = handle_type(raw);
    }
    set parameter_set() const { return static_cast<set>(cry_uov_private_key_set(h_.get())); }
    bytes to_bytes() const {
        return detail::encode(h_.get(), cry_uov_private_key_encoded_len,
                              cry_uov_private_key_to_bytes);
    }
    private_key expand() const {
        cry_uov_private_key *raw = nullptr;
        detail::check(cry_uov_private_key_expand(h_.get(), &raw));
        return private_key(raw);
    }
    private_key compact() const {
        cry_uov_private_key *raw = nullptr;
        detail::check(cry_uov_private_key_compact(h_.get(), &raw));
        return private_key(raw);
    }
    // salt: 16 fresh random bytes for every signature.
    bytes sign(view message, const salt16 &salt) const {
        bytes out(cry_uov_signature_len(static_cast<int>(parameter_set())));
        detail::check(cry_uov_sign(h_.get(), message.data(), message.size(), salt.data(),
                                   out.data(), out.size()));
        return out;
    }

private:
    using handle_type = detail::handle<cry_uov_private_key, cry_uov_private_key_free>;
    explicit private_key(cry_uov_private_key *raw) : h_(raw) {}
    handle_type h_;
    friend struct key_pair keygen(set, variant, const seed32 &);
};

struct key_pair {
    public_key pub;
    private_key priv;
};

// seed: 32 fresh random bytes.
inline key_pair keygen(set s, variant v, const seed32 &seed) {
    cry_uov_public_key *pk = nullptr;
    cry_uov_private_key *sk = nullptr;
    detail::check(
        cry_uov_keygen(static_cast<int>(s), static_cast<int>(v), seed.data(), &pk, &sk));
    return key_pair{public_key(pk), private_key(sk)};
}

} // namespace uov

} // namespace cryptography

#endif // CRYPTOGRAPHY_HPP
