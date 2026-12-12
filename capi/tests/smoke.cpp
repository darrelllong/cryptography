// A C++17 program against cryptography.hpp: the same exchanges as smoke.c
// through the RAII wrapper. Random inputs are fixed so that the test
// repeats; a real caller draws them from the operating system.
#include <cstdio>
#include <cstdlib>
#include <numeric>

#include "cryptography.hpp"

#define CHECK(cond)                                                          \
    do {                                                                     \
        if (!(cond)) {                                                       \
            std::fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #cond);  \
            std::exit(1);                                                    \
        }                                                                    \
    } while (0)

namespace c = cryptography;

template <std::size_t N>
static std::array<std::uint8_t, N> fixed(std::uint8_t start) {
    std::array<std::uint8_t, N> out;
    std::iota(out.begin(), out.end(), start);
    return out;
}

template <typename F>
static int code_of(F &&call) {
    try {
        call();
    } catch (const c::error &e) {
        return e.code();
    }
    return CRY_OK;
}

int main() {
    for (auto set : {c::mlkem::set::mlkem512, c::mlkem::set::mlkem768, c::mlkem::set::mlkem1024}) {
        auto keys = c::mlkem::keygen(set, fixed<64>(1));
        c::mlkem::public_key peer(set, keys.pub.to_bytes());
        auto sent = peer.encaps(fixed<32>(2));
        CHECK(keys.priv.decaps(sent.ciphertext) == sent.secret);

        // A stored private key is read back with fresh randomness for its check.
        c::mlkem::private_key stored(set, keys.priv.to_bytes(), fixed<32>(3));
        CHECK(stored.parameter_set() == set);
        CHECK(stored.decaps(sent.ciphertext) == sent.secret);

        sent.ciphertext[0] ^= 1;
        CHECK(keys.priv.decaps(sent.ciphertext) != sent.secret);
        sent.ciphertext.pop_back();
        CHECK(code_of([&] { keys.priv.decaps(sent.ciphertext); }) == CRY_ERR_LENGTH);
    }

    for (auto set : {c::hqc::set::hqc1, c::hqc::set::hqc3, c::hqc::set::hqc5}) {
        auto seed = fixed<32>(4);
        auto keys = c::hqc::keygen(set, seed);
        c::bytes m(c::hqc::message_len(set), 0x5a);
        auto sent = keys.pub.encaps(m, fixed<16>(5));
        c::hqc::private_key stored(set, seed);
        CHECK(stored.decaps(sent.ciphertext) == sent.secret);
        CHECK(stored.public_key().to_bytes() == keys.pub.to_bytes());
        m.push_back(0);
        CHECK(code_of([&] { keys.pub.encaps(m, fixed<16>(5)); }) == CRY_ERR_LENGTH);
    }

    for (auto set : {c::mldsa::set::mldsa44, c::mldsa::set::mldsa65, c::mldsa::set::mldsa87}) {
        auto keys = c::mldsa::keygen(set, fixed<32>(6));
        auto sig = keys.priv.sign("a message", fixed<32>(7), "smoke.cpp");
        CHECK(keys.pub.verify("a message", sig, "smoke.cpp"));
        CHECK(!keys.pub.verify("a message", sig));
        CHECK(!keys.pub.verify("another message", sig, "smoke.cpp"));
        c::mldsa::public_key peer(set, keys.pub.to_bytes());
        CHECK(peer.verify("a message", sig, "smoke.cpp"));
        c::bytes long_context(256);
        CHECK(code_of([&] { keys.pub.verify("a message", sig, long_context); }) == CRY_ERR_CONTEXT);
    }

    for (auto set : {c::uov::set::ip, c::uov::set::is, c::uov::set::iii, c::uov::set::v}) {
        auto keys = c::uov::keygen(set, c::uov::variant::pkc_skc, fixed<32>(8));
        CHECK(keys.priv.to_bytes().size() == 32);
        auto sig = keys.priv.sign("a message", fixed<16>(9));
        CHECK(keys.pub.verify("a message", sig));
        // One key pair in every form: the expanded keys agree.
        CHECK(keys.priv.expand().sign("a message", fixed<16>(9)) == sig);
        CHECK(keys.pub.expand().verify("a message", sig));
        sig[0] ^= 1;
        CHECK(!keys.pub.verify("a message", sig));
    }

    // A moved-from key refuses instead of dereferencing null.
    auto keys = c::mldsa::keygen(c::mldsa::set::mldsa44, fixed<32>(1));
    auto moved = std::move(keys.priv);
    CHECK(code_of([&] { keys.priv.to_bytes(); }) == CRY_ERR_NULL);
    CHECK(code_of([] { c::mlkem::public_key(c::mlkem::set::mlkem512, c::bytes(3)); }) == CRY_ERR_LENGTH);

    std::printf("smoke.cpp: ok (cryptography-rs %s)\n", c::version().c_str());
    return 0;
}
