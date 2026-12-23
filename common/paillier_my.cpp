#include "paillier_my.h"

#include <algorithm>
#include <limits>
#include <memory>
#include <utility>

#include <openssl/err.h>
#include <openssl/rand.h>

namespace paillier_my {
namespace {

// Reusing one BN_CTX per executing thread avoids thousands of BN_CTX_new/free
// pairs in query creation and response reconstruction.  The requested program
// is single-threaded, while thread_local also makes the helper safe if the code
// is embedded in a larger application later.
class ThreadBNContext {
public:
    ThreadBNContext() : value_(BN_CTX_new()) {
        if (value_ == nullptr) {
            throw OpenSSLError("BN_CTX_new failed");
        }
    }
    ~ThreadBNContext() { BN_CTX_free(value_); }
    BN_CTX* get() noexcept { return value_; }
private:
    BN_CTX* value_;
};

BN_CTX* shared_ctx() {
    thread_local ThreadBNContext context;
    return context.get();
}

std::string openssl_error_string(const std::string& prefix) {
    const unsigned long code = ERR_get_error();
    if (code == 0) {
        return prefix;
    }
    char buffer[256] = {0};
    ERR_error_string_n(code, buffer, sizeof(buffer));
    return prefix + ": " + buffer;
}

void require(int ok, const char* message) {
    if (ok != 1) {
        throw OpenSSLError(message);
    }
}

BigNum random_range_nonzero(const BIGNUM* upper_exclusive) {
    BigNum result;
    do {
        require(BN_rand_range(result.get(), upper_exclusive),
                "BN_rand_range failed");
    } while (BN_is_zero(result.get()));
    return result;
}

BigNum random_unit_mod(const BIGNUM* modulus) {
    BN_CTX* ctx = shared_ctx();
    BigNum candidate;
    BigNum gcd;
    do {
        candidate = random_range_nonzero(modulus);
        require(BN_gcd(gcd.get(), candidate.get(), modulus, ctx),
                "BN_gcd failed");
    } while (!BN_is_one(gcd.get()));
    return candidate;
}

BigNum l_function(const BigNum& u, const BigNum& n) {
    BN_CTX* ctx = shared_ctx();
    BigNum numerator(u);
    require(BN_sub_word(numerator.get(), 1), "BN_sub_word failed");
    BigNum quotient;
    BigNum remainder;
    require(BN_div(quotient.get(), remainder.get(), numerator.get(), n.get(), ctx),
            "BN_div failed in Paillier L function");
    if (!remainder.is_zero()) {
        throw OpenSSLError("Paillier L function received a non-divisible value");
    }
    return quotient;
}

} // namespace

OpenSSLError::OpenSSLError(const std::string& what)
    : std::runtime_error(openssl_error_string(what)) {}

BigNum::BigNum() : value_(BN_new()) {
    if (value_ == nullptr) {
        throw OpenSSLError("BN_new failed");
    }
    BN_zero(value_);
}

BigNum::BigNum(std::uint64_t value) : BigNum() {
    // This is portable even when BN_ULONG is only 32 bits in a Windows build.
    unsigned char bytes[sizeof(std::uint64_t)] = {0};
    for (std::size_t i = 0; i < sizeof(std::uint64_t); ++i) {
        bytes[sizeof(std::uint64_t) - 1U - i] =
            static_cast<unsigned char>((value >> (i * 8U)) & 0xFFU);
    }
    if (BN_bin2bn(bytes, static_cast<int>(sizeof(bytes)), value_) == nullptr) {
        throw OpenSSLError("BN_bin2bn failed");
    }
}

BigNum::BigNum(const BIGNUM* value) : BigNum() {
    if (value == nullptr || BN_copy(value_, value) == nullptr) {
        throw OpenSSLError("BN_copy failed");
    }
}

BigNum::BigNum(const BigNum& other) : BigNum(other.get()) {}

BigNum::BigNum(BigNum&& other) noexcept : value_(other.value_) {
    other.value_ = nullptr;
}

BigNum::~BigNum() {
    BN_clear_free(value_);
}

BigNum& BigNum::operator=(const BigNum& other) {
    if (this != &other) {
        if (value_ == nullptr) {
            value_ = BN_new();
            if (value_ == nullptr) {
                throw OpenSSLError("BN_new failed");
            }
        }
        if (BN_copy(value_, other.get()) == nullptr) {
            throw OpenSSLError("BN_copy failed");
        }
    }
    return *this;
}

BigNum& BigNum::operator=(BigNum&& other) noexcept {
    if (this != &other) {
        BN_clear_free(value_);
        value_ = other.value_;
        other.value_ = nullptr;
    }
    return *this;
}

BIGNUM* BigNum::get() noexcept { return value_; }
const BIGNUM* BigNum::get() const noexcept { return value_; }

bool BigNum::is_zero() const noexcept { return BN_is_zero(value_) != 0; }
int BigNum::bit_length() const noexcept { return BN_num_bits(value_); }

void BigNum::to_fixed_bytes(unsigned char* output,
                            std::size_t byte_count) const {
    if (output == nullptr && byte_count != 0) {
        throw std::invalid_argument("BigNum output is null");
    }
    if (byte_count > static_cast<std::size_t>(
            std::numeric_limits<int>::max())) {
        throw std::invalid_argument("BigNum byte count is too large");
    }
    if (byte_count == 0) {
        return;
    }
    const int written = BN_bn2binpad(
        value_, output, static_cast<int>(byte_count));
    if (written != static_cast<int>(byte_count)) {
        throw OpenSSLError("BN_bn2binpad failed");
    }
}

std::vector<unsigned char> BigNum::to_fixed_bytes(
    std::size_t byte_count) const {
    std::vector<unsigned char> output(byte_count, 0U);
    to_fixed_bytes(output.data(), output.size());
    return output;
}

BigNum BigNum::from_bytes(const unsigned char* data, std::size_t size) {
    if (data == nullptr && size != 0) {
        throw std::invalid_argument("BigNum::from_bytes received null data");
    }
    if (size > static_cast<std::size_t>(
            std::numeric_limits<int>::max())) {
        throw std::invalid_argument("BigNum input is too large");
    }
    BigNum result;
    if (size != 0
        && BN_bin2bn(data, static_cast<int>(size), result.get()) == nullptr) {
        throw OpenSSLError("BN_bin2bn failed");
    }
    return result;
}

PaillierKeyPair generate_keypair(int modulus_bits) {
    if (modulus_bits < 512 || (modulus_bits % 2) != 0) {
        throw std::invalid_argument(
            "Paillier modulus_bits must be an even integer >= 512");
    }

    const int prime_bits = modulus_bits / 2;
    BN_CTX* ctx = shared_ctx();

    for (;;) {
        BigNum p;
        BigNum q;
        require(BN_generate_prime_ex(
            p.get(), prime_bits, 0, nullptr, nullptr, nullptr),
            "BN_generate_prime_ex(p) failed");
        do {
            require(BN_generate_prime_ex(
                q.get(), prime_bits, 0, nullptr, nullptr, nullptr),
                "BN_generate_prime_ex(q) failed");
        } while (BN_cmp(p.get(), q.get()) == 0);

        PaillierKeyPair pair;
        require(BN_mul(pair.public_key.n.get(), p.get(), q.get(), ctx),
                "BN_mul(n) failed");
        if (BN_num_bits(pair.public_key.n.get()) != modulus_bits) {
            continue;
        }
        pair.public_key.modulus_bits = modulus_bits;
        require(BN_sqr(pair.public_key.n_squared.get(),
                       pair.public_key.n.get(), ctx),
                "BN_sqr(n^2) failed");
        require(BN_copy(pair.public_key.g.get(), pair.public_key.n.get())
                    != nullptr,
                "BN_copy(g) failed");
        require(BN_add_word(pair.public_key.g.get(), 1),
                "BN_add_word(g) failed");

        BigNum p_minus_one(p);
        BigNum q_minus_one(q);
        require(BN_sub_word(p_minus_one.get(), 1),
                "BN_sub_word(p-1) failed");
        require(BN_sub_word(q_minus_one.get(), 1),
                "BN_sub_word(q-1) failed");

        BigNum gcd;
        require(BN_gcd(gcd.get(), p_minus_one.get(), q_minus_one.get(), ctx),
                "BN_gcd failed");
        BigNum quotient;
        BigNum remainder;
        require(BN_div(quotient.get(), remainder.get(),
                       p_minus_one.get(), gcd.get(), ctx),
                "BN_div failed while computing lcm");
        require(BN_mul(pair.private_key.lambda.get(), quotient.get(),
                       q_minus_one.get(), ctx),
                "BN_mul failed while computing lambda");

        BigNum u;
        require(BN_mod_exp(u.get(), pair.public_key.g.get(),
                           pair.private_key.lambda.get(),
                           pair.public_key.n_squared.get(), ctx),
                "BN_mod_exp(g^lambda) failed");
        BigNum l = l_function(u, pair.public_key.n);
        BIGNUM* inverse = BN_mod_inverse(
            nullptr, l.get(), pair.public_key.n.get(), ctx);
        if (inverse == nullptr) {
            ERR_clear_error();
            continue;
        }
        pair.private_key.mu = BigNum(inverse);
        BN_clear_free(inverse);
        return pair;
    }
}

BigNum reduce_mod_n(const PaillierPublicKey& pk, const BigNum& value) {
    BigNum result;
    require(BN_nnmod(result.get(), value.get(), pk.n.get(), shared_ctx()),
            "BN_nnmod failed");
    return result;
}

BigNum encrypt(const PaillierPublicKey& pk, const BigNum& plaintext) {
    BN_CTX* ctx = shared_ctx();
    BigNum m = reduce_mod_n(pk, plaintext);
    BigNum r = random_unit_mod(pk.n.get());

    // For g=n+1 and 0<=m<n: g^m mod n^2 = 1+n*m.
    BigNum gm;
    require(BN_mul(gm.get(), pk.n.get(), m.get(), ctx),
            "BN_mul(n*m) failed");
    require(BN_add_word(gm.get(), 1),
            "BN_add_word(1+n*m) failed");

    BigNum rn;
    require(BN_mod_exp(rn.get(), r.get(), pk.n.get(),
                       pk.n_squared.get(), ctx),
            "BN_mod_exp(r^n) failed");

    BigNum ciphertext;
    require(BN_mod_mul(ciphertext.get(), gm.get(), rn.get(),
                       pk.n_squared.get(), ctx),
            "BN_mod_mul encryption failed");
    return ciphertext;
}

BigNum decrypt(const PaillierPublicKey& pk,
               const PaillierPrivateKey& sk,
               const BigNum& ciphertext) {
    BN_CTX* ctx = shared_ctx();
    BigNum c;
    require(BN_nnmod(c.get(), ciphertext.get(), pk.n_squared.get(), ctx),
            "BN_nnmod ciphertext failed");
    BigNum u;
    require(BN_mod_exp(u.get(), c.get(), sk.lambda.get(),
                       pk.n_squared.get(), ctx),
            "BN_mod_exp decryption failed");
    BigNum l = l_function(u, pk.n);
    BigNum plaintext;
    require(BN_mod_mul(plaintext.get(), l.get(), sk.mu.get(),
                       pk.n.get(), ctx),
            "BN_mod_mul decryption failed");
    return plaintext;
}

BigNum random_ciphertext(const PaillierPublicKey& pk) {
    return random_unit_mod(pk.n_squared.get());
}

BigNum add_ciphertexts(const PaillierPublicKey& pk,
                       const BigNum& lhs,
                       const BigNum& rhs) {
    BigNum result;
    require(BN_mod_mul(result.get(), lhs.get(), rhs.get(),
                       pk.n_squared.get(), shared_ctx()),
            "Paillier ciphertext addition failed");
    return result;
}

BigNum multiply_ciphertext_plaintext(const PaillierPublicKey& pk,
                                     const BigNum& ciphertext,
                                     const BigNum& plaintext) {
    BN_CTX* ctx = shared_ctx();
    BigNum exponent = reduce_mod_n(pk, plaintext);
    BigNum result;
    require(BN_mod_exp(result.get(), ciphertext.get(), exponent.get(),
                       pk.n_squared.get(), ctx),
            "Paillier ciphertext/plaintext multiplication failed");
    return result;
}

BigNum add_plaintexts_mod_n(const PaillierPublicKey& pk,
                            const BigNum& lhs,
                            const BigNum& rhs) {
    BigNum result;
    require(BN_mod_add(result.get(), lhs.get(), rhs.get(), pk.n.get(),
                       shared_ctx()),
            "BN_mod_add failed");
    return result;
}

BigNum subtract_plaintexts_mod_n(const PaillierPublicKey& pk,
                                 const BigNum& lhs,
                                 const BigNum& rhs) {
    BigNum result;
    require(BN_mod_sub(result.get(), lhs.get(), rhs.get(), pk.n.get(),
                       shared_ctx()),
            "BN_mod_sub failed");
    return result;
}

BigNum multiply_plaintexts_mod_n(const PaillierPublicKey& pk,
                                 const BigNum& lhs,
                                 const BigNum& rhs) {
    BigNum result;
    require(BN_mod_mul(result.get(), lhs.get(), rhs.get(), pk.n.get(),
                       shared_ctx()),
            "BN_mod_mul failed");
    return result;
}

} // namespace paillier_my
