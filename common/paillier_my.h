#pragma once

#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <string>
#include <vector>

#include <openssl/bn.h>

namespace paillier_my {

class OpenSSLError : public std::runtime_error {
public:
    explicit OpenSSLError(const std::string& what);
};

// Small RAII wrapper around OpenSSL BIGNUM.  The implementation targets
// OpenSSL 3.x and does not access opaque BIGNUM internals.
class BigNum {
public:
    BigNum();
    explicit BigNum(std::uint64_t value);
    explicit BigNum(const BIGNUM* value);
    BigNum(const BigNum& other);
    BigNum(BigNum&& other) noexcept;
    ~BigNum();

    BigNum& operator=(const BigNum& other);
    BigNum& operator=(BigNum&& other) noexcept;

    BIGNUM* get() noexcept;
    const BIGNUM* get() const noexcept;

    bool is_zero() const noexcept;
    int bit_length() const noexcept;

    // OpenSSL serializes BIGNUMs in big-endian order.  The fixed-width form is
    // also the exact wire format used for ZipPIR offsets and cached keys.
    void to_fixed_bytes(unsigned char* output, std::size_t byte_count) const;
    std::vector<unsigned char> to_fixed_bytes(std::size_t byte_count) const;
    static BigNum from_bytes(const unsigned char* data, std::size_t size);

private:
    BIGNUM* value_;
};

struct PaillierPublicKey {
    BigNum n;
    BigNum n_squared;
    BigNum g;
    int modulus_bits = 0;
};

struct PaillierPrivateKey {
    BigNum lambda;
    BigNum mu;
};

struct PaillierKeyPair {
    PaillierPublicKey public_key;
    PaillierPrivateKey private_key;
};

PaillierKeyPair generate_keypair(int modulus_bits = 3072);

BigNum encrypt(const PaillierPublicKey& pk, const BigNum& plaintext);
BigNum decrypt(const PaillierPublicKey& pk,
               const PaillierPrivateKey& sk,
               const BigNum& ciphertext);

// Uniformly samples a unit modulo n^2.  Such a value is a valid random
// Paillier ciphertext; decrypting it produces the Beck random plaintext.
BigNum random_ciphertext(const PaillierPublicKey& pk);

BigNum add_ciphertexts(const PaillierPublicKey& pk,
                       const BigNum& lhs,
                       const BigNum& rhs);

BigNum multiply_ciphertext_plaintext(const PaillierPublicKey& pk,
                                     const BigNum& ciphertext,
                                     const BigNum& plaintext);

BigNum add_plaintexts_mod_n(const PaillierPublicKey& pk,
                            const BigNum& lhs,
                            const BigNum& rhs);

BigNum subtract_plaintexts_mod_n(const PaillierPublicKey& pk,
                                 const BigNum& lhs,
                                 const BigNum& rhs);

BigNum multiply_plaintexts_mod_n(const PaillierPublicKey& pk,
                                 const BigNum& lhs,
                                 const BigNum& rhs);

BigNum reduce_mod_n(const PaillierPublicKey& pk, const BigNum& value);

} // namespace paillier_my
