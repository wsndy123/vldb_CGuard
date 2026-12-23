#include "CGuard_POLY.h"

#include "ZipPIR257.h"
#include "paillier_my.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <limits>
#include <memory>
#include <mutex>
#include <numeric>
#include <random>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/rand.h>
#include <openssl/sha.h>

namespace cguard_poly_t16 {
using namespace cguard_poly;
namespace {

constexpr std::size_t kExtensionDegree = 16U;
constexpr std::size_t kCredentialPartBytes = 16U;
constexpr std::size_t kCredentialBytes = 32U;
constexpr std::uint32_t kDatabaseWorkerThreads = 20U;


using Clock = std::chrono::steady_clock;
using ByteVector = std::vector<unsigned char>;
using FieldElement = std::array<std::uint16_t, kExtensionDegree>;
using Polynomial = std::vector<FieldElement>;

constexpr char kDatasetMagic[16] = {
    'C','G','P','O','L','Y','D','A','T','A','0','0','0','1','\0','\0'
};
constexpr char kCoefficientMagic[16] = {
    'C','G','P','O','L','Y','C','O','E','F','0','0','0','2','\0','\0'
};
constexpr char kStateMagic[16] = {
    'C','G','P','O','L','Y','S','T','A','T','E','0','0','0','2','\0'
};
constexpr const char* kPerformanceMagic = "CGUARD_POLY_F25716_ZIPPIR_V4";
constexpr const char* kRNSCacheName = "CGuard_POLY_F25716_ZipPIR257_RNS_v4.bin";
constexpr std::uint32_t kNTTPrime1 = 998244353U;
constexpr std::uint32_t kNTTRoot1 = 3U;
constexpr std::uint32_t kNTTPrime2 = 1004535809U;
constexpr std::uint32_t kNTTRoot2 = 3U;
constexpr std::size_t kNaivePolynomialThreshold = 24U;

// F_(257^16) = F_257[alpha] / (alpha^16 + alpha + 6).
// X^16 + X + 6 is irreducible over F_257.
constexpr std::array<std::uint16_t, kExtensionDegree + 1U>
    kIrreduciblePolynomial = {
        6U, 1U, 0U, 0U, 0U, 0U, 0U, 0U, 0U,
        0U, 0U, 0U, 0U, 0U, 0U, 0U, 1U
    };
static_assert(kIrreduciblePolynomial[kExtensionDegree] == 1U,
              "The extension polynomial must be monic");

struct BNCTXDeleter {
    void operator()(BN_CTX* value) const noexcept { BN_CTX_free(value); }
};
using BNCTXPtr = std::unique_ptr<BN_CTX, BNCTXDeleter>;

struct ECGroupDeleter {
    void operator()(EC_GROUP* value) const noexcept { EC_GROUP_free(value); }
};
struct ECPointDeleter {
    void operator()(EC_POINT* value) const noexcept { EC_POINT_free(value); }
};
using ECGroupPtr = std::unique_ptr<EC_GROUP, ECGroupDeleter>;
using ECPointPtr = std::unique_ptr<EC_POINT, ECPointDeleter>;

struct CasePaths {
    std::filesystem::path directory;
    std::filesystem::path dataset;
    std::filesystem::path oprf_key;
    std::filesystem::path coefficient_matrix;
    std::filesystem::path protocol_state;
    std::filesystem::path decrypted_hint;
    std::filesystem::path performance;
    std::filesystem::path rns_cache;
};

struct Layout {
    std::uint64_t degree = 0;
    std::uint64_t polynomial_rows = 0;
    std::uint64_t query_coordinates = 0;
    std::uint64_t response_coordinates = 0;
};

struct OfflineTimes {
    double random_generation_ms = 0.0;
    double oprf_key_generation_ms = 0.0;
    double database_oprf_ms = 0.0;
    double extension_hash_ms = 0.0;
    double polynomial_ms = 0.0;
    double coefficient_matrix_ms = 0.0;
    double zippir_client_setup_ms = 0.0;
    double zippir_global_hint_ms = 0.0;
    double zippir_compressed_hint_ms = 0.0;
    double zippir_hint_decrypt_ms = 0.0;
    double offline_server_ms = 0.0;
    double offline_client_ms = 0.0;
    double offline_server_to_client_kib = 0.0;
};

struct OPRFOnlineResult {
    ByteVector output;
    double client_request_ms = 0.0;
    double server_evaluation_ms = 0.0;
    double client_finalize_ms = 0.0;
    ByteVector request;
    ByteVector response;
};

double elapsed_ms(const Clock::time_point& begin) {
    return std::chrono::duration<double, std::milli>(
        Clock::now() - begin).count();
}

double bytes_to_kib(std::uint64_t bytes) {
    return static_cast<double>(bytes) / 1024.0;
}

double round_six(double value) {
    return std::round(value * 1000000.0) / 1000000.0;
}

void require_bn(int ok, const char* message) {
    if (ok != 1) {
        throw paillier_my::OpenSSLError(message);
    }
}

BNCTXPtr make_bn_ctx() {
    BN_CTX* raw = BN_CTX_new();
    if (raw == nullptr) {
        throw paillier_my::OpenSSLError("BN_CTX_new failed");
    }
    return BNCTXPtr(raw);
}

void random_bytes(unsigned char* output, std::size_t count) {
    constexpr std::size_t kChunk = 1U << 20;
    std::size_t offset = 0;
    while (offset < count) {
        const std::size_t take = std::min(kChunk, count - offset);
        if (RAND_bytes(output + offset, static_cast<int>(take)) != 1) {
            throw paillier_my::OpenSSLError("RAND_bytes failed");
        }
        offset += take;
    }
}

void write_u32(std::ostream& out, std::uint32_t value) {
    unsigned char bytes[4];
    for (unsigned i = 0; i < 4; ++i) {
        bytes[i] = static_cast<unsigned char>(
            (value >> (8U * i)) & 0xFFU);
    }
    out.write(reinterpret_cast<const char*>(bytes), sizeof(bytes));
}

void write_u64(std::ostream& out, std::uint64_t value) {
    unsigned char bytes[8];
    for (unsigned i = 0; i < 8; ++i) {
        bytes[i] = static_cast<unsigned char>(
            (value >> (8U * i)) & 0xFFU);
    }
    out.write(reinterpret_cast<const char*>(bytes), sizeof(bytes));
}

bool read_u32(std::istream& in, std::uint32_t& value) {
    unsigned char bytes[4];
    if (!in.read(reinterpret_cast<char*>(bytes), sizeof(bytes))) {
        return false;
    }
    value = 0;
    for (unsigned i = 0; i < 4; ++i) {
        value |= static_cast<std::uint32_t>(bytes[i]) << (8U * i);
    }
    return true;
}

bool read_u64(std::istream& in, std::uint64_t& value) {
    unsigned char bytes[8];
    if (!in.read(reinterpret_cast<char*>(bytes), sizeof(bytes))) {
        return false;
    }
    value = 0;
    for (unsigned i = 0; i < 8; ++i) {
        value |= static_cast<std::uint64_t>(bytes[i]) << (8U * i);
    }
    return true;
}

void write_double(std::ostream& out, double value) {
    std::uint64_t bits = 0;
    static_assert(sizeof(bits) == sizeof(value), "Unexpected double size");
    std::memcpy(&bits, &value, sizeof(bits));
    write_u64(out, bits);
}

bool read_double(std::istream& in, double& value) {
    std::uint64_t bits = 0;
    if (!read_u64(in, bits)) {
        return false;
    }
    std::memcpy(&value, &bits, sizeof(value));
    return true;
}

std::filesystem::path root_directory() {
    return std::filesystem::path(".cguard-cache") / "CGuard_POLY";
}

CasePaths make_case_paths(std::uint64_t N, std::size_t oprf_bits) {
    std::ostringstream n_dir;
    n_dir << "N_" << N;
    std::ostringstream l_dir;
    l_dir << "T_" << kExtensionDegree;

    CasePaths paths;
    paths.directory = root_directory() / n_dir.str() / l_dir.str();
    paths.dataset = paths.directory / "credentials_and_oprf_v1.bin";
    paths.oprf_key = paths.directory / "oprf_server_key_p256_v1.bin";
    paths.coefficient_matrix = paths.directory
        / "extension_polynomial_matrix_f25716_v4.bin";
    paths.protocol_state = paths.directory
        / "ZipPIR257_protocol_state_f25716_v4.bin";
    paths.decrypted_hint = paths.directory
        / "ZipPIR257_decrypted_hint_f25716_v4.bin";
    paths.performance = paths.directory
        / "CGuard_POLY_offline_performance_f25716_v4.txt";
    paths.rns_cache = paths.directory / kRNSCacheName;
    return paths;
}

Layout choose_layout(std::uint64_t N) {
    if (N == 0) {
        throw std::invalid_argument("N must be positive");
    }
    const long double root = std::sqrt(static_cast<long double>(N));
    const std::uint64_t maximum = std::max<std::uint64_t>(
        1ULL, static_cast<std::uint64_t>(std::ceil(root * 2.0L)) + 8ULL);

    bool found = false;
    Layout best;
    std::uint64_t best_difference = 0;
    std::uint64_t best_padding = 0;
    for (std::uint64_t degree = 1; degree <= maximum; ++degree) {
        const std::uint64_t rows = N / degree
            + ((N % degree) != 0 ? 1ULL : 0ULL);
        const std::uint64_t query = kExtensionDegree * (degree + 1ULL);
        const std::uint64_t response = kExtensionDegree * rows;
        const std::uint64_t difference = query > response
            ? query - response : response - query;
        const std::uint64_t padding = rows * degree - N;
        if (!found || difference < best_difference
            || (difference == best_difference && padding < best_padding)) {
            found = true;
            best.degree = degree;
            best.polynomial_rows = rows;
            best.query_coordinates = query;
            best.response_coordinates = response;
            best_difference = difference;
            best_padding = padding;
        }
    }
    if (!found) {
        throw std::runtime_error("Unable to choose polynomial layout");
    }
    return best;
}

std::uint16_t mod257(std::int64_t value) noexcept {
    value %= static_cast<std::int64_t>(kBaseFieldPrime);
    if (value < 0) {
        value += kBaseFieldPrime;
    }
    return static_cast<std::uint16_t>(value);
}

FieldElement field_zero() noexcept {
    return FieldElement{};
}

FieldElement field_one() noexcept {
    FieldElement output{};
    output[0] = 1U;
    return output;
}

bool field_is_zero(const FieldElement& value) noexcept {
    for (std::uint16_t coordinate : value) {
        if (coordinate != 0U) {
            return false;
        }
    }
    return true;
}

FieldElement field_add(const FieldElement& lhs,
                       const FieldElement& rhs) noexcept {
    FieldElement output{};
    for (std::size_t i = 0; i < kExtensionDegree; ++i) {
        output[i] = static_cast<std::uint16_t>(
            (lhs[i] + rhs[i]) % kBaseFieldPrime);
    }
    return output;
}

FieldElement field_neg(const FieldElement& value) noexcept {
    FieldElement output{};
    for (std::size_t i = 0; i < kExtensionDegree; ++i) {
        output[i] = value[i] == 0U
            ? 0U
            : static_cast<std::uint16_t>(kBaseFieldPrime - value[i]);
    }
    return output;
}

// F_(257^16) = F_257[alpha] / (alpha^8 + alpha + 2).
FieldElement field_multiply(const FieldElement& lhs,
                            const FieldElement& rhs) noexcept {
    std::array<std::int64_t, 2U * kExtensionDegree - 1U> temporary{};
    for (std::size_t i = 0; i < kExtensionDegree; ++i) {
        for (std::size_t j = 0; j < kExtensionDegree; ++j) {
            temporary[i + j] +=
                static_cast<std::int64_t>(lhs[i]) * rhs[j];
        }
    }

    for (std::size_t degree = 2U * kExtensionDegree - 1U;
         degree-- > kExtensionDegree;) {
        const std::int64_t coefficient = temporary[degree];
        if (coefficient == 0) {
            continue;
        }
        const std::size_t shift = degree - kExtensionDegree;
        for (std::size_t term = 0;
             term < kExtensionDegree; ++term) {
            temporary[shift + term] -= coefficient
                * static_cast<std::int64_t>(
                    kIrreduciblePolynomial[term]);
        }
        temporary[degree] = 0;
    }

    FieldElement output{};
    for (std::size_t i = 0; i < kExtensionDegree; ++i) {
        output[i] = mod257(temporary[i]);
    }
    return output;
}

FieldElement field_power(FieldElement base, std::uint64_t exponent) noexcept {
    FieldElement result = field_one();
    while (exponent != 0) {
        if ((exponent & 1ULL) != 0ULL) {
            result = field_multiply(result, base);
        }
        base = field_multiply(base, base);
        exponent >>= 1U;
    }
    return result;
}

std::uint32_t pow_mod(std::uint32_t base,
                      std::uint32_t exponent,
                      std::uint32_t modulus) noexcept {
    std::uint64_t result = 1U;
    std::uint64_t current = base % modulus;
    while (exponent != 0U) {
        if ((exponent & 1U) != 0U) {
            result = (result * current) % modulus;
        }
        current = (current * current) % modulus;
        exponent >>= 1U;
    }
    return static_cast<std::uint32_t>(result);
}

void ntt(std::vector<std::uint32_t>& values,
         bool inverse,
         std::uint32_t modulus,
         std::uint32_t primitive_root) {
    const std::size_t n = values.size();
    for (std::size_t i = 1, j = 0; i < n; ++i) {
        std::size_t bit = n >> 1U;
        for (; (j & bit) != 0U; bit >>= 1U) {
            j ^= bit;
        }
        j ^= bit;
        if (i < j) {
            std::swap(values[i], values[j]);
        }
    }

    for (std::size_t length = 2; length <= n; length <<= 1U) {
        std::uint32_t root = pow_mod(
            primitive_root,
            static_cast<std::uint32_t>((modulus - 1U) / length),
            modulus);
        if (inverse) {
            root = pow_mod(root, modulus - 2U, modulus);
        }
        for (std::size_t start = 0; start < n; start += length) {
            std::uint64_t multiplier = 1U;
            const std::size_t half = length >> 1U;
            for (std::size_t offset = 0; offset < half; ++offset) {
                const std::uint32_t even = values[start + offset];
                const std::uint32_t odd = static_cast<std::uint32_t>(
                    multiplier * values[start + offset + half] % modulus);
                std::uint32_t sum = even + odd;
                if (sum >= modulus) {
                    sum -= modulus;
                }
                const std::uint32_t difference = even >= odd
                    ? even - odd : even + modulus - odd;
                values[start + offset] = sum;
                values[start + offset + half] = difference;
                multiplier = multiplier * root % modulus;
            }
        }
    }

    if (inverse) {
        const std::uint32_t inverse_n = pow_mod(
            static_cast<std::uint32_t>(n), modulus - 2U, modulus);
        for (std::uint32_t& value : values) {
            value = static_cast<std::uint32_t>(
                static_cast<std::uint64_t>(value) * inverse_n % modulus);
        }
    }
}

void extension_pointwise_multiply(
    const std::array<std::vector<std::uint32_t>, kExtensionDegree>& lhs,
    const std::array<std::vector<std::uint32_t>, kExtensionDegree>& rhs,
    std::array<std::vector<std::uint32_t>, kExtensionDegree>& output,
    std::uint32_t modulus) {
    const std::size_t n = lhs[0].size();
    for (std::size_t coordinate = 0;
         coordinate < kExtensionDegree; ++coordinate) {
        output[coordinate].assign(n, 0U);
    }

    auto subtract_multiple = [modulus](
        std::uint64_t value,
        std::uint64_t multiple) noexcept -> std::uint64_t {
        const std::uint64_t reduced = multiple % modulus;
        return value >= reduced
            ? value - reduced
            : value + modulus - reduced;
    };

    for (std::size_t index = 0; index < n; ++index) {
        std::array<std::uint64_t,
                   2U * kExtensionDegree - 1U> temporary{};
        for (std::size_t i = 0; i < kExtensionDegree; ++i) {
            for (std::size_t j = 0; j < kExtensionDegree; ++j) {
                temporary[i + j] +=
                    static_cast<std::uint64_t>(lhs[i][index])
                    * rhs[j][index];
                temporary[i + j] %= modulus;
            }
        }

        for (std::size_t degree = 2U * kExtensionDegree - 1U;
             degree-- > kExtensionDegree;) {
            const std::uint64_t coefficient =
                temporary[degree] % modulus;
            if (coefficient == 0U) {
                continue;
            }
            const std::size_t shift =
                degree - kExtensionDegree;
            for (std::size_t term = 0;
                 term < kExtensionDegree; ++term) {
                const std::uint64_t polynomial_coefficient =
                    kIrreduciblePolynomial[term];
                if (polynomial_coefficient == 0U) {
                    continue;
                }
                temporary[shift + term] = subtract_multiple(
                    temporary[shift + term] % modulus,
                    coefficient * polynomial_coefficient);
            }
            temporary[degree] = 0U;
        }

        for (std::size_t coordinate = 0;
             coordinate < kExtensionDegree; ++coordinate) {
            output[coordinate][index] =
                static_cast<std::uint32_t>(
                    temporary[coordinate] % modulus);
        }
    }
}

std::array<std::vector<std::uint32_t>, kExtensionDegree>
convolve_extension_under_prime(const Polynomial& lhs,
                               const Polynomial& rhs,
                               std::size_t transform_size,
                               std::uint32_t modulus,
                               std::uint32_t primitive_root) {
    std::array<std::vector<std::uint32_t>, kExtensionDegree> left{};
    std::array<std::vector<std::uint32_t>, kExtensionDegree> right{};
    for (std::size_t coordinate = 0;
         coordinate < kExtensionDegree; ++coordinate) {
        left[coordinate].assign(transform_size, 0U);
        right[coordinate].assign(transform_size, 0U);
        for (std::size_t i = 0; i < lhs.size(); ++i) {
            left[coordinate][i] = lhs[i][coordinate];
        }
        for (std::size_t i = 0; i < rhs.size(); ++i) {
            right[coordinate][i] = rhs[i][coordinate];
        }
        ntt(left[coordinate], false, modulus, primitive_root);
        ntt(right[coordinate], false, modulus, primitive_root);
    }

    std::array<std::vector<std::uint32_t>, kExtensionDegree> product{};
    extension_pointwise_multiply(left, right, product, modulus);
    for (std::size_t coordinate = 0;
         coordinate < kExtensionDegree; ++coordinate) {
        ntt(product[coordinate], true, modulus, primitive_root);
    }
    return product;
}

std::uint32_t inverse_mod_prime(std::uint32_t value,
                                std::uint32_t modulus) noexcept {
    return pow_mod(value, modulus - 2U, modulus);
}

std::uint16_t crt_to_mod257(std::uint32_t residue1,
                            std::uint32_t residue2) noexcept {
    static const std::uint32_t inverse_m1_mod_m2 = inverse_mod_prime(
        kNTTPrime1 % kNTTPrime2, kNTTPrime2);
    static const std::uint64_t product =
        static_cast<std::uint64_t>(kNTTPrime1) * kNTTPrime2;

    const std::uint32_t first_mod_second = residue1 % kNTTPrime2;
    const std::uint32_t difference = residue2 >= first_mod_second
        ? residue2 - first_mod_second
        : residue2 + kNTTPrime2 - first_mod_second;
    const std::uint32_t multiplier = static_cast<std::uint32_t>(
        static_cast<std::uint64_t>(difference)
        * inverse_m1_mod_m2 % kNTTPrime2);
    const std::uint64_t reconstructed = residue1
        + static_cast<std::uint64_t>(kNTTPrime1) * multiplier;

    std::int64_t centered = 0;
    if (reconstructed > product / 2ULL) {
        centered = -static_cast<std::int64_t>(product - reconstructed);
    } else {
        centered = static_cast<std::int64_t>(reconstructed);
    }
    return mod257(centered);
}

Polynomial multiply_polynomials_naive(const Polynomial& lhs,
                                      const Polynomial& rhs) {
    Polynomial output(lhs.size() + rhs.size() - 1U, field_zero());
    for (std::size_t i = 0; i < lhs.size(); ++i) {
        for (std::size_t j = 0; j < rhs.size(); ++j) {
            output[i + j] = field_add(
                output[i + j], field_multiply(lhs[i], rhs[j]));
        }
    }
    return output;
}

Polynomial multiply_polynomials(const Polynomial& lhs,
                                const Polynomial& rhs) {
    if (lhs.empty() || rhs.empty()) {
        return {};
    }
    if (std::min(lhs.size(), rhs.size()) <= kNaivePolynomialThreshold) {
        return multiply_polynomials_naive(lhs, rhs);
    }

    const std::size_t result_size = lhs.size() + rhs.size() - 1U;
    std::size_t transform_size = 1U;
    while (transform_size < result_size) {
        transform_size <<= 1U;
    }
    if (transform_size > (1U << 21U)) {
        throw std::runtime_error("The NTT transform exceeds the second prime");
    }

    const auto first = convolve_extension_under_prime(
        lhs, rhs, transform_size, kNTTPrime1, kNTTRoot1);
    const auto second = convolve_extension_under_prime(
        lhs, rhs, transform_size, kNTTPrime2, kNTTRoot2);

    Polynomial output(result_size, field_zero());
    for (std::size_t coordinate = 0;
         coordinate < kExtensionDegree; ++coordinate) {
        for (std::size_t index = 0; index < result_size; ++index) {
            output[index][coordinate] = crt_to_mod257(
                first[coordinate][index], second[coordinate][index]);
        }
    }
    return output;
}

Polynomial polynomial_from_roots(const FieldElement* roots,
                                 std::size_t count) {
    if (count == 0U) {
        return Polynomial{field_one()};
    }
    std::vector<Polynomial> level;
    level.reserve(count);
    for (std::size_t i = 0; i < count; ++i) {
        level.push_back(Polynomial{field_neg(roots[i]), field_one()});
    }

    while (level.size() > 1U) {
        std::vector<Polynomial> next;
        next.reserve((level.size() + 1U) / 2U);
        for (std::size_t i = 0; i < level.size(); i += 2U) {
            if (i + 1U == level.size()) {
                next.push_back(std::move(level[i]));
            } else {
                next.push_back(multiply_polynomials(level[i], level[i + 1U]));
            }
        }
        level = std::move(next);
    }
    return std::move(level.front());
}

FieldElement evaluate_polynomial(const FieldElement* coefficients,
                                 std::size_t count,
                                 const FieldElement& point) noexcept {
    FieldElement value = field_zero();
    for (std::size_t i = count; i-- > 0U;) {
        value = field_add(field_multiply(value, point), coefficients[i]);
    }
    return value;
}

class OPRFWorker {
public:
    explicit OPRFWorker(const ByteVector& key_bytes)
        : group_(EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1)),
          ctx_(BN_CTX_new()),
          order_(BN_new()),
          field_(BN_new()),
          curve_a_(BN_new()),
          curve_b_(BN_new()),
          key_(BN_bin2bn(key_bytes.data(),
                         static_cast<int>(key_bytes.size()), nullptr)),
          x_(BN_new()),
          hash_point_(nullptr),
          output_point_(nullptr) {
        if (!group_ || !ctx_ || !order_ || !field_ || !curve_a_
            || !curve_b_ || !key_ || !x_) {
            throw paillier_my::OpenSSLError("P-256 OPRF allocation failed");
        }
        if (EC_GROUP_get_order(group_.get(), order_, ctx_.get()) != 1
            || EC_GROUP_get_curve(group_.get(), field_, curve_a_, curve_b_,
                                  ctx_.get()) != 1) {
            throw paillier_my::OpenSSLError("Reading P-256 parameters failed");
        }
        if (BN_is_zero(key_) || BN_cmp(key_, order_) >= 0) {
            throw std::invalid_argument("Invalid P-256 OPRF server key");
        }
        hash_point_.reset(EC_POINT_new(group_.get()));
        output_point_.reset(EC_POINT_new(group_.get()));
        if (!hash_point_ || !output_point_) {
            throw paillier_my::OpenSSLError("EC_POINT_new failed");
        }
    }

    ~OPRFWorker() {
        BN_free(order_);
        BN_free(field_);
        BN_free(curve_a_);
        BN_free(curve_b_);
        BN_free(key_);
        BN_free(x_);
    }

    OPRFWorker(const OPRFWorker&) = delete;
    OPRFWorker& operator=(const OPRFWorker&) = delete;

    void hash_to_curve(const unsigned char* input,
                       std::size_t input_size,
                       EC_POINT* output) {
        if (input == nullptr || output == nullptr) {
            throw std::invalid_argument("Invalid OPRF hash-to-curve input");
        }
        static constexpr unsigned char domain[] = {
            'C','G','u','a','r','d','_','P','O','L','Y','_','H','2','C','_','V','1'
        };
        ByteVector material(sizeof(domain) + input_size + 4U);
        std::memcpy(material.data(), domain, sizeof(domain));
        std::memcpy(material.data() + sizeof(domain), input, input_size);

        std::array<unsigned char, 32> digest{};
        for (std::uint32_t counter = 0;; ++counter) {
            const std::size_t offset = sizeof(domain) + input_size;
            material[offset + 0U] = static_cast<unsigned char>(counter >> 24U);
            material[offset + 1U] = static_cast<unsigned char>(counter >> 16U);
            material[offset + 2U] = static_cast<unsigned char>(counter >> 8U);
            material[offset + 3U] = static_cast<unsigned char>(counter);
            SHA256(material.data(), material.size(), digest.data());
            if (BN_bin2bn(digest.data(), static_cast<int>(digest.size()), x_)
                    == nullptr
                || BN_nnmod(x_, x_, field_, ctx_.get()) != 1) {
                throw paillier_my::OpenSSLError("Hash-to-curve BN operation failed");
            }
            const int y_bit = digest[31] & 1U;
            if (EC_POINT_set_compressed_coordinates(
                    group_.get(), output, x_, y_bit, ctx_.get()) == 1
                && EC_POINT_is_at_infinity(group_.get(), output) == 0) {
                return;
            }
        }
    }

    ByteVector evaluate(const unsigned char* input,
                        std::size_t input_size,
                        std::size_t output_bytes) {
        hash_to_curve(input, input_size, hash_point_.get());
        if (EC_POINT_mul(group_.get(), output_point_.get(), nullptr,
                         hash_point_.get(), key_, ctx_.get()) != 1) {
            throw paillier_my::OpenSSLError("P-256 OPRF evaluation failed");
        }
        return hash_output_point(output_point_.get(), output_bytes);
    }

    ByteVector hash_output_point(const EC_POINT* point,
                                 std::size_t output_bytes) {
        ByteVector encoded(33U);
        const std::size_t written = EC_POINT_point2oct(
            group_.get(), point, POINT_CONVERSION_COMPRESSED,
            encoded.data(), encoded.size(), ctx_.get());
        if (written != encoded.size()) {
            throw paillier_my::OpenSSLError("P-256 point serialization failed");
        }
        static constexpr unsigned char domain[] = {
            'C','G','u','a','r','d','_','P','O','L','Y','_','O','P','R','F','_','V','1'
        };
        ByteVector material(sizeof(domain) + encoded.size());
        std::memcpy(material.data(), domain, sizeof(domain));
        std::memcpy(material.data() + sizeof(domain),
                    encoded.data(), encoded.size());
        std::array<unsigned char, 32> digest{};
        SHA256(material.data(), material.size(), digest.data());
        if (output_bytes > digest.size()) {
            throw std::invalid_argument("The simulated OPRF output is too long");
        }
        return ByteVector(digest.begin(), digest.begin() + output_bytes);
    }

    EC_GROUP* group() noexcept { return group_.get(); }
    BN_CTX* context() noexcept { return ctx_.get(); }
    const BIGNUM* order() const noexcept { return order_; }
    const BIGNUM* key() const noexcept { return key_; }

private:
    ECGroupPtr group_;
    BNCTXPtr ctx_;
    BIGNUM* order_;
    BIGNUM* field_;
    BIGNUM* curve_a_;
    BIGNUM* curve_b_;
    BIGNUM* key_;
    BIGNUM* x_;
    ECPointPtr hash_point_;
    ECPointPtr output_point_;
};

ByteVector generate_oprf_key(double& elapsed) {
    const auto begin = Clock::now();
    ECGroupPtr group(EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1));
    BNCTXPtr ctx = make_bn_ctx();
    paillier_my::BigNum order;
    paillier_my::BigNum key;
    if (!group
        || EC_GROUP_get_order(group.get(), order.get(), ctx.get()) != 1) {
        throw paillier_my::OpenSSLError("Reading P-256 group order failed");
    }
    do {
        if (BN_rand_range(key.get(), order.get()) != 1) {
            throw paillier_my::OpenSSLError("BN_rand_range(OPRF key) failed");
        }
    } while (key.is_zero());
    elapsed = elapsed_ms(begin);
    return key.to_fixed_bytes(32U);
}

ByteVector public_key_from_secret(const ByteVector& key_bytes) {
    OPRFWorker worker(key_bytes);
    ECPointPtr public_point(EC_POINT_new(worker.group()));
    if (!public_point
        || EC_POINT_mul(worker.group(), public_point.get(),
                        worker.key(), nullptr, nullptr,
                        worker.context()) != 1) {
        throw paillier_my::OpenSSLError("P-256 public-key generation failed");
    }
    ByteVector encoded(33U);
    const std::size_t written = EC_POINT_point2oct(
        worker.group(), public_point.get(), POINT_CONVERSION_COMPRESSED,
        encoded.data(), encoded.size(), worker.context());
    if (written != encoded.size()) {
        throw paillier_my::OpenSSLError("P-256 public-key serialization failed");
    }
    return encoded;
}

OPRFOnlineResult run_online_oprf(const ByteVector& key_bytes,
                                 const unsigned char* credential,
                                 std::size_t output_bytes) {
    OPRFWorker worker(key_bytes);
    OPRFOnlineResult result;

    ECPointPtr hashed(EC_POINT_new(worker.group()));
    ECPointPtr request_point(EC_POINT_new(worker.group()));
    ECPointPtr response_point(EC_POINT_new(worker.group()));
    ECPointPtr unblinded(EC_POINT_new(worker.group()));
    paillier_my::BigNum blind;
    paillier_my::BigNum inverse_blind;
    if (!hashed || !request_point || !response_point || !unblinded) {
        throw paillier_my::OpenSSLError("P-256 online OPRF allocation failed");
    }

    const auto request_begin = Clock::now();
    worker.hash_to_curve(credential, kCredentialBytes, hashed.get());
    do {
        if (BN_rand_range(blind.get(), worker.order()) != 1) {
            throw paillier_my::OpenSSLError("BN_rand_range(OPRF blind) failed");
        }
    } while (blind.is_zero());
    if (EC_POINT_mul(worker.group(), request_point.get(), nullptr,
                     hashed.get(), blind.get(), worker.context()) != 1) {
        throw paillier_my::OpenSSLError("P-256 OPRF blinding failed");
    }
    result.request.resize(33U);
    if (EC_POINT_point2oct(
            worker.group(), request_point.get(),
            POINT_CONVERSION_COMPRESSED, result.request.data(),
            result.request.size(), worker.context()) != result.request.size()) {
        throw paillier_my::OpenSSLError("OPRF request serialization failed");
    }
    result.client_request_ms = elapsed_ms(request_begin);

    const auto server_begin = Clock::now();
    ECPointPtr decoded_request(EC_POINT_new(worker.group()));
    if (!decoded_request
        || EC_POINT_oct2point(worker.group(), decoded_request.get(),
                              result.request.data(), result.request.size(),
                              worker.context()) != 1
        || EC_POINT_mul(worker.group(), response_point.get(), nullptr,
                        decoded_request.get(), worker.key(),
                        worker.context()) != 1) {
        throw paillier_my::OpenSSLError("OPRF server evaluation failed");
    }
    result.response.resize(33U);
    if (EC_POINT_point2oct(
            worker.group(), response_point.get(),
            POINT_CONVERSION_COMPRESSED, result.response.data(),
            result.response.size(), worker.context()) != result.response.size()) {
        throw paillier_my::OpenSSLError("OPRF response serialization failed");
    }
    result.server_evaluation_ms = elapsed_ms(server_begin);

    const auto finalize_begin = Clock::now();
    ECPointPtr decoded_response(EC_POINT_new(worker.group()));
    if (!decoded_response
        || EC_POINT_oct2point(worker.group(), decoded_response.get(),
                              result.response.data(), result.response.size(),
                              worker.context()) != 1
        || BN_mod_inverse(inverse_blind.get(), blind.get(),
                          worker.order(), worker.context()) == nullptr
        || EC_POINT_mul(worker.group(), unblinded.get(), nullptr,
                        decoded_response.get(), inverse_blind.get(),
                        worker.context()) != 1) {
        throw paillier_my::OpenSSLError("OPRF client finalization failed");
    }
    result.output = worker.hash_output_point(unblinded.get(), output_bytes);
    result.client_finalize_ms = elapsed_ms(finalize_begin);
    return result;
}

FieldElement hash_oprf_to_extension(const unsigned char* oprf,
                                    std::size_t oprf_bytes) {
    FieldElement output{};
    static constexpr unsigned char domain[] = {
        'C','G','u','a','r','d','_','P','O','L','Y','_',
        'F','2','5','7','1','6','_','V','4'
    };
    ByteVector material(sizeof(domain) + 1U + oprf_bytes);
    std::memcpy(material.data(), domain, sizeof(domain));
    std::memcpy(material.data() + sizeof(domain) + 1U, oprf, oprf_bytes);
    std::array<unsigned char, 32> digest{};
    for (std::size_t coordinate = 0;
         coordinate < kExtensionDegree; ++coordinate) {
        material[sizeof(domain)] = static_cast<unsigned char>(coordinate);
        SHA256(material.data(), material.size(), digest.data());
        std::uint64_t value = 0;
        for (std::size_t i = 0; i < 8U; ++i) {
            value = (value << 8U) | digest[i];
        }
        output[coordinate] = static_cast<std::uint16_t>(
            value % kBaseFieldPrime);
    }
    return output;
}

void save_key_file(const std::filesystem::path& path,
                   const ByteVector& key) {
    const std::filesystem::path temporary = path.string() + ".tmp";
    std::ofstream out(temporary, std::ios::binary | std::ios::trunc);
    if (!out || key.size() != 32U) {
        throw std::runtime_error("Unable to save the OPRF key");
    }
    out.write(reinterpret_cast<const char*>(key.data()), key.size());
    out.close();
    std::error_code ec;
    std::filesystem::remove(path, ec);
    ec.clear();
    std::filesystem::rename(temporary, path, ec);
    if (ec) {
        throw std::runtime_error("Unable to finalize the OPRF key file");
    }
}

ByteVector load_key_file(const std::filesystem::path& path) {
    std::ifstream in(path, std::ios::binary);
    ByteVector key(32U);
    if (!in || !in.read(reinterpret_cast<char*>(key.data()), key.size())) {
        throw std::runtime_error("Unable to load the OPRF key file");
    }
    return key;
}

void evaluate_oprf_chunk(const ByteVector& key,
                         const ByteVector& credentials,
                         std::size_t record_count,
                         std::size_t output_bytes,
                         ByteVector& outputs) {
    outputs.assign(record_count * output_bytes, 0U);
    std::atomic<std::size_t> next{0U};
    std::exception_ptr failure;
    std::mutex failure_mutex;

    const std::size_t thread_count = std::min<std::size_t>(
        kDatabaseWorkerThreads, std::max<std::size_t>(1U, record_count));
    std::vector<std::thread> workers;
    workers.reserve(thread_count);
    for (std::size_t thread_index = 0;
         thread_index < thread_count; ++thread_index) {
        workers.emplace_back([&]() {
            try {
                OPRFWorker worker(key);
                for (;;) {
                    const std::size_t index = next.fetch_add(1U);
                    if (index >= record_count) {
                        break;
                    }
                    const ByteVector value = worker.evaluate(
                        credentials.data() + index * kCredentialBytes,
                        kCredentialBytes, output_bytes);
                    std::memcpy(outputs.data() + index * output_bytes,
                                value.data(), output_bytes);
                }
            } catch (...) {
                std::lock_guard<std::mutex> lock(failure_mutex);
                if (!failure) {
                    failure = std::current_exception();
                }
            }
        });
    }
    for (std::thread& worker : workers) {
        worker.join();
    }
    if (failure) {
        std::rethrow_exception(failure);
    }
}

void update_dataset_timings(const std::filesystem::path& path,
                            double random_ms,
                            double key_ms,
                            double oprf_ms) {
    std::fstream file(path, std::ios::binary | std::ios::in | std::ios::out);
    if (!file) {
        throw std::runtime_error("Unable to update dataset timings");
    }
    const std::streamoff offset = 16 + 8 + 8 + 8;
    file.seekp(offset);
    write_double(file, random_ms);
    write_double(file, key_ms);
    write_double(file, oprf_ms);
    file.flush();
    if (!file) {
        throw std::runtime_error("Updating dataset timings failed");
    }
}

void create_dataset(const CasePaths& paths,
                    std::uint64_t N,
                    std::size_t oprf_bytes,
                    ByteVector& key,
                    OfflineTimes& times) {
    std::error_code ec;
    std::filesystem::create_directories(paths.directory, ec);
    if (ec) {
        throw std::runtime_error("Unable to create CGuard_POLY directory");
    }

    key = generate_oprf_key(times.oprf_key_generation_ms);
    save_key_file(paths.oprf_key, key);

    const std::filesystem::path temporary = paths.dataset.string() + ".tmp";
    std::ofstream out(temporary, std::ios::binary | std::ios::trunc);
    if (!out) {
        throw std::runtime_error("Unable to create the CGuard_POLY dataset");
    }
    out.write(kDatasetMagic, sizeof(kDatasetMagic));
    write_u64(out, N);
    write_u64(out, static_cast<std::uint64_t>(oprf_bytes));
    write_u64(out, static_cast<std::uint64_t>(kCredentialBytes));
    write_double(out, 0.0);
    write_double(out, times.oprf_key_generation_ms);
    write_double(out, 0.0);

    constexpr std::size_t kChunkRecords = 1U << 18U;
    ByteVector credentials;
    ByteVector outputs;
    std::uint64_t completed = 0;
    while (completed < N) {
        const std::size_t count = static_cast<std::size_t>(
            std::min<std::uint64_t>(kChunkRecords, N - completed));
        credentials.resize(count * kCredentialBytes);

        const auto random_begin = Clock::now();
        random_bytes(credentials.data(), credentials.size());
        times.random_generation_ms += elapsed_ms(random_begin);

        const auto oprf_begin = Clock::now();
        evaluate_oprf_chunk(key, credentials, count, oprf_bytes, outputs);
        times.database_oprf_ms += elapsed_ms(oprf_begin);

        for (std::size_t i = 0; i < count; ++i) {
            out.write(reinterpret_cast<const char*>(
                          credentials.data() + i * kCredentialBytes),
                      kCredentialBytes);
            out.write(reinterpret_cast<const char*>(
                          outputs.data() + i * oprf_bytes),
                      static_cast<std::streamsize>(oprf_bytes));
        }
        if (!out) {
            throw std::runtime_error("Writing the CGuard_POLY dataset failed");
        }
        completed += count;
        std::cout << "      OPRF database records generated: "
                  << completed << " / " << N << "\n";
    }
    out.flush();
    out.close();

    std::filesystem::remove(paths.dataset, ec);
    ec.clear();
    std::filesystem::rename(temporary, paths.dataset, ec);
    if (ec) {
        throw std::runtime_error("Unable to finalize the CGuard_POLY dataset");
    }
    update_dataset_timings(paths.dataset,
                           times.random_generation_ms,
                           times.oprf_key_generation_ms,
                           times.database_oprf_ms);
}

void validate_dataset_header(std::istream& in,
                             std::uint64_t N,
                             std::size_t oprf_bytes,
                             OfflineTimes& times) {
    char magic[16] = {};
    std::uint64_t file_N = 0;
    std::uint64_t file_oprf_bytes = 0;
    std::uint64_t file_credential_bytes = 0;
    if (!in.read(magic, sizeof(magic))
        || std::memcmp(magic, kDatasetMagic, sizeof(magic)) != 0
        || !read_u64(in, file_N)
        || !read_u64(in, file_oprf_bytes)
        || !read_u64(in, file_credential_bytes)
        || !read_double(in, times.random_generation_ms)
        || !read_double(in, times.oprf_key_generation_ms)
        || !read_double(in, times.database_oprf_ms)) {
        throw std::runtime_error("The CGuard_POLY dataset header is invalid");
    }
    if (file_N != N || file_oprf_bytes != oprf_bytes
        || file_credential_bytes != kCredentialBytes) {
        throw std::runtime_error("The CGuard_POLY dataset parameters differ");
    }
}

void ensure_dataset(const CasePaths& paths,
                    std::uint64_t N,
                    std::size_t oprf_bytes,
                    ByteVector& key,
                    OfflineTimes& times) {
    if (std::filesystem::exists(paths.dataset)
        && std::filesystem::exists(paths.oprf_key)) {
        std::ifstream in(paths.dataset, std::ios::binary);
        validate_dataset_header(in, N, oprf_bytes, times);
        key = load_key_file(paths.oprf_key);
        return;
    }
    std::cout << "[OPRF offline] Generating random u||p values and P-256 OPRF outputs...\n";
    create_dataset(paths, N, oprf_bytes, key, times);
}

std::pair<ByteVector, ByteVector> read_dataset_record(
    const CasePaths& paths,
    std::uint64_t N,
    std::size_t oprf_bytes,
    std::uint64_t index) {
    if (index >= N) {
        throw std::out_of_range("Dataset record index is out of range");
    }
    std::ifstream in(paths.dataset, std::ios::binary);
    OfflineTimes ignored;
    validate_dataset_header(in, N, oprf_bytes, ignored);
    const std::streamoff header_size = 16 + 8 + 8 + 8 + 8 + 8 + 8;
    const std::uint64_t record_size = kCredentialBytes + oprf_bytes;
    in.seekg(header_size + static_cast<std::streamoff>(index * record_size));
    ByteVector credential(kCredentialBytes);
    ByteVector oprf(oprf_bytes);
    if (!in.read(reinterpret_cast<char*>(credential.data()), credential.size())
        || !in.read(reinterpret_cast<char*>(oprf.data()), oprf.size())) {
        throw std::runtime_error("Unable to read a CGuard_POLY dataset record");
    }
    return {std::move(credential), std::move(oprf)};
}

std::vector<FieldElement> load_extension_roots(
    const CasePaths& paths,
    std::uint64_t N,
    std::size_t oprf_bytes,
    OfflineTimes& times) {
    std::ifstream in(paths.dataset, std::ios::binary);
    validate_dataset_header(in, N, oprf_bytes, times);
    std::vector<FieldElement> roots(static_cast<std::size_t>(N));
    ByteVector credential(kCredentialBytes);
    ByteVector oprf(oprf_bytes);
    const auto begin = Clock::now();
    for (std::uint64_t index = 0; index < N; ++index) {
        if (!in.read(reinterpret_cast<char*>(credential.data()),
                     credential.size())
            || !in.read(reinterpret_cast<char*>(oprf.data()), oprf.size())) {
            throw std::runtime_error("The OPRF dataset ended unexpectedly");
        }
        roots[static_cast<std::size_t>(index)] =
            hash_oprf_to_extension(oprf.data(), oprf.size());
    }
    times.extension_hash_ms = elapsed_ms(begin);
    return roots;
}

std::vector<FieldElement> construct_row_polynomials(
    const std::vector<FieldElement>& roots,
    std::uint64_t N,
    const Layout& layout,
    OfflineTimes& times) {
    if (layout.polynomial_rows > std::numeric_limits<std::size_t>::max()
            / (layout.degree + 1ULL)) {
        throw std::overflow_error("Polynomial coefficient storage is too large");
    }
    std::vector<FieldElement> coefficients(
        static_cast<std::size_t>(
            layout.polynomial_rows * (layout.degree + 1ULL)),
        field_zero());

    const auto begin = Clock::now();
    std::atomic<std::uint64_t> next_row{0ULL};
    std::exception_ptr failure;
    std::mutex failure_mutex;
    const std::size_t thread_count = std::min<std::size_t>(
        kDatabaseWorkerThreads,
        static_cast<std::size_t>(layout.polynomial_rows));
    std::vector<std::thread> workers;
    workers.reserve(thread_count);

    for (std::size_t thread_index = 0;
         thread_index < thread_count; ++thread_index) {
        workers.emplace_back([&]() {
            try {
                for (;;) {
                    const std::uint64_t row = next_row.fetch_add(1ULL);
                    if (row >= layout.polynomial_rows) {
                        break;
                    }
                    const std::uint64_t first = row * layout.degree;
                    const std::size_t count = static_cast<std::size_t>(
                        std::min<std::uint64_t>(layout.degree, N - first));
                    Polynomial polynomial = polynomial_from_roots(
                        roots.data() + static_cast<std::size_t>(first), count);
                    if (polynomial.size() != count + 1U) {
                        throw std::runtime_error(
                            "A row polynomial has the wrong degree");
                    }
                    FieldElement* destination = coefficients.data()
                        + static_cast<std::size_t>(
                            row * (layout.degree + 1ULL));
                    std::copy(polynomial.begin(), polynomial.end(), destination);
                }
            } catch (...) {
                std::lock_guard<std::mutex> lock(failure_mutex);
                if (!failure) {
                    failure = std::current_exception();
                }
            }
        });
    }
    for (std::thread& worker : workers) {
        worker.join();
    }
    if (failure) {
        std::rethrow_exception(failure);
    }
    times.polynomial_ms = elapsed_ms(begin);

    // Deterministically verify one root from every non-empty row before the
    // coefficients enter the PIR matrix.
    for (std::uint64_t row = 0; row < layout.polynomial_rows; ++row) {
        const std::uint64_t first = row * layout.degree;
        if (first >= N) {
            continue;
        }
        const FieldElement value = evaluate_polynomial(
            coefficients.data()
                + static_cast<std::size_t>(row * (layout.degree + 1ULL)),
            static_cast<std::size_t>(layout.degree + 1ULL),
            roots[static_cast<std::size_t>(first)]);
        if (!field_is_zero(value)) {
            throw std::runtime_error(
                "Polynomial construction failed its root verification");
        }
    }
    return coefficients;
}

std::vector<std::uint16_t> build_coefficient_matrix(
    const std::vector<FieldElement>& coefficients,
    const Layout& layout,
    OfflineTimes& times) {
    if (layout.query_coordinates
        > std::numeric_limits<std::size_t>::max()
            / layout.response_coordinates) {
        throw std::overflow_error("The coefficient matrix is too large");
    }
    std::vector<std::uint16_t> matrix(
        static_cast<std::size_t>(
            layout.query_coordinates * layout.response_coordinates),
        0U);

    const auto begin = Clock::now();
    std::atomic<std::uint64_t> next_row{0ULL};
    std::exception_ptr failure;
    std::mutex failure_mutex;
    const std::size_t thread_count = std::min<std::size_t>(
        kDatabaseWorkerThreads,
        static_cast<std::size_t>(layout.polynomial_rows));
    std::vector<std::thread> workers;
    workers.reserve(thread_count);

    for (std::size_t thread_index = 0;
         thread_index < thread_count; ++thread_index) {
        workers.emplace_back([&]() {
            try {
                for (;;) {
                    const std::uint64_t row = next_row.fetch_add(1ULL);
                    if (row >= layout.polynomial_rows) {
                        break;
                    }
                    for (std::uint64_t power = 0;
                         power <= layout.degree; ++power) {
                        const FieldElement& coefficient = coefficients[
                            static_cast<std::size_t>(
                                row * (layout.degree + 1ULL) + power)];
                        for (std::size_t input_coordinate = 0;
                             input_coordinate < kExtensionDegree;
                             ++input_coordinate) {
                            FieldElement basis = field_zero();
                            basis[input_coordinate] = 1U;
                            const FieldElement product = field_multiply(
                                coefficient, basis);
                            const std::uint64_t matrix_row =
                                power * kExtensionDegree + input_coordinate;
                            for (std::size_t output_coordinate = 0;
                                 output_coordinate < kExtensionDegree;
                                 ++output_coordinate) {
                                const std::uint64_t matrix_column =
                                    row * kExtensionDegree + output_coordinate;
                                matrix[static_cast<std::size_t>(
                                    matrix_row * layout.response_coordinates
                                    + matrix_column)] =
                                    product[output_coordinate];
                            }
                        }
                    }
                }
            } catch (...) {
                std::lock_guard<std::mutex> lock(failure_mutex);
                if (!failure) {
                    failure = std::current_exception();
                }
            }
        });
    }
    for (std::thread& worker : workers) {
        worker.join();
    }
    if (failure) {
        std::rethrow_exception(failure);
    }
    times.coefficient_matrix_ms = elapsed_ms(begin);
    return matrix;
}

void save_coefficient_matrix(const CasePaths& paths,
                             std::uint64_t N,
                             std::size_t oprf_bits,
                             const Layout& layout,
                             const std::vector<std::uint16_t>& matrix) {
    const std::filesystem::path temporary =
        paths.coefficient_matrix.string() + ".tmp";
    std::ofstream out(temporary, std::ios::binary | std::ios::trunc);
    if (!out) {
        throw std::runtime_error("Unable to create the coefficient matrix cache");
    }
    out.write(kCoefficientMagic, sizeof(kCoefficientMagic));
    write_u64(out, N);
    write_u64(out, static_cast<std::uint64_t>(oprf_bits));
    write_u64(out, layout.degree);
    write_u64(out, layout.polynomial_rows);
    write_u64(out, layout.query_coordinates);
    write_u64(out, layout.response_coordinates);
    write_u64(out, static_cast<std::uint64_t>(matrix.size()));
    const auto hash = zippir257::sha256_u16(matrix);
    out.write(reinterpret_cast<const char*>(hash.data()), hash.size());
    out.write(reinterpret_cast<const char*>(matrix.data()),
              static_cast<std::streamsize>(
                  matrix.size() * sizeof(std::uint16_t)));
    out.flush();
    if (!out) {
        throw std::runtime_error("Writing the coefficient matrix failed");
    }
    out.close();

    std::error_code ec;
    std::filesystem::remove(paths.coefficient_matrix, ec);
    ec.clear();
    std::filesystem::rename(temporary, paths.coefficient_matrix, ec);
    if (ec) {
        throw std::runtime_error("Unable to finalize the coefficient matrix");
    }
}

std::vector<std::uint16_t> load_coefficient_matrix(
    const CasePaths& paths,
    std::uint64_t N,
    std::size_t oprf_bits,
    Layout& layout,
    std::array<unsigned char, 32>& stored_hash) {
    std::ifstream in(paths.coefficient_matrix, std::ios::binary);
    if (!in) {
        throw std::runtime_error("Unable to open the coefficient matrix cache");
    }
    char magic[16] = {};
    std::uint64_t file_N = 0;
    std::uint64_t file_bits = 0;
    std::uint64_t count = 0;
    if (!in.read(magic, sizeof(magic))
        || std::memcmp(magic, kCoefficientMagic, sizeof(magic)) != 0
        || !read_u64(in, file_N)
        || !read_u64(in, file_bits)
        || !read_u64(in, layout.degree)
        || !read_u64(in, layout.polynomial_rows)
        || !read_u64(in, layout.query_coordinates)
        || !read_u64(in, layout.response_coordinates)
        || !read_u64(in, count)
        || !in.read(reinterpret_cast<char*>(stored_hash.data()),
                    stored_hash.size())) {
        throw std::runtime_error("The coefficient matrix header is invalid");
    }
    const std::uint64_t expected =
        layout.query_coordinates * layout.response_coordinates;
    if (file_N != N || file_bits != oprf_bits || count != expected
        || count > std::numeric_limits<std::size_t>::max()) {
        throw std::runtime_error("The coefficient matrix parameters differ");
    }
    std::vector<std::uint16_t> matrix(static_cast<std::size_t>(count));
    if (!in.read(reinterpret_cast<char*>(matrix.data()),
                 static_cast<std::streamsize>(
                     matrix.size() * sizeof(std::uint16_t)))) {
        throw std::runtime_error("The coefficient matrix cache is truncated");
    }
    if (zippir257::sha256_u16(matrix) != stored_hash) {
        throw std::runtime_error("The coefficient matrix hash does not match");
    }
    return matrix;
}

std::vector<std::uint16_t> create_and_save_coefficient_matrix(
    const CasePaths& paths,
    std::uint64_t N,
    std::size_t oprf_bits,
    std::size_t oprf_bytes,
    Layout& layout,
    OfflineTimes& times,
    std::array<unsigned char, 32>& hash) {
    layout = choose_layout(N);
    std::cout << "[POLY offline] Hashing complete OPRF values into F_(257^16)...\n";
    std::vector<FieldElement> roots = load_extension_roots(
        paths, N, oprf_bytes, times);
    std::cout << "[POLY offline] Constructing "
              << layout.polynomial_rows << " degree-" << layout.degree
              << " extension-field polynomials with "
              << kDatabaseWorkerThreads << " worker threads...\n";
    std::vector<FieldElement> coefficients = construct_row_polynomials(
        roots, N, layout, times);
    roots.clear();
    roots.shrink_to_fit();

    std::cout << "[POLY offline] Building the F_257 linear-evaluation matrix "
              << layout.query_coordinates << " x "
              << layout.response_coordinates << "...\n";
    std::vector<std::uint16_t> matrix = build_coefficient_matrix(
        coefficients, layout, times);
    coefficients.clear();
    coefficients.shrink_to_fit();
    hash = zippir257::sha256_u16(matrix);
    save_coefficient_matrix(paths, N, oprf_bits, layout, matrix);
    return matrix;
}

void write_big_num_fixed(std::ostream& out,
                         const paillier_my::BigNum& value,
                         std::size_t byte_count) {
    const ByteVector bytes = value.to_fixed_bytes(byte_count);
    out.write(reinterpret_cast<const char*>(bytes.data()), bytes.size());
}

bool read_big_num_fixed(std::istream& in,
                        std::size_t byte_count,
                        paillier_my::BigNum& value) {
    ByteVector bytes(byte_count);
    if (!in.read(reinterpret_cast<char*>(bytes.data()), bytes.size())) {
        return false;
    }
    value = paillier_my::BigNum::from_bytes(bytes.data(), bytes.size());
    return true;
}

void save_protocol_state(const CasePaths& paths,
                         std::uint64_t N,
                         std::size_t oprf_bits,
                         const Layout& layout,
                         const std::array<unsigned char, 32>& matrix_hash,
                         const zippir257::ZipPIR257Protocol& protocol) {
    if (!protocol.paillier_ready_) {
        throw std::logic_error("The ZipPIR257 protocol state is not ready");
    }
    const std::size_t plain_bytes = protocol.paillier_plaintext_bytes();
    const std::size_t cipher_bytes = protocol.paillier_ciphertext_bytes();
    const std::filesystem::path temporary =
        paths.protocol_state.string() + ".tmp";
    std::ofstream out(temporary, std::ios::binary | std::ios::trunc);
    if (!out) {
        throw std::runtime_error("Unable to create the ZipPIR257 state cache");
    }
    out.write(kStateMagic, sizeof(kStateMagic));
    write_u64(out, N);
    write_u64(out, static_cast<std::uint64_t>(oprf_bits));
    write_u64(out, layout.query_coordinates);
    write_u64(out, layout.response_coordinates);
    write_u32(out, static_cast<std::uint32_t>(
        protocol.paillier_keys_.public_key.modulus_bits));
    out.write(reinterpret_cast<const char*>(matrix_hash.data()),
              matrix_hash.size());

    write_big_num_fixed(out, protocol.paillier_keys_.public_key.n,
                        plain_bytes);
    write_big_num_fixed(out, protocol.paillier_keys_.public_key.n_squared,
                        cipher_bytes);
    write_big_num_fixed(out, protocol.paillier_keys_.public_key.g,
                        plain_bytes);
    write_big_num_fixed(out, protocol.paillier_keys_.private_key.lambda,
                        plain_bytes);
    write_big_num_fixed(out, protocol.paillier_keys_.private_key.mu,
                        plain_bytes);

    write_u64(out, static_cast<std::uint64_t>(
        protocol.beck_plaintexts_.size()));
    for (const auto& value : protocol.beck_plaintexts_) {
        write_big_num_fixed(out, value, plain_bytes);
    }
    write_u64(out, static_cast<std::uint64_t>(
        protocol.beck_ciphertexts_.size()));
    for (const auto& value : protocol.beck_ciphertexts_) {
        write_big_num_fixed(out, value, cipher_bytes);
    }
    write_u64(out, static_cast<std::uint64_t>(
        protocol.compressed_hint_ciphertexts_.size()));
    for (const auto& value : protocol.compressed_hint_ciphertexts_) {
        write_big_num_fixed(out, value, cipher_bytes);
    }
    out.flush();
    if (!out) {
        throw std::runtime_error("Writing the ZipPIR257 state failed");
    }
    out.close();

    std::error_code ec;
    std::filesystem::remove(paths.protocol_state, ec);
    ec.clear();
    std::filesystem::rename(temporary, paths.protocol_state, ec);
    if (ec) {
        throw std::runtime_error("Unable to finalize the ZipPIR257 state");
    }
}

bool load_protocol_state(const CasePaths& paths,
                         std::uint64_t N,
                         std::size_t oprf_bits,
                         const Layout& layout,
                         const std::array<unsigned char, 32>& matrix_hash,
                         zippir257::ZipPIR257Protocol& protocol) {
    std::ifstream in(paths.protocol_state, std::ios::binary);
    if (!in) {
        return false;
    }
    char magic[16] = {};
    std::uint64_t file_N = 0;
    std::uint64_t file_bits = 0;
    std::uint64_t query_coordinates = 0;
    std::uint64_t response_coordinates = 0;
    std::uint32_t paillier_bits = 0;
    std::array<unsigned char, 32> stored_hash{};
    if (!in.read(magic, sizeof(magic))
        || std::memcmp(magic, kStateMagic, sizeof(magic)) != 0
        || !read_u64(in, file_N)
        || !read_u64(in, file_bits)
        || !read_u64(in, query_coordinates)
        || !read_u64(in, response_coordinates)
        || !read_u32(in, paillier_bits)
        || !in.read(reinterpret_cast<char*>(stored_hash.data()),
                    stored_hash.size())) {
        return false;
    }
    if (file_N != N || file_bits != oprf_bits
        || query_coordinates != layout.query_coordinates
        || response_coordinates != layout.response_coordinates
        || paillier_bits != zippir257::kPaillierBits
        || stored_hash != matrix_hash) {
        return false;
    }

    const std::size_t plain_bytes = (paillier_bits + 7U) / 8U;
    const std::size_t cipher_bytes = 2U * plain_bytes;
    paillier_my::PaillierKeyPair keys;
    if (!read_big_num_fixed(in, plain_bytes, keys.public_key.n)
        || !read_big_num_fixed(in, cipher_bytes,
                               keys.public_key.n_squared)
        || !read_big_num_fixed(in, plain_bytes, keys.public_key.g)
        || !read_big_num_fixed(in, plain_bytes, keys.private_key.lambda)
        || !read_big_num_fixed(in, plain_bytes, keys.private_key.mu)) {
        return false;
    }
    keys.public_key.modulus_bits = static_cast<int>(paillier_bits);

    std::uint64_t plaintext_count = 0;
    if (!read_u64(in, plaintext_count)
        || plaintext_count != protocol.params_.lwe_n) {
        return false;
    }
    std::vector<paillier_my::BigNum> plaintexts;
    plaintexts.reserve(static_cast<std::size_t>(plaintext_count));
    for (std::uint64_t i = 0; i < plaintext_count; ++i) {
        paillier_my::BigNum value;
        if (!read_big_num_fixed(in, plain_bytes, value)) {
            return false;
        }
        plaintexts.push_back(std::move(value));
    }

    std::uint64_t ciphertext_count = 0;
    if (!read_u64(in, ciphertext_count)
        || ciphertext_count != protocol.params_.lwe_n) {
        return false;
    }
    std::vector<paillier_my::BigNum> ciphertexts;
    ciphertexts.reserve(static_cast<std::size_t>(ciphertext_count));
    for (std::uint64_t i = 0; i < ciphertext_count; ++i) {
        paillier_my::BigNum value;
        if (!read_big_num_fixed(in, cipher_bytes, value)) {
            return false;
        }
        ciphertexts.push_back(std::move(value));
    }

    std::uint64_t hint_count = 0;
    if (!read_u64(in, hint_count)
        || hint_count != protocol.params_.packed_response_count) {
        return false;
    }
    std::vector<paillier_my::BigNum> hints;
    hints.reserve(static_cast<std::size_t>(hint_count));
    for (std::uint64_t i = 0; i < hint_count; ++i) {
        paillier_my::BigNum value;
        if (!read_big_num_fixed(in, cipher_bytes, value)) {
            return false;
        }
        hints.push_back(std::move(value));
    }

    protocol.paillier_keys_ = std::move(keys);
    protocol.beck_plaintexts_ = std::move(plaintexts);
    protocol.beck_ciphertexts_ = std::move(ciphertexts);
    protocol.compressed_hint_ciphertexts_ = std::move(hints);
    protocol.decrypted_hint_plaintexts_.clear();
    protocol.paillier_ready_ = true;
    protocol.ensure_rns_context();
    return true;
}


void save_decrypted_hint(
    const CasePaths& paths,
    const zippir257::ZipPIR257Protocol& protocol) {
    if (protocol.decrypted_hint_plaintexts_.size()
        != protocol.params_.packed_response_count) {
        throw std::logic_error("The decrypted Hint is incomplete");
    }
    const std::filesystem::path temporary =
        paths.decrypted_hint.string() + ".tmp";
    std::ofstream out(temporary, std::ios::binary | std::ios::trunc);
    if (!out) {
        throw std::runtime_error("Unable to create decrypted-Hint cache");
    }
    static constexpr char magic[16] = {
        'C','G','P','D','E','C','H','I','N','T','0','0','0','4','\0','\0'
    };
    out.write(magic, sizeof(magic));
    write_u64(out, static_cast<std::uint64_t>(
        protocol.decrypted_hint_plaintexts_.size()));
    const std::size_t plain_bytes = protocol.paillier_plaintext_bytes();
    for (const auto& value : protocol.decrypted_hint_plaintexts_) {
        write_big_num_fixed(out, value, plain_bytes);
    }
    out.flush();
    if (!out) {
        throw std::runtime_error("Writing decrypted-Hint cache failed");
    }
    out.close();
    std::error_code ec;
    std::filesystem::remove(paths.decrypted_hint, ec);
    ec.clear();
    std::filesystem::rename(temporary, paths.decrypted_hint, ec);
    if (ec) {
        throw std::runtime_error("Unable to finalize decrypted-Hint cache");
    }
}

bool load_decrypted_hint(
    const CasePaths& paths,
    zippir257::ZipPIR257Protocol& protocol) {
    std::ifstream in(paths.decrypted_hint, std::ios::binary);
    if (!in) {
        return false;
    }
    static constexpr char expected[16] = {
        'C','G','P','D','E','C','H','I','N','T','0','0','0','4','\0','\0'
    };
    char magic[16]{};
    std::uint64_t count = 0ULL;
    if (!in.read(magic, sizeof(magic))
        || std::memcmp(magic, expected, sizeof(magic)) != 0
        || !read_u64(in, count)
        || count != protocol.params_.packed_response_count) {
        return false;
    }
    const std::size_t plain_bytes = protocol.paillier_plaintext_bytes();
    std::vector<paillier_my::BigNum> values;
    values.reserve(static_cast<std::size_t>(count));
    for (std::uint64_t i = 0ULL; i < count; ++i) {
        paillier_my::BigNum value;
        if (!read_big_num_fixed(in, plain_bytes, value)) {
            return false;
        }
        values.push_back(std::move(value));
    }
    protocol.decrypted_hint_plaintexts_ = std::move(values);
    return true;
}

void save_performance(const CasePaths& paths,
                      std::uint64_t N,
                      std::size_t oprf_bits,
                      const Layout& layout,
                      const OfflineTimes& times) {
    const std::filesystem::path temporary =
        paths.performance.string() + ".tmp";
    std::ofstream out(temporary, std::ios::binary | std::ios::trunc);
    if (!out) {
        throw std::runtime_error("Unable to create the performance cache");
    }
    out << kPerformanceMagic << '\n';
    out << "N=" << N << '\n';
    out << "OPRF_BITS=" << oprf_bits << '\n';
    out << "DEGREE=" << layout.degree << '\n';
    out << "POLYNOMIAL_ROWS=" << layout.polynomial_rows << '\n';
    out << "QUERY_COORDINATES=" << layout.query_coordinates << '\n';
    out << "RESPONSE_COORDINATES=" << layout.response_coordinates << '\n';
    out << std::setprecision(17);
    out << "RANDOM_GENERATION_MS=" << times.random_generation_ms << '\n';
    out << "OPRF_KEY_GENERATION_MS=" << times.oprf_key_generation_ms << '\n';
    out << "DATABASE_OPRF_MS=" << times.database_oprf_ms << '\n';
    out << "EXTENSION_HASH_MS=" << times.extension_hash_ms << '\n';
    out << "POLYNOMIAL_MS=" << times.polynomial_ms << '\n';
    out << "COEFFICIENT_MATRIX_MS=" << times.coefficient_matrix_ms << '\n';
    out << "ZIPPIR_CLIENT_SETUP_MS=" << times.zippir_client_setup_ms << '\n';
    out << "ZIPPIR_GLOBAL_HINT_MS=" << times.zippir_global_hint_ms << '\n';
    out << "ZIPPIR_COMPRESSED_HINT_MS="
        << times.zippir_compressed_hint_ms << '\n';
    out << "ZIPPIR_HINT_DECRYPT_MS="
        << times.zippir_hint_decrypt_ms << '\n';
    out << "OFFLINE_SERVER_MS=" << times.offline_server_ms << '\n';
    out << "OFFLINE_CLIENT_MS=" << times.offline_client_ms << '\n';
    out << "OFFLINE_SERVER_TO_CLIENT_KIB="
        << times.offline_server_to_client_kib << '\n';
    out << "COMPLETE=1\n";
    out.flush();
    if (!out) {
        throw std::runtime_error("Writing the performance cache failed");
    }
    out.close();

    std::error_code ec;
    std::filesystem::remove(paths.performance, ec);
    ec.clear();
    std::filesystem::rename(temporary, paths.performance, ec);
    if (ec) {
        throw std::runtime_error("Unable to finalize the performance cache");
    }
}

bool load_performance(const CasePaths& paths,
                      std::uint64_t N,
                      std::size_t oprf_bits,
                      Layout& layout,
                      OfflineTimes& times) {
    std::ifstream in(paths.performance, std::ios::binary);
    if (!in) {
        return false;
    }
    std::string line;
    if (!std::getline(in, line) || line != kPerformanceMagic) {
        return false;
    }
    std::uint64_t file_N = 0;
    std::size_t file_bits = 0;
    bool complete = false;
    while (std::getline(in, line)) {
        if (!line.empty() && line.back() == '\r') {
            line.pop_back();
        }
        const std::size_t separator = line.find('=');
        if (separator == std::string::npos) {
            continue;
        }
        const std::string name = line.substr(0, separator);
        const std::string value = line.substr(separator + 1U);
        if (name == "N") file_N = std::stoull(value);
        else if (name == "OPRF_BITS") file_bits = static_cast<std::size_t>(std::stoull(value));
        else if (name == "DEGREE") layout.degree = std::stoull(value);
        else if (name == "POLYNOMIAL_ROWS") layout.polynomial_rows = std::stoull(value);
        else if (name == "QUERY_COORDINATES") layout.query_coordinates = std::stoull(value);
        else if (name == "RESPONSE_COORDINATES") layout.response_coordinates = std::stoull(value);
        else if (name == "RANDOM_GENERATION_MS") times.random_generation_ms = std::stod(value);
        else if (name == "OPRF_KEY_GENERATION_MS") times.oprf_key_generation_ms = std::stod(value);
        else if (name == "DATABASE_OPRF_MS") times.database_oprf_ms = std::stod(value);
        else if (name == "EXTENSION_HASH_MS") times.extension_hash_ms = std::stod(value);
        else if (name == "POLYNOMIAL_MS") times.polynomial_ms = std::stod(value);
        else if (name == "COEFFICIENT_MATRIX_MS") times.coefficient_matrix_ms = std::stod(value);
        else if (name == "ZIPPIR_CLIENT_SETUP_MS") times.zippir_client_setup_ms = std::stod(value);
        else if (name == "ZIPPIR_GLOBAL_HINT_MS") times.zippir_global_hint_ms = std::stod(value);
        else if (name == "ZIPPIR_COMPRESSED_HINT_MS") times.zippir_compressed_hint_ms = std::stod(value);
        else if (name == "ZIPPIR_HINT_DECRYPT_MS") times.zippir_hint_decrypt_ms = std::stod(value);
        else if (name == "OFFLINE_SERVER_MS") times.offline_server_ms = std::stod(value);
        else if (name == "OFFLINE_CLIENT_MS") times.offline_client_ms = std::stod(value);
        else if (name == "OFFLINE_SERVER_TO_CLIENT_KIB") times.offline_server_to_client_kib = std::stod(value);
        else if (name == "COMPLETE") complete = value == "1";
    }
    return complete && file_N == N && file_bits == oprf_bits;
}

std::uint64_t random_index(std::uint64_t N) {
    std::uint64_t value = 0;
    random_bytes(reinterpret_cast<unsigned char*>(&value), sizeof(value));
    return value % N;
}

std::vector<std::uint16_t> build_power_query(const FieldElement& point,
                                             const Layout& layout) {
    std::vector<std::uint16_t> query(
        static_cast<std::size_t>(layout.query_coordinates), 0U);
    FieldElement power = field_one();
    for (std::uint64_t exponent = 0;
         exponent <= layout.degree; ++exponent) {
        for (std::size_t coordinate = 0;
             coordinate < kExtensionDegree; ++coordinate) {
            query[static_cast<std::size_t>(
                exponent * kExtensionDegree + coordinate)] =
                power[coordinate];
        }
        power = field_multiply(power, point);
    }
    return query;
}

void map_offline_times_to_metrics(const OfflineTimes& times,
                                  CGuardPOLYMetrics& metrics) {
    metrics.random_dataset_generation_ms = times.random_generation_ms;
    metrics.oprf_key_generation_ms = times.oprf_key_generation_ms;
    metrics.database_oprf_evaluation_ms = times.database_oprf_ms;
    metrics.extension_hash_ms = times.extension_hash_ms;
    metrics.polynomial_construction_ms = times.polynomial_ms;
    metrics.coefficient_matrix_ms = times.coefficient_matrix_ms;
    metrics.zippir_client_setup_ms = times.zippir_client_setup_ms;
    metrics.zippir_global_hint_ms = times.zippir_global_hint_ms;
    metrics.zippir_compressed_hint_ms = times.zippir_compressed_hint_ms;
    metrics.compressed_hint_offline_decryption_ms =
        times.zippir_hint_decrypt_ms;
    metrics.offline_server_ms = times.offline_server_ms;
    metrics.offline_client_ms = times.offline_client_ms;
    metrics.offline_server_to_client_kib =
        times.offline_server_to_client_kib;
}

} // namespace

const char* communication_label(std::size_t index) noexcept {
    static constexpr const char* labels[COMM_COUNT] = {
        "offline server->client",
        "online client->server",
        "online server->client",
        "online total",
        "OPRF total"
    };
    return index < COMM_COUNT ? labels[index] : "unknown communication";
}

const char* timing_label(std::size_t index) noexcept {
    static constexpr const char* labels[TIME_COUNT] = {
        "offline server",
        "offline client",
        "online client query",
        "online server answer",
        "online client recover",
        "online total",
        "OPRF total"
    };
    return index < TIME_COUNT ? labels[index] : "unknown timing";
}

bool simulate(std::uint64_t N,
              CGuardPOLYMetrics& metrics) {
    metrics = CGuardPOLYMetrics{};
    if (N == 0ULL) {
        throw std::invalid_argument("N must be positive");
    }
    constexpr std::size_t oprf_bits = 256U;
    constexpr std::size_t oprf_bytes = 32U;
    const CasePaths paths = make_case_paths(N, oprf_bits);
    std::error_code directory_error;
    std::filesystem::create_directories(paths.directory, directory_error);
    if (directory_error) {
        throw std::runtime_error("Unable to create the CGuard_POLY directory");
    }

    std::cout
        << "\n============================================================\n"
        << "Starting CGuard_POLY over F_(257^16)\n"
        << "N=" << N << ", OPRF length=256 bits, t=16\n"
        << "OPRF database worker threads=" << kDatabaseWorkerThreads << "\n"
        << "Storage directory: " << paths.directory.string() << "\n"
        << "ZipPIR compressed Hint transfer and client decryption are offline.\n";

    OfflineTimes offline;
    ByteVector oprf_key;
    ensure_dataset(paths, N, oprf_bytes, oprf_key, offline);

    Layout layout = choose_layout(N);
    std::array<unsigned char, 32> matrix_hash{};
    std::vector<std::uint16_t> matrix;
    const bool candidate_cache =
        std::filesystem::exists(paths.coefficient_matrix)
        && std::filesystem::exists(paths.protocol_state)
        && std::filesystem::exists(paths.decrypted_hint)
        && std::filesystem::exists(paths.performance)
        && std::filesystem::exists(paths.rns_cache);

    bool loaded_complete_cache = false;
    if (candidate_cache
        && load_performance(paths, N, oprf_bits, layout, offline)) {
        matrix = load_coefficient_matrix(
            paths, N, oprf_bits, layout, matrix_hash);
        loaded_complete_cache = true;
    } else {
        matrix = create_and_save_coefficient_matrix(
            paths, N, oprf_bits, oprf_bytes,
            layout, offline, matrix_hash);
    }

    const zippir257::ZipPIR257Parameters parameters =
        zippir257::ZipPIR257Parameters::create(
            layout.query_coordinates,
            layout.response_coordinates,
            zippir257::kPaillierBits);
    zippir257::ZipPIR257Protocol protocol(
        parameters, std::move(matrix), matrix_hash, paths.directory);

    if (loaded_complete_cache) {
        if (!load_protocol_state(
                paths, N, oprf_bits, layout, matrix_hash, protocol)
            || !load_decrypted_hint(paths, protocol)
            || !protocol.load_global_hint_cache()
            || !protocol.load_rns_hint_cache(paths.rns_cache)) {
            throw std::runtime_error(
                "The CGuard_POLY offline cache is incomplete or incompatible");
        }
        std::cout
            << "Complete CGuard_POLY cache found; first-run timings and "
               "offline artifacts are loaded.\n";
    } else {
        std::cout << "[ZipPIR257 offline] Client Paillier/Beck setup...\n";
        protocol.client_setup();
        offline.zippir_client_setup_ms = protocol.client_setup_ms();

        std::cout << "[ZipPIR257 offline] Computing H=A*D...\n";
        protocol.server_global_hint();
        offline.zippir_global_hint_ms = protocol.global_hint_ms();
        protocol.save_rns_hint_cache(paths.rns_cache);

        std::cout << "[ZipPIR257 offline] Compressing H under Paillier...\n";
        protocol.server_compressed_hint();
        offline.zippir_compressed_hint_ms = protocol.compressed_hint_ms();

        std::cout << "[ZipPIR257 offline] Sending and decrypting compressed Hint...\n";
        protocol.client_decrypt_hint();
        offline.zippir_hint_decrypt_ms = protocol.hint_decrypt_ms();

        save_protocol_state(
            paths, N, oprf_bits, layout, matrix_hash, protocol);
        save_decrypted_hint(paths, protocol);

        offline.offline_server_ms =
            offline.oprf_key_generation_ms
            + offline.database_oprf_ms
            + offline.extension_hash_ms
            + offline.polynomial_ms
            + offline.coefficient_matrix_ms
            + offline.zippir_global_hint_ms
            + offline.zippir_compressed_hint_ms;
        offline.offline_client_ms =
            offline.zippir_client_setup_ms
            + offline.zippir_hint_decrypt_ms;
        const std::uint64_t hint_bytes =
            static_cast<std::uint64_t>(
                protocol.compressed_hint_ciphertexts_.size())
            * protocol.paillier_ciphertext_bytes();
        offline.offline_server_to_client_kib =
            bytes_to_kib(33ULL + hint_bytes);
        save_performance(paths, N, oprf_bits, layout, offline);
    }

    map_offline_times_to_metrics(offline, metrics);
    metrics.database_size = N;
    metrics.extension_degree = kExtensionDegree;
    metrics.polynomial_degree = layout.degree;
    metrics.polynomial_rows = layout.polynomial_rows;
    metrics.query_coordinates = layout.query_coordinates;
    metrics.response_coordinates = layout.response_coordinates;
    const long double extension_size = std::pow(
        static_cast<long double>(kBaseFieldPrime),
        static_cast<long double>(kExtensionDegree));
    metrics.global_false_positive_bound = std::min<long double>(
        1.0L, static_cast<long double>(N) / extension_size);

    struct RuntimeResult {
        bool correct = false;
        bool leaked = false;
        bool expected_row_zero = false;
        std::uint64_t zero_rows = 0ULL;
        double query_ms = 0.0;
        double answer_ms = 0.0;
        double recover_ms = 0.0;
        double oprf_ms = 0.0;
        double oprf_request_ms = 0.0;
        double oprf_server_ms = 0.0;
        double oprf_finalize_ms = 0.0;
        std::uint64_t c2s_bytes = 0ULL;
        std::uint64_t s2c_bytes = 0ULL;
    };

    auto execute = [&](const ByteVector& credential,
                       const ByteVector* expected_oprf,
                       std::uint64_t expected_row,
                       bool expected_leaked) -> RuntimeResult {
        RuntimeResult result;
        OPRFOnlineResult oprf = run_online_oprf(
            oprf_key, credential.data(), oprf_bytes);
        result.oprf_request_ms = oprf.client_request_ms;
        result.oprf_server_ms = oprf.server_evaluation_ms;
        result.oprf_finalize_ms = oprf.client_finalize_ms;
        result.oprf_ms = oprf.client_request_ms
            + oprf.server_evaluation_ms + oprf.client_finalize_ms;

        OPRFWorker direct_worker(oprf_key);
        const ByteVector direct = direct_worker.evaluate(
            credential.data(), credential.size(), oprf_bytes);
        const bool oprf_correct = direct == oprf.output
            && (expected_oprf == nullptr || *expected_oprf == oprf.output);

        const auto query_begin = Clock::now();
        const FieldElement point = hash_oprf_to_extension(
            oprf.output.data(), oprf.output.size());
        const std::vector<std::uint16_t> powers =
            build_power_query(point, layout);
        zippir257::ZipPIR257Query query =
            protocol.client_query_vector(powers);
        result.query_ms = elapsed_ms(query_begin);

        const auto answer_begin = Clock::now();
        zippir257::ZipPIR257ServerResponse response =
            protocol.server_answer(query);
        result.answer_ms = elapsed_ms(answer_begin);

        const auto recover_begin = Clock::now();
        const std::vector<std::uint16_t> evaluations =
            protocol.client_extract_vector(response);
        for (std::uint64_t row = 0ULL;
             row < layout.polynomial_rows; ++row) {
            bool zero = true;
            for (std::size_t coordinate = 0U;
                 coordinate < kExtensionDegree; ++coordinate) {
                if (evaluations[static_cast<std::size_t>(
                        row * kExtensionDegree + coordinate)] != 0U) {
                    zero = false;
                    break;
                }
            }
            if (zero) {
                ++result.zero_rows;
            }
        }
        result.leaked = result.zero_rows != 0ULL;
        result.recover_ms = elapsed_ms(recover_begin);

        // Correctness-only checks are outside all reported timers.
        if (expected_leaked && expected_row < layout.polynomial_rows) {
            result.expected_row_zero = true;
            for (std::size_t coordinate = 0U;
                 coordinate < kExtensionDegree; ++coordinate) {
                if (evaluations[static_cast<std::size_t>(
                        expected_row * kExtensionDegree + coordinate)] != 0U) {
                    result.expected_row_zero = false;
                    break;
                }
            }
        }
        result.correct = oprf_correct
            && (result.leaked == expected_leaked)
            && (!expected_leaked || result.expected_row_zero);

        const std::uint64_t pir_query_bytes =
            static_cast<std::uint64_t>(query.lwe_query.size())
                * sizeof(std::uint32_t)
            + static_cast<std::uint64_t>(query.offset_bytes_be.size());
        const std::uint64_t pir_response_bytes =
            static_cast<std::uint64_t>(response.packed_plaintexts.size())
            * protocol.paillier_plaintext_bytes();
        result.c2s_bytes = pir_query_bytes + oprf.request.size();
        result.s2c_bytes = pir_response_bytes + oprf.response.size();
        return result;
    };

    const std::uint64_t query_index = random_index(N);
    const auto stored_record = read_dataset_record(
        paths, N, oprf_bytes, query_index);
    std::cout << "\n[Correctness 1/2 + measured performance] LEAKED\n";
    const RuntimeResult leaked = execute(
        stored_record.first, &stored_record.second,
        query_index / layout.degree, true);

    std::cout << "\n[Correctness 2/2, excluded from performance] NOT LEAKED\n";
    RuntimeResult absent;
    bool absent_ok = false;
    for (std::uint32_t attempt = 1U; attempt <= 32U; ++attempt) {
        ByteVector credential(kCredentialBytes);
        random_bytes(credential.data(), credential.size());
        absent = execute(
            credential, nullptr,
            std::numeric_limits<std::uint64_t>::max(), false);
        if (absent.correct) {
            absent_ok = true;
            std::cout << "Absent query passed after " << attempt
                      << " attempt(s).\n";
            break;
        }
        // A true extension-field collision is permitted by the construction;
        // retrying avoids treating that theoretical false positive as an
        // implementation failure in this deterministic correctness test.
        if (!absent.leaked) {
            break;
        }
    }

    metrics.expected_polynomial_row = query_index / layout.degree;
    metrics.zero_polynomial_rows = leaked.zero_rows;
    metrics.leaked_query_correct = leaked.correct;
    metrics.absent_query_correct = absent_ok;
    metrics.correctness = leaked.correct && absent_ok;

    // Only the leaked query contributes to reported performance.
    metrics.online_client_query_ms = leaked.query_ms;
    metrics.online_server_answer_ms = leaked.answer_ms;
    metrics.online_client_recover_ms = leaked.recover_ms;
    metrics.oprf_client_request_ms = leaked.oprf_request_ms;
    metrics.oprf_server_evaluation_ms = leaked.oprf_server_ms;
    metrics.oprf_client_finalize_ms = leaked.oprf_finalize_ms;
    metrics.oprf_total_ms = leaked.oprf_ms;
    metrics.oprf_total_communication_kib = bytes_to_kib(66ULL);
    metrics.online_client_to_server_kib =
        bytes_to_kib(leaked.c2s_bytes);
    metrics.online_server_to_client_kib =
        bytes_to_kib(leaked.s2c_bytes);
    metrics.online_total_communication_kib =
        metrics.online_client_to_server_kib
        + metrics.online_server_to_client_kib;
    metrics.online_total_ms = leaked.oprf_ms
        + leaked.query_ms + leaked.answer_ms + leaked.recover_ms;
    metrics.online_rounds = 2U;
    metrics.oprf_rounds = 1U;

    std::cout << std::fixed << std::setprecision(6)
        << "\nRecorded metrics (LEAKED query only):\n"
        << "  offline server time       = " << metrics.offline_server_ms << " ms\n"
        << "  offline client time       = " << metrics.offline_client_ms << " ms\n"
        << "  offline server->client    = " << metrics.offline_server_to_client_kib << " KiB\n"
        << "  online rounds             = " << metrics.online_rounds << "\n"
        << "  online client->server     = " << metrics.online_client_to_server_kib << " KiB\n"
        << "  online server->client     = " << metrics.online_server_to_client_kib << " KiB\n"
        << "  online total communication= " << metrics.online_total_communication_kib << " KiB\n"
        << "  client query time         = " << metrics.online_client_query_ms << " ms\n"
        << "  server answer time        = " << metrics.online_server_answer_ms << " ms\n"
        << "  client recover time       = " << metrics.online_client_recover_ms << " ms\n"
        << "  total online time         = " << metrics.online_total_ms << " ms\n"
        << "  OPRF total time           = " << metrics.oprf_total_ms << " ms\n"
        << "  OPRF total communication  = " << metrics.oprf_total_communication_kib << " KiB\n"
        << "\nCorrectness:\n"
        << "  leaked query              = " << (metrics.leaked_query_correct ? "PASS" : "FAIL") << "\n"
        << "  absent query              = " << (metrics.absent_query_correct ? "PASS" : "FAIL") << "\n"
        << "  overall                   = " << (metrics.correctness ? "PASS" : "FAIL") << "\n"
        << "  absent-query FP bound     = " << std::scientific
        << static_cast<double>(metrics.global_false_positive_bound)
        << std::fixed << "\n"
        << "============================================================\n";
    return metrics.correctness;
}

} // namespace cguard_poly_t16
