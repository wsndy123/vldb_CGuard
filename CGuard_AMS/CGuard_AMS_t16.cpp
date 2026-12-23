#define PY_SSIZE_T_CLEAN
#include <Python.h>

#include "CGuard_AMS.h"

#include <seal/seal.h>
#include <seal/util/ntt.h>
#include <seal/util/uintarithsmallmod.h>

#include <algorithm>
#include <array>
#include <immintrin.h>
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
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/rand.h>
#include <openssl/sha.h>

#ifdef _WIN32
#include <cstdlib>
#else
#include <cstdlib>
#endif

namespace cguard_ams_t16 {
using namespace cguard_ams;
namespace {

constexpr std::size_t kExtensionDegree = 16U;
constexpr std::size_t kPackingDynamicValues = kExtensionDegree;

using Clock = std::chrono::steady_clock;
using ByteVector = std::vector<unsigned char>;
using FieldElement = std::array<std::uint16_t, kExtensionDegree>;
using Polynomial = std::vector<FieldElement>;

constexpr double kFirstNoiseSigma = 6.4;
constexpr double kSecondNoiseSigma = 3.2;
constexpr std::size_t kNaivePolynomialThreshold = 24U;
constexpr std::uint32_t kNTTPrime1 = 998244353U;
constexpr std::uint32_t kNTTRoot1 = 3U;
constexpr std::uint32_t kNTTPrime2 = 1004535809U;
constexpr std::uint32_t kNTTRoot2 = 3U;
constexpr std::uint64_t kFirstDelta =
    static_cast<std::uint64_t>(kLWEQ / kPlaintextPrime);

constexpr std::array<std::uint16_t, kExtensionDegree + 1U>
    kIrreduciblePolynomial = {
        6U, 1U, 0U, 0U, 0U, 0U, 0U, 0U,
        0U, 0U, 0U, 0U, 0U, 0U, 0U, 0U,
        1U
    };
static_assert(kIrreduciblePolynomial[kExtensionDegree] == 1U,
              "The extension polynomial must be monic");

constexpr char kSortedMagic[16] = {
    'C','G','A','M','S','S','O','R','T','0','0','0','6','\0','\0','\0'
};
constexpr char kCoefficientMagic[16] = {
    'C','G','A','M','S','C','O','E','F','0','0','0','6','\0','\0','\0'
};
constexpr char kH1Magic[16] = {
    'C','G','A','M','S','H','I','N','T','1','0','0','6','\0','\0','\0'
};
constexpr char kPackingClientMagic[16] = {
    'C','G','A','M','S','P','K','C','L','I','0','0','6','\0','\0','\0'
};
constexpr char kPackingServerMagic[16] = {
    'C','G','A','M','S','P','K','S','R','V','0','0','6','\0','\0','\0'
};
constexpr char kStaticRowsMagic[16] = {
    'C','G','A','M','S','R','O','W','S','T','1','6','6','\0','\0','\0'
};
constexpr char kPackedStaticMagic[16] = {
    'C','G','A','M','S','S','T','A','T','I','C','0','6','\0','\0','\0'
};
constexpr const char* kPerformanceMagic =
    "CGUARD_AMS_F25716_Q8_T42_CDKS_SEAL433_V6";

class OpenSSLError : public std::runtime_error {
public:
    explicit OpenSSLError(const std::string& operation)
        : std::runtime_error(make_message(operation)) {}
private:
    static std::string make_message(const std::string& operation) {
        const unsigned long code = ERR_get_error();
        if (code == 0UL) {
            return operation;
        }
        char buffer[256] = {};
        ERR_error_string_n(code, buffer, sizeof(buffer));
        return operation + ": " + buffer;
    }
};

struct BNDeleter {
    void operator()(BIGNUM* value) const noexcept { BN_free(value); }
};
struct BNCTXDeleter {
    void operator()(BN_CTX* value) const noexcept { BN_CTX_free(value); }
};
struct ECGroupDeleter {
    void operator()(EC_GROUP* value) const noexcept { EC_GROUP_free(value); }
};
struct ECPointDeleter {
    void operator()(EC_POINT* value) const noexcept { EC_POINT_free(value); }
};
using BNPtr = std::unique_ptr<BIGNUM, BNDeleter>;
using BNCTXPtr = std::unique_ptr<BN_CTX, BNCTXDeleter>;
using ECGroupPtr = std::unique_ptr<EC_GROUP, ECGroupDeleter>;
using ECPointPtr = std::unique_ptr<EC_POINT, ECPointDeleter>;

BNPtr make_bn() {
    BIGNUM* raw = BN_new();
    if (raw == nullptr) {
        throw OpenSSLError("BN_new failed");
    }
    return BNPtr(raw);
}

BNCTXPtr make_bn_ctx() {
    BN_CTX* raw = BN_CTX_new();
    if (raw == nullptr) {
        throw OpenSSLError("BN_CTX_new failed");
    }
    return BNCTXPtr(raw);
}

struct CasePaths {
    std::filesystem::path directory;
    std::filesystem::path sorted_data;
    std::filesystem::path oprf_key;
    std::filesystem::path coefficient_matrix;
    std::filesystem::path first_hint;
    std::filesystem::path packing_client;
    std::filesystem::path packing_server;
    std::filesystem::path static_rows;
    std::filesystem::path packed_static;
    std::filesystem::path response_modulus;
    std::filesystem::path performance;
};

struct Layout {
    std::uint64_t target_degree = 0;
    std::uint64_t maximum_degree = 0;
    std::uint64_t row_count = 0;
    std::uint64_t query_coordinates = 0;
    std::uint64_t response_coordinates = 0;
    std::uint64_t packed_row_bytes = 0;
    std::uint64_t response_ciphertexts = 0;
    std::vector<std::uint64_t> row_offsets;
    std::vector<std::uint64_t> flags;
};

struct SortedRecord {
    std::uint64_t hash64 = 0;
    std::array<unsigned char, kCredentialBytes> credential{};
    std::array<unsigned char, 32U> oprf{};
};

struct SortedMetadata {
    Layout layout;
    std::vector<std::uint64_t> hashes;
    std::uint64_t records_offset = 0;
    double random_generation_ms = 0.0;
    double oprf_key_generation_ms = 0.0;
    double database_oprf_ms = 0.0;
    double sorting_and_flags_ms = 0.0;
};

struct OfflineTimes {
    double random_generation_ms = 0.0;
    double oprf_key_generation_ms = 0.0;
    double database_oprf_ms = 0.0;
    double sorting_and_flags_ms = 0.0;
    double extension_hash_ms = 0.0;
    double polynomial_ms = 0.0;
    double coefficient_matrix_ms = 0.0;
    double first_hint_ms = 0.0;
    double second_hint_ms = 0.0;
    double packing_preprocess_ms = 0.0;
    double client_setup_ms = 0.0;
    double server_total_ms = 0.0;
    double client_total_ms = 0.0;
    double server_to_client_kib = 0.0;
    double client_to_server_packing_key_kib = 0.0;
};

struct OPRFOnlineResult {
    ByteVector output;
    ByteVector request;
    ByteVector response;
    double client_request_ms = 0.0;
    double server_evaluation_ms = 0.0;
    double client_finalize_ms = 0.0;
};

struct PackingClientState {
    seal::SecretKey secret_key;
    std::vector<std::uint8_t> second_secret;
    std::vector<std::uint64_t> second_base;
    std::uint64_t source_modulus = 0ULL;
    std::uint32_t response_modulus = 0U;
};

struct PackingServerState {
    seal::GaloisKeys galois_keys;
    ByteVector serialized_galois_keys;
    std::vector<std::uint64_t> public_ring_a;
    std::uint64_t source_modulus = 0ULL;
    std::uint32_t response_modulus = 0U;
};

struct QueryState {
    std::vector<std::uint32_t> first_b;
    std::vector<std::uint64_t> second_b;
    std::vector<std::uint8_t> first_secret;
    std::uint64_t selected_row = 0;
    FieldElement point{};
};

struct ServerAnswer {
    std::vector<std::uint8_t> packed_response;
    std::vector<std::uint8_t> expected_selected_row;
    double answer_ms = 0.0;
    std::uint64_t response_bytes = 0;
};

struct RecoverResult {
    bool leaked = false;
    bool row_recovered_exactly = false;
    std::array<std::uint32_t, kExtensionDegree> phase_q8{};
    double recover_ms = 0.0;
};

struct QueryExecution {
    bool expected_leaked = false;
    bool decision = false;
    bool row_exact = false;
    bool correct = false;
    double query_ms = 0.0;
    double answer_ms = 0.0;
    double recover_ms = 0.0;
    double oprf_ms = 0.0;
    std::uint64_t client_to_server_bytes = 0;
    std::uint64_t server_to_client_bytes = 0;
};

double elapsed_ms(const Clock::time_point& begin) {
    return std::chrono::duration<double, std::milli>(
        Clock::now() - begin).count();
}

double bytes_to_kib(std::uint64_t bytes) {
    return static_cast<double>(bytes) / 1024.0;
}

void random_bytes(unsigned char* output, std::size_t count) {
    constexpr std::size_t kChunk = 1U << 20U;
    std::size_t offset = 0;
    while (offset < count) {
        const std::size_t take = std::min(kChunk, count - offset);
        if (RAND_bytes(output + offset, static_cast<int>(take)) != 1) {
            throw OpenSSLError("RAND_bytes failed");
        }
        offset += take;
    }
}

void write_u8(std::ostream& out, std::uint8_t value) {
    out.put(static_cast<char>(value));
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

bool read_u8(std::istream& in, std::uint8_t& value) {
    const int ch = in.get();
    if (ch == EOF) {
        return false;
    }
    value = static_cast<std::uint8_t>(ch);
    return true;
}

bool read_u32(std::istream& in, std::uint32_t& value) {
    unsigned char bytes[4];
    if (!in.read(reinterpret_cast<char*>(bytes), sizeof(bytes))) {
        return false;
    }
    value = 0U;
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
    value = 0ULL;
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

std::array<unsigned char, 32> sha256_bytes(
    const void* data, std::size_t size) {
    std::array<unsigned char, 32> digest{};
    SHA256(static_cast<const unsigned char*>(data), size, digest.data());
    return digest;
}

template <typename T>
std::array<unsigned char, 32> sha256_vector(const std::vector<T>& values) {
    return sha256_bytes(values.data(), values.size() * sizeof(T));
}

std::filesystem::path root_directory() {
    return std::filesystem::path(".cguard-cache") / "CGuard_AMS";
}

CasePaths make_case_paths(std::uint64_t N) {
    std::ostringstream n_dir;
    n_dir << "N_" << N;
    std::ostringstream t_dir;
    t_dir << "T_16";
    CasePaths paths;
    paths.directory = root_directory() / n_dir.str() / t_dir.str();
    paths.sorted_data = paths.directory / "sorted_oprf_flags_t16_v6.bin";
    paths.oprf_key = paths.directory / "oprf_server_key_p256_v1.bin";
    paths.coefficient_matrix = paths.directory
        / "extension_polynomial_matrix_f25716_v6.bin";
    paths.first_hint = paths.directory / "first_lwe_hint_t16_q32_v6.bin";
    paths.packing_client = paths.directory / "seal433_cdks_client_t16_v6.bin";
    paths.packing_server = paths.directory / "seal433_cdks_server_t16_v6.bin";
    paths.static_rows = paths.directory / "second_static_rows_t16_q8_v6.bin";
    paths.packed_static = paths.directory / "seal433_cdks_static_hint_t16_v6.bin";
    paths.response_modulus = paths.directory / "seal433_cdks_response_modulus_t16_v6.bin";
    paths.performance = paths.directory / "CGuard_AMS_offline_performance_t16_v6.bin";
    return paths;
}

std::uint64_t ceil_div_u64(std::uint64_t value, std::uint64_t divisor) {
    if (divisor == 0ULL) {
        throw std::invalid_argument("division by zero");
    }
    return value / divisor + ((value % divisor) != 0ULL ? 1ULL : 0ULL);
}

std::uint16_t mod257(std::int64_t value) noexcept {
    value %= static_cast<std::int64_t>(kPlaintextPrime);
    if (value < 0) {
        value += kPlaintextPrime;
    }
    return static_cast<std::uint16_t>(value);
}

std::uint32_t add_mod_u32(std::uint32_t a,
                          std::uint32_t b,
                          std::uint32_t modulus) noexcept {
    const std::uint64_t sum = static_cast<std::uint64_t>(a) + b;
    return static_cast<std::uint32_t>(sum % modulus);
}

std::uint32_t sub_mod_u32(std::uint32_t a,
                          std::uint32_t b,
                          std::uint32_t modulus) noexcept {
    return a >= b ? a - b : static_cast<std::uint32_t>(
        static_cast<std::uint64_t>(a) + modulus - b);
}

std::uint32_t mul_mod_u32(std::uint32_t a,
                          std::uint32_t b,
                          std::uint32_t modulus) noexcept {
    return static_cast<std::uint32_t>(
        static_cast<std::uint64_t>(a) * b % modulus);
}

std::uint8_t modulus_switch_q32_to_q8(std::uint32_t value) noexcept {
    return static_cast<std::uint8_t>(
        (static_cast<std::uint64_t>(value) + (1ULL << 23U)) >> 24U);
}

std::uint32_t circular_distance_q8(std::uint32_t value) noexcept {
    value &= 0xFFU;
    return std::min(value, 256U - value);
}

bool threshold_zero_q8(std::uint32_t value) noexcept {
    return circular_distance_q8(value) <= kZeroThreshold;
}

std::uint8_t ideal_field_to_q8(std::uint16_t value) noexcept {
    return static_cast<std::uint8_t>(
        (static_cast<std::uint32_t>(value) * 256U + 128U) / 257U);
}

long double threshold_false_positive_probability() {
    const long double numerator = std::pow(85.0L, static_cast<long double>(kExtensionDegree)) - 1.0L;
    const long double denominator = std::pow(257.0L, static_cast<long double>(kExtensionDegree)) - 1.0L;
    return numerator / denominator;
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
            (lhs[i] + rhs[i]) % kPlaintextPrime);
    }
    return output;
}

FieldElement field_neg(const FieldElement& value) noexcept {
    FieldElement output{};
    for (std::size_t i = 0; i < kExtensionDegree; ++i) {
        output[i] = value[i] == 0U
            ? 0U
            : static_cast<std::uint16_t>(kPlaintextPrime - value[i]);
    }
    return output;
}

// F_(257^16) = F_257[alpha] / (alpha^16 + alpha + 6).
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
          ctx_(BN_CTX_new()), order_(BN_new()), field_(BN_new()),
          curve_a_(BN_new()), curve_b_(BN_new()),
          key_(BN_bin2bn(key_bytes.data(),
                         static_cast<int>(key_bytes.size()), nullptr)),
          x_(BN_new()), hash_point_(nullptr), output_point_(nullptr) {
        if (!group_ || !ctx_ || !order_ || !field_ || !curve_a_
            || !curve_b_ || !key_ || !x_) {
            throw OpenSSLError("P-256 OPRF allocation failed");
        }
        if (EC_GROUP_get_order(group_.get(), order_, ctx_.get()) != 1
            || EC_GROUP_get_curve(group_.get(), field_, curve_a_, curve_b_,
                                  ctx_.get()) != 1) {
            throw OpenSSLError("Reading P-256 parameters failed");
        }
        if (BN_is_zero(key_) || BN_cmp(key_, order_) >= 0) {
            throw std::invalid_argument("Invalid P-256 OPRF server key");
        }
        hash_point_.reset(EC_POINT_new(group_.get()));
        output_point_.reset(EC_POINT_new(group_.get()));
        if (!hash_point_ || !output_point_) {
            throw OpenSSLError("EC_POINT_new failed");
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
            'C','G','u','a','r','d','_','A','M','S','_','H','2','C','_','V','1'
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
                throw OpenSSLError("Hash-to-curve BN operation failed");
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
            throw OpenSSLError("P-256 OPRF evaluation failed");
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
            throw OpenSSLError("P-256 point serialization failed");
        }
        static constexpr unsigned char domain[] = {
            'C','G','u','a','r','d','_','A','M','S','_','O','P','R','F','_','V','1'
        };
        ByteVector material(sizeof(domain) + encoded.size());
        std::memcpy(material.data(), domain, sizeof(domain));
        std::memcpy(material.data() + sizeof(domain), encoded.data(), encoded.size());
        std::array<unsigned char, 32> digest{};
        SHA256(material.data(), material.size(), digest.data());
        if (output_bytes > digest.size()) {
            throw std::invalid_argument("The OPRF output is too long");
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

ByteVector bn_to_fixed_bytes(const BIGNUM* value, std::size_t size) {
    ByteVector output(size, 0U);
    if (BN_bn2binpad(value, output.data(), static_cast<int>(size))
        != static_cast<int>(size)) {
        throw OpenSSLError("BN_bn2binpad failed");
    }
    return output;
}

ByteVector generate_oprf_key(double& elapsed) {
    const auto begin = Clock::now();
    ECGroupPtr group(EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1));
    BNCTXPtr ctx = make_bn_ctx();
    BNPtr order = make_bn();
    BNPtr key = make_bn();
    if (!group
        || EC_GROUP_get_order(group.get(), order.get(), ctx.get()) != 1) {
        throw OpenSSLError("Reading P-256 group order failed");
    }
    do {
        if (BN_rand_range(key.get(), order.get()) != 1) {
            throw OpenSSLError("BN_rand_range(OPRF key) failed");
        }
    } while (BN_is_zero(key.get()));
    elapsed = elapsed_ms(begin);
    return bn_to_fixed_bytes(key.get(), 32U);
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
    BNPtr blind = make_bn();
    BNPtr inverse_blind = make_bn();
    if (!hashed || !request_point || !response_point || !unblinded) {
        throw OpenSSLError("P-256 online OPRF allocation failed");
    }

    const auto request_begin = Clock::now();
    worker.hash_to_curve(credential, kCredentialBytes, hashed.get());
    do {
        if (BN_rand_range(blind.get(), worker.order()) != 1) {
            throw OpenSSLError("BN_rand_range(OPRF blind) failed");
        }
    } while (BN_is_zero(blind.get()));
    if (EC_POINT_mul(worker.group(), request_point.get(), nullptr,
                     hashed.get(), blind.get(), worker.context()) != 1) {
        throw OpenSSLError("P-256 OPRF blinding failed");
    }
    result.request.resize(33U);
    if (EC_POINT_point2oct(
            worker.group(), request_point.get(), POINT_CONVERSION_COMPRESSED,
            result.request.data(), result.request.size(), worker.context())
        != result.request.size()) {
        throw OpenSSLError("OPRF request serialization failed");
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
        throw OpenSSLError("OPRF server evaluation failed");
    }
    result.response.resize(33U);
    if (EC_POINT_point2oct(
            worker.group(), response_point.get(), POINT_CONVERSION_COMPRESSED,
            result.response.data(), result.response.size(), worker.context())
        != result.response.size()) {
        throw OpenSSLError("OPRF response serialization failed");
    }
    result.server_evaluation_ms = elapsed_ms(server_begin);

    const auto finalize_begin = Clock::now();
    ECPointPtr decoded_response(EC_POINT_new(worker.group()));
    if (!decoded_response
        || EC_POINT_oct2point(worker.group(), decoded_response.get(),
                              result.response.data(), result.response.size(),
                              worker.context()) != 1
        || BN_mod_inverse(inverse_blind.get(), blind.get(), worker.order(),
                          worker.context()) == nullptr
        || EC_POINT_mul(worker.group(), unblinded.get(), nullptr,
                        decoded_response.get(), inverse_blind.get(),
                        worker.context()) != 1) {
        throw OpenSSLError("OPRF client finalization failed");
    }
    result.output = worker.hash_output_point(unblinded.get(), output_bytes);
    result.client_finalize_ms = elapsed_ms(finalize_begin);
    return result;
}

void evaluate_oprf_parallel(const ByteVector& key,
                            std::vector<SortedRecord>& records,
                            std::size_t oprf_bytes) {
    std::atomic<std::size_t> next{0U};
    std::exception_ptr failure;
    std::mutex failure_mutex;
    const std::size_t thread_count = std::min<std::size_t>(
        kDatabaseWorkerThreads, std::max<std::size_t>(1U, records.size()));
    std::vector<std::thread> workers;
    workers.reserve(thread_count);
    for (std::size_t thread_index = 0;
         thread_index < thread_count; ++thread_index) {
        workers.emplace_back([&]() {
            try {
                OPRFWorker worker(key);
                for (;;) {
                    const std::size_t index = next.fetch_add(1U);
                    if (index >= records.size()) {
                        break;
                    }
                    const ByteVector output = worker.evaluate(
                        records[index].credential.data(), kCredentialBytes,
                        oprf_bytes);
                    std::copy(output.begin(), output.end(),
                              records[index].oprf.begin());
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

FieldElement hash_oprf_to_extension(const unsigned char* oprf,
                                    std::size_t oprf_bytes) {
    FieldElement output{};
    static constexpr unsigned char domain[] = {
        'C','G','u','a','r','d','_','A','M','S','_',
        'F','2','5','7','1','6','_','V','6'
    };
    ByteVector material(sizeof(domain) + 1U + oprf_bytes);
    std::memcpy(material.data(), domain, sizeof(domain));
    std::memcpy(material.data() + sizeof(domain) + 1U, oprf, oprf_bytes);
    std::array<unsigned char, 32> digest{};
    for (std::size_t coordinate = 0;
         coordinate < kExtensionDegree; ++coordinate) {
        material[sizeof(domain)] = static_cast<unsigned char>(coordinate);
        SHA256(material.data(), material.size(), digest.data());
        std::uint64_t value = 0ULL;
        for (std::size_t i = 0; i < 8U; ++i) {
            value = (value << 8U) | digest[i];
        }
        output[coordinate] = static_cast<std::uint16_t>(
            value % kPlaintextPrime);
    }
    return output;
}

std::uint64_t hash_oprf_to_u64(const unsigned char* oprf,
                               std::size_t oprf_bytes) {
    static constexpr unsigned char domain[] = {
        'C','G','u','a','r','d','_','A','M','S','_','S','O','R','T','6','4','_','V','1'
    };
    ByteVector material(sizeof(domain) + oprf_bytes);
    std::memcpy(material.data(), domain, sizeof(domain));
    std::memcpy(material.data() + sizeof(domain), oprf, oprf_bytes);
    std::array<unsigned char, 32> digest{};
    SHA256(material.data(), material.size(), digest.data());
    std::uint64_t value = 0ULL;
    for (std::size_t i = 0; i < 8U; ++i) {
        value = (value << 8U) | digest[i];
    }
    return value;
}

void save_oprf_key(const std::filesystem::path& path,
                   const ByteVector& key) {
    const std::filesystem::path temporary = path.string() + ".tmp";
    std::ofstream out(temporary, std::ios::binary | std::ios::trunc);
    if (!out || key.size() != 32U) {
        throw std::runtime_error("Unable to save the OPRF key");
    }
    out.write(reinterpret_cast<const char*>(key.data()),
              static_cast<std::streamsize>(key.size()));
    out.close();
    std::error_code ec;
    std::filesystem::remove(path, ec);
    ec.clear();
    std::filesystem::rename(temporary, path, ec);
    if (ec) {
        throw std::runtime_error("Unable to finalize the OPRF key file");
    }
}

ByteVector load_oprf_key(const std::filesystem::path& path) {
    std::ifstream in(path, std::ios::binary);
    ByteVector key(32U);
    if (!in || !in.read(reinterpret_cast<char*>(key.data()),
                        static_cast<std::streamsize>(key.size()))) {
        throw std::runtime_error("Unable to load the OPRF key");
    }
    return key;
}


Layout partition_sorted_records(const std::vector<SortedRecord>& records) {
    if (records.empty()) {
        throw std::invalid_argument("The sorted database cannot be empty");
    }
    Layout layout;
    layout.target_degree = static_cast<std::uint64_t>(std::ceil(
        std::sqrt(static_cast<long double>(records.size()))));
    layout.target_degree = std::max<std::uint64_t>(1ULL,
                                                   layout.target_degree);
    layout.row_offsets.push_back(0ULL);
    std::uint64_t start = 0ULL;
    while (start < records.size()) {
        std::uint64_t end = std::min<std::uint64_t>(
            static_cast<std::uint64_t>(records.size()),
            start + layout.target_degree);
        while (end < records.size()
               && records[static_cast<std::size_t>(end - 1ULL)].hash64
                   == records[static_cast<std::size_t>(end)].hash64) {
            ++end;
        }
        layout.maximum_degree = std::max(
            layout.maximum_degree, end - start);
        layout.flags.push_back(
            records[static_cast<std::size_t>(end - 1ULL)].hash64);
        layout.row_offsets.push_back(end);
        start = end;
    }
    layout.row_count = static_cast<std::uint64_t>(layout.flags.size());
    layout.query_coordinates = kExtensionDegree
        * (layout.maximum_degree + 1ULL);
    layout.response_coordinates = kExtensionDegree * layout.row_count;
    layout.packed_row_bytes = kExtensionDegree
        * (static_cast<std::uint64_t>(kFirstLWEDimension) + 1ULL);
    layout.response_ciphertexts = ceil_div_u64(
        layout.packed_row_bytes,
        static_cast<std::uint64_t>(kSecondLWEDimension));
    return layout;
}

void save_sorted_database(const CasePaths& paths,
                          std::uint64_t N,
                          std::size_t oprf_bytes,
                          const std::vector<SortedRecord>& records,
                          const Layout& layout,
                          const OfflineTimes& times) {
    const std::filesystem::path temporary = paths.sorted_data.string() + ".tmp";
    std::ofstream out(temporary, std::ios::binary | std::ios::trunc);
    if (!out) {
        throw std::runtime_error("Unable to create the sorted database cache");
    }
    out.write(kSortedMagic, sizeof(kSortedMagic));
    write_u64(out, N);
    write_u64(out, static_cast<std::uint64_t>(oprf_bytes));
    write_u64(out, layout.target_degree);
    write_u64(out, layout.maximum_degree);
    write_u64(out, layout.row_count);
    write_u64(out, layout.query_coordinates);
    write_u64(out, layout.response_coordinates);
    write_u64(out, layout.packed_row_bytes);
    write_u64(out, layout.response_ciphertexts);
    write_double(out, times.random_generation_ms);
    write_double(out, times.oprf_key_generation_ms);
    write_double(out, times.database_oprf_ms);
    write_double(out, times.sorting_and_flags_ms);

    write_u64(out, static_cast<std::uint64_t>(layout.row_offsets.size()));
    for (std::uint64_t value : layout.row_offsets) {
        write_u64(out, value);
    }
    write_u64(out, static_cast<std::uint64_t>(layout.flags.size()));
    for (std::uint64_t value : layout.flags) {
        write_u64(out, value);
    }
    write_u64(out, static_cast<std::uint64_t>(records.size()));
    for (const SortedRecord& record : records) {
        write_u64(out, record.hash64);
    }
    write_u64(out, static_cast<std::uint64_t>(records.size()));
    for (const SortedRecord& record : records) {
        out.write(reinterpret_cast<const char*>(record.credential.data()),
                  static_cast<std::streamsize>(record.credential.size()));
        out.write(reinterpret_cast<const char*>(record.oprf.data()),
                  static_cast<std::streamsize>(record.oprf.size()));
    }
    out.flush();
    if (!out) {
        throw std::runtime_error("Writing the sorted database cache failed");
    }
    out.close();
    std::error_code ec;
    std::filesystem::remove(paths.sorted_data, ec);
    ec.clear();
    std::filesystem::rename(temporary, paths.sorted_data, ec);
    if (ec) {
        throw std::runtime_error("Unable to finalize the sorted database cache");
    }
}

SortedMetadata load_sorted_metadata(const CasePaths& paths,
                                    std::uint64_t N,
                                    std::size_t oprf_bytes) {
    std::ifstream in(paths.sorted_data, std::ios::binary);
    if (!in) {
        throw std::runtime_error("Unable to open the sorted database cache");
    }
    SortedMetadata metadata;
    char magic[16] = {};
    std::uint64_t file_N = 0ULL;
    std::uint64_t file_oprf_bytes = 0ULL;
    std::uint64_t count = 0ULL;
    if (!in.read(magic, sizeof(magic))
        || std::memcmp(magic, kSortedMagic, sizeof(magic)) != 0
        || !read_u64(in, file_N)
        || !read_u64(in, file_oprf_bytes)
        || !read_u64(in, metadata.layout.target_degree)
        || !read_u64(in, metadata.layout.maximum_degree)
        || !read_u64(in, metadata.layout.row_count)
        || !read_u64(in, metadata.layout.query_coordinates)
        || !read_u64(in, metadata.layout.response_coordinates)
        || !read_u64(in, metadata.layout.packed_row_bytes)
        || !read_u64(in, metadata.layout.response_ciphertexts)
        || !read_double(in, metadata.random_generation_ms)
        || !read_double(in, metadata.oprf_key_generation_ms)
        || !read_double(in, metadata.database_oprf_ms)
        || !read_double(in, metadata.sorting_and_flags_ms)
        || file_N != N || file_oprf_bytes != oprf_bytes) {
        throw std::runtime_error("The sorted database header is invalid");
    }

    if (!read_u64(in, count)
        || count != metadata.layout.row_count + 1ULL
        || count > std::numeric_limits<std::size_t>::max()) {
        throw std::runtime_error("The sorted row-offset table is invalid");
    }
    metadata.layout.row_offsets.resize(static_cast<std::size_t>(count));
    for (std::uint64_t& value : metadata.layout.row_offsets) {
        if (!read_u64(in, value)) {
            throw std::runtime_error("The row-offset table is truncated");
        }
    }
    if (!read_u64(in, count)
        || count != metadata.layout.row_count
        || count > std::numeric_limits<std::size_t>::max()) {
        throw std::runtime_error("The flag table is invalid");
    }
    metadata.layout.flags.resize(static_cast<std::size_t>(count));
    for (std::uint64_t& value : metadata.layout.flags) {
        if (!read_u64(in, value)) {
            throw std::runtime_error("The flag table is truncated");
        }
    }
    if (!read_u64(in, count) || count != N
        || count > std::numeric_limits<std::size_t>::max()) {
        throw std::runtime_error("The sorted hash table is invalid");
    }
    metadata.hashes.resize(static_cast<std::size_t>(count));
    for (std::uint64_t& value : metadata.hashes) {
        if (!read_u64(in, value)) {
            throw std::runtime_error("The sorted hash table is truncated");
        }
    }
    std::uint64_t record_count = 0ULL;
    if (!read_u64(in, record_count) || record_count != N) {
        throw std::runtime_error("The sorted record count is invalid");
    }
    metadata.records_offset = static_cast<std::uint64_t>(in.tellg());
    return metadata;
}

SortedRecord read_sorted_record(const CasePaths& paths,
                                const SortedMetadata& metadata,
                                std::uint64_t index) {
    if (index >= metadata.hashes.size()) {
        throw std::out_of_range("Sorted-record index is out of range");
    }
    constexpr std::uint64_t kSerializedRecordBytes =
        kCredentialBytes + 32ULL;
    std::ifstream in(paths.sorted_data, std::ios::binary);
    if (!in) {
        throw std::runtime_error("Unable to open the sorted database cache");
    }
    in.seekg(static_cast<std::streamoff>(metadata.records_offset
        + index * kSerializedRecordBytes));
    SortedRecord record;
    record.hash64 = metadata.hashes[static_cast<std::size_t>(index)];
    if (!in.read(reinterpret_cast<char*>(record.credential.data()),
                 static_cast<std::streamsize>(record.credential.size()))
        || !in.read(reinterpret_cast<char*>(record.oprf.data()),
                    static_cast<std::streamsize>(record.oprf.size()))) {
        throw std::runtime_error("Unable to read a sorted database record");
    }
    return record;
}

std::vector<SortedRecord> create_sorted_database(
    const CasePaths& paths,
    std::uint64_t N,
    std::size_t oprf_bytes,
    ByteVector& key,
    Layout& layout,
    OfflineTimes& times) {
    std::error_code ec;
    std::filesystem::create_directories(paths.directory, ec);
    if (ec) {
        throw std::runtime_error("Unable to create the CGuard_AMS directory");
    }

    key = generate_oprf_key(times.oprf_key_generation_ms);
    save_oprf_key(paths.oprf_key, key);
    if (N > std::numeric_limits<std::size_t>::max()) {
        throw std::overflow_error("N exceeds the addressable record count");
    }
    std::vector<SortedRecord> records(static_cast<std::size_t>(N));

    const auto random_begin = Clock::now();
    for (SortedRecord& record : records) {
        random_bytes(record.credential.data(), record.credential.size());
    }
    times.random_generation_ms = elapsed_ms(random_begin);

    std::cout << "[OPRF offline] Evaluating " << N
              << " database credentials with "
              << kDatabaseWorkerThreads << " worker threads...\n";
    const auto oprf_begin = Clock::now();
    evaluate_oprf_parallel(key, records, oprf_bytes);
    times.database_oprf_ms = elapsed_ms(oprf_begin);

    const auto sort_begin = Clock::now();
    for (SortedRecord& record : records) {
        record.hash64 = hash_oprf_to_u64(record.oprf.data(), oprf_bytes);
    }
    std::sort(records.begin(), records.end(),
              [](const SortedRecord& lhs, const SortedRecord& rhs) {
                  if (lhs.hash64 != rhs.hash64) {
                      return lhs.hash64 < rhs.hash64;
                  }
                  return std::lexicographical_compare(
                      lhs.oprf.begin(), lhs.oprf.end(),
                      rhs.oprf.begin(), rhs.oprf.end());
              });
    layout = partition_sorted_records(records);
    times.sorting_and_flags_ms = elapsed_ms(sort_begin);
    save_sorted_database(paths, N, oprf_bytes, records, layout, times);
    return records;
}

std::uint64_t locate_row(const Layout& layout, std::uint64_t hash64) {
    const auto it = std::lower_bound(
        layout.flags.begin(), layout.flags.end(), hash64);
    if (it == layout.flags.end()) {
        return layout.row_count - 1ULL;
    }
    return static_cast<std::uint64_t>(it - layout.flags.begin());
}


std::vector<FieldElement> construct_polynomial_coefficients(
    const std::vector<SortedRecord>& records,
    std::size_t oprf_bytes,
    const Layout& layout,
    OfflineTimes& times) {
    const auto hash_begin = Clock::now();
    std::vector<FieldElement> roots(records.size());
    for (std::size_t i = 0; i < records.size(); ++i) {
        roots[i] = hash_oprf_to_extension(records[i].oprf.data(), oprf_bytes);
    }
    times.extension_hash_ms = elapsed_ms(hash_begin);

    if (layout.row_count > std::numeric_limits<std::size_t>::max()
            / (layout.maximum_degree + 1ULL)) {
        throw std::overflow_error("The polynomial coefficient table is too large");
    }
    std::vector<FieldElement> coefficients(
        static_cast<std::size_t>(
            layout.row_count * (layout.maximum_degree + 1ULL)),
        field_zero());

    std::cout << "[POLY offline] Constructing " << layout.row_count
              << " extension-field polynomials, maximum degree "
              << layout.maximum_degree << ", single-threaded...\n";
    const auto polynomial_begin = Clock::now();
    for (std::uint64_t row = 0; row < layout.row_count; ++row) {
        const std::uint64_t first = layout.row_offsets[
            static_cast<std::size_t>(row)];
        const std::uint64_t end = layout.row_offsets[
            static_cast<std::size_t>(row + 1ULL)];
        const std::size_t count = static_cast<std::size_t>(end - first);
        Polynomial polynomial = polynomial_from_roots(
            roots.data() + static_cast<std::size_t>(first), count);
        if (polynomial.size() != count + 1U) {
            throw std::runtime_error("A row polynomial has the wrong degree");
        }
        FieldElement* destination = coefficients.data()
            + static_cast<std::size_t>(
                row * (layout.maximum_degree + 1ULL));
        std::copy(polynomial.begin(), polynomial.end(), destination);

        const FieldElement verification = evaluate_polynomial(
            destination,
            static_cast<std::size_t>(layout.maximum_degree + 1ULL),
            roots[static_cast<std::size_t>(first)]);
        if (!field_is_zero(verification)) {
            throw std::runtime_error(
                "Polynomial construction failed root verification");
        }
    }
    times.polynomial_ms = elapsed_ms(polynomial_begin);
    return coefficients;
}

std::vector<std::uint16_t> build_coefficient_matrix_single_thread(
    const std::vector<FieldElement>& coefficients,
    const Layout& layout,
    OfflineTimes& times) {
    if (layout.query_coordinates > std::numeric_limits<std::size_t>::max()
            / layout.response_coordinates) {
        throw std::overflow_error("The coefficient matrix is too large");
    }
    std::vector<std::uint16_t> matrix(
        static_cast<std::size_t>(
            layout.query_coordinates * layout.response_coordinates),
        0U);
    std::cout << "[POLY offline] Building the F_257 evaluation matrix "
              << layout.query_coordinates << " x "
              << layout.response_coordinates
              << " single-threaded...\n";
    const auto begin = Clock::now();
    for (std::uint64_t row = 0; row < layout.row_count; ++row) {
        for (std::uint64_t power = 0;
             power <= layout.maximum_degree; ++power) {
            const FieldElement& coefficient = coefficients[
                static_cast<std::size_t>(
                    row * (layout.maximum_degree + 1ULL) + power)];
            for (std::size_t input_coordinate = 0;
                 input_coordinate < kExtensionDegree;
                 ++input_coordinate) {
                FieldElement basis = field_zero();
                basis[input_coordinate] = 1U;
                const FieldElement product = field_multiply(coefficient, basis);
                const std::uint64_t matrix_row =
                    power * kExtensionDegree + input_coordinate;
                for (std::size_t output_coordinate = 0;
                     output_coordinate < kExtensionDegree;
                     ++output_coordinate) {
                    const std::uint64_t matrix_column =
                        row * kExtensionDegree + output_coordinate;
                    matrix[static_cast<std::size_t>(
                        matrix_row * layout.response_coordinates
                        + matrix_column)] = product[output_coordinate];
                }
            }
        }
    }
    times.coefficient_matrix_ms = elapsed_ms(begin);
    return matrix;
}

void save_u16_matrix(const std::filesystem::path& path,
                     const char magic[16],
                     std::uint64_t rows,
                     std::uint64_t columns,
                     const std::vector<std::uint16_t>& matrix) {
    const std::filesystem::path temporary = path.string() + ".tmp";
    std::ofstream out(temporary, std::ios::binary | std::ios::trunc);
    if (!out) {
        throw std::runtime_error("Unable to create a uint16 matrix cache");
    }
    out.write(magic, 16);
    write_u64(out, rows);
    write_u64(out, columns);
    write_u64(out, static_cast<std::uint64_t>(matrix.size()));
    const auto digest = sha256_vector(matrix);
    out.write(reinterpret_cast<const char*>(digest.data()), digest.size());
    out.write(reinterpret_cast<const char*>(matrix.data()),
              static_cast<std::streamsize>(matrix.size() * sizeof(std::uint16_t)));
    out.flush();
    if (!out) {
        throw std::runtime_error("Writing a uint16 matrix cache failed");
    }
    out.close();
    std::error_code ec;
    std::filesystem::remove(path, ec);
    ec.clear();
    std::filesystem::rename(temporary, path, ec);
    if (ec) {
        throw std::runtime_error("Unable to finalize a uint16 matrix cache");
    }
}

std::vector<std::uint16_t> load_u16_matrix(
    const std::filesystem::path& path,
    const char magic[16],
    std::uint64_t expected_rows,
    std::uint64_t expected_columns) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        throw std::runtime_error("Unable to open a uint16 matrix cache");
    }
    char file_magic[16] = {};
    std::uint64_t rows = 0ULL;
    std::uint64_t columns = 0ULL;
    std::uint64_t count = 0ULL;
    std::array<unsigned char, 32> stored_digest{};
    if (!in.read(file_magic, sizeof(file_magic))
        || std::memcmp(file_magic, magic, 16) != 0
        || !read_u64(in, rows)
        || !read_u64(in, columns)
        || !read_u64(in, count)
        || !in.read(reinterpret_cast<char*>(stored_digest.data()),
                    stored_digest.size())
        || rows != expected_rows || columns != expected_columns
        || count != rows * columns
        || count > std::numeric_limits<std::size_t>::max()) {
        throw std::runtime_error("A uint16 matrix cache header is invalid");
    }
    std::vector<std::uint16_t> matrix(static_cast<std::size_t>(count));
    if (!in.read(reinterpret_cast<char*>(matrix.data()),
                 static_cast<std::streamsize>(matrix.size()
                                              * sizeof(std::uint16_t)))) {
        throw std::runtime_error("A uint16 matrix cache is truncated");
    }
    if (sha256_vector(matrix) != stored_digest) {
        throw std::runtime_error("A uint16 matrix cache hash does not match");
    }
    return matrix;
}

void save_u32_matrix(const std::filesystem::path& path,
                     const char magic[16],
                     std::uint64_t rows,
                     std::uint64_t columns,
                     const std::vector<std::uint32_t>& matrix) {
    const std::filesystem::path temporary = path.string() + ".tmp";
    std::ofstream out(temporary, std::ios::binary | std::ios::trunc);
    if (!out) {
        throw std::runtime_error("Unable to create a uint32 matrix cache");
    }
    out.write(magic, 16);
    write_u64(out, rows);
    write_u64(out, columns);
    write_u64(out, static_cast<std::uint64_t>(matrix.size()));
    const auto digest = sha256_vector(matrix);
    out.write(reinterpret_cast<const char*>(digest.data()), digest.size());
    out.write(reinterpret_cast<const char*>(matrix.data()),
              static_cast<std::streamsize>(matrix.size() * sizeof(std::uint32_t)));
    out.flush();
    if (!out) {
        throw std::runtime_error("Writing a uint32 matrix cache failed");
    }
    out.close();
    std::error_code ec;
    std::filesystem::remove(path, ec);
    ec.clear();
    std::filesystem::rename(temporary, path, ec);
    if (ec) {
        throw std::runtime_error("Unable to finalize a uint32 matrix cache");
    }
}

std::vector<std::uint32_t> load_u32_matrix(
    const std::filesystem::path& path,
    const char magic[16],
    std::uint64_t expected_rows,
    std::uint64_t expected_columns) {
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        throw std::runtime_error("Unable to open a uint32 matrix cache");
    }
    char file_magic[16] = {};
    std::uint64_t rows = 0ULL;
    std::uint64_t columns = 0ULL;
    std::uint64_t count = 0ULL;
    std::array<unsigned char, 32> stored_digest{};
    if (!in.read(file_magic, sizeof(file_magic))
        || std::memcmp(file_magic, magic, 16) != 0
        || !read_u64(in, rows)
        || !read_u64(in, columns)
        || !read_u64(in, count)
        || !in.read(reinterpret_cast<char*>(stored_digest.data()),
                    stored_digest.size())
        || rows != expected_rows || columns != expected_columns
        || count != rows * columns
        || count > std::numeric_limits<std::size_t>::max()) {
        throw std::runtime_error("A uint32 matrix cache header is invalid");
    }
    std::vector<std::uint32_t> matrix(static_cast<std::size_t>(count));
    if (!in.read(reinterpret_cast<char*>(matrix.data()),
                 static_cast<std::streamsize>(matrix.size()
                                              * sizeof(std::uint32_t)))) {
        throw std::runtime_error("A uint32 matrix cache is truncated");
    }
    if (sha256_vector(matrix) != stored_digest) {
        throw std::runtime_error("A uint32 matrix cache hash does not match");
    }
    return matrix;
}


class PyObjectHolder {
public:
    explicit PyObjectHolder(PyObject* object = nullptr) noexcept
        : object_(object) {}
    ~PyObjectHolder() { Py_XDECREF(object_); }
    PyObjectHolder(const PyObjectHolder&) = delete;
    PyObjectHolder& operator=(const PyObjectHolder&) = delete;
    PyObjectHolder(PyObjectHolder&& other) noexcept : object_(other.object_) {
        other.object_ = nullptr;
    }
    PyObjectHolder& operator=(PyObjectHolder&& other) noexcept {
        if (this != &other) {
            Py_XDECREF(object_);
            object_ = other.object_;
            other.object_ = nullptr;
        }
        return *this;
    }
    PyObject* get() const noexcept { return object_; }
    explicit operator bool() const noexcept { return object_ != nullptr; }
private:
    PyObject* object_;
};

std::string python_error_string(const std::string& prefix) {
    if (!PyErr_Occurred()) {
        return prefix;
    }
    PyObject* type = nullptr;
    PyObject* value = nullptr;
    PyObject* traceback = nullptr;
    PyErr_Fetch(&type, &value, &traceback);
    PyErr_NormalizeException(&type, &value, &traceback);
    std::string detail = "unknown Python error";
    if (value != nullptr) {
        PyObjectHolder text(PyObject_Str(value));
        if (text) {
            const char* utf8 = PyUnicode_AsUTF8(text.get());
            if (utf8 != nullptr) {
                detail = utf8;
            }
        }
    }
    Py_XDECREF(type);
    Py_XDECREF(value);
    Py_XDECREF(traceback);
    return prefix + ": " + detail;
}

void set_process_environment(const char* name, const char* value) {
#ifdef _WIN32
    if (_putenv_s(name, value) != 0) {
        throw std::runtime_error(std::string("_putenv_s failed for ") + name);
    }
#else
    if (setenv(name, value, 1) != 0) {
        throw std::runtime_error(std::string("setenv failed for ") + name);
    }
#endif
}

class NumPyRuntime {
public:
    static NumPyRuntime& instance() {
        static NumPyRuntime runtime;
        return runtime;
    }

    std::vector<std::uint32_t> dot_u32_u16_mod(
        const std::uint32_t* left,
        std::uint64_t left_rows,
        std::uint64_t inner,
        const std::uint16_t* right,
        std::uint64_t right_columns,
        std::uint64_t modulus) {
        if (left == nullptr || right == nullptr
            || left_rows == 0ULL || inner == 0ULL
            || right_columns == 0ULL
            || modulus < 2ULL || modulus > (1ULL << 32U)) {
            throw std::invalid_argument("Invalid NumPy matrix product");
        }
        if (left_rows > std::numeric_limits<std::size_t>::max()
                / right_columns) {
            throw std::overflow_error("The NumPy output is too large");
        }
        std::vector<std::uint32_t> output(
            static_cast<std::size_t>(left_rows * right_columns), 0U);
        constexpr std::uint64_t kInnerBlock = 4096ULL;
        for (std::uint64_t begin = 0ULL;
             begin < inner; begin += kInnerBlock) {
            const std::uint64_t block = std::min<std::uint64_t>(
                kInnerBlock, inner - begin);
            std::vector<std::uint32_t> left_block(
                static_cast<std::size_t>(left_rows * block));
            for (std::uint64_t row = 0ULL; row < left_rows; ++row) {
                std::memcpy(
                    left_block.data()
                        + static_cast<std::size_t>(row * block),
                    left + static_cast<std::size_t>(row * inner + begin),
                    static_cast<std::size_t>(block)
                        * sizeof(std::uint32_t));
            }
            const std::uint16_t* right_block = right
                + static_cast<std::size_t>(begin * right_columns);
            std::vector<double> partial = dot_f64_block(
                left_block.data(), left_rows, block,
                right_block, right_columns);
            for (std::size_t i = 0; i < output.size(); ++i) {
                const std::uint64_t exact = static_cast<std::uint64_t>(
                    std::llround(partial[i]));
                if (modulus == (1ULL << 32U)) {
                    output[i] += static_cast<std::uint32_t>(exact);
                } else {
                    output[i] = static_cast<std::uint32_t>(
                        (static_cast<std::uint64_t>(output[i])
                         + exact % modulus) % modulus);
                }
            }
        }
        return output;
    }

private:
    std::vector<double> dot_f64_block(
        const std::uint32_t* left,
        std::uint64_t left_rows,
        std::uint64_t inner,
        const std::uint16_t* right,
        std::uint64_t right_columns) {
        const std::uint64_t left_count = left_rows * inner;
        const std::uint64_t right_count = inner * right_columns;
        const std::uint64_t result_count = left_rows * right_columns;
        if (left_count > static_cast<std::uint64_t>(PY_SSIZE_T_MAX)
                / sizeof(std::uint32_t)
            || right_count > static_cast<std::uint64_t>(PY_SSIZE_T_MAX)
                / sizeof(std::uint16_t)
            || result_count > std::numeric_limits<std::size_t>::max()) {
            throw std::overflow_error("A NumPy block is too large");
        }
        PyObjectHolder left_memory(PyMemoryView_FromMemory(
            reinterpret_cast<char*>(const_cast<std::uint32_t*>(left)),
            static_cast<Py_ssize_t>(left_count * sizeof(std::uint32_t)),
            PyBUF_READ));
        PyObjectHolder right_memory(PyMemoryView_FromMemory(
            reinterpret_cast<char*>(const_cast<std::uint16_t*>(right)),
            static_cast<Py_ssize_t>(right_count * sizeof(std::uint16_t)),
            PyBUF_READ));
        if (!left_memory || !right_memory) {
            throw std::runtime_error(
                python_error_string("PyMemoryView_FromMemory failed"));
        }
        PyObjectHolder left_flat(PyObject_CallFunctionObjArgs(
            frombuffer_.get(), left_memory.get(), uint32_type_.get(), nullptr));
        PyObjectHolder right_flat(PyObject_CallFunctionObjArgs(
            frombuffer_.get(), right_memory.get(), uint16_type_.get(), nullptr));
        if (!left_flat || !right_flat) {
            throw std::runtime_error(
                python_error_string("numpy.frombuffer failed"));
        }
        PyObjectHolder left_shape(Py_BuildValue(
            "(KK)", static_cast<unsigned long long>(left_rows),
            static_cast<unsigned long long>(inner)));
        PyObjectHolder right_shape(Py_BuildValue(
            "(KK)", static_cast<unsigned long long>(inner),
            static_cast<unsigned long long>(right_columns)));
        PyObjectHolder left_matrix(PyObject_CallMethod(
            left_flat.get(), "reshape", "O", left_shape.get()));
        PyObjectHolder right_matrix(PyObject_CallMethod(
            right_flat.get(), "reshape", "O", right_shape.get()));
        if (!left_matrix || !right_matrix) {
            throw std::runtime_error(
                python_error_string("NumPy reshape failed"));
        }
        PyObjectHolder left_f64(PyObject_CallMethod(
            left_matrix.get(), "astype", "O", float64_type_.get()));
        PyObjectHolder right_f64(PyObject_CallMethod(
            right_matrix.get(), "astype", "O", float64_type_.get()));
        if (!left_f64 || !right_f64) {
            throw std::runtime_error(
                python_error_string("NumPy float64 conversion failed"));
        }
        PyObjectHolder product(PyObject_CallFunctionObjArgs(
            dot_.get(), left_f64.get(), right_f64.get(), nullptr));
        if (!product) {
            throw std::runtime_error(
                python_error_string("numpy.dot(float64) failed"));
        }
        PyObjectHolder contiguous(PyObject_CallFunctionObjArgs(
            ascontiguousarray_.get(), product.get(), float64_type_.get(),
            nullptr));
        if (!contiguous) {
            throw std::runtime_error(
                python_error_string("numpy.ascontiguousarray failed"));
        }
        Py_buffer view{};
        if (PyObject_GetBuffer(contiguous.get(), &view, PyBUF_CONTIG_RO) != 0) {
            throw std::runtime_error(
                python_error_string("PyObject_GetBuffer failed"));
        }
        const std::size_t expected = static_cast<std::size_t>(
            result_count * sizeof(double));
        if (view.len != static_cast<Py_ssize_t>(expected)) {
            PyBuffer_Release(&view);
            throw std::runtime_error("Unexpected NumPy result size");
        }
        std::vector<double> output(static_cast<std::size_t>(result_count));
        std::memcpy(output.data(), view.buf, expected);
        PyBuffer_Release(&view);
        return output;
    }

    NumPyRuntime() {
#ifdef _WIN32
        set_process_environment("PYTHONHOME", CGUARD_AMS_PYTHON_HOME);
        set_process_environment(
            "PYTHONPATH", CGUARD_AMS_PYTHON_SITE_PACKAGES);
#endif
        // NumPy/BLAS is deliberately allowed to use multiple threads here;
        // this class is used only for query-independent hint products.
        if (!Py_IsInitialized()) {
            Py_Initialize();
        }
        if (!Py_IsInitialized()) {
            throw std::runtime_error("Py_Initialize failed");
        }
        numpy_ = PyObjectHolder(PyImport_ImportModule("numpy"));
        if (!numpy_) {
            throw std::runtime_error(
                python_error_string("Importing NumPy failed"));
        }
        frombuffer_ = PyObjectHolder(
            PyObject_GetAttrString(numpy_.get(), "frombuffer"));
        dot_ = PyObjectHolder(PyObject_GetAttrString(numpy_.get(), "dot"));
        ascontiguousarray_ = PyObjectHolder(
            PyObject_GetAttrString(numpy_.get(), "ascontiguousarray"));
        float64_type_ = PyObjectHolder(
            PyObject_GetAttrString(numpy_.get(), "float64"));
        uint32_type_ = PyObjectHolder(
            PyObject_GetAttrString(numpy_.get(), "uint32"));
        uint16_type_ = PyObjectHolder(
            PyObject_GetAttrString(numpy_.get(), "uint16"));
        if (!frombuffer_ || !dot_ || !ascontiguousarray_
            || !float64_type_ || !uint32_type_ || !uint16_type_) {
            throw std::runtime_error(
                python_error_string("Obtaining NumPy functions failed"));
        }
    }

    PyObjectHolder numpy_;
    PyObjectHolder frombuffer_;
    PyObjectHolder dot_;
    PyObjectHolder ascontiguousarray_;
    PyObjectHolder float64_type_;
    PyObjectHolder uint32_type_;
    PyObjectHolder uint16_type_;
};


std::array<unsigned char, 32> derive_matrix_key(
    const std::string& domain,
    std::uint64_t rows,
    std::uint64_t columns) {
    std::ostringstream material;
    material << domain << ':' << rows << ':' << columns
             << ":CGuard_AMS_T16_v6";
    const std::string text = material.str();
    return sha256_bytes(text.data(), text.size());
}

void fill_aes_ctr_stream(unsigned char* output,
                         std::size_t byte_count,
                         const std::array<unsigned char, 32>& key) {
    EVP_CIPHER_CTX* raw = EVP_CIPHER_CTX_new();
    if (raw == nullptr) {
        throw OpenSSLError("EVP_CIPHER_CTX_new failed");
    }
    std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> context(
        raw, EVP_CIPHER_CTX_free);
    std::array<unsigned char, 16> iv{};
    if (EVP_EncryptInit_ex(context.get(), EVP_aes_256_ctr(), nullptr,
                           key.data(), iv.data()) != 1) {
        throw OpenSSLError("EVP_EncryptInit_ex(AES-CTR) failed");
    }
    constexpr std::size_t kChunk = 1U << 20U;
    std::vector<unsigned char> zeros(kChunk, 0U);
    std::size_t offset = 0U;
    while (offset < byte_count) {
        const std::size_t take = std::min(kChunk, byte_count - offset);
        int produced = 0;
        if (EVP_EncryptUpdate(context.get(), output + offset, &produced,
                              zeros.data(), static_cast<int>(take)) != 1
            || produced != static_cast<int>(take)) {
            throw OpenSSLError("EVP_EncryptUpdate(AES-CTR) failed");
        }
        offset += take;
    }
}

std::vector<std::uint32_t> generate_public_matrix_q32(
    std::uint64_t rows,
    std::uint64_t columns,
    const std::string& domain) {
    if (rows > std::numeric_limits<std::size_t>::max() / columns) {
        throw std::overflow_error("A public matrix is too large");
    }
    std::vector<std::uint32_t> matrix(
        static_cast<std::size_t>(rows * columns));
    const auto key = derive_matrix_key(domain, rows, columns);
    fill_aes_ctr_stream(reinterpret_cast<unsigned char*>(matrix.data()),
                        matrix.size() * sizeof(std::uint32_t), key);
    return matrix;
}

std::vector<std::uint32_t> generate_public_matrix_mod(
    std::uint64_t rows,
    std::uint64_t columns,
    std::uint32_t modulus,
    const std::string& domain) {
    std::vector<std::uint32_t> matrix = generate_public_matrix_q32(
        rows, columns, domain);
    for (std::uint32_t& value : matrix) {
        value %= modulus;
    }
    return matrix;
}


// -----------------------------------------------------------------------------
// Optimized native CDKS/YPIR packing layer
// -----------------------------------------------------------------------------

constexpr std::size_t kPackingLogDegree = 12U;
constexpr std::size_t kStaticFirstLayerBytes =
    kExtensionDegree * static_cast<std::size_t>(kFirstLWEDimension);
constexpr std::size_t kDynamicReservedChunk =
    (kStaticFirstLayerBytes + kPackingRingDegree - 1U)
    / kPackingRingDegree - 1U;
constexpr std::size_t kDynamicStride =
    kPackingRingDegree / kPackingDynamicValues;
constexpr std::size_t kSecondQueryWireBits = kPackingSourceModulusBits;
constexpr std::size_t kResponseWireBits = kPackingResponseModulusBits;
static_assert((1U << kPackingLogDegree) == kPackingRingDegree,
              "Packing ring degree must be a power of two");
static_assert(kPackingDynamicValues >= 2U
              && (kPackingDynamicValues & (kPackingDynamicValues - 1U)) == 0U,
              "The dynamic coordinate count must be a power of two");
static_assert(kPackingRingDegree % kPackingDynamicValues == 0U,
              "Dynamic packing positions must divide the ring degree");

struct RawPackedCiphertext {
    std::vector<std::uint32_t> c0;
    std::vector<std::uint32_t> c1;
};

struct OptionalCiphertext {
    bool zero = true;
    seal::Ciphertext value;
};

seal::EncryptionParameters make_seal_parameters() {
    seal::EncryptionParameters parameters(seal::scheme_type::bfv);
    parameters.set_poly_modulus_degree(kPackingRingDegree);
    parameters.set_coeff_modulus(seal::CoeffModulus::Create(
        kPackingRingDegree,
        { static_cast<int>(kPackingSourceModulusBits), 60 }));
    parameters.set_plain_modulus(kPlaintextPrime);
    return parameters;
}

std::uint64_t packing_source_modulus(const seal::SEALContext& context) {
    const auto data = context.first_context_data();
    if (!data || data->parms().coeff_modulus().size() != 1U) {
        throw std::runtime_error(
            "The optimized packing context must expose one data prime");
    }
    return data->parms().coeff_modulus()[0].value();
}

std::uint32_t choose_response_modulus() {
    const std::vector<seal::Modulus> moduli = seal::CoeffModulus::Create(
        kPackingRingDegree,
        { static_cast<int>(kPackingResponseModulusBits) });
    if (moduli.size() != 1U
        || moduli[0].value() > std::numeric_limits<std::uint32_t>::max()) {
        throw std::runtime_error("Unable to choose the reduced RLWE modulus");
    }
    return static_cast<std::uint32_t>(moduli[0].value());
}

std::uint64_t add_mod_u64(std::uint64_t lhs,
                          std::uint64_t rhs,
                          std::uint64_t modulus) noexcept {
    const std::uint64_t threshold = modulus - rhs;
    return lhs >= threshold ? lhs - threshold : lhs + rhs;
}

std::uint64_t sub_mod_u64(std::uint64_t lhs,
                          std::uint64_t rhs,
                          std::uint64_t modulus) noexcept {
    return lhs >= rhs ? lhs - rhs : modulus - (rhs - lhs);
}

std::uint64_t mul_mod_u64(std::uint64_t lhs,
                          std::uint64_t rhs,
                          std::uint64_t modulus) noexcept {
#ifdef _MSC_VER
    unsigned __int64 high = 0ULL;
    const unsigned __int64 low = _umul128(lhs, rhs, &high);
    unsigned __int64 remainder = 0ULL;
    (void)_udiv128(high, low, modulus, &remainder);
    return remainder;
#else
    return static_cast<std::uint64_t>(
        (static_cast<unsigned __int128>(lhs) * rhs) % modulus);
#endif
}

std::uint64_t rounded_mod_switch(std::uint64_t value,
                                 std::uint64_t source,
                                 std::uint32_t destination) noexcept {
#ifdef _MSC_VER
    // Values are below 2^50 and destination below 2^24, so their product
    // fits in 74 bits. _umul128/_udiv128 keep the conversion exact.
    unsigned __int64 high = 0ULL;
    unsigned __int64 low = _umul128(value, destination, &high);
    const unsigned char c = _addcarry_u64(
        0, low, source / 2ULL, &low);
    high += static_cast<unsigned __int64>(c);
    unsigned __int64 remainder = 0ULL;
    const unsigned __int64 quotient = _udiv128(
        high, low, source, &remainder);
    return quotient % destination;
#else
    const unsigned __int128 numerator =
        static_cast<unsigned __int128>(value) * destination
        + source / 2ULL;
    return static_cast<std::uint64_t>(numerator / source) % destination;
#endif
}

std::vector<std::uint8_t> pack_unsigned_bits(
    const std::vector<std::uint64_t>& values,
    std::size_t bits) {
    if (bits == 0U || bits > 63U) {
        throw std::invalid_argument("Unsupported bit-packing width");
    }
    if (bits == 24U || bits == 48U) {
        const std::size_t width = bits / 8U;
        std::vector<std::uint8_t> output(values.size() * width, 0U);
        for (std::size_t i = 0U; i < values.size(); ++i) {
            std::uint64_t value = values[i];
            for (std::size_t byte = 0U; byte < width; ++byte) {
                output[i * width + byte] = static_cast<std::uint8_t>(value);
                value >>= 8U;
            }
        }
        return output;
    }
    const std::size_t bytes = (values.size() * bits + 7U) / 8U;
    std::vector<std::uint8_t> output(bytes, 0U);
    std::size_t bit_offset = 0U;
    for (std::uint64_t value : values) {
        for (std::size_t bit = 0U; bit < bits; ++bit) {
            if ((value >> bit) & 1ULL) {
                output[(bit_offset + bit) >> 3U] |= static_cast<std::uint8_t>(
                    1U << ((bit_offset + bit) & 7U));
            }
        }
        bit_offset += bits;
    }
    return output;
}

std::vector<std::uint64_t> unpack_unsigned_bits(
    const std::vector<std::uint8_t>& bytes,
    std::size_t count,
    std::size_t bits) {
    if (bits == 0U || bits > 63U
        || bytes.size() * 8U < count * bits) {
        throw std::invalid_argument("Invalid packed unsigned vector");
    }
    std::vector<std::uint64_t> output(count, 0ULL);
    if (bits == 24U || bits == 48U) {
        const std::size_t width = bits / 8U;
        for (std::size_t i = 0U; i < count; ++i) {
            std::uint64_t value = 0ULL;
            for (std::size_t byte = 0U; byte < width; ++byte) {
                value |= static_cast<std::uint64_t>(
                    bytes[i * width + byte]) << (8U * byte);
            }
            output[i] = value;
        }
        return output;
    }
    std::size_t bit_offset = 0U;
    for (std::size_t i = 0U; i < count; ++i) {
        std::uint64_t value = 0ULL;
        for (std::size_t bit = 0U; bit < bits; ++bit) {
            const std::uint8_t source = bytes[(bit_offset + bit) >> 3U];
            value |= static_cast<std::uint64_t>(
                (source >> ((bit_offset + bit) & 7U)) & 1U) << bit;
        }
        output[i] = value;
        bit_offset += bits;
    }
    return output;
}

std::size_t reserved_dynamic_slot(std::size_t coordinate) noexcept {
    return coordinate * kDynamicStride;
}

bool is_reserved_dynamic_slot(std::size_t chunk,
                              std::size_t slot) noexcept {
    if (chunk != kDynamicReservedChunk) {
        return false;
    }
    return (slot % kDynamicStride) == 0U
        && slot / kDynamicStride < kPackingDynamicValues;
}

std::pair<std::size_t, std::size_t> static_index_to_slot(
    std::size_t static_index) {
    if (static_index >= kStaticFirstLayerBytes) {
        throw std::out_of_range("Static first-layer byte index is invalid");
    }
    std::size_t seen = 0U;
    const std::size_t chunks = (kStaticFirstLayerBytes
        + kPackingDynamicValues + kPackingRingDegree - 1U)
        / kPackingRingDegree;
    for (std::size_t chunk = 0U; chunk < chunks; ++chunk) {
        for (std::size_t slot = 0U; slot < kPackingRingDegree; ++slot) {
            if (is_reserved_dynamic_slot(chunk, slot)) {
                continue;
            }
            if (seen == static_index) {
                return { chunk, slot };
            }
            ++seen;
        }
    }
    throw std::logic_error("Static packing layout is incomplete");
}


std::vector<std::pair<std::size_t, std::size_t>> static_index_locations(
    std::size_t response_chunks) {
    std::vector<std::pair<std::size_t, std::size_t>> locations;
    locations.reserve(kStaticFirstLayerBytes);
    for (std::size_t chunk = 0U; chunk < response_chunks; ++chunk) {
        for (std::size_t slot = 0U; slot < kPackingRingDegree; ++slot) {
            if (is_reserved_dynamic_slot(chunk, slot)) {
                continue;
            }
            if (locations.size() < kStaticFirstLayerBytes) {
                locations.emplace_back(chunk, slot);
            }
        }
    }
    if (locations.size() != kStaticFirstLayerBytes) {
        throw std::logic_error("The optimized static location map is incomplete");
    }
    return locations;
}
std::vector<std::int64_t> chunk_slot_to_static_index(
    std::size_t response_chunks) {
    std::vector<std::int64_t> map(
        response_chunks * kPackingRingDegree, -1);
    std::size_t static_index = 0U;
    for (std::size_t chunk = 0U; chunk < response_chunks; ++chunk) {
        for (std::size_t slot = 0U; slot < kPackingRingDegree; ++slot) {
            if (is_reserved_dynamic_slot(chunk, slot)) {
                continue;
            }
            if (static_index < kStaticFirstLayerBytes) {
                map[chunk * kPackingRingDegree + slot] =
                    static_cast<std::int64_t>(static_index++);
            }
        }
    }
    if (static_index != kStaticFirstLayerBytes) {
        throw std::logic_error("The optimized packing map lost static bytes");
    }
    return map;
}

std::vector<std::uint64_t> generate_public_ring_a(
    std::uint64_t modulus) {
    std::vector<std::uint64_t> values(kPackingRingDegree, 0ULL);
    const auto key = derive_matrix_key(
        "CGuard_AMS_A2_negacyclic_q48", kPackingRingDegree, 1ULL);
    fill_aes_ctr_stream(
        reinterpret_cast<unsigned char*>(values.data()),
        values.size() * sizeof(std::uint64_t), key);
    for (std::uint64_t& value : values) {
        value %= modulus;
    }
    return values;
}

std::uint64_t second_public_entry(
    const std::vector<std::uint64_t>& a,
    std::size_t row,
    std::size_t column,
    std::uint64_t modulus) noexcept {
    if (column >= row) {
        return a[column - row];
    }
    const std::uint64_t value = a[kPackingRingDegree + column - row];
    return value == 0ULL ? 0ULL : modulus - value;
}

std::vector<std::uint64_t> compute_second_base_single_thread(
    const std::vector<std::uint64_t>& a,
    const std::vector<std::uint8_t>& secret,
    std::uint64_t row_count,
    std::uint64_t modulus) {
    std::vector<std::uint64_t> result(
        static_cast<std::size_t>(row_count), 0ULL);
    for (std::size_t row = 0U; row < row_count; ++row) {
        std::uint64_t accumulator = 0ULL;
        for (std::size_t column = 0U;
             column < kSecondLWEActiveDimension; ++column) {
            if (secret[column] != 0U) {
                accumulator = add_mod_u64(
                    accumulator,
                    second_public_entry(a, column, row, modulus),
                    modulus);
            }
        }
        result[row] = accumulator;
    }
    return result;
}

seal::SecretKey create_binary_seal_secret(
    const seal::SEALContext& context,
    const std::vector<std::uint8_t>& binary_secret) {
    const auto key_data = context.key_context_data();
    if (!key_data || binary_secret.size() != kPackingRingDegree) {
        throw std::invalid_argument("Invalid binary packing secret");
    }
    const auto& moduli = key_data->parms().coeff_modulus();
    seal::SecretKey secret_key;
    secret_key.data().resize(kPackingRingDegree * moduli.size());
    for (std::size_t prime = 0U; prime < moduli.size(); ++prime) {
        std::uint64_t* destination = secret_key.data().data()
            + prime * kPackingRingDegree;
        for (std::size_t i = 0U; i < kPackingRingDegree; ++i) {
            destination[i] = binary_secret[i];
        }
        seal::util::ntt_negacyclic_harvey(
            destination, key_data->small_ntt_tables()[prime]);
    }
    secret_key.parms_id() = context.key_parms_id();
    if (!seal::is_valid_for(secret_key, context)) {
        throw std::runtime_error(
            "Microsoft SEAL rejected the custom binary secret key");
    }
    return secret_key;
}

std::vector<std::uint32_t> packing_galois_elements() {
    std::vector<std::uint32_t> elements;
    elements.reserve(kPackingLogDegree);
    for (std::size_t ell = 1U; ell <= kPackingLogDegree; ++ell) {
        elements.push_back(static_cast<std::uint32_t>((1U << ell) + 1U));
    }
    return elements;
}

PackingClientState create_packing_key(
    const seal::SEALContext& context,
    std::uint64_t row_count,
    PackingServerState& server_state,
    double& client_ms) {
    const auto begin = Clock::now();
    PackingClientState client;
    client.source_modulus = packing_source_modulus(context);
    client.response_modulus = choose_response_modulus();
    client.second_secret.assign(kPackingRingDegree, 0U);
    random_bytes(client.second_secret.data(), kSecondLWEActiveDimension);
    for (std::size_t i = 0U; i < kSecondLWEActiveDimension; ++i) {
        client.second_secret[i] &= 1U;
    }
    client.secret_key = create_binary_seal_secret(
        context, client.second_secret);
    seal::KeyGenerator key_generator(context, client.secret_key);
    // Generate seed-compressed switching keys. This approximately halves the
    // one-time packing-key upload while the server expands the same keys once.
    auto serializable_keys = key_generator.create_galois_keys(
        packing_galois_elements());
    std::ostringstream key_stream(std::ios::binary | std::ios::out);
    serializable_keys.save(
        key_stream, seal::Serialization::compr_mode_default);
    const std::string key_bytes = key_stream.str();
    server_state.serialized_galois_keys.assign(
        key_bytes.begin(), key_bytes.end());
    std::istringstream key_input(key_bytes, std::ios::binary | std::ios::in);
    server_state.galois_keys.load(context, key_input);
    server_state.source_modulus = client.source_modulus;
    server_state.response_modulus = client.response_modulus;
    server_state.public_ring_a = generate_public_ring_a(
        client.source_modulus);
    client.second_base = compute_second_base_single_thread(
        server_state.public_ring_a, client.second_secret,
        row_count, client.source_modulus);
    client_ms = elapsed_ms(begin);
    return client;
}

void save_packing_states(const CasePaths& paths,
                         const PackingClientState& client,
                         const PackingServerState& server) {
    {
        const auto temporary = paths.packing_client.string() + ".tmp";
        std::ofstream out(temporary, std::ios::binary | std::ios::trunc);
        if (!out) {
            throw std::runtime_error("Unable to save CDKS client state");
        }
        out.write(kPackingClientMagic, sizeof(kPackingClientMagic));
        write_u64(out, kPackingRingDegree);
        write_u64(out, client.source_modulus);
        write_u32(out, client.response_modulus);
        write_u64(out, client.second_secret.size());
        out.write(reinterpret_cast<const char*>(client.second_secret.data()),
                  static_cast<std::streamsize>(client.second_secret.size()));
        write_u64(out, client.second_base.size());
        for (std::uint64_t value : client.second_base) {
            write_u64(out, value);
        }
        client.secret_key.save(out, seal::Serialization::compr_mode_default);
        out.close();
        std::error_code ec;
        std::filesystem::remove(paths.packing_client, ec);
        ec.clear();
        std::filesystem::rename(temporary, paths.packing_client, ec);
        if (ec) {
            throw std::runtime_error("Unable to finalize CDKS client state");
        }
    }
    {
        const auto temporary = paths.packing_server.string() + ".tmp";
        std::ofstream out(temporary, std::ios::binary | std::ios::trunc);
        if (!out) {
            throw std::runtime_error("Unable to save CDKS server key");
        }
        out.write(kPackingServerMagic, sizeof(kPackingServerMagic));
        write_u64(out, kPackingRingDegree);
        write_u64(out, server.source_modulus);
        write_u32(out, server.response_modulus);
        if (server.serialized_galois_keys.empty()) {
            throw std::runtime_error("The seeded CDKS key was not retained");
        }
        write_u64(out, server.serialized_galois_keys.size());
        out.write(reinterpret_cast<const char*>(
                      server.serialized_galois_keys.data()),
                  static_cast<std::streamsize>(
                      server.serialized_galois_keys.size()));
        out.close();
        std::error_code ec;
        std::filesystem::remove(paths.packing_server, ec);
        ec.clear();
        std::filesystem::rename(temporary, paths.packing_server, ec);
        if (ec) {
            throw std::runtime_error("Unable to finalize CDKS server key");
        }
    }
}

PackingClientState load_packing_client(
    const CasePaths& paths,
    const seal::SEALContext& context,
    std::uint64_t expected_rows) {
    std::ifstream in(paths.packing_client, std::ios::binary);
    PackingClientState client;
    char magic[16] = {};
    std::uint64_t degree = 0ULL;
    std::uint64_t secret_size = 0ULL;
    std::uint64_t base_size = 0ULL;
    if (!in || !in.read(magic, sizeof(magic))
        || std::memcmp(magic, kPackingClientMagic, sizeof(magic)) != 0
        || !read_u64(in, degree)
        || !read_u64(in, client.source_modulus)
        || !read_u32(in, client.response_modulus)
        || !read_u64(in, secret_size)
        || degree != kPackingRingDegree
        || secret_size != kPackingRingDegree) {
        throw std::runtime_error("The CDKS client state is invalid");
    }
    client.second_secret.resize(static_cast<std::size_t>(secret_size));
    if (!in.read(reinterpret_cast<char*>(client.second_secret.data()),
                 static_cast<std::streamsize>(client.second_secret.size()))
        || !read_u64(in, base_size)
        || base_size != expected_rows) {
        throw std::runtime_error("The CDKS client state is truncated");
    }
    client.second_base.resize(static_cast<std::size_t>(base_size));
    for (std::uint64_t& value : client.second_base) {
        if (!read_u64(in, value)) {
            throw std::runtime_error("The CDKS client base is truncated");
        }
    }
    client.secret_key.load(context, in);
    if (client.source_modulus != packing_source_modulus(context)) {
        throw std::runtime_error("The cached CDKS source modulus differs");
    }
    return client;
}

PackingServerState load_packing_server(
    const CasePaths& paths,
    const seal::SEALContext& context) {
    std::ifstream in(paths.packing_server, std::ios::binary);
    PackingServerState server;
    char magic[16] = {};
    std::uint64_t degree = 0ULL;
    if (!in || !in.read(magic, sizeof(magic))
        || std::memcmp(magic, kPackingServerMagic, sizeof(magic)) != 0
        || !read_u64(in, degree)
        || !read_u64(in, server.source_modulus)
        || !read_u32(in, server.response_modulus)
        || degree != kPackingRingDegree) {
        throw std::runtime_error("The CDKS server state is invalid");
    }
    std::uint64_t key_size = 0ULL;
    if (!read_u64(in, key_size)
        || key_size == 0ULL
        || key_size > static_cast<std::uint64_t>(
            std::numeric_limits<std::size_t>::max())) {
        throw std::runtime_error("The seeded CDKS key length is invalid");
    }
    server.serialized_galois_keys.resize(
        static_cast<std::size_t>(key_size));
    if (!in.read(reinterpret_cast<char*>(
                     server.serialized_galois_keys.data()),
                 static_cast<std::streamsize>(key_size))) {
        throw std::runtime_error("The seeded CDKS key is truncated");
    }
    const std::string key_bytes(
        server.serialized_galois_keys.begin(),
        server.serialized_galois_keys.end());
    std::istringstream key_input(key_bytes, std::ios::binary | std::ios::in);
    server.galois_keys.load(context, key_input);
    server.public_ring_a = generate_public_ring_a(server.source_modulus);
    if (server.source_modulus != packing_source_modulus(context)) {
        throw std::runtime_error("The cached CDKS server modulus differs");
    }
    return server;
}

// -----------------------------------------------------------------------------
// Exact 64-bit NTT used for the structured second hint and for local recovery.
// The implementation is deliberately independent of SEAL internals so the
// arithmetic is identical on VS2019 and on other C++17 platforms.
// -----------------------------------------------------------------------------

std::uint64_t pow_mod_u64(std::uint64_t base,
                          std::uint64_t exponent,
                          std::uint64_t modulus) noexcept {
    std::uint64_t result = 1ULL;
    base %= modulus;
    while (exponent != 0ULL) {
        if ((exponent & 1ULL) != 0ULL) {
            result = mul_mod_u64(result, base, modulus);
        }
        exponent >>= 1U;
        if (exponent != 0ULL) {
            base = mul_mod_u64(base, base, modulus);
        }
    }
    return result;
}

class PowerOfTwoNTT64 {
public:
    PowerOfTwoNTT64(std::size_t size, std::uint64_t modulus)
        : size_(size), modulus_(modulus) {
        if (size_ < 2U || (size_ & (size_ - 1U)) != 0U
            || ((modulus_ - 1ULL) % size_) != 0ULL) {
            throw std::invalid_argument("Invalid power-of-two NTT parameters");
        }
        root_ = find_root();
        inverse_root_ = pow_mod_u64(root_, modulus_ - 2ULL, modulus_);
        inverse_size_ = pow_mod_u64(
            static_cast<std::uint64_t>(size_), modulus_ - 2ULL, modulus_);
    }

    void forward(std::vector<std::uint64_t>& values) const {
        transform(values, root_, false);
    }

    void inverse(std::vector<std::uint64_t>& values) const {
        transform(values, inverse_root_, true);
    }

    std::size_t size() const noexcept { return size_; }
    std::uint64_t modulus() const noexcept { return modulus_; }

private:
    std::uint64_t find_root() const {
        const std::uint64_t exponent = (modulus_ - 1ULL) / size_;
        for (std::uint64_t candidate = 2ULL; candidate < 10000ULL;
             ++candidate) {
            const std::uint64_t root = pow_mod_u64(
                candidate, exponent, modulus_);
            if (pow_mod_u64(root, size_, modulus_) == 1ULL
                && pow_mod_u64(root, size_ >> 1U, modulus_) != 1ULL) {
                return root;
            }
        }
        throw std::runtime_error("Unable to locate an NTT root");
    }

    void transform(std::vector<std::uint64_t>& values,
                   std::uint64_t root,
                   bool inverse) const {
        if (values.size() != size_) {
            throw std::invalid_argument("The NTT vector has the wrong size");
        }
        for (std::size_t i = 1U, j = 0U; i < size_; ++i) {
            std::size_t bit = size_ >> 1U;
            while ((j & bit) != 0U) {
                j ^= bit;
                bit >>= 1U;
            }
            j ^= bit;
            if (i < j) {
                std::swap(values[i], values[j]);
            }
        }
        for (std::size_t length = 2U; length <= size_; length <<= 1U) {
            const std::uint64_t stage_root = pow_mod_u64(
                root, static_cast<std::uint64_t>(size_ / length), modulus_);
            for (std::size_t begin = 0U; begin < size_; begin += length) {
                std::uint64_t twiddle = 1ULL;
                const std::size_t half = length >> 1U;
                for (std::size_t j = 0U; j < half; ++j) {
                    const std::uint64_t even = values[begin + j];
                    const std::uint64_t odd = mul_mod_u64(
                        values[begin + j + half], twiddle, modulus_);
                    values[begin + j] = add_mod_u64(even, odd, modulus_);
                    values[begin + j + half] = sub_mod_u64(
                        even, odd, modulus_);
                    twiddle = mul_mod_u64(twiddle, stage_root, modulus_);
                }
            }
        }
        if (inverse) {
            for (std::uint64_t& value : values) {
                value = mul_mod_u64(value, inverse_size_, modulus_);
            }
        }
    }

    std::size_t size_;
    std::uint64_t modulus_;
    std::uint64_t root_ = 0ULL;
    std::uint64_t inverse_root_ = 0ULL;
    std::uint64_t inverse_size_ = 0ULL;
};

std::vector<std::uint64_t> make_adjoint_ring_element(
    const std::vector<std::uint64_t>& a,
    std::uint64_t modulus) {
    if (a.size() != kPackingRingDegree) {
        throw std::invalid_argument("Invalid public ring element");
    }
    std::vector<std::uint64_t> adjoint(kPackingRingDegree, 0ULL);
    adjoint[0] = a[0];
    for (std::size_t i = 1U; i < kPackingRingDegree; ++i) {
        const std::uint64_t value = a[kPackingRingDegree - i];
        adjoint[i] = value == 0ULL ? 0ULL : modulus - value;
    }
    return adjoint;
}

std::vector<std::uint64_t> prepare_linear_convolution_kernel(
    const std::vector<std::uint64_t>& kernel,
    const PowerOfTwoNTT64& ntt) {
    if (kernel.size() != kPackingRingDegree
        || ntt.size() != 2U * kPackingRingDegree) {
        throw std::invalid_argument("Invalid convolution kernel");
    }
    std::vector<std::uint64_t> transformed(ntt.size(), 0ULL);
    std::copy(kernel.begin(), kernel.end(), transformed.begin());
    ntt.forward(transformed);
    return transformed;
}

void negacyclic_convolution_prepared(
    const std::vector<std::uint64_t>& kernel_ntt,
    const std::uint8_t* input,
    std::size_t input_count,
    const PowerOfTwoNTT64& ntt,
    std::vector<std::uint64_t>& scratch,
    std::uint64_t* output) {
    if (kernel_ntt.size() != ntt.size()
        || ntt.size() != 2U * kPackingRingDegree
        || input_count > kPackingRingDegree || output == nullptr) {
        throw std::invalid_argument("Invalid prepared negacyclic convolution");
    }
    scratch.assign(ntt.size(), 0ULL);
    for (std::size_t i = 0U; i < input_count; ++i) {
        scratch[i] = input[i];
    }
    ntt.forward(scratch);
    for (std::size_t i = 0U; i < scratch.size(); ++i) {
        scratch[i] = mul_mod_u64(
            scratch[i], kernel_ntt[i], ntt.modulus());
    }
    ntt.inverse(scratch);
    for (std::size_t i = 0U; i < kPackingRingDegree; ++i) {
        output[i] = sub_mod_u64(
            scratch[i], scratch[i + kPackingRingDegree], ntt.modulus());
    }
}

void negacyclic_convolution_u64_prepared(
    const std::vector<std::uint64_t>& kernel_ntt,
    const std::uint64_t* input,
    std::size_t input_count,
    const PowerOfTwoNTT64& ntt,
    std::vector<std::uint64_t>& scratch,
    std::uint64_t* output) {
    if (kernel_ntt.size() != ntt.size()
        || ntt.size() != 2U * kPackingRingDegree
        || input_count > kPackingRingDegree || output == nullptr) {
        throw std::invalid_argument("Invalid prepared negacyclic convolution");
    }
    scratch.assign(ntt.size(), 0ULL);
    for (std::size_t i = 0U; i < input_count; ++i) {
        scratch[i] = input[i] % ntt.modulus();
    }
    ntt.forward(scratch);
    for (std::size_t i = 0U; i < scratch.size(); ++i) {
        scratch[i] = mul_mod_u64(
            scratch[i], kernel_ntt[i], ntt.modulus());
    }
    ntt.inverse(scratch);
    for (std::size_t i = 0U; i < kPackingRingDegree; ++i) {
        output[i] = sub_mod_u64(
            scratch[i], scratch[i + kPackingRingDegree], ntt.modulus());
    }
}

// -----------------------------------------------------------------------------
// Minimal raw-RLWE operations and the exact CDKS packing tree used by YPIR.
// -----------------------------------------------------------------------------

seal::Ciphertext make_raw_ciphertext(const seal::SEALContext& context) {
    seal::Ciphertext ciphertext;
    ciphertext.resize(context, context.first_parms_id(), 2U);
    std::fill(ciphertext.data(),
              ciphertext.data() + 2U * kPackingRingDegree, 0ULL);
    ciphertext.is_ntt_form() = false;
    ciphertext.scale() = 1.0;
    ciphertext.correction_factor() = 1ULL;
    return ciphertext;
}

OptionalCiphertext make_lwe_raw_ciphertext(
    const seal::SEALContext& context,
    const std::uint64_t* a,
    std::uint64_t b,
    std::uint64_t modulus) {
    bool nonzero = (b % modulus) != 0ULL;
    for (std::size_t i = 0U; i < kPackingRingDegree && !nonzero; ++i) {
        nonzero = a[i] != 0ULL;
    }
    OptionalCiphertext output;
    if (!nonzero) {
        return output;
    }
    output.zero = false;
    output.value = make_raw_ciphertext(context);
    std::uint64_t* c0 = output.value.data(0U);
    std::uint64_t* c1 = output.value.data(1U);
    c0[0] = b % modulus;
    c1[0] = a[0] == 0ULL ? 0ULL : modulus - a[0];
    for (std::size_t j = 1U; j < kPackingRingDegree; ++j) {
        c1[j] = a[kPackingRingDegree - j];
    }
    return output;
}

OptionalCiphertext raw_add(const OptionalCiphertext& lhs,
                           const OptionalCiphertext& rhs,
                           const seal::SEALContext& context,
                           std::uint64_t modulus) {
    if (lhs.zero) {
        return rhs;
    }
    if (rhs.zero) {
        return lhs;
    }
    OptionalCiphertext output;
    output.zero = false;
    output.value = make_raw_ciphertext(context);
    const std::size_t count = 2U * kPackingRingDegree;
    for (std::size_t i = 0U; i < count; ++i) {
        output.value.data()[i] = add_mod_u64(
            lhs.value.data()[i], rhs.value.data()[i], modulus);
    }
    return output;
}

OptionalCiphertext raw_sub(const OptionalCiphertext& lhs,
                           const OptionalCiphertext& rhs,
                           const seal::SEALContext& context,
                           std::uint64_t modulus) {
    if (rhs.zero) {
        return lhs;
    }
    OptionalCiphertext output;
    output.zero = false;
    output.value = make_raw_ciphertext(context);
    const std::size_t count = 2U * kPackingRingDegree;
    if (lhs.zero) {
        for (std::size_t i = 0U; i < count; ++i) {
            const std::uint64_t value = rhs.value.data()[i];
            output.value.data()[i] = value == 0ULL ? 0ULL : modulus - value;
        }
    } else {
        for (std::size_t i = 0U; i < count; ++i) {
            output.value.data()[i] = sub_mod_u64(
                lhs.value.data()[i], rhs.value.data()[i], modulus);
        }
    }
    return output;
}

OptionalCiphertext raw_multiply_monomial(
    const OptionalCiphertext& input,
    std::size_t exponent,
    const seal::SEALContext& context,
    std::uint64_t modulus) {
    if (input.zero) {
        return input;
    }
    exponent %= (2U * kPackingRingDegree);
    OptionalCiphertext output;
    output.zero = false;
    output.value = make_raw_ciphertext(context);
    for (std::size_t poly = 0U; poly < 2U; ++poly) {
        const std::uint64_t* source = input.value.data(poly);
        std::uint64_t* destination = output.value.data(poly);
        for (std::size_t i = 0U; i < kPackingRingDegree; ++i) {
            std::size_t target = i + exponent;
            bool negate = false;
            if (target >= kPackingRingDegree) {
                target -= kPackingRingDegree;
                negate = true;
            }
            const std::uint64_t value = source[i];
            destination[target] = negate && value != 0ULL
                ? modulus - value : value;
        }
    }
    return output;
}

void raw_scalar_multiply_inplace(OptionalCiphertext& ciphertext,
                                 std::uint64_t scalar,
                                 std::uint64_t modulus) {
    if (ciphertext.zero) {
        return;
    }
    scalar %= modulus;
    const std::size_t count = 2U * kPackingRingDegree;
    if (scalar == 0ULL) {
        ciphertext.zero = true;
        ciphertext.value.release();
        return;
    }
    for (std::size_t i = 0U; i < count; ++i) {
        ciphertext.value.data()[i] = mul_mod_u64(
            ciphertext.value.data()[i], scalar, modulus);
    }
}

OptionalCiphertext raw_apply_galois(
    const OptionalCiphertext& input,
    std::uint32_t galois_element,
    seal::Evaluator& evaluator,
    const seal::GaloisKeys& keys) {
    if (input.zero) {
        return input;
    }
    OptionalCiphertext output = input;
    evaluator.apply_galois_inplace(
        output.value, galois_element, keys);
    return output;
}

OptionalCiphertext cdks_pack(
    std::vector<OptionalCiphertext> working,
    std::size_t logarithm,
    const seal::SEALContext& context,
    seal::Evaluator& evaluator,
    const seal::GaloisKeys& keys,
    std::uint64_t modulus) {
    if (working.size() != (static_cast<std::size_t>(1U) << logarithm)) {
        throw std::invalid_argument("The CDKS working set has the wrong size");
    }
    for (std::size_t ell = 1U; ell <= logarithm; ++ell) {
        const std::size_t number_in = static_cast<std::size_t>(1U)
            << (logarithm - ell + 1U);
        const std::size_t number_out = number_in >> 1U;
        const std::size_t y_exponent = kPackingRingDegree
            / (static_cast<std::size_t>(1U) << ell);
        const std::uint32_t galois_element = static_cast<std::uint32_t>(
            (static_cast<std::uint32_t>(1U) << ell) + 1U);
        for (std::size_t i = 0U; i < number_out; ++i) {
            const OptionalCiphertext even = working[i];
            const OptionalCiphertext odd = working[number_out + i];
            const OptionalCiphertext y_odd = raw_multiply_monomial(
                odd, y_exponent, context, modulus);
            const OptionalCiphertext sum = raw_add(
                even, y_odd, context, modulus);
            const OptionalCiphertext difference = raw_sub(
                even, y_odd, context, modulus);
            const OptionalCiphertext automorphed = raw_apply_galois(
                difference, galois_element, evaluator, keys);
            working[i] = raw_add(sum, automorphed, context, modulus);
        }
    }
    return working[0U];
}

OptionalCiphertext cdks_pack_full_a_only(
    const std::vector<std::uint64_t>& slot_major_a,
    const seal::SEALContext& context,
    seal::Evaluator& evaluator,
    const seal::GaloisKeys& keys,
    std::uint64_t modulus) {
    if (slot_major_a.size() != kPackingRingDegree * kPackingRingDegree) {
        throw std::invalid_argument("The full CDKS input has the wrong size");
    }
    std::vector<OptionalCiphertext> inputs(kPackingRingDegree);
    for (std::size_t slot = 0U; slot < kPackingRingDegree; ++slot) {
        inputs[slot] = make_lwe_raw_ciphertext(
            context,
            slot_major_a.data() + slot * kPackingRingDegree,
            0ULL, modulus);
    }
    return cdks_pack(std::move(inputs), kPackingLogDegree,
                     context, evaluator, keys, modulus);
}

OptionalCiphertext cdks_pack_dynamic(
    const std::array<std::vector<std::uint64_t>, kExtensionDegree>& a_vectors,
    const std::array<std::uint64_t, kExtensionDegree>& b_values,
    const seal::SEALContext& context,
    seal::Evaluator& evaluator,
    const seal::GaloisKeys& keys,
    std::uint64_t modulus) {
    // A general LWE sample embedded in RLWE has the desired phase only in its
    // constant coefficient; the remaining phase coefficients are nonzero.
    // Therefore packing only t samples through log2(t) CDKS levels is NOT
    // correct: the uneliminated coefficients contaminate the reserved slots.
    //
    // Place the t samples sparsely in a full d-element input vector and run
    // the complete log2(d) CDKS tree. Full CDKS packing isolates every input
    // constant phase and places d times that phase in the same output slot.
    std::vector<OptionalCiphertext> inputs(kPackingRingDegree);
    for (std::size_t coordinate = 0U;
         coordinate < kExtensionDegree; ++coordinate) {
        if (a_vectors[coordinate].size() != kPackingRingDegree) {
            throw std::invalid_argument("A dynamic LWE vector is malformed");
        }
        const std::size_t slot = reserved_dynamic_slot(coordinate);
        inputs[slot] = make_lwe_raw_ciphertext(
            context, a_vectors[coordinate].data(),
            b_values[coordinate], modulus);
    }
    return cdks_pack(std::move(inputs), kPackingLogDegree,
                     context, evaluator, keys, modulus);
}

void inject_packed_message_inplace(OptionalCiphertext& ciphertext,
                                   std::size_t slot,
                                   std::uint64_t value,
                                   std::uint64_t modulus) {
    if (slot >= kPackingRingDegree) {
        throw std::out_of_range("A packed message slot is invalid");
    }
    if (ciphertext.zero) {
        throw std::logic_error("Cannot inject into a missing static ciphertext");
    }
    const std::uint64_t scaled = mul_mod_u64(
        value % modulus, kPackingRingDegree % modulus, modulus);
    ciphertext.value.data(0U)[slot] = add_mod_u64(
        ciphertext.value.data(0U)[slot], scaled, modulus);
}

void add_optional_inplace(OptionalCiphertext& destination,
                          const OptionalCiphertext& source,
                          const seal::SEALContext& context,
                          std::uint64_t modulus) {
    destination = raw_add(destination, source, context, modulus);
}


void save_u8_matrix(const std::filesystem::path& path,
                    const char magic[16],
                    std::uint64_t rows,
                    std::uint64_t columns,
                    const std::vector<std::uint8_t>& matrix) {
    if (matrix.size() != rows * columns) {
        throw std::invalid_argument("The uint8 matrix dimensions do not match");
    }
    const std::filesystem::path temporary = path.string() + ".tmp";
    std::ofstream out(temporary, std::ios::binary | std::ios::trunc);
    if (!out) {
        throw std::runtime_error("Unable to create the uint8 matrix cache");
    }
    out.write(magic, 16);
    write_u64(out, rows);
    write_u64(out, columns);
    write_u64(out, static_cast<std::uint64_t>(matrix.size()));
    const auto digest = sha256_vector(matrix);
    out.write(reinterpret_cast<const char*>(digest.data()), digest.size());
    out.write(reinterpret_cast<const char*>(matrix.data()),
              static_cast<std::streamsize>(matrix.size()));
    out.flush();
    if (!out) {
        throw std::runtime_error("Writing the uint8 matrix cache failed");
    }
    out.close();
    std::error_code ec;
    std::filesystem::remove(path, ec);
    ec.clear();
    std::filesystem::rename(temporary, path, ec);
    if (ec) {
        throw std::runtime_error("Unable to finalize the uint8 matrix cache");
    }
}

std::vector<std::uint8_t> load_u8_matrix(
    const std::filesystem::path& path,
    const char magic[16],
    std::uint64_t expected_rows,
    std::uint64_t expected_columns) {
    std::ifstream in(path, std::ios::binary);
    char file_magic[16] = {};
    std::uint64_t rows = 0ULL;
    std::uint64_t columns = 0ULL;
    std::uint64_t count = 0ULL;
    std::array<unsigned char, 32> digest{};
    if (!in || !in.read(file_magic, 16)
        || std::memcmp(file_magic, magic, 16) != 0
        || !read_u64(in, rows) || !read_u64(in, columns)
        || !read_u64(in, count)
        || !in.read(reinterpret_cast<char*>(digest.data()), digest.size())
        || rows != expected_rows || columns != expected_columns
        || count != rows * columns
        || count > std::numeric_limits<std::size_t>::max()) {
        throw std::runtime_error("The uint8 matrix cache header is invalid");
    }
    std::vector<std::uint8_t> matrix(static_cast<std::size_t>(count));
    if (!in.read(reinterpret_cast<char*>(matrix.data()),
                 static_cast<std::streamsize>(matrix.size()))) {
        throw std::runtime_error("The uint8 matrix cache is truncated");
    }
    if (sha256_vector(matrix) != digest) {
        throw std::runtime_error("The uint8 matrix cache hash does not match");
    }
    return matrix;
}

std::vector<std::uint8_t> build_static_rows_single_thread(
    const std::vector<std::uint32_t>& first_hint,
    const Layout& layout,
    OfflineTimes& times) {
    const auto begin = Clock::now();
    if (first_hint.size() != static_cast<std::size_t>(
            kFirstLWEDimension * layout.response_coordinates)) {
        throw std::invalid_argument("The first hint dimensions are invalid");
    }
    std::vector<std::uint8_t> rows(
        kStaticFirstLayerBytes * static_cast<std::size_t>(layout.row_count));
    for (std::size_t coordinate = 0U;
         coordinate < kExtensionDegree; ++coordinate) {
        for (std::size_t secret = 0U;
             secret < kFirstLWEDimension; ++secret) {
            const std::size_t static_index = coordinate
                * kFirstLWEDimension + secret;
            std::uint8_t* destination = rows.data()
                + static_index * static_cast<std::size_t>(layout.row_count);
            const std::uint32_t* source = first_hint.data()
                + secret * static_cast<std::size_t>(
                    layout.response_coordinates) + coordinate;
            for (std::size_t row = 0U; row < layout.row_count; ++row) {
                destination[row] = modulus_switch_q32_to_q8(
                    source[row * kExtensionDegree]);
            }
        }
    }
    times.second_hint_ms += elapsed_ms(begin);
    return rows;
}

void save_static_packed_hint(
    const CasePaths& paths,
    const std::vector<OptionalCiphertext>& ciphertexts) {
    const std::filesystem::path temporary = paths.packed_static.string()
        + ".tmp";
    std::ofstream out(temporary, std::ios::binary | std::ios::trunc);
    if (!out) {
        throw std::runtime_error("Unable to create the packed static hint");
    }
    out.write(kPackedStaticMagic, sizeof(kPackedStaticMagic));
    write_u64(out, kPackingRingDegree);
    write_u64(out, ciphertexts.size());
    for (const OptionalCiphertext& ciphertext : ciphertexts) {
        write_u8(out, ciphertext.zero ? 0U : 1U);
        if (!ciphertext.zero) {
            ciphertext.value.save(
                out, seal::Serialization::compr_mode_default);
        }
    }
    out.close();
    std::error_code ec;
    std::filesystem::remove(paths.packed_static, ec);
    ec.clear();
    std::filesystem::rename(temporary, paths.packed_static, ec);
    if (ec) {
        throw std::runtime_error("Unable to finalize the packed static hint");
    }
}

std::vector<OptionalCiphertext> load_static_packed_hint(
    const CasePaths& paths,
    const seal::SEALContext& context,
    std::size_t expected_count) {
    std::ifstream in(paths.packed_static, std::ios::binary);
    char magic[16] = {};
    std::uint64_t degree = 0ULL;
    std::uint64_t count = 0ULL;
    if (!in || !in.read(magic, sizeof(magic))
        || std::memcmp(magic, kPackedStaticMagic, sizeof(magic)) != 0
        || !read_u64(in, degree) || !read_u64(in, count)
        || degree != kPackingRingDegree || count != expected_count) {
        throw std::runtime_error("The packed static hint header is invalid");
    }
    std::vector<OptionalCiphertext> result(expected_count);
    for (std::size_t i = 0U; i < expected_count; ++i) {
        std::uint8_t present = 0U;
        if (!read_u8(in, present)) {
            throw std::runtime_error("The packed static hint is truncated");
        }
        result[i].zero = present == 0U;
        if (!result[i].zero) {
            result[i].value.load(context, in);
        }
    }
    return result;
}

std::vector<OptionalCiphertext> compute_and_pack_static_hint(
    const std::vector<std::uint8_t>& static_rows,
    const Layout& layout,
    const PackingServerState& packing,
    const seal::SEALContext& context,
    OfflineTimes& times) {
    if (static_rows.size() != kStaticFirstLayerBytes
            * static_cast<std::size_t>(layout.row_count)) {
        throw std::invalid_argument("The static second-pass matrix is invalid");
    }
    const std::size_t chunks = static_cast<std::size_t>(
        layout.response_ciphertexts);
    const std::vector<std::int64_t> slot_map =
        chunk_slot_to_static_index(chunks);
    const std::vector<std::uint64_t> adjoint = make_adjoint_ring_element(
        packing.public_ring_a, packing.source_modulus);
    PowerOfTwoNTT64 convolution_ntt(
        2U * kPackingRingDegree, packing.source_modulus);
    const std::vector<std::uint64_t> kernel_ntt =
        prepare_linear_convolution_kernel(adjoint, convolution_ntt);
    seal::Evaluator evaluator(context);
    std::vector<OptionalCiphertext> result;
    result.reserve(chunks);

    for (std::size_t chunk = 0U; chunk < chunks; ++chunk) {
        std::cout << "[CDKS offline] Structured second hint chunk "
                  << (chunk + 1U) << '/' << chunks << "...\n";
        const auto hint_begin = Clock::now();
        std::vector<std::uint64_t> slot_major(
            kPackingRingDegree * kPackingRingDegree, 0ULL);
        std::atomic<std::size_t> next_slot{0U};
        std::exception_ptr failure;
        std::mutex failure_mutex;
        std::vector<std::thread> workers;
        workers.reserve(kDatabaseWorkerThreads);
        for (std::size_t worker = 0U;
             worker < kDatabaseWorkerThreads; ++worker) {
            workers.emplace_back([&]() {
                try {
                    std::vector<std::uint64_t> scratch;
                    while (true) {
                        const std::size_t slot = next_slot.fetch_add(1U);
                        if (slot >= kPackingRingDegree) {
                            break;
                        }
                        const std::int64_t static_index = slot_map[
                            chunk * kPackingRingDegree + slot];
                        if (static_index < 0) {
                            continue;
                        }
                        const std::uint8_t* column = static_rows.data()
                            + static_cast<std::size_t>(static_index)
                                * static_cast<std::size_t>(layout.row_count);
                        negacyclic_convolution_prepared(
                            kernel_ntt, column,
                            static_cast<std::size_t>(layout.row_count),
                            convolution_ntt, scratch,
                            slot_major.data() + slot * kPackingRingDegree);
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
        times.second_hint_ms += elapsed_ms(hint_begin);
        // The hint's transforms above are the only multithreaded work in this
        // stage. The CDKS key-switching tree itself remains single-threaded.
        const auto pack_begin = Clock::now();
        result.push_back(cdks_pack_full_a_only(
            slot_major, context, evaluator, packing.galois_keys,
            packing.source_modulus));
        times.packing_preprocess_ms += elapsed_ms(pack_begin);
    }
    return result;
}


std::vector<std::uint32_t> compute_first_hint(
    const std::vector<std::uint32_t>& first_public,
    const std::vector<std::uint16_t>& coefficient_matrix,
    const Layout& layout,
    OfflineTimes& times) {
    if (first_public.size() != static_cast<std::size_t>(
            kFirstLWEDimension * layout.query_coordinates)
        || coefficient_matrix.size() != static_cast<std::size_t>(
            layout.query_coordinates * layout.response_coordinates)) {
        throw std::invalid_argument("The first hint input dimensions are invalid");
    }
    std::cout << "[Hint offline] Computing H1=A1*D with NumPy/BLAS...\n";
    const auto begin = Clock::now();
    std::vector<std::uint32_t> hint = NumPyRuntime::instance().dot_u32_u16_mod(
        first_public.data(), kFirstLWEDimension,
        layout.query_coordinates, coefficient_matrix.data(),
        layout.response_coordinates, kLWEQ);
    times.first_hint_ms = elapsed_ms(begin);
    return hint;
}

std::vector<std::uint16_t> build_plain_power_query(
    const FieldElement& point,
    std::uint64_t maximum_degree) {
    std::vector<std::uint16_t> query(
        static_cast<std::size_t>(
            (maximum_degree + 1ULL) * kExtensionDegree), 0U);
    FieldElement power = field_one();
    for (std::uint64_t exponent = 0ULL;
         exponent <= maximum_degree; ++exponent) {
        for (std::size_t coordinate = 0U;
             coordinate < kExtensionDegree; ++coordinate) {
            query[static_cast<std::size_t>(
                exponent * kExtensionDegree + coordinate)] =
                power[coordinate];
        }
        power = field_multiply(power, point);
    }
    return query;
}

std::vector<std::uint16_t> clear_evaluate_all_rows(
    const std::vector<std::uint16_t>& plain_query,
    const std::vector<std::uint16_t>& coefficient_matrix,
    const Layout& layout) {
    if (plain_query.size() != layout.query_coordinates
        || coefficient_matrix.size() != static_cast<std::size_t>(
            layout.query_coordinates * layout.response_coordinates)) {
        throw std::invalid_argument("The clear evaluation dimensions are invalid");
    }
    std::vector<std::uint16_t> output(
        static_cast<std::size_t>(layout.response_coordinates), 0U);
    for (std::size_t input = 0U; input < plain_query.size(); ++input) {
        const std::uint16_t multiplier = plain_query[input];
        if (multiplier == 0U) {
            continue;
        }
        const std::uint16_t* row = coefficient_matrix.data()
            + input * static_cast<std::size_t>(layout.response_coordinates);
        for (std::size_t column = 0U; column < output.size(); ++column) {
            output[column] = static_cast<std::uint16_t>(
                (output[column]
                 + static_cast<std::uint32_t>(multiplier) * row[column])
                % kPlaintextPrime);
        }
    }
    return output;
}

bool clear_threshold_decision(const std::vector<std::uint16_t>& evaluations,
                              const Layout& layout) {
    for (std::size_t row = 0U; row < layout.row_count; ++row) {
        bool all_zero = true;
        for (std::size_t coordinate = 0U;
             coordinate < kExtensionDegree; ++coordinate) {
            const std::uint8_t q8 = ideal_field_to_q8(
                evaluations[row * kExtensionDegree + coordinate]);
            if (!threshold_zero_q8(q8)) {
                all_zero = false;
                break;
            }
        }
        if (all_zero) {
            return true;
        }
    }
    return false;
}

std::int64_t sample_gaussian_integer(std::mt19937_64& generator,
                                     double sigma) {
    std::normal_distribution<double> distribution(0.0, sigma);
    return static_cast<std::int64_t>(std::llround(distribution(generator)));
}

std::uint64_t add_signed_mod_u64(std::uint64_t value,
                                 std::int64_t signed_value,
                                 std::uint64_t modulus) noexcept {
    if (signed_value >= 0) {
        return add_mod_u64(
            value, static_cast<std::uint64_t>(signed_value) % modulus,
            modulus);
    }
    const std::uint64_t magnitude = static_cast<std::uint64_t>(
        -(signed_value + 1LL)) + 1ULL;
    return sub_mod_u64(value, magnitude % modulus, modulus);
}

QueryState create_query_single_thread(
    const FieldElement& point,
    std::uint64_t selected_row,
    const Layout& layout,
    const std::vector<std::uint32_t>& first_public,
    const PackingClientState& packing,
    double& query_ms) {
    const auto begin = Clock::now();
    QueryState query;
    query.point = point;
    query.selected_row = selected_row;
    const std::vector<std::uint16_t> plaintext = build_plain_power_query(
        point, layout.maximum_degree);
    if (plaintext.size() != layout.query_coordinates
        || first_public.size() != static_cast<std::size_t>(
            kFirstLWEDimension * layout.query_coordinates)
        || packing.second_base.size() != layout.row_count) {
        throw std::invalid_argument("The query inputs have inconsistent dimensions");
    }

    std::array<unsigned char, 32> seed{};
    random_bytes(seed.data(), seed.size());
    std::seed_seq seed_sequence(seed.begin(), seed.end());
    std::mt19937_64 generator(seed_sequence);

    query.first_secret.assign(kFirstLWEDimension, 0U);
    random_bytes(query.first_secret.data(), query.first_secret.size());
    for (std::uint8_t& value : query.first_secret) {
        value &= 1U;
    }
    query.first_b.assign(
        static_cast<std::size_t>(layout.query_coordinates), 0U);
    for (std::size_t input = 0U; input < query.first_b.size(); ++input) {
        std::uint64_t value = kFirstDelta * plaintext[input];
        value = static_cast<std::uint32_t>(value);
        query.first_b[input] = static_cast<std::uint32_t>(value);
    }
    // The binary secret lets query generation sum selected rows instead of
    // performing a general 32x32-bit matrix-vector multiplication.
    for (std::size_t secret = 0U;
         secret < kFirstLWEDimension; ++secret) {
        if (query.first_secret[secret] == 0U) {
            continue;
        }
        const std::uint32_t* public_row = first_public.data()
            + secret * static_cast<std::size_t>(layout.query_coordinates);
        std::size_t input = 0U;
#if defined(__AVX2__)
        for (; input + 8U <= query.first_b.size(); input += 8U) {
            __m256i current = _mm256_loadu_si256(
                reinterpret_cast<const __m256i*>(query.first_b.data() + input));
            const __m256i addend = _mm256_loadu_si256(
                reinterpret_cast<const __m256i*>(public_row + input));
            current = _mm256_add_epi32(current, addend);
            _mm256_storeu_si256(
                reinterpret_cast<__m256i*>(query.first_b.data() + input),
                current);
        }
#endif
        for (; input < query.first_b.size(); ++input) {
            query.first_b[input] += public_row[input];
        }
    }
    for (std::uint32_t& value : query.first_b) {
        value += static_cast<std::uint32_t>(sample_gaussian_integer(
            generator, kFirstNoiseSigma));
    }

    const std::uint64_t second_delta = packing.source_modulus
        / (static_cast<std::uint64_t>(kPlaintextPrime)
           * kPackingRingDegree);
    if (second_delta == 0ULL) {
        throw std::runtime_error("The second LWE scale is zero");
    }
    query.second_b = packing.second_base;
    for (std::size_t row = 0U; row < query.second_b.size(); ++row) {
        query.second_b[row] = add_signed_mod_u64(
            query.second_b[row],
            sample_gaussian_integer(generator, kSecondNoiseSigma),
            packing.source_modulus);
    }
    query.second_b[static_cast<std::size_t>(selected_row)] = add_mod_u64(
        query.second_b[static_cast<std::size_t>(selected_row)],
        second_delta, packing.source_modulus);
    query_ms = elapsed_ms(begin);
    return query;
}

std::vector<std::uint32_t> first_linear_answer_avx2_single_thread(
    const std::vector<std::uint32_t>& query,
    const std::vector<std::uint16_t>& database,
    const Layout& layout) {
    if (query.size() != layout.query_coordinates
        || database.size() != static_cast<std::size_t>(
            layout.query_coordinates * layout.response_coordinates)) {
        throw std::invalid_argument("The first linear answer dimensions are invalid");
    }
    std::vector<std::uint32_t> output(
        static_cast<std::size_t>(layout.response_coordinates), 0U);
    for (std::size_t input = 0U; input < query.size(); ++input) {
        const std::uint32_t multiplier = query[input];
        const std::uint16_t* row = database.data()
            + input * static_cast<std::size_t>(layout.response_coordinates);
        std::size_t column = 0U;
#if defined(__AVX2__)
        const __m256i factor = _mm256_set1_epi32(
            static_cast<int>(multiplier));
        for (; column + 8U <= output.size(); column += 8U) {
            const __m128i packed = _mm_loadu_si128(
                reinterpret_cast<const __m128i*>(row + column));
            const __m256i widened = _mm256_cvtepu16_epi32(packed);
            const __m256i product = _mm256_mullo_epi32(widened, factor);
            __m256i accumulator = _mm256_loadu_si256(
                reinterpret_cast<const __m256i*>(output.data() + column));
            accumulator = _mm256_add_epi32(accumulator, product);
            _mm256_storeu_si256(
                reinterpret_cast<__m256i*>(output.data() + column),
                accumulator);
        }
#endif
        for (; column < output.size(); ++column) {
            output[column] += multiplier * row[column];
        }
    }
    return output;
}

std::uint64_t second_dot_byte_column(
    const std::vector<std::uint64_t>& query,
    const std::uint8_t* column,
    std::size_t row_count,
    std::uint64_t modulus) {
    constexpr std::size_t kReductionBlock = 32U;
    std::uint64_t result = 0ULL;
    for (std::size_t begin = 0U; begin < row_count;
         begin += kReductionBlock) {
        const std::size_t end = std::min(
            row_count, begin + kReductionBlock);
#ifdef _MSC_VER
        // q<2^48, byte<256 and block<=32, hence each block sum fits in 64 bits.
        std::uint64_t block_sum = 0ULL;
        for (std::size_t row = begin; row < end; ++row) {
            block_sum += query[row] * column[row];
        }
        result = add_mod_u64(result, block_sum % modulus, modulus);
#else
        unsigned __int128 block_sum = 0;
        for (std::size_t row = begin; row < end; ++row) {
            block_sum += static_cast<unsigned __int128>(query[row])
                * column[row];
        }
        result = add_mod_u64(
            result, static_cast<std::uint64_t>(block_sum % modulus),
            modulus);
#endif
    }
    return result;
}

std::array<std::uint64_t, kExtensionDegree> second_dynamic_b_values(
    const std::vector<std::uint64_t>& second_query,
    const std::vector<std::uint8_t>& dynamic_rows,
    std::uint64_t row_count,
    std::uint64_t modulus) {
    if (dynamic_rows.size() != row_count * kExtensionDegree) {
        throw std::invalid_argument("The dynamic row matrix is invalid");
    }
    std::array<std::uint64_t, kExtensionDegree> result{};
    std::vector<std::uint8_t> column(static_cast<std::size_t>(row_count));
    for (std::size_t coordinate = 0U;
         coordinate < kExtensionDegree; ++coordinate) {
        for (std::size_t row = 0U; row < row_count; ++row) {
            column[row] = dynamic_rows[row * kExtensionDegree + coordinate];
        }
        result[coordinate] = second_dot_byte_column(
            second_query, column.data(), static_cast<std::size_t>(row_count),
            modulus);
    }
    return result;
}

std::array<std::vector<std::uint64_t>, kExtensionDegree>
compute_dynamic_second_a_single_thread(
    const std::vector<std::uint8_t>& dynamic_rows,
    const Layout& layout,
    const PackingServerState& packing) {
    std::array<std::vector<std::uint64_t>, kExtensionDegree> output;
    const std::vector<std::uint64_t> adjoint = make_adjoint_ring_element(
        packing.public_ring_a, packing.source_modulus);
    PowerOfTwoNTT64 ntt(
        2U * kPackingRingDegree, packing.source_modulus);
    const std::vector<std::uint64_t> kernel_ntt =
        prepare_linear_convolution_kernel(adjoint, ntt);
    std::vector<std::uint8_t> column(
        static_cast<std::size_t>(layout.row_count));
    std::vector<std::uint64_t> scratch;
    for (std::size_t coordinate = 0U;
         coordinate < kExtensionDegree; ++coordinate) {
        for (std::size_t row = 0U; row < layout.row_count; ++row) {
            column[row] = dynamic_rows[row * kExtensionDegree + coordinate];
        }
        output[coordinate].assign(kPackingRingDegree, 0ULL);
        negacyclic_convolution_prepared(
            kernel_ntt, column.data(), column.size(), ntt, scratch,
            output[coordinate].data());
    }
    return output;
}

std::vector<std::uint8_t> modulus_switch_and_pack_response(
    const std::vector<OptionalCiphertext>& ciphertexts,
    std::uint64_t source_modulus,
    std::uint32_t response_modulus) {
    std::vector<std::uint64_t> coefficients;
    coefficients.reserve(
        ciphertexts.size() * 2U * kPackingRingDegree);
    for (const OptionalCiphertext& ciphertext : ciphertexts) {
        if (ciphertext.zero) {
            coefficients.insert(
                coefficients.end(), 2U * kPackingRingDegree, 0ULL);
            continue;
        }
        for (std::size_t poly = 0U; poly < 2U; ++poly) {
            const std::uint64_t* source = ciphertext.value.data(poly);
            for (std::size_t i = 0U; i < kPackingRingDegree; ++i) {
                coefficients.push_back(rounded_mod_switch(
                    source[i], source_modulus, response_modulus));
            }
        }
    }
    return pack_unsigned_bits(coefficients, kResponseWireBits);
}


void verify_dynamic_cdks_path_outside_metrics(
    const PackingClientState& client,
    const PackingServerState& server,
    const seal::SEALContext& context) {
    if (client.second_secret.size() != kPackingRingDegree
        || client.source_modulus != server.source_modulus
        || client.response_modulus != server.response_modulus) {
        throw std::runtime_error("The CDKS self-test states are inconsistent");
    }

    const std::uint64_t source_modulus = client.source_modulus;
    const std::uint64_t second_delta = source_modulus
        / (static_cast<std::uint64_t>(kPlaintextPrime)
           * kPackingRingDegree);
    if (second_delta == 0ULL) {
        throw std::runtime_error("The CDKS self-test scale is zero");
    }

    std::array<std::vector<std::uint64_t>, kExtensionDegree> a_vectors;
    std::array<std::uint64_t, kExtensionDegree> b_values{};
    for (std::size_t coordinate = 0U;
         coordinate < kExtensionDegree; ++coordinate) {
        a_vectors[coordinate].assign(kPackingRingDegree, 0ULL);
        std::ostringstream domain;
        domain << "CGuard_AMS_CDKS_DYNAMIC_SELFTEST_V6_"
               << kExtensionDegree << '_' << coordinate;
        const auto key = derive_matrix_key(
            domain.str(), kPackingRingDegree, coordinate + 1U);
        fill_aes_ctr_stream(
            reinterpret_cast<unsigned char*>(
                a_vectors[coordinate].data()),
            a_vectors[coordinate].size() * sizeof(std::uint64_t), key);

        std::uint64_t inner_product = 0ULL;
        for (std::size_t i = 0U; i < kPackingRingDegree; ++i) {
            a_vectors[coordinate][i] %= source_modulus;
            if (client.second_secret[i] != 0U) {
                inner_product = add_mod_u64(
                    inner_product, a_vectors[coordinate][i],
                    source_modulus);
            }
        }
        const std::uint64_t message = coordinate + 1U;
        b_values[coordinate] = add_mod_u64(
            inner_product,
            mul_mod_u64(second_delta, message, source_modulus),
            source_modulus);
    }

    seal::Evaluator evaluator(context);
    const OptionalCiphertext packed = cdks_pack_dynamic(
        a_vectors, b_values, context, evaluator,
        server.galois_keys, source_modulus);
    if (packed.zero) {
        throw std::runtime_error("The dynamic CDKS self-test produced zero");
    }

    const std::vector<OptionalCiphertext> one_ciphertext{ packed };
    const std::vector<std::uint8_t> packed_wire =
        modulus_switch_and_pack_response(
            one_ciphertext, source_modulus, client.response_modulus);
    const std::vector<std::uint64_t> wire = unpack_unsigned_bits(
        packed_wire, 2U * kPackingRingDegree, kResponseWireBits);

    PowerOfTwoNTT64 ntt(
        2U * kPackingRingDegree, client.response_modulus);
    std::vector<std::uint64_t> secret(kPackingRingDegree, 0ULL);
    for (std::size_t i = 0U; i < kPackingRingDegree; ++i) {
        secret[i] = client.second_secret[i];
    }
    const std::vector<std::uint64_t> secret_ntt =
        prepare_linear_convolution_kernel(secret, ntt);
    std::vector<std::uint64_t> scratch;
    std::vector<std::uint64_t> product(kPackingRingDegree, 0ULL);
    const std::uint64_t* c0 = wire.data();
    const std::uint64_t* c1 = c0 + kPackingRingDegree;
    negacyclic_convolution_u64_prepared(
        secret_ntt, c1, kPackingRingDegree,
        ntt, scratch, product.data());

    for (std::size_t coordinate = 0U;
         coordinate < kExtensionDegree; ++coordinate) {
        const std::size_t slot = reserved_dynamic_slot(coordinate);
        const std::uint64_t phase = add_mod_u64(
            c0[slot], product[slot], client.response_modulus);
#ifdef _MSC_VER
        unsigned __int64 high = 0ULL;
        unsigned __int64 low = _umul128(
            phase, kPlaintextPrime, &high);
        const unsigned char carry = _addcarry_u64(
            0, low, client.response_modulus / 2ULL, &low);
        high += carry;
        unsigned __int64 remainder = 0ULL;
        const std::uint64_t decoded = _udiv128(
            high, low, client.response_modulus, &remainder)
            % kPlaintextPrime;
#else
        const std::uint64_t decoded = static_cast<std::uint64_t>(
            (static_cast<unsigned __int128>(phase) * kPlaintextPrime
             + client.response_modulus / 2ULL)
            / client.response_modulus) % kPlaintextPrime;
#endif
        const std::uint64_t expected = coordinate + 1U;
        if (decoded != expected) {
            std::ostringstream message;
            message << "Dynamic CDKS self-test failed at coordinate "
                    << coordinate << ": expected " << expected
                    << ", recovered " << decoded;
            throw std::runtime_error(message.str());
        }
    }
    std::cout << "[Self-test, excluded from metrics] full-tree sparse dynamic "
                 "CDKS packing = PASS\n";
}

ServerAnswer answer_query_single_thread(
    const QueryState& query,
    const Layout& layout,
    const std::vector<std::uint16_t>& coefficient_matrix,
    const std::vector<std::uint8_t>& static_rows,
    const std::vector<OptionalCiphertext>& packed_static,
    const PackingServerState& packing,
    const seal::SEALContext& context) {
    const auto begin = Clock::now();
    ServerAnswer answer;
    const std::vector<std::uint32_t> first_answer =
        first_linear_answer_avx2_single_thread(
            query.first_b, coefficient_matrix, layout);
    std::vector<std::uint8_t> dynamic_rows(
        static_cast<std::size_t>(layout.response_coordinates));
    for (std::size_t i = 0U; i < first_answer.size(); ++i) {
        dynamic_rows[i] = modulus_switch_q32_to_q8(first_answer[i]);
    }

    if (packed_static.size() != layout.response_ciphertexts) {
        throw std::invalid_argument("The static packed hint count is invalid");
    }
    std::vector<OptionalCiphertext> response = packed_static;
    const std::vector<std::int64_t> slot_map = chunk_slot_to_static_index(
        response.size());
    for (std::size_t chunk = 0U; chunk < response.size(); ++chunk) {
        for (std::size_t slot = 0U; slot < kPackingRingDegree; ++slot) {
            const std::int64_t static_index = slot_map[
                chunk * kPackingRingDegree + slot];
            if (static_index < 0) {
                continue;
            }
            const std::uint8_t* column = static_rows.data()
                + static_cast<std::size_t>(static_index)
                    * static_cast<std::size_t>(layout.row_count);
            const std::uint64_t b = second_dot_byte_column(
                query.second_b, column,
                static_cast<std::size_t>(layout.row_count),
                packing.source_modulus);
            inject_packed_message_inplace(
                response[chunk], slot, b, packing.source_modulus);
        }
    }

    const auto dynamic_a = compute_dynamic_second_a_single_thread(
        dynamic_rows, layout, packing);
    const auto dynamic_b = second_dynamic_b_values(
        query.second_b, dynamic_rows, layout.row_count,
        packing.source_modulus);
    seal::Evaluator evaluator(context);
    const OptionalCiphertext dynamic_packed = cdks_pack_dynamic(
        dynamic_a, dynamic_b, context, evaluator, packing.galois_keys,
        packing.source_modulus);
    add_optional_inplace(
        response[kDynamicReservedChunk], dynamic_packed,
        context, packing.source_modulus);

    answer.packed_response = modulus_switch_and_pack_response(
        response, packing.source_modulus, packing.response_modulus);
    answer.response_bytes = answer.packed_response.size();
    answer.answer_ms = elapsed_ms(begin);

    // Correctness-only reference construction is deliberately outside the
    // measured server Answer interval.
    answer.expected_selected_row.assign(
        kStaticFirstLayerBytes + kExtensionDegree, 0U);
    for (std::size_t static_index = 0U;
         static_index < kStaticFirstLayerBytes; ++static_index) {
        answer.expected_selected_row[static_index] = static_rows[
            static_index * static_cast<std::size_t>(layout.row_count)
            + static_cast<std::size_t>(query.selected_row)];
    }
    for (std::size_t coordinate = 0U;
         coordinate < kExtensionDegree; ++coordinate) {
        answer.expected_selected_row[kStaticFirstLayerBytes + coordinate] =
            dynamic_rows[static_cast<std::size_t>(query.selected_row)
                         * kExtensionDegree + coordinate];
    }
    return answer;
}

RecoverResult recover_single_thread(
    const ServerAnswer& answer,
    const QueryState& query,
    const Layout& layout,
    const PackingClientState& packing) {
    const auto begin = Clock::now();
    RecoverResult result;
    const std::size_t ciphertext_count = static_cast<std::size_t>(
        layout.response_ciphertexts);
    const std::size_t coefficient_count = ciphertext_count
        * 2U * kPackingRingDegree;
    const std::vector<std::uint64_t> wire = unpack_unsigned_bits(
        answer.packed_response, coefficient_count, kResponseWireBits);

    PowerOfTwoNTT64 ntt(
        2U * kPackingRingDegree, packing.response_modulus);
    std::vector<std::uint64_t> secret(kPackingRingDegree, 0ULL);
    for (std::size_t i = 0U; i < kPackingRingDegree; ++i) {
        secret[i] = packing.second_secret[i];
    }
    const std::vector<std::uint64_t> secret_ntt =
        prepare_linear_convolution_kernel(secret, ntt);
    std::vector<std::uint16_t> decoded(
        ciphertext_count * kPackingRingDegree, 0U);
    std::vector<std::uint64_t> scratch;
    std::vector<std::uint64_t> product(kPackingRingDegree, 0ULL);
    for (std::size_t chunk = 0U; chunk < ciphertext_count; ++chunk) {
        const std::uint64_t* c0 = wire.data()
            + chunk * 2U * kPackingRingDegree;
        const std::uint64_t* c1 = c0 + kPackingRingDegree;
        negacyclic_convolution_u64_prepared(
            secret_ntt, c1, kPackingRingDegree,
            ntt, scratch, product.data());
        for (std::size_t slot = 0U; slot < kPackingRingDegree; ++slot) {
            const std::uint64_t phase = add_mod_u64(
                c0[slot], product[slot], packing.response_modulus);
#ifdef _MSC_VER
            unsigned __int64 high = 0ULL;
            unsigned __int64 low = _umul128(
                phase, kPlaintextPrime, &high);
            const unsigned char carry = _addcarry_u64(
                0, low, packing.response_modulus / 2ULL, &low);
            high += carry;
            unsigned __int64 remainder = 0ULL;
            const std::uint64_t rounded = _udiv128(
                high, low, packing.response_modulus, &remainder);
#else
            const std::uint64_t rounded = static_cast<std::uint64_t>(
                (static_cast<unsigned __int128>(phase) * kPlaintextPrime
                 + packing.response_modulus / 2ULL)
                / packing.response_modulus);
#endif
            decoded[chunk * kPackingRingDegree + slot] =
                static_cast<std::uint16_t>(rounded % kPlaintextPrime);
        }
    }

    std::vector<std::uint8_t> recovered_row(
        kStaticFirstLayerBytes + kExtensionDegree, 0U);
    const auto static_locations = static_index_locations(ciphertext_count);
    for (std::size_t static_index = 0U;
         static_index < kStaticFirstLayerBytes; ++static_index) {
        const auto& location = static_locations[static_index];
        const std::uint16_t value = decoded[
            location.first * kPackingRingDegree + location.second];
        recovered_row[static_index] = static_cast<std::uint8_t>(value);
    }
    for (std::size_t coordinate = 0U;
         coordinate < kExtensionDegree; ++coordinate) {
        const std::uint16_t value = decoded[
            kDynamicReservedChunk * kPackingRingDegree
            + reserved_dynamic_slot(coordinate)];
        recovered_row[kStaticFirstLayerBytes + coordinate] =
            static_cast<std::uint8_t>(value);
    }

    bool all_zero = true;
    for (std::size_t coordinate = 0U;
         coordinate < kExtensionDegree; ++coordinate) {
        std::uint32_t phase = recovered_row[
            kStaticFirstLayerBytes + coordinate];
        const std::size_t static_base = coordinate * kFirstLWEDimension;
        for (std::size_t secret = 0U;
             secret < kFirstLWEDimension; ++secret) {
            if (query.first_secret[secret] != 0U) {
                phase = (phase - recovered_row[static_base + secret]) & 0xFFU;
            }
        }
        result.phase_q8[coordinate] = phase;
        if (!threshold_zero_q8(phase)) {
            all_zero = false;
        }
    }
    result.leaked = all_zero;
    result.recover_ms = elapsed_ms(begin);

    // Exact-row validation is testing-only and excluded from Recover time.
    result.row_recovered_exactly =
        answer.expected_selected_row.size() == recovered_row.size()
        && std::equal(recovered_row.begin(), recovered_row.end(),
                      answer.expected_selected_row.begin());
    return result;
}


bool selected_clear_threshold_decision(
    const std::vector<std::uint16_t>& evaluations,
    std::uint64_t selected_row,
    const Layout& layout) {
    if (selected_row >= layout.row_count
        || evaluations.size() != layout.response_coordinates) {
        throw std::invalid_argument("The selected clear evaluation is invalid");
    }
    for (std::size_t coordinate = 0U;
         coordinate < kExtensionDegree; ++coordinate) {
        const std::uint8_t q8 = ideal_field_to_q8(evaluations[
            static_cast<std::size_t>(selected_row) * kExtensionDegree
            + coordinate]);
        if (!threshold_zero_q8(q8)) {
            return false;
        }
    }
    return true;
}

void save_performance(const CasePaths& paths,
                      const OfflineTimes& times,
                      const Layout& layout) {
    const std::filesystem::path temporary = paths.performance.string()
        + ".tmp";
    std::ofstream out(temporary, std::ios::binary | std::ios::trunc);
    if (!out) {
        throw std::runtime_error("Unable to save offline performance");
    }
    const std::uint64_t magic_size = std::strlen(kPerformanceMagic);
    write_u64(out, magic_size);
    out.write(kPerformanceMagic, static_cast<std::streamsize>(magic_size));
    write_u64(out, layout.target_degree);
    write_u64(out, layout.maximum_degree);
    write_u64(out, layout.row_count);
    write_u64(out, layout.query_coordinates);
    write_u64(out, layout.response_coordinates);
    write_u64(out, layout.packed_row_bytes);
    write_u64(out, layout.response_ciphertexts);
    write_double(out, times.random_generation_ms);
    write_double(out, times.oprf_key_generation_ms);
    write_double(out, times.database_oprf_ms);
    write_double(out, times.sorting_and_flags_ms);
    write_double(out, times.extension_hash_ms);
    write_double(out, times.polynomial_ms);
    write_double(out, times.coefficient_matrix_ms);
    write_double(out, times.first_hint_ms);
    write_double(out, times.second_hint_ms);
    write_double(out, times.packing_preprocess_ms);
    write_double(out, times.client_setup_ms);
    write_double(out, times.server_total_ms);
    write_double(out, times.client_total_ms);
    write_double(out, times.server_to_client_kib);
    write_double(out, times.client_to_server_packing_key_kib);
    out.close();
    std::error_code ec;
    std::filesystem::remove(paths.performance, ec);
    ec.clear();
    std::filesystem::rename(temporary, paths.performance, ec);
    if (ec) {
        throw std::runtime_error("Unable to finalize offline performance");
    }
}

OfflineTimes load_performance(const CasePaths& paths,
                              const Layout& layout) {
    std::ifstream in(paths.performance, std::ios::binary);
    OfflineTimes times;
    std::uint64_t magic_size = 0ULL;
    if (!in || !read_u64(in, magic_size)
        || magic_size != std::strlen(kPerformanceMagic)) {
        throw std::runtime_error("The offline performance header is invalid");
    }
    std::string magic(static_cast<std::size_t>(magic_size), '\0');
    Layout stored;
    if (!in.read(&magic[0], static_cast<std::streamsize>(magic.size()))
        || magic != kPerformanceMagic
        || !read_u64(in, stored.target_degree)
        || !read_u64(in, stored.maximum_degree)
        || !read_u64(in, stored.row_count)
        || !read_u64(in, stored.query_coordinates)
        || !read_u64(in, stored.response_coordinates)
        || !read_u64(in, stored.packed_row_bytes)
        || !read_u64(in, stored.response_ciphertexts)
        || stored.maximum_degree != layout.maximum_degree
        || stored.row_count != layout.row_count
        || stored.query_coordinates != layout.query_coordinates
        || stored.response_coordinates != layout.response_coordinates
        || stored.packed_row_bytes != layout.packed_row_bytes
        || stored.response_ciphertexts != layout.response_ciphertexts
        || !read_double(in, times.random_generation_ms)
        || !read_double(in, times.oprf_key_generation_ms)
        || !read_double(in, times.database_oprf_ms)
        || !read_double(in, times.sorting_and_flags_ms)
        || !read_double(in, times.extension_hash_ms)
        || !read_double(in, times.polynomial_ms)
        || !read_double(in, times.coefficient_matrix_ms)
        || !read_double(in, times.first_hint_ms)
        || !read_double(in, times.second_hint_ms)
        || !read_double(in, times.packing_preprocess_ms)
        || !read_double(in, times.client_setup_ms)
        || !read_double(in, times.server_total_ms)
        || !read_double(in, times.client_total_ms)
        || !read_double(in, times.server_to_client_kib)
        || !read_double(in, times.client_to_server_packing_key_kib)) {
        throw std::runtime_error("The offline performance data is invalid");
    }
    return times;
}

bool complete_cache_exists(const CasePaths& paths) {
    return std::filesystem::exists(paths.sorted_data)
        && std::filesystem::exists(paths.oprf_key)
        && std::filesystem::exists(paths.coefficient_matrix)
        && std::filesystem::exists(paths.first_hint)
        && std::filesystem::exists(paths.static_rows)
        && std::filesystem::exists(paths.packing_client)
        && std::filesystem::exists(paths.packing_server)
        && std::filesystem::exists(paths.packed_static)
        && std::filesystem::exists(paths.performance);
}

struct PreparedCredential {
    std::array<unsigned char, kCredentialBytes> credential{};
    OPRFOnlineResult oprf;
    FieldElement point{};
    std::uint64_t row = 0ULL;
    bool stored_oprf_matches = true;
};

PreparedCredential prepare_leaked_query(
    const CasePaths& paths,
    const SortedMetadata& metadata,
    const ByteVector& oprf_key,
    std::size_t oprf_bytes) {
    const std::uint64_t index = static_cast<std::uint64_t>(
        metadata.hashes.size() / 2U);
    const SortedRecord record = read_sorted_record(paths, metadata, index);
    PreparedCredential prepared;
    prepared.credential = record.credential;
    prepared.oprf = run_online_oprf(
        oprf_key, prepared.credential.data(), oprf_bytes);
    prepared.stored_oprf_matches = std::equal(
        prepared.oprf.output.begin(), prepared.oprf.output.end(),
        record.oprf.begin());
    const std::uint64_t hash64 = hash_oprf_to_u64(
        prepared.oprf.output.data(), oprf_bytes);
    prepared.row = locate_row(metadata.layout, hash64);
    prepared.point = hash_oprf_to_extension(
        prepared.oprf.output.data(), oprf_bytes);
    return prepared;
}

PreparedCredential prepare_safe_absent_query(
    const SortedMetadata& metadata,
    const ByteVector& oprf_key,
    std::size_t oprf_bytes,
    const std::vector<std::uint16_t>& coefficient_matrix) {
    for (std::uint32_t attempt = 1U; attempt <= 10000U; ++attempt) {
        PreparedCredential prepared;
        random_bytes(prepared.credential.data(), prepared.credential.size());
        prepared.oprf = run_online_oprf(
            oprf_key, prepared.credential.data(), oprf_bytes);
        const std::uint64_t hash64 = hash_oprf_to_u64(
            prepared.oprf.output.data(), oprf_bytes);
        if (std::binary_search(
                metadata.hashes.begin(), metadata.hashes.end(), hash64)) {
            continue;
        }
        prepared.row = locate_row(metadata.layout, hash64);
        prepared.point = hash_oprf_to_extension(
            prepared.oprf.output.data(), oprf_bytes);
        const std::vector<std::uint16_t> plain = build_plain_power_query(
            prepared.point, metadata.layout.maximum_degree);
        const std::vector<std::uint16_t> clear = clear_evaluate_all_rows(
            plain, coefficient_matrix, metadata.layout);
        if (!selected_clear_threshold_decision(
                clear, prepared.row, metadata.layout)) {
            std::cout << "[Correctness] Absent-query vector selected after "
                      << attempt << " attempt(s).\n";
            return prepared;
        }
    }
    throw std::runtime_error(
        "Unable to select an absent query outside the threshold region");
}

QueryExecution execute_prepared_query(
    const PreparedCredential& prepared,
    bool expected_leaked,
    const std::vector<std::uint32_t>& first_public,
    const std::vector<std::uint16_t>& coefficient_matrix,
    const std::vector<std::uint8_t>& static_rows,
    const SortedMetadata& metadata,
    const PackingClientState& packing_client,
    const PackingServerState& packing_server,
    const std::vector<OptionalCiphertext>& packed_static,
    const seal::SEALContext& context) {
    QueryExecution execution;
    execution.expected_leaked = expected_leaked;
    const auto query_begin = Clock::now();
    const std::uint64_t query_hash = hash_oprf_to_u64(
        prepared.oprf.output.data(), prepared.oprf.output.size());
    const std::uint64_t query_row = locate_row(metadata.layout, query_hash);
    const FieldElement query_point = hash_oprf_to_extension(
        prepared.oprf.output.data(), prepared.oprf.output.size());
    double encrypted_query_only_ms = 0.0;
    QueryState query = create_query_single_thread(
        query_point, query_row, metadata.layout,
        first_public, packing_client, encrypted_query_only_ms);
    execution.query_ms = elapsed_ms(query_begin);
    ServerAnswer answer = answer_query_single_thread(
        query, metadata.layout, coefficient_matrix, static_rows,
        packed_static, packing_server, context);
    RecoverResult recovered = recover_single_thread(
        answer, query, metadata.layout, packing_client);

    execution.answer_ms = answer.answer_ms;
    execution.recover_ms = recovered.recover_ms;
    execution.decision = recovered.leaked;
    execution.row_exact = recovered.row_recovered_exactly;
    execution.oprf_ms = prepared.oprf.client_request_ms
        + prepared.oprf.server_evaluation_ms
        + prepared.oprf.client_finalize_ms;
    const std::uint64_t second_query_bytes = static_cast<std::uint64_t>(
        (query.second_b.size() * kSecondQueryWireBits + 7U) / 8U);
    execution.client_to_server_bytes = static_cast<std::uint64_t>(
        prepared.oprf.request.size())
        + static_cast<std::uint64_t>(
            query.first_b.size() * sizeof(std::uint32_t))
        + second_query_bytes;
    execution.server_to_client_bytes = static_cast<std::uint64_t>(
        prepared.oprf.response.size()) + answer.response_bytes;
    execution.correct = execution.row_exact
        && execution.decision == expected_leaked
        && prepared.stored_oprf_matches;

    std::cout << "      selected row              = " << prepared.row << "\n"
              << "      packed row exact          = "
              << (execution.row_exact ? "PASS" : "FAIL") << "\n"
              << "      decision                  = "
              << (execution.decision ? "LEAKED" : "NOT LEAKED") << "\n"
              << "      expected                  = "
              << (expected_leaked ? "LEAKED" : "NOT LEAKED") << "\n"
              << "      q8 phases                 =";
    for (std::uint32_t phase : recovered.phase_q8) {
        std::cout << ' ' << phase;
    }
    std::cout << "\n      query correctness         = "
              << (execution.correct ? "PASS" : "FAIL") << "\n";
    return execution;
}

void prepare_offline_artifacts(
    const CasePaths& paths,
    std::uint64_t N,
    std::size_t oprf_bytes,
    const seal::SEALContext& context) {
    ByteVector oprf_key;
    Layout layout;
    OfflineTimes times;
    std::vector<SortedRecord> records = create_sorted_database(
        paths, N, oprf_bytes, oprf_key, layout, times);

    std::vector<FieldElement> coefficients =
        construct_polynomial_coefficients(
            records, oprf_bytes, layout, times);
    std::vector<std::uint16_t> coefficient_matrix =
        build_coefficient_matrix_single_thread(
            coefficients, layout, times);
    coefficients.clear();
    coefficients.shrink_to_fit();
    records.clear();
    records.shrink_to_fit();
    save_u16_matrix(
        paths.coefficient_matrix, kCoefficientMagic,
        layout.query_coordinates, layout.response_coordinates,
        coefficient_matrix);

    const auto public_begin = Clock::now();
    std::vector<std::uint32_t> first_public = generate_public_matrix_q32(
        kFirstLWEDimension, layout.query_coordinates,
        "CGuard_AMS_A1_q32");
    const double public_generation_ms = elapsed_ms(public_begin);

    PackingServerState packing_server;
    PackingClientState packing_client = create_packing_key(
        context, layout.row_count, packing_server, times.client_setup_ms);
    times.client_setup_ms += public_generation_ms;

    // Correctness gate before the expensive first/second Hint preprocessing.
    // The self-test uses the actual SEAL secret and Galois keys but is not
    // added to any offline timing or communication metric.
    verify_dynamic_cdks_path_outside_metrics(
        packing_client, packing_server, context);
    save_packing_states(paths, packing_client, packing_server);

    std::vector<std::uint32_t> first_hint = compute_first_hint(
        first_public, coefficient_matrix, layout, times);
    save_u32_matrix(
        paths.first_hint, kH1Magic,
        kFirstLWEDimension, layout.response_coordinates,
        first_hint);

    std::vector<std::uint8_t> static_rows =
        build_static_rows_single_thread(first_hint, layout, times);
    save_u8_matrix(
        paths.static_rows, kStaticRowsMagic,
        kStaticFirstLayerBytes, layout.row_count, static_rows);

    std::vector<OptionalCiphertext> packed_static =
        compute_and_pack_static_hint(
            static_rows, layout, packing_server, context, times);
    save_static_packed_hint(paths, packed_static);

    times.server_total_ms =
        times.oprf_key_generation_ms
        + times.database_oprf_ms
        + times.sorting_and_flags_ms
        + times.extension_hash_ms
        + times.polynomial_ms
        + times.coefficient_matrix_ms
        + times.first_hint_ms
        + times.second_hint_ms
        + times.packing_preprocess_ms;
    times.client_total_ms = times.client_setup_ms;
    // Only the row-boundary flags are transmitted server->client offline.
    // Public matrices are deterministically derived from agreed domains.
    times.server_to_client_kib = bytes_to_kib(
        layout.row_count * sizeof(std::uint64_t));
    // Count only the serialized Galois-key payload, not cache-file headers.
    times.client_to_server_packing_key_kib = bytes_to_kib(
        static_cast<std::uint64_t>(
            packing_server.serialized_galois_keys.size()));
    save_performance(paths, times, layout);
}

} // namespace

const char* communication_label(std::size_t index) noexcept {
    static const char* labels[COMM_COUNT] = {
        "offline server->client",
        "online client->server",
        "online server->client",
        "online total communication",
        "OPRF total communication"
    };
    return index < COMM_COUNT ? labels[index] : "unknown communication";
}

const char* timing_label(std::size_t index) noexcept {
    static const char* labels[TIME_COUNT] = {
        "offline server time",
        "offline client time",
        "online client query time",
        "online server answer time",
        "online client recover time",
        "online total time",
        "OPRF total time"
    };
    return index < TIME_COUNT ? labels[index] : "unknown timing";
}

bool simulate(std::uint64_t N, cguard_ams::CGuardAMSMetrics& metrics) {
    if (N == 0ULL) {
        throw std::invalid_argument("N must be positive");
    }
    constexpr std::size_t oprf_bits = kOprfBits;
    constexpr std::size_t oprf_bytes = kCredentialBytes;
    const CasePaths paths = make_case_paths(N);
    const seal::EncryptionParameters parameters = make_seal_parameters();
    const seal::SEALContext context(
        parameters, true, seal::sec_level_type::tc128);
    if (!context.parameters_set()) {
        throw std::runtime_error(
            "Microsoft SEAL rejected the optimized CDKS parameters");
    }

    std::cout
        << "\n============================================================\n"
        << "Starting optimized CGuard_AMS over F_(257^16)\n"
        << "N=" << N << ", OPRF length=" << oprf_bits << " bits\n"
        << "first LWE: p=257, q=2^32, n=1400, binary secret\n"
        << "aggressive switch: Q=2^8, T=42\n"
        << "native CDKS packing: ring degree=" << kPackingRingDegree
        << ", active second secret=" << kSecondLWEActiveDimension
        << ", source data modulus about " << kPackingSourceModulusBits
        << " bits, response coefficients=" << kResponseWireBits
        << " bits\n"
        << "Only OPRF database evaluation and hint transforms use threads.\n"
        << "Storage directory: " << paths.directory.string() << "\n";

    const bool complete_cache_was_present = complete_cache_exists(paths);
    if (!complete_cache_was_present) {
        std::cout << "No complete T-specific v6 cache; building offline artifacts...\n";
        prepare_offline_artifacts(paths, N, oprf_bytes, context);
    } else {
        std::cout << "Complete T-specific v6 cache found; offline work is loaded.\n";
    }

    const SortedMetadata metadata = load_sorted_metadata(
        paths, N, oprf_bytes);
    const OfflineTimes offline = load_performance(paths, metadata.layout);
    const ByteVector oprf_key = load_oprf_key(paths.oprf_key);
    const std::vector<std::uint16_t> coefficient_matrix = load_u16_matrix(
        paths.coefficient_matrix, kCoefficientMagic,
        metadata.layout.query_coordinates,
        metadata.layout.response_coordinates);
    const std::vector<std::uint8_t> static_rows = load_u8_matrix(
        paths.static_rows, kStaticRowsMagic,
        kStaticFirstLayerBytes, metadata.layout.row_count);
    const PackingClientState packing_client = load_packing_client(
        paths, context, metadata.layout.row_count);
    const PackingServerState packing_server = load_packing_server(
        paths, context);
    const std::vector<OptionalCiphertext> packed_static =
        load_static_packed_hint(
            paths, context,
            static_cast<std::size_t>(metadata.layout.response_ciphertexts));
    if (complete_cache_was_present) {
        verify_dynamic_cdks_path_outside_metrics(
            packing_client, packing_server, context);
    }
    // A1 is public and seed-derived. Its generation is query-independent and
    // is accounted for in the cached client offline setup time.
    const std::vector<std::uint32_t> first_public = generate_public_matrix_q32(
        kFirstLWEDimension, metadata.layout.query_coordinates,
        "CGuard_AMS_A1_q32");

    std::cout << "\n[Correctness 1/2] Existing leaked credential\n";
    const PreparedCredential leaked = prepare_leaked_query(
        paths, metadata, oprf_key, oprf_bytes);
    const QueryExecution leaked_run = execute_prepared_query(
        leaked, true, first_public, coefficient_matrix, static_rows,
        metadata, packing_client, packing_server, packed_static, context);

    std::cout << "\n[Correctness 2/2] Database-absent credential\n";
    const PreparedCredential absent = prepare_safe_absent_query(
        metadata, oprf_key, oprf_bytes, coefficient_matrix);
    const QueryExecution absent_run = execute_prepared_query(
        absent, false, first_public, coefficient_matrix, static_rows,
        metadata, packing_client, packing_server, packed_static, context);

    metrics.database_size = N;
    metrics.extension_degree = kExtensionDegree;
    metrics.offline_server_ms = offline.server_total_ms;
    metrics.offline_client_ms = offline.client_total_ms;
    metrics.offline_server_to_client_kib = offline.server_to_client_kib;
    metrics.offline_client_to_server_packing_key_kib =
        offline.client_to_server_packing_key_kib;
    // Only the leaked-query execution contributes performance metrics.
    // The absent-query execution is correctness-only.
    metrics.online_rounds = 2U;
    metrics.online_client_query_ms = leaked_run.query_ms;
    metrics.online_server_answer_ms = leaked_run.answer_ms;
    metrics.online_client_recover_ms = leaked_run.recover_ms;
    metrics.oprf_total_ms = leaked_run.oprf_ms;
    metrics.online_total_ms = metrics.oprf_total_ms
        + metrics.online_client_query_ms
        + metrics.online_server_answer_ms
        + metrics.online_client_recover_ms;
    metrics.online_client_to_server_kib = bytes_to_kib(
        leaked_run.client_to_server_bytes);
    metrics.online_server_to_client_kib = bytes_to_kib(
        leaked_run.server_to_client_bytes);
    metrics.online_total_communication_kib =
        metrics.online_client_to_server_kib
        + metrics.online_server_to_client_kib;
    metrics.oprf_total_communication_kib = bytes_to_kib(66ULL);

    metrics.database_oprf_ms = offline.database_oprf_ms;
    metrics.sorting_and_flags_ms = offline.sorting_and_flags_ms;
    metrics.extension_hash_ms = offline.extension_hash_ms;
    metrics.polynomial_construction_ms = offline.polynomial_ms;
    metrics.coefficient_matrix_ms = offline.coefficient_matrix_ms;
    metrics.first_hint_ms = offline.first_hint_ms;
    metrics.second_hint_ms = offline.second_hint_ms;
    metrics.seal_packing_preprocess_ms = offline.packing_preprocess_ms;
    metrics.polynomial_degree = metadata.layout.maximum_degree;
    metrics.polynomial_rows = metadata.layout.row_count;
    metrics.first_query_coordinates = metadata.layout.query_coordinates;
    metrics.first_response_coordinates = metadata.layout.response_coordinates;
    metrics.packed_row_bytes = metadata.layout.packed_row_bytes;
    metrics.seal_response_ciphertexts =
        metadata.layout.response_ciphertexts;
    metrics.packing_source_modulus = packing_client.source_modulus;
    metrics.packing_response_modulus = packing_client.response_modulus;
    metrics.packing_galois_keys = static_cast<std::uint32_t>(
        packing_galois_elements().size());
    metrics.leaked_query_correct = leaked_run.correct;
    metrics.absent_query_correct = absent_run.correct;
    metrics.correctness = leaked_run.correct && absent_run.correct;
    metrics.threshold_false_positive_probability =
        threshold_false_positive_probability();

    const std::uint64_t exact_response_bytes =
        metadata.layout.response_ciphertexts
        * 2ULL * kPackingRingDegree * kResponseWireBits / 8ULL;
    std::cout
        << "\nOptimized layout:\n"
        << "  polynomial degree           = "
        << metadata.layout.maximum_degree << "\n"
        << "  polynomial rows             = "
        << metadata.layout.row_count << "\n"
        << "  first query coordinates     = "
        << metadata.layout.query_coordinates << "\n"
        << "  first encrypted outputs     = "
        << metadata.layout.response_coordinates << "\n"
        << "  packed row bytes            = "
        << metadata.layout.packed_row_bytes << "\n"
        << "  native RLWE responses       = "
        << metadata.layout.response_ciphertexts << "\n"
        << "  CDKS Galois keys            = "
        << packing_galois_elements().size() << "\n"
        << "  exact packed response bytes = "
        << exact_response_bytes << " (plus 33-byte OPRF response)\n"
        << "  threshold-only absent FP    = " << std::scientific
        << static_cast<double>(
            metrics.threshold_false_positive_probability)
        << std::fixed << "\n"
        << "  overall correctness         = "
        << (metrics.correctness ? "PASS" : "FAIL") << "\n"
        << "============================================================\n";
    return metrics.correctness;
}


} // namespace cguard_ams_t16
