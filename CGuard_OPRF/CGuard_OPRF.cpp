#define OPENSSL_SUPPRESS_DEPRECATED

#include "CGuard_OPRF.h"

#include "paillier_my.h"
#include "sortPIR_ZipPIR.h"
#include "ZipPIR.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <exception>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <limits>
#include <memory>
#include <mutex>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/rand.h>

namespace cguard_oprf {
namespace {

using Clock = std::chrono::steady_clock;
using Bytes32 = std::array<unsigned char, 32>;
using Credential256 = std::array<unsigned char, kCredentialBytes>;
using PointBytes = std::array<unsigned char, kEcPointBytes>;

template <typename T, void (*FreeFunction)(T*)>
using OpenSSLPtr = std::unique_ptr<T, decltype(FreeFunction)>;

using BNPtr = OpenSSLPtr<BIGNUM, BN_free>;
using BNCTXPtr = OpenSSLPtr<BN_CTX, BN_CTX_free>;
using ECGroupPtr = OpenSSLPtr<EC_GROUP, EC_GROUP_free>;
using ECPointPtr = OpenSSLPtr<EC_POINT, EC_POINT_free>;

struct DatabaseRecord {
    std::uint64_t sort_hash = 0ULL;
    Credential256 credential{};
    std::array<unsigned char, kMaximumFingerprintBytes> fingerprint{};
};

struct OprfOnlineResult {
    Bytes32 output{};
    double client_request_ms = 0.0;
    double server_evaluation_ms = 0.0;
    double client_finalize_ms = 0.0;
    PointBytes request{};
    PointBytes response{};
};

struct OfflineDataset {
    Bytes32 server_scalar{};
    PointBytes server_public_key{};
    std::vector<DatabaseRecord> records;
    std::vector<std::uint64_t> flags;
    // Exact value-only PIR database: N consecutive t-byte fingerprints.
    // The 64-bit sorting hash is deliberately not included.
    std::vector<unsigned char> pir_database;
    double random_generation_ms = 0.0;
    double key_generation_ms = 0.0;
    double database_oprf_ms = 0.0;
    double fingerprint_sort_ms = 0.0;
};

struct QueryExecution {
    bool correct = false;
    bool reported_leaked = false;
    double oprf_ms = 0.0;
    double query_ms = 0.0;
    double answer_ms = 0.0;
    double recover_ms = 0.0;
    double oprf_client_request_ms = 0.0;
    double oprf_server_evaluation_ms = 0.0;
    double oprf_client_finalize_ms = 0.0;
    std::uint64_t client_to_server_bytes = 0ULL;
    std::uint64_t server_to_client_bytes = 0ULL;
    double offline_server_ms = 0.0;
    double offline_client_ms = 0.0;
    double offline_server_to_client_kib = 0.0;
};

double elapsed_ms(const Clock::time_point& begin) {
    return std::chrono::duration<double, std::milli>(
        Clock::now() - begin).count();
}

void require_openssl(int ok, const char* message) {
    if (ok != 1) {
        throw std::runtime_error(message);
    }
}

void random_bytes(unsigned char* output, std::size_t size) {
    std::size_t offset = 0;
    constexpr std::size_t kChunk = 1U << 20;
    while (offset < size) {
        const std::size_t take = std::min(kChunk, size - offset);
        if (RAND_bytes(output + offset, static_cast<int>(take)) != 1) {
            throw std::runtime_error("RAND_bytes failed");
        }
        offset += take;
    }
}

Bytes32 sha256(const unsigned char* data, std::size_t size) {
    Bytes32 digest{};
    unsigned int digest_size = 0;
    if (EVP_Digest(data, size, digest.data(), &digest_size,
                   EVP_sha256(), nullptr) != 1
        || digest_size != digest.size()) {
        throw std::runtime_error("EVP_Digest(SHA-256) failed");
    }
    return digest;
}

std::uint64_t hash64(const Bytes32& value) {
    const Bytes32 digest = sha256(value.data(), value.size());
    std::uint64_t result = 0;
    for (std::size_t i = 0; i < sizeof(result); ++i) {
        result = (result << 8U) | digest[i];
    }
    return result;
}

ECGroupPtr make_group() {
    EC_GROUP* raw = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
    if (raw == nullptr) {
        throw std::runtime_error("EC_GROUP_new_by_curve_name(P-256) failed");
    }
    ECGroupPtr group(raw, EC_GROUP_free);
    EC_GROUP_set_point_conversion_form(group.get(), POINT_CONVERSION_COMPRESSED);
    return group;
}

BNCTXPtr make_bn_ctx() {
    BN_CTX* raw = BN_CTX_new();
    if (raw == nullptr) {
        throw std::runtime_error("BN_CTX_new failed");
    }
    return BNCTXPtr(raw, BN_CTX_free);
}

BNPtr make_bn() {
    BIGNUM* raw = BN_new();
    if (raw == nullptr) {
        throw std::runtime_error("BN_new failed");
    }
    return BNPtr(raw, BN_free);
}

ECPointPtr make_point(const EC_GROUP* group) {
    EC_POINT* raw = EC_POINT_new(group);
    if (raw == nullptr) {
        throw std::runtime_error("EC_POINT_new failed");
    }
    return ECPointPtr(raw, EC_POINT_free);
}

BNPtr get_field_prime(const EC_GROUP* group, BN_CTX* ctx) {
    BNPtr field = make_bn();
    BNPtr curve_a = make_bn();
    BNPtr curve_b = make_bn();
    require_openssl(EC_GROUP_get_curve(
                        group, field.get(), curve_a.get(), curve_b.get(), ctx),
                    "EC_GROUP_get_curve failed");
    return field;
}

BNPtr scalar_from_bytes(const Bytes32& scalar_bytes,
                        const EC_GROUP* group,
                        BN_CTX* ctx) {
    BNPtr scalar(BN_bin2bn(scalar_bytes.data(),
                          static_cast<int>(scalar_bytes.size()), nullptr),
                 BN_free);
    if (!scalar) {
        throw std::runtime_error("BN_bin2bn(scalar) failed");
    }
    const BIGNUM* order = EC_GROUP_get0_order(group);
    require_openssl(BN_nnmod(scalar.get(), scalar.get(), order, ctx),
                    "BN_nnmod(scalar) failed");
    if (BN_is_zero(scalar.get())) {
        require_openssl(BN_one(scalar.get()), "BN_one(scalar) failed");
    }
    return scalar;
}

Bytes32 generate_server_scalar() {
    ECGroupPtr group = make_group();
    BNCTXPtr ctx = make_bn_ctx();
    const BIGNUM* order = EC_GROUP_get0_order(group.get());

    BNPtr scalar = make_bn();
    do {
        require_openssl(BN_rand_range(scalar.get(), order),
                        "BN_rand_range(OPRF key) failed");
    } while (BN_is_zero(scalar.get()));

    Bytes32 output{};
    const int bytes = BN_num_bytes(scalar.get());
    if (bytes <= 0 || static_cast<std::size_t>(bytes) > output.size()) {
        throw std::runtime_error("Unexpected P-256 scalar size");
    }
    if (BN_bn2binpad(scalar.get(), output.data(),
                     static_cast<int>(output.size()))
        != static_cast<int>(output.size())) {
        throw std::runtime_error("BN_bn2binpad(OPRF key) failed");
    }
    return output;
}

// Simulation-oriented hash-to-curve for P-256. It uses SHA-256 with domain
// separation and try-and-increment compressed-coordinate decoding.
// The same deterministic function is used by the direct database evaluation
// and by the blinded online protocol.
ECPointPtr hash_to_curve(const EC_GROUP* group,
                         BN_CTX* ctx,
                         const BIGNUM* field_prime,
                         const unsigned char* input,
                         std::size_t input_size) {
    static constexpr char kDomain[] = "CGuard-P256-H2C-v1";
    constexpr std::size_t kDomainSize = sizeof(kDomain) - 1U;

    constexpr std::size_t kMaxMaterial = 128;
    const std::size_t material_size =
        kDomainSize + input_size + sizeof(std::uint32_t);
    if (material_size > kMaxMaterial) {
        throw std::invalid_argument("Hash-to-curve input is too large");
    }
    std::array<unsigned char, kMaxMaterial> material{};
    std::memcpy(material.data(), kDomain, kDomainSize);
    std::memcpy(material.data() + kDomainSize, input, input_size);

    BNPtr x = make_bn();
    for (std::uint32_t counter = 0;; ++counter) {
        const std::size_t offset = kDomainSize + input_size;
        material[offset + 0U] =
            static_cast<unsigned char>((counter >> 24U) & 0xFFU);
        material[offset + 1U] =
            static_cast<unsigned char>((counter >> 16U) & 0xFFU);
        material[offset + 2U] =
            static_cast<unsigned char>((counter >> 8U) & 0xFFU);
        material[offset + 3U] =
            static_cast<unsigned char>(counter & 0xFFU);

        const Bytes32 digest = sha256(material.data(), material_size);
        if (BN_bin2bn(digest.data(), static_cast<int>(digest.size()),
                      x.get()) == nullptr) {
            throw std::runtime_error("BN_bin2bn(hash-to-curve) failed");
        }
        require_openssl(BN_nnmod(x.get(), x.get(), field_prime, ctx),
                        "BN_nnmod(hash-to-curve x) failed");

        ECPointPtr point = make_point(group);
        const int y_bit = digest.back() & 1U;
        if (EC_POINT_set_compressed_coordinates(
                group, point.get(), x.get(), y_bit, ctx) == 1
            && EC_POINT_is_at_infinity(group, point.get()) == 0
            && EC_POINT_is_on_curve(group, point.get(), ctx) == 1) {
            return point;
        }

        if (counter == std::numeric_limits<std::uint32_t>::max()) {
            throw std::runtime_error("Hash-to-curve counter exhausted");
        }
    }
}

PointBytes serialize_point(const EC_GROUP* group,
                           const EC_POINT* point,
                           BN_CTX* ctx) {
    PointBytes output{};
    const std::size_t written = EC_POINT_point2oct(
        group, point, POINT_CONVERSION_COMPRESSED,
        output.data(), output.size(), ctx);
    if (written != output.size()) {
        throw std::runtime_error("EC_POINT_point2oct returned an unexpected size");
    }
    return output;
}

ECPointPtr parse_point(const EC_GROUP* group,
                       const PointBytes& bytes,
                       BN_CTX* ctx) {
    ECPointPtr point = make_point(group);
    require_openssl(EC_POINT_oct2point(
                        group, point.get(), bytes.data(), bytes.size(), ctx),
                    "EC_POINT_oct2point failed");
    if (EC_POINT_is_at_infinity(group, point.get()) == 1
        || EC_POINT_is_on_curve(group, point.get(), ctx) != 1) {
        throw std::runtime_error("Received an invalid P-256 point");
    }
    return point;
}

Bytes32 finalize_oprf_output(const EC_GROUP* group,
                             const EC_POINT* point,
                             BN_CTX* ctx) {
    static constexpr char kDomain[] = "CGuard-OPRF-Output-v1";
    constexpr std::size_t kDomainSize = sizeof(kDomain) - 1U;
    const PointBytes encoded = serialize_point(group, point, ctx);

    std::array<unsigned char, kDomainSize + kEcPointBytes> material{};
    std::memcpy(material.data(), kDomain, kDomainSize);
    std::memcpy(material.data() + kDomainSize,
                encoded.data(), encoded.size());
    return sha256(material.data(), material.size());
}

Bytes32 direct_oprf_evaluate(const Credential256& input,
                             const Bytes32& server_scalar_bytes) {
    ECGroupPtr group = make_group();
    BNCTXPtr ctx = make_bn_ctx();
    BNPtr server_scalar = scalar_from_bytes(
        server_scalar_bytes, group.get(), ctx.get());
    BNPtr field_prime = get_field_prime(group.get(), ctx.get());

    ECPointPtr input_point = hash_to_curve(
        group.get(), ctx.get(), field_prime.get(),
        input.data(), input.size());
    ECPointPtr evaluated = make_point(group.get());
    require_openssl(EC_POINT_mul(
                        group.get(), evaluated.get(), nullptr,
                        input_point.get(), server_scalar.get(), ctx.get()),
                    "EC_POINT_mul(direct OPRF) failed");
    return finalize_oprf_output(group.get(), evaluated.get(), ctx.get());
}

OprfOnlineResult run_online_oprf(const Credential256& input,
                                 const Bytes32& server_scalar_bytes) {
    OprfOnlineResult result;

    ECGroupPtr client_group = make_group();
    BNCTXPtr client_ctx = make_bn_ctx();
    const BIGNUM* order = EC_GROUP_get0_order(client_group.get());
    BNPtr client_field =
        get_field_prime(client_group.get(), client_ctx.get());

    const auto client_begin = Clock::now();
    ECPointPtr input_point = hash_to_curve(
        client_group.get(), client_ctx.get(), client_field.get(),
        input.data(), input.size());

    BNPtr blind = make_bn();
    do {
        require_openssl(BN_rand_range(blind.get(), order),
                        "BN_rand_range(OPRF blind) failed");
    } while (BN_is_zero(blind.get()));

    ECPointPtr blinded = make_point(client_group.get());
    require_openssl(EC_POINT_mul(
                        client_group.get(), blinded.get(), nullptr,
                        input_point.get(), blind.get(), client_ctx.get()),
                    "EC_POINT_mul(OPRF blind) failed");
    const PointBytes request =
        serialize_point(client_group.get(), blinded.get(), client_ctx.get());
    result.request = request;
    result.client_request_ms = elapsed_ms(client_begin);

    const auto server_begin = Clock::now();
    ECGroupPtr server_group = make_group();
    BNCTXPtr server_ctx = make_bn_ctx();
    BNPtr server_scalar = scalar_from_bytes(
        server_scalar_bytes, server_group.get(), server_ctx.get());
    ECPointPtr parsed_request = parse_point(
        server_group.get(), request, server_ctx.get());
    ECPointPtr evaluated = make_point(server_group.get());
    require_openssl(EC_POINT_mul(
                        server_group.get(), evaluated.get(), nullptr,
                        parsed_request.get(), server_scalar.get(),
                        server_ctx.get()),
                    "EC_POINT_mul(OPRF server evaluation) failed");
    const PointBytes response =
        serialize_point(server_group.get(), evaluated.get(), server_ctx.get());
    result.response = response;
    result.server_evaluation_ms = elapsed_ms(server_begin);

    const auto finalize_begin = Clock::now();
    ECPointPtr parsed_response = parse_point(
        client_group.get(), response, client_ctx.get());

    BIGNUM* inverse_raw = BN_mod_inverse(
        nullptr, blind.get(), order, client_ctx.get());
    if (inverse_raw == nullptr) {
        throw std::runtime_error("BN_mod_inverse(OPRF blind) failed");
    }
    BNPtr inverse(inverse_raw, BN_free);

    ECPointPtr unblinded = make_point(client_group.get());
    require_openssl(EC_POINT_mul(
                        client_group.get(), unblinded.get(), nullptr,
                        parsed_response.get(), inverse.get(), client_ctx.get()),
                    "EC_POINT_mul(OPRF unblind) failed");
    result.output = finalize_oprf_output(
        client_group.get(), unblinded.get(), client_ctx.get());
    result.client_finalize_ms = elapsed_ms(finalize_begin);
    return result;
}


std::size_t choose_thread_count(std::uint64_t item_count) {
    return std::max<std::size_t>(
        1U, std::min<std::size_t>(
            kDatabaseWorkerThreads,
            static_cast<std::size_t>(item_count)));
}

double bytes_to_kib(std::uint64_t bytes) noexcept {
    return static_cast<double>(bytes) / 1024.0;
}

double round_six(double value) noexcept {
    return std::round(value * 1000000.0) / 1000000.0;
}

void write_u64(std::ostream& out, std::uint64_t value) {
    unsigned char bytes[8]{};
    for (unsigned i = 0U; i < 8U; ++i) {
        bytes[i] = static_cast<unsigned char>(
            (value >> (8U * i)) & 0xFFU);
    }
    out.write(reinterpret_cast<const char*>(bytes), sizeof(bytes));
}

bool read_u64(std::istream& in, std::uint64_t& value) {
    unsigned char bytes[8]{};
    if (!in.read(reinterpret_cast<char*>(bytes), sizeof(bytes))) {
        return false;
    }
    value = 0ULL;
    for (unsigned i = 0U; i < 8U; ++i) {
        value |= static_cast<std::uint64_t>(bytes[i]) << (8U * i);
    }
    return true;
}

void write_double(std::ostream& out, double value) {
    std::uint64_t bits = 0ULL;
    static_assert(sizeof(bits) == sizeof(value), "Unexpected double size");
    std::memcpy(&bits, &value, sizeof(bits));
    write_u64(out, bits);
}

bool read_double(std::istream& in, double& value) {
    std::uint64_t bits = 0ULL;
    if (!read_u64(in, bits)) {
        return false;
    }
    std::memcpy(&value, &bits, sizeof(value));
    return true;
}

std::filesystem::path root_directory() {
    return std::filesystem::path(".cguard-cache") / "CGuard_OPRF";
}

struct CasePaths {
    std::filesystem::path directory;
    std::filesystem::path dataset;
};

CasePaths make_case_paths(std::uint64_t N, std::size_t hash_count) {
    std::ostringstream n_name;
    n_name << "N_" << N;
    std::ostringstream t_name;
    t_name << "T_" << hash_count;
    CasePaths paths;
    paths.directory = root_directory() / n_name.str() / t_name.str();
    paths.dataset = paths.directory / "CGuard_OPRF_dataset_u256_float64_cguard_v6.bin";
    return paths;
}

PointBytes public_key_from_scalar(const Bytes32& scalar_bytes) {
    ECGroupPtr group = make_group();
    BNCTXPtr context = make_bn_ctx();
    BNPtr scalar = scalar_from_bytes(
        scalar_bytes, group.get(), context.get());
    ECPointPtr point = make_point(group.get());
    require_openssl(EC_POINT_mul(
                        group.get(), point.get(), scalar.get(),
                        nullptr, nullptr, context.get()),
                    "EC_POINT_mul(OPRF public key) failed");
    return serialize_point(group.get(), point.get(), context.get());
}

std::array<unsigned char, kMaximumFingerprintBytes>
fingerprint_oprf(const Bytes32& oprf, std::size_t hash_count) {
    if (hash_count != 8U && hash_count != 16U) {
        throw std::invalid_argument("hash_count must be 8 or 16");
    }
    static constexpr unsigned char domain[] = {
        'C','G','u','a','r','d','_','O','P','R','F','_',
        'H','2','5','6','_','V','3'
    };
    std::array<unsigned char, kMaximumFingerprintBytes> output{};
    std::array<unsigned char, sizeof(domain) + 4U + kOprfOutputBytes>
        material{};
    std::memcpy(material.data(), domain, sizeof(domain));
    std::memcpy(material.data() + sizeof(domain) + 4U,
                oprf.data(), oprf.size());
    for (std::size_t coordinate = 0U;
         coordinate < hash_count; ++coordinate) {
        const std::size_t offset = sizeof(domain);
        material[offset + 0U] = static_cast<unsigned char>(
            (coordinate >> 24U) & 0xFFU);
        material[offset + 1U] = static_cast<unsigned char>(
            (coordinate >> 16U) & 0xFFU);
        material[offset + 2U] = static_cast<unsigned char>(
            (coordinate >> 8U) & 0xFFU);
        material[offset + 3U] = static_cast<unsigned char>(
            coordinate & 0xFFU);
        const Bytes32 digest = sha256(material.data(), material.size());
        output[coordinate] = digest[0U];
    }
    return output;
}

std::uint64_t fingerprint_sort_hash(
    const std::array<unsigned char, kMaximumFingerprintBytes>& fingerprint,
    std::size_t hash_count) {
    static constexpr unsigned char domain[] = {
        'C','G','u','a','r','d','_','O','P','R','F','_',
        'S','O','R','T','6','4','_','V','3'
    };
    std::array<unsigned char,
        sizeof(domain) + kMaximumFingerprintBytes> material{};
    std::memcpy(material.data(), domain, sizeof(domain));
    std::memcpy(material.data() + sizeof(domain),
                fingerprint.data(), hash_count);
    const Bytes32 digest = sha256(
        material.data(), sizeof(domain) + hash_count);
    std::uint64_t result = 0ULL;
    for (std::size_t i = 0U; i < sizeof(result); ++i) {
        result = (result << 8U) | digest[i];
    }
    return result;
}

bool fingerprint_equal(
    const std::array<unsigned char, kMaximumFingerprintBytes>& lhs,
    const std::array<unsigned char, kMaximumFingerprintBytes>& rhs,
    std::size_t hash_count) noexcept {
    return std::memcmp(lhs.data(), rhs.data(), hash_count) == 0;
}

bool fingerprint_less(
    const std::array<unsigned char, kMaximumFingerprintBytes>& lhs,
    const std::array<unsigned char, kMaximumFingerprintBytes>& rhs,
    std::size_t hash_count) noexcept {
    return std::lexicographical_compare(
        lhs.begin(), lhs.begin() + static_cast<std::ptrdiff_t>(hash_count),
        rhs.begin(), rhs.begin() + static_cast<std::ptrdiff_t>(hash_count));
}

void evaluate_database_oprf(
    const std::vector<Credential256>& credentials,
    const Bytes32& server_scalar,
    std::vector<Bytes32>& outputs) {
    outputs.resize(credentials.size());
    const std::size_t thread_count =
        choose_thread_count(credentials.size());
    std::atomic<bool> failed(false);
    std::exception_ptr first_error;
    std::mutex error_mutex;

    auto worker = [&](std::size_t begin, std::size_t end) {
        try {
            ECGroupPtr group = make_group();
            BNCTXPtr context = make_bn_ctx();
            BNPtr key = scalar_from_bytes(
                server_scalar, group.get(), context.get());
            BNPtr field_prime = get_field_prime(
                group.get(), context.get());
            for (std::size_t i = begin;
                 i < end && !failed.load(std::memory_order_relaxed);
                 ++i) {
                ECPointPtr point = hash_to_curve(
                    group.get(), context.get(), field_prime.get(),
                    credentials[i].data(), credentials[i].size());
                ECPointPtr evaluated = make_point(group.get());
                require_openssl(EC_POINT_mul(
                                    group.get(), evaluated.get(), nullptr,
                                    point.get(), key.get(), context.get()),
                                "EC_POINT_mul(database OPRF) failed");
                outputs[i] = finalize_oprf_output(
                    group.get(), evaluated.get(), context.get());
            }
        } catch (...) {
            failed.store(true, std::memory_order_relaxed);
            std::lock_guard<std::mutex> lock(error_mutex);
            if (!first_error) {
                first_error = std::current_exception();
            }
        }
    };

    std::vector<std::thread> threads;
    threads.reserve(thread_count);
    const std::size_t base = credentials.size() / thread_count;
    const std::size_t remainder = credentials.size() % thread_count;
    std::size_t cursor = 0U;
    for (std::size_t thread = 0U; thread < thread_count; ++thread) {
        const std::size_t count =
            base + (thread < remainder ? 1U : 0U);
        threads.emplace_back(worker, cursor, cursor + count);
        cursor += count;
    }
    for (std::thread& thread : threads) {
        thread.join();
    }
    if (first_error) {
        std::rethrow_exception(first_error);
    }
}

std::vector<std::uint64_t> build_flags(
    const std::vector<DatabaseRecord>& records,
    const zippir::ZipPIRParameters& parameters) {
    if (parameters.elements_per_row == 0ULL
        || parameters.row_count == 0ULL) {
        throw std::runtime_error("Invalid ZipPIR layout");
    }
    const std::uint64_t expected_rows =
        (static_cast<std::uint64_t>(records.size())
         + parameters.elements_per_row - 1ULL)
        / parameters.elements_per_row;
    if (expected_rows != parameters.row_count) {
        throw std::runtime_error(
            "CGuard OPRF records do not match the ZipPIR row layout");
    }
    std::vector<std::uint64_t> flags(
        static_cast<std::size_t>(parameters.row_count),
        std::numeric_limits<std::uint64_t>::max());
    for (std::uint64_t row = 0ULL;
         row + 1ULL < parameters.row_count; ++row) {
        const std::uint64_t end = std::min<std::uint64_t>(
            (row + 1ULL) * parameters.elements_per_row,
            static_cast<std::uint64_t>(records.size()));
        flags[static_cast<std::size_t>(row)] =
            records[static_cast<std::size_t>(end - 1ULL)].sort_hash;
    }
    // The final sentinel covers absent queries larger than the last key.
    flags.back() = std::numeric_limits<std::uint64_t>::max();
    return flags;
}

void save_dataset(const CasePaths& paths,
                  std::uint64_t N,
                  std::size_t hash_count,
                  const OfflineDataset& dataset) {
    std::error_code error;
    std::filesystem::create_directories(paths.directory, error);
    if (error) {
        throw std::runtime_error(
            "Unable to create CGuard_OPRF cache directory");
    }
    const std::filesystem::path temporary =
        paths.dataset.string() + ".tmp";
    std::ofstream out(temporary, std::ios::binary | std::ios::trunc);
    if (!out) {
        throw std::runtime_error("Unable to create CGuard_OPRF dataset cache");
    }
    std::vector<char> io_buffer(1U << 20U);
    out.rdbuf()->pubsetbuf(io_buffer.data(),
                           static_cast<std::streamsize>(io_buffer.size()));
    static constexpr char magic[16] = {
        'C','G','O','P','R','F','U','2','5','6','F','6','4','0','0','6'
    };
    out.write(magic, sizeof(magic));
    write_u64(out, N);
    write_u64(out, static_cast<std::uint64_t>(hash_count));
    write_double(out, dataset.random_generation_ms);
    write_double(out, dataset.key_generation_ms);
    write_double(out, dataset.database_oprf_ms);
    write_double(out, dataset.fingerprint_sort_ms);
    out.write(reinterpret_cast<const char*>(dataset.server_scalar.data()),
              dataset.server_scalar.size());
    out.write(reinterpret_cast<const char*>(dataset.server_public_key.data()),
              dataset.server_public_key.size());
    write_u64(out, static_cast<std::uint64_t>(dataset.records.size()));
    for (const DatabaseRecord& record : dataset.records) {
        write_u64(out, record.sort_hash);
        out.write(reinterpret_cast<const char*>(record.credential.data()),
                  record.credential.size());
        out.write(reinterpret_cast<const char*>(record.fingerprint.data()),
                  static_cast<std::streamsize>(hash_count));
    }
    write_u64(out, static_cast<std::uint64_t>(dataset.flags.size()));
    for (std::uint64_t flag : dataset.flags) {
        write_u64(out, flag);
    }
    out.flush();
    if (!out) {
        throw std::runtime_error("Writing CGuard_OPRF dataset cache failed");
    }
    out.close();
    std::filesystem::remove(paths.dataset, error);
    error.clear();
    std::filesystem::rename(temporary, paths.dataset, error);
    if (error) {
        throw std::runtime_error(
            "Unable to finalize CGuard_OPRF dataset cache");
    }
}

OfflineDataset load_dataset(const CasePaths& paths,
                            std::uint64_t N,
                            std::size_t hash_count) {
    std::ifstream in(paths.dataset, std::ios::binary);
    if (!in) {
        throw std::runtime_error("Unable to open CGuard_OPRF dataset cache");
    }
    char magic[16]{};
    static constexpr char expected_magic[16] = {
        'C','G','O','P','R','F','U','2','5','6','F','6','4','0','0','6'
    };
    std::uint64_t stored_N = 0ULL;
    std::uint64_t stored_t = 0ULL;
    OfflineDataset dataset;
    if (!in.read(magic, sizeof(magic))
        || std::memcmp(magic, expected_magic, sizeof(magic)) != 0
        || !read_u64(in, stored_N)
        || !read_u64(in, stored_t)
        || stored_N != N
        || stored_t != hash_count
        || !read_double(in, dataset.random_generation_ms)
        || !read_double(in, dataset.key_generation_ms)
        || !read_double(in, dataset.database_oprf_ms)
        || !read_double(in, dataset.fingerprint_sort_ms)
        || !in.read(reinterpret_cast<char*>(dataset.server_scalar.data()),
                    dataset.server_scalar.size())
        || !in.read(reinterpret_cast<char*>(dataset.server_public_key.data()),
                    dataset.server_public_key.size())) {
        throw std::runtime_error("Invalid CGuard_OPRF dataset header");
    }
    std::uint64_t record_count = 0ULL;
    if (!read_u64(in, record_count) || record_count != N) {
        throw std::runtime_error("Invalid CGuard_OPRF record count");
    }
    dataset.records.resize(static_cast<std::size_t>(record_count));
    for (DatabaseRecord& record : dataset.records) {
        if (!read_u64(in, record.sort_hash)
            || !in.read(reinterpret_cast<char*>(record.credential.data()),
                        record.credential.size())
            || !in.read(reinterpret_cast<char*>(record.fingerprint.data()),
                        static_cast<std::streamsize>(hash_count))) {
            throw std::runtime_error("Truncated CGuard_OPRF dataset");
        }
    }
    std::uint64_t flag_count = 0ULL;
    if (!read_u64(in, flag_count)) {
        throw std::runtime_error("Missing CGuard_OPRF flags");
    }
    dataset.flags.resize(static_cast<std::size_t>(flag_count));
    for (std::uint64_t& flag : dataset.flags) {
        if (!read_u64(in, flag)) {
            throw std::runtime_error("Truncated CGuard_OPRF flags");
        }
    }
    dataset.pir_database.resize(
        static_cast<std::size_t>(N) * hash_count);
    for (std::size_t i = 0U; i < dataset.records.size(); ++i) {
        std::memcpy(
            dataset.pir_database.data() + i * hash_count,
            dataset.records[i].fingerprint.data(), hash_count);
    }
    return dataset;
}

OfflineDataset create_dataset(std::uint64_t N,
                              std::size_t hash_count,
                              const zippir::ZipPIRParameters& parameters) {
    OfflineDataset dataset;
    std::vector<Credential256> credentials(static_cast<std::size_t>(N));
    const auto random_begin = Clock::now();
    random_bytes(
        reinterpret_cast<unsigned char*>(credentials.data()),
        credentials.size() * sizeof(Credential256));
    dataset.random_generation_ms = elapsed_ms(random_begin);

    const auto key_begin = Clock::now();
    dataset.server_scalar = generate_server_scalar();
    dataset.server_public_key =
        public_key_from_scalar(dataset.server_scalar);
    dataset.key_generation_ms = elapsed_ms(key_begin);

    std::vector<Bytes32> outputs;
    const auto oprf_begin = Clock::now();
    evaluate_database_oprf(
        credentials, dataset.server_scalar, outputs);
    dataset.database_oprf_ms = elapsed_ms(oprf_begin);

    const auto hash_begin = Clock::now();
    dataset.records.resize(static_cast<std::size_t>(N));
    for (std::size_t i = 0U; i < dataset.records.size(); ++i) {
        DatabaseRecord& record = dataset.records[i];
        record.credential = credentials[i];
        record.fingerprint = fingerprint_oprf(outputs[i], hash_count);
        record.sort_hash =
            fingerprint_sort_hash(record.fingerprint, hash_count);
    }
    credentials.clear();
    credentials.shrink_to_fit();
    outputs.clear();
    outputs.shrink_to_fit();

    std::sort(dataset.records.begin(), dataset.records.end(),
        [hash_count](const DatabaseRecord& lhs,
                     const DatabaseRecord& rhs) {
            if (lhs.sort_hash != rhs.sort_hash) {
                return lhs.sort_hash < rhs.sort_hash;
            }
            if (!fingerprint_equal(
                    lhs.fingerprint, rhs.fingerprint, hash_count)) {
                return fingerprint_less(
                    lhs.fingerprint, rhs.fingerprint, hash_count);
            }
            return lhs.credential < rhs.credential;
        });
    for (std::size_t i = 1U; i < dataset.records.size(); ++i) {
        if (dataset.records[i - 1U].sort_hash
            == dataset.records[i].sort_hash) {
            throw std::runtime_error(
                "A 64-bit sorting-hash collision occurred; rerun this case");
        }
    }
    dataset.flags = build_flags(dataset.records, parameters);
    dataset.pir_database.resize(
        static_cast<std::size_t>(N) * hash_count);
    for (std::size_t i = 0U; i < dataset.records.size(); ++i) {
        std::memcpy(
            dataset.pir_database.data() + i * hash_count,
            dataset.records[i].fingerprint.data(), hash_count);
    }
    dataset.fingerprint_sort_ms = elapsed_ms(hash_begin);
    return dataset;
}

OfflineDataset ensure_dataset(
    const CasePaths& paths,
    std::uint64_t N,
    std::size_t hash_count,
    const zippir::ZipPIRParameters& parameters) {
    if (std::filesystem::exists(paths.dataset)) {
        std::cout << "Complete CGuard_OPRF dataset cache found; loading it.\n";
        OfflineDataset dataset = load_dataset(paths, N, hash_count);
        if (dataset.flags.size() != parameters.row_count) {
            throw std::runtime_error(
                "Cached CGuard_OPRF flags do not match the ZipPIR layout");
        }
        return dataset;
    }
    std::cout << "No CGuard_OPRF dataset cache; running first-use "
                 "OPRF evaluation, t-hashing, sorting, and flag generation.\n";
    OfflineDataset dataset =
        create_dataset(N, hash_count, parameters);
    save_dataset(paths, N, hash_count, dataset);
    return dataset;
}

std::uint64_t locate_row(const std::vector<std::uint64_t>& flags,
                         std::uint64_t hash) {
    const auto iterator = std::lower_bound(
        flags.begin(), flags.end(), hash);
    if (iterator == flags.end()) {
        throw std::runtime_error("CGuard_OPRF flags did not locate a row");
    }
    return static_cast<std::uint64_t>(
        std::distance(flags.begin(), iterator));
}

bool row_contains_fingerprint(
    const std::vector<DatabaseRecord>& records,
    const zippir::ZipPIRParameters& parameters,
    std::uint64_t row,
    const std::array<unsigned char, kMaximumFingerprintBytes>& fingerprint,
    std::size_t hash_count) {
    const std::uint64_t begin = row * parameters.elements_per_row;
    const std::uint64_t end = std::min<std::uint64_t>(
        begin + parameters.elements_per_row,
        static_cast<std::uint64_t>(records.size()));
    for (std::uint64_t index = begin; index < end; ++index) {
        if (fingerprint_equal(
                records[static_cast<std::size_t>(index)].fingerprint,
                fingerprint, hash_count)) {
            return true;
        }
    }
    return false;
}

bool fingerprint_exists(
    const std::vector<DatabaseRecord>& records,
    const std::array<unsigned char, kMaximumFingerprintBytes>& fingerprint,
    std::size_t hash_count) {
    const std::uint64_t hash =
        fingerprint_sort_hash(fingerprint, hash_count);
    const auto iterator = std::lower_bound(
        records.begin(), records.end(), hash,
        [](const DatabaseRecord& record, std::uint64_t value) {
            return record.sort_hash < value;
        });
    return iterator != records.end()
        && iterator->sort_hash == hash
        && fingerprint_equal(iterator->fingerprint, fingerprint, hash_count);
}

QueryExecution execute_query(
    std::uint64_t N,
    std::size_t hash_count,
    const Credential256& credential,
    bool expected_leaked,
    const OfflineDataset& dataset,
    const zippir::ZipPIRParameters& parameters) {
    QueryExecution execution;
    const OprfOnlineResult oprf =
        run_online_oprf(credential, dataset.server_scalar);
    execution.oprf_client_request_ms = oprf.client_request_ms;
    execution.oprf_server_evaluation_ms = oprf.server_evaluation_ms;
    execution.oprf_client_finalize_ms = oprf.client_finalize_ms;
    execution.oprf_ms = oprf.client_request_ms
        + oprf.server_evaluation_ms + oprf.client_finalize_ms;

    const Bytes32 direct = direct_oprf_evaluate(
        credential, dataset.server_scalar);
    const bool oprf_correct = direct == oprf.output;

    const auto query_begin = Clock::now();
    const auto fingerprint =
        fingerprint_oprf(oprf.output, hash_count);
    const std::uint64_t sort_hash =
        fingerprint_sort_hash(fingerprint, hash_count);
    const std::uint64_t selected_row =
        locate_row(dataset.flags, sort_hash);
    const double locate_ms = elapsed_ms(query_begin);

    std::vector<double> pir_comm;
    std::vector<double> pir_time;
    bool recovered_reports_leaked = false;
    const bool pir_correct = simulate_value_only_ZipPIR(
        N, hash_count, dataset.pir_database, selected_row,
        fingerprint.data(), pir_comm, pir_time,
        recovered_reports_leaked);
    if (pir_comm.size() != sortpir_zippir::COMM_COUNT
        || pir_time.size() != sortpir_zippir::TIME_COUNT) {
        throw std::runtime_error(
            "SortPIR-ZipPIR returned malformed metric vectors");
    }

    execution.reported_leaked = recovered_reports_leaked;

    execution.query_ms = locate_ms
        + pir_time[sortpir_zippir::TIME_ONLINE_CLIENT_QUERY];
    execution.answer_ms =
        pir_time[sortpir_zippir::TIME_ONLINE_SERVER_ANSWER];
    execution.recover_ms =
        pir_time[sortpir_zippir::TIME_ONLINE_CLIENT_RECOVER];
    execution.client_to_server_bytes =
        static_cast<std::uint64_t>(kEcPointBytes)
        + static_cast<std::uint64_t>(std::llround(
            pir_comm[sortpir_zippir::COMM_ONLINE_QUERY_CLIENT_TO_SERVER]
            * 1024.0));
    execution.server_to_client_bytes =
        static_cast<std::uint64_t>(kEcPointBytes)
        + static_cast<std::uint64_t>(std::llround(
            pir_comm[sortpir_zippir::COMM_ONLINE_ANSWER_SERVER_TO_CLIENT]
            * 1024.0));
    execution.offline_server_ms =
        pir_time[sortpir_zippir::TIME_OFFLINE_SERVER];
    execution.offline_client_ms =
        pir_time[sortpir_zippir::TIME_OFFLINE_CLIENT];
    execution.offline_server_to_client_kib =
        pir_comm[sortpir_zippir::COMM_OFFLINE_SERVER_TO_CLIENT];
    execution.correct = oprf_correct && pir_correct
        && execution.reported_leaked == expected_leaked;
    return execution;
}

Credential256 choose_absent_credential(
    const OfflineDataset& dataset,
    std::size_t hash_count) {
    for (std::uint32_t attempt = 1U; attempt <= 10000U; ++attempt) {
        Credential256 credential{};
        random_bytes(credential.data(), credential.size());
        const Bytes32 output =
            direct_oprf_evaluate(credential, dataset.server_scalar);
        const auto fingerprint =
            fingerprint_oprf(output, hash_count);
        if (!fingerprint_exists(
                dataset.records, fingerprint, hash_count)) {
            std::cout << "Absent credential selected after "
                      << attempt << " attempt(s).\n";
            return credential;
        }
    }
    throw std::runtime_error(
        "Unable to select a database-absent CGuard_OPRF credential");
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

bool simulate_CGuard_OPRF(std::uint64_t N,
                          std::size_t hash_count,
                          CGuardOPRFMetrics& metrics) {
    metrics = CGuardOPRFMetrics{};
    if (N == 0ULL) {
        throw std::invalid_argument("N must be positive");
    }
    if (hash_count != 8U && hash_count != 16U) {
        throw std::invalid_argument("t must be 8 or 16");
    }

    const std::size_t record_bytes = hash_count;
    const zippir::ZipPIRParameters parameters =
        zippir::ZipPIRParameters::create(
            N, record_bytes, zippir::kPaillierBits);
    const CasePaths paths = make_case_paths(N, hash_count);

    std::cout
        << "\n============================================================\n"
        << "Starting CGuard_OPRF (CGuard-only, fresh u||p dataset)\n"
        << "N=" << N << ", credential u||p=256 bits, OPRF=256 bits, t=" << hash_count << "\n"
        << "Each OPRF is represented by " << hash_count
        << " independent hashes modulo 256.\n"
        << "The PIR database stores only these t bytes; the 8-byte "
           "sorting hash is external and appears only in the flag hint.\n"
        << "Storage directory: " << paths.directory.string() << "\n"
        << "ZipPIR Hint transfer and client Hint decryption are offline.\n"
        << "Offline H=A*DB is computed by blocked NumPy float64 GEMM.\n";

    OfflineDataset dataset =
        ensure_dataset(paths, N, hash_count, parameters);

    const DatabaseRecord& leaked_record =
        dataset.records[dataset.records.size() / 2U];

    std::cout << "\n[Correctness 1/2 + measured performance] LEAKED\n";
    const QueryExecution leaked = execute_query(
        N, hash_count, leaked_record.credential, true,
        dataset, parameters);

    std::cout << "\n[Correctness 2/2, excluded from performance] NOT LEAKED\n";
    const Credential256 absent_credential =
        choose_absent_credential(dataset, hash_count);
    const QueryExecution absent = execute_query(
        N, hash_count, absent_credential, false,
        dataset, parameters);

    metrics.database_size = N;
    metrics.hash_count = hash_count;
    metrics.random_dataset_generation_ms =
        dataset.random_generation_ms;
    metrics.oprf_key_generation_ms =
        dataset.key_generation_ms;
    metrics.database_oprf_evaluation_ms =
        dataset.database_oprf_ms;
    metrics.fingerprint_hash_and_sort_ms =
        dataset.fingerprint_sort_ms;
    metrics.sortpir_server_preprocessing_ms =
        leaked.offline_server_ms;
    metrics.sortpir_client_preprocessing_ms =
        leaked.offline_client_ms;

    metrics.offline_server_ms =
        dataset.key_generation_ms
        + dataset.database_oprf_ms
        + dataset.fingerprint_sort_ms
        + leaked.offline_server_ms;
    metrics.offline_client_ms =
        leaked.offline_client_ms;
    metrics.offline_server_to_client_kib =
        leaked.offline_server_to_client_kib
        + bytes_to_kib(
            static_cast<std::uint64_t>(dataset.flags.size())
                * sizeof(std::uint64_t))
        + bytes_to_kib(kEcPointBytes);

    metrics.online_rounds = 2U;
    metrics.online_client_query_ms = leaked.query_ms;
    metrics.online_server_answer_ms = leaked.answer_ms;
    metrics.online_client_recover_ms = leaked.recover_ms;
    metrics.oprf_total_ms = leaked.oprf_ms;
    metrics.oprf_client_request_ms =
        leaked.oprf_client_request_ms;
    metrics.oprf_server_evaluation_ms =
        leaked.oprf_server_evaluation_ms;
    metrics.oprf_client_finalize_ms =
        leaked.oprf_client_finalize_ms;
    metrics.online_total_ms = leaked.oprf_ms
        + leaked.query_ms + leaked.answer_ms + leaked.recover_ms;
    metrics.online_client_to_server_kib =
        bytes_to_kib(leaked.client_to_server_bytes);
    metrics.online_server_to_client_kib =
        bytes_to_kib(leaked.server_to_client_bytes);
    metrics.online_total_communication_kib =
        metrics.online_client_to_server_kib
        + metrics.online_server_to_client_kib;
    metrics.oprf_total_communication_kib =
        bytes_to_kib(2ULL * kEcPointBytes);

    metrics.row_count = parameters.row_count;
    metrics.elements_per_row = parameters.elements_per_row;
    metrics.leaked_query_correct = leaked.correct;
    metrics.absent_query_correct = absent.correct;
    metrics.correctness = leaked.correct
        && absent.correct;

    std::cout << std::fixed << std::setprecision(6)
        << "\nRecorded metrics (LEAKED query only):\n"
        << "  offline server time       = "
        << metrics.offline_server_ms << " ms\n"
        << "  offline client time       = "
        << metrics.offline_client_ms << " ms\n"
        << "  offline server->client    = "
        << metrics.offline_server_to_client_kib << " KiB\n"
        << "  online rounds             = "
        << metrics.online_rounds << "\n"
        << "  online client->server     = "
        << metrics.online_client_to_server_kib << " KiB\n"
        << "  online server->client     = "
        << metrics.online_server_to_client_kib << " KiB\n"
        << "  online total communication= "
        << metrics.online_total_communication_kib << " KiB\n"
        << "  client query time         = "
        << metrics.online_client_query_ms << " ms\n"
        << "  server answer time        = "
        << metrics.online_server_answer_ms << " ms\n"
        << "  client recover time       = "
        << metrics.online_client_recover_ms << " ms\n"
        << "  total online time         = "
        << metrics.online_total_ms << " ms\n"
        << "  OPRF total time           = "
        << metrics.oprf_total_ms << " ms\n"
        << "  OPRF total communication  = "
        << metrics.oprf_total_communication_kib << " KiB\n"
        << "\nCorrectness:\n"
        << "  leaked query              = "
        << (metrics.leaked_query_correct ? "PASS" : "FAIL") << "\n"
        << "  absent query              = "
        << (metrics.absent_query_correct ? "PASS" : "FAIL") << "\n"
        << "  overall                   = "
        << (metrics.correctness ? "PASS" : "FAIL") << "\n"
        << "  random data generation    = "
        << metrics.random_dataset_generation_ms
        << " ms (excluded)\n"
        << "============================================================\n";
    return metrics.correctness;
}

bool simulate_CGuard_OPRF(std::uint64_t N,
                          std::size_t hash_count,
                          std::vector<double>& comm,
                          std::vector<double>& time) {
    CGuardOPRFMetrics metrics;
    const bool correct =
        simulate_CGuard_OPRF(N, hash_count, metrics);
    comm.assign(COMM_COUNT, 0.0);
    comm[COMM_OFFLINE_SERVER_TO_CLIENT] =
        round_six(metrics.offline_server_to_client_kib);
    comm[COMM_ONLINE_CLIENT_TO_SERVER] =
        round_six(metrics.online_client_to_server_kib);
    comm[COMM_ONLINE_SERVER_TO_CLIENT] =
        round_six(metrics.online_server_to_client_kib);
    comm[COMM_ONLINE_TOTAL] =
        round_six(metrics.online_total_communication_kib);
    comm[COMM_OPRF_TOTAL] =
        round_six(metrics.oprf_total_communication_kib);

    time.assign(TIME_COUNT, 0.0);
    time[TIME_OFFLINE_SERVER] =
        round_six(metrics.offline_server_ms);
    time[TIME_OFFLINE_CLIENT] =
        round_six(metrics.offline_client_ms);
    time[TIME_ONLINE_CLIENT_QUERY] =
        round_six(metrics.online_client_query_ms);
    time[TIME_ONLINE_SERVER_ANSWER] =
        round_six(metrics.online_server_answer_ms);
    time[TIME_ONLINE_CLIENT_RECOVER] =
        round_six(metrics.online_client_recover_ms);
    time[TIME_ONLINE_TOTAL] =
        round_six(metrics.online_total_ms);
    time[TIME_OPRF_TOTAL] =
        round_six(metrics.oprf_total_ms);
    return correct;
}

} // namespace cguard_oprf
