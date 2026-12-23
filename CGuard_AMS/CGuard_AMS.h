#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

namespace cguard_ams {

constexpr std::uint32_t kPlaintextPrime = 257U;
constexpr std::uint64_t kLWEQ = (1ULL << 32U);
constexpr std::uint32_t kAggressiveQ = 256U;
constexpr std::uint32_t kZeroThreshold = 42U;
constexpr std::uint32_t kFirstLWEDimension = 1400U;
constexpr std::uint32_t kSecondLWEActiveDimension = 1400U;
constexpr std::uint32_t kDatabaseWorkerThreads = 20U;
constexpr std::size_t kCredentialBytes = 32U;
constexpr std::size_t kOprfBits = 256U;

constexpr std::size_t kPackingRingDegree = 4096U;
constexpr std::size_t kSecondLWEDimension = kPackingRingDegree;
constexpr std::size_t kPackingSourceModulusBits = 48U;
constexpr std::size_t kPackingResponseModulusBits = 24U;

enum CommunicationIndex : std::size_t {
    COMM_OFFLINE_SERVER_TO_CLIENT = 0,
    COMM_ONLINE_CLIENT_TO_SERVER,
    COMM_ONLINE_SERVER_TO_CLIENT,
    COMM_ONLINE_TOTAL,
    COMM_OPRF_TOTAL,
    COMM_COUNT
};

enum TimingIndex : std::size_t {
    TIME_OFFLINE_SERVER = 0,
    TIME_OFFLINE_CLIENT,
    TIME_ONLINE_CLIENT_QUERY,
    TIME_ONLINE_SERVER_ANSWER,
    TIME_ONLINE_CLIENT_RECOVER,
    TIME_ONLINE_TOTAL,
    TIME_OPRF_TOTAL,
    TIME_COUNT
};

struct CGuardAMSMetrics {
    std::uint64_t database_size = 0;
    std::size_t extension_degree = 0;

    double offline_server_ms = 0.0;
    double offline_client_ms = 0.0;
    double offline_server_to_client_kib = 0.0;
    double offline_client_to_server_packing_key_kib = 0.0;

    std::uint32_t online_rounds = 2U;
    double online_client_to_server_kib = 0.0;
    double online_server_to_client_kib = 0.0;
    double online_total_communication_kib = 0.0;
    double online_client_query_ms = 0.0;
    double online_server_answer_ms = 0.0;
    double online_client_recover_ms = 0.0;
    double online_total_ms = 0.0;

    std::uint32_t oprf_rounds = 1U;
    double oprf_total_ms = 0.0;
    double oprf_total_communication_kib = 0.0;

    double database_oprf_ms = 0.0;
    double sorting_and_flags_ms = 0.0;
    double extension_hash_ms = 0.0;
    double polynomial_construction_ms = 0.0;
    double coefficient_matrix_ms = 0.0;
    double first_hint_ms = 0.0;
    double second_hint_ms = 0.0;
    double seal_packing_preprocess_ms = 0.0;

    std::uint64_t polynomial_degree = 0;
    std::uint64_t polynomial_rows = 0;
    std::uint64_t first_query_coordinates = 0;
    std::uint64_t first_response_coordinates = 0;
    std::uint64_t packed_row_bytes = 0;
    std::uint64_t seal_response_ciphertexts = 0;
    std::uint64_t packing_source_modulus = 0;
    std::uint32_t packing_response_modulus = 0;
    std::uint32_t packing_galois_keys = 0;

    bool leaked_query_correct = false;
    bool absent_query_correct = false;
    bool correctness = false;
    long double threshold_false_positive_probability = 0.0L;
};

const char* communication_label(std::size_t index) noexcept;
const char* timing_label(std::size_t index) noexcept;

bool simulate_CGuard_AMS(std::uint64_t N,
                         std::size_t extension_degree,
                         CGuardAMSMetrics& metrics);

bool simulate_CGuard_AMS(std::uint64_t N,
                         std::size_t extension_degree,
                         std::vector<double>& comm,
                         std::vector<double>& time);

} // namespace cguard_ams

namespace cguard_ams_t8 {
bool simulate(std::uint64_t N, cguard_ams::CGuardAMSMetrics& metrics);
}
namespace cguard_ams_t16 {
bool simulate(std::uint64_t N, cguard_ams::CGuardAMSMetrics& metrics);
}

int CGuard_AMSmain();
