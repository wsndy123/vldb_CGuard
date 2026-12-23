#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

namespace cguard_oprf {

constexpr std::size_t kCredentialBytes = 32U; // u||p is exactly 256 bits.
constexpr std::size_t kOprfOutputBytes = 32U;
constexpr std::size_t kSortKeyBytes = 8U;
constexpr std::size_t kEcPointBytes = 33U;
constexpr std::size_t kMaximumFingerprintBytes = 16U;
constexpr std::uint32_t kDatabaseWorkerThreads = 20U;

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

struct CGuardOPRFMetrics {
    std::uint64_t database_size = 0;
    std::size_t hash_count = 0;

    double offline_server_ms = 0.0;
    double offline_client_ms = 0.0;
    double offline_server_to_client_kib = 0.0;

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
    double oprf_client_request_ms = 0.0;
    double oprf_server_evaluation_ms = 0.0;
    double oprf_client_finalize_ms = 0.0;

    double random_dataset_generation_ms = 0.0; // excluded
    double oprf_key_generation_ms = 0.0;
    double database_oprf_evaluation_ms = 0.0;
    double fingerprint_hash_and_sort_ms = 0.0;
    double sortpir_server_preprocessing_ms = 0.0;
    double sortpir_client_preprocessing_ms = 0.0;
    double fingerprint_and_flag_lookup_ms = 0.0;
    double local_fingerprint_compare_ms = 0.0;

    std::uint64_t row_count = 0;
    std::uint64_t elements_per_row = 0;

    bool leaked_query_correct = false;
    bool absent_query_correct = false;
    bool correctness = false;
};

const char* communication_label(std::size_t index) noexcept;
const char* timing_label(std::size_t index) noexcept;

// Each credential u||p is exactly 256 bits. OPRF output length is fixed to
// 256 bits. Each output is represented by
// hash_count independently domain-separated hashes modulo 256. The ZipPIR
// database stores only these hash_count bytes. The 64-bit sorting hash remains
// external and is used only to build the row-boundary flags.
// hash_count must be 8 or 16.
bool simulate_CGuard_OPRF(std::uint64_t N,
                          std::size_t hash_count,
                          CGuardOPRFMetrics& metrics);

bool simulate_CGuard_OPRF(std::uint64_t N,
                          std::size_t hash_count,
                          std::vector<double>& comm,
                          std::vector<double>& time);

} // namespace cguard_oprf

int CGuard_OPRFmain();
