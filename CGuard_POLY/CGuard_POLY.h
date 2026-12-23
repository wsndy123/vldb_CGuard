#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

namespace cguard_poly {

constexpr std::uint32_t kBaseFieldPrime = 257U;
constexpr std::size_t kCredentialBytes = 32U;
constexpr std::uint32_t kDatabaseWorkerThreads = 20U;
constexpr std::size_t kOprfBits = 256U;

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

struct CGuardPOLYMetrics {
    std::uint64_t database_size = 0;
    std::size_t extension_degree = 0;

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
    double extension_hash_ms = 0.0;
    double polynomial_construction_ms = 0.0;
    double coefficient_matrix_ms = 0.0;
    double zippir_client_setup_ms = 0.0;
    double zippir_global_hint_ms = 0.0;
    double zippir_compressed_hint_ms = 0.0;
    double compressed_hint_offline_decryption_ms = 0.0;

    std::uint64_t polynomial_degree = 0;
    std::uint64_t polynomial_rows = 0;
    std::uint64_t query_coordinates = 0;
    std::uint64_t response_coordinates = 0;
    std::uint64_t expected_polynomial_row = 0;
    std::uint64_t zero_polynomial_rows = 0;
    long double global_false_positive_bound = 0.0L;

    bool leaked_query_correct = false;
    bool absent_query_correct = false;
    bool correctness = false;
};

const char* communication_label(std::size_t index) noexcept;
const char* timing_label(std::size_t index) noexcept;

// OPRF output length is fixed to 256 bits. extension_degree must be 8 or 16.
bool simulate_CGuard_POLY(std::uint64_t N,
                          std::size_t extension_degree,
                          CGuardPOLYMetrics& metrics);

bool simulate_CGuard_POLY(std::uint64_t N,
                          std::size_t extension_degree,
                          std::vector<double>& comm,
                          std::vector<double>& time);

} // namespace cguard_poly

namespace cguard_poly_t8 {
bool simulate(std::uint64_t N, cguard_poly::CGuardPOLYMetrics& metrics);
}
namespace cguard_poly_t16 {
bool simulate(std::uint64_t N, cguard_poly::CGuardPOLYMetrics& metrics);
}

int CGuard_POLYmain();
