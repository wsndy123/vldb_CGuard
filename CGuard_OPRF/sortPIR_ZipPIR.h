#pragma once

#include <cstddef>
#include <cstdint>
#include <vector>

namespace sortpir_zippir {

constexpr std::uint32_t kPlaintextModulus = 1U << 8;      // p = 2^8
constexpr std::uint64_t kCiphertextModulus = 1ULL << 32;  // q = 2^32
constexpr std::uint32_t kLweDimension = 1400U;

// Communication entries are in KiB (1024 bytes).
enum CommunicationIndex : std::size_t {
    COMM_OFFLINE_SERVER_TO_CLIENT = 0,
    COMM_ONLINE_QUERY_CLIENT_TO_SERVER,
    COMM_ONLINE_ANSWER_SERVER_TO_CLIENT,
    COMM_COUNT
};

// Timing entries are in milliseconds.
enum TimingIndex : std::size_t {
    TIME_OFFLINE_SERVER = 0,
    TIME_OFFLINE_CLIENT,
    TIME_ONLINE_CLIENT_QUERY,
    TIME_ONLINE_SERVER_ANSWER,
    TIME_ONLINE_CLIENT_RECOVER,
    TIME_COUNT
};

} // namespace sortpir_zippir

// The matrix stores the sorted fingerprints. The caller selects a row using
// the separate sorting-tag index and supplies the fingerprint to look for.
bool simulate_value_only_ZipPIR(
    std::uint64_t N,
    std::size_t value_len,
    const std::vector<unsigned char>& sorted_values,
    std::uint64_t selected_row,
    const unsigned char* query_value,
    std::vector<double>& comm,
    std::vector<double>& time,
    bool& reported_leaked);
