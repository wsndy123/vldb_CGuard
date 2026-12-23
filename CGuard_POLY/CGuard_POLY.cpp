#include "CGuard_POLY.h"

#include <cmath>
#include <stdexcept>

namespace cguard_poly {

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

bool simulate_CGuard_POLY(std::uint64_t N,
                          std::size_t extension_degree,
                          CGuardPOLYMetrics& metrics) {
    if (extension_degree == 8U) {
        return cguard_poly_t8::simulate(N, metrics);
    }
    if (extension_degree == 16U) {
        return cguard_poly_t16::simulate(N, metrics);
    }
    throw std::invalid_argument("extension_degree must be 8 or 16");
}

bool simulate_CGuard_POLY(std::uint64_t N,
                          std::size_t extension_degree,
                          std::vector<double>& comm,
                          std::vector<double>& time) {
    CGuardPOLYMetrics metrics;
    const bool correct =
        simulate_CGuard_POLY(N, extension_degree, metrics);
    auto round6 = [](double value) {
        return std::round(value * 1000000.0) / 1000000.0;
    };
    comm.assign(COMM_COUNT, 0.0);
    comm[COMM_OFFLINE_SERVER_TO_CLIENT] =
        round6(metrics.offline_server_to_client_kib);
    comm[COMM_ONLINE_CLIENT_TO_SERVER] =
        round6(metrics.online_client_to_server_kib);
    comm[COMM_ONLINE_SERVER_TO_CLIENT] =
        round6(metrics.online_server_to_client_kib);
    comm[COMM_ONLINE_TOTAL] =
        round6(metrics.online_total_communication_kib);
    comm[COMM_OPRF_TOTAL] =
        round6(metrics.oprf_total_communication_kib);

    time.assign(TIME_COUNT, 0.0);
    time[TIME_OFFLINE_SERVER] = round6(metrics.offline_server_ms);
    time[TIME_OFFLINE_CLIENT] = round6(metrics.offline_client_ms);
    time[TIME_ONLINE_CLIENT_QUERY] =
        round6(metrics.online_client_query_ms);
    time[TIME_ONLINE_SERVER_ANSWER] =
        round6(metrics.online_server_answer_ms);
    time[TIME_ONLINE_CLIENT_RECOVER] =
        round6(metrics.online_client_recover_ms);
    time[TIME_ONLINE_TOTAL] = round6(metrics.online_total_ms);
    time[TIME_OPRF_TOTAL] = round6(metrics.oprf_total_ms);
    return correct;
}

} // namespace cguard_poly
