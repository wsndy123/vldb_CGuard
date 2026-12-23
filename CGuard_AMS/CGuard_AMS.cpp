#include "CGuard_AMS.h"

#include <stdexcept>

namespace cguard_ams {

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

bool simulate_CGuard_AMS(std::uint64_t N,
                         std::size_t extension_degree,
                         CGuardAMSMetrics& metrics) {
    switch (extension_degree) {
    case 8U:
        return cguard_ams_t8::simulate(N, metrics);
    case 16U:
        return cguard_ams_t16::simulate(N, metrics);
    default:
        throw std::invalid_argument("CGuard_AMS extension degree must be 8 or 16");
    }
}

bool simulate_CGuard_AMS(std::uint64_t N,
                         std::size_t extension_degree,
                         std::vector<double>& comm,
                         std::vector<double>& time) {
    CGuardAMSMetrics metrics;
    const bool correct = simulate_CGuard_AMS(N, extension_degree, metrics);
    comm.assign(COMM_COUNT, 0.0);
    comm[COMM_OFFLINE_SERVER_TO_CLIENT] = metrics.offline_server_to_client_kib;
    comm[COMM_ONLINE_CLIENT_TO_SERVER] = metrics.online_client_to_server_kib;
    comm[COMM_ONLINE_SERVER_TO_CLIENT] = metrics.online_server_to_client_kib;
    comm[COMM_ONLINE_TOTAL] = metrics.online_total_communication_kib;
    comm[COMM_OPRF_TOTAL] = metrics.oprf_total_communication_kib;
    time.assign(TIME_COUNT, 0.0);
    time[TIME_OFFLINE_SERVER] = metrics.offline_server_ms;
    time[TIME_OFFLINE_CLIENT] = metrics.offline_client_ms;
    time[TIME_ONLINE_CLIENT_QUERY] = metrics.online_client_query_ms;
    time[TIME_ONLINE_SERVER_ANSWER] = metrics.online_server_answer_ms;
    time[TIME_ONLINE_CLIENT_RECOVER] = metrics.online_client_recover_ms;
    time[TIME_ONLINE_TOTAL] = metrics.online_total_ms;
    time[TIME_OPRF_TOTAL] = metrics.oprf_total_ms;
    return correct;
}

} // namespace cguard_ams
