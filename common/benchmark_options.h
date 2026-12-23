#pragma once

#include <cstdint>
#include <string_view>
#include <vector>

namespace cguard {

inline bool quick_requested(int argc, char* argv[]) {
    return argc == 2 && std::string_view(argv[1]) == "--quick";
}

inline std::vector<std::uint64_t> benchmark_sizes(bool quick) {
    if (quick) {
        return {64};
    }
    return {1ULL << 16, 1ULL << 18, 1ULL << 20, 1ULL << 22};
}

} // namespace cguard
