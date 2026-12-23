#include "benchmark_options.h"
#include "paillier_my.h"

#include <algorithm>
#include <atomic>
#include <array>
#include <chrono>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <random>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include <openssl/evp.h>
#include <openssl/sha.h>

namespace {

using Clock = std::chrono::steady_clock;

constexpr std::uint16_t kPrime = 257U;
constexpr std::size_t kOprfBytes = 32U;
constexpr std::size_t kCredentialBytes = 32U;
constexpr std::uint64_t kDatasetHeaderBytes = 64U;
constexpr std::uint64_t kMatrixHeaderBytes = 104U;
constexpr std::uint64_t kLweDimension = 1400U;
constexpr std::uint64_t kPackedSlots = 139U;
constexpr std::uint64_t kPaillierCiphertextBytes = 768U;

struct Layout {
    std::uint64_t degree = 0;
    std::uint64_t polynomial_rows = 0;
    std::uint64_t query_coordinates = 0;
    std::uint64_t response_coordinates = 0;
};

struct Result {
    std::uint64_t N = 0;
    std::size_t t = 0;
    std::size_t updates = 0;
    Layout layout;
    std::size_t affected_rows = 0;
    double hash_ms = 0.0;
    double polynomial_ms = 0.0;
    double matrix_patch_ms = 0.0;
    double total_ms = 0.0;
    double hint_delta_ms = 0.0;
    double hint_compress_ms = 0.0;
    double hint_client_decrypt_ms = 0.0;
    double total_with_hint_ms = 0.0;
    double throughput = 0.0;
    double average_us = 0.0;
    std::uint64_t compact_patch_bytes = 0;
    std::uint64_t expanded_patch_bytes = 0;
    std::uint64_t affected_columns = 0;
    std::uint64_t affected_hint_packs = 0;
    std::uint64_t hint_refresh_bytes_estimate = 0;
    long double hint_multiply_adds_estimate = 0.0L;
    std::uint64_t checksum = 0;
    bool correct = false;
};

double elapsed_ms(const Clock::time_point& begin) {
    return std::chrono::duration<double, std::milli>(Clock::now() - begin).count();
}

std::uint64_t read_u64(std::istream& in) {
    unsigned char bytes[8]{};
    if (!in.read(reinterpret_cast<char*>(bytes), sizeof(bytes))) {
        throw std::runtime_error("unexpected end of file while reading u64");
    }
    std::uint64_t value = 0;
    for (unsigned i = 0; i < 8; ++i) {
        value |= static_cast<std::uint64_t>(bytes[i]) << (8U * i);
    }
    return value;
}

std::filesystem::path data_root() {
    return std::filesystem::path(".cguard-cache") / "CGuard_POLY";
}

std::filesystem::path case_directory(std::uint64_t N, std::size_t t) {
    return data_root() / ("N_" + std::to_string(N)) / ("T_" + std::to_string(t));
}

Layout load_production_layout(std::uint64_t N, std::size_t t) {
    const auto path = case_directory(N, t) / (t == 8U
        ? "extension_polynomial_matrix_f2578_v4.bin"
        : "extension_polynomial_matrix_f25716_v4.bin");
    std::ifstream in(path, std::ios::binary);
    if (!in) throw std::runtime_error("cannot open production coefficient matrix");
    static constexpr char expected_magic[16] = {
        'C','G','P','O','L','Y','C','O','E','F','0','0','0','2','\0','\0'
    };
    char magic[16]{};
    in.read(magic, sizeof(magic));
    const std::uint64_t file_N = read_u64(in);
    const std::uint64_t bits = read_u64(in);
    Layout layout;
    layout.degree = read_u64(in);
    layout.polynomial_rows = read_u64(in);
    layout.query_coordinates = read_u64(in);
    layout.response_coordinates = read_u64(in);
    const std::uint64_t coefficient_count = read_u64(in);
    if (std::memcmp(magic, expected_magic, sizeof(magic)) != 0
        || file_N != N || bits != 256U
        || coefficient_count != layout.query_coordinates * layout.response_coordinates
        || layout.query_coordinates != t * (layout.degree + 1ULL)
        || layout.response_coordinates != t * layout.polynomial_rows) {
        throw std::runtime_error("production coefficient matrix header is inconsistent");
    }
    return layout;
}

std::uint32_t read_u32(std::istream& in) {
    unsigned char bytes[4]{};
    if (!in.read(reinterpret_cast<char*>(bytes), sizeof(bytes))) {
        throw std::runtime_error("unexpected end of file while reading u32");
    }
    std::uint32_t value = 0;
    for (unsigned i = 0; i < 4; ++i) {
        value |= static_cast<std::uint32_t>(bytes[i]) << (8U * i);
    }
    return value;
}

paillier_my::BigNum read_big_num(std::istream& in, std::size_t bytes) {
    std::vector<unsigned char> buffer(bytes);
    if (!in.read(reinterpret_cast<char*>(buffer.data()), buffer.size())) {
        throw std::runtime_error("truncated cached big integer");
    }
    return paillier_my::BigNum::from_bytes(buffer.data(), buffer.size());
}

struct HintState {
    paillier_my::PaillierKeyPair keys;
    std::vector<paillier_my::BigNum> beck_plaintexts;
    std::vector<paillier_my::BigNum> beck_ciphertexts;
    std::vector<paillier_my::BigNum> compressed_hints;
    std::vector<paillier_my::BigNum> decrypted_hints;
    std::vector<std::uint32_t> public_a;
};

HintState load_hint_state(std::uint64_t N, std::size_t t, const Layout& layout) {
    HintState state;
    const auto directory = case_directory(N, t);
    const auto state_path = directory / (t == 8U
        ? "ZipPIR257_protocol_state_f2578_v4.bin"
        : "ZipPIR257_protocol_state_f25716_v4.bin");
    std::ifstream in(state_path, std::ios::binary);
    if (!in) throw std::runtime_error("cannot open ZipPIR protocol state");
    char magic[16]{};
    in.read(magic, sizeof(magic));
    const std::uint64_t file_N = read_u64(in);
    const std::uint64_t bits = read_u64(in);
    const std::uint64_t query = read_u64(in);
    const std::uint64_t response = read_u64(in);
    const std::uint32_t paillier_bits = read_u32(in);
    std::array<unsigned char, 32> ignored_hash{};
    in.read(reinterpret_cast<char*>(ignored_hash.data()), ignored_hash.size());
    if (file_N != N || bits != 256U || query != layout.query_coordinates
        || response != layout.response_coordinates || paillier_bits != 3072U) {
        throw std::runtime_error("ZipPIR protocol state parameters differ");
    }
    constexpr std::size_t plain_bytes = 384U;
    constexpr std::size_t cipher_bytes = 768U;
    state.keys.public_key.n = read_big_num(in, plain_bytes);
    state.keys.public_key.n_squared = read_big_num(in, cipher_bytes);
    state.keys.public_key.g = read_big_num(in, plain_bytes);
    state.keys.private_key.lambda = read_big_num(in, plain_bytes);
    state.keys.private_key.mu = read_big_num(in, plain_bytes);
    state.keys.public_key.modulus_bits = 3072;

    const std::uint64_t plaintext_count = read_u64(in);
    if (plaintext_count != kLweDimension) throw std::runtime_error("wrong Beck plaintext count");
    state.beck_plaintexts.reserve(static_cast<std::size_t>(plaintext_count));
    for (std::uint64_t i = 0; i < plaintext_count; ++i) {
        state.beck_plaintexts.push_back(read_big_num(in, plain_bytes));
    }
    const std::uint64_t ciphertext_count = read_u64(in);
    if (ciphertext_count != kLweDimension) throw std::runtime_error("wrong Beck ciphertext count");
    state.beck_ciphertexts.reserve(static_cast<std::size_t>(ciphertext_count));
    for (std::uint64_t i = 0; i < ciphertext_count; ++i) {
        state.beck_ciphertexts.push_back(read_big_num(in, cipher_bytes));
    }
    const std::uint64_t hint_count = read_u64(in);
    const std::uint64_t expected_packs =
        (layout.response_coordinates + kPackedSlots - 1ULL) / kPackedSlots;
    if (hint_count != expected_packs) throw std::runtime_error("wrong compressed Hint count");
    state.compressed_hints.reserve(static_cast<std::size_t>(hint_count));
    for (std::uint64_t i = 0; i < hint_count; ++i) {
        state.compressed_hints.push_back(read_big_num(in, cipher_bytes));
    }

    const auto decrypted_path = directory / (t == 8U
        ? "ZipPIR257_decrypted_hint_f2578_v4.bin"
        : "ZipPIR257_decrypted_hint_f25716_v4.bin");
    std::ifstream decrypted(decrypted_path, std::ios::binary);
    if (!decrypted) throw std::runtime_error("cannot open decrypted Hint cache");
    decrypted.read(magic, sizeof(magic));
    const std::uint64_t decrypted_count = read_u64(decrypted);
    if (decrypted_count != hint_count) throw std::runtime_error("wrong decrypted Hint count");
    state.decrypted_hints.reserve(static_cast<std::size_t>(decrypted_count));
    for (std::uint64_t i = 0; i < decrypted_count; ++i) {
        state.decrypted_hints.push_back(read_big_num(decrypted, plain_bytes));
    }

    std::ostringstream material;
    material << "ZipPIR-row-A-binary1400-v6-padN:"
             << 0x504F4C595F503235ULL << ':' << kLweDimension << ':'
             << layout.query_coordinates << ":32";
    const std::string material_text = material.str();
    std::array<unsigned char, 32> aes_key{};
    SHA256(reinterpret_cast<const unsigned char*>(material_text.data()),
           material_text.size(), aes_key.data());
    state.public_a.resize(static_cast<std::size_t>(
        kLweDimension * layout.query_coordinates));
    EVP_CIPHER_CTX* raw = EVP_CIPHER_CTX_new();
    if (raw == nullptr) throw paillier_my::OpenSSLError("EVP_CIPHER_CTX_new failed");
    std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> ctx(
        raw, EVP_CIPHER_CTX_free);
    std::array<unsigned char, 16> iv{};
    if (EVP_EncryptInit_ex(ctx.get(), EVP_aes_256_ctr(), nullptr,
                           aes_key.data(), iv.data()) != 1) {
        throw paillier_my::OpenSSLError("AES-CTR initialization failed");
    }
    unsigned char* output = reinterpret_cast<unsigned char*>(state.public_a.data());
    const std::size_t byte_count = state.public_a.size() * sizeof(std::uint32_t);
    std::vector<unsigned char> zeros(1U << 20U, 0U);
    std::size_t offset = 0;
    while (offset < byte_count) {
        const std::size_t take = std::min<std::size_t>(zeros.size(), byte_count - offset);
        int produced = 0;
        if (EVP_EncryptUpdate(ctx.get(), output + offset, &produced,
                              zeros.data(), static_cast<int>(take)) != 1
            || produced != static_cast<int>(take)) {
            throw paillier_my::OpenSSLError("AES-CTR public matrix generation failed");
        }
        offset += take;
    }
    return state;
}

struct HintDelta {
    std::vector<std::uint64_t> pack_indices;
    std::vector<std::vector<paillier_my::BigNum>> exponents;
};

HintDelta build_hint_delta(const HintState& state,
                           const Layout& layout,
                           const std::vector<std::uint16_t>& matrix_patch,
                           std::size_t appended_columns) {
    const std::uint64_t first_pack = layout.response_coordinates / kPackedSlots;
    const std::uint64_t last_column = layout.response_coordinates
        + appended_columns - 1ULL;
    const std::uint64_t last_pack = last_column / kPackedSlots;
    HintDelta delta;
    for (std::uint64_t pack = first_pack; pack <= last_pack; ++pack) {
        delta.pack_indices.push_back(pack);
        delta.exponents.emplace_back(static_cast<std::size_t>(kLweDimension));
    }

    std::vector<std::vector<std::pair<std::uint32_t, std::uint16_t>>> sparse(
        appended_columns);
    for (std::uint64_t row = 0; row < layout.query_coordinates; ++row) {
        const std::uint16_t* values = matrix_patch.data()
            + static_cast<std::size_t>(row) * appended_columns;
        for (std::size_t column = 0; column < appended_columns; ++column) {
            if (values[column] != 0U) {
                sparse[column].emplace_back(static_cast<std::uint32_t>(row), values[column]);
            }
        }
    }

    std::vector<std::uint32_t> switched(
        static_cast<std::size_t>(kLweDimension) * appended_columns, 0U);
    std::atomic<std::uint32_t> next_secret{0U};
    std::vector<std::thread> workers;
    const std::size_t thread_count = 20U;
    workers.reserve(thread_count);
    for (std::size_t thread = 0; thread < thread_count; ++thread) {
        workers.emplace_back([&]() {
            for (;;) {
                const std::uint32_t secret = next_secret.fetch_add(1U);
                if (secret >= kLweDimension) break;
                const std::uint32_t* a = state.public_a.data()
                    + static_cast<std::size_t>(secret) * layout.query_coordinates;
                for (std::size_t column = 0; column < appended_columns; ++column) {
                    std::uint32_t sum = 0U;
                    for (const auto& entry : sparse[column]) {
                        sum += static_cast<std::uint32_t>(
                            static_cast<std::uint64_t>(a[entry.first]) * entry.second);
                    }
                    switched[static_cast<std::size_t>(secret) * appended_columns + column]
                        = sum >> 10U;
                }
            }
        });
    }
    for (auto& worker : workers) worker.join();

    paillier_my::BigNum shifted;
    for (std::uint32_t secret = 0; secret < kLweDimension; ++secret) {
        for (std::size_t column = 0; column < appended_columns; ++column) {
            const std::uint64_t absolute = layout.response_coordinates + column;
            const std::uint64_t pack = absolute / kPackedSlots;
            const std::size_t local_pack = static_cast<std::size_t>(pack - first_pack);
            const unsigned bit_offset = static_cast<unsigned>((absolute % kPackedSlots) * 22ULL);
            const std::uint32_t value = switched[
                static_cast<std::size_t>(secret) * appended_columns + column];
            if (value == 0U) continue;
            if (BN_set_word(shifted.get(), value) != 1
                || BN_lshift(shifted.get(), shifted.get(), bit_offset) != 1
                || BN_add(delta.exponents[local_pack][secret].get(),
                          delta.exponents[local_pack][secret].get(), shifted.get()) != 1) {
                throw paillier_my::OpenSSLError("packing incremental Hint failed");
            }
        }
    }
    return delta;
}

std::vector<paillier_my::BigNum> compress_hint_delta(
    const HintState& state, const HintDelta& delta) {
    const std::size_t pack_count = delta.pack_indices.size();
    constexpr std::size_t thread_count = 20U;
    std::vector<std::vector<paillier_my::BigNum>> partial(thread_count);
    for (auto& values : partial) {
        values.reserve(pack_count);
        for (std::size_t pack = 0; pack < pack_count; ++pack) values.emplace_back(1U);
    }
    std::exception_ptr failure;
    std::mutex failure_mutex;
    std::vector<std::thread> workers;
    workers.reserve(thread_count);
    for (std::size_t thread = 0; thread < thread_count; ++thread) {
        workers.emplace_back([&, thread]() {
            try {
                const std::uint32_t begin = static_cast<std::uint32_t>(
                    kLweDimension * thread / thread_count);
                const std::uint32_t end = static_cast<std::uint32_t>(
                    kLweDimension * (thread + 1U) / thread_count);
                for (std::size_t pack = 0; pack < pack_count; ++pack) {
                    for (std::uint32_t secret = begin; secret < end; ++secret) {
                        const auto& exponent = delta.exponents[pack][secret];
                        if (exponent.is_zero()) continue;
                        const auto term = paillier_my::multiply_ciphertext_plaintext(
                            state.keys.public_key, state.beck_ciphertexts[secret], exponent);
                        partial[thread][pack] = paillier_my::add_ciphertexts(
                            state.keys.public_key, partial[thread][pack], term);
                    }
                }
            } catch (...) {
                std::lock_guard<std::mutex> lock(failure_mutex);
                if (!failure) failure = std::current_exception();
            }
        });
    }
    for (auto& worker : workers) worker.join();
    if (failure) std::rethrow_exception(failure);

    std::vector<paillier_my::BigNum> updated;
    updated.reserve(pack_count);
    for (std::size_t pack = 0; pack < pack_count; ++pack) {
        const std::uint64_t absolute_pack = delta.pack_indices[pack];
        paillier_my::BigNum value = absolute_pack < state.compressed_hints.size()
            ? state.compressed_hints[static_cast<std::size_t>(absolute_pack)]
            : paillier_my::BigNum(1U);
        for (std::size_t thread = 0; thread < thread_count; ++thread) {
            value = paillier_my::add_ciphertexts(
                state.keys.public_key, value, partial[thread][pack]);
        }
        updated.push_back(std::move(value));
    }
    return updated;
}

bool decrypt_and_verify_hint(const HintState& state,
                             const HintDelta& delta,
                             const std::vector<paillier_my::BigNum>& ciphertexts,
                             double& decrypt_ms) {
    // Concrete update wire format: little-endian uint64 pack index followed
    // by one fixed-width 3072-bit Paillier ciphertext (768 bytes modulo n^2).
    std::vector<unsigned char> wire;
    wire.reserve(ciphertexts.size() * (8U + kPaillierCiphertextBytes));
    for (std::size_t pack = 0; pack < ciphertexts.size(); ++pack) {
        const std::uint64_t index = delta.pack_indices[pack];
        for (unsigned byte = 0; byte < 8U; ++byte) {
            wire.push_back(static_cast<unsigned char>((index >> (8U * byte)) & 0xFFU));
        }
        const auto encoded = ciphertexts[pack].to_fixed_bytes(kPaillierCiphertextBytes);
        wire.insert(wire.end(), encoded.begin(), encoded.end());
    }
    std::vector<paillier_my::BigNum> received;
    received.reserve(ciphertexts.size());
    for (std::size_t pack = 0; pack < ciphertexts.size(); ++pack) {
        const std::size_t offset = pack * (8U + kPaillierCiphertextBytes) + 8U;
        received.push_back(paillier_my::BigNum::from_bytes(
            wire.data() + offset, kPaillierCiphertextBytes));
    }

    std::vector<paillier_my::BigNum> plaintexts;
    plaintexts.reserve(received.size());
    const auto begin = Clock::now();
    for (const auto& ciphertext : received) {
        plaintexts.push_back(paillier_my::decrypt(
            state.keys.public_key, state.keys.private_key, ciphertext));
    }
    decrypt_ms = elapsed_ms(begin);

    for (std::size_t pack = 0; pack < delta.pack_indices.size(); ++pack) {
        const std::uint64_t absolute_pack = delta.pack_indices[pack];
        paillier_my::BigNum expected = absolute_pack < state.decrypted_hints.size()
            ? state.decrypted_hints[static_cast<std::size_t>(absolute_pack)]
            : paillier_my::BigNum();
        for (std::uint32_t secret = 0; secret < kLweDimension; ++secret) {
            if (delta.exponents[pack][secret].is_zero()) continue;
            const auto term = paillier_my::multiply_plaintexts_mod_n(
                state.keys.public_key, state.beck_plaintexts[secret],
                delta.exponents[pack][secret]);
            expected = paillier_my::add_plaintexts_mod_n(
                state.keys.public_key, expected, term);
        }
        if (BN_cmp(expected.get(), plaintexts[pack].get()) != 0) return false;
    }
    return true;
}

template <std::size_t T>
struct FieldOps {
    using Field = std::array<std::uint16_t, T>;

    static constexpr std::uint16_t constant_term = T == 8U ? 2U : 6U;

    static std::uint16_t mod(std::int64_t value) noexcept {
        value %= static_cast<std::int64_t>(kPrime);
        if (value < 0) value += kPrime;
        return static_cast<std::uint16_t>(value);
    }

    static Field add(const Field& a, const Field& b) noexcept {
        Field out{};
        for (std::size_t i = 0; i < T; ++i) {
            out[i] = static_cast<std::uint16_t>((a[i] + b[i]) % kPrime);
        }
        return out;
    }

    static Field neg(const Field& a) noexcept {
        Field out{};
        for (std::size_t i = 0; i < T; ++i) {
            out[i] = a[i] == 0U ? 0U : static_cast<std::uint16_t>(kPrime - a[i]);
        }
        return out;
    }

    static Field sub(const Field& a, const Field& b) noexcept {
        return add(a, neg(b));
    }

    static Field multiply(const Field& a, const Field& b) noexcept {
        std::array<std::int64_t, 2U * T - 1U> temporary{};
        for (std::size_t i = 0; i < T; ++i) {
            for (std::size_t j = 0; j < T; ++j) {
                temporary[i + j] += static_cast<std::int64_t>(a[i]) * b[j];
            }
        }
        for (std::size_t degree = 2U * T - 1U; degree-- > T;) {
            const std::int64_t coefficient = temporary[degree];
            if (coefficient == 0) continue;
            const std::size_t shift = degree - T;
            temporary[shift] -= coefficient * constant_term;
            temporary[shift + 1U] -= coefficient;
        }
        Field out{};
        for (std::size_t i = 0; i < T; ++i) out[i] = mod(temporary[i]);
        return out;
    }

    static bool is_zero(const Field& value) noexcept {
        for (const auto coordinate : value) if (coordinate != 0U) return false;
        return true;
    }

    static Field one() noexcept {
        Field value{};
        value[0] = 1U;
        return value;
    }

    static Field hash_oprf(const std::array<unsigned char, kOprfBytes>& oprf) {
        const std::string domain = T == 8U
            ? "CGuard_POLY_F2578_V4" : "CGuard_POLY_F25716_V4";
        std::vector<unsigned char> material(domain.size() + 1U + oprf.size());
        std::memcpy(material.data(), domain.data(), domain.size());
        std::memcpy(material.data() + domain.size() + 1U, oprf.data(), oprf.size());
        std::array<unsigned char, SHA256_DIGEST_LENGTH> digest{};
        Field out{};
        for (std::size_t coordinate = 0; coordinate < T; ++coordinate) {
            material[domain.size()] = static_cast<unsigned char>(coordinate);
            SHA256(material.data(), material.size(), digest.data());
            std::uint64_t value = 0;
            for (std::size_t i = 0; i < 8U; ++i) value = (value << 8U) | digest[i];
            out[coordinate] = static_cast<std::uint16_t>(value % kPrime);
        }
        return out;
    }

    static void append_root(std::vector<Field>& polynomial,
                            const Field& root) {
        const std::size_t old_degree = polynomial.size() - 1U;
        polynomial.push_back(polynomial.back());
        for (std::size_t k = old_degree; k > 0U; --k) {
            polynomial[k] = sub(polynomial[k - 1U], multiply(root, polynomial[k]));
        }
        polynomial[0] = neg(multiply(root, polynomial[0]));
    }

    static Field evaluate(const std::vector<Field>& polynomial,
                          std::size_t degree,
                          const Field& point) noexcept {
        Field value{};
        for (std::size_t i = degree + 1U; i-- > 0U;) {
            value = add(multiply(value, point), polynomial[i]);
        }
        return value;
    }

    static std::uint64_t multiplication_matrix_checksum(const Field& coefficient) noexcept {
        std::uint64_t checksum = 1469598103934665603ULL;
        for (std::size_t input = 0; input < T; ++input) {
            Field basis{};
            basis[input] = 1U;
            const Field product = multiply(coefficient, basis);
            for (const auto coordinate : product) {
                checksum ^= coordinate;
                checksum *= 1099511628211ULL;
            }
        }
        return checksum;
    }
};

template <std::size_t T>
std::vector<Result> run_case(std::uint64_t N, bool quick) {
    using Ops = FieldOps<T>;
    using Field = typename Ops::Field;
    const Layout layout = load_production_layout(N, T);
    // The benchmark scenarios start with a full last polynomial row.
    // Therefore an append starts in one new row and opens another only when
    // the current appended row reaches layout.degree roots.
    if (N % layout.degree != 0ULL) {
        throw std::runtime_error("formal append benchmark expects a full existing last row");
    }
    HintState hint_state = load_hint_state(N, T, layout);

    std::vector<std::array<unsigned char, kOprfBytes>> new_oprfs(1024U);
    std::mt19937_64 generator(0x434755415244ULL ^ N ^ (static_cast<std::uint64_t>(T) << 48U));
    for (auto& value : new_oprfs) {
        for (auto& byte : value) byte = static_cast<unsigned char>(generator() & 0xFFU);
    }

    // Excluded warm-up for OpenSSL SHA dispatch and the field arithmetic path.
    const Field warm_root = Ops::hash_oprf(new_oprfs[0]);
    std::vector<Field> warm_polynomial{Ops::one()};
    Ops::append_root(warm_polynomial, warm_root);
    volatile std::uint64_t warm_checksum =
        Ops::multiplication_matrix_checksum(warm_polynomial[0]);
    (void)warm_checksum;

    const auto update_counts = quick ? std::vector<std::size_t>{1U, 32U}
                                     : std::vector<std::size_t>{1U, 32U, 256U, 512U, 1024U};
    std::vector<Result> results;
    for (const auto update_count : update_counts) {
        Result result;
        result.N = N;
        result.t = T;
        result.updates = update_count;
        result.layout = layout;

        result.affected_rows = static_cast<std::size_t>(
            (update_count + layout.degree - 1ULL) / layout.degree);

        std::vector<Field> new_roots(update_count);
        auto begin = Clock::now();
        for (std::size_t i = 0; i < update_count; ++i) {
            new_roots[i] = Ops::hash_oprf(new_oprfs[i]);
        }
        result.hash_ms = elapsed_ms(begin);

        begin = Clock::now();
        std::vector<std::vector<Field>> appended_rows(result.affected_rows);
        for (auto& polynomial : appended_rows) polynomial.push_back(Ops::one());
        for (std::size_t i = 0; i < update_count; ++i) {
            const std::size_t row = static_cast<std::size_t>(i / layout.degree);
            Ops::append_root(appended_rows[row], new_roots[i]);
        }
        result.polynomial_ms = elapsed_ms(begin);

        begin = Clock::now();
        const std::size_t appended_columns = result.affected_rows * T;
        std::vector<std::uint16_t> matrix_patch(
            static_cast<std::size_t>(layout.query_coordinates) * appended_columns, 0U);
        std::uint64_t checksum = 0;
        for (std::size_t row = 0; row < appended_rows.size(); ++row) {
            const auto& polynomial = appended_rows[row];
            for (std::size_t power = 0; power < polynomial.size(); ++power) {
                for (std::size_t input = 0; input < T; ++input) {
                    Field basis{};
                    basis[input] = 1U;
                    const Field product = Ops::multiply(polynomial[power], basis);
                    const std::size_t matrix_row = power * T + input;
                    for (std::size_t output = 0; output < T; ++output) {
                        const std::size_t column = row * T + output;
                        matrix_patch[matrix_row * appended_columns + column] = product[output];
                        checksum ^= product[output]
                            + 0x9e3779b97f4a7c15ULL + (checksum << 6U) + (checksum >> 2U);
                    }
                }
            }
        }
        result.matrix_patch_ms = elapsed_ms(begin);
        result.checksum = checksum;
        result.total_ms = result.hash_ms + result.polynomial_ms + result.matrix_patch_ms;
        result.throughput = result.total_ms == 0.0 ? 0.0
            : static_cast<double>(update_count) * 1000.0 / result.total_ms;
        result.average_us = result.total_ms * 1000.0 / static_cast<double>(update_count);

        result.compact_patch_bytes = 0;
        for (const auto& polynomial : appended_rows) {
            result.compact_patch_bytes += static_cast<std::uint64_t>(polynomial.size())
                * T * sizeof(std::uint16_t);
        }
        result.expanded_patch_bytes = static_cast<std::uint64_t>(matrix_patch.size())
            * sizeof(std::uint16_t);
        result.affected_columns = static_cast<std::uint64_t>(result.affected_rows) * T;
        std::set<std::uint64_t> packs;
        for (std::size_t row = 0; row < result.affected_rows; ++row) {
            for (std::size_t coordinate = 0; coordinate < T; ++coordinate) {
                const std::uint64_t absolute_column = layout.response_coordinates
                    + static_cast<std::uint64_t>(row * T + coordinate);
                packs.insert(absolute_column / kPackedSlots);
            }
        }
        result.affected_hint_packs = packs.size();
        result.hint_refresh_bytes_estimate = result.affected_hint_packs * kPaillierCiphertextBytes;
        result.hint_multiply_adds_estimate = static_cast<long double>(kLweDimension)
            * layout.query_coordinates * result.affected_columns;

        begin = Clock::now();
        const HintDelta hint_delta = build_hint_delta(
            hint_state, layout, matrix_patch, appended_columns);
        result.hint_delta_ms = elapsed_ms(begin);
        result.affected_hint_packs = hint_delta.pack_indices.size();
        result.hint_refresh_bytes_estimate = result.affected_hint_packs
            * kPaillierCiphertextBytes;

        begin = Clock::now();
        const auto updated_hint_ciphertexts = compress_hint_delta(
            hint_state, hint_delta);
        result.hint_compress_ms = elapsed_ms(begin);
        const bool hint_correct = decrypt_and_verify_hint(
            hint_state, hint_delta, updated_hint_ciphertexts,
            result.hint_client_decrypt_ms);
        result.total_with_hint_ms = result.total_ms + result.hint_delta_ms
            + result.hint_compress_ms + result.hint_client_decrypt_ms;

        result.correct = hint_correct;
        for (std::size_t i = 0; i < update_count; ++i) {
            const std::size_t row = static_cast<std::size_t>(i / layout.degree);
            if (!Ops::is_zero(Ops::evaluate(
                    appended_rows[row], appended_rows[row].size() - 1U, new_roots[i]))) {
                result.correct = false;
                break;
            }
        }
        results.push_back(result);
    }
    return results;
}

void write_csv(const std::vector<Result>& results, const std::filesystem::path& path) {
    std::ofstream out(path, std::ios::trunc);
    if (!out) throw std::runtime_error("cannot create result CSV");
    out << "db_size,t,updates,degree,polynomial_rows,affected_rows,sorting_operations,"
           "hash_ms,row_polynomial_build_ms,matrix_patch_ms,database_update_ms,"
           "server_hint_delta_ms,server_hint_compress_ms,client_hint_decrypt_install_ms,"
           "end_to_end_update_ms,database_updates_per_second,end_to_end_updates_per_second,"
           "compact_patch_kib,expanded_patch_kib,affected_columns,affected_hint_packs,"
           "server_to_client_hint_ciphertext_bytes,hint_pack_index_bytes,"
           "total_hint_update_communication_bytes,hint_multiply_adds_dense_upper_bound,correct\n";
    out << std::fixed << std::setprecision(6);
    for (const auto& r : results) {
        out << r.N << ',' << r.t << ',' << r.updates << ',' << r.layout.degree << ','
            << r.layout.polynomial_rows << ',' << r.affected_rows << ",0,"
            << r.hash_ms << ',' << r.polynomial_ms << ',' << r.matrix_patch_ms << ','
            << r.total_ms << ',' << r.hint_delta_ms << ',' << r.hint_compress_ms << ','
            << r.hint_client_decrypt_ms << ',' << r.total_with_hint_ms << ','
            << r.throughput << ','
            << (static_cast<double>(r.updates) * 1000.0 / r.total_with_hint_ms) << ','
            << static_cast<double>(r.compact_patch_bytes) / 1024.0 << ','
            << static_cast<double>(r.expanded_patch_bytes) / 1024.0 << ','
            << r.affected_columns << ',' << r.affected_hint_packs << ','
            << r.hint_refresh_bytes_estimate << ',' << r.affected_hint_packs * 8ULL << ','
            << r.hint_refresh_bytes_estimate + r.affected_hint_packs * 8ULL << ','
            << std::setprecision(0) << r.hint_multiply_adds_estimate << ','
            << (r.correct ? "PASS" : "FAIL") << std::setprecision(6) << '\n';
    }
}

} // namespace

int main(int argc, char* argv[]) {
    const bool quick = cguard::quick_requested(argc, argv);
    if (argc != 1 && !quick) {
        std::cerr << "Usage: " << argv[0] << " [--quick]\n";
        return 2;
    }
    try {
        const auto sizes = cguard::benchmark_sizes(quick);
        std::vector<Result> all_results;
        std::cout << std::fixed << std::setprecision(3);
        std::cout << "CGuard_POLY formal database update benchmark\n"
                     "Update model: append to the last row, then open a new row only when full; no sorting.\n";
        for (const auto N : sizes) {
            for (const auto t : {8U, 16U}) {
                std::cout << "\n[setup] N=" << N << ", t=" << t
                          << " - loading degree/rows from the production matrix cache...\n";
                std::vector<Result> results = t == 8U ? run_case<8U>(N, quick) : run_case<16U>(N, quick);
                for (const auto& r : results) {
                    std::cout << "N=" << r.N << " t=" << r.t
                              << " updates=" << r.updates
                              << " affected_rows=" << r.affected_rows
                              << " db_ms=" << r.total_ms
                              << " hint_ms=" << (r.hint_delta_ms + r.hint_compress_ms
                                                   + r.hint_client_decrypt_ms)
                              << " end_to_end_ms=" << r.total_with_hint_ms
                              << " hint_packs=" << r.affected_hint_packs
                              << " hint_comm_bytes="
                              << (r.hint_refresh_bytes_estimate + r.affected_hint_packs * 8ULL)
                              << " correctness=" << (r.correct ? "PASS" : "FAIL") << '\n';
                    all_results.push_back(r);
                }
            }
        }
        const auto output = std::filesystem::current_path() / "CGuard_POLY_update_results.csv";
        write_csv(all_results, output);
        const bool correct = std::all_of(all_results.begin(), all_results.end(),
            [](const Result& value) { return value.correct; });
        std::cout << "\nCSV: " << output.string() << '\n'
                  << "All polynomial-root and encrypted-Hint checks: "
                  << (correct ? "PASS" : "FAIL") << '\n';
        return correct ? 0 : 1;
    } catch (const std::exception& error) {
        std::cerr << "CGuard_POLY update benchmark failed: " << error.what() << '\n';
        return 1;
    }
}
