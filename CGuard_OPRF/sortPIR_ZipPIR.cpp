#include "sortPIR_ZipPIR.h"

#include <algorithm>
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
#include <limits>
#include <memory>
#include <numeric>
#include <sstream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include <openssl/bn.h>

#include "paillier_my.h"

// ZipPIR.h exposes the benchmark persistence state through a documented
// adapter surface.  This avoids the non-portable '#define private public'
// technique, which changes MSVC member-function name decoration and causes
// LNK2001 errors.
#include "ZipPIR.h"

namespace sortpir_zippir {
namespace {

using Clock = std::chrono::steady_clock;
using ByteVector = std::vector<unsigned char>;

static_assert(zippir::kPlaintextModulus == kPlaintextModulus,
              "SortPIR and ZipPIR plaintext moduli differ");
static_assert(zippir::kCiphertextModulus == kCiphertextModulus,
              "SortPIR and ZipPIR ciphertext moduli differ");
static_assert(zippir::kLweDimension == kLweDimension,
              "SortPIR and ZipPIR LWE dimensions differ");

constexpr const char* kClientStateMagic = "SORTPIR_ZIPPIR_CLIENT_BINARY_N1400_VALUEONLY_V6";
constexpr const char* kServerStateMagic = "SORTPIR_ZIPPIR_SERVER_BINARY_N1400_VALUEONLY_V6";
constexpr const char* kPerformanceMagic = "SORTPIR_ZIPPIR_PERF_BINARY_N1400_VALUEONLY_V6";

struct OfflineMetrics {
    double server_ms = 0.0;
    double client_ms = 0.0;
    double server_to_client_kib = 0.0;
};

struct CasePaths {
    std::filesystem::path directory;
    std::filesystem::path database;
    std::filesystem::path client_state;
    std::filesystem::path server_state;
    std::filesystem::path performance;
    std::filesystem::path rns_hint;
};

struct LoadedDatabase {
    zippir::ZipPIRParameters params;
    ByteVector arranged;
    std::array<unsigned char, 32> hash{};
};

struct OfflineSeeds {
    std::array<unsigned char, 32> client{};
    std::array<unsigned char, 32> server{};
};

double elapsed_ms(const Clock::time_point& begin) {
    return std::chrono::duration<double, std::milli>(
        Clock::now() - begin).count();
}

double round_six(double value) {
    return std::round(value * 1000000.0) / 1000000.0;
}

std::filesystem::path root_directory() {
    return std::filesystem::path(".cguard-cache") / "CGuard_OPRF";
}

CasePaths make_value_only_case_paths(std::uint64_t N,
                                     std::size_t value_len) {
    std::ostringstream n_dir;
    n_dir << "N_" << N;
    std::ostringstream t_dir;
    t_dir << "T_" << value_len;

    CasePaths paths;
    paths.directory = root_directory() / n_dir.str() / t_dir.str()
        / "PIR_CGUARD_ONLY_U256_FLOAT64_V3";
    paths.database = paths.directory / "CGuard_OPRF_value_only_database_u256_f64_v3.bin";
    paths.client_state = paths.directory
        / "CGuard_OPRF_value_only_client_state_u256_f64_v3.txt";
    paths.server_state = paths.directory
        / "CGuard_OPRF_value_only_server_state_u256_f64_v3.txt";
    paths.performance = paths.directory
        / "CGuard_OPRF_value_only_performance_u256_f64_v3.txt";
    paths.rns_hint = paths.directory
        / "CGuard_OPRF_value_only_hint_rns_u256_f64_v3.bin";
    return paths;
}

void create_directories_or_throw(const std::filesystem::path& directory) {
    std::error_code ec;
    std::filesystem::create_directories(directory, ec);
    if (ec) {
        throw std::runtime_error(
            "Unable to create SortPIR-ZipPIR directory: " + ec.message());
    }
}

std::string hex_encode(const unsigned char* data, std::size_t size) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string result(size * 2U, '0');
    for (std::size_t i = 0; i < size; ++i) {
        result[2U * i] = kHex[data[i] >> 4U];
        result[2U * i + 1U] = kHex[data[i] & 0x0FU];
    }
    return result;
}

int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

ByteVector hex_decode(const std::string& text) {
    if ((text.size() & 1U) != 0U) {
        throw std::runtime_error("Invalid odd-length hexadecimal field");
    }
    ByteVector result(text.size() / 2U);
    for (std::size_t i = 0; i < result.size(); ++i) {
        const int hi = hex_nibble(text[2U * i]);
        const int lo = hex_nibble(text[2U * i + 1U]);
        if (hi < 0 || lo < 0) {
            throw std::runtime_error("Invalid hexadecimal field");
        }
        result[i] = static_cast<unsigned char>((hi << 4) | lo);
    }
    return result;
}

std::string digest_hex(const std::array<unsigned char, 32>& digest) {
    return hex_encode(digest.data(), digest.size());
}

std::array<unsigned char, 32> parse_digest(const std::string& text) {
    const ByteVector bytes = hex_decode(text);
    if (bytes.size() != 32U) {
        throw std::runtime_error("SHA-256 field has the wrong length");
    }
    std::array<unsigned char, 32> result{};
    std::copy(bytes.begin(), bytes.end(), result.begin());
    return result;
}

void write_u32(std::ostream& out, std::uint32_t value) {
    unsigned char bytes[4];
    for (int i = 0; i < 4; ++i) {
        bytes[i] = static_cast<unsigned char>((value >> (8 * i)) & 0xFFU);
    }
    out.write(reinterpret_cast<const char*>(bytes), sizeof(bytes));
}

void write_u64(std::ostream& out, std::uint64_t value) {
    unsigned char bytes[8];
    for (int i = 0; i < 8; ++i) {
        bytes[i] = static_cast<unsigned char>((value >> (8 * i)) & 0xFFU);
    }
    out.write(reinterpret_cast<const char*>(bytes), sizeof(bytes));
}

bool read_u32(std::istream& in, std::uint32_t& value) {
    unsigned char bytes[4];
    if (!in.read(reinterpret_cast<char*>(bytes), sizeof(bytes))) {
        return false;
    }
    value = 0;
    for (int i = 0; i < 4; ++i) {
        value |= static_cast<std::uint32_t>(bytes[i]) << (8 * i);
    }
    return true;
}

bool read_u64(std::istream& in, std::uint64_t& value) {
    unsigned char bytes[8];
    if (!in.read(reinterpret_cast<char*>(bytes), sizeof(bytes))) {
        return false;
    }
    value = 0;
    for (int i = 0; i < 8; ++i) {
        value |= static_cast<std::uint64_t>(bytes[i]) << (8 * i);
    }
    return true;
}

std::string read_line_or_throw(std::istream& in, const char* description) {
    std::string line;
    if (!std::getline(in, line)) {
        throw std::runtime_error(std::string("Missing ") + description);
    }
    if (!line.empty() && line.back() == '\r') {
        line.pop_back();
    }
    return line;
}

std::pair<std::string, std::string> split_key_value(const std::string& line) {
    const std::size_t position = line.find('=');
    if (position == std::string::npos) {
        throw std::runtime_error("Malformed offline-state line: " + line);
    }
    return {line.substr(0, position), line.substr(position + 1U)};
}

std::string read_expected_value(std::istream& in, const std::string& key) {
    const auto pair = split_key_value(read_line_or_throw(in, key.c_str()));
    if (pair.first != key) {
        throw std::runtime_error(
            "Expected field " + key + " but read " + pair.first);
    }
    return pair.second;
}

void write_field(std::ostream& out,
                 const std::string& key,
                 const std::string& value) {
    out << key << '=' << value << '\n';
}

void write_field(std::ostream& out,
                 const std::string& key,
                 std::uint64_t value) {
    out << key << '=' << value << '\n';
}

void write_field(std::ostream& out,
                 const std::string& key,
                 double value) {
    out << key << '=' << std::fixed << std::setprecision(6) << value << '\n';
}

std::uint64_t parse_u64(const std::string& text, const char* field) {
    std::size_t used = 0;
    const unsigned long long value = std::stoull(text, &used, 10);
    if (used != text.size()) {
        throw std::runtime_error(std::string("Invalid integer field: ") + field);
    }
    return static_cast<std::uint64_t>(value);
}

double parse_double(const std::string& text, const char* field) {
    std::size_t used = 0;
    const double value = std::stod(text, &used);
    if (used != text.size()) {
        throw std::runtime_error(std::string("Invalid floating field: ") + field);
    }
    return value;
}

void atomic_replace(const std::filesystem::path& temporary,
                    const std::filesystem::path& final_path) {
    std::error_code ec;
    std::filesystem::remove(final_path, ec);
    ec.clear();
    std::filesystem::rename(temporary, final_path, ec);
    if (ec) {
        throw std::runtime_error(
            "Unable to finalize offline cache: " + ec.message());
    }
}

void write_big_num(std::ostream& out,
                   const std::string& name,
                   const paillier_my::BigNum& value,
                   std::size_t byte_count) {
    const ByteVector bytes = value.to_fixed_bytes(byte_count);
    write_field(out, name, hex_encode(bytes.data(), bytes.size()));
}

paillier_my::BigNum read_big_num(std::istream& in,
                                 const std::string& name,
                                 std::size_t byte_count) {
    const ByteVector bytes = hex_decode(read_expected_value(in, name));
    if (bytes.size() != byte_count) {
        throw std::runtime_error(name + " has the wrong byte length");
    }
    return paillier_my::BigNum::from_bytes(bytes.data(), bytes.size());
}

void write_common_metadata(std::ostream& out,
                           std::uint64_t N,
                           std::size_t key_len,
                           std::size_t value_len,
                           const zippir::ZipPIRParameters& params,
                           const std::array<unsigned char, 32>& hash) {
    write_field(out, "N", N);
    write_field(out, "KEY_LEN", static_cast<std::uint64_t>(key_len));
    write_field(out, "VALUE_LEN", static_cast<std::uint64_t>(value_len));
    write_field(out, "ROW_COUNT", params.row_count);
    write_field(out, "ROW_BYTES", params.row_bytes);
    write_field(out, "ELEMENTS_PER_ROW", params.elements_per_row);
    write_field(out, "LWE_N", static_cast<std::uint64_t>(params.lwe_n));
    write_field(out, "PAILLIER_BITS", static_cast<std::uint64_t>(params.paillier_bits));
    write_field(out, "PACKED_RESPONSE_COUNT", params.packed_response_count);
    write_field(out, "DB_HASH", digest_hex(hash));
}

void read_and_validate_common_metadata(
    std::istream& in,
    std::uint64_t N,
    std::size_t key_len,
    std::size_t value_len,
    const zippir::ZipPIRParameters& params,
    const std::array<unsigned char, 32>& hash) {
    const std::uint64_t file_N = parse_u64(read_expected_value(in, "N"), "N");
    const std::uint64_t file_key_len = parse_u64(
        read_expected_value(in, "KEY_LEN"), "KEY_LEN");
    const std::uint64_t file_value_len = parse_u64(
        read_expected_value(in, "VALUE_LEN"), "VALUE_LEN");
    const std::uint64_t row_count = parse_u64(
        read_expected_value(in, "ROW_COUNT"), "ROW_COUNT");
    const std::uint64_t row_bytes = parse_u64(
        read_expected_value(in, "ROW_BYTES"), "ROW_BYTES");
    const std::uint64_t elements_per_row = parse_u64(
        read_expected_value(in, "ELEMENTS_PER_ROW"), "ELEMENTS_PER_ROW");
    const std::uint64_t lwe_n = parse_u64(
        read_expected_value(in, "LWE_N"), "LWE_N");
    const std::uint64_t paillier_bits = parse_u64(
        read_expected_value(in, "PAILLIER_BITS"), "PAILLIER_BITS");
    const std::uint64_t packed_count = parse_u64(
        read_expected_value(in, "PACKED_RESPONSE_COUNT"),
        "PACKED_RESPONSE_COUNT");
    const auto stored_hash = parse_digest(read_expected_value(in, "DB_HASH"));

    if (file_N != N || file_key_len != key_len || file_value_len != value_len
        || row_count != params.row_count || row_bytes != params.row_bytes
        || elements_per_row != params.elements_per_row
        || lwe_n != params.lwe_n
        || paillier_bits != static_cast<std::uint64_t>(params.paillier_bits)
        || packed_count != params.packed_response_count
        || stored_hash != hash) {
        throw std::runtime_error("Offline-state metadata does not match the database");
    }
}

void save_client_state(const CasePaths& paths,
                       std::uint64_t N,
                       std::size_t key_len,
                       std::size_t value_len,
                       const zippir::ZipPIRProtocol& protocol,
                       const std::array<unsigned char, 32>& hash,
                       const OfflineSeeds& seeds,
                       const ByteVector& flags) {
    const std::filesystem::path temporary = paths.client_state.string() + ".tmp";
    std::ofstream out(temporary, std::ios::binary | std::ios::trunc);
    if (!out) {
        throw std::runtime_error("Unable to create client offline-state file");
    }
    out << kClientStateMagic << '\n';
    write_common_metadata(out, N, key_len, value_len, protocol.params_, hash);
    write_field(out, "CLIENT_SEED", hex_encode(seeds.client.data(), seeds.client.size()));

    const std::size_t plain_bytes = protocol.paillier_plaintext_bytes();
    const std::size_t cipher_bytes = protocol.paillier_ciphertext_bytes();
    write_big_num(out, "PK_N", protocol.paillier_keys_.public_key.n, plain_bytes);
    write_big_num(out, "PK_N2", protocol.paillier_keys_.public_key.n_squared, cipher_bytes);
    write_big_num(out, "PK_G", protocol.paillier_keys_.public_key.g, plain_bytes);
    write_big_num(out, "SK_LAMBDA", protocol.paillier_keys_.private_key.lambda, plain_bytes);
    write_big_num(out, "SK_MU", protocol.paillier_keys_.private_key.mu, plain_bytes);

    write_field(out, "BECK_PLAINTEXT_COUNT",
                static_cast<std::uint64_t>(protocol.beck_plaintexts_.size()));
    for (std::size_t i = 0; i < protocol.beck_plaintexts_.size(); ++i) {
        write_big_num(out, "BECK_PLAINTEXT_" + std::to_string(i),
                      protocol.beck_plaintexts_[i], plain_bytes);
    }

    write_field(out, "DECRYPTED_HINT_COUNT",
                static_cast<std::uint64_t>(protocol.decrypted_hint_plaintexts_.size()));
    for (std::size_t i = 0; i < protocol.decrypted_hint_plaintexts_.size(); ++i) {
        write_big_num(out, "DECRYPTED_HINT_" + std::to_string(i),
                      protocol.decrypted_hint_plaintexts_[i], plain_bytes);
    }

    if (key_len == 0U) {
        write_field(out, "FLAG_COUNT", static_cast<std::uint64_t>(0));
    } else {
        write_field(out, "FLAG_COUNT", protocol.params_.row_count);
        for (std::uint64_t row = 0; row < protocol.params_.row_count; ++row) {
            const unsigned char* flag = flags.data()
                + static_cast<std::size_t>(row) * key_len;
            write_field(out, "FLAG_" + std::to_string(row),
                        hex_encode(flag, key_len));
        }
    }
    write_field(out, "COMPLETE", static_cast<std::uint64_t>(1));
    out.flush();
    if (!out) {
        throw std::runtime_error("Writing client offline-state failed");
    }
    out.close();
    atomic_replace(temporary, paths.client_state);
}

void save_server_state(const CasePaths& paths,
                       std::uint64_t N,
                       std::size_t key_len,
                       std::size_t value_len,
                       const zippir::ZipPIRProtocol& protocol,
                       const std::array<unsigned char, 32>& hash,
                       const OfflineSeeds& seeds) {
    const std::filesystem::path temporary = paths.server_state.string() + ".tmp";
    std::ofstream out(temporary, std::ios::binary | std::ios::trunc);
    if (!out) {
        throw std::runtime_error("Unable to create server offline-state file");
    }
    out << kServerStateMagic << '\n';
    write_common_metadata(out, N, key_len, value_len, protocol.params_, hash);
    write_field(out, "SERVER_SEED", hex_encode(seeds.server.data(), seeds.server.size()));

    const std::size_t plain_bytes = protocol.paillier_plaintext_bytes();
    const std::size_t cipher_bytes = protocol.paillier_ciphertext_bytes();
    write_big_num(out, "PK_N", protocol.paillier_keys_.public_key.n, plain_bytes);

    write_field(out, "BECK_CIPHERTEXT_COUNT",
                static_cast<std::uint64_t>(protocol.beck_ciphertexts_.size()));
    for (std::size_t i = 0; i < protocol.beck_ciphertexts_.size(); ++i) {
        write_big_num(out, "BECK_CIPHERTEXT_" + std::to_string(i),
                      protocol.beck_ciphertexts_[i], cipher_bytes);
    }

    write_field(out, "COMPRESSED_HINT_COUNT",
                static_cast<std::uint64_t>(protocol.compressed_hint_ciphertexts_.size()));
    for (std::size_t i = 0; i < protocol.compressed_hint_ciphertexts_.size(); ++i) {
        write_big_num(out, "COMPRESSED_HINT_" + std::to_string(i),
                      protocol.compressed_hint_ciphertexts_[i], cipher_bytes);
    }
    write_field(out, "GLOBAL_HINT_CACHE", protocol.global_hint_cache_path().filename().string());
    write_field(out, "RNS_HINT_CACHE", paths.rns_hint.filename().string());
    write_field(out, "COMPLETE", static_cast<std::uint64_t>(1));
    out.flush();
    if (!out) {
        throw std::runtime_error("Writing server offline-state failed");
    }
    out.close();
    atomic_replace(temporary, paths.server_state);
}

void load_client_state(const CasePaths& paths,
                       std::uint64_t N,
                       std::size_t key_len,
                       std::size_t value_len,
                       zippir::ZipPIRProtocol& protocol,
                       const std::array<unsigned char, 32>& hash,
                       OfflineSeeds& seeds,
                       ByteVector& flags) {
    std::ifstream in(paths.client_state, std::ios::binary);
    if (!in || read_line_or_throw(in, "client magic") != kClientStateMagic) {
        throw std::runtime_error("Invalid client offline-state file");
    }
    read_and_validate_common_metadata(
        in, N, key_len, value_len, protocol.params_, hash);
    const ByteVector client_seed = hex_decode(read_expected_value(in, "CLIENT_SEED"));
    if (client_seed.size() != seeds.client.size()) {
        throw std::runtime_error("Client seed has the wrong length");
    }
    std::copy(client_seed.begin(), client_seed.end(), seeds.client.begin());

    const std::size_t plain_bytes = protocol.paillier_plaintext_bytes();
    const std::size_t cipher_bytes = protocol.paillier_ciphertext_bytes();
    protocol.paillier_keys_.public_key.n = read_big_num(in, "PK_N", plain_bytes);
    protocol.paillier_keys_.public_key.n_squared = read_big_num(in, "PK_N2", cipher_bytes);
    protocol.paillier_keys_.public_key.g = read_big_num(in, "PK_G", plain_bytes);
    protocol.paillier_keys_.public_key.modulus_bits = protocol.params_.paillier_bits;
    protocol.paillier_keys_.private_key.lambda = read_big_num(in, "SK_LAMBDA", plain_bytes);
    protocol.paillier_keys_.private_key.mu = read_big_num(in, "SK_MU", plain_bytes);
    protocol.paillier_ready_ = true;

    const std::uint64_t beck_count = parse_u64(
        read_expected_value(in, "BECK_PLAINTEXT_COUNT"),
        "BECK_PLAINTEXT_COUNT");
    if (beck_count != protocol.params_.lwe_n) {
        throw std::runtime_error("Beck plaintext count mismatch");
    }
    protocol.beck_plaintexts_.clear();
    protocol.beck_plaintexts_.reserve(static_cast<std::size_t>(beck_count));
    for (std::uint64_t i = 0; i < beck_count; ++i) {
        protocol.beck_plaintexts_.push_back(read_big_num(
            in, "BECK_PLAINTEXT_" + std::to_string(i), plain_bytes));
    }

    const std::uint64_t hint_count = parse_u64(
        read_expected_value(in, "DECRYPTED_HINT_COUNT"),
        "DECRYPTED_HINT_COUNT");
    if (hint_count != protocol.params_.packed_response_count) {
        throw std::runtime_error("Decrypted hint count mismatch");
    }
    protocol.decrypted_hint_plaintexts_.clear();
    protocol.decrypted_hint_plaintexts_.reserve(static_cast<std::size_t>(hint_count));
    for (std::uint64_t i = 0; i < hint_count; ++i) {
        protocol.decrypted_hint_plaintexts_.push_back(read_big_num(
            in, "DECRYPTED_HINT_" + std::to_string(i), plain_bytes));
    }

    const std::uint64_t flag_count = parse_u64(
        read_expected_value(in, "FLAG_COUNT"), "FLAG_COUNT");
    const std::uint64_t expected_flag_count =
        key_len == 0U ? 0ULL : protocol.params_.row_count;
    if (flag_count != expected_flag_count) {
        throw std::runtime_error("Flag count mismatch");
    }
    flags.resize(static_cast<std::size_t>(flag_count) * key_len);
    for (std::uint64_t row = 0; row < flag_count; ++row) {
        const ByteVector flag = hex_decode(
            read_expected_value(in, "FLAG_" + std::to_string(row)));
        if (flag.size() != key_len) {
            throw std::runtime_error("A flag has the wrong key length");
        }
        std::memcpy(flags.data() + static_cast<std::size_t>(row) * key_len,
                    flag.data(), key_len);
    }
    if (parse_u64(read_expected_value(in, "COMPLETE"), "COMPLETE") != 1ULL) {
        throw std::runtime_error("Client offline-state is incomplete");
    }
}

void load_server_state(const CasePaths& paths,
                       std::uint64_t N,
                       std::size_t key_len,
                       std::size_t value_len,
                       zippir::ZipPIRProtocol& protocol,
                       const std::array<unsigned char, 32>& hash,
                       OfflineSeeds& seeds) {
    std::ifstream in(paths.server_state, std::ios::binary);
    if (!in || read_line_or_throw(in, "server magic") != kServerStateMagic) {
        throw std::runtime_error("Invalid server offline-state file");
    }
    read_and_validate_common_metadata(
        in, N, key_len, value_len, protocol.params_, hash);
    const ByteVector server_seed = hex_decode(read_expected_value(in, "SERVER_SEED"));
    if (server_seed.size() != seeds.server.size()) {
        throw std::runtime_error("Server seed has the wrong length");
    }
    std::copy(server_seed.begin(), server_seed.end(), seeds.server.begin());

    const std::size_t plain_bytes = protocol.paillier_plaintext_bytes();
    const std::size_t cipher_bytes = protocol.paillier_ciphertext_bytes();
    const paillier_my::BigNum server_n = read_big_num(in, "PK_N", plain_bytes);
    if (BN_cmp(server_n.get(), protocol.paillier_keys_.public_key.n.get()) != 0) {
        throw std::runtime_error("Client and server Paillier public keys differ");
    }

    const std::uint64_t beck_count = parse_u64(
        read_expected_value(in, "BECK_CIPHERTEXT_COUNT"),
        "BECK_CIPHERTEXT_COUNT");
    if (beck_count != protocol.params_.lwe_n) {
        throw std::runtime_error("Beck ciphertext count mismatch");
    }
    protocol.beck_ciphertexts_.clear();
    protocol.beck_ciphertexts_.reserve(static_cast<std::size_t>(beck_count));
    for (std::uint64_t i = 0; i < beck_count; ++i) {
        protocol.beck_ciphertexts_.push_back(read_big_num(
            in, "BECK_CIPHERTEXT_" + std::to_string(i), cipher_bytes));
    }

    const std::uint64_t hint_count = parse_u64(
        read_expected_value(in, "COMPRESSED_HINT_COUNT"),
        "COMPRESSED_HINT_COUNT");
    if (hint_count != protocol.params_.packed_response_count) {
        throw std::runtime_error("Compressed hint count mismatch");
    }
    protocol.compressed_hint_ciphertexts_.clear();
    protocol.compressed_hint_ciphertexts_.reserve(static_cast<std::size_t>(hint_count));
    for (std::uint64_t i = 0; i < hint_count; ++i) {
        protocol.compressed_hint_ciphertexts_.push_back(read_big_num(
            in, "COMPRESSED_HINT_" + std::to_string(i), cipher_bytes));
    }

    const std::string global_name = read_expected_value(in, "GLOBAL_HINT_CACHE");
    const std::string rns_name = read_expected_value(in, "RNS_HINT_CACHE");
    if (global_name != protocol.global_hint_cache_path().filename().string()
        || rns_name != paths.rns_hint.filename().string()) {
        throw std::runtime_error("Server offline cache file name mismatch");
    }
    if (parse_u64(read_expected_value(in, "COMPLETE"), "COMPLETE") != 1ULL) {
        throw std::runtime_error("Server offline-state is incomplete");
    }
}

void save_performance(const CasePaths& paths,
                      std::uint64_t N,
                      std::size_t key_len,
                      std::size_t value_len,
                      const zippir::ZipPIRParameters& params,
                      const std::array<unsigned char, 32>& hash,
                      const OfflineMetrics& metrics) {
    // The performance file is the immutable completion marker.  Once it exists,
    // this function is never called again for that test case.
    const std::filesystem::path temporary = paths.performance.string() + ".tmp";
    std::ofstream out(temporary, std::ios::binary | std::ios::trunc);
    if (!out) {
        throw std::runtime_error("Unable to create offline-performance file");
    }
    out << kPerformanceMagic << '\n';
    write_common_metadata(out, N, key_len, value_len, params, hash);
    write_field(out, "OFFLINE_SERVER_MS", round_six(metrics.server_ms));
    write_field(out, "OFFLINE_CLIENT_MS", round_six(metrics.client_ms));
    write_field(out, "OFFLINE_SERVER_TO_CLIENT_KIB",
                round_six(metrics.server_to_client_kib));
    write_field(out, "COMPLETE", static_cast<std::uint64_t>(1));
    out.flush();
    if (!out) {
        throw std::runtime_error("Writing offline-performance file failed");
    }
    out.close();
    atomic_replace(temporary, paths.performance);
}

OfflineMetrics load_performance(const CasePaths& paths,
                                std::uint64_t N,
                                std::size_t key_len,
                                std::size_t value_len,
                                const zippir::ZipPIRParameters& params,
                                const std::array<unsigned char, 32>& hash) {
    std::ifstream in(paths.performance, std::ios::binary);
    if (!in || read_line_or_throw(in, "performance magic") != kPerformanceMagic) {
        throw std::runtime_error("Invalid offline-performance file");
    }
    read_and_validate_common_metadata(
        in, N, key_len, value_len, params, hash);
    OfflineMetrics metrics;
    metrics.server_ms = parse_double(
        read_expected_value(in, "OFFLINE_SERVER_MS"), "OFFLINE_SERVER_MS");
    metrics.client_ms = parse_double(
        read_expected_value(in, "OFFLINE_CLIENT_MS"), "OFFLINE_CLIENT_MS");
    metrics.server_to_client_kib = parse_double(
        read_expected_value(in, "OFFLINE_SERVER_TO_CLIENT_KIB"),
        "OFFLINE_SERVER_TO_CLIENT_KIB");
    if (parse_u64(read_expected_value(in, "COMPLETE"), "COMPLETE") != 1ULL) {
        throw std::runtime_error("Offline-performance file is incomplete");
    }
    return metrics;
}

bool complete_offline_cache_exists(const CasePaths& paths) {
    return std::filesystem::exists(paths.performance);
}

void assign_communication(const zippir::ZipPIRProtocol& protocol,
                          const ByteVector& flags,
                          const OfflineMetrics& offline,
                          std::vector<double>& comm) {
    comm.assign(COMM_COUNT, 0.0);
    const double plain_bytes = static_cast<double>(
        protocol.paillier_plaintext_bytes());
    comm[COMM_OFFLINE_SERVER_TO_CLIENT] = offline.server_to_client_kib;
    comm[COMM_ONLINE_QUERY_CLIENT_TO_SERVER] =
        (static_cast<double>(protocol.params_.lwe_n) * plain_bytes
         + static_cast<double>(protocol.params_.row_count)
             * sizeof(std::uint32_t)) / 1024.0;
    comm[COMM_ONLINE_ANSWER_SERVER_TO_CLIENT] =
        (static_cast<double>(protocol.params_.packed_response_count)
         * plain_bytes) / 1024.0;
    for (double& value : comm) value = round_six(value);

    const double expected_offline =
        (static_cast<double>(flags.size())
         + static_cast<double>(protocol.params_.packed_response_count)
             * protocol.paillier_ciphertext_bytes()) / 1024.0;
    if (std::fabs(expected_offline - offline.server_to_client_kib) > 0.0000015) {
        throw std::runtime_error(
            "Stored offline communication does not match flags and compressed hint");
    }
}


constexpr const char* kValueOnlyDatasetMagic =
    "CGUARD_OPRF_CGUARD_ONLY_U256_F64_DB_V3";

void save_value_only_database(
    const CasePaths& paths,
    std::uint64_t N,
    std::size_t value_len,
    const ByteVector& sorted_values) {
    create_directories_or_throw(paths.directory);
    if (value_len == 0U
        || N > std::numeric_limits<std::size_t>::max() / value_len
        || sorted_values.size() != static_cast<std::size_t>(N) * value_len) {
        throw std::invalid_argument(
            "Value-only database has an invalid byte length");
    }
    const std::filesystem::path temporary = paths.database.string() + ".tmp";
    std::ofstream out(temporary, std::ios::binary | std::ios::trunc);
    if (!out) {
        throw std::runtime_error(
            "Unable to create the CGuard_OPRF value-only database");
    }
    std::vector<char> io_buffer(1U << 20U);
    out.rdbuf()->pubsetbuf(
        io_buffer.data(), static_cast<std::streamsize>(io_buffer.size()));
    out << kValueOnlyDatasetMagic << ' ' << N << ' ' << value_len << '\n';
    out.write(reinterpret_cast<const char*>(sorted_values.data()),
              static_cast<std::streamsize>(sorted_values.size()));
    out.flush();
    if (!out) {
        throw std::runtime_error(
            "Writing the CGuard_OPRF value-only database failed");
    }
    out.close();
    atomic_replace(temporary, paths.database);
}

LoadedDatabase load_value_only_database(
    const CasePaths& paths,
    std::uint64_t N,
    std::size_t value_len,
    const ByteVector& expected_sorted_values) {
    if (value_len == 0U
        || N > std::numeric_limits<std::size_t>::max() / value_len
        || expected_sorted_values.size()
            != static_cast<std::size_t>(N) * value_len) {
        throw std::invalid_argument(
            "Expected value-only database has an invalid byte length");
    }

    zippir::ZipPIRParameters params = zippir::ZipPIRParameters::create(
        N, value_len, zippir::kPaillierBits);
    if (params.row_count > std::numeric_limits<std::size_t>::max()
        / params.row_bytes) {
        throw std::overflow_error("Value-only matrix is too large");
    }

    std::ifstream in(paths.database, std::ios::binary);
    if (!in) {
        throw std::runtime_error(
            "Unable to open the CGuard_OPRF value-only database");
    }
    std::vector<char> io_buffer(1U << 20U);
    in.rdbuf()->pubsetbuf(
        io_buffer.data(), static_cast<std::streamsize>(io_buffer.size()));

    const std::string header = read_line_or_throw(in, "value-only database header");
    std::istringstream parser(header);
    std::string magic;
    std::uint64_t file_N = 0ULL;
    std::size_t file_value_len = 0U;
    parser >> magic >> file_N >> file_value_len;
    if (magic != kValueOnlyDatasetMagic || file_N != N
        || file_value_len != value_len) {
        throw std::runtime_error(
            "Value-only database header does not match this case");
    }

    ByteVector raw(expected_sorted_values.size());
    if (!in.read(reinterpret_cast<char*>(raw.data()),
                 static_cast<std::streamsize>(raw.size()))) {
        throw std::runtime_error(
            "Value-only database ended before N records were read");
    }
    if (raw != expected_sorted_values) {
        throw std::runtime_error(
            "The saved value-only database differs from the current sorted "
            "fingerprints. Delete this case directory and rebuild it.");
    }

    ByteVector arranged(static_cast<std::size_t>(
        params.row_count * params.row_bytes), 0U);
    for (std::uint64_t index = 0ULL; index < N; ++index) {
        const std::uint64_t row = index / params.elements_per_row;
        const std::uint64_t position = index % params.elements_per_row;
        const std::uint64_t destination = row * params.row_bytes
            + position * static_cast<std::uint64_t>(value_len);
        std::memcpy(
            arranged.data() + static_cast<std::size_t>(destination),
            raw.data() + static_cast<std::size_t>(index) * value_len,
            value_len);
    }

    LoadedDatabase result;
    result.params = params;
    result.hash = zippir::sha256_bytes(arranged);
    result.arranged = std::move(arranged);
    return result;
}

LoadedDatabase ensure_value_only_database(
    const CasePaths& paths,
    std::uint64_t N,
    std::size_t value_len,
    const ByteVector& sorted_values) {
    if (!std::filesystem::exists(paths.database)) {
        std::cout << "Value-only PIR database is absent; saving exactly "
                  << N << " records of " << value_len
                  << " byte(s), without the 8-byte sorting key.\n";
        save_value_only_database(paths, N, value_len, sorted_values);
    }
    return load_value_only_database(
        paths, N, value_len, sorted_values);
}

} // namespace

} // namespace sortpir_zippir

bool simulate_value_only_ZipPIR(
    std::uint64_t N,
    std::size_t value_len,
    const std::vector<unsigned char>& sorted_values,
    std::uint64_t selected_row,
    const unsigned char* query_value,
    std::vector<double>& comm,
    std::vector<double>& time,
    bool& reported_leaked) {
    using namespace sortpir_zippir;

    comm.assign(COMM_COUNT, 0.0);
    time.assign(TIME_COUNT, 0.0);
    reported_leaked = false;

    try {
        if (N == 0ULL || value_len == 0U || query_value == nullptr) {
            throw std::invalid_argument(
                "N, value_len, and query_value must be valid");
        }
        if (N > std::numeric_limits<std::size_t>::max() / value_len
            || sorted_values.size()
                != static_cast<std::size_t>(N) * value_len) {
            throw std::invalid_argument(
                "sorted_values must contain exactly N value-only records");
        }

        constexpr std::size_t key_len = 0U;
        const CasePaths paths = make_value_only_case_paths(N, value_len);
        create_directories_or_throw(paths.directory);

        std::cout << "\n------------------------------------------------------------\n"
                  << "Starting value-only row-query ZipPIR\n"
                  << "N=" << N << ", record bytes=" << value_len << "\n"
                  << "The 8-byte sorting hash is NOT stored in the PIR DB.\n"
                  << "PIR directory: " << paths.directory.string() << "\n";

        const auto load_begin = Clock::now();
        LoadedDatabase loaded = ensure_value_only_database(
            paths, N, value_len, sorted_values);
        const double database_io_layout_ms = elapsed_ms(load_begin);

        if (selected_row >= loaded.params.row_count) {
            throw std::out_of_range(
                "selected_row exceeds the value-only ZipPIR row count");
        }

        std::cout << "Value-only matrix layout:\n"
                  << "  DB rows                = " << loaded.params.row_count << "\n"
                  << "  DB columns (bytes)     = " << loaded.params.row_bytes << "\n"
                  << "  records per row        = "
                  << loaded.params.elements_per_row << "\n"
                  << "  bytes per record       = " << value_len << "\n"
                  << "  stored sorting-key bytes= 0\n"
                  << "  padding bytes          = "
                  << loaded.params.padding_plaintexts << "\n"
                  << "  packed responses       = "
                  << loaded.params.packed_response_count << "\n";

        const auto construct_begin = Clock::now();
        std::unique_ptr<zippir::ZipPIRProtocol> protocol(
            new zippir::ZipPIRProtocol(
                loaded.params, std::move(loaded.arranged), loaded.hash,
                paths.directory));
        const double protocol_construct_ms = elapsed_ms(construct_begin);

        OfflineSeeds seeds{};
        ByteVector no_flags;
        OfflineMetrics offline;

        if (!complete_offline_cache_exists(paths)) {
            std::cout << "No complete value-only offline cache. Running the "
                         "one-time ZipPIR preprocessing...\n";

            protocol->client_setup();
            protocol->server_global_hint();
            protocol->server_compressed_hint();
            protocol->client_decrypt_hint();

            const auto server_save_begin = Clock::now();
            protocol->save_rns_hint_cache(paths.rns_hint);
            save_server_state(paths, N, key_len, value_len,
                              *protocol, loaded.hash, seeds);
            const double server_save_ms = elapsed_ms(server_save_begin);

            const auto client_save_begin = Clock::now();
            save_client_state(paths, N, key_len, value_len,
                              *protocol, loaded.hash, seeds, no_flags);
            const double client_save_ms = elapsed_ms(client_save_begin);

            offline.server_to_client_kib =
                (static_cast<double>(
                    protocol->compressed_hint_ciphertexts_.size())
                 * protocol->paillier_ciphertext_bytes()) / 1024.0;
            offline.server_ms = database_io_layout_ms + protocol_construct_ms
                + protocol->global_hint_ms()
                + protocol->compressed_hint_ms() + server_save_ms;
            offline.client_ms = protocol->client_setup_ms()
                + protocol->hint_decrypt_ms() + client_save_ms;

            save_performance(paths, N, key_len, value_len,
                             protocol->params_, loaded.hash, offline);
        } else {
            std::cout << "Complete value-only offline cache found; loading it.\n";
            const auto cache_load_begin = Clock::now();
            load_client_state(paths, N, key_len, value_len,
                              *protocol, loaded.hash, seeds, no_flags);
            load_server_state(paths, N, key_len, value_len,
                              *protocol, loaded.hash, seeds);
            if (!protocol->load_global_hint_cache()) {
                throw std::runtime_error(
                    "The packed global Hint cache is missing or invalid");
            }
            protocol->ensure_rns_context();
            if (!protocol->load_rns_hint_cache(paths.rns_hint)) {
                throw std::runtime_error(
                    "The value-only RNS Hint cache is missing or invalid");
            }
            offline = load_performance(paths, N, key_len, value_len,
                                       protocol->params_, loaded.hash);
            std::cout << "Current cache loading wall time (excluded from saved "
                         "first-run timing) = "
                      << std::fixed << std::setprecision(6)
                      << elapsed_ms(cache_load_begin) << " ms\n";
        }

        protocol->ensure_rns_context();
        if (protocol->hint_rns_.empty()) {
            throw std::runtime_error("Fast RNS Hint is not loaded");
        }

        assign_communication(*protocol, no_flags, offline, comm);
        time[TIME_OFFLINE_SERVER] = round_six(offline.server_ms);
        time[TIME_OFFLINE_CLIENT] = round_six(offline.client_ms);

        const auto query_begin = Clock::now();
        zippir::ZipPIRQuery query =
            protocol->client_query_row(selected_row);
        time[TIME_ONLINE_CLIENT_QUERY] =
            round_six(elapsed_ms(query_begin));

        const auto answer_begin = Clock::now();
        zippir::ZipPIRServerResponse response =
            protocol->server_answer(query);
        time[TIME_ONLINE_SERVER_ANSWER] =
            round_six(elapsed_ms(answer_begin));

        const auto recover_begin = Clock::now();
        ByteVector recovered_row =
            protocol->client_extract_full_row(response);
        const std::uint64_t first_record =
            selected_row * protocol->params_.elements_per_row;
        const std::uint64_t real_elements_in_row =
            std::min<std::uint64_t>(
                protocol->params_.elements_per_row, N - first_record);
        for (std::uint64_t position = 0ULL;
             position < real_elements_in_row; ++position) {
            const unsigned char* candidate = recovered_row.data()
                + static_cast<std::size_t>(position) * value_len;
            if (std::memcmp(candidate, query_value, value_len) == 0) {
                reported_leaked = true;
                break;
            }
        }
        time[TIME_ONLINE_CLIENT_RECOVER] =
            round_six(elapsed_ms(recover_begin));

        // Correctness-only full-row comparison is intentionally outside the
        // measured recovery interval.
        const unsigned char* expected_row = protocol->db_.data()
            + static_cast<std::size_t>(
                selected_row * protocol->params_.row_bytes);
        std::uint64_t row_mismatches = 0ULL;
        for (std::size_t i = 0U; i < recovered_row.size(); ++i) {
            if (recovered_row[i] != expected_row[i]) {
                ++row_mismatches;
            }
        }
        const bool correct = row_mismatches == 0ULL;

        std::cout << "Value-only correctness verification:\n"
                  << "  selected row            = " << selected_row << "\n"
                  << "  recovered row bytes     = "
                  << recovered_row.size() << "\n"
                  << "  full-row mismatches     = " << row_mismatches << "\n"
                  << "  local fingerprint result= "
                  << (reported_leaked ? "LEAKED" : "NOT LEAKED") << "\n"
                  << "  ZipPIR correctness      = "
                  << (correct ? "PASS" : "FAIL") << "\n"
                  << "------------------------------------------------------------\n";
        return correct;
    } catch (const std::exception& error) {
        std::cerr << "Value-only ZipPIR simulation failed: "
                  << error.what() << '\n';
        return false;
    }
}
