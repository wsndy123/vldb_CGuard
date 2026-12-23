#pragma once

#include "paillier_my.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <vector>

// Embedded Python/NumPy is used only for the one-time offline H=A*D
// multiplication.  The online query, answer, and recovery paths are pure C++.
namespace zippir257 {

constexpr std::uint32_t kPlaintextModulus = 257U;
constexpr std::uint64_t kCiphertextModulus = 1ULL << 32;
constexpr std::uint32_t kLweDimension = 1400U;
constexpr int kPaillierBits = 3072;
constexpr double kGaussianSigma = 6.4;
constexpr std::uint32_t kGaussianTail = 6;
constexpr std::uint64_t kPublicMatrixSeed = 0x504F4C595F503235ULL;

struct ZipPIR257Parameters {
    // These legacy-compatible names mean matrix rows and matrix columns in
    // F_257, not records and bytes.
    std::uint64_t record_count = 0;
    std::size_t record_length = 0;
    std::uint64_t total_plaintexts = 0;
    std::uint64_t row_count = 0;
    std::uint64_t row_bytes = 0;
    std::uint64_t elements_per_row = 0;
    std::uint64_t padded_record_count = 0;
    std::uint64_t padding_plaintexts = 0;

    std::uint32_t lwe_n = kLweDimension;
    std::uint32_t log_p = 9;
    std::uint32_t log_q = 32;

    std::uint32_t slot_bits = 0;
    std::uint32_t r_modulus = 0;
    std::uint32_t q_to_r_shift = 0;
    std::uint32_t packed_slots = 0;
    std::uint64_t packed_response_count = 0;
    int paillier_bits = kPaillierBits;

    static ZipPIR257Parameters create(std::uint64_t matrix_rows,
                                      std::uint64_t matrix_columns,
                                      int actual_paillier_modulus_bits);
};

struct ZipPIR257Query {
    std::vector<std::uint32_t> lwe_query;
    std::vector<paillier_my::BigNum> offsets;
    std::vector<unsigned char> offset_bytes_be;
    std::vector<unsigned char> secret_bits;
};

struct ZipPIR257ServerResponse {
    std::vector<paillier_my::BigNum> packed_plaintexts;
    double query_times_db_ms = 0.0;
    double offset_to_rns_ms = 0.0;
    double hint_rns_dot_ms = 0.0;
    double rns_reconstruct_ms = 0.0;
    double hint_times_offset_ms = 0.0;
};

class ZipPIR257Protocol {
public:
    struct RNSContext;

    ZipPIR257Protocol(ZipPIR257Parameters parameters,
                      std::vector<std::uint16_t> row_major_database,
                      std::array<unsigned char, 32> database_hash,
                      std::filesystem::path cache_directory);
    ~ZipPIR257Protocol();

    ZipPIR257Protocol(const ZipPIR257Protocol&) = delete;
    ZipPIR257Protocol& operator=(const ZipPIR257Protocol&) = delete;

    const ZipPIR257Parameters& parameters() const noexcept;

    void client_setup();
    void server_global_hint();
    void server_compressed_hint();
    void client_decrypt_hint();

    ZipPIR257Query client_query_vector(
        const std::vector<std::uint16_t>& plaintext_vector);
    ZipPIR257ServerResponse server_answer(const ZipPIR257Query& query);
    std::vector<std::uint16_t> client_extract_vector(
        const ZipPIR257ServerResponse& response) const;

    double client_setup_ms() const noexcept;
    double global_hint_ms() const noexcept;
    double compressed_hint_ms() const noexcept;
    double hint_decrypt_ms() const noexcept;
    double client_query_ms() const noexcept;
    double client_extract_ms() const noexcept;

    std::size_t paillier_plaintext_bytes() const noexcept;
    std::size_t paillier_ciphertext_bytes() const noexcept;

    bool load_global_hint_cache();
    std::filesystem::path global_hint_cache_path() const;
    void ensure_rns_context();
    std::size_t rns_prime_count() const noexcept;
    std::size_t rns_pack_stride() const noexcept;
    void save_rns_hint_cache(const std::filesystem::path& path) const;
    bool load_rns_hint_cache(const std::filesystem::path& path);

    std::vector<paillier_my::BigNum> multiply_query_by_database_and_pack(
        const std::vector<std::uint32_t>& query) const;

    ZipPIR257Parameters params_;
    std::vector<std::uint16_t> db_;
    std::array<unsigned char, 32> db_hash_{};
    std::filesystem::path cache_directory_;
    std::vector<std::uint32_t> public_a_;

    paillier_my::PaillierKeyPair paillier_keys_;
    bool paillier_ready_ = false;
    std::vector<paillier_my::BigNum> beck_ciphertexts_;
    std::vector<paillier_my::BigNum> beck_plaintexts_;
    std::vector<paillier_my::BigNum> packed_hint_;
    std::vector<paillier_my::BigNum> compressed_hint_ciphertexts_;
    std::vector<paillier_my::BigNum> decrypted_hint_plaintexts_;
    std::vector<std::uint16_t> hint_rns_;
    RNSContext* rns_ = nullptr;

    double client_setup_ms_ = 0.0;
    double global_hint_ms_ = 0.0;
    double compressed_hint_ms_ = 0.0;
    double hint_decrypt_ms_ = 0.0;
    double client_query_ms_ = 0.0;
    mutable double client_extract_ms_ = 0.0;

private:
    void generate_public_matrix();
    void build_rns_hint();
    void save_global_hint_cache() const;

    std::vector<paillier_my::BigNum> multiply_hint_by_offsets_rns_fast(
        const std::vector<unsigned char>& offset_bytes_be,
        double& offset_to_rns_ms,
        double& dot_ms,
        double& reconstruct_ms) const;

    std::uint16_t finalize_slot(std::uint32_t slot) const noexcept;
};

std::array<unsigned char, 32> sha256_u16(
    const std::vector<std::uint16_t>& data);

} // namespace zippir257
