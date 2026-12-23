#pragma once

#include "paillier_my.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <string>
#include <vector>

// Embedded Python/NumPy float64 is used only for the one-time offline
// H=A*DB computation. The multiplication is blocked so every partial integer
// sum is exactly representable in IEEE-754 binary64. NumPy/BLAS may use
// multiple threads; the latency-critical online answer path is pure C++/AVX2
// and remains single-threaded.
namespace zippir {

constexpr std::uint32_t kPlaintextModulus = 1U << 8;      // p=2^8
constexpr std::uint64_t kCiphertextModulus = 1ULL << 32;  // q=2^32
constexpr std::uint32_t kLweDimension = 1400U;
constexpr int kPaillierBits = 3072;
constexpr double kGaussianSigma = 6.4;
constexpr std::uint32_t kGaussianTail = 6;
constexpr std::uint64_t kPublicMatrixSeed = 0x5A49505049525F52ULL;

struct ZipPIRParameters {
    std::uint64_t record_count = 0;
    std::size_t record_length = 0;
    std::uint64_t total_plaintexts = 0;

    // DB is row_count x row_bytes over Z_256. row_bytes is a multiple of
    // record_length, hence no record crosses a row boundary.
    std::uint64_t row_count = 0;
    std::uint64_t row_bytes = 0;
    std::uint64_t elements_per_row = 0;
    std::uint64_t padded_record_count = 0;
    std::uint64_t padding_plaintexts = 0;

    std::uint32_t lwe_n = kLweDimension;
    std::uint32_t log_p = 8;
    std::uint32_t log_q = 32;

    // Binary-secret modulus switching q=2^32 -> R=2^slot_bits.
    std::uint32_t slot_bits = 0;
    std::uint32_t r_modulus = 0;
    std::uint32_t q_to_r_shift = 0;

    std::uint32_t packed_slots = 0;
    std::uint64_t packed_response_count = 0;
    int paillier_bits = kPaillierBits;

    static ZipPIRParameters create(std::uint64_t record_count,
                                   std::size_t record_length,
                                   int actual_paillier_modulus_bits);
};

struct ZipPIRQuery {
    // qu=-s*A+e+Delta*e_row in Z_(2^32), s<-{0,1}^n.
    std::vector<std::uint32_t> lwe_query;

    // Kept for API compatibility and debugging.  The fast server path uses
    // offset_bytes_be directly and therefore performs no BN_mod_word calls.
    std::vector<paillier_my::BigNum> offsets;
    std::vector<unsigned char> offset_bytes_be;

    std::vector<unsigned char> secret_bits;
    std::uint64_t selected_row = 0;
};

struct ZipPIRServerResponse {
    std::vector<paillier_my::BigNum> packed_plaintexts;
    double query_times_db_ms = 0.0;
    double offset_to_rns_ms = 0.0;
    double hint_rns_dot_ms = 0.0;
    double rns_reconstruct_ms = 0.0;
    double hint_times_offset_ms = 0.0;
};

class ZipPIRProtocol {
public:
    struct RNSContext;

    ZipPIRProtocol(ZipPIRParameters parameters,
                   std::vector<unsigned char> row_major_database,
                   std::array<unsigned char, 32> database_hash,
                   std::filesystem::path cache_directory);
    ~ZipPIRProtocol();

    ZipPIRProtocol(const ZipPIRProtocol&) = delete;
    ZipPIRProtocol& operator=(const ZipPIRProtocol&) = delete;

    const ZipPIRParameters& parameters() const noexcept;

    void client_setup();
    void server_global_hint();
    void server_compressed_hint();
    void client_decrypt_hint();

    ZipPIRQuery client_query_row(std::uint64_t selected_row);
    ZipPIRServerResponse server_answer(const ZipPIRQuery& query);

    std::vector<unsigned char> client_extract_full_row(
        const ZipPIRServerResponse& response) const;

    double client_setup_ms() const noexcept;
    double global_hint_ms() const noexcept;
    double compressed_hint_ms() const noexcept;
    double hint_decrypt_ms() const noexcept;
    double client_query_ms() const noexcept;
    double client_extract_ms() const noexcept;

    std::size_t paillier_plaintext_bytes() const noexcept;
    std::size_t paillier_ciphertext_bytes() const noexcept;

    // Public adapter used by SortPIR's immutable offline cache.
    bool load_global_hint_cache();
    std::filesystem::path global_hint_cache_path() const;
    void ensure_rns_context();
    std::size_t rns_prime_count() const noexcept;
    std::size_t rns_pack_stride() const noexcept;
    void save_rns_hint_cache(const std::filesystem::path& path) const;
    bool load_rns_hint_cache(const std::filesystem::path& path);

    std::vector<paillier_my::BigNum> multiply_query_by_database_and_pack(
        const std::vector<std::uint32_t>& query) const;

    // Public persistence state.  This is deliberate: it avoids the
    // '#define private public' MSVC name-decoration bug.
    ZipPIRParameters params_;
    std::vector<unsigned char> db_;
    std::array<unsigned char, 32> db_hash_{};
    std::filesystem::path cache_directory_;
    std::vector<std::uint32_t> public_a_;

    paillier_my::PaillierKeyPair paillier_keys_;
    bool paillier_ready_ = false;

    std::vector<paillier_my::BigNum> beck_ciphertexts_;
    std::vector<paillier_my::BigNum> beck_plaintexts_;

    // packed_hint_[pack*lwe_n + secret_index].  H entries have already been
    // modulus-switched q->R before packing.
    std::vector<paillier_my::BigNum> packed_hint_;
    std::vector<paillier_my::BigNum> compressed_hint_ciphertexts_;
    std::vector<paillier_my::BigNum> decrypted_hint_plaintexts_;

    // Fast online layout: [prime][secret_index][padded_pack].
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

    std::uint8_t finalize_slot(std::uint32_t slot) const noexcept;
};

std::array<unsigned char, 32> sha256_bytes(
    const std::vector<unsigned char>& data);

} // namespace zippir
