#define PY_SSIZE_T_CLEAN
#include <Python.h>

#include "ZipPIR.h"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <immintrin.h>
#include <iostream>
#include <limits>
#include <memory>
#include <random>
#include <sstream>
#include <stdexcept>
#include <utility>

#ifdef _MSC_VER
#include <intrin.h>
#endif

#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/sha.h>

#ifdef _WIN32
#include <cstdlib>
#else
#include <cstdlib>
#endif

namespace zippir {
namespace {

using Clock = std::chrono::steady_clock;

double elapsed_ms(const Clock::time_point& begin) {
    return std::chrono::duration<double, std::milli>(Clock::now() - begin).count();
}

std::uint64_t ceil_div_u64(std::uint64_t x, std::uint64_t y) {
    if (y == 0) {
        throw std::invalid_argument("division by zero");
    }
    return x / y + ((x % y) != 0 ? 1ULL : 0ULL);
}

std::uint32_t ceil_log2_u64(std::uint64_t x) {
    if (x <= 1) {
        return 0;
    }
    std::uint32_t result = 0;
    --x;
    while (x != 0) {
        x >>= 1;
        ++result;
    }
    return result;
}

void require_bn(int ok, const char* message) {
    if (ok != 1) {
        throw paillier_my::OpenSSLError(message);
    }
}

struct BNCTXDeleter {
    void operator()(BN_CTX* p) const noexcept { BN_CTX_free(p); }
};
using BNCTXPtr = std::unique_ptr<BN_CTX, BNCTXDeleter>;

BNCTXPtr make_bn_ctx() {
    BN_CTX* raw = BN_CTX_new();
    if (raw == nullptr) {
        throw paillier_my::OpenSSLError("BN_CTX_new failed");
    }
    return BNCTXPtr(raw);
}

std::uint64_t mul_mod_u64(std::uint64_t a, std::uint64_t b, std::uint64_t mod) {
    return (a * b) % mod;
}

std::uint64_t pow_mod_u64(std::uint64_t base, std::uint64_t exponent, std::uint64_t mod) {
    std::uint64_t result = 1 % mod;
    base %= mod;
    while (exponent != 0) {
        if ((exponent & 1ULL) != 0) {
            result = mul_mod_u64(result, base, mod);
        }
        base = mul_mod_u64(base, base, mod);
        exponent >>= 1;
    }
    return result;
}

bool is_prime_u32(std::uint32_t n) {
    if (n < 2) {
        return false;
    }
    static const std::uint32_t small_primes[] = {
        2U, 3U, 5U, 7U, 11U, 13U, 17U, 19U, 23U, 29U, 31U, 37U
    };
    for (std::uint32_t p : small_primes) {
        if (n == p) {
            return true;
        }
        if ((n % p) == 0U) {
            return false;
        }
    }

    std::uint32_t d = n - 1U;
    unsigned s = 0;
    while ((d & 1U) == 0U) {
        d >>= 1;
        ++s;
    }
    static const std::uint32_t bases[] = {2U, 3U, 5U, 7U, 11U};
    for (std::uint32_t a : bases) {
        if (a >= n) {
            continue;
        }
        std::uint64_t x = pow_mod_u64(a, d, n);
        if (x == 1U || x == n - 1U) {
            continue;
        }
        bool composite = true;
        for (unsigned r = 1; r < s; ++r) {
            x = mul_mod_u64(x, x, n);
            if (x == n - 1U) {
                composite = false;
                break;
            }
        }
        if (composite) {
            return false;
        }
    }
    return true;
}

std::uint32_t inverse_mod_u32(std::uint32_t value, std::uint32_t modulus) {
    std::int64_t t = 0;
    std::int64_t new_t = 1;
    std::int64_t r = modulus;
    std::int64_t new_r = value % modulus;
    while (new_r != 0) {
        const std::int64_t quotient = r / new_r;
        const std::int64_t old_t = t;
        t = new_t;
        new_t = old_t - quotient * new_t;
        const std::int64_t old_r = r;
        r = new_r;
        new_r = old_r - quotient * new_r;
    }
    if (r != 1) {
        throw std::runtime_error("RNS modular inverse does not exist");
    }
    if (t < 0) {
        t += modulus;
    }
    return static_cast<std::uint32_t>(t);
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

std::array<unsigned char, 32> derive_aes_key(const ZipPIRParameters& params) {
    std::ostringstream text;
    text << "ZipPIR-row-A-binary1400-v6-padN:" << kPublicMatrixSeed << ':'
         << params.lwe_n << ':' << params.row_count << ':' << params.log_q;
    const std::string material = text.str();
    std::array<unsigned char, 32> digest{};
    SHA256(reinterpret_cast<const unsigned char*>(material.data()), material.size(), digest.data());
    return digest;
}

void fill_aes_ctr_stream(unsigned char* output,
                         std::size_t byte_count,
                         const std::array<unsigned char, 32>& key) {
    if (output == nullptr && byte_count != 0) {
        throw std::invalid_argument("fill_aes_ctr_stream received null output");
    }
    EVP_CIPHER_CTX* raw_ctx = EVP_CIPHER_CTX_new();
    if (raw_ctx == nullptr) {
        throw paillier_my::OpenSSLError("EVP_CIPHER_CTX_new failed");
    }
    std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> ctx(
        raw_ctx, EVP_CIPHER_CTX_free);
    std::array<unsigned char, 16> iv{};
    if (EVP_EncryptInit_ex(ctx.get(), EVP_aes_256_ctr(), nullptr,
                           key.data(), iv.data()) != 1) {
        throw paillier_my::OpenSSLError("EVP_EncryptInit_ex(AES-CTR) failed");
    }

    constexpr std::size_t kChunk = 1U << 20;
    std::vector<unsigned char> zeros(kChunk, 0);
    std::size_t offset = 0;
    while (offset < byte_count) {
        const std::size_t take = std::min(kChunk, byte_count - offset);
        int produced = 0;
        if (EVP_EncryptUpdate(ctx.get(), output + offset, &produced,
                              zeros.data(), static_cast<int>(take)) != 1) {
            throw paillier_my::OpenSSLError("EVP_EncryptUpdate(AES-CTR) failed");
        }
        if (produced != static_cast<int>(take)) {
            throw std::runtime_error("AES-CTR produced an unexpected number of bytes");
        }
        offset += take;
    }
}

class PyObjectHolder {
public:
    explicit PyObjectHolder(PyObject* object = nullptr) noexcept : object_(object) {}
    ~PyObjectHolder() { Py_XDECREF(object_); }

    PyObjectHolder(const PyObjectHolder&) = delete;
    PyObjectHolder& operator=(const PyObjectHolder&) = delete;

    PyObjectHolder(PyObjectHolder&& other) noexcept : object_(other.object_) {
        other.object_ = nullptr;
    }
    PyObjectHolder& operator=(PyObjectHolder&& other) noexcept {
        if (this != &other) {
            Py_XDECREF(object_);
            object_ = other.object_;
            other.object_ = nullptr;
        }
        return *this;
    }

    PyObject* get() const noexcept { return object_; }
    explicit operator bool() const noexcept { return object_ != nullptr; }

private:
    PyObject* object_;
};

std::string python_error_string(const std::string& prefix) {
    if (!PyErr_Occurred()) {
        return prefix;
    }
    PyObject* type = nullptr;
    PyObject* value = nullptr;
    PyObject* traceback = nullptr;
    PyErr_Fetch(&type, &value, &traceback);
    PyErr_NormalizeException(&type, &value, &traceback);

    std::string detail = "unknown Python error";
    if (value != nullptr) {
        PyObjectHolder text(PyObject_Str(value));
        if (text) {
            const char* utf8 = PyUnicode_AsUTF8(text.get());
            if (utf8 != nullptr) {
                detail = utf8;
            }
        }
    }
    Py_XDECREF(type);
    Py_XDECREF(value);
    Py_XDECREF(traceback);
    return prefix + ": " + detail;
}

void set_process_environment(const char* name, const char* value) {
#ifdef _WIN32
    if (_putenv_s(name, value) != 0) {
        throw std::runtime_error(std::string("_putenv_s failed for ") + name);
    }
#else
    if (setenv(name, value, 1) != 0) {
        throw std::runtime_error(std::string("setenv failed for ") + name);
    }
#endif
}

bool is_power_of_two_u64(std::uint64_t value) noexcept {
    return value != 0 && (value & (value - 1ULL)) == 0;
}

std::uint64_t next_non_power_of_two(std::uint64_t value) {
    if (value == std::numeric_limits<std::uint64_t>::max()) {
        throw std::overflow_error("Unable to pad a UINT64_MAX matrix dimension");
    }
    std::uint64_t candidate = value + 1ULL;
    if (is_power_of_two_u64(candidate)) {
        if (candidate == std::numeric_limits<std::uint64_t>::max()) {
            throw std::overflow_error("Unable to choose a non-power-of-two dimension");
        }
        ++candidate;
    }
    return candidate;
}

class NumPyRuntime {
public:
    static NumPyRuntime& instance() {
        static NumPyRuntime runtime;
        return runtime;
    }

    std::vector<std::uint32_t> dot_u32_u8(
        const std::uint32_t* left,
        std::uint64_t left_rows,
        std::uint64_t inner,
        const unsigned char* right,
        std::uint64_t right_cols) {
        if (left == nullptr || right == nullptr
            || left_rows == 0 || inner == 0 || right_cols == 0) {
            throw std::invalid_argument("NumPy float64 dot received an empty matrix");
        }

        // Preserve the original power-of-two perturbation, but perform the
        // actual arithmetic with float64. The appended row is all zero and is
        // discarded immediately, so the mathematical H=A*DB result is unchanged.
        const bool power_guard = is_power_of_two_u64(left_rows)
            && is_power_of_two_u64(inner)
            && is_power_of_two_u64(right_cols);
        if (!power_guard) {
            return dot_float64_blocked_mod_q(
                left, left_rows, inner, right, right_cols);
        }

        const std::uint64_t padded_rows = left_rows + 1ULL;
        if (padded_rows > std::numeric_limits<std::size_t>::max() / inner) {
            throw std::overflow_error("Padded NumPy left matrix is too large");
        }
        std::vector<std::uint32_t> padded_left(
            static_cast<std::size_t>(padded_rows * inner), 0U);
        std::memcpy(padded_left.data(), left,
                    static_cast<std::size_t>(left_rows * inner)
                        * sizeof(std::uint32_t));

        std::cout
            << "      NumPy power-of-two guard: "
            << left_rows << " x " << inner << " times "
            << inner << " x " << right_cols
            << " -> append one all-zero A row and call blocked float64 GEMM with "
            << padded_rows << " x " << inner << " times "
            << inner << " x " << right_cols << ".\n";

        std::vector<std::uint32_t> padded_result =
            dot_float64_blocked_mod_q(
                padded_left.data(), padded_rows, inner, right, right_cols);
        std::vector<std::uint32_t> output(
            static_cast<std::size_t>(left_rows * right_cols));
        std::memcpy(output.data(), padded_result.data(),
                    output.size() * sizeof(std::uint32_t));
        std::cout
            << "      NumPy power-of-two guard: discarded the dummy H row; "
            << "restored H to " << left_rows << " x " << right_cols
            << ".\n";
        return output;
    }

private:
    // Each partial inner product has at most 4096 terms. Therefore
    //   4096 * (2^32-1) * 255 < 2^53,
    // so every product and every partial integer sum is represented exactly
    // by IEEE-754 binary64. Each exact partial result is converted to uint32
    // and accumulated with natural wraparound, which is arithmetic mod 2^32.
    static constexpr std::uint64_t kInnerBlock = 4096ULL;
    static constexpr std::uint64_t kColumnBlock = 4096ULL;

    NumPyRuntime() {
        // Hint generation is one of the two stages allowed to use multiple
        // threads. Do not force OpenMP/OpenBLAS/MKL/BLIS to one thread; NumPy
        // may use its normal BLAS configuration or user-selected limits.
#ifdef _WIN32
        set_process_environment("PYTHONHOME", ZIPPIR_PYTHON_HOME);
        set_process_environment("PYTHONPATH", ZIPPIR_PYTHON_SITE_PACKAGES);
#endif
        if (!Py_IsInitialized()) {
            Py_Initialize();
        }
        if (!Py_IsInitialized()) {
            throw std::runtime_error("Py_Initialize failed");
        }

        numpy_ = PyObjectHolder(PyImport_ImportModule("numpy"));
        if (!numpy_) {
            throw std::runtime_error(
                python_error_string("PyImport_ImportModule(numpy) failed"));
        }
        frombuffer_ = PyObjectHolder(
            PyObject_GetAttrString(numpy_.get(), "frombuffer"));
        dot_ = PyObjectHolder(PyObject_GetAttrString(numpy_.get(), "dot"));
        ascontiguousarray_ = PyObjectHolder(
            PyObject_GetAttrString(numpy_.get(), "ascontiguousarray"));
        uint32_type_ = PyObjectHolder(
            PyObject_GetAttrString(numpy_.get(), "uint32"));
        uint8_type_ = PyObjectHolder(
            PyObject_GetAttrString(numpy_.get(), "uint8"));
        float64_type_ = PyObjectHolder(
            PyObject_GetAttrString(numpy_.get(), "float64"));
        if (!frombuffer_ || !dot_ || !ascontiguousarray_
            || !uint32_type_ || !uint8_type_ || !float64_type_) {
            throw std::runtime_error(
                python_error_string("Obtaining NumPy functions failed"));
        }
    }

    std::vector<double> dot_float64_tile(
        const std::uint32_t* left,
        std::uint64_t left_rows,
        std::uint64_t inner,
        const unsigned char* right,
        std::uint64_t right_cols) {
        if (left_rows > static_cast<std::uint64_t>(PY_SSIZE_T_MAX)
            || inner > static_cast<std::uint64_t>(PY_SSIZE_T_MAX)
            || right_cols > static_cast<std::uint64_t>(PY_SSIZE_T_MAX)) {
            throw std::overflow_error("NumPy dimension exceeds Py_ssize_t");
        }
        if (left_rows > std::numeric_limits<std::uint64_t>::max() / inner
            || inner > std::numeric_limits<std::uint64_t>::max() / right_cols
            || left_rows > std::numeric_limits<std::uint64_t>::max() / right_cols) {
            throw std::overflow_error("NumPy matrix element count overflow");
        }
        const std::uint64_t left_count = left_rows * inner;
        const std::uint64_t right_count = inner * right_cols;
        const std::uint64_t result_count = left_rows * right_cols;
        if (left_count > static_cast<std::uint64_t>(PY_SSIZE_T_MAX)
                / sizeof(std::uint32_t)
            || right_count > static_cast<std::uint64_t>(PY_SSIZE_T_MAX)
            || result_count > std::numeric_limits<std::size_t>::max()) {
            throw std::overflow_error("NumPy matrix byte size is too large");
        }

        PyObjectHolder left_memory(PyMemoryView_FromMemory(
            reinterpret_cast<char*>(const_cast<std::uint32_t*>(left)),
            static_cast<Py_ssize_t>(left_count * sizeof(std::uint32_t)),
            PyBUF_READ));
        PyObjectHolder right_memory(PyMemoryView_FromMemory(
            reinterpret_cast<char*>(const_cast<unsigned char*>(right)),
            static_cast<Py_ssize_t>(right_count), PyBUF_READ));
        if (!left_memory || !right_memory) {
            throw std::runtime_error(
                python_error_string("PyMemoryView_FromMemory failed"));
        }

        PyObjectHolder left_flat(PyObject_CallFunctionObjArgs(
            frombuffer_.get(), left_memory.get(), uint32_type_.get(), nullptr));
        PyObjectHolder right_flat(PyObject_CallFunctionObjArgs(
            frombuffer_.get(), right_memory.get(), uint8_type_.get(), nullptr));
        if (!left_flat || !right_flat) {
            throw std::runtime_error(
                python_error_string("numpy.frombuffer failed"));
        }

        PyObjectHolder left_shape(Py_BuildValue(
            "(KK)", static_cast<unsigned long long>(left_rows),
            static_cast<unsigned long long>(inner)));
        PyObjectHolder right_shape(Py_BuildValue(
            "(KK)", static_cast<unsigned long long>(inner),
            static_cast<unsigned long long>(right_cols)));
        if (!left_shape || !right_shape) {
            throw std::runtime_error(
                python_error_string("Py_BuildValue(shape) failed"));
        }

        PyObjectHolder left_matrix(PyObject_CallMethod(
            left_flat.get(), "reshape", "O", left_shape.get()));
        PyObjectHolder right_matrix(PyObject_CallMethod(
            right_flat.get(), "reshape", "O", right_shape.get()));
        if (!left_matrix || !right_matrix) {
            throw std::runtime_error(
                python_error_string("NumPy reshape failed"));
        }

        // The actual NumPy arithmetic is explicitly float64.
        PyObjectHolder left_float(PyObject_CallMethod(
            left_matrix.get(), "astype", "O", float64_type_.get()));
        PyObjectHolder right_float(PyObject_CallMethod(
            right_matrix.get(), "astype", "O", float64_type_.get()));
        if (!left_float || !right_float) {
            throw std::runtime_error(
                python_error_string("NumPy astype(float64) failed"));
        }

        PyObjectHolder product(PyObject_CallFunctionObjArgs(
            dot_.get(), left_float.get(), right_float.get(), nullptr));
        if (!product) {
            throw std::runtime_error(
                python_error_string("numpy.dot(float64) failed"));
        }
        PyObjectHolder contiguous(PyObject_CallFunctionObjArgs(
            ascontiguousarray_.get(), product.get(), float64_type_.get(), nullptr));
        if (!contiguous) {
            throw std::runtime_error(
                python_error_string(
                    "numpy.ascontiguousarray(float64) failed"));
        }

        Py_buffer view{};
        if (PyObject_GetBuffer(contiguous.get(), &view, PyBUF_CONTIG_RO) != 0) {
            throw std::runtime_error(
                python_error_string("PyObject_GetBuffer(float64) failed"));
        }
        const std::size_t expected_bytes =
            static_cast<std::size_t>(result_count) * sizeof(double);
        if (view.len != static_cast<Py_ssize_t>(expected_bytes)) {
            PyBuffer_Release(&view);
            throw std::runtime_error(
                "NumPy float64 dot result has an unexpected byte size");
        }
        std::vector<double> output(static_cast<std::size_t>(result_count));
        std::memcpy(output.data(), view.buf, expected_bytes);
        PyBuffer_Release(&view);
        return output;
    }

    std::vector<std::uint32_t> dot_float64_blocked_mod_q(
        const std::uint32_t* left,
        std::uint64_t left_rows,
        std::uint64_t inner,
        const unsigned char* right,
        std::uint64_t right_cols) {
        if (left_rows > std::numeric_limits<std::size_t>::max() / right_cols) {
            throw std::overflow_error("NumPy result matrix is too large");
        }
        std::vector<std::uint32_t> output(
            static_cast<std::size_t>(left_rows * right_cols), 0U);

        for (std::uint64_t column_begin = 0;
             column_begin < right_cols;
             column_begin += kColumnBlock) {
            const std::uint64_t column_count = std::min<std::uint64_t>(
                kColumnBlock, right_cols - column_begin);
            if (left_rows > std::numeric_limits<std::size_t>::max()
                    / column_count) {
                throw std::overflow_error("NumPy output tile is too large");
            }
            std::vector<std::uint32_t> output_tile(
                static_cast<std::size_t>(left_rows * column_count), 0U);

            for (std::uint64_t inner_begin = 0;
                 inner_begin < inner;
                 inner_begin += kInnerBlock) {
                const std::uint64_t inner_count = std::min<std::uint64_t>(
                    kInnerBlock, inner - inner_begin);
                if (left_rows > std::numeric_limits<std::size_t>::max()
                        / inner_count
                    || inner_count > std::numeric_limits<std::size_t>::max()
                        / column_count) {
                    throw std::overflow_error("NumPy input tile is too large");
                }

                std::vector<std::uint32_t> left_tile(
                    static_cast<std::size_t>(left_rows * inner_count));
                for (std::uint64_t row = 0; row < left_rows; ++row) {
                    const std::uint32_t* source = left
                        + static_cast<std::size_t>(row * inner + inner_begin);
                    std::uint32_t* destination = left_tile.data()
                        + static_cast<std::size_t>(row * inner_count);
                    std::memcpy(destination, source,
                                static_cast<std::size_t>(inner_count)
                                    * sizeof(std::uint32_t));
                }

                std::vector<unsigned char> right_tile(
                    static_cast<std::size_t>(inner_count * column_count));
                for (std::uint64_t row = 0; row < inner_count; ++row) {
                    const unsigned char* source = right
                        + static_cast<std::size_t>(
                            (inner_begin + row) * right_cols + column_begin);
                    unsigned char* destination = right_tile.data()
                        + static_cast<std::size_t>(row * column_count);
                    std::memcpy(destination, source,
                                static_cast<std::size_t>(column_count));
                }

                std::vector<double> partial = dot_float64_tile(
                    left_tile.data(), left_rows, inner_count,
                    right_tile.data(), column_count);
                if (partial.size() != output_tile.size()) {
                    throw std::runtime_error(
                        "NumPy float64 partial result size mismatch");
                }

                for (std::size_t i = 0; i < output_tile.size(); ++i) {
                    const double rounded = std::nearbyint(partial[i]);
                    if (!std::isfinite(rounded)
                        || rounded < 0.0
                        || rounded > 4503599627370496.0
                        || std::fabs(partial[i] - rounded) > 0.25) {
                        throw std::runtime_error(
                            "NumPy float64 dot produced a non-exact integer");
                    }
                    const std::uint64_t exact =
                        static_cast<std::uint64_t>(rounded);
                    output_tile[i] += static_cast<std::uint32_t>(exact);
                }
            }

            for (std::uint64_t row = 0; row < left_rows; ++row) {
                std::uint32_t* destination = output.data()
                    + static_cast<std::size_t>(
                        row * right_cols + column_begin);
                const std::uint32_t* source = output_tile.data()
                    + static_cast<std::size_t>(row * column_count);
                std::memcpy(destination, source,
                            static_cast<std::size_t>(column_count)
                                * sizeof(std::uint32_t));
            }
        }
        return output;
    }

    // Deliberately do not call Py_Finalize. Multiple CGuard cases run in one
    // process, and NumPy extension modules need not support reinitialization.
    ~NumPyRuntime() = default;

    PyObjectHolder numpy_;
    PyObjectHolder frombuffer_;
    PyObjectHolder dot_;
    PyObjectHolder ascontiguousarray_;
    PyObjectHolder uint32_type_;
    PyObjectHolder uint8_type_;
    PyObjectHolder float64_type_;
};
paillier_my::BigNum pack_mod_switched_slots(
    const std::uint32_t* values,
    std::size_t count,
    std::uint32_t q_to_r_shift,
    std::uint32_t slot_bits) {
    if (count == 0) {
        return paillier_my::BigNum();
    }
    if (values == nullptr || slot_bits == 0U || slot_bits >= 32U
        || q_to_r_shift + slot_bits != 32U) {
        throw std::invalid_argument("Invalid q->R packing parameters");
    }

    const std::size_t total_bits = count * static_cast<std::size_t>(slot_bits);
    const std::size_t limb_count = (total_bits + 63U) / 64U;
    std::vector<std::uint64_t> limbs(limb_count, 0U);
    const std::uint64_t mask = (1ULL << slot_bits) - 1ULL;

    for (std::size_t slot = 0; slot < count; ++slot) {
        // q=2^32 and R=2^slot_bits, hence floor(x*R/q)=x>>(32-slot_bits).
        const std::uint64_t switched =
            (static_cast<std::uint64_t>(values[slot] >> q_to_r_shift)) & mask;
        const std::size_t bit_offset = slot * static_cast<std::size_t>(slot_bits);
        const std::size_t word = bit_offset / 64U;
        const unsigned shift = static_cast<unsigned>(bit_offset % 64U);

        limbs[word] |= switched << shift;
        if (shift + slot_bits > 64U) {
            limbs[word + 1U] |= switched >> (64U - shift);
        }
    }

    const std::size_t byte_count = (total_bits + 7U) / 8U;
    std::vector<unsigned char> big_endian(byte_count, 0U);
    for (std::size_t little_index = 0; little_index < byte_count; ++little_index) {
        const std::size_t word = little_index / 8U;
        const unsigned shift = static_cast<unsigned>((little_index % 8U) * 8U);
        const unsigned char byte = static_cast<unsigned char>(
            (limbs[word] >> shift) & 0xFFU);
        big_endian[byte_count - 1U - little_index] = byte;
    }
    return paillier_my::BigNum::from_bytes(big_endian.data(), big_endian.size());
}

} // namespace

struct ZipPIRProtocol::RNSContext {
    static constexpr std::uint32_t kPrimeBits = 16U;
    static constexpr std::size_t kPackVectorWidth = 8U;

    std::vector<std::uint32_t> primes;
    std::vector<std::uint32_t> reciprocal32;
    std::vector<std::uint32_t> garner_inverse;
    std::size_t pack_stride = 0;
    std::size_t wire_bytes = 0;

    RNSContext(const paillier_my::PaillierPublicKey& pk,
               std::uint32_t lwe_n,
               std::uint32_t packed_slots,
               std::uint32_t slot_bits,
               std::uint64_t packed_response_count) {
        pack_stride = static_cast<std::size_t>(
            ((packed_response_count + kPackVectorWidth - 1U)
             / kPackVectorWidth) * kPackVectorWidth);
        wire_bytes = static_cast<std::size_t>(
            (BN_num_bits(pk.n.get()) + 7) / 8);

        const int required_bits = static_cast<int>(
            static_cast<std::uint64_t>(packed_slots) * slot_bits
            + static_cast<std::uint64_t>(BN_num_bits(pk.n.get()))
            + ceil_log2_u64(static_cast<std::uint64_t>(lwe_n)) + 2ULL);

        paillier_my::BigNum product(1);
        std::uint32_t candidate = (1U << kPrimeBits) - 1U;
        while (product.bit_length() <= required_bits) {
            while (candidate > (1U << (kPrimeBits - 1U))
                   && !is_prime_u32(candidate)) {
                candidate -= 2U;
            }
            if (candidate <= (1U << (kPrimeBits - 1U))) {
                throw std::runtime_error("Unable to generate enough RNS primes");
            }
            primes.push_back(candidate);
            require_bn(BN_mul_word(product.get(), candidate),
                       "BN_mul_word(RNS product) failed");
            candidate -= 2U;
        }

        reciprocal32.resize(primes.size());
        for (std::size_t i = 0; i < primes.size(); ++i) {
            reciprocal32[i] = static_cast<std::uint32_t>(
                (1ULL << 32) / primes[i]);
        }

        const std::size_t count = primes.size();
        garner_inverse.assign(count * count, 0U);
        for (std::size_t i = 0; i < count; ++i) {
            for (std::size_t j = i + 1U; j < count; ++j) {
                garner_inverse[i * count + j] = inverse_mod_u32(
                    primes[i] % primes[j], primes[j]);
            }
        }
    }

    std::uint32_t reduce_u32(std::uint32_t value,
                             std::size_t prime_index) const noexcept {
        const std::uint64_t quotient =
            (static_cast<std::uint64_t>(value)
             * reciprocal32[prime_index]) >> 32U;
        std::uint32_t remainder = value
            - static_cast<std::uint32_t>(
                quotient * primes[prime_index]);
        const std::uint32_t p = primes[prime_index];
        if (remainder >= p) remainder -= p;
        if (remainder >= p) remainder -= p;
        return remainder;
    }

    std::uint32_t mul_mod(std::uint32_t lhs,
                          std::uint32_t rhs,
                          std::size_t prime_index) const noexcept {
        const std::uint32_t value = static_cast<std::uint32_t>(
            static_cast<std::uint64_t>(lhs) * rhs);
        return reduce_u32(value, prime_index);
    }

#if defined(__AVX2__) || defined(_M_AVX2)
    static __m256i mulhi_epu32_all(__m256i lhs,
                                   __m256i rhs) noexcept {
        const __m256i even_product = _mm256_mul_epu32(lhs, rhs);
        const __m256i odd_product = _mm256_mul_epu32(
            _mm256_srli_epi64(lhs, 32),
            _mm256_srli_epi64(rhs, 32));
        const __m256i even_high = _mm256_srli_epi64(even_product, 32);
        const __m256i odd_high = _mm256_slli_epi64(
            _mm256_srli_epi64(odd_product, 32), 32);
        return _mm256_or_si256(even_high, odd_high);
    }

    static __m256i reduce_epi32(__m256i value,
                                __m256i prime,
                                __m256i reciprocal) noexcept {
        const __m256i quotient = mulhi_epu32_all(value, reciprocal);
        __m256i remainder = _mm256_sub_epi32(
            value, _mm256_mullo_epi32(quotient, prime));
        const __m256i prime_minus_one = _mm256_sub_epi32(
            prime, _mm256_set1_epi32(1));
        for (int correction = 0; correction < 2; ++correction) {
            const __m256i ge = _mm256_cmpgt_epi32(
                remainder, prime_minus_one);
            remainder = _mm256_sub_epi32(
                remainder, _mm256_and_si256(ge, prime));
        }
        return remainder;
    }
#endif

    void convert_big_endian_to_residues(const unsigned char* bytes,
                                        std::size_t byte_count,
                                        std::uint16_t* output) const {
        if (bytes == nullptr || output == nullptr || (byte_count % 2U) != 0U) {
            throw std::invalid_argument("Invalid fixed-width RNS input");
        }
        const std::size_t limb_count = byte_count / 2U;
        const std::size_t count = primes.size();
        std::size_t k = 0;
#if defined(__AVX2__) || defined(_M_AVX2)
        const __m256i radix = _mm256_set1_epi32(1 << 16);
        for (; k + 8U <= count; k += 8U) {
            const __m256i prime = _mm256_loadu_si256(
                reinterpret_cast<const __m256i*>(primes.data() + k));
            const __m256i reciprocal = _mm256_loadu_si256(
                reinterpret_cast<const __m256i*>(reciprocal32.data() + k));
            __m256i residue = _mm256_setzero_si256();
            for (std::size_t limb = 0; limb < limb_count; ++limb) {
                const unsigned char* b = bytes + limb * 2U;
                const std::uint32_t word =
                    (static_cast<std::uint32_t>(b[0]) << 8U)
                    | static_cast<std::uint32_t>(b[1]);
                const __m256i value = _mm256_add_epi32(
                    _mm256_mullo_epi32(residue, radix),
                    _mm256_set1_epi32(static_cast<int>(word)));
                residue = reduce_epi32(value, prime, reciprocal);
            }
            alignas(32) std::uint32_t lanes[8];
            _mm256_store_si256(
                reinterpret_cast<__m256i*>(lanes), residue);
            for (std::size_t lane = 0; lane < 8U; ++lane) {
                output[k + lane] = static_cast<std::uint16_t>(lanes[lane]);
            }
        }
#endif
        for (; k < count; ++k) {
            std::uint32_t residue = 0U;
            for (std::size_t limb = 0; limb < limb_count; ++limb) {
                const unsigned char* b = bytes + limb * 2U;
                const std::uint32_t word =
                    (static_cast<std::uint32_t>(b[0]) << 8U)
                    | static_cast<std::uint32_t>(b[1]);
                const std::uint32_t value = static_cast<std::uint32_t>(
                    (static_cast<std::uint64_t>(residue) << 16U) + word);
                residue = reduce_u32(value, k);
            }
            output[k] = static_cast<std::uint16_t>(residue);
        }
    }

    void convert_many_big_endian_to_prime_major(
        const unsigned char* bytes,
        std::size_t value_count,
        std::size_t byte_count,
        std::uint16_t* output_prime_major) const {
        if (bytes == nullptr || output_prime_major == nullptr
            || value_count == 0U || (byte_count % 2U) != 0U) {
            throw std::invalid_argument("Invalid batched RNS input");
        }
        const std::size_t limb_count = byte_count / 2U;
        const std::size_t count = primes.size();
        std::size_t k = 0;
#if defined(__AVX2__) || defined(_M_AVX2)
        const __m256i radix = _mm256_set1_epi32(1 << 16);
        constexpr std::size_t kValueBatch = 8U;
        for (; k + 8U <= count; k += 8U) {
            const __m256i prime = _mm256_loadu_si256(
                reinterpret_cast<const __m256i*>(primes.data() + k));
            const __m256i reciprocal = _mm256_loadu_si256(
                reinterpret_cast<const __m256i*>(reciprocal32.data() + k));

            for (std::size_t value_base = 0;
                 value_base < value_count; value_base += kValueBatch) {
                const std::size_t active = std::min<std::size_t>(
                    kValueBatch, value_count - value_base);
                __m256i residue[kValueBatch];
                for (std::size_t b = 0; b < active; ++b) {
                    residue[b] = _mm256_setzero_si256();
                }

                for (std::size_t limb = 0; limb < limb_count; ++limb) {
                    for (std::size_t b = 0; b < active; ++b) {
                        const unsigned char* word_bytes = bytes
                            + (value_base + b) * byte_count + limb * 2U;
                        const std::uint32_t word =
                            (static_cast<std::uint32_t>(word_bytes[0]) << 8U)
                            | static_cast<std::uint32_t>(word_bytes[1]);
                        const __m256i value = _mm256_add_epi32(
                            _mm256_mullo_epi32(residue[b], radix),
                            _mm256_set1_epi32(static_cast<int>(word)));
                        residue[b] = reduce_epi32(
                            value, prime, reciprocal);
                    }
                }

                alignas(32) std::uint32_t lanes[8];
                for (std::size_t b = 0; b < active; ++b) {
                    _mm256_store_si256(
                        reinterpret_cast<__m256i*>(lanes), residue[b]);
                    for (std::size_t lane = 0; lane < 8U; ++lane) {
                        output_prime_major[(k + lane) * value_count
                                           + value_base + b]
                            = static_cast<std::uint16_t>(lanes[lane]);
                    }
                }
            }
        }
#endif
        for (; k < count; ++k) {
            const std::uint32_t scalar_radix = 1U << 16;
            for (std::size_t value_index = 0;
                 value_index < value_count; ++value_index) {
                std::uint32_t residue = 0U;
                const unsigned char* value_bytes = bytes
                    + value_index * byte_count;
                for (std::size_t limb = 0; limb < limb_count; ++limb) {
                    const unsigned char* word_bytes = value_bytes + limb * 2U;
                    const std::uint32_t word =
                        (static_cast<std::uint32_t>(word_bytes[0]) << 8U)
                        | static_cast<std::uint32_t>(word_bytes[1]);
                    residue = reduce_u32(static_cast<std::uint32_t>(
                        static_cast<std::uint64_t>(residue) * scalar_radix + word), k);
                }
                output_prime_major[k * value_count + value_index]
                    = static_cast<std::uint16_t>(residue);
            }
        }
    }

    paillier_my::BigNum reconstruct_mod_n_garner(
        const std::uint16_t* residues,
        const paillier_my::PaillierPublicKey& pk) const {
        const std::size_t count = primes.size();
        std::vector<std::uint32_t> coefficient(count, 0U);
        for (std::size_t i = 0; i < count; ++i) {
            coefficient[i] = residues[i];
        }
        for (std::size_t i = 0; i < count; ++i) {
            const std::uint32_t ci = coefficient[i];
            for (std::size_t j = i + 1U; j < count; ++j) {
                const std::uint32_t p = primes[j];
                const std::uint32_t ci_mod = ci % p;
                const std::uint32_t difference = coefficient[j] >= ci_mod
                    ? coefficient[j] - ci_mod
                    : coefficient[j] + p - ci_mod;
                coefficient[j] = mul_mod(
                    difference, garner_inverse[i * count + j], j);
            }
        }

        paillier_my::BigNum exact;
        for (std::size_t i = count; i-- > 0;) {
            require_bn(BN_mul_word(exact.get(), primes[i]),
                       "BN_mul_word(Garner reconstruction) failed");
            require_bn(BN_add_word(exact.get(), coefficient[i]),
                       "BN_add_word(Garner reconstruction) failed");
        }
        paillier_my::BigNum result;
        BNCTXPtr ctx = make_bn_ctx();
        require_bn(BN_nnmod(result.get(), exact.get(), pk.n.get(), ctx.get()),
                   "BN_nnmod(Garner result) failed");
        return result;
    }
};


ZipPIRParameters ZipPIRParameters::create(std::uint64_t record_count_value,
                                          std::size_t record_length_value,
                                          int actual_paillier_modulus_bits) {
    if (record_count_value == 0 || record_length_value == 0) {
        throw std::invalid_argument("N and len must both be positive");
    }
    if (record_length_value > std::numeric_limits<std::uint64_t>::max()
        / record_count_value) {
        throw std::overflow_error("N*len overflows uint64_t");
    }

    ZipPIRParameters result;
    result.record_count = record_count_value;
    result.record_length = record_length_value;
    result.total_plaintexts = record_count_value
        * static_cast<std::uint64_t>(record_length_value);
    result.paillier_bits = actual_paillier_modulus_bits;

    // Let x be the number of records per row.  The matrix is approximately
    // (N/x) by (x*len); the continuous optimum is x=sqrt(N/len).  Searching
    // through twice that neighborhood gives the exact best integer candidate
    // for the dimensions used here while enforcing row_bytes % len == 0.
    const long double root = std::sqrt(
        static_cast<long double>(record_count_value)
        / static_cast<long double>(record_length_value));
    const std::uint64_t max_candidate = std::max<std::uint64_t>(
        1ULL, static_cast<std::uint64_t>(std::ceil(2.0L * root)) + 4ULL);

    bool have_best = false;
    std::uint64_t best_elements = 0;
    std::uint64_t best_rows = 0;
    std::uint64_t best_cols = 0;
    std::uint64_t best_difference = 0;
    std::uint64_t best_padding = 0;
    for (std::uint64_t elements = 1; elements <= max_candidate; ++elements) {
        if (elements > std::numeric_limits<std::uint64_t>::max()
            / static_cast<std::uint64_t>(record_length_value)) {
            break;
        }
        const std::uint64_t rows = ceil_div_u64(record_count_value, elements);
        const std::uint64_t cols = elements
            * static_cast<std::uint64_t>(record_length_value);
        const std::uint64_t difference = rows > cols ? rows - cols : cols - rows;
        const std::uint64_t padding = rows * elements - record_count_value;
        if (!have_best || difference < best_difference
            || (difference == best_difference && padding < best_padding)
            || (difference == best_difference && padding == best_padding
                && std::max(rows, cols) < std::max(best_rows, best_cols))) {
            have_best = true;
            best_elements = elements;
            best_rows = rows;
            best_cols = cols;
            best_difference = difference;
            best_padding = padding;
        }
    }
    if (!have_best) {
        throw std::runtime_error("Unable to choose near-square database dimensions");
    }

    result.elements_per_row = best_elements;
    result.row_count = best_rows;
    result.row_bytes = best_cols;
    result.padded_record_count = best_rows * best_elements;
    result.padding_plaintexts = (result.padded_record_count - record_count_value)
        * static_cast<std::uint64_t>(record_length_value);

    // Binary-secret ZipPIR modulus switching.  For p=2^8 and n=1400:
    //   slot_bits = 2 + log2(p) + ceil(log2(n+1)) = 21,
    //   R = 2^21, and q->R is an 11-bit right shift.
    result.slot_bits = 2U + result.log_p
        + ceil_log2_u64(static_cast<std::uint64_t>(result.lwe_n) + 1ULL);
    if (result.slot_bits >= result.log_q || result.slot_bits >= 32U) {
        throw std::invalid_argument("The modulus-switching target R must be smaller than q");
    }
    result.r_modulus = 1U << result.slot_bits;
    result.q_to_r_shift = result.log_q - result.slot_bits;

    // A packed integer may gain ceil(log2(n+1)) carry bits when the binary
    // secret selects up to n packed H rows. Reserve these bits globally.
    const std::uint32_t safety_bits = ceil_log2_u64(
        static_cast<std::uint64_t>(result.lwe_n) + 1ULL);
    if (actual_paillier_modulus_bits
        <= static_cast<int>(safety_bits + result.slot_bits)) {
        throw std::invalid_argument(
            "Paillier modulus is too small for binary-secret ZipPIR batching");
    }
    result.packed_slots = static_cast<std::uint32_t>(
        (actual_paillier_modulus_bits - safety_bits) / result.slot_bits);
    if (result.packed_slots == 0U) {
        throw std::invalid_argument(
            "No modulus-switched response fits in one Paillier plaintext");
    }
    result.packed_response_count = ceil_div_u64(
        result.row_bytes, result.packed_slots);

    // Same conservative d0 correctness bound used by the ZipPIR reference
    // implementation, now applied to the number of queried database rows.
    const long double max_rows_real = std::ldexp(
        1.0L, static_cast<int>(2 * result.log_q - 4 * result.log_p - 4))
        * std::log(2.0L) / (41.0L * kGaussianSigma * kGaussianSigma);
    if (static_cast<long double>(result.row_count) > max_rows_real) {
        throw std::invalid_argument(
            "The near-square row count exceeds the LWE correctness bound");
    }
    return result;
}

ZipPIRProtocol::ZipPIRProtocol(ZipPIRParameters parameters,
                               std::vector<unsigned char> row_major_database,
                               std::array<unsigned char, 32> database_hash,
                               std::filesystem::path cache_directory)
    : params_(std::move(parameters)),
      db_(std::move(row_major_database)),
      db_hash_(database_hash),
      cache_directory_(std::move(cache_directory)) {
    if (params_.row_count > std::numeric_limits<std::size_t>::max()
        / params_.row_bytes) {
        throw std::overflow_error("Database matrix size overflows size_t");
    }
    const std::size_t expected = static_cast<std::size_t>(
        params_.row_count * params_.row_bytes);
    if (db_.size() != expected) {
        throw std::invalid_argument("Row-major database has an invalid size");
    }
    generate_public_matrix();
}

ZipPIRProtocol::~ZipPIRProtocol() {
    delete rns_;
    rns_ = nullptr;
}

const ZipPIRParameters& ZipPIRProtocol::parameters() const noexcept { return params_; }

double ZipPIRProtocol::client_setup_ms() const noexcept { return client_setup_ms_; }
double ZipPIRProtocol::global_hint_ms() const noexcept { return global_hint_ms_; }
double ZipPIRProtocol::compressed_hint_ms() const noexcept { return compressed_hint_ms_; }
double ZipPIRProtocol::hint_decrypt_ms() const noexcept { return hint_decrypt_ms_; }
double ZipPIRProtocol::client_query_ms() const noexcept { return client_query_ms_; }
double ZipPIRProtocol::client_extract_ms() const noexcept { return client_extract_ms_; }

std::size_t ZipPIRProtocol::paillier_plaintext_bytes() const noexcept {
    return static_cast<std::size_t>((params_.paillier_bits + 7) / 8);
}

std::size_t ZipPIRProtocol::paillier_ciphertext_bytes() const noexcept {
    return 2U * paillier_plaintext_bytes();
}

void ZipPIRProtocol::generate_public_matrix() {
    if (params_.row_count > std::numeric_limits<std::size_t>::max() / params_.lwe_n) {
        throw std::overflow_error("Public matrix size overflows size_t");
    }
    const std::size_t entries = static_cast<std::size_t>(params_.lwe_n)
        * static_cast<std::size_t>(params_.row_count);
    public_a_.resize(entries);
    const auto key = derive_aes_key(params_);
    fill_aes_ctr_stream(reinterpret_cast<unsigned char*>(public_a_.data()),
                        public_a_.size() * sizeof(std::uint32_t), key);
}

void ZipPIRProtocol::client_setup() {
    std::cout << "[1/7] Client setup: generating " << params_.paillier_bits
              << "-bit Paillier key and " << params_.lwe_n
              << " Beck random ciphertexts...\n";
    const auto begin = Clock::now();
    paillier_keys_ = paillier_my::generate_keypair(params_.paillier_bits);
    paillier_ready_ = true;

    delete rns_;
    rns_ = new RNSContext(paillier_keys_.public_key, params_.lwe_n,
                          params_.packed_slots, params_.slot_bits,
                          params_.packed_response_count);
    std::cout << "      Fast RNS basis: " << rns_->primes.size()
              << " primes of about " << RNSContext::kPrimeBits
              << " bits; AVX2/Garner online layout.\n";

    beck_ciphertexts_.clear();
    beck_plaintexts_.clear();
    beck_ciphertexts_.reserve(params_.lwe_n);
    beck_plaintexts_.reserve(params_.lwe_n);
    for (std::uint32_t i = 0; i < params_.lwe_n; ++i) {
        paillier_my::BigNum ciphertext = paillier_my::random_ciphertext(
            paillier_keys_.public_key);
        paillier_my::BigNum plaintext = paillier_my::decrypt(
            paillier_keys_.public_key, paillier_keys_.private_key, ciphertext);
        beck_ciphertexts_.push_back(std::move(ciphertext));
        beck_plaintexts_.push_back(std::move(plaintext));
    }
    client_setup_ms_ = elapsed_ms(begin);
    std::cout << "      Client setup finished in " << std::fixed
              << std::setprecision(6) << client_setup_ms_ << " ms.\n";
}

void ZipPIRProtocol::ensure_rns_context() {
    if (!paillier_ready_) {
        throw std::logic_error("Paillier public key is not loaded");
    }
    if (rns_ == nullptr) {
        rns_ = new RNSContext(paillier_keys_.public_key, params_.lwe_n,
                              params_.packed_slots, params_.slot_bits,
                              params_.packed_response_count);
    }
}

std::size_t ZipPIRProtocol::rns_prime_count() const noexcept {
    return rns_ == nullptr ? 0U : rns_->primes.size();
}

std::size_t ZipPIRProtocol::rns_pack_stride() const noexcept {
    return rns_ == nullptr ? 0U : rns_->pack_stride;
}

std::filesystem::path ZipPIRProtocol::global_hint_cache_path() const {
    std::ostringstream filename;
    filename << "ZipPIR_row_" << params_.record_count << '_'
             << params_.record_length << "_H_Axdb_n" << params_.lwe_n
             << "_pai" << params_.paillier_bits << "_bin_n1400_float64_fastavx2_v9.bin";
    return cache_directory_ / filename.str();
}

bool ZipPIRProtocol::load_global_hint_cache() {
    const auto path = global_hint_cache_path();
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        return false;
    }
    char magic[8] = {0};
    if (!in.read(magic, sizeof(magic)) || std::memcmp(magic, "ZPRFAV09", 8) != 0) {
        return false;
    }

    std::uint64_t record_count = 0, record_length = 0;
    std::uint64_t row_count = 0, row_bytes = 0, elements_per_row = 0;
    std::uint64_t packed_count = 0, hint_count = 0, matrix_seed = 0;
    std::uint32_t lwe_n = 0, slot_bits = 0, q_to_r_shift = 0, packed_slots = 0, fixed_bytes = 0;
    if (!read_u64(in, record_count) || !read_u64(in, record_length)
        || !read_u64(in, row_count) || !read_u64(in, row_bytes)
        || !read_u64(in, elements_per_row) || !read_u32(in, lwe_n)
        || !read_u32(in, slot_bits) || !read_u32(in, q_to_r_shift)
        || !read_u32(in, packed_slots)
        || !read_u64(in, packed_count) || !read_u64(in, matrix_seed)
        || !read_u64(in, hint_count) || !read_u32(in, fixed_bytes)) {
        return false;
    }
    std::array<unsigned char, 32> stored_hash{};
    if (!in.read(reinterpret_cast<char*>(stored_hash.data()), stored_hash.size())) {
        return false;
    }

    const std::uint64_t expected_count = params_.packed_response_count * params_.lwe_n;
    if (record_count != params_.record_count
        || record_length != params_.record_length
        || row_count != params_.row_count || row_bytes != params_.row_bytes
        || elements_per_row != params_.elements_per_row
        || lwe_n != params_.lwe_n || slot_bits != params_.slot_bits
        || q_to_r_shift != params_.q_to_r_shift
        || packed_slots != params_.packed_slots
        || packed_count != params_.packed_response_count
        || matrix_seed != kPublicMatrixSeed || hint_count != expected_count
        || fixed_bytes != paillier_plaintext_bytes() || stored_hash != db_hash_) {
        return false;
    }

    std::vector<unsigned char> bytes(fixed_bytes);
    packed_hint_.clear();
    packed_hint_.reserve(static_cast<std::size_t>(hint_count));
    for (std::uint64_t i = 0; i < hint_count; ++i) {
        if (!in.read(reinterpret_cast<char*>(bytes.data()), bytes.size())) {
            packed_hint_.clear();
            return false;
        }
        packed_hint_.push_back(
            paillier_my::BigNum::from_bytes(bytes.data(), bytes.size()));
    }
    return true;
}

void ZipPIRProtocol::save_global_hint_cache() const {
    std::error_code ec;
    std::filesystem::create_directories(cache_directory_, ec);
    if (ec) {
        throw std::runtime_error("Unable to create ZipPIR cache directory: " + ec.message());
    }
    const auto final_path = global_hint_cache_path();
    const auto temporary_path = final_path.string() + ".tmp";
    std::ofstream out(temporary_path, std::ios::binary | std::ios::trunc);
    if (!out) {
        throw std::runtime_error("Unable to create global-hint cache file");
    }

    out.write("ZPRFAV09", 8);
    write_u64(out, params_.record_count);
    write_u64(out, static_cast<std::uint64_t>(params_.record_length));
    write_u64(out, params_.row_count);
    write_u64(out, params_.row_bytes);
    write_u64(out, params_.elements_per_row);
    write_u32(out, params_.lwe_n);
    write_u32(out, params_.slot_bits);
    write_u32(out, params_.q_to_r_shift);
    write_u32(out, params_.packed_slots);
    write_u64(out, params_.packed_response_count);
    write_u64(out, kPublicMatrixSeed);
    write_u64(out, static_cast<std::uint64_t>(packed_hint_.size()));
    write_u32(out, static_cast<std::uint32_t>(paillier_plaintext_bytes()));
    out.write(reinterpret_cast<const char*>(db_hash_.data()), db_hash_.size());

    for (const auto& value : packed_hint_) {
        const auto bytes = value.to_fixed_bytes(paillier_plaintext_bytes());
        out.write(reinterpret_cast<const char*>(bytes.data()), bytes.size());
    }
    out.flush();
    if (!out) {
        throw std::runtime_error("Writing global-hint cache failed");
    }
    out.close();

    std::filesystem::remove(final_path, ec);
    ec.clear();
    std::filesystem::rename(temporary_path, final_path, ec);
    if (ec) {
        throw std::runtime_error("Unable to finalize global-hint cache: " + ec.message());
    }
}

void ZipPIRProtocol::server_global_hint() {
    if (!paillier_ready_ || rns_ == nullptr) {
        throw std::logic_error("client_setup must run before server_global_hint");
    }
    std::cout << "[2/7] Server global hint: H = A x DB (mod 2^32).\n"
              << "      A  : " << params_.lwe_n << " x " << params_.row_count
              << " (uint32)\n"
              << "      DB : " << params_.row_count << " x " << params_.row_bytes
              << " (uint8, entries in Z_256)\n"
              << "      H  : " << params_.lwe_n << " x " << params_.row_bytes
              << " (uint32)\n";
    const auto begin = Clock::now();
    if (load_global_hint_cache()) {
        std::cout << "      Loaded the packed H cache: "
                  << global_hint_cache_path().string() << "\n";
    } else {
        std::cout << "      No valid H cache. Calling embedded Python 3.13 / blocked NumPy float64 dot...\n";
        std::vector<std::uint32_t> h = NumPyRuntime::instance().dot_u32_u8(
            public_a_.data(), params_.lwe_n, params_.row_count,
            db_.data(), params_.row_bytes);
        const std::uint64_t expected_h = static_cast<std::uint64_t>(params_.lwe_n)
            * params_.row_bytes;
        if (h.size() != expected_h) {
            throw std::runtime_error("NumPy returned an H matrix with wrong dimensions");
        }
        std::cout << "      NumPy float64 A x DB complete (exact blocked integer sums). Modulus-switching every H coefficient\n"
                  << "      from q=2^32 to R=2^" << params_.slot_bits
                  << " before Paillier packing.\n"
                  << "      Operation: H_R = floor(H * R / q) = H >> "
                  << params_.q_to_r_shift << ".\n";

        if (params_.packed_response_count
            > std::numeric_limits<std::size_t>::max() / params_.lwe_n) {
            throw std::overflow_error("Packed hint size overflows size_t");
        }
        packed_hint_.assign(
            static_cast<std::size_t>(params_.packed_response_count) * params_.lwe_n,
            paillier_my::BigNum());

        for (std::uint32_t secret_index = 0;
             secret_index < params_.lwe_n; ++secret_index) {
            const std::uint32_t* h_row = h.data()
                + static_cast<std::size_t>(secret_index) * params_.row_bytes;
            for (std::uint64_t pack = 0;
                 pack < params_.packed_response_count; ++pack) {
                const std::uint64_t start = pack * params_.packed_slots;
                const std::size_t count = static_cast<std::size_t>(
                    std::min<std::uint64_t>(params_.packed_slots,
                                            params_.row_bytes - start));
                packed_hint_[static_cast<std::size_t>(pack) * params_.lwe_n
                             + secret_index]
                    = pack_mod_switched_slots(
                        h_row + start, count, params_.q_to_r_shift,
                        params_.slot_bits);
            }
        }
        h.clear();
        h.shrink_to_fit();
        save_global_hint_cache();
        std::cout << "      Packed H cache saved to: "
                  << global_hint_cache_path().string() << "\n";
    }

    std::cout << "      Converting packed H to the RNS basis for the online phase...\n";
    build_rns_hint();
    global_hint_ms_ = elapsed_ms(begin);
    std::cout << "      Global hint stage finished in " << std::fixed
              << std::setprecision(6) << global_hint_ms_ << " ms.\n";
}

void ZipPIRProtocol::build_rns_hint() {
    ensure_rns_context();
    const std::size_t pack_count = static_cast<std::size_t>(
        params_.packed_response_count);
    if (packed_hint_.size() != pack_count * params_.lwe_n) {
        throw std::logic_error("Packed H has invalid dimensions");
    }

    const std::size_t prime_count = rns_->primes.size();
    const std::size_t stride = rns_->pack_stride;
    const std::size_t n = params_.lwe_n;
    if (prime_count > std::numeric_limits<std::size_t>::max() / n
        || prime_count * n > std::numeric_limits<std::size_t>::max() / stride) {
        throw std::overflow_error("Fast RNS hint size overflows size_t");
    }
    hint_rns_.assign(prime_count * n * stride, 0U);

    // Convert all packs belonging to one secret coordinate in a single AVX2
    // batch.  This amortizes prime loads and loop overhead while keeping the
    // temporary memory bounded independently of the database size.
    const std::size_t fixed_bytes = paillier_plaintext_bytes();
    std::vector<unsigned char> bytes(pack_count * fixed_bytes, 0U);
    std::vector<std::uint16_t> residues(prime_count * pack_count, 0U);

    for (std::uint32_t secret_index = 0;
         secret_index < params_.lwe_n; ++secret_index) {
        for (std::size_t pack = 0; pack < pack_count; ++pack) {
            const std::size_t cell = pack * params_.lwe_n + secret_index;
            packed_hint_[cell].to_fixed_bytes(
                bytes.data() + pack * fixed_bytes, fixed_bytes);
        }
        rns_->convert_many_big_endian_to_prime_major(
            bytes.data(), pack_count, fixed_bytes, residues.data());
        for (std::size_t prime_index = 0;
             prime_index < prime_count; ++prime_index) {
            for (std::size_t pack = 0; pack < pack_count; ++pack) {
                hint_rns_[(prime_index * n + secret_index) * stride + pack]
                    = residues[prime_index * pack_count + pack];
            }
        }
    }
}

void ZipPIRProtocol::save_rns_hint_cache(
    const std::filesystem::path& path) const {
    if (rns_ == nullptr || hint_rns_.empty()) {
        throw std::logic_error("RNS hint is not ready");
    }
    std::error_code ec;
    std::filesystem::create_directories(path.parent_path(), ec);
    if (ec) {
        throw std::runtime_error(
            "Unable to create RNS-cache directory: " + ec.message());
    }
    const std::filesystem::path temporary = path.string() + ".tmp";
    std::ofstream out(temporary, std::ios::binary | std::ios::trunc);
    if (!out) {
        throw std::runtime_error("Unable to create RNS-hint cache");
    }
    out.write("ZPRNSF09", 8);
    write_u64(out, params_.record_count);
    write_u64(out, static_cast<std::uint64_t>(params_.record_length));
    write_u64(out, params_.row_count);
    write_u64(out, params_.row_bytes);
    write_u32(out, params_.lwe_n);
    write_u32(out, params_.slot_bits);
    write_u64(out, params_.packed_response_count);
    write_u64(out, static_cast<std::uint64_t>(rns_->pack_stride));
    write_u64(out, static_cast<std::uint64_t>(rns_->primes.size()));
    write_u64(out, static_cast<std::uint64_t>(hint_rns_.size()));
    out.write(reinterpret_cast<const char*>(db_hash_.data()), db_hash_.size());
    for (std::uint32_t prime : rns_->primes) {
        write_u32(out, prime);
    }
    out.write(reinterpret_cast<const char*>(hint_rns_.data()),
              static_cast<std::streamsize>(
                  hint_rns_.size() * sizeof(std::uint16_t)));
    out.flush();
    if (!out) {
        throw std::runtime_error("Writing RNS-hint cache failed");
    }
    out.close();
    std::filesystem::remove(path, ec);
    ec.clear();
    std::filesystem::rename(temporary, path, ec);
    if (ec) {
        throw std::runtime_error(
            "Unable to finalize RNS-hint cache: " + ec.message());
    }
}

bool ZipPIRProtocol::load_rns_hint_cache(
    const std::filesystem::path& path) {
    ensure_rns_context();
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        return false;
    }
    char magic[8] = {0};
    if (!in.read(magic, sizeof(magic))
        || std::memcmp(magic, "ZPRNSF09", 8) != 0) {
        return false;
    }
    std::uint64_t record_count = 0, record_length = 0;
    std::uint64_t row_count = 0, row_bytes = 0;
    std::uint64_t packed_count = 0, pack_stride = 0;
    std::uint64_t prime_count = 0, residue_count = 0;
    std::uint32_t lwe_n = 0, slot_bits = 0;
    if (!read_u64(in, record_count) || !read_u64(in, record_length)
        || !read_u64(in, row_count) || !read_u64(in, row_bytes)
        || !read_u32(in, lwe_n) || !read_u32(in, slot_bits)
        || !read_u64(in, packed_count) || !read_u64(in, pack_stride)
        || !read_u64(in, prime_count) || !read_u64(in, residue_count)) {
        return false;
    }
    std::array<unsigned char, 32> stored_hash{};
    if (!in.read(reinterpret_cast<char*>(stored_hash.data()),
                 stored_hash.size())) {
        return false;
    }
    const std::uint64_t expected_count =
        static_cast<std::uint64_t>(rns_->primes.size())
        * params_.lwe_n * rns_->pack_stride;
    if (record_count != params_.record_count
        || record_length != params_.record_length
        || row_count != params_.row_count
        || row_bytes != params_.row_bytes
        || lwe_n != params_.lwe_n || slot_bits != params_.slot_bits
        || packed_count != params_.packed_response_count
        || pack_stride != rns_->pack_stride
        || prime_count != rns_->primes.size()
        || residue_count != expected_count
        || stored_hash != db_hash_) {
        return false;
    }
    for (std::size_t i = 0; i < rns_->primes.size(); ++i) {
        std::uint32_t stored_prime = 0;
        if (!read_u32(in, stored_prime)
            || stored_prime != rns_->primes[i]) {
            return false;
        }
    }
    if (residue_count > std::numeric_limits<std::size_t>::max()) {
        return false;
    }
    hint_rns_.resize(static_cast<std::size_t>(residue_count));
    if (!in.read(reinterpret_cast<char*>(hint_rns_.data()),
                 static_cast<std::streamsize>(
                     hint_rns_.size() * sizeof(std::uint16_t)))) {
        hint_rns_.clear();
        return false;
    }
    return true;
}


void ZipPIRProtocol::server_compressed_hint() {
    if (packed_hint_.empty() || beck_ciphertexts_.size() != params_.lwe_n) {
        throw std::logic_error("Global hint and client setup must be ready");
    }
    std::cout << "[3/7] Server offline compression: encrypted packed H x ckr.\n"
              << "      Matrix: " << params_.packed_response_count << " x "
              << params_.lwe_n << " Paillier plaintext exponents.\n";
    const auto begin = Clock::now();
    compressed_hint_ciphertexts_.assign(
        static_cast<std::size_t>(params_.packed_response_count),
        paillier_my::BigNum(1));

    BNCTXPtr ctx = make_bn_ctx();
    BN_MONT_CTX* raw_mont = BN_MONT_CTX_new();
    if (raw_mont == nullptr) {
        throw paillier_my::OpenSSLError("BN_MONT_CTX_new failed");
    }
    std::unique_ptr<BN_MONT_CTX, decltype(&BN_MONT_CTX_free)> mont(
        raw_mont, BN_MONT_CTX_free);
    require_bn(BN_MONT_CTX_set(mont.get(),
                               paillier_keys_.public_key.n_squared.get(), ctx.get()),
               "BN_MONT_CTX_set failed");

    paillier_my::BigNum power;
    paillier_my::BigNum product;
    for (std::uint64_t pack = 0; pack < params_.packed_response_count; ++pack) {
        require_bn(BN_one(product.get()), "BN_one failed");
        for (std::uint32_t j = 0; j < params_.lwe_n; ++j) {
            const auto& exponent = packed_hint_[
                static_cast<std::size_t>(pack) * params_.lwe_n + j];
            if (exponent.is_zero()) {
                continue;
            }
            require_bn(BN_mod_exp_mont(power.get(), beck_ciphertexts_[j].get(),
                                       exponent.get(),
                                       paillier_keys_.public_key.n_squared.get(),
                                       ctx.get(), mont.get()),
                       "BN_mod_exp_mont(compressed hint) failed");
            require_bn(BN_mod_mul(product.get(), product.get(), power.get(),
                                  paillier_keys_.public_key.n_squared.get(), ctx.get()),
                       "BN_mod_mul(compressed hint) failed");
        }
        compressed_hint_ciphertexts_[static_cast<std::size_t>(pack)] = product;
    }
    compressed_hint_ms_ = elapsed_ms(begin);
    std::cout << "      Compressed hint finished in " << std::fixed
              << std::setprecision(6) << compressed_hint_ms_ << " ms.\n";
}

void ZipPIRProtocol::client_decrypt_hint() {
    if (compressed_hint_ciphertexts_.size() != params_.packed_response_count) {
        throw std::logic_error("Compressed hint is not ready");
    }
    std::cout << "[4/7] Client offline step: decrypting "
              << params_.packed_response_count << " compressed hint ciphertexts...\n";
    const auto begin = Clock::now();
    decrypted_hint_plaintexts_.clear();
    decrypted_hint_plaintexts_.reserve(compressed_hint_ciphertexts_.size());
    for (const auto& ciphertext : compressed_hint_ciphertexts_) {
        decrypted_hint_plaintexts_.push_back(paillier_my::decrypt(
            paillier_keys_.public_key, paillier_keys_.private_key, ciphertext));
    }
    hint_decrypt_ms_ = elapsed_ms(begin);
    std::cout << "      Hint decryption finished in " << std::fixed
              << std::setprecision(6) << hint_decrypt_ms_ << " ms.\n";
}

ZipPIRQuery ZipPIRProtocol::client_query_row(std::uint64_t selected_row) {
    if (selected_row >= params_.row_count) {
        throw std::out_of_range("selected_row is outside the database matrix");
    }
    if (beck_plaintexts_.size() != params_.lwe_n || !paillier_ready_) {
        throw std::logic_error("Client setup is not ready");
    }
    std::cout << "[5/7] Client online query: retrieving complete row "
              << selected_row << ".\n"
              << "      s <- {0,1}^" << params_.lwe_n << ".\n"
              << "      qu=-s*A+e+Delta*e_row, dimensions 1 x "
              << params_.row_count << ".\n";
    const auto begin = Clock::now();

    ZipPIRQuery result;
    result.selected_row = selected_row;
    result.secret_bits.resize(params_.lwe_n);
    if (RAND_bytes(result.secret_bits.data(),
                   static_cast<int>(result.secret_bits.size())) != 1) {
        throw paillier_my::OpenSSLError(
            "RAND_bytes(binary LWE secret) failed");
    }
    for (unsigned char& bit : result.secret_bits) {
        bit &= 1U;
    }

    std::vector<std::uint32_t> s_times_a(
        static_cast<std::size_t>(params_.row_count), 0U);
    for (std::uint32_t secret_index = 0;
         secret_index < params_.lwe_n; ++secret_index) {
        if (result.secret_bits[secret_index] == 0U) {
            continue;
        }
        const std::uint32_t* source = public_a_.data()
            + static_cast<std::size_t>(secret_index) * params_.row_count;
        std::size_t column = 0;
#if defined(__AVX2__) || defined(_M_AVX2)
        for (; column + 8U <= params_.row_count; column += 8U) {
            const __m256i lhs = _mm256_loadu_si256(
                reinterpret_cast<const __m256i*>(
                    s_times_a.data() + column));
            const __m256i rhs = _mm256_loadu_si256(
                reinterpret_cast<const __m256i*>(source + column));
            _mm256_storeu_si256(
                reinterpret_cast<__m256i*>(s_times_a.data() + column),
                _mm256_add_epi32(lhs, rhs));
        }
#endif
        for (; column < params_.row_count; ++column) {
            s_times_a[column] += source[column];
        }
    }

    std::uint64_t rng_seed = 0;
    if (RAND_bytes(reinterpret_cast<unsigned char*>(&rng_seed),
                   sizeof(rng_seed)) != 1) {
        throw paillier_my::OpenSSLError("RAND_bytes(noise seed) failed");
    }
    std::mt19937_64 noise_rng(rng_seed);
    std::normal_distribution<double> gaussian(0.0, kGaussianSigma);
    const std::int64_t max_error = static_cast<std::int64_t>(
        std::ceil(kGaussianTail * kGaussianSigma));
    const std::uint32_t delta = 1U << (params_.log_q - params_.log_p);

    result.lwe_query.resize(static_cast<std::size_t>(params_.row_count));
    for (std::uint64_t column = 0;
         column < params_.row_count; ++column) {
        std::int64_t error = static_cast<std::int64_t>(
            std::llround(gaussian(noise_rng)));
        error = std::max(-max_error, std::min(max_error, error));
        std::uint32_t value = 0U
            - s_times_a[static_cast<std::size_t>(column)];
        value += static_cast<std::uint32_t>(error);
        if (column == selected_row) {
            value += delta;
        }
        result.lwe_query[static_cast<std::size_t>(column)] = value;
    }

    // Serialize the offset vector once on the client.  The server consumes this
    // exact fixed-width wire representation directly, replacing 1400*k calls
    // to BN_mod_word with one AVX2 residue conversion pass.
    const std::size_t fixed_bytes = paillier_plaintext_bytes();
    if (fixed_bytes > std::numeric_limits<std::size_t>::max() / params_.lwe_n) {
        throw std::overflow_error("Offset wire vector is too large");
    }
    result.offsets.reserve(params_.lwe_n);
    result.offset_bytes_be.resize(fixed_bytes * params_.lwe_n);
    BNCTXPtr ctx = make_bn_ctx();
    for (std::uint32_t j = 0; j < params_.lwe_n; ++j) {
        paillier_my::BigNum secret_value(
            static_cast<std::uint64_t>(result.secret_bits[j]));
        paillier_my::BigNum offset;
        require_bn(BN_mod_sub(
            offset.get(), secret_value.get(), beck_plaintexts_[j].get(),
            paillier_keys_.public_key.n.get(), ctx.get()),
            "BN_mod_sub(query offset) failed");
        offset.to_fixed_bytes(
            result.offset_bytes_be.data()
                + static_cast<std::size_t>(j) * fixed_bytes,
            fixed_bytes);
        result.offsets.push_back(std::move(offset));
    }

    client_query_ms_ = elapsed_ms(begin);
    std::cout << "      Query generation and fixed-width serialization finished in "
              << std::fixed << std::setprecision(6)
              << client_query_ms_ << " ms.\n";
    return result;
}


std::vector<paillier_my::BigNum>
ZipPIRProtocol::multiply_query_by_database_and_pack(
    const std::vector<std::uint32_t>& query) const {
    if (query.size() != params_.row_count) {
        throw std::invalid_argument("LWE query has the wrong length");
    }

    // Latency-critical 1xK by KxN kernel.  DB is traversed sequentially and
    // uint32 overflow is exactly arithmetic modulo q=2^32.  This avoids the
    // CPython call, NumPy object construction, dtype dispatch, and result copy
    // that dominated small-database Answer latency.
    std::vector<std::uint32_t> result(
        static_cast<std::size_t>(params_.row_bytes), 0U);
    for (std::uint64_t row = 0; row < params_.row_count; ++row) {
        const std::uint32_t scalar = query[static_cast<std::size_t>(row)];
        const unsigned char* db_row = db_.data()
            + static_cast<std::size_t>(row * params_.row_bytes);
        std::size_t column = 0;
#if defined(__AVX2__) || defined(_M_AVX2)
        const __m256i scalar_vector = _mm256_set1_epi32(
            static_cast<int>(scalar));
        for (; column + 8U <= params_.row_bytes; column += 8U) {
            const __m128i bytes = _mm_loadl_epi64(
                reinterpret_cast<const __m128i*>(db_row + column));
            const __m256i database_values = _mm256_cvtepu8_epi32(bytes);
            const __m256i product = _mm256_mullo_epi32(
                scalar_vector, database_values);
            const __m256i accumulated = _mm256_add_epi32(
                _mm256_loadu_si256(reinterpret_cast<const __m256i*>(
                    result.data() + column)),
                product);
            _mm256_storeu_si256(
                reinterpret_cast<__m256i*>(result.data() + column),
                accumulated);
        }
#endif
        for (; column < params_.row_bytes; ++column) {
            result[column] += scalar
                * static_cast<std::uint32_t>(db_row[column]);
        }
    }

    std::vector<paillier_my::BigNum> packed(
        static_cast<std::size_t>(params_.packed_response_count));
    for (std::uint64_t pack = 0;
         pack < params_.packed_response_count; ++pack) {
        const std::uint64_t start = pack * params_.packed_slots;
        const std::size_t count = static_cast<std::size_t>(
            std::min<std::uint64_t>(params_.packed_slots,
                                    params_.row_bytes - start));
        packed[static_cast<std::size_t>(pack)] = pack_mod_switched_slots(
            result.data() + start, count, params_.q_to_r_shift,
            params_.slot_bits);
    }
    return packed;
}

std::vector<paillier_my::BigNum>
ZipPIRProtocol::multiply_hint_by_offsets_rns_fast(
    const std::vector<unsigned char>& offset_bytes_be,
    double& offset_to_rns_ms,
    double& dot_ms,
    double& reconstruct_ms) const {
    if (rns_ == nullptr) {
        throw std::logic_error("RNS context is not initialized");
    }
    const std::size_t fixed_bytes = paillier_plaintext_bytes();
    const std::size_t n = params_.lwe_n;
    const std::size_t prime_count = rns_->primes.size();
    const std::size_t stride = rns_->pack_stride;
    const std::size_t pack_count = static_cast<std::size_t>(
        params_.packed_response_count);
    if (offset_bytes_be.size() != n * fixed_bytes) {
        throw std::invalid_argument("Serialized offset vector has wrong size");
    }
    if (hint_rns_.size() != prime_count * n * stride) {
        throw std::logic_error("Fast RNS hint has wrong dimensions");
    }

    auto begin = Clock::now();
    std::vector<std::uint16_t> offset_rns(prime_count * n, 0U);
    rns_->convert_many_big_endian_to_prime_major(
        offset_bytes_be.data(), n, fixed_bytes, offset_rns.data());
    offset_to_rns_ms = elapsed_ms(begin);

    begin = Clock::now();
    std::vector<std::uint16_t> all_residues(
        pack_count * prime_count, 0U);
    for (std::size_t prime_index = 0;
         prime_index < prime_count; ++prime_index) {
        const std::uint32_t prime = rns_->primes[prime_index];
        std::size_t pack = 0;
#if defined(__AVX2__) || defined(_M_AVX2)
        const __m256i prime_vector = _mm256_set1_epi32(
            static_cast<int>(prime));
        const __m256i reciprocal_vector = _mm256_set1_epi32(
            static_cast<int>(rns_->reciprocal32[prime_index]));
        const __m256i prime_minus_one = _mm256_sub_epi32(
            prime_vector, _mm256_set1_epi32(1));
        for (; pack + 8U <= pack_count; pack += 8U) {
            __m256i accumulator = _mm256_setzero_si256();
            for (std::size_t j = 0; j < n; ++j) {
                const std::uint16_t* hint = hint_rns_.data()
                    + (prime_index * n + j) * stride + pack;
                const __m128i hint16 = _mm_loadu_si128(
                    reinterpret_cast<const __m128i*>(hint));
                const __m256i hint32 = _mm256_cvtepu16_epi32(hint16);
                const __m256i offset32 = _mm256_set1_epi32(
                    static_cast<int>(offset_rns[prime_index * n + j]));
                const __m256i product = _mm256_mullo_epi32(
                    hint32, offset32);
                const __m256i reduced_product = RNSContext::reduce_epi32(
                    product, prime_vector, reciprocal_vector);
                accumulator = _mm256_add_epi32(
                    accumulator, reduced_product);
                const __m256i ge = _mm256_cmpgt_epi32(
                    accumulator, prime_minus_one);
                accumulator = _mm256_sub_epi32(
                    accumulator, _mm256_and_si256(ge, prime_vector));
            }
            alignas(32) std::uint32_t lanes[8];
            _mm256_store_si256(
                reinterpret_cast<__m256i*>(lanes), accumulator);
            for (std::size_t lane = 0; lane < 8U; ++lane) {
                all_residues[(pack + lane) * prime_count + prime_index]
                    = static_cast<std::uint16_t>(lanes[lane]);
            }
        }
#endif
        for (; pack < pack_count; ++pack) {
            std::uint32_t accumulator = 0U;
            for (std::size_t j = 0; j < n; ++j) {
                const std::uint32_t hint = hint_rns_[
                    (prime_index * n + j) * stride + pack];
                const std::uint32_t offset = offset_rns[
                    prime_index * n + j];
                const std::uint32_t product = rns_->reduce_u32(
                    static_cast<std::uint32_t>(
                        static_cast<std::uint64_t>(hint) * offset),
                    prime_index);
                accumulator += product;
                if (accumulator >= prime) accumulator -= prime;
            }
            all_residues[pack * prime_count + prime_index]
                = static_cast<std::uint16_t>(accumulator);
        }
    }
    dot_ms = elapsed_ms(begin);

    begin = Clock::now();
    std::vector<paillier_my::BigNum> answer;
    answer.reserve(pack_count);
    for (std::size_t pack = 0; pack < pack_count; ++pack) {
        answer.push_back(rns_->reconstruct_mod_n_garner(
            all_residues.data() + pack * prime_count,
            paillier_keys_.public_key));
    }
    reconstruct_ms = elapsed_ms(begin);
    return answer;
}

ZipPIRServerResponse ZipPIRProtocol::server_answer(
    const ZipPIRQuery& query) {
    if (query.lwe_query.size() != params_.row_count
        || query.offset_bytes_be.size()
            != params_.lwe_n * paillier_plaintext_bytes()) {
        throw std::invalid_argument("ZipPIR query has invalid dimensions");
    }
    ensure_rns_context();
    std::cout << "[6/7] Fast server online response.\n"
              << "      1) AVX2 qu(1 x " << params_.row_count << ") * DB("
              << params_.row_count << " x " << params_.row_bytes << ").\n"
              << "      2) fixed-width offsets -> " << rns_->primes.size()
              << "-prime RNS without BN_mod_word.\n"
              << "      3) AVX2 packed-H * offset and Garner reconstruction.\n";

    ZipPIRServerResponse response;
    auto begin = Clock::now();
    std::vector<paillier_my::BigNum> first =
        multiply_query_by_database_and_pack(query.lwe_query);
    response.query_times_db_ms = elapsed_ms(begin);

    begin = Clock::now();
    response.packed_plaintexts = multiply_hint_by_offsets_rns_fast(
        query.offset_bytes_be,
        response.offset_to_rns_ms,
        response.hint_rns_dot_ms,
        response.rns_reconstruct_ms);

    BNCTXPtr ctx = make_bn_ctx();
    for (std::size_t i = 0;
         i < response.packed_plaintexts.size(); ++i) {
        require_bn(BN_mod_add(
            response.packed_plaintexts[i].get(),
            response.packed_plaintexts[i].get(), first[i].get(),
            paillier_keys_.public_key.n.get(), ctx.get()),
            "BN_mod_add(server response) failed");
    }
    response.hint_times_offset_ms = elapsed_ms(begin);

    std::cout << "      qu*DB + packing          = " << std::fixed
              << std::setprecision(6) << response.query_times_db_ms << " ms\n"
              << "      offset bytes -> RNS      = "
              << response.offset_to_rns_ms << " ms\n"
              << "      RNS matrix-vector product= "
              << response.hint_rns_dot_ms << " ms\n"
              << "      Garner reconstruct + add = "
              << response.rns_reconstruct_ms << " ms\n"
              << "      H*offset total           = "
              << response.hint_times_offset_ms << " ms\n";
    return response;
}


std::uint8_t ZipPIRProtocol::finalize_slot(
    std::uint32_t slot) const noexcept {
    const std::uint32_t rounding =
        params_.r_modulus / (2U * kPlaintextModulus);
    const std::uint32_t adjusted =
        (slot + rounding) & (params_.r_modulus - 1U);
    return static_cast<std::uint8_t>(
        (static_cast<std::uint64_t>(adjusted) * kPlaintextModulus)
        / params_.r_modulus);
}

std::vector<unsigned char> ZipPIRProtocol::client_extract_full_row(
    const ZipPIRServerResponse& response) const {
    if (decrypted_hint_plaintexts_.size() != params_.packed_response_count
        || response.packed_plaintexts.size() != params_.packed_response_count) {
        throw std::logic_error("Client hint or server response is not ready");
    }
    std::cout << "[7/7] Client extraction: combining the offline hint and online response,\n"
              << "      then decoding all " << params_.row_bytes
              << " bytes in the selected row.\n";
    const auto begin = Clock::now();
    std::vector<unsigned char> decoded(
        static_cast<std::size_t>(params_.row_bytes), 0);
    BNCTXPtr ctx = make_bn_ctx();

    for (std::uint64_t pack = 0; pack < params_.packed_response_count; ++pack) {
        paillier_my::BigNum combined;
        require_bn(BN_mod_add(
            combined.get(),
            decrypted_hint_plaintexts_[static_cast<std::size_t>(pack)].get(),
            response.packed_plaintexts[static_cast<std::size_t>(pack)].get(),
            paillier_keys_.public_key.n.get(), ctx.get()),
            "BN_mod_add(client extract) failed");
        for (std::uint32_t slot = 0; slot < params_.packed_slots; ++slot) {
            const std::uint64_t output = pack * params_.packed_slots + slot;
            if (output >= params_.row_bytes) {
                break;
            }
            const BN_ULONG low = BN_mod_word(
                combined.get(), params_.r_modulus);
            if (low == static_cast<BN_ULONG>(-1)) {
                throw paillier_my::OpenSSLError(
                    "BN_mod_word(client R-slot) failed");
            }
            decoded[static_cast<std::size_t>(output)] =
                finalize_slot(static_cast<std::uint32_t>(low));
            require_bn(BN_rshift(combined.get(), combined.get(),
                                 static_cast<int>(params_.slot_bits)),
                       "BN_rshift(client extract) failed");
        }
    }
    client_extract_ms_ = elapsed_ms(begin);
    std::cout << "      Full-row extraction finished in " << std::fixed
              << std::setprecision(6) << client_extract_ms_ << " ms.\n";
    return decoded;
}

std::array<unsigned char, 32> sha256_bytes(
    const std::vector<unsigned char>& data) {
    std::array<unsigned char, 32> digest{};
    SHA256(data.data(), data.size(), digest.data());
    return digest;
}

} // namespace zippir
