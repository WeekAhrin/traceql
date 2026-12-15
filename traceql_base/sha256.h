#pragma once

#include <array>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <sstream>
#include <string>
#include <string_view>

namespace traceql {

    namespace detail {

        inline constexpr std::array<uint32_t, 64> kSha256K = {
            0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U, 0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
            0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U, 0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
            0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU, 0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
            0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U, 0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
            0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U, 0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
            0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U, 0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
            0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U, 0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
            0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U, 0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U};

        constexpr uint32_t rotr32(uint32_t x, uint32_t n) noexcept {
            return (x >> n) | (x << (32U - n));
        }

    } // namespace detail

    /// @brief Incremental SHA-256 hasher with zero external dependencies.
    class Sha256 {
      public:
        Sha256() noexcept {
            reset();
        }

        void reset() noexcept {
            state_ = {0x6a09e667U, 0xbb67ae85U, 0x3c6ef372U, 0xa54ff53aU,
                      0x510e527fU, 0x9b05688cU, 0x1f83d9abU, 0x5be0cd19U};
            bit_len_ = 0;
            buf_len_ = 0;
        }

        void update(const void *data, size_t len) noexcept {
            const auto *bytes = static_cast<const uint8_t *>(data);
            for (size_t i = 0; i < len; ++i) {
                buf_[buf_len_++] = bytes[i];
                if (buf_len_ == 64) {
                    transform(buf_.data());
                    bit_len_ += 512;
                    buf_len_ = 0;
                }
            }
        }

        void update(std::string_view text) noexcept {
            update(text.data(), text.size());
        }

        [[nodiscard]] std::array<uint8_t, 32> digest() noexcept {
            size_t i = buf_len_;
            if (buf_len_ < 56) {
                buf_[i++] = 0x80;
                while (i < 56) {
                    buf_[i++] = 0x00;
                }
            } else {
                buf_[i++] = 0x80;
                while (i < 64) {
                    buf_[i++] = 0x00;
                }
                transform(buf_.data());
                buf_.fill(0);
            }

            bit_len_ += static_cast<uint64_t>(buf_len_) * 8ULL;
            for (int j = 0; j < 8; ++j) {
                buf_[63 - j] = static_cast<uint8_t>((bit_len_ >> (j * 8)) & 0xffU);
            }
            transform(buf_.data());

            std::array<uint8_t, 32> out{};
            for (size_t k = 0; k < 8; ++k) {
                out[k * 4 + 0] = static_cast<uint8_t>((state_[k] >> 24) & 0xffU);
                out[k * 4 + 1] = static_cast<uint8_t>((state_[k] >> 16) & 0xffU);
                out[k * 4 + 2] = static_cast<uint8_t>((state_[k] >> 8) & 0xffU);
                out[k * 4 + 3] = static_cast<uint8_t>(state_[k] & 0xffU);
            }
            return out;
        }

        [[nodiscard]] std::string hexDigest() noexcept {
            const auto bytes = digest();
            std::ostringstream oss;
            oss << std::hex << std::setfill('0');
            for (const uint8_t b : bytes) {
                oss << std::setw(2) << static_cast<unsigned>(b);
            }
            return oss.str();
        }

      private:
        void transform(const uint8_t block[64]) noexcept {
            uint32_t w[64]{};
            for (int i = 0; i < 16; ++i) {
                w[i] = (static_cast<uint32_t>(block[i * 4 + 0]) << 24) |
                       (static_cast<uint32_t>(block[i * 4 + 1]) << 16) |
                       (static_cast<uint32_t>(block[i * 4 + 2]) << 8) |
                       static_cast<uint32_t>(block[i * 4 + 3]);
            }
            for (int i = 16; i < 64; ++i) {
                const uint32_t s0 = detail::rotr32(w[i - 15], 7) ^ detail::rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
                const uint32_t s1 = detail::rotr32(w[i - 2], 17) ^ detail::rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
                w[i] = w[i - 16] + s0 + w[i - 7] + s1;
            }

            uint32_t a = state_[0];
            uint32_t b = state_[1];
            uint32_t c = state_[2];
            uint32_t d = state_[3];
            uint32_t e = state_[4];
            uint32_t f = state_[5];
            uint32_t g = state_[6];
            uint32_t h = state_[7];

            for (int i = 0; i < 64; ++i) {
                const uint32_t s1 = detail::rotr32(e, 6) ^ detail::rotr32(e, 11) ^ detail::rotr32(e, 25);
                const uint32_t ch = (e & f) ^ ((~e) & g);
                const uint32_t temp1 = h + s1 + ch + detail::kSha256K[i] + w[i];
                const uint32_t s0 = detail::rotr32(a, 2) ^ detail::rotr32(a, 13) ^ detail::rotr32(a, 22);
                const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
                const uint32_t temp2 = s0 + maj;

                h = g;
                g = f;
                f = e;
                e = d + temp1;
                d = c;
                c = b;
                b = a;
                a = temp1 + temp2;
            }

            state_[0] += a;
            state_[1] += b;
            state_[2] += c;
            state_[3] += d;
            state_[4] += e;
            state_[5] += f;
            state_[6] += g;
            state_[7] += h;
        }

        std::array<uint32_t, 8> state_{};
        uint64_t bit_len_{0};
        std::array<uint8_t, 64> buf_{};
        size_t buf_len_{0};
    };

    /// @brief Computes lowercase hex SHA-256 of an in-memory string.
    [[nodiscard]] inline std::string sha256Hex(std::string_view text) {
        Sha256 h;
        h.update(text);
        return h.hexDigest();
    }

    /// @brief Computes lowercase hex SHA-256 of a file on disk, or empty string on error.
    [[nodiscard]] inline std::string sha256File(const std::filesystem::path &path) {
        std::ifstream in(path, std::ios::binary);
        if (!in.is_open()) {
            return {};
        }
        Sha256 h;
        std::array<char, 65536> buf{};
        while (in.good()) {
            in.read(buf.data(), static_cast<std::streamsize>(buf.size()));
            const std::streamsize got = in.gcount();
            if (got > 0) {
                h.update(buf.data(), static_cast<size_t>(got));
            }
        }
        return h.hexDigest();
    }

} // namespace traceql
