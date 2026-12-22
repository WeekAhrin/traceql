#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

namespace traceql {

    struct CryptoHeuristicHit {
        std::string_view name;
        std::string_view detail;
        size_t offset{0};
    };

    namespace crypto_heuristics_data {
        // Canonical AES S-Box (full 256 bytes for slice / reverse / XOR-mask detection).
        inline constexpr std::array<uint8_t, 256> kAesSboxFull = {{
            0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
            0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
            0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
            0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
            0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
            0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
            0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
            0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
            0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
            0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
            0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
            0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
            0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
            0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
            0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
            0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
        }};

        inline constexpr std::array<uint8_t, 16> kAesSboxReversed16 = {{
            0x16, 0xbb, 0x54, 0xb0, 0x0f, 0x2d, 0x99, 0x41, 0x68, 0x42, 0xe6, 0xbf, 0x0d, 0x89, 0xa1, 0x8c,
        }};
    } // namespace crypto_heuristics_data

    /// @brief Returns true if a 256-byte window is a non-trivial bijection (permutation of 0..255).
    [[nodiscard]] inline bool isNonTrivialBijection256(std::span<const uint8_t> win) noexcept {
        if (win.size() < 256) {
            return false;
        }
        // Fast reject: arithmetic progression (x+c, 255-x, a*x+c mod 256) or repeated bytes in first 16.
        const uint8_t diff = static_cast<uint8_t>(win[1] - win[0]);
        bool is_linear = true;
        for (size_t i = 2; i < 8; ++i) {
            if (static_cast<uint8_t>(win[i] - win[i - 1]) != diff) {
                is_linear = false;
                break;
            }
        }
        if (is_linear) {
            return false;
        }
        uint64_t seen[4] = {0, 0, 0, 0};
        for (size_t i = 0; i < 256; ++i) {
            const uint8_t v = win[i];
            const uint64_t bit = uint64_t{1} << (v & 63u);
            uint64_t &word = seen[v >> 6];
            if ((word & bit) != 0) {
                return false;
            }
            word |= bit;
        }
        return true;
    }

    /// @brief Scans raw bytes for non-trivial 256-byte S-Box permutations,
    ///        O(1) 1-byte XOR-masked AES S-Boxes, and reversed/partial AES S-Box prefixes.
    [[nodiscard]] inline std::vector<CryptoHeuristicHit> scanSBoxHeuristics(std::span<const uint8_t> data,
                                                                            size_t max_hits = 8) {
        std::vector<CryptoHeuristicHit> hits;
        // 1. Reversed AES S-Box prefix (16 bytes) and partial 12-byte prefix.
        const auto &rev = crypto_heuristics_data::kAesSboxReversed16;
        const auto &full = crypto_heuristics_data::kAesSboxFull;
        if (data.size() >= 12) {
            bool found_rev = false;
            bool found_part = false;
            for (size_t i = 0; i + 12 <= data.size() && hits.size() < max_hits; ++i) {
                if (!found_rev && i + 16 <= data.size() && data[i] == rev[0]) {
                    bool ok = true;
                    for (size_t k = 1; k < 16; ++k) {
                        if (data[i + k] != rev[k]) {
                            ok = false;
                            break;
                        }
                    }
                    if (ok) {
                        hits.push_back({"AES-SBox-Reversed", "Reversed 16-byte AES S-Box prefix", i});
                        found_rev = true;
                    }
                }
                if (!found_part && data[i] == full[0]) {
                    bool ok = true;
                    for (size_t k = 1; k < 12; ++k) {
                        if (data[i + k] != full[k]) {
                            ok = false;
                            break;
                        }
                    }
                    if (ok) {
                        // Only report partial if it doesn't match full 16-byte signature (handled by crypto_constants).
                        bool full16 = (i + 16 <= data.size());
                        if (full16) {
                            for (size_t k = 12; k < 16; ++k) {
                                if (data[i + k] != full[k]) {
                                    full16 = false;
                                    break;
                                }
                            }
                        }
                        if (!full16) {
                            hits.push_back({"AES-SBox-Partial", "Partial 12-byte AES S-Box prefix", i});
                            found_part = true;
                        }
                    }
                }
            }
        }

        // 2. Full 256-byte bijective S-Box scan (step 16 on large files for speed).
        const size_t step = (data.size() > 64u * 1024u) ? 16u : 1u;
        for (size_t i = 0; i + 256 <= data.size() && hits.size() < max_hits; i += step) {
            const std::span<const uint8_t> win(data.data() + i, 256);
            if (!isNonTrivialBijection256(win)) {
                continue;
            }
            // O(1) check for 1-byte XOR-masked AES S-Box (bijection is XOR-invariant).
            const uint8_t mask = static_cast<uint8_t>(win[0] ^ full[0]);
            bool aes_xor = (mask != 0);
            for (size_t k = 1; k < 16 && aes_xor; ++k) {
                if (static_cast<uint8_t>(win[k] ^ mask) != full[k]) {
                    aes_xor = false;
                }
            }
            if (aes_xor) {
                hits.push_back({"AES-SBox-XOR-Masked", "256-byte permutation matching XOR-masked AES S-Box", i});
            } else {
                // Skip unmasked exact AES S-Box (already reported by exact signature scanner).
                bool exact_aes = true;
                for (size_t k = 0; k < 16; ++k) {
                    if (win[k] != full[k]) {
                        exact_aes = false;
                        break;
                    }
                }
                if (!exact_aes) {
                    hits.push_back({"SBox-Bijection-256", "Non-trivial 256-byte permutation (possible custom S-Box)", i});
                }
            }
            i += 255 - (step - 1);
        }
        return hits;
    }

    /// @brief Scans raw binary bytes for AES S-Box stored as wide uint16_t/uint32_t elements
    ///        (e.g. 63 00 00 00 7c 00 00 00 ...).
    [[nodiscard]] inline std::vector<CryptoHeuristicHit> scanWideStridedSBox(std::span<const uint8_t> data,
                                                                             size_t max_hits = 4) {
        std::vector<CryptoHeuristicHit> hits;
        const auto &full = crypto_heuristics_data::kAesSboxFull;
        for (size_t stride : {size_t{2}, size_t{4}}) {
            const size_t span_len = 16u * stride;
            if (data.size() < span_len) {
                continue;
            }
            for (size_t i = 0; i + span_len <= data.size() && hits.size() < max_hits; ++i) {
                if (data[i] != full[0] || data[i + 1] != 0 || data[i + stride] != full[1]) {
                    continue;
                }
                bool ok = true;
                for (size_t k = 0; k < 16 && ok; ++k) {
                    if (data[i + k * stride] != full[k]) {
                        ok = false;
                        break;
                    }
                    for (size_t z = 1; z < stride; ++z) {
                        if (data[i + k * stride + z] != 0) {
                            ok = false;
                            break;
                        }
                    }
                }
                if (ok) {
                    hits.push_back({"AES-SBox-Wide",
                                    stride == 2 ? "AES S-Box stored as uint16_t array"
                                                : "AES S-Box stored as uint32_t array",
                                    i});
                    i += span_len - 1;
                }
            }
        }
        return hits;
    }

    /// @brief If a raw array consists of fixed-stride (2/4/8 byte LE) elements all < 256,
    ///        packs their low bytes into a dense vector (catches uint32_t/uint16_t S-Boxes).
    [[nodiscard]] inline std::vector<uint8_t> packLowBytesIfNarrow(std::span<const uint8_t> raw,
                                                                   size_t elem_bytes) {
        if (elem_bytes <= 1 || elem_bytes > 8 || (raw.size() % elem_bytes) != 0) {
            return {};
        }
        const size_t count = raw.size() / elem_bytes;
        if (count < 12) {
            return {};
        }
        std::vector<uint8_t> out;
        out.reserve(count);
        for (size_t i = 0; i < count; ++i) {
            for (size_t b = 1; b < elem_bytes; ++b) {
                if (raw[i * elem_bytes + b] != 0) {
                    return {};
                }
            }
            out.push_back(raw[i * elem_bytes]);
        }
        return out;
    }

} // namespace traceql
