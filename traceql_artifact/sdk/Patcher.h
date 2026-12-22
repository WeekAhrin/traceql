#pragma once

/// @file Patcher.h
/// @brief Safe wildcard pattern scanning, bounded byte patching, and PE checksum helpers.

#include "traceql_artifact/sdk/BinaryImage.h"

#include <cctype>
#include <cstdint>
#include <cstring>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

namespace traceql::artifact {

    struct PatternMask {
        std::vector<uint8_t> bytes;
        std::vector<uint8_t> mask; ///< 0xff = exact match, 0x00 = wildcard ('?' / '??')
    };

    /// @brief Parses an IDA-style hex pattern like "48 89 5C 24 ?? 57" into bytes+mask.
    [[nodiscard]] inline std::optional<PatternMask> parsePattern(std::string_view spec) {
        PatternMask pm;
        size_t i = 0;
        auto hexVal = [](char c) -> int {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return -1;
        };
        while (i < spec.size()) {
            while (i < spec.size() && std::isspace(static_cast<unsigned char>(spec[i]))) ++i;
            if (i >= spec.size()) break;
            if (spec[i] == '?') {
                pm.bytes.push_back(0);
                pm.mask.push_back(0);
                ++i;
                if (i < spec.size() && spec[i] == '?') ++i;
                continue;
            }
            if (i + 1 >= spec.size()) return std::nullopt;
            const int hi = hexVal(spec[i]);
            const int lo = hexVal(spec[i + 1]);
            if (hi < 0 || lo < 0) return std::nullopt;
            pm.bytes.push_back(static_cast<uint8_t>((hi << 4) | lo));
            pm.mask.push_back(0xff);
            i += 2;
        }
        if (pm.bytes.empty()) return std::nullopt;
        return pm;
    }

    /// @brief Finds all occurrences of a PatternMask inside `data`.
    [[nodiscard]] inline std::vector<size_t> findPattern(std::span<const uint8_t> data,
                                                         const PatternMask& pm,
                                                         size_t max_hits = 64) {
        std::vector<size_t> hits;
        const size_t plen = pm.bytes.size();
        if (plen == 0 || data.size() < plen) return hits;
        for (size_t i = 0; i + plen <= data.size(); ++i) {
            bool ok = true;
            for (size_t k = 0; k < plen; ++k) {
                if ((data[i + k] & pm.mask[k]) != (pm.bytes[k] & pm.mask[k])) {
                    ok = false;
                    break;
                }
            }
            if (ok) {
                hits.push_back(i);
                if (hits.size() >= max_hits) break;
            }
        }
        return hits;
    }

    /// @brief Writes bytes at a file offset with strict bounds checking.
    [[nodiscard]] inline bool patchAtOffset(BinaryImage& img, size_t offset,
                                            std::span<const uint8_t> patch) noexcept {
        std::span<uint8_t> raw = img.rawBytesMutable();
        if (offset + patch.size() > raw.size()) return false;
        std::memcpy(raw.data() + offset, patch.data(), patch.size());
        return true;
    }

    /// @brief Translates VA -> file offset and writes bytes with strict bounds checking.
    [[nodiscard]] inline bool patchAtVa(BinaryImage& img, uint64_t va,
                                        std::span<const uint8_t> patch) noexcept {
        const auto off = img.vaToOffset(va);
        if (!off) return false;
        return patchAtOffset(img, *off, patch);
    }

    /// @brief Computes standard Windows PE OptionalHeader CheckSum over raw image bytes.
    [[nodiscard]] inline uint32_t computePeChecksum(std::span<const uint8_t> raw,
                                                    size_t checksum_field_offset) noexcept {
        uint64_t sum = 0;
        const size_t n = raw.size();
        for (size_t i = 0; i + 1 < n; i += 2) {
            if (i == checksum_field_offset || i == checksum_field_offset + 2) continue;
            const uint32_t word = static_cast<uint32_t>(raw[i]) |
                                  (static_cast<uint32_t>(raw[i + 1]) << 8u);
            sum += word;
            sum = (sum & 0xffffu) + (sum >> 16u);
        }
        if ((n & 1u) != 0 && (n - 1) != checksum_field_offset) {
            sum += raw[n - 1];
            sum = (sum & 0xffffu) + (sum >> 16u);
        }
        sum = (sum & 0xffffu) + (sum >> 16u);
        return static_cast<uint32_t>(sum + n);
    }

} // namespace traceql::artifact
