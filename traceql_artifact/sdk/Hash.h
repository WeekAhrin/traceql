#pragma once

#include "traceql_base/sha256.h"

#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <string>
#include <string_view>

namespace traceql::artifact {

    /// @brief Supported hash algorithms in the TraceQL Artifact SDK.
    enum class HashKind : uint8_t {
        Fnv1a32 = 0,
        Fnv1a64,
        Crc32,
        Murmur3_32,
        Xxh64,
        Djb2,
        Sha256,
    };

    inline constexpr uint32_t kFnvOffset32 = 2166136261u;
    inline constexpr uint32_t kFnvPrime32 = 16777619u;
    inline constexpr uint64_t kFnvOffset64 = 14695981039346656037ULL;
    inline constexpr uint64_t kFnvPrime64 = 1099511628211ULL;

    [[nodiscard]] inline uint32_t fnv1a32(const uint8_t* data, size_t len, uint32_t seed = kFnvOffset32) noexcept {
        uint32_t h = seed;
        for (size_t i = 0; i < len; ++i)
            h = (h ^ data[i]) * kFnvPrime32;
        return h;
    }

    [[nodiscard]] inline uint64_t fnv1a64(const uint8_t* data, size_t len, uint64_t seed = kFnvOffset64) noexcept {
        uint64_t h = seed;
        for (size_t i = 0; i < len; ++i)
            h = (h ^ data[i]) * kFnvPrime64;
        return h;
    }

    [[nodiscard]] inline uint32_t crc32(const uint8_t* data, size_t len, uint32_t seed = 0u) noexcept {
        uint32_t crc = ~seed;
        for (size_t i = 0; i < len; ++i) {
            crc ^= data[i];
            for (int b = 0; b < 8; ++b)
                crc = (crc & 1u) ? ((crc >> 1) ^ 0xEDB88320u) : (crc >> 1);
        }
        return ~crc;
    }

    [[nodiscard]] inline uint32_t djb2(const uint8_t* data, size_t len, uint32_t seed = 5381u) noexcept {
        uint32_t h = seed;
        for (size_t i = 0; i < len; ++i)
            h = ((h << 5) + h) + data[i];
        return h;
    }

    [[nodiscard]] inline uint32_t murmur3_32(const uint8_t* data, size_t len, uint32_t seed = 0u) noexcept {
        auto rotl32 = [](uint32_t x, int r) noexcept { return (x << r) | (x >> (32 - r)); };
        uint32_t h1 = seed;
        constexpr uint32_t c1 = 0xcc9e2d51u;
        constexpr uint32_t c2 = 0x1b873593u;
        const size_t nblocks = len / 4;
        for (size_t i = 0; i < nblocks; ++i) {
            uint32_t k1 = static_cast<uint32_t>(data[i * 4]) |
                          (static_cast<uint32_t>(data[i * 4 + 1]) << 8) |
                          (static_cast<uint32_t>(data[i * 4 + 2]) << 16) |
                          (static_cast<uint32_t>(data[i * 4 + 3]) << 24);
            k1 *= c1;
            k1 = rotl32(k1, 15);
            k1 *= c2;
            h1 ^= k1;
            h1 = rotl32(h1, 13);
            h1 = h1 * 5u + 0xe6546b64u;
        }
        const uint8_t* tail = data + nblocks * 4;
        uint32_t k1 = 0;
        switch (len & 3u) {
        case 3:
            k1 ^= static_cast<uint32_t>(tail[2]) << 16;
            [[fallthrough]];
        case 2:
            k1 ^= static_cast<uint32_t>(tail[1]) << 8;
            [[fallthrough]];
        case 1:
            k1 ^= static_cast<uint32_t>(tail[0]);
            k1 *= c1;
            k1 = rotl32(k1, 15);
            k1 *= c2;
            h1 ^= k1;
        default:
            break;
        }
        h1 ^= static_cast<uint32_t>(len);
        h1 ^= h1 >> 16;
        h1 *= 0x85ebca6bu;
        h1 ^= h1 >> 13;
        h1 *= 0xc2b2ae35u;
        h1 ^= h1 >> 16;
        return h1;
    }

    [[nodiscard]] inline uint64_t xxh64(const uint8_t* data, size_t len, uint64_t seed = 0ULL) noexcept {
        constexpr uint64_t P1 = 11400714785074694791ULL;
        constexpr uint64_t P2 = 14029467366897019727ULL;
        constexpr uint64_t P3 = 1609587929392839161ULL;
        constexpr uint64_t P4 = 9650029242287828579ULL;
        constexpr uint64_t P5 = 2870177450012600261ULL;
        auto rotl64 = [](uint64_t x, int r) noexcept { return (x << r) | (x >> (64 - r)); };
        auto readU64 = [](const uint8_t* p) noexcept {
            return static_cast<uint64_t>(p[0]) | (static_cast<uint64_t>(p[1]) << 8) |
                   (static_cast<uint64_t>(p[2]) << 16) | (static_cast<uint64_t>(p[3]) << 24) |
                   (static_cast<uint64_t>(p[4]) << 32) | (static_cast<uint64_t>(p[5]) << 40) |
                   (static_cast<uint64_t>(p[6]) << 48) | (static_cast<uint64_t>(p[7]) << 56);
        };
        auto readU32 = [](const uint8_t* p) noexcept {
            return static_cast<uint64_t>(p[0]) | (static_cast<uint64_t>(p[1]) << 8) |
                   (static_cast<uint64_t>(p[2]) << 16) | (static_cast<uint64_t>(p[3]) << 24);
        };
        auto round = [&](uint64_t acc, uint64_t input) noexcept {
            acc += input * P2;
            acc = rotl64(acc, 31);
            return acc * P1;
        };
        uint64_t h = 0;
        const uint8_t* p = data;
        const uint8_t* end = data + len;
        if (len >= 32) {
            uint64_t v1 = seed + P1 + P2;
            uint64_t v2 = seed + P2;
            uint64_t v3 = seed;
            uint64_t v4 = seed - P1;
            const uint8_t* limit = end - 32;
            do {
                v1 = round(v1, readU64(p));
                p += 8;
                v2 = round(v2, readU64(p));
                p += 8;
                v3 = round(v3, readU64(p));
                p += 8;
                v4 = round(v4, readU64(p));
                p += 8;
            } while (p <= limit);
            h = rotl64(v1, 1) + rotl64(v2, 7) + rotl64(v3, 12) + rotl64(v4, 18);
            auto merge = [&](uint64_t acc, uint64_t val) noexcept {
                val = round(0, val);
                acc ^= val;
                return acc * P1 + P4;
            };
            h = merge(h, v1);
            h = merge(h, v2);
            h = merge(h, v3);
            h = merge(h, v4);
        } else {
            h = seed + P5;
        }
        h += static_cast<uint64_t>(len);
        while (p + 8 <= end) {
            h ^= round(0, readU64(p));
            h = rotl64(h, 27) * P1 + P4;
            p += 8;
        }
        if (p + 4 <= end) {
            h ^= readU32(p) * P1;
            h = rotl64(h, 23) * P2 + P3;
            p += 4;
        }
        while (p < end) {
            h ^= static_cast<uint64_t>(*p) * P5;
            h = rotl64(h, 11) * P1;
            ++p;
        }
        h ^= h >> 33;
        h *= P2;
        h ^= h >> 29;
        h *= P3;
        h ^= h >> 32;
        return h;
    }

    [[nodiscard]] inline std::string sha256HexBytes(const uint8_t* data, size_t len) {
        return traceql::sha256Hex(std::string_view(reinterpret_cast<const char*>(data), len));
    }

    [[nodiscard]] inline uint64_t computeHash64(HashKind kind, const uint8_t* data, size_t len, uint64_t seed = 0) noexcept {
        switch (kind) {
        case HashKind::Fnv1a32:
            return fnv1a32(data, len, static_cast<uint32_t>(seed));
        case HashKind::Fnv1a64:
            return fnv1a64(data, len, seed == 0 ? kFnvOffset64 : seed);
        case HashKind::Crc32:
            return crc32(data, len, static_cast<uint32_t>(seed));
        case HashKind::Murmur3_32:
            return murmur3_32(data, len, static_cast<uint32_t>(seed));
        case HashKind::Xxh64:
            return xxh64(data, len, seed);
        case HashKind::Djb2:
            return djb2(data, len, seed == 0 ? 5381u : static_cast<uint32_t>(seed));
        case HashKind::Sha256:
            return fnv1a64(data, len, seed == 0 ? kFnvOffset64 : seed);
        }
        return 0;
    }

    /// @brief Constant-free keyed rolling mixer (zero FNV/CRC/XXH/SplitMix/PCG magic constants).
    ///        Derives its multiplier and shift purely from runtime `seed` / `key`.
    [[nodiscard]] inline uint64_t keyedMix64(const uint8_t* data, size_t len, uint64_t seed) noexcept {
        const uint64_t mult = ((seed ^ (seed >> 17)) * ((seed << 5) | 1ULL)) | 1ULL;
        const unsigned shift = 11u + static_cast<unsigned>(seed & 15u);
        uint64_t acc = seed;
        for (size_t i = 0; i < len; ++i) {
            uint64_t mixed = (acc ^ static_cast<uint64_t>(data[i])) * mult;
            acc = mixed ^ (mixed >> shift);
        }
        return acc;
    }

    [[nodiscard]] inline std::string toHex64(uint64_t v) {
        char buf[17]{};
        std::snprintf(buf, sizeof(buf), "%016llx", static_cast<unsigned long long>(v));
        return std::string(buf);
    }

} // namespace traceql::artifact
