#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace traceql {

    struct CryptoSignature {
        std::string_view name;
        std::string_view category; ///< "cipher", "crypto-hash", "hash", "checksum", "encoding", "prng"
        const uint8_t *bytes;
        size_t length;
    };

    struct CryptoHit {
        std::string_view name;
        std::string_view category;
        size_t file_offset{0};
    };

    namespace crypto_sig_bytes {
        // Ciphers
        inline constexpr uint8_t kAesSbox[] = {0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5,
                                               0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76};
        inline constexpr uint8_t kAesInvSbox[] = {0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38,
                                                  0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb};
        inline constexpr uint8_t kChaChaSigma32[] = "expand 32-byte k";
        inline constexpr uint8_t kChaChaSigma16[] = "expand 16-byte k";
        inline constexpr uint8_t kBlowfishP0LE[] = {0x88, 0x6a, 0x3f, 0x24, 0xd3, 0x08, 0xa3, 0x85};
        inline constexpr uint8_t kTeaDeltaLE[] = {0xb9, 0x79, 0x37, 0x9e};
        inline constexpr uint8_t kSm4FkLE[] = {0xc6, 0xba, 0xb1, 0xa3, 0x50, 0x33, 0xaa, 0x56};
        inline constexpr uint8_t kSipHashInit[] = "somepseudorandom";
        inline constexpr uint8_t kBase64Alpha[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

        // Cryptographic hashes (LE + BE)
        inline constexpr uint8_t kMd5IvLE[] = {0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
                                               0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10};
        inline constexpr uint8_t kMd5IvBE[] = {0x67, 0x45, 0x23, 0x01, 0xef, 0xcd, 0xab, 0x89,
                                               0x98, 0xba, 0xdc, 0xfe, 0x10, 0x32, 0x54, 0x76};
        inline constexpr uint8_t kSha1IvLE[] = {0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
                                                0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
                                                0xf0, 0xe1, 0xd2, 0xc3};
        inline constexpr uint8_t kSha256KLE[] = {0x98, 0x2f, 0x8a, 0x42, 0x91, 0x44, 0x37, 0x71,
                                                 0xcf, 0xfb, 0xc0, 0xb5, 0xa5, 0xdb, 0xb5, 0xe9};
        inline constexpr uint8_t kSha256KBE[] = {0x42, 0x8a, 0x2f, 0x98, 0x71, 0x37, 0x44, 0x91,
                                                 0xb5, 0xc0, 0xfb, 0xcf, 0xe9, 0xb5, 0xdb, 0xa5};
        inline constexpr uint8_t kSha256IvLE[] = {0x67, 0xe6, 0x09, 0x6a, 0x85, 0xae, 0x67, 0xbb};
        inline constexpr uint8_t kSha256IvBE[] = {0x6a, 0x09, 0xe6, 0x67, 0xbb, 0x67, 0xae, 0x85};
        inline constexpr uint8_t kSha512KLE[] = {0x22, 0xae, 0x28, 0xd7, 0x98, 0x2f, 0x8a, 0x42};
        inline constexpr uint8_t kSha512IvLE[] = {0x08, 0xc9, 0xbc, 0xf3, 0x67, 0xe6, 0x09, 0x6a};
        inline constexpr uint8_t kBlake2bIvLE[] = {0x08, 0xc9, 0xbc, 0xf3, 0x67, 0xe6, 0x09, 0x6a,
                                                   0x3b, 0xa7, 0xca, 0x84, 0x85, 0xae, 0x67, 0xbb};
        inline constexpr uint8_t kKeccakRcLE[] = {0x8b, 0x80, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00};

        // Non-crypto hashes, checksums, and PRNG/mixer tells
        inline constexpr uint8_t kFnv1a64PrimeLE[] = {0xb3, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00};
        inline constexpr uint8_t kFnv1a64OffsetLE[] = {0x25, 0x23, 0x22, 0x84, 0xe4, 0x9c, 0xf2, 0xcb};
        inline constexpr uint8_t kFnv1a32PrimeLE[] = {0x93, 0x01, 0x00, 0x01};
        inline constexpr uint8_t kFnv1a32OffsetLE[] = {0xc5, 0x9d, 0x1c, 0x81};
        inline constexpr uint8_t kCrc32PolyLE[] = {0x20, 0x83, 0xb8, 0xed};
        inline constexpr uint8_t kCrc32cPolyLE[] = {0x78, 0x3b, 0xf6, 0x82};
        inline constexpr uint8_t kMurmur3C1LE[] = {0x51, 0x2d, 0x9e, 0xcc};
        inline constexpr uint8_t kXxh64Prime1LE[] = {0x87, 0xca, 0xeb, 0x85, 0xb1, 0x79, 0x37, 0x9e};
        inline constexpr uint8_t kSplitMixGoldenLE[] = {0x15, 0x7c, 0x4a, 0x7f, 0xb9, 0x79, 0x37, 0x9e};
        inline constexpr uint8_t kSplitMixM1LE[] = {0xb9, 0xe5, 0xe4, 0x1c, 0x6d, 0x47, 0x58, 0xbf};
        inline constexpr uint8_t kSplitMixM2LE[] = {0xeb, 0x11, 0x31, 0x13, 0xbb, 0x49, 0xd0, 0x94};
        inline constexpr uint8_t kPcgLcgMultLE[] = {0x2d, 0x7f, 0x95, 0x4c, 0x2d, 0xf4, 0x51, 0x58};
    } // namespace crypto_sig_bytes

    inline constexpr std::array<CryptoSignature, 32> kCryptoSignatures = {{
        {"AES-SBox", "cipher", crypto_sig_bytes::kAesSbox, sizeof(crypto_sig_bytes::kAesSbox)},
        {"AES-InvSBox", "cipher", crypto_sig_bytes::kAesInvSbox, sizeof(crypto_sig_bytes::kAesInvSbox)},
        {"ChaCha20/Salsa20-32", "cipher", crypto_sig_bytes::kChaChaSigma32, 16},
        {"ChaCha20/Salsa20-16", "cipher", crypto_sig_bytes::kChaChaSigma16, 16},
        {"Blowfish-P", "cipher", crypto_sig_bytes::kBlowfishP0LE, sizeof(crypto_sig_bytes::kBlowfishP0LE)},
        {"TEA/XTEA-Delta", "cipher", crypto_sig_bytes::kTeaDeltaLE, sizeof(crypto_sig_bytes::kTeaDeltaLE)},
        {"SM4-FK", "cipher", crypto_sig_bytes::kSm4FkLE, sizeof(crypto_sig_bytes::kSm4FkLE)},
        {"Base64-Alphabet", "encoding", crypto_sig_bytes::kBase64Alpha, 64},
        {"SipHash-Key", "crypto-hash", crypto_sig_bytes::kSipHashInit, 16},
        {"MD5-IV-LE", "crypto-hash", crypto_sig_bytes::kMd5IvLE, sizeof(crypto_sig_bytes::kMd5IvLE)},
        {"MD5-IV-BE", "crypto-hash", crypto_sig_bytes::kMd5IvBE, sizeof(crypto_sig_bytes::kMd5IvBE)},
        {"SHA1-IV-LE", "crypto-hash", crypto_sig_bytes::kSha1IvLE, sizeof(crypto_sig_bytes::kSha1IvLE)},
        {"SHA256-K-LE", "crypto-hash", crypto_sig_bytes::kSha256KLE, sizeof(crypto_sig_bytes::kSha256KLE)},
        {"SHA256-K-BE", "crypto-hash", crypto_sig_bytes::kSha256KBE, sizeof(crypto_sig_bytes::kSha256KBE)},
        {"SHA256-IV-LE", "crypto-hash", crypto_sig_bytes::kSha256IvLE, sizeof(crypto_sig_bytes::kSha256IvLE)},
        {"SHA256-IV-BE", "crypto-hash", crypto_sig_bytes::kSha256IvBE, sizeof(crypto_sig_bytes::kSha256IvBE)},
        {"SHA512-K-LE", "crypto-hash", crypto_sig_bytes::kSha512KLE, sizeof(crypto_sig_bytes::kSha512KLE)},
        {"SHA512-IV-LE", "crypto-hash", crypto_sig_bytes::kSha512IvLE, sizeof(crypto_sig_bytes::kSha512IvLE)},
        {"BLAKE2b-IV-LE", "crypto-hash", crypto_sig_bytes::kBlake2bIvLE, sizeof(crypto_sig_bytes::kBlake2bIvLE)},
        {"SHA3/Keccak-RC-LE", "crypto-hash", crypto_sig_bytes::kKeccakRcLE, sizeof(crypto_sig_bytes::kKeccakRcLE)},
        {"FNV1a-64-Prime", "hash", crypto_sig_bytes::kFnv1a64PrimeLE, sizeof(crypto_sig_bytes::kFnv1a64PrimeLE)},
        {"FNV1a-64-Offset", "hash", crypto_sig_bytes::kFnv1a64OffsetLE, sizeof(crypto_sig_bytes::kFnv1a64OffsetLE)},
        {"FNV1a-32-Prime", "hash", crypto_sig_bytes::kFnv1a32PrimeLE, sizeof(crypto_sig_bytes::kFnv1a32PrimeLE)},
        {"FNV1a-32-Offset", "hash", crypto_sig_bytes::kFnv1a32OffsetLE, sizeof(crypto_sig_bytes::kFnv1a32OffsetLE)},
        {"CRC32-IEEE", "checksum", crypto_sig_bytes::kCrc32PolyLE, sizeof(crypto_sig_bytes::kCrc32PolyLE)},
        {"CRC32C-Castagnoli", "checksum", crypto_sig_bytes::kCrc32cPolyLE, sizeof(crypto_sig_bytes::kCrc32cPolyLE)},
        {"Murmur3-C1", "hash", crypto_sig_bytes::kMurmur3C1LE, sizeof(crypto_sig_bytes::kMurmur3C1LE)},
        {"XXH64-Prime1", "hash", crypto_sig_bytes::kXxh64Prime1LE, sizeof(crypto_sig_bytes::kXxh64Prime1LE)},
        {"SplitMix64-Golden", "prng", crypto_sig_bytes::kSplitMixGoldenLE, sizeof(crypto_sig_bytes::kSplitMixGoldenLE)},
        {"SplitMix64-M1", "prng", crypto_sig_bytes::kSplitMixM1LE, sizeof(crypto_sig_bytes::kSplitMixM1LE)},
        {"SplitMix64-M2", "prng", crypto_sig_bytes::kSplitMixM2LE, sizeof(crypto_sig_bytes::kSplitMixM2LE)},
        {"PCG/LCG-Mult", "prng", crypto_sig_bytes::kPcgLcgMultLE, sizeof(crypto_sig_bytes::kPcgLcgMultLE)},
    }};

    /// @brief Scans raw binary bytes for known cryptographic/hash/PRNG constants.
    [[nodiscard]] inline std::vector<CryptoHit> scanCryptoConstants(std::span<const uint8_t> data,
                                                                    size_t max_hits_per_sig = 8) {
        std::vector<CryptoHit> hits;
        for (const CryptoSignature &sig : kCryptoSignatures) {
            if (sig.length == 0 || data.size() < sig.length) {
                continue;
            }
            size_t found = 0;
            for (size_t i = 0; i + sig.length <= data.size(); ++i) {
                if (data[i] == sig.bytes[0] && std::memcmp(data.data() + i, sig.bytes, sig.length) == 0) {
                    hits.push_back({sig.name, sig.category, i});
                    if (++found >= max_hits_per_sig) {
                        break;
                    }
                    i += sig.length - 1;
                }
            }
        }
        return hits;
    }

    /// @brief Checks whether a 64-bit integer constant matches a well-known crypto/hash/PRNG constant.
    [[nodiscard]] inline std::string_view identifyKnownCryptoConstant(uint64_t val) noexcept {
        switch (val) {
        case 0x100000001b3ULL:
            return "FNV1a-64-Prime";
        case 0xcbf29ce484222325ULL:
            return "FNV1a-64-Offset";
        case 0x01000193ULL:
            return "FNV1a-32-Prime";
        case 0x811c9dc5ULL:
            return "FNV1a-32-Offset";
        case 0xedb88320ULL:
            return "CRC32-IEEE";
        case 0x82f63b78ULL:
            return "CRC32C-Castagnoli";
        case 0x9e3779b9ULL:
            return "TEA/XTEA-Delta";
        case 0x9e3779b97f4a7c15ULL:
            return "SplitMix64-Golden";
        case 0xbf58476d1ce4e5b9ULL:
            return "SplitMix64-M1";
        case 0x94d049bb133111ebULL:
            return "SplitMix64-M2";
        case 0x5851f42d4c957f2dULL:
            return "PCG/LCG-Mult";
        case 0x9e3779b185ebca87ULL:
            return "XXH64-Prime1";
        case 0xc2b2ae3d27d4eb4fULL:
            return "XXH64-Prime2";
        case 0xcc9e2d51ULL:
            return "Murmur3-C1";
        case 0x1b873593ULL:
            return "Murmur3-C2";
        case 0x428a2f98ULL:
            return "SHA256-K0";
        case 0x6a09e667ULL:
            return "SHA256-IV0";
        case 0x67452301ULL:
            return "MD5/SHA1-IV0";
        case 0x736f6d6570736575ULL:
            return "SipHash-IV0";
        default:
            return {};
        }
    }

} // namespace traceql
