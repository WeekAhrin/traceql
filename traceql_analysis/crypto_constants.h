#pragma once

#include "traceql_analysis/endian.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace traceql {

    struct CryptoSignature {
        std::string_view name;
        std::string_view category; ///< "cipher", "crypto-hash", "hash", "checksum", "encoding", "ecc", "prng"
        const uint8_t *bytes;
        size_t length;
        bool check_endian_orders{true}; ///< False for raw byte tables / ASCII alphabets.
    };

    struct CryptoHit {
        std::string_view name;
        std::string_view category;
        size_t file_offset{0};
        endian::EndianOrder order{endian::EndianOrder::Little};
        bool xor_masked{false};
    };

    [[nodiscard]] constexpr std::string_view endianOrderLabel(endian::EndianOrder order) noexcept {
        switch (order) {
        case endian::EndianOrder::Little:
            return "LE";
        case endian::EndianOrder::Big:
            return "BE";
        case endian::EndianOrder::WordSwap32:
            return "WordSwap32";
        case endian::EndianOrder::HalfSwap16:
            return "HalfSwap16";
        case endian::EndianOrder::PdpMiddle:
            return "PDP";
        }
        return "LE";
    }

    namespace crypto_sig_bytes {
        // Ciphers (raw byte tables & ASCII)
        inline constexpr uint8_t kAesSbox[] = {0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5,
                                               0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76};
        inline constexpr uint8_t kAesInvSbox[] = {0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38,
                                                  0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb};
        inline constexpr uint8_t kAesRcon[] = {0x8d, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40,
                                               0x80, 0x1b, 0x36, 0x6c, 0xd8, 0xab, 0x4d, 0x9a};
        inline constexpr uint8_t kAesTe0LE[] = {0xa5, 0x63, 0x63, 0xc6, 0x84, 0x7c, 0x7c, 0xf8,
                                                0x99, 0x77, 0x77, 0xee, 0x8d, 0x7b, 0x7b, 0xf6};
        inline constexpr uint8_t kAesTe1LE[] = {0x63, 0x63, 0xc6, 0xa5, 0x7c, 0x7c, 0xf8, 0x84,
                                                0x77, 0x77, 0xee, 0x99, 0x7b, 0x7b, 0xf6, 0x8d};
        inline constexpr uint8_t kAesTd0LE[] = {0x50, 0xa7, 0xf4, 0x51, 0x53, 0x65, 0x41, 0x7e,
                                                0xc3, 0xa4, 0x17, 0x1a, 0x96, 0x5e, 0x27, 0x3a};
        inline constexpr uint8_t kChaChaSigma32[] = "expand 32-byte k";
        inline constexpr uint8_t kChaChaSigma16[] = "expand 16-byte k";
        inline constexpr uint8_t kTwofishQ0[] = {0xa9, 0x67, 0xb3, 0xe8, 0x04, 0xfd, 0xa3, 0x76,
                                                 0x9a, 0x92, 0x80, 0x78, 0xe4, 0xdd, 0xd1, 0x38};
        inline constexpr uint8_t kWhirlpoolC0[] = {0x18, 0x18, 0x60, 0x18, 0xc0, 0x78, 0x30, 0xd8,
                                                   0xd8, 0x30, 0x78, 0xc0, 0x18, 0x60, 0x18, 0x18};
        inline constexpr uint8_t kSipHashInit[] = "somepseudorandom";

        // Ciphers (word-aligned — auto-matched across LE / BE / WordSwap32 / HalfSwap16 / PDP)
        inline constexpr uint8_t kBlowfishP0LE[] = {0x88, 0x6a, 0x3f, 0x24, 0xd3, 0x08, 0xa3, 0x85};
        inline constexpr uint8_t kTeaDeltaLE[] = {0xb9, 0x79, 0x37, 0x9e};
        inline constexpr uint8_t kRc5P32LE[] = {0x63, 0x51, 0xe1, 0xb7};
        inline constexpr uint8_t kSm4FkLE[] = {0xc6, 0xba, 0xb1, 0xa3, 0x50, 0x33, 0xaa, 0x56};
        inline constexpr uint8_t kSm4Fk2LE[] = {0x97, 0x91, 0x7d, 0x67, 0xdc, 0x22, 0x70, 0xb2};
        inline constexpr uint8_t kSm4Ck0LE[] = {0x15, 0x0e, 0x07, 0x00, 0x31, 0x2a, 0x23, 0x1c};
        inline constexpr uint8_t kCamelliaSigmaLE[] = {0x8b, 0x90, 0xcc, 0x3b, 0x7f, 0x66, 0x9e, 0xa0,
                                                       0xb2, 0x73, 0xaa, 0x4c, 0x58, 0xe8, 0x7a, 0xb6};
        inline constexpr uint8_t kChaChaWordsLE[] = {0x65, 0x78, 0x70, 0x61, 0x6e, 0x64, 0x20, 0x33,
                                                     0x32, 0x2d, 0x62, 0x79, 0x74, 0x65, 0x20, 0x6b};

        // Encodings (ASCII)
        inline constexpr uint8_t kBase64Alpha[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        inline constexpr uint8_t kBase64UrlAlpha[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        inline constexpr uint8_t kBase64HalfLo[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef";
        inline constexpr uint8_t kBase64HalfHi[] = "ghijklmnopqrstuvwxyz0123456789+/";
        inline constexpr uint8_t kBase32Alpha[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        inline constexpr uint8_t kBase58Alpha[] = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

        // Cryptographic hashes (canonical LE — BE/PDP/WordSwap32 handled automatically by endian.h)
        inline constexpr uint8_t kMd5IvLE[] = {0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
                                               0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10};
        inline constexpr uint8_t kSha1IvLE[] = {0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
                                                0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
                                                0xf0, 0xe1, 0xd2, 0xc3};
        inline constexpr uint8_t kSha224IvLE[] = {0xd8, 0x9e, 0x05, 0xc1, 0x07, 0xd5, 0x7c, 0x36};
        inline constexpr uint8_t kSha256KLE[] = {0x98, 0x2f, 0x8a, 0x42, 0x91, 0x44, 0x37, 0x71,
                                                 0xcf, 0xfb, 0xc0, 0xb5, 0xa5, 0xdb, 0xb5, 0xe9};
        inline constexpr uint8_t kSha256IvLE[] = {0x67, 0xe6, 0x09, 0x6a, 0x85, 0xae, 0x67, 0xbb};
        inline constexpr uint8_t kSha256Iv0LE[] = {0x67, 0xe6, 0x09, 0x6a};
        inline constexpr uint8_t kSha384IvLE[] = {0xd8, 0x9e, 0x05, 0xc1, 0x5d, 0x9d, 0xbb, 0xcb};
        inline constexpr uint8_t kSha512KLE[] = {0x22, 0xae, 0x28, 0xd7, 0x98, 0x2f, 0x8a, 0x42};
        inline constexpr uint8_t kSha512IvLE[] = {0x08, 0xc9, 0xbc, 0xf3, 0x67, 0xe6, 0x09, 0x6a};
        inline constexpr uint8_t kBlake2bIvLE[] = {0x08, 0xc9, 0xbc, 0xf3, 0x67, 0xe6, 0x09, 0x6a,
                                                   0x3b, 0xa7, 0xca, 0x84, 0x85, 0xae, 0x67, 0xbb};
        inline constexpr uint8_t kKeccakRc12LE[] = {0x8b, 0x80, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00};
        inline constexpr uint8_t kKeccakRc2LE[] = {0x8a, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80};
        inline constexpr uint8_t kSm3Tj0LE[] = {0x19, 0x45, 0xcc, 0x79};
        inline constexpr uint8_t kSm3Tj1LE[] = {0x8a, 0x9d, 0x87, 0x7a};
        inline constexpr uint8_t kSipHashIv0LE[] = {0x75, 0x65, 0x73, 0x70, 0x65, 0x6d, 0x6f, 0x73};

        // Non-crypto hashes, checksums & PRNGs
        inline constexpr uint8_t kFnv1a64PrimeLE[] = {0xb3, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00};
        inline constexpr uint8_t kFnv1a64OffsetLE[] = {0x25, 0x23, 0x22, 0x84, 0xe4, 0x9c, 0xf2, 0xcb};
        inline constexpr uint8_t kFnv1a32PrimeLE[] = {0x93, 0x01, 0x00, 0x01};
        inline constexpr uint8_t kFnv1a32OffsetLE[] = {0xc5, 0x9d, 0x1c, 0x81};
        inline constexpr uint8_t kCrc16CcittTblLE[] = {0x00, 0x00, 0x21, 0x10, 0x42, 0x20, 0x63, 0x30};
        inline constexpr uint8_t kCrc32PolyLE[] = {0x20, 0x83, 0xb8, 0xed};
        inline constexpr uint8_t kCrc32TableLE[] = {0x00, 0x00, 0x00, 0x00, 0x96, 0x30, 0x07, 0x77,
                                                    0x2c, 0x61, 0x0e, 0xee, 0xba, 0x51, 0x09, 0x99};
        inline constexpr uint8_t kCrc32cPolyLE[] = {0x78, 0x3b, 0xf6, 0x82};
        inline constexpr uint8_t kCrc64EcmaLE[] = {0x93, 0x36, 0xea, 0xa9, 0xeb, 0xe1, 0xf0, 0x42};
        inline constexpr uint8_t kCrc64EcmaRefLE[] = {0x42, 0x0f, 0x87, 0xd7, 0x95, 0x57, 0x6c, 0xc9};
        inline constexpr uint8_t kMurmur3C1LE[] = {0x51, 0x2d, 0x9e, 0xcc};
        inline constexpr uint8_t kMurmur3C2LE[] = {0x93, 0x35, 0x87, 0x1b};
        inline constexpr uint8_t kMurmur3Fmix1LE[] = {0x6b, 0xca, 0xeb, 0x85};
        inline constexpr uint8_t kMurmur3Fmix2LE[] = {0x35, 0xae, 0xb2, 0xc2};
        inline constexpr uint8_t kMurmur3X64C1LE[] = {0xd5, 0x53, 0x42, 0x11, 0x91, 0x7b, 0xc3, 0x87};
        inline constexpr uint8_t kXxh32Prime1LE[] = {0xb1, 0x79, 0x37, 0x9e};
        inline constexpr uint8_t kXxh32Prime2LE[] = {0x77, 0xca, 0xeb, 0x85};
        inline constexpr uint8_t kXxh64Prime1LE[] = {0x87, 0xca, 0xeb, 0x85, 0xb1, 0x79, 0x37, 0x9e};
        inline constexpr uint8_t kXxh64Prime2LE[] = {0x4f, 0xeb, 0xd4, 0x27, 0x3d, 0xae, 0xb2, 0xc2};
        inline constexpr uint8_t kCityHashK0LE[] = {0x27, 0x31, 0xcb, 0x97, 0x5c, 0xc8, 0xa5, 0xc3};
        inline constexpr uint8_t kCityHashMulLE[] = {0x69, 0x2d, 0x38, 0xeb, 0x08, 0xea, 0xdf, 0x9d};
        inline constexpr uint8_t kWyhashS0LE[] = {0x2f, 0x64, 0xbd, 0x78, 0x64, 0x1d, 0x76, 0xa0};
        inline constexpr uint8_t kSplitMixGoldenLE[] = {0x15, 0x7c, 0x4a, 0x7f, 0xb9, 0x79, 0x37, 0x9e};
        inline constexpr uint8_t kSplitMixM1LE[] = {0xb9, 0xe5, 0xe4, 0x1c, 0x6d, 0x47, 0x58, 0xbf};
        inline constexpr uint8_t kSplitMixM2LE[] = {0xeb, 0x11, 0x31, 0x13, 0xbb, 0x49, 0xd0, 0x94};
        inline constexpr uint8_t kPcgLcgMultLE[] = {0x2d, 0x7f, 0x95, 0x4c, 0x2d, 0xf4, 0x51, 0x58};
        inline constexpr uint8_t kPcgLcgIncLE[] = {0x4f, 0x81, 0x67, 0xf7, 0x7e, 0x7b, 0x05, 0x14};
        inline constexpr uint8_t kMt19937MatrixALE[] = {0xdf, 0xb0, 0x08, 0x99};
        inline constexpr uint8_t kMt19937TemperBLE[] = {0x80, 0x56, 0x2c, 0x9d};

        // ECC curve primes (big-endian prefixes, 16B)
        inline constexpr uint8_t kCurve25519PBE[] = {0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                                                     0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
        inline constexpr uint8_t kSecp256k1PBE[] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                                                    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                                                    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
                                                    0xff, 0xff, 0xff, 0xfe, 0xff, 0xff, 0xfc, 0x2f};
        inline constexpr uint8_t kP256PBE[] = {0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01,
                                               0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                                               0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff,
                                               0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    } // namespace crypto_sig_bytes

    inline constexpr std::array<CryptoSignature, 71> kCryptoSignatures = {{
        // Ciphers (byte/ASCII)
        {"AES-SBox", "cipher", crypto_sig_bytes::kAesSbox, sizeof(crypto_sig_bytes::kAesSbox), false},
        {"AES-InvSBox", "cipher", crypto_sig_bytes::kAesInvSbox, sizeof(crypto_sig_bytes::kAesInvSbox), false},
        {"AES-Rcon", "cipher", crypto_sig_bytes::kAesRcon, sizeof(crypto_sig_bytes::kAesRcon), false},
        {"AES-Te0", "cipher", crypto_sig_bytes::kAesTe0LE, sizeof(crypto_sig_bytes::kAesTe0LE), true},
        {"AES-Te1", "cipher", crypto_sig_bytes::kAesTe1LE, sizeof(crypto_sig_bytes::kAesTe1LE), true},
        {"AES-Td0", "cipher", crypto_sig_bytes::kAesTd0LE, sizeof(crypto_sig_bytes::kAesTd0LE), true},
        {"ChaCha20/Salsa20-32", "cipher", crypto_sig_bytes::kChaChaSigma32, 16, false},
        {"ChaCha20/Salsa20-16", "cipher", crypto_sig_bytes::kChaChaSigma16, 16, false},
        {"ChaCha20-Words", "cipher", crypto_sig_bytes::kChaChaWordsLE, sizeof(crypto_sig_bytes::kChaChaWordsLE), true},
        {"Twofish-q0", "cipher", crypto_sig_bytes::kTwofishQ0, sizeof(crypto_sig_bytes::kTwofishQ0), false},
        {"Whirlpool-C0", "crypto-hash", crypto_sig_bytes::kWhirlpoolC0, sizeof(crypto_sig_bytes::kWhirlpoolC0), false},
        {"Blowfish-P", "cipher", crypto_sig_bytes::kBlowfishP0LE, sizeof(crypto_sig_bytes::kBlowfishP0LE), true},
        {"TEA/XTEA-Delta", "cipher", crypto_sig_bytes::kTeaDeltaLE, sizeof(crypto_sig_bytes::kTeaDeltaLE), true},
        {"RC5/RC6-P32", "cipher", crypto_sig_bytes::kRc5P32LE, sizeof(crypto_sig_bytes::kRc5P32LE), true},
        {"SM4-FK", "cipher", crypto_sig_bytes::kSm4FkLE, sizeof(crypto_sig_bytes::kSm4FkLE), true},
        {"SM4-FK2", "cipher", crypto_sig_bytes::kSm4Fk2LE, sizeof(crypto_sig_bytes::kSm4Fk2LE), true},
        {"SM4-CK", "cipher", crypto_sig_bytes::kSm4Ck0LE, sizeof(crypto_sig_bytes::kSm4Ck0LE), true},
        {"Camellia-Sigma", "cipher", crypto_sig_bytes::kCamelliaSigmaLE, sizeof(crypto_sig_bytes::kCamelliaSigmaLE), true},
        {"SipHash-Key", "crypto-hash", crypto_sig_bytes::kSipHashInit, 16, false},
        {"SipHash-IV0", "crypto-hash", crypto_sig_bytes::kSipHashIv0LE, sizeof(crypto_sig_bytes::kSipHashIv0LE), true},
        // Encodings
        {"Base64-Alphabet", "encoding", crypto_sig_bytes::kBase64Alpha, 64, false},
        {"Base64URL-Alphabet", "encoding", crypto_sig_bytes::kBase64UrlAlpha, 64, false},
        {"Base64-Half-Lo", "encoding", crypto_sig_bytes::kBase64HalfLo, 32, false},
        {"Base64-Half-Hi", "encoding", crypto_sig_bytes::kBase64HalfHi, 32, false},
        {"Base32-Alphabet", "encoding", crypto_sig_bytes::kBase32Alpha, 32, false},
        {"Base58-Alphabet", "encoding", crypto_sig_bytes::kBase58Alpha, 58, false},
        // Crypto hashes
        {"MD4/MD5-IV", "crypto-hash", crypto_sig_bytes::kMd5IvLE, sizeof(crypto_sig_bytes::kMd5IvLE), true},
        {"SHA1/RIPEMD160-IV", "crypto-hash", crypto_sig_bytes::kSha1IvLE, sizeof(crypto_sig_bytes::kSha1IvLE), true},
        {"SHA224-IV", "crypto-hash", crypto_sig_bytes::kSha224IvLE, sizeof(crypto_sig_bytes::kSha224IvLE), true},
        {"SHA256-K", "crypto-hash", crypto_sig_bytes::kSha256KLE, sizeof(crypto_sig_bytes::kSha256KLE), true},
        {"SHA256-IV", "crypto-hash", crypto_sig_bytes::kSha256IvLE, sizeof(crypto_sig_bytes::kSha256IvLE), true},
        {"SHA256-IV0", "crypto-hash", crypto_sig_bytes::kSha256Iv0LE, sizeof(crypto_sig_bytes::kSha256Iv0LE), true},
        {"SHA384-IV", "crypto-hash", crypto_sig_bytes::kSha384IvLE, sizeof(crypto_sig_bytes::kSha384IvLE), true},
        {"SHA512-K", "crypto-hash", crypto_sig_bytes::kSha512KLE, sizeof(crypto_sig_bytes::kSha512KLE), true},
        {"SHA512-IV", "crypto-hash", crypto_sig_bytes::kSha512IvLE, sizeof(crypto_sig_bytes::kSha512IvLE), true},
        {"BLAKE2b-IV", "crypto-hash", crypto_sig_bytes::kBlake2bIvLE, sizeof(crypto_sig_bytes::kBlake2bIvLE), true},
        {"SHA3/Keccak-RC12", "crypto-hash", crypto_sig_bytes::kKeccakRc12LE, sizeof(crypto_sig_bytes::kKeccakRc12LE), true},
        {"SHA3/Keccak-RC2", "crypto-hash", crypto_sig_bytes::kKeccakRc2LE, sizeof(crypto_sig_bytes::kKeccakRc2LE), true},
        {"SM3-Tj0", "crypto-hash", crypto_sig_bytes::kSm3Tj0LE, sizeof(crypto_sig_bytes::kSm3Tj0LE), true},
        {"SM3-Tj1", "crypto-hash", crypto_sig_bytes::kSm3Tj1LE, sizeof(crypto_sig_bytes::kSm3Tj1LE), true},
        // Non-crypto hashes, checksums & PRNGs
        {"FNV1a-64-Prime", "hash", crypto_sig_bytes::kFnv1a64PrimeLE, sizeof(crypto_sig_bytes::kFnv1a64PrimeLE), true},
        {"FNV1a-64-Offset", "hash", crypto_sig_bytes::kFnv1a64OffsetLE, sizeof(crypto_sig_bytes::kFnv1a64OffsetLE), true},
        {"FNV1a-32-Prime", "hash", crypto_sig_bytes::kFnv1a32PrimeLE, sizeof(crypto_sig_bytes::kFnv1a32PrimeLE), true},
        {"FNV1a-32-Offset", "hash", crypto_sig_bytes::kFnv1a32OffsetLE, sizeof(crypto_sig_bytes::kFnv1a32OffsetLE), true},
        {"CRC16-CCITT-Table", "checksum", crypto_sig_bytes::kCrc16CcittTblLE, sizeof(crypto_sig_bytes::kCrc16CcittTblLE), true},
        {"CRC32-IEEE", "checksum", crypto_sig_bytes::kCrc32PolyLE, sizeof(crypto_sig_bytes::kCrc32PolyLE), true},
        {"CRC32-Table", "checksum", crypto_sig_bytes::kCrc32TableLE, sizeof(crypto_sig_bytes::kCrc32TableLE), true},
        {"CRC32C-Castagnoli", "checksum", crypto_sig_bytes::kCrc32cPolyLE, sizeof(crypto_sig_bytes::kCrc32cPolyLE), true},
        {"CRC64-ECMA", "checksum", crypto_sig_bytes::kCrc64EcmaLE, sizeof(crypto_sig_bytes::kCrc64EcmaLE), true},
        {"CRC64-ECMA-Ref", "checksum", crypto_sig_bytes::kCrc64EcmaRefLE, sizeof(crypto_sig_bytes::kCrc64EcmaRefLE), true},
        {"Murmur3-C1", "hash", crypto_sig_bytes::kMurmur3C1LE, sizeof(crypto_sig_bytes::kMurmur3C1LE), true},
        {"Murmur3-C2", "hash", crypto_sig_bytes::kMurmur3C2LE, sizeof(crypto_sig_bytes::kMurmur3C2LE), true},
        {"Murmur3-fmix1", "hash", crypto_sig_bytes::kMurmur3Fmix1LE, sizeof(crypto_sig_bytes::kMurmur3Fmix1LE), true},
        {"Murmur3-fmix2", "hash", crypto_sig_bytes::kMurmur3Fmix2LE, sizeof(crypto_sig_bytes::kMurmur3Fmix2LE), true},
        {"Murmur3-x64-C1", "hash", crypto_sig_bytes::kMurmur3X64C1LE, sizeof(crypto_sig_bytes::kMurmur3X64C1LE), true},
        {"XXH32-Prime1", "hash", crypto_sig_bytes::kXxh32Prime1LE, sizeof(crypto_sig_bytes::kXxh32Prime1LE), true},
        {"XXH32-Prime2", "hash", crypto_sig_bytes::kXxh32Prime2LE, sizeof(crypto_sig_bytes::kXxh32Prime2LE), true},
        {"XXH64-Prime1", "hash", crypto_sig_bytes::kXxh64Prime1LE, sizeof(crypto_sig_bytes::kXxh64Prime1LE), true},
        {"XXH64-Prime2", "hash", crypto_sig_bytes::kXxh64Prime2LE, sizeof(crypto_sig_bytes::kXxh64Prime2LE), true},
        {"CityHash64-K0", "hash", crypto_sig_bytes::kCityHashK0LE, sizeof(crypto_sig_bytes::kCityHashK0LE), true},
        {"CityHash64-Mul", "hash", crypto_sig_bytes::kCityHashMulLE, sizeof(crypto_sig_bytes::kCityHashMulLE), true},
        {"Wyhash-S0", "hash", crypto_sig_bytes::kWyhashS0LE, sizeof(crypto_sig_bytes::kWyhashS0LE), true},
        {"SplitMix64-Golden", "prng", crypto_sig_bytes::kSplitMixGoldenLE, sizeof(crypto_sig_bytes::kSplitMixGoldenLE), true},
        {"SplitMix64-M1", "prng", crypto_sig_bytes::kSplitMixM1LE, sizeof(crypto_sig_bytes::kSplitMixM1LE), true},
        {"SplitMix64-M2", "prng", crypto_sig_bytes::kSplitMixM2LE, sizeof(crypto_sig_bytes::kSplitMixM2LE), true},
        {"PCG/LCG-Mult", "prng", crypto_sig_bytes::kPcgLcgMultLE, sizeof(crypto_sig_bytes::kPcgLcgMultLE), true},
        {"PCG-Inc", "prng", crypto_sig_bytes::kPcgLcgIncLE, sizeof(crypto_sig_bytes::kPcgLcgIncLE), true},
        {"MT19937-MatrixA", "prng", crypto_sig_bytes::kMt19937MatrixALE, sizeof(crypto_sig_bytes::kMt19937MatrixALE), true},
        {"MT19937-TemperB", "prng", crypto_sig_bytes::kMt19937TemperBLE, sizeof(crypto_sig_bytes::kMt19937TemperBLE), true},
        // ECC curve primes
        {"secp256k1-P", "ecc", crypto_sig_bytes::kSecp256k1PBE, sizeof(crypto_sig_bytes::kSecp256k1PBE), false},
        {"P256-P", "ecc", crypto_sig_bytes::kP256PBE, sizeof(crypto_sig_bytes::kP256PBE), false},
    }};

    /// @brief Scans raw binary bytes across all endian orders (and optional 1-byte XOR masking)
    ///        using a lazy 256-bucket first-byte/2-byte-diff index for fast single-pass scanning.
    [[nodiscard]] inline std::vector<CryptoHit> scanCryptoConstants(std::span<const uint8_t> data,
                                                                    size_t max_hits_per_sig = 8,
                                                                    bool check_all_orders = true,
                                                                    bool check_xor_diff = false) {
        struct CompiledPat {
            size_t sig_idx;
            std::vector<uint8_t> bytes;
            endian::EndianOrder order;
            bool is_xor_or_inv;
        };
        struct Index {
            std::array<uint64_t, 1024> exact_bitset{};
            std::array<uint64_t, 1024> xor_bitset{};
            std::array<std::vector<CompiledPat>, 256> exact_buckets;
            std::array<std::vector<size_t>, 256> xor_diff_buckets;
            bool built{false};
        };
        static const Index idx = []() {
            Index out;
            auto setExactKey = [&](const std::vector<uint8_t> &v) {
                const uint16_t key = static_cast<uint16_t>(v[0]) |
                                     static_cast<uint16_t>(static_cast<uint16_t>(v[1]) << 8u);
                out.exact_bitset[key >> 6u] |= (uint64_t{1} << (key & 63u));
            };
            auto encodePat = [](std::span<const uint8_t> pat, endian::EndianOrder order) {
                std::vector<uint8_t> res(pat.size());
                if (pat.size() % 8 == 0 && order == endian::EndianOrder::WordSwap32) {
                    for (size_t off = 0; off < pat.size(); off += 8) {
                        const uint64_t v = endian::applyOrder(endian::readLE64(pat.subspan(off, 8)), order);
                        const auto arr = endian::encodeWithOrder(v, endian::EndianOrder::Little);
                        std::memcpy(res.data() + off, arr.data(), 8);
                    }
                    return res;
                }
                if (pat.size() % 4 == 0) {
                    for (size_t off = 0; off < pat.size(); off += 4) {
                        const uint32_t v = endian::applyOrder(endian::readLE32(pat.subspan(off, 4)), order);
                        const auto arr = endian::encodeWithOrder(v, endian::EndianOrder::Little);
                        std::memcpy(res.data() + off, arr.data(), 4);
                    }
                    return res;
                }
                std::memcpy(res.data(), pat.data(), pat.size());
                return res;
            };
            for (size_t s = 0; s < kCryptoSignatures.size(); ++s) {
                const CryptoSignature &sig = kCryptoSignatures[s];
                if (sig.length < 4) continue;
                const std::span<const uint8_t> pat(sig.bytes, sig.length);
                std::vector<uint8_t> le(pat.begin(), pat.end());
                setExactKey(le);
                out.exact_buckets[le[0]].push_back({s, std::move(le), endian::EndianOrder::Little, false});
                if (sig.length == 4 || sig.length == 8) {
                    std::vector<uint8_t> inv(sig.length);
                    for (size_t k = 0; k < sig.length; ++k) inv[k] = static_cast<uint8_t>(~pat[k]);
                    setExactKey(inv);
                    out.exact_buckets[inv[0]].push_back({s, std::move(inv), endian::EndianOrder::Little, true});
                }
                if (sig.check_endian_orders && (sig.length % 4 == 0)) {
                    const std::array<endian::EndianOrder, 4> alt_orders = {
                        endian::EndianOrder::Big, endian::EndianOrder::HalfSwap16,
                        endian::EndianOrder::PdpMiddle, endian::EndianOrder::WordSwap32};
                    for (endian::EndianOrder o : alt_orders) {
                        if (o == endian::EndianOrder::WordSwap32 && (sig.length % 8 != 0)) continue;
                        std::vector<uint8_t> alt = encodePat(pat, o);
                        if (std::memcmp(alt.data(), pat.data(), sig.length) != 0) {
                            setExactKey(alt);
                            out.exact_buckets[alt[0]].push_back({s, std::move(alt), o, false});
                        }
                    }
                }
                if (sig.length >= 16) {
                    const uint8_t d0 = static_cast<uint8_t>(pat[0] ^ pat[1]);
                    const uint8_t d1 = static_cast<uint8_t>(pat[1] ^ pat[2]);
                    const uint16_t dkey = static_cast<uint16_t>(d0) |
                                          static_cast<uint16_t>(static_cast<uint16_t>(d1) << 8u);
                    out.xor_bitset[dkey >> 6u] |= (uint64_t{1} << (dkey & 63u));
                    out.xor_diff_buckets[d0].push_back(s);
                }
            }
            out.built = true;
            return out;
        }();

        if (data.size() < 4) {
            return {};
        }
        const uint8_t *ptr = data.data();
        const size_t n = data.size();
        const size_t limit = n - 3;

        auto scanRange = [&](size_t begin, size_t end, std::vector<CryptoHit> &out) {
            for (size_t i = begin; i < end; ++i) {
                const uint8_t b0 = ptr[i];
                const uint8_t b1 = ptr[i + 1];
                const uint16_t key = static_cast<uint16_t>(b0) |
                                     static_cast<uint16_t>(static_cast<uint16_t>(b1) << 8u);
                if (idx.exact_bitset[key >> 6u] & (uint64_t{1} << (key & 63u))) {
                    for (const CompiledPat &cp : idx.exact_buckets[b0]) {
                        if (!check_all_orders && cp.order != endian::EndianOrder::Little) continue;
                        const size_t len = cp.bytes.size();
                        if (i + len <= n && b1 == cp.bytes[1] &&
                            std::memcmp(ptr + i, cp.bytes.data(), len) == 0) {
                            const CryptoSignature &sig = kCryptoSignatures[cp.sig_idx];
                            out.push_back({sig.name, sig.category, i, cp.order, cp.is_xor_or_inv});
                        }
                    }
                }
                if (check_xor_diff && i + 16 <= n) {
                    const uint8_t d0 = static_cast<uint8_t>(b0 ^ b1);
                    const uint8_t d1 = static_cast<uint8_t>(b1 ^ ptr[i + 2]);
                    const uint16_t dkey = static_cast<uint16_t>(d0) |
                                          static_cast<uint16_t>(static_cast<uint16_t>(d1) << 8u);
                    if (idx.xor_bitset[dkey >> 6u] & (uint64_t{1} << (dkey & 63u))) {
                        for (size_t s : idx.xor_diff_buckets[d0]) {
                            const CryptoSignature &sig = kCryptoSignatures[s];
                            if (i + sig.length <= n && b1 != sig.bytes[1] &&
                                d1 == static_cast<uint8_t>(sig.bytes[1] ^ sig.bytes[2]) &&
                                endian::matchesXorDifferential(data.subspan(i, sig.length),
                                                               std::span<const uint8_t>(sig.bytes, sig.length))) {
                                out.push_back({sig.name, sig.category, i, endian::EndianOrder::Little, true});
                            }
                        }
                    }
                }
            }
        };

        const unsigned hw = std::thread::hardware_concurrency();
        const size_t num_threads = (n >= 512u * 1024u && hw > 1) ? std::min<size_t>(hw, 8u) : 1u;
        std::vector<CryptoHit> all_hits;
        if (num_threads <= 1) {
            scanRange(0, limit, all_hits);
        } else {
            std::vector<std::vector<CryptoHit>> local(num_threads);
            const size_t chunk = (limit + num_threads - 1) / num_threads;
            {
                std::vector<std::jthread> workers;
                workers.reserve(num_threads);
                for (size_t t = 0; t < num_threads; ++t) {
                    const size_t b = t * chunk;
                    const size_t e = std::min(b + chunk, limit);
                    if (b >= e) break;
                    workers.emplace_back([&, t, b, e]() { scanRange(b, e, local[t]); });
                }
            }
            for (auto &lh : local) {
                all_hits.insert(all_hits.end(), lh.begin(), lh.end());
            }
            std::sort(all_hits.begin(), all_hits.end(),
                      [](const CryptoHit &a, const CryptoHit &b) { return a.file_offset < b.file_offset; });
        }

        // Apply per-signature cap deterministically after sorting.
        std::array<size_t, kCryptoSignatures.size()> counts{};
        std::vector<CryptoHit> hits;
        hits.reserve(all_hits.size());
        for (const CryptoHit &h : all_hits) {
            size_t sig_idx = 0;
            for (; sig_idx < kCryptoSignatures.size(); ++sig_idx) {
                if (kCryptoSignatures[sig_idx].name == h.name) break;
            }
            if (sig_idx < kCryptoSignatures.size()) {
                if (counts[sig_idx] >= max_hits_per_sig) continue;
                ++counts[sig_idx];
            }
            hits.push_back(h);
        }
        return hits;
    }

    /// @brief Exact integer match helper (LE canonical values).
    [[nodiscard]] constexpr std::string_view identifyCryptoScalarExact(uint64_t val) noexcept {
        switch (val) {
        case 0x100000001b3ULL: return "FNV1a-64-Prime";
        case 0xcbf29ce484222325ULL: return "FNV1a-64-Offset";
        case 0x01000193ULL: return "FNV1a-32-Prime";
        case 0x811c9dc5ULL: return "FNV1a-32-Offset";
        case 0xedb88320ULL: return "CRC32-IEEE";
        case 0x82f63b78ULL: return "CRC32C-Castagnoli";
        case 0x42f0e1eba9ea3693ULL: return "CRC64-ECMA";
        case 0xc96c5795d7870f42ULL: return "CRC64-ECMA-Ref";
        case 0x9e3779b9ULL: return "TEA/XTEA-Delta";
        case 0xb7e15163ULL: return "RC5/RC6-P32";
        case 0x9e3779b97f4a7c15ULL: return "SplitMix64-Golden";
        case 0xbf58476d1ce4e5b9ULL: return "SplitMix64-M1";
        case 0x94d049bb133111ebULL: return "SplitMix64-M2";
        case 0x5851f42d4c957f2dULL: return "PCG/LCG-Mult";
        case 0x14057b7ef767814fULL: return "PCG-Inc";
        case 0x9908b0dfULL: return "MT19937-MatrixA";
        case 0x9d2c5680ULL: return "MT19937-TemperB";
        case 0x9e3779b185ebca87ULL: return "XXH64-Prime1";
        case 0xc2b2ae3d27d4eb4fULL: return "XXH64-Prime2";
        case 0x165667b19e3779f9ULL: return "XXH64-Prime3";
        case 0x85ebca77c2b2ae63ULL: return "XXH64-Prime4";
        case 0x9e3779b1ULL: return "XXH32-Prime1";
        case 0x85ebca77ULL: return "XXH32-Prime2";
        case 0xcc9e2d51ULL: return "Murmur3-C1";
        case 0x1b873593ULL: return "Murmur3-C2";
        case 0x85ebca6bULL: return "Murmur3-fmix1";
        case 0xc2b2ae35ULL: return "Murmur3-fmix2";
        case 0x87c37b91114253d5ULL: return "Murmur3-x64-C1";
        case 0x4cf5ad432745937fULL: return "Murmur3-x64-C2";
        case 0xc3a5c85c97cb3127ULL: return "CityHash64-K0";
        case 0x9ddfea08eb382d69ULL: return "CityHash64-Mul";
        case 0xa0761d6478bd642fULL: return "Wyhash-S0";
        case 0x428a2f98ULL: return "SHA256-K0";
        case 0x6a09e667ULL: return "SHA256-IV0";
        case 0xc1059ed8ULL: return "SHA224-IV0";
        case 0x67452301ULL: return "MD4/MD5/SHA1-IV0";
        case 0x79cc4519ULL: return "SM3-Tj0";
        case 0x7a879d8aULL: return "SM3-Tj1";
        case 0x736f6d6570736575ULL: return "SipHash-IV0";
        case 0x646f72616e646f6dULL: return "SipHash-IV1";
        case 0x6a09e667f3bcc908ULL: return "SHA512/BLAKE2b-IV0";
        case 0x428a2f98d728ae22ULL: return "SHA512-K0";
        default: return {};
        }
    }

    /// @brief Checks a 32/64-bit integer constant across endian orders and bitwise NOT (~val).
    [[nodiscard]] constexpr std::string_view identifyKnownCryptoConstant(
        uint64_t val, uint32_t bit_width = 64, endian::EndianOrder *out_order = nullptr,
        bool *out_inverted = nullptr) noexcept {
        if (auto exact = identifyCryptoScalarExact(val); !exact.empty()) {
            if (out_order != nullptr) *out_order = endian::EndianOrder::Little;
            if (out_inverted != nullptr) *out_inverted = false;
            return exact;
        }
        const uint64_t mask = (bit_width >= 64) ? ~uint64_t{0} : ((uint64_t{1} << bit_width) - 1ULL);
        const uint64_t inv = (~val) & mask;
        if (bit_width >= 32) {
            if (auto hit = identifyCryptoScalarExact(inv); !hit.empty()) {
                if (out_order != nullptr) *out_order = endian::EndianOrder::Little;
                if (out_inverted != nullptr) *out_inverted = true;
                return hit;
            }
        }
        if (bit_width == 32) {
            const uint32_t v32 = static_cast<uint32_t>(val);
            for (endian::EndianOrder o : endian::kOrders32) {
                if (o == endian::EndianOrder::Little) continue;
                const uint32_t s = endian::applyOrder(v32, o);
                if (auto hit = identifyCryptoScalarExact(s); !hit.empty()) {
                    if (out_order != nullptr) *out_order = o;
                    if (out_inverted != nullptr) *out_inverted = false;
                    return hit;
                }
            }
        } else if (bit_width == 64) {
            for (endian::EndianOrder o : endian::kOrders64) {
                if (o == endian::EndianOrder::Little) continue;
                const uint64_t s = endian::applyOrder(val, o);
                if (auto hit = identifyCryptoScalarExact(s); !hit.empty()) {
                    if (out_order != nullptr) *out_order = o;
                    if (out_inverted != nullptr) *out_inverted = false;
                    return hit;
                }
            }
        }
        return {};
    }

} // namespace traceql
