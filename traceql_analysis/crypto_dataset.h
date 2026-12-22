#pragma once

#include <array>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <span>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

namespace traceql {

    struct DatasetSignature {
        std::string name;
        std::string category;
        std::vector<uint8_t> bytes;
        uint8_t flags{0}; ///< bit 0: word-aligned (>= 32-bit elements)
    };

    struct DatasetHit {
        std::string_view name;
        std::string_view category;
        size_t file_offset{0};
    };

    class CryptoDataset {
    public:
        static const CryptoDataset &instance() {
            static const CryptoDataset ds = loadDefault();
            return ds;
        }

        [[nodiscard]] bool loaded() const noexcept { return !sigs_.empty(); }
        [[nodiscard]] size_t size() const noexcept { return sigs_.size(); }

        [[nodiscard]] std::vector<DatasetHit> scan(std::span<const uint8_t> data,
                                                   size_t max_hits_per_sig = 4) const {
            std::vector<DatasetHit> hits;
            if (sigs_.empty() || data.size() < 6) {
                return hits;
            }
            std::vector<size_t> counts(sigs_.size(), 0);
            for (size_t i = 0; i + 2 <= data.size(); ++i) {
                const uint16_t key = static_cast<uint16_t>(data[i]) |
                                     static_cast<uint16_t>(static_cast<uint16_t>(data[i + 1]) << 8u);
                for (uint32_t idx = heads_[key]; idx != kEmpty; idx = next_[idx]) {
                    if (counts[idx] >= max_hits_per_sig) {
                        continue;
                    }
                    const auto &sig = sigs_[idx];
                    const size_t n = sig.bytes.size();
                    if (i + n <= data.size() &&
                        std::memcmp(data.data() + i, sig.bytes.data(), n) == 0) {
                        hits.push_back({sig.name, sig.category, i});
                        ++counts[idx];
                    }
                }
            }
            return hits;
        }

    private:
        static constexpr uint32_t kEmpty = 0xffffffffu;

        std::vector<DatasetSignature> sigs_;
        std::array<uint32_t, 65536> heads_{};
        std::vector<uint32_t> next_;

        static uint16_t readU16LE(const uint8_t *p) noexcept {
            return static_cast<uint16_t>(p[0]) | static_cast<uint16_t>(static_cast<uint16_t>(p[1]) << 8u);
        }

        static uint32_t readU32LE(const uint8_t *p) noexcept {
            return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8u) |
                   (static_cast<uint32_t>(p[2]) << 16u) | (static_cast<uint32_t>(p[3]) << 24u);
        }

        static CryptoDataset loadFromFile(const std::filesystem::path &path) {
            CryptoDataset ds;
            ds.heads_.fill(kEmpty);
            std::ifstream ifs(path, std::ios::binary);
            if (!ifs.is_open()) {
                return ds;
            }
            const std::vector<uint8_t> buf((std::istreambuf_iterator<char>(ifs)),
                                           std::istreambuf_iterator<char>());
            if (buf.size() < 12 || std::memcmp(buf.data(), "TQSG", 4) != 0) {
                return ds;
            }
            const uint32_t version = readU32LE(buf.data() + 4);
            const uint32_t count = readU32LE(buf.data() + 8);
            if (version != 1 || count == 0 || count > 200000) {
                return ds;
            }
            size_t pos = 12;
            ds.sigs_.reserve(count);
            ds.next_.reserve(count);
            for (uint32_t i = 0; i < count; ++i) {
                if (pos + 6 > buf.size()) {
                    ds.sigs_.clear();
                    ds.next_.clear();
                    ds.heads_.fill(kEmpty);
                    return ds;
                }
                const uint16_t name_len = readU16LE(buf.data() + pos);
                const uint8_t cat_len = buf[pos + 2];
                const uint16_t data_len = readU16LE(buf.data() + pos + 3);
                const uint8_t flags = buf[pos + 5];
                pos += 6;
                if (pos + name_len + cat_len + data_len > buf.size() || data_len < 2) {
                    ds.sigs_.clear();
                    ds.next_.clear();
                    ds.heads_.fill(kEmpty);
                    return ds;
                }
                DatasetSignature sig;
                sig.name.assign(reinterpret_cast<const char *>(buf.data() + pos), name_len);
                pos += name_len;
                sig.category.assign(reinterpret_cast<const char *>(buf.data() + pos), cat_len);
                pos += cat_len;
                sig.bytes.assign(buf.data() + pos, buf.data() + pos + data_len);
                pos += data_len;
                sig.flags = flags;

                const uint16_t key = readU16LE(sig.bytes.data());
                const uint32_t idx = static_cast<uint32_t>(ds.sigs_.size());
                ds.next_.push_back(ds.heads_[key]);
                ds.heads_[key] = idx;
                ds.sigs_.push_back(std::move(sig));
            }
            return ds;
        }

        static CryptoDataset loadDefault() {
            std::vector<std::filesystem::path> candidates;
#ifdef TRACEQL_DEFAULT_RULES_DIR
            candidates.push_back(std::filesystem::path(TRACEQL_DEFAULT_RULES_DIR).parent_path() /
                                 "crypto" / "signatures.tqsig");
#endif
            candidates.push_back("datasets/crypto/signatures.tqsig");
            candidates.push_back("../datasets/crypto/signatures.tqsig");
            candidates.push_back("third_party/traceql/datasets/crypto/signatures.tqsig");
            for (const auto &p : candidates) {
                std::error_code ec;
                if (std::filesystem::exists(p, ec) && !ec) {
                    CryptoDataset ds = loadFromFile(p);
                    if (ds.loaded()) {
                        return ds;
                    }
                }
            }
            return CryptoDataset{};
        }
    };

} // namespace traceql
