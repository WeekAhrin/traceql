#pragma once

#include "traceql_artifact/sdk/Artifact.h"
#include "traceql_artifact/sdk/FileIO.h"
#include "traceql_artifact/sdk/Hash.h"

#include <cstdint>
#include <cstring>
#include <fstream>
#include <optional>
#include <span>
#include <string>
#include <vector>

#if defined(TRACEQL_HAS_LIEF) && TRACEQL_HAS_LIEF
#include <LIEF/LIEF.hpp>
#endif

namespace traceql::artifact {

    /// @brief Mapped executable/data segment for VA <-> file-offset translation
    ///        across ELF32/64 (Linux/Android), PE32/32+ (Windows), and Mach-O 64 (macOS/iOS).
    struct ImageSegment {
        uint64_t vaddr{0};
        uint64_t file_size{0};
        uint64_t file_offset{0};
        std::string name;
    };

    /// @brief Unified binary reader/patcher exposed by the TraceQL Artifact SDK.
    ///        Uses LIEF when configured with `-DTRACEQL_FETCH_LIEF=ON` (`TRACEQL_HAS_LIEF=1`);
    ///        otherwise uses a built-in zero-dependency ELF32/64, PE32/32+, Mach-O 64 parser.
    class BinaryImage {
      public:
        [[nodiscard]] static std::optional<BinaryImage> open(const std::string& path) {
            std::ifstream ifs(path, std::ios::binary);
            if (!ifs.is_open())
                return std::nullopt;
            BinaryImage img;
            img.path_ = path;
            ifs.seekg(0, std::ios::end);
            const std::streamsize fsz = ifs.tellg();
            if (fsz <= 0) {
                return std::nullopt;
            }
            img.data_.resize(static_cast<size_t>(fsz));
            ifs.seekg(0, std::ios::beg);
            ifs.read(reinterpret_cast<char *>(img.data_.data()), fsz);
            if (!img.parseSegments())
                return std::nullopt;
            return img;
        }

        [[nodiscard]] const std::string& path() const noexcept { return path_; }
        [[nodiscard]] Format format() const noexcept { return format_; }
        [[nodiscard]] size_t size() const noexcept { return data_.size(); }
        [[nodiscard]] const std::vector<ImageSegment>& segments() const noexcept { return segments_; }
        [[nodiscard]] std::span<const uint8_t> rawBytes() const noexcept { return data_; }
        [[nodiscard]] std::span<uint8_t> rawBytesMutable() noexcept { return data_; }

        [[nodiscard]] std::optional<ImageSegment> findSegment(std::string_view name) const {
            for (const ImageSegment& s : segments_) {
                if (s.name == name) return s;
            }
            return std::nullopt;
        }

        [[nodiscard]] std::vector<ImageSegment> executableSegments() const {
            std::vector<ImageSegment> out;
            for (const ImageSegment& s : segments_) {
                if (s.name == ".text" || s.name == "__text" || s.name == ".plt" || s.name == "LOAD_X") {
                    out.push_back(s);
                }
            }
            return out;
        }

        [[nodiscard]] std::vector<ImageSegment> dataSegments() const {
            std::vector<ImageSegment> out;
            for (const ImageSegment& s : segments_) {
                if (s.name == ".rodata" || s.name == ".data" || s.name == "__const" ||
                    s.name == "__data" || s.name == ".rdata") {
                    out.push_back(s);
                }
            }
            return out;
        }
        [[nodiscard]] bool isBackedByLief() const noexcept {
#if defined(TRACEQL_HAS_LIEF) && TRACEQL_HAS_LIEF
            return true;
#else
            return false;
#endif
        }

        [[nodiscard]] uint16_t readU16(size_t off) const noexcept {
            uint16_t v = 0;
            if (off + sizeof(v) <= data_.size())
                std::memcpy(&v, data_.data() + off, sizeof(v));
            return v;
        }
        [[nodiscard]] uint32_t readU32(size_t off) const noexcept {
            uint32_t v = 0;
            if (off + sizeof(v) <= data_.size())
                std::memcpy(&v, data_.data() + off, sizeof(v));
            return v;
        }
        [[nodiscard]] uint64_t readU64(size_t off) const noexcept {
            uint64_t v = 0;
            if (off + sizeof(v) <= data_.size())
                std::memcpy(&v, data_.data() + off, sizeof(v));
            return v;
        }
        void writeU32(size_t off, uint32_t v) noexcept {
            if (off + sizeof(v) <= data_.size())
                std::memcpy(data_.data() + off, &v, sizeof(v));
        }
        void writeU64(size_t off, uint64_t v) noexcept {
            if (off + sizeof(v) <= data_.size())
                std::memcpy(data_.data() + off, &v, sizeof(v));
        }

        [[nodiscard]] std::optional<size_t> vaToOffset(uint64_t va) const noexcept {
            for (const ImageSegment& s : segments_) {
                if (va >= s.vaddr && va < s.vaddr + s.file_size)
                    return static_cast<size_t>(s.file_offset + (va - s.vaddr));
            }
            return std::nullopt;
        }

        [[nodiscard]] std::optional<std::span<const uint8_t>> readVa(uint64_t va, size_t len) const noexcept {
            const auto off = vaToOffset(va);
            if (!off || *off + len > data_.size())
                return std::nullopt;
            return std::span<const uint8_t>(data_.data() + *off, len);
        }

        [[nodiscard]] std::optional<uint64_t> hashVa(uint64_t va, size_t len, uint64_t seed,
                                                     HashKind kind = HashKind::Fnv1a64) const noexcept {
            const auto span = readVa(va, len);
            if (!span)
                return std::nullopt;
            return computeHash64(kind, span->data(), span->size(), seed);
        }

        [[nodiscard]] std::optional<std::string> sha256Va(uint64_t va, size_t len) const {
            const auto span = readVa(va, len);
            if (!span)
                return std::nullopt;
            return sha256HexBytes(span->data(), span->size());
        }

        template <typename Fn>
        void forEachMagicAligned(uint64_t magic, size_t record_size, Fn&& fn) {
            for (size_t off = 0; off + record_size <= data_.size(); off += 8) {
                if (readU64(off) == magic)
                    fn(off);
            }
        }

        [[nodiscard]] bool save() const {
            return writeFileAtomic(path_, data_);
        }

      private:
        bool parseSegments() {
            if (data_.size() < 52)
                return false;
#if defined(TRACEQL_HAS_LIEF) && TRACEQL_HAS_LIEF
            if (auto bin = LIEF::Parser::parse(path_)) {
                for (const LIEF::Section& sec : bin->sections()) {
                    if (sec.size() > 0)
                        segments_.push_back({sec.virtual_address(), sec.size(), sec.offset(), sec.name()});
                }
                if (bin->format() == LIEF::Binary::FORMATS::ELF)
                    format_ = Format::Elf;
                else if (bin->format() == LIEF::Binary::FORMATS::PE)
                    format_ = Format::Pe;
                else if (bin->format() == LIEF::Binary::FORMATS::MACHO)
                    format_ = Format::MachO;
                return !segments_.empty();
            }
#endif
            // ELF32 / ELF64 (Linux / Android)
            if (data_[0] == 0x7f && data_[1] == 'E' && data_[2] == 'L' && data_[3] == 'F') {
                format_ = Format::Elf;
                if (data_[4] == 2 && data_.size() >= 64) { // ELF64
                    const uint64_t e_phoff = readU64(32);
                    const uint16_t e_phentsize = readU16(54);
                    const uint16_t e_phnum = readU16(56);
                    for (uint16_t i = 0; i < e_phnum; ++i) {
                        const size_t off = static_cast<size_t>(e_phoff) + static_cast<size_t>(i) * e_phentsize;
                        if (off + 56 > data_.size())
                            break;
                        if (readU32(off) == 1)
                            segments_.push_back({readU64(off + 16), readU64(off + 32), readU64(off + 8), {}});
                    }
                } else if (data_[4] == 1) { // ELF32 (e.g. Android armeabi-v7a)
                    const uint32_t e_phoff = readU32(28);
                    const uint16_t e_phentsize = readU16(42);
                    const uint16_t e_phnum = readU16(44);
                    for (uint16_t i = 0; i < e_phnum; ++i) {
                        const size_t off = static_cast<size_t>(e_phoff) + static_cast<size_t>(i) * e_phentsize;
                        if (off + 32 > data_.size())
                            break;
                        if (readU32(off) == 1)
                            segments_.push_back({readU32(off + 8), readU32(off + 16), readU32(off + 4), {}});
                    }
                }
                return !segments_.empty();
            }
            // PE32 / PE32+ (Windows)
            if (data_[0] == 'M' && data_[1] == 'Z') {
                format_ = Format::Pe;
                const size_t pe_off = readU32(0x3c);
                if (pe_off + 24 > data_.size() || readU32(pe_off) != 0x00004550u)
                    return false;
                const uint16_t num_sec = readU16(pe_off + 6);
                const uint16_t opt_sz = readU16(pe_off + 20);
                const uint16_t magic = opt_sz >= 2 ? readU16(pe_off + 24) : 0;
                uint64_t image_base = 0;
                if (magic == 0x20b && opt_sz >= 32) // PE32+
                    image_base = readU64(pe_off + 24 + 24);
                else if (magic == 0x10b && opt_sz >= 32) // PE32
                    image_base = readU32(pe_off + 24 + 28);
                const size_t sec_table = pe_off + 24 + opt_sz;
                for (uint16_t i = 0; i < num_sec; ++i) {
                    const size_t s = sec_table + static_cast<size_t>(i) * 40;
                    if (s + 40 > data_.size())
                        break;
                    char name_buf[9]{};
                    std::memcpy(name_buf, data_.data() + s, 8);
                    const uint32_t rva = readU32(s + 12);
                    const uint32_t raw_sz = readU32(s + 16);
                    const uint32_t raw_ptr = readU32(s + 20);
                    if (raw_sz > 0)
                        segments_.push_back({image_base + rva, raw_sz, raw_ptr, name_buf});
                }
                return !segments_.empty();
            }
            // Mach-O 64-bit little-endian (macOS / iOS)
            if (readU32(0) == 0xfeedfacfu) {
                format_ = Format::MachO;
                const uint32_t ncmds = readU32(16);
                size_t off = 32;
                for (uint32_t i = 0; i < ncmds && off + 8 <= data_.size(); ++i) {
                    const uint32_t cmd = readU32(off);
                    const uint32_t cmdsize = readU32(off + 4);
                    if (cmdsize < 8 || off + cmdsize > data_.size())
                        break;
                    if (cmd == 0x19 && cmdsize >= 72) { // LC_SEGMENT_64
                        char name_buf[17]{};
                        std::memcpy(name_buf, data_.data() + off + 8, 16);
                        const uint64_t vmaddr = readU64(off + 24);
                        const uint64_t fileoff = readU64(off + 40);
                        const uint64_t filesize = readU64(off + 48);
                        if (filesize > 0)
                            segments_.push_back({vmaddr, filesize, fileoff, name_buf});
                    }
                    off += cmdsize;
                }
                return !segments_.empty();
            }
            return false;
        }

        std::string path_;
        Format format_{Format::Unknown};
        std::vector<uint8_t> data_;
        std::vector<ImageSegment> segments_;
    };

} // namespace traceql::artifact
