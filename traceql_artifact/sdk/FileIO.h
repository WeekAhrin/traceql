#pragma once

/// @file FileIO.h
/// @brief Bulk binary file reader and crash-safe atomic writer for Artifact SDK passes.

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace traceql::artifact {

    /// @brief Reads an entire binary file in a single seek+read call (no istreambuf_iterator overhead).
    [[nodiscard]] inline std::optional<std::vector<uint8_t>> readFileBulk(const std::filesystem::path& path) {
        std::ifstream ifs(path, std::ios::binary | std::ios::ate);
        if (!ifs.is_open()) {
            return std::nullopt;
        }
        const std::streamsize fsz = ifs.tellg();
        if (fsz < 0) {
            return std::nullopt;
        }
        std::vector<uint8_t> buf(static_cast<size_t>(fsz));
        if (fsz > 0) {
            ifs.seekg(0, std::ios::beg);
            ifs.read(reinterpret_cast<char*>(buf.data()), fsz);
            if (!ifs.good()) {
                return std::nullopt;
            }
        }
        return buf;
    }

    /// @brief Writes bytes atomically via sibling temp file + rename so crashes never corrupt artifacts.
    [[nodiscard]] inline bool writeFileAtomic(const std::filesystem::path& path,
                                              std::span<const uint8_t> data) {
        std::filesystem::path tmp = path;
        tmp += ".tmp.tq";
        {
            std::ofstream ofs(tmp, std::ios::binary | std::ios::trunc);
            if (!ofs.is_open()) {
                return false;
            }
            if (!data.empty()) {
                ofs.write(reinterpret_cast<const char*>(data.data()),
                          static_cast<std::streamsize>(data.size()));
            }
            ofs.flush();
            if (!ofs.good()) {
                std::error_code ec;
                std::filesystem::remove(tmp, ec);
                return false;
            }
        }
        std::error_code ec;
        std::filesystem::rename(tmp, path, ec);
        if (ec) {
            std::filesystem::remove(tmp, ec);
            return false;
        }
        return true;
    }

} // namespace traceql::artifact
