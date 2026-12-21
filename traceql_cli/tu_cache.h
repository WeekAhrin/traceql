#pragma once

#include <cstdint>
#include <filesystem>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace traceql {

    /// @brief Per-dependency metadata stored in `.traceql/cache/manifest.json`.
    struct TuDepStamp {
        std::string sha256;
        uint64_t size{0};
        int64_t mtime_ns{0};
    };

    /// @brief Cached per-TU analysis entry in `.traceql/cache/manifest.json`.
    struct TuCacheEntry {
        std::string key;
        std::string source_file;
        std::string command_hash;
        std::string ast_json_path;
        std::string ir_json_path;
        std::string depfile_path;
        std::unordered_map<std::string, TuDepStamp> deps;
    };

    /// @brief Dependency-aware incremental TU cache backed by `.traceql/cache/manifest.json`.
    class TuCache {
      public:
        explicit TuCache(std::filesystem::path cache_dir);

        /// @brief Loads `.traceql/cache/manifest.json` if present.
        bool load();

        /// @brief Persists `.traceql/cache/manifest.json` to disk.
        bool save() const;

        /// @brief Returns the directory where per-TU `.ast.json`, `.ir.json`, and `.d` files live.
        [[nodiscard]] std::filesystem::path tuDir() const {
            return cache_dir_ / "tus";
        }

        /// @brief Computes a deterministic 24-hex-char cache key for a TU + plugin + mode.
        [[nodiscard]] static std::string computeTuKey(std::string_view file, std::string_view directory,
                                                      std::string_view command_hash,
                                                      const std::filesystem::path &ast_plugin,
                                                      const std::filesystem::path &ir_plugin, bool with_ir,
                                                      bool auto_trace);

        /// @brief Computes the SHA-256 hash of the normalized compiler command + plugin signatures.
        [[nodiscard]] static std::string computeCommandHash(std::string_view command,
                                                            const std::filesystem::path &ast_plugin,
                                                            const std::filesystem::path &ir_plugin, bool with_ir,
                                                            bool auto_trace);

        /// @brief Checks whether the cached TU is up-to-date and populates `out_patterns`.
        ///        Invalidates and removes the entry if any output or dependency is stale.
        [[nodiscard]] bool lookupHit(const std::string &key, std::string_view command_hash, bool with_ir,
                                     std::vector<std::filesystem::path> &out_patterns);

        /// @brief Records or updates a TU cache entry by hashing the source and all header deps.
        void updateEntry(std::string key, std::string source_file, std::string command_hash,
                         std::filesystem::path ast_json, std::filesystem::path ir_json,
                         std::filesystem::path depfile, const std::vector<std::string> &deps);

        /// @brief Explicitly invalidates a TU entry and removes its cached files from disk.
        void invalidate(const std::string &key);

        /// @brief Removes orphaned `.ast.json`, `.ir.json`, and `.d` files under `tuDir()`.
        /// @return Number of deleted orphan files.
        size_t pruneOrphans() const;

      private:
        TuDepStamp computeDepStampLocked(const std::string &dep_str);

        std::filesystem::path cache_dir_;
        std::filesystem::path manifest_path_;
        mutable std::mutex mutex_;
        std::unordered_map<std::string, TuCacheEntry> entries_;
        std::unordered_map<std::string, TuDepStamp> dep_hash_cache_;
    };

} // namespace traceql
