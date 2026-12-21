#include "traceql_cli/tu_cache.h"
#include "traceql_base/sha256.h"

#include <chrono>
#include <fstream>
#include <nlohmann/json.hpp>
#include <sstream>
#include <unordered_set>

namespace traceql {

    namespace {

        bool statFile(const std::filesystem::path &p, uint64_t &out_size, int64_t &out_mtime_ns) {
            std::error_code ec;
            if (!std::filesystem::is_regular_file(p, ec)) {
                return false;
            }
            const auto sz = std::filesystem::file_size(p, ec);
            if (ec) {
                return false;
            }
            const auto wt = std::filesystem::last_write_time(p, ec);
            if (ec) {
                return false;
            }
            out_size = static_cast<uint64_t>(sz);
            out_mtime_ns =
                std::chrono::duration_cast<std::chrono::nanoseconds>(wt.time_since_epoch()).count();
            return true;
        }

        // Content-based signature for plugin binaries (avoids full cache invalidation on touch/copy).
        std::string pluginContentSig(const std::filesystem::path &p) {
            if (p.empty()) {
                return "none";
            }
            static std::mutex s_mu;
            static std::unordered_map<std::string, std::string> s_cache;
            uint64_t sz = 0;
            int64_t mtime = 0;
            if (!statFile(p, sz, mtime)) {
                return p.string() + ":missing";
            }
            const std::string stat_key = p.string() + ":" + std::to_string(mtime) + ":" + std::to_string(sz);
            {
                std::lock_guard lock(s_mu);
                if (auto it = s_cache.find(stat_key); it != s_cache.end()) {
                    return it->second;
                }
            }
            const std::string digest = sha256File(p);
            const std::string sig = digest.empty() ? stat_key : digest;
            {
                std::lock_guard lock(s_mu);
                s_cache.emplace(stat_key, sig);
            }
            return sig;
        }

        void removeFileQuiet(const std::string &path_str) {
            if (path_str.empty()) {
                return;
            }
            std::error_code ec;
            std::filesystem::remove(std::filesystem::path(path_str), ec);
        }

    } // namespace

    TuCache::TuCache(std::filesystem::path cache_dir)
        : cache_dir_(std::move(cache_dir)), manifest_path_(cache_dir_ / "manifest.json") {}

    bool TuCache::load() {
        std::lock_guard lock(mutex_);
        entries_.clear();
        dep_hash_cache_.clear();

        std::error_code ec;
        if (!std::filesystem::is_regular_file(manifest_path_, ec)) {
            return true;
        }

        std::ifstream in(manifest_path_, std::ios::binary);
        if (!in.is_open()) {
            return false;
        }
        std::ostringstream ss;
        ss << in.rdbuf();

        nlohmann::json doc = nlohmann::json::parse(ss.str(), nullptr, false);
        if (doc.is_discarded() || !doc.is_object()) {
            return false;
        }
        if (!doc.contains("entries") || !doc["entries"].is_object()) {
            return true;
        }

        // Manifest v2 stores a deduplicated `deps_pool` shared across all TU entries.
        std::unordered_map<std::string, TuDepStamp> pool;
        if (doc.contains("deps_pool") && doc["deps_pool"].is_object()) {
            pool.reserve(doc["deps_pool"].size());
            for (const auto &[dep_path, stamp_json] : doc["deps_pool"].items()) {
                if (!stamp_json.is_object()) {
                    continue;
                }
                TuDepStamp stamp;
                stamp.sha256 = stamp_json.value("sha256", "");
                stamp.size = stamp_json.value("size", uint64_t{0});
                stamp.mtime_ns = stamp_json.value("mtime_ns", int64_t{0});
                pool.emplace(dep_path, std::move(stamp));
            }
        }

        for (const auto &[key, val] : doc["entries"].items()) {
            if (!val.is_object()) {
                continue;
            }
            TuCacheEntry entry;
            entry.key = key;
            entry.source_file = val.value("source_file", "");
            entry.command_hash = val.value("command_hash", "");
            entry.ast_json_path = val.value("ast_json_path", "");
            entry.ir_json_path = val.value("ir_json_path", "");
            entry.depfile_path = val.value("depfile_path", "");

            if (val.contains("deps")) {
                if (val["deps"].is_array()) {
                    // v2 compact format: array of paths referencing `deps_pool`.
                    for (const auto &dep_item : val["deps"]) {
                        if (!dep_item.is_string()) {
                            continue;
                        }
                        const std::string dep_path = dep_item.get<std::string>();
                        if (auto pit = pool.find(dep_path); pit != pool.end()) {
                            entry.deps.emplace(dep_path, pit->second);
                        }
                    }
                } else if (val["deps"].is_object()) {
                    // v1 backward-compatible format: inline map per TU.
                    for (const auto &[dep_path, stamp_json] : val["deps"].items()) {
                        if (!stamp_json.is_object()) {
                            continue;
                        }
                        TuDepStamp stamp;
                        stamp.sha256 = stamp_json.value("sha256", "");
                        stamp.size = stamp_json.value("size", uint64_t{0});
                        stamp.mtime_ns = stamp_json.value("mtime_ns", int64_t{0});
                        entry.deps.emplace(dep_path, std::move(stamp));
                    }
                }
            }
            entries_.emplace(key, std::move(entry));
        }

        return true;
    }

    bool TuCache::save() const {
        std::lock_guard lock(mutex_);
        std::error_code ec;
        std::filesystem::create_directories(cache_dir_, ec);
        if (ec) {
            return false;
        }

        // Write deduplicated v2 manifest with compact JSON (no indentation whitespace).
        nlohmann::json pool_obj = nlohmann::json::object();
        nlohmann::json entries_obj = nlohmann::json::object();
        for (const auto &[key, entry] : entries_) {
            nlohmann::json deps_arr = nlohmann::json::array();
            for (const auto &[dep_path, stamp] : entry.deps) {
                deps_arr.push_back(dep_path);
                if (!pool_obj.contains(dep_path)) {
                    pool_obj[dep_path] = {
                        {"sha256", stamp.sha256},
                        {"size", stamp.size},
                        {"mtime_ns", stamp.mtime_ns},
                    };
                }
            }
            entries_obj[key] = {
                {"source_file", entry.source_file},
                {"command_hash", entry.command_hash},
                {"ast_json_path", entry.ast_json_path},
                {"ir_json_path", entry.ir_json_path},
                {"depfile_path", entry.depfile_path},
                {"deps", std::move(deps_arr)},
            };
        }

        const nlohmann::json doc = {
            {"version", 2},
            {"deps_pool", std::move(pool_obj)},
            {"entries", std::move(entries_obj)},
        };

        const std::filesystem::path tmp_path = cache_dir_ / "manifest.json.tmp";
        std::ofstream out(tmp_path, std::ios::binary | std::ios::trunc);
        if (!out.is_open()) {
            return false;
        }
        out << doc.dump() << '\n';
        out.close();
        if (!out.good()) {
            return false;
        }

        std::filesystem::rename(tmp_path, manifest_path_, ec);
        if (ec) {
            return false;
        }

        // Reclaim orphaned files under `tuDir()` not referenced by any live entry.
        const std::filesystem::path tu_dir = cache_dir_ / "tus";
        if (std::filesystem::is_directory(tu_dir, ec)) {
            std::unordered_set<std::string> live_files;
            live_files.reserve(entries_.size() * 3 + 1);
            for (const auto &[_, entry] : entries_) {
                if (!entry.ast_json_path.empty()) {
                    live_files.insert(std::filesystem::path(entry.ast_json_path).filename().string());
                }
                if (!entry.ir_json_path.empty()) {
                    live_files.insert(std::filesystem::path(entry.ir_json_path).filename().string());
                }
                if (!entry.depfile_path.empty()) {
                    live_files.insert(std::filesystem::path(entry.depfile_path).filename().string());
                }
            }
            for (const auto &it : std::filesystem::directory_iterator(tu_dir, ec)) {
                if (ec || !it.is_regular_file(ec)) {
                    continue;
                }
                const std::string fname = it.path().filename().string();
                if (!live_files.contains(fname)) {
                    std::filesystem::remove(it.path(), ec);
                    ec.clear();
                }
            }
        }
        return true;
    }

    size_t TuCache::pruneOrphans() const {
        std::lock_guard lock(mutex_);
        std::error_code ec;
        const std::filesystem::path tu_dir = cache_dir_ / "tus";
        if (!std::filesystem::is_directory(tu_dir, ec)) {
            return 0;
        }
        std::unordered_set<std::string> live_files;
        live_files.reserve(entries_.size() * 3 + 1);
        for (const auto &[_, entry] : entries_) {
            if (!entry.ast_json_path.empty()) {
                live_files.insert(std::filesystem::path(entry.ast_json_path).filename().string());
            }
            if (!entry.ir_json_path.empty()) {
                live_files.insert(std::filesystem::path(entry.ir_json_path).filename().string());
            }
            if (!entry.depfile_path.empty()) {
                live_files.insert(std::filesystem::path(entry.depfile_path).filename().string());
            }
        }
        size_t removed = 0;
        for (const auto &it : std::filesystem::directory_iterator(tu_dir, ec)) {
            if (ec || !it.is_regular_file(ec)) {
                continue;
            }
            if (!live_files.contains(it.path().filename().string())) {
                if (std::filesystem::remove(it.path(), ec)) {
                    ++removed;
                }
                ec.clear();
            }
        }
        return removed;
    }

    std::string TuCache::computeCommandHash(std::string_view command, const std::filesystem::path &ast_plugin,
                                            const std::filesystem::path &ir_plugin, bool with_ir, bool auto_trace) {
        Sha256 h;
        h.update(command);
        h.update("\0", 1);
        h.update(pluginContentSig(ast_plugin));
        h.update("\0", 1);
        h.update(with_ir ? "ir=1" : "ir=0");
        h.update("\0", 1);
        h.update(auto_trace ? "at=1" : "at=0");
        if (with_ir && !ir_plugin.empty()) {
            h.update("\0", 1);
            h.update(pluginContentSig(ir_plugin));
        }
        return h.hexDigest();
    }

    std::string TuCache::computeTuKey(std::string_view file, std::string_view directory, std::string_view command_hash,
                                      const std::filesystem::path &ast_plugin, const std::filesystem::path &ir_plugin,
                                      bool with_ir, bool auto_trace) {
        Sha256 h;
        h.update(file);
        h.update("\0", 1);
        h.update(directory);
        h.update("\0", 1);
        h.update(command_hash);
        h.update("\0", 1);
        h.update(ast_plugin.string());
        if (with_ir && !ir_plugin.empty()) {
            h.update("\0", 1);
            h.update(ir_plugin.string());
        }
        h.update("\0", 1);
        h.update(auto_trace ? "1" : "0");
        return h.hexDigest().substr(0, 24);
    }

    bool TuCache::lookupHit(const std::string &key, std::string_view command_hash, bool with_ir,
                            std::vector<std::filesystem::path> &out_patterns) {
        TuCacheEntry entry_copy;
        {
            std::lock_guard lock(mutex_);
            const auto it = entries_.find(key);
            if (it == entries_.end()) {
                return false;
            }
            entry_copy = it->second;
        }

        if (entry_copy.command_hash != command_hash || entry_copy.deps.empty()) {
            invalidate(key);
            return false;
        }

        std::error_code ec;
        const std::filesystem::path ast_path(entry_copy.ast_json_path);
        if (entry_copy.ast_json_path.empty() || !std::filesystem::is_regular_file(ast_path, ec)) {
            invalidate(key);
            return false;
        }

        std::filesystem::path ir_path;
        if (with_ir) {
            ir_path = entry_copy.ir_json_path;
            if (entry_copy.ir_json_path.empty() || !std::filesystem::is_regular_file(ir_path, ec)) {
                invalidate(key);
                return false;
            }
        }

        for (const auto &[dep_str, stamp] : entry_copy.deps) {
            uint64_t cur_size = 0;
            int64_t cur_mtime = 0;
            const std::filesystem::path dep_path(dep_str);
            if (!statFile(dep_path, cur_size, cur_mtime)) {
                invalidate(key);
                return false;
            }
            if (cur_size != stamp.size) {
                invalidate(key);
                return false;
            }
            if (cur_mtime != stamp.mtime_ns) {
                const std::string cur_sha = sha256File(dep_path);
                if (cur_sha.empty() || cur_sha != stamp.sha256) {
                    invalidate(key);
                    return false;
                }
            }
        }

        out_patterns.push_back(ast_path);
        if (with_ir && !ir_path.empty()) {
            out_patterns.push_back(ir_path);
        }
        return true;
    }

    TuDepStamp TuCache::computeDepStampLocked(const std::string &dep_str) {
        if (auto it = dep_hash_cache_.find(dep_str); it != dep_hash_cache_.end()) {
            return it->second;
        }
        const std::filesystem::path p(dep_str);
        TuDepStamp stamp;
        uint64_t sz = 0;
        int64_t mtime = 0;
        if (!statFile(p, sz, mtime)) {
            return stamp;
        }
        stamp.size = sz;
        stamp.mtime_ns = mtime;
        stamp.sha256 = sha256File(p);
        if (!stamp.sha256.empty()) {
            dep_hash_cache_.emplace(dep_str, stamp);
        }
        return stamp;
    }

    void TuCache::updateEntry(std::string key, std::string source_file, std::string command_hash,
                              std::filesystem::path ast_json, std::filesystem::path ir_json,
                              std::filesystem::path depfile, const std::vector<std::string> &deps) {
        TuCacheEntry entry;
        entry.key = key;
        entry.source_file = std::move(source_file);
        entry.command_hash = std::move(command_hash);
        entry.ast_json_path = ast_json.string();
        entry.ir_json_path = ir_json.empty() ? std::string{} : ir_json.string();
        entry.depfile_path = depfile.string();

        std::lock_guard lock(mutex_);
        auto recordDep = [&](const std::string &dep_str) {
            TuDepStamp stamp = computeDepStampLocked(dep_str);
            if (!stamp.sha256.empty()) {
                entry.deps.emplace(dep_str, std::move(stamp));
            }
        };

        recordDep(entry.source_file);
        for (const auto &dep_str : deps) {
            if (!entry.deps.contains(dep_str)) {
                recordDep(dep_str);
            }
        }

        entries_.insert_or_assign(std::move(key), std::move(entry));
    }

    void TuCache::invalidate(const std::string &key) {
        TuCacheEntry removed_entry;
        bool found = false;
        {
            std::lock_guard lock(mutex_);
            if (auto it = entries_.find(key); it != entries_.end()) {
                removed_entry = std::move(it->second);
                entries_.erase(it);
                found = true;
            }
        }
        if (found) {
            removeFileQuiet(removed_entry.ast_json_path);
            removeFileQuiet(removed_entry.ir_json_path);
            removeFileQuiet(removed_entry.depfile_path);
        }
    }

} // namespace traceql
