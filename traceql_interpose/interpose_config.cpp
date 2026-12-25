#include "traceql_interpose/interpose_config.h"

#include <cctype>
#include <fstream>
#include <nlohmann/json.hpp>
#include <sstream>

namespace traceql {

    namespace {

        [[nodiscard]] std::string toLowerCopy(std::string_view s) {
            std::string out;
            out.reserve(s.size());
            for (const unsigned char ch : s) {
                out.push_back(static_cast<char>(std::tolower(ch)));
            }
            return out;
        }

        [[nodiscard]] InterposeMode parseMode(std::string_view raw) noexcept {
            const std::string low = toLowerCopy(raw);
            if (low == "proxy" || low == "adapter") {
                return InterposeMode::Proxy;
            }
            if (low == "table" || low == "indirect" || low == "dispatch") {
                return InterposeMode::Table;
            }
            if (low == "lazy_dl" || low == "lazydl" || low == "dlopen" || low == "lazy") {
                return InterposeMode::LazyDl;
            }
            return InterposeMode::Direct;
        }

        void readStringVec(const nlohmann::json &obj, const char *key, std::vector<std::string> &out) {
            if (!obj.contains(key) || !obj[key].is_array()) {
                return;
            }
            for (const auto &item : obj[key]) {
                if (item.is_string()) {
                    std::string v = item.get<std::string>();
                    if (!v.empty()) {
                        out.push_back(std::move(v));
                    }
                }
            }
        }

        void readArgSpecs(const nlohmann::json &obj, const char *key, std::vector<InterposeArgSpec> &out) {
            if (!obj.contains(key) || !obj[key].is_array()) {
                return;
            }
            for (const auto &item : obj[key]) {
                InterposeArgSpec spec;
                if (item.is_null()) {
                    spec.kind = InterposeArgSpec::Kind::NullPtr;
                    out.push_back(spec);
                } else if (item.is_number_integer()) {
                    spec.kind = InterposeArgSpec::Kind::I32Const;
                    spec.value = item.get<int64_t>();
                    out.push_back(spec);
                } else if (item.is_object()) {
                    const std::string ty = toLowerCopy(item.value("type", "i32"));
                    if (ty == "ptr" || ty == "nullptr" || ty == "null") {
                        spec.kind = InterposeArgSpec::Kind::NullPtr;
                    } else if (ty == "i64") {
                        spec.kind = InterposeArgSpec::Kind::I64Const;
                        spec.value = item.value("value", int64_t{0});
                    } else {
                        spec.kind = InterposeArgSpec::Kind::I32Const;
                        spec.value = item.value("value", int64_t{0});
                    }
                    out.push_back(spec);
                }
            }
        }

    } // namespace

    bool InterposeConfig::matchesGlob(std::string_view pattern, std::string_view text) noexcept {
        size_t pi = 0;
        size_t ti = 0;
        size_t star_idx = std::string_view::npos;
        size_t match_idx = 0;

        while (ti < text.size()) {
            if (pi < pattern.size() && (pattern[pi] == '?' || pattern[pi] == text[ti])) {
                ++pi;
                ++ti;
            } else if (pi < pattern.size() && pattern[pi] == '*') {
                star_idx = pi++;
                match_idx = ti;
            } else if (star_idx != std::string_view::npos) {
                pi = star_idx + 1;
                ti = ++match_idx;
            } else {
                return false;
            }
        }
        while (pi < pattern.size() && pattern[pi] == '*') {
            ++pi;
        }
        return pi == pattern.size();
    }

    bool InterposeConfig::loadFromFile(const std::filesystem::path &path) {
        std::ifstream in(path, std::ios::binary);
        if (!in.is_open()) {
            return false;
        }
        std::ostringstream ss;
        ss << in.rdbuf();
        return loadFromJsonText(ss.str());
    }

    bool InterposeConfig::loadFromJsonText(std::string_view json_text) {
        rewrites.clear();
        verify = InterposeVerifyConfig{};
        enabled = true;

        const nlohmann::json root = nlohmann::json::parse(json_text, nullptr, false);
        if (root.is_discarded() || !root.is_object()) {
            return false;
        }
        if (!root.contains("interposition") || !root["interposition"].is_object()) {
            return true;
        }
        const auto &sec = root["interposition"];
        if (sec.contains("enabled") && sec["enabled"].is_boolean()) {
            enabled = sec["enabled"].get<bool>();
        }
        if (sec.contains("verbose") && sec["verbose"].is_boolean()) {
            verbose = sec["verbose"].get<bool>();
        }
        if (sec.contains("rewrites") && sec["rewrites"].is_array()) {
            for (const auto &item : sec["rewrites"]) {
                if (!item.is_object()) {
                    continue;
                }
                InterposeRewriteRule rule;
                rule.id = item.value("id", "");
                rule.from = item.value("from", "");
                rule.to = item.value("to", "");
                rule.library = item.value("lib", "");
                readStringVec(item, "fallbackLibs", rule.fallback_libs);
                rule.provider = item.value("provider", "");
                rule.mode = parseMode(item.value("mode", "direct"));
                if (rule.mode == InterposeMode::LazyDl && rule.to.empty()) {
                    rule.to = "tq_prov_dl_resolve_slot";
                }
                readArgSpecs(item, "prependArgs", rule.prepend_args);
                readArgSpecs(item, "appendArgs", rule.append_args);
                if (item.contains("argMap") && item["argMap"].is_array()) {
                    for (const auto &idx_v : item["argMap"]) {
                        if (idx_v.is_number_integer()) {
                            rule.arg_map.push_back(idx_v.get<int>());
                        }
                    }
                }
                const bool valid_lazy = (rule.mode == InterposeMode::LazyDl && !rule.from.empty() &&
                                         !rule.library.empty() && !rule.to.empty());
                const bool valid_other = (rule.mode != InterposeMode::LazyDl && !rule.from.empty() &&
                                          !rule.to.empty());
                if (valid_lazy || valid_other) {
                    rewrites.push_back(std::move(rule));
                }
            }
        }
        if (sec.contains("verify") && sec["verify"].is_object()) {
            const auto &v = sec["verify"];
            readStringVec(v, "forbidLibs", verify.forbid_libs);
            readStringVec(v, "forbidSymbols", verify.forbid_symbols);
            readStringVec(v, "requireSymbols", verify.require_symbols);
            if (v.contains("severity") && v["severity"].is_string()) {
                verify.severity = toLowerCopy(v["severity"].get<std::string>());
            }
        }
        return true;
    }

    const InterposeRewriteRule *InterposeConfig::matchCall(std::string_view raw_name,
                                                           std::string_view demangled_name) const noexcept {
        if (!enabled) {
            return nullptr;
        }
        for (const auto &rule : rewrites) {
            if (rule.from == raw_name || (!demangled_name.empty() && rule.from == demangled_name)) {
                return &rule;
            }
            if (matchesGlob(rule.from, raw_name) ||
                (!demangled_name.empty() && matchesGlob(rule.from, demangled_name))) {
                return &rule;
            }
        }
        return nullptr;
    }

} // namespace traceql
