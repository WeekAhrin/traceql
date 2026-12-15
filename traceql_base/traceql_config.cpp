#include "traceql_base/traceql_config.h"

#include <algorithm>
#include <cctype>
#include <fstream>
#include <nlohmann/json.hpp>
#include <sstream>

namespace traceql {

    namespace {

        std::string toLowerAscii(std::string_view s) {
            std::string out;
            out.reserve(s.size());
            for (const unsigned char c : s) {
                out.push_back(static_cast<char>(std::tolower(c)));
            }
            return out;
        }

        std::string normalizeSlashes(std::string_view s) {
            std::string out(s);
            std::replace(out.begin(), out.end(), '\\', '/');
            return out;
        }

        void readStringArray(const nlohmann::json &doc, const char *key, std::vector<std::string> &out) {
            if (!doc.contains(key) || !doc[key].is_array()) {
                return;
            }
            out.clear();
            for (const auto &item : doc[key]) {
                if (item.is_string()) {
                    std::string val = item.get<std::string>();
                    if (!val.empty()) {
                        out.push_back(std::move(val));
                    }
                }
            }
        }

        void appendStringArray(const nlohmann::json &doc, const char *key, std::vector<std::string> &out) {
            if (!doc.contains(key) || !doc[key].is_array()) {
                return;
            }
            for (const auto &item : doc[key]) {
                if (item.is_string()) {
                    std::string val = item.get<std::string>();
                    if (!val.empty()) {
                        out.push_back(std::move(val));
                    }
                }
            }
        }

        void readUint32(const nlohmann::json &doc, const char *key, uint32_t &out) {
            if (!doc.contains(key)) {
                return;
            }
            if (doc[key].is_number_unsigned()) {
                out = doc[key].get<uint32_t>();
            } else if (doc[key].is_number_integer()) {
                const int64_t v = doc[key].get<int64_t>();
                if (v >= 0) {
                    out = static_cast<uint32_t>(v);
                }
            }
        }

        void readDouble(const nlohmann::json &doc, const char *key, double &out) {
            if (doc.contains(key) && doc[key].is_number()) {
                out = doc[key].get<double>();
            }
        }

        void readBool(const nlohmann::json &doc, const char *key, bool &out) {
            if (doc.contains(key) && doc[key].is_boolean()) {
                out = doc[key].get<bool>();
            }
        }

        void readCustomRules(const nlohmann::json &doc, const char *key, std::vector<CustomRuleConfig> &out) {
            if (!doc.contains(key) || !doc[key].is_array()) {
                return;
            }
            for (const auto &item : doc[key]) {
                if (!item.is_object()) {
                    continue;
                }
                CustomRuleConfig rule;
                if (item.contains("id") && item["id"].is_string()) {
                    rule.id = item["id"].get<std::string>();
                }
                if (item.contains("kind") && item["kind"].is_string()) {
                    rule.kind = item["kind"].get<std::string>();
                }
                if (item.contains("severity") && item["severity"].is_string()) {
                    rule.severity = item["severity"].get<std::string>();
                }
                if (item.contains("category") && item["category"].is_string()) {
                    rule.category = item["category"].get<std::string>();
                }
                if (item.contains("summary") && item["summary"].is_string()) {
                    rule.summary = item["summary"].get<std::string>();
                }
                if (item.contains("message_template") && item["message_template"].is_string()) {
                    rule.message_template = item["message_template"].get<std::string>();
                } else if (item.contains("messageTemplate") && item["messageTemplate"].is_string()) {
                    rule.message_template = item["messageTemplate"].get<std::string>();
                }
                readBool(item, "require_loop", rule.require_loop);
                readBool(item, "requireLoop", rule.require_loop);
                readBool(item, "require_hot_or_loop", rule.require_hot_or_loop);
                readBool(item, "requireHotOrLoop", rule.require_hot_or_loop);
                readStringArray(item, "raw_exact", rule.raw_exact);
                readStringArray(item, "rawExact", rule.raw_exact);
                readStringArray(item, "demangled_substrings", rule.demangled_substrings);
                readStringArray(item, "demangledSubstrings", rule.demangled_substrings);
                appendStringArray(item, "match", rule.demangled_substrings);
                readStringArray(item, "exclude_substrings", rule.exclude_substrings);
                readStringArray(item, "excludeSubstrings", rule.exclude_substrings);
                if (!rule.id.empty() || !rule.raw_exact.empty() || !rule.demangled_substrings.empty()) {
                    out.push_back(std::move(rule));
                }
            }
        }

    } // namespace

    bool TraceqlConfig::loadFromFile(const std::filesystem::path &path) {
        std::ifstream in(path, std::ios::binary);
        if (!in.is_open()) {
            return false;
        }
        std::ostringstream ss;
        ss << in.rdbuf();
        const nlohmann::json doc = nlohmann::json::parse(ss.str(), nullptr, false);
        if (doc.is_discarded() || !doc.is_object()) {
            return false;
        }

        // Legacy flat keys (backward-compatible fallback).
        readStringArray(doc, "exclude_paths", exclude_paths);
        readStringArray(doc, "exclude_symbols", exclude_symbols);
        readStringArray(doc, "hot_functions", hot_functions);
        readStringArray(doc, "trace_zone_markers", trace_zone_markers);
        readStringArray(doc, "gpu_backends", gpu_backends);
        readStringArray(doc, "gpu_state_churn_apis", gpu_state_churn_apis);
        readStringArray(doc, "gpu_sync_stall_apis", gpu_sync_stall_apis);
        readStringArray(doc, "gpu_shader_submit_apis", gpu_shader_submit_apis);
        readStringArray(doc, "hot_alloc_apis", hot_alloc_apis);

        if (doc.contains("rulesDir") && doc["rulesDir"].is_string()) {
            rules_dir = doc["rulesDir"].get<std::string>();
        } else if (doc.contains("rules_dir") && doc["rules_dir"].is_string()) {
            rules_dir = doc["rules_dir"].get<std::string>();
        }

        readBool(doc, "auto_trace", auto_trace);
        readBool(doc, "auto_gpu", auto_gpu);
        readUint32(doc, "risk_threshold", risk_threshold);
        readDouble(doc, "entropy_threshold", entropy_threshold);
        readUint32(doc, "min_score", min_score);

        // Structured v1 schema sections.
        if (doc.contains("ignore") && doc["ignore"].is_object()) {
            const auto &ignore = doc["ignore"];
            readStringArray(ignore, "paths", exclude_paths);
            readStringArray(ignore, "symbols", exclude_symbols);
        }

        if (doc.contains("analysis") && doc["analysis"].is_object()) {
            const auto &analysis = doc["analysis"];
            readUint32(analysis, "minScore", min_score);
            readUint32(analysis, "riskThreshold", risk_threshold);
            readDouble(analysis, "entropyThreshold", entropy_threshold);
            readStringArray(analysis, "hotFunctions", hot_functions);
        }

        if (doc.contains("instrumentation") && doc["instrumentation"].is_object()) {
            const auto &inst = doc["instrumentation"];
            readBool(inst, "autoTrace", auto_trace);
            readBool(inst, "autoGpu", auto_gpu);
            readStringArray(inst, "zoneMarkers", trace_zone_markers);
            readStringArray(inst, "framePresentApis", frame_present_apis);
            readStringArray(inst, "hotAllocApis", hot_alloc_apis);
        }

        if (doc.contains("gpu") && doc["gpu"].is_object()) {
            const auto &gpu = doc["gpu"];
            readStringArray(gpu, "backends", gpu_backends);
            readStringArray(gpu, "stateChurnApis", gpu_state_churn_apis);
            readStringArray(gpu, "syncStallApis", gpu_sync_stall_apis);
            readStringArray(gpu, "shaderSubmitApis", gpu_shader_submit_apis);
        }

        for (std::string &b : gpu_backends) {
            b = toLowerAscii(b);
        }

        rule_severities.clear();
        custom_rules.clear();
        if (doc.contains("rules")) {
            if (doc["rules"].is_object()) {
                for (auto it = doc["rules"].begin(); it != doc["rules"].end(); ++it) {
                    if (it.value().is_string()) {
                        rule_severities[it.key()] = toLowerAscii(it.value().get<std::string>());
                    }
                }
            } else if (doc["rules"].is_array()) {
                readCustomRules(doc, "rules", custom_rules);
            }
        }
        readCustomRules(doc, "custom_rules", custom_rules);
        readCustomRules(doc, "customRules", custom_rules);

        return true;
    }

    TraceqlConfig TraceqlConfig::discoverAndLoad(const std::filesystem::path &start_dir,
                                                 std::filesystem::path *found_path) {
        TraceqlConfig cfg;
        std::error_code ec;
        std::filesystem::path cur = std::filesystem::weakly_canonical(start_dir, ec);
        if (ec || cur.empty()) {
            cur = std::filesystem::absolute(start_dir, ec);
        }
        if (cur.empty()) {
            return cfg;
        }
        if (std::filesystem::is_regular_file(cur, ec)) {
            cur = cur.parent_path();
        }

        while (!cur.empty()) {
            for (const char *name : {".traceql.json", ".traceql"}) {
                const std::filesystem::path candidate = cur / name;
                if (std::filesystem::is_regular_file(candidate, ec)) {
                    if (cfg.loadFromFile(candidate)) {
                        if (found_path != nullptr) {
                            *found_path = candidate;
                        }
                        return cfg;
                    }
                }
            }
            const std::filesystem::path parent = cur.parent_path();
            if (parent == cur) {
                break;
            }
            cur = parent;
        }
        return cfg;
    }

    bool TraceqlConfig::isSystemPath(std::string_view path) noexcept {
        if (path.empty()) {
            return false;
        }
        return path.find("/usr/") != std::string_view::npos ||
               path.find("/lib/") != std::string_view::npos ||
               path.find("/include/c++/") != std::string_view::npos;
    }

    bool TraceqlConfig::isPathExcluded(std::string_view path) const noexcept {
        if (path.empty()) {
            return false;
        }
        const std::string norm = normalizeSlashes(path);
        if (isSystemPath(norm)) {
            return true;
        }
        for (const std::string &pattern : exclude_paths) {
            if (pattern.empty()) {
                continue;
            }
            const std::string norm_pat = normalizeSlashes(pattern);
            if (norm.find(norm_pat) != std::string::npos) {
                return true;
            }
        }
        return false;
    }

    bool TraceqlConfig::isSymbolExcluded(std::string_view sym) const noexcept {
        if (sym.empty()) {
            return false;
        }
        for (const std::string &pattern : exclude_symbols) {
            if (!pattern.empty() && sym.find(pattern) != std::string_view::npos) {
                return true;
            }
        }
        return false;
    }

    bool TraceqlConfig::isHotFunction(std::string_view fn_name) const noexcept {
        if (fn_name.empty()) {
            return false;
        }
        for (const std::string &pattern : hot_functions) {
            if (!pattern.empty() && fn_name.find(pattern) != std::string_view::npos) {
                return true;
            }
        }
        return false;
    }

} // namespace traceql
