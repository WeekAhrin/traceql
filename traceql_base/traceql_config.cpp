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

        bool equalsIgnoreCaseAscii(std::string_view a, std::string_view b) noexcept {
            if (a.size() != b.size()) {
                return false;
            }
            for (size_t i = 0; i < a.size(); ++i) {
                if (std::tolower(static_cast<unsigned char>(a[i])) !=
                    std::tolower(static_cast<unsigned char>(b[i]))) {
                    return false;
                }
            }
            return true;
        }

        bool containsIgnoreCaseAscii(std::string_view haystack, std::string_view needle) noexcept {
            if (needle.empty()) {
                return true;
            }
            if (haystack.size() < needle.size()) {
                return false;
            }
            for (size_t i = 0; i + needle.size() <= haystack.size(); ++i) {
                bool match = true;
                for (size_t j = 0; j < needle.size(); ++j) {
                    if (std::tolower(static_cast<unsigned char>(haystack[i + j])) !=
                        std::tolower(static_cast<unsigned char>(needle[j]))) {
                        match = false;
                        break;
                    }
                }
                if (match) {
                    return true;
                }
            }
            return false;
        }

        std::string_view trimAscii(std::string_view s) noexcept {
            while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) {
                s.remove_prefix(1);
            }
            while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) {
                s.remove_suffix(1);
            }
            return s;
        }

        std::string_view canonicalAbiName(std::string_view name) noexcept {
            if (equalsIgnoreCaseAscii(name, "win64") || equalsIgnoreCaseAscii(name, "windows") ||
                equalsIgnoreCaseAscii(name, "win") || equalsIgnoreCaseAscii(name, "msvc") ||
                equalsIgnoreCaseAscii(name, "mingw")) {
                return "win64";
            }
            if (equalsIgnoreCaseAscii(name, "aapcs64") || equalsIgnoreCaseAscii(name, "arm64") ||
                equalsIgnoreCaseAscii(name, "aarch64")) {
                return "aapcs64";
            }
            if (equalsIgnoreCaseAscii(name, "sysv-amd64") || equalsIgnoreCaseAscii(name, "sysv") ||
                equalsIgnoreCaseAscii(name, "amd64") || equalsIgnoreCaseAscii(name, "x86_64")) {
                return "sysv-amd64";
            }
            return name;
        }

        std::string_view inferAbiNameFromTripleNoexcept(std::string_view triple) noexcept {
            const bool is_x86_64 =
                containsIgnoreCaseAscii(triple, "x86_64") || containsIgnoreCaseAscii(triple, "amd64");
            const bool is_win = containsIgnoreCaseAscii(triple, "win") ||
                                containsIgnoreCaseAscii(triple, "msvc") ||
                                containsIgnoreCaseAscii(triple, "mingw");
            if (is_x86_64 && is_win) {
                return "win64";
            }
            if (containsIgnoreCaseAscii(triple, "aarch64") || containsIgnoreCaseAscii(triple, "arm64")) {
                return "aapcs64";
            }
            return "sysv-amd64";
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

        void readString(const nlohmann::json &doc, const char *key, std::string &out) {
            if (doc.contains(key) && doc[key].is_string()) {
                out = doc[key].get<std::string>();
            }
        }

        std::string_view inferAbiNameFromTriple(std::string_view triple) {
            const std::string lower = toLowerAscii(triple);
            const bool is_x86_64 =
                lower.find("x86_64") != std::string::npos || lower.find("amd64") != std::string::npos;
            const bool is_win = lower.find("win") != std::string::npos || lower.find("msvc") != std::string::npos ||
                                lower.find("mingw") != std::string::npos;
            if (is_x86_64 && is_win) {
                return "win64";
            }
            if (lower.find("aarch64") != std::string::npos || lower.find("arm64") != std::string::npos) {
                return "aapcs64";
            }
            return "sysv-amd64";
        }

        void readThresholds(const nlohmann::json &doc, ThresholdsConfig &out) {
            readUint32(doc, "max_byval_bytes", out.max_byval_bytes);
            readUint32(doc, "maxByvalBytes", out.max_byval_bytes);
            readUint32(doc, "max_stack_alloca_bytes", out.max_stack_alloca_bytes);
            readUint32(doc, "maxStackAllocaBytes", out.max_stack_alloca_bytes);
            readUint32(doc, "max_hot_stack_alloca_bytes", out.max_hot_stack_alloca_bytes);
            readUint32(doc, "maxHotStackAllocaBytes", out.max_hot_stack_alloca_bytes);
            readUint32(doc, "max_sret_bytes", out.max_sret_bytes);
            readUint32(doc, "maxSretBytes", out.max_sret_bytes);
            readUint32(doc, "min_prefetch_trip_count", out.min_prefetch_trip_count);
            readUint32(doc, "minPrefetchTripCount", out.min_prefetch_trip_count);
            readUint32(doc, "max_switch_cases", out.max_switch_cases);
            readUint32(doc, "maxSwitchCases", out.max_switch_cases);
            readUint32(doc, "max_memcpy_in_loop_bytes", out.max_memcpy_in_loop_bytes);
            readUint32(doc, "maxMemcpyInLoopBytes", out.max_memcpy_in_loop_bytes);
            readUint32(doc, "cache_line_bytes", out.cache_line_bytes);
            readUint32(doc, "cacheLineBytes", out.cache_line_bytes);
            readBool(doc, "check_cold_abi", out.check_cold_abi);
            readBool(doc, "checkColdAbi", out.check_cold_abi);
        }

        void readScoring(const nlohmann::json &doc, ScoringConfig &out) {
            readDouble(doc, "decay_factor", out.decay_factor);
            readDouble(doc, "decayFactor", out.decay_factor);
            readDouble(doc, "weight_critical", out.weight_critical);
            readDouble(doc, "weightCritical", out.weight_critical);
            readDouble(doc, "weight_high", out.weight_high);
            readDouble(doc, "weightHigh", out.weight_high);
            readDouble(doc, "weight_medium", out.weight_medium);
            readDouble(doc, "weightMedium", out.weight_medium);
            readDouble(doc, "weight_low", out.weight_low);
            readDouble(doc, "weightLow", out.weight_low);
            readDouble(doc, "weight_info", out.weight_info);
            readDouble(doc, "weightInfo", out.weight_info);
        }

        void readProfiles(const nlohmann::json &doc, std::unordered_map<std::string, ProfileOverride> &out) {
            out.clear();
            if (!doc.contains("profiles") || !doc["profiles"].is_object()) {
                return;
            }
            const auto &profiles_obj = doc["profiles"];
            for (auto it = profiles_obj.begin(); it != profiles_obj.end(); ++it) {
                if (!it.value().is_object()) {
                    continue;
                }
                const auto &p = it.value();
                ProfileOverride ov;
                if (p.contains("autoTrace") && p["autoTrace"].is_boolean()) {
                    ov.auto_trace = p["autoTrace"].get<bool>();
                } else if (p.contains("auto_trace") && p["auto_trace"].is_boolean()) {
                    ov.auto_trace = p["auto_trace"].get<bool>();
                }
                if (p.contains("autoGpu") && p["autoGpu"].is_boolean()) {
                    ov.auto_gpu = p["autoGpu"].get<bool>();
                } else if (p.contains("auto_gpu") && p["auto_gpu"].is_boolean()) {
                    ov.auto_gpu = p["auto_gpu"].get<bool>();
                }
                if (p.contains("warningsAsErrors") && p["warningsAsErrors"].is_boolean()) {
                    ov.warnings_as_errors = p["warningsAsErrors"].get<bool>();
                } else if (p.contains("warnings_as_errors") && p["warnings_as_errors"].is_boolean()) {
                    ov.warnings_as_errors = p["warnings_as_errors"].get<bool>();
                }
                if (p.contains("failOn") && p["failOn"].is_string()) {
                    ov.fail_on = toLowerAscii(p["failOn"].get<std::string>());
                } else if (p.contains("fail_on") && p["fail_on"].is_string()) {
                    ov.fail_on = toLowerAscii(p["fail_on"].get<std::string>());
                }
                readStringArray(p, "error_rules", ov.error_rules);
                readStringArray(p, "errorRules", ov.error_rules);
                readStringArray(p, "enabled_domains", ov.enabled_domains);
                readStringArray(p, "enabledDomains", ov.enabled_domains);
                readStringArray(p, "domains", ov.enabled_domains);
                for (std::string &d : ov.enabled_domains) {
                    d = toLowerAscii(d);
                }
                if (p.contains("rules") && p["rules"].is_object()) {
                    for (auto rit = p["rules"].begin(); rit != p["rules"].end(); ++rit) {
                        if (rit.value().is_string()) {
                            ov.rule_severities[rit.key()] = toLowerAscii(rit.value().get<std::string>());
                        }
                    }
                }
                out[toLowerAscii(it.key())] = std::move(ov);
            }
        }

        void readTargetString(const nlohmann::json &doc, const char *key, std::string &out) {
            if (!doc.contains(key)) {
                return;
            }
            if (doc[key].is_string()) {
                out = doc[key].get<std::string>();
            } else if (doc[key].is_array()) {
                std::string joined;
                for (const auto &item : doc[key]) {
                    if (item.is_string()) {
                        const std::string val = item.get<std::string>();
                        if (!val.empty()) {
                            if (!joined.empty()) {
                                joined.push_back(',');
                            }
                            joined.append(val);
                        }
                    }
                }
                if (!joined.empty()) {
                    out = std::move(joined);
                }
            }
        }

        void readPlatformPairs(const nlohmann::json &doc, const char *key, std::vector<PlatformPair> &out) {
            if (!doc.contains(key) || !doc[key].is_array()) {
                return;
            }
            out.clear();
            for (const auto &item : doc[key]) {
                if (item.is_string()) {
                    const std::string name = item.get<std::string>();
                    if (!name.empty()) {
                        out.push_back(TraceqlConfig::getPlatformPair(name));
                    }
                } else if (item.is_object()) {
                    PlatformPair pair;
                    if (item.contains("name") && item["name"].is_string()) {
                        pair = TraceqlConfig::getPlatformPair(item["name"].get<std::string>());
                    }
                    readString(item, "name", pair.name);
                    readString(item, "cpu", pair.cpu);
                    readString(item, "gpu", pair.gpu);
                    readString(item, "memory", pair.memory_model);
                    readString(item, "memoryModel", pair.memory_model);
                    readString(item, "memory_model", pair.memory_model);
                    pair.cpu = toLowerAscii(pair.cpu);
                    pair.gpu = toLowerAscii(pair.gpu);
                    pair.memory_model = toLowerAscii(pair.memory_model);
                    if (!pair.name.empty() || !pair.cpu.empty() || !pair.gpu.empty()) {
                        out.push_back(std::move(pair));
                    }
                }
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
                if (item.contains("domain") && item["domain"].is_string()) {
                    rule.domain = TraceqlConfig::parseDomain(item["domain"].get<std::string>());
                }
                readTargetString(item, "target", rule.target);
                readTargetString(item, "targets", rule.target);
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
        readBool(doc, "warnings_as_errors", warnings_as_errors);
        readBool(doc, "warningsAsErrors", warnings_as_errors);
        readString(doc, "fail_on", fail_on);
        readString(doc, "failOn", fail_on);
        readStringArray(doc, "error_rules", error_rules);
        readStringArray(doc, "errorRules", error_rules);
        readStringArray(doc, "target_abis", target_abis);
        readStringArray(doc, "targetAbis", target_abis);
        readUint32(doc, "risk_threshold", risk_threshold);
        readDouble(doc, "entropy_threshold", entropy_threshold);
        readUint32(doc, "min_score", min_score);

        if (doc.contains("thresholds") && doc["thresholds"].is_object()) {
            readThresholds(doc["thresholds"], thresholds);
        }

        if (doc.contains("scoring") && doc["scoring"].is_object()) {
            readScoring(doc["scoring"], scoring);
        }

        readStringArray(doc, "shader_sdf_tokens", shader_sdf_tokens);
        readStringArray(doc, "shaderSdfTokens", shader_sdf_tokens);
        if (doc.contains("shader") && doc["shader"].is_object()) {
            const auto &shader = doc["shader"];
            readStringArray(shader, "sdfTokens", shader_sdf_tokens);
            readStringArray(shader, "sdf_tokens", shader_sdf_tokens);
        }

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
            readStringArray(analysis, "targetAbis", target_abis);
            readStringArray(analysis, "target_abis", target_abis);
            readBool(analysis, "warningsAsErrors", warnings_as_errors);
            readString(analysis, "failOn", fail_on);
            readStringArray(analysis, "errorRules", error_rules);
        }

        if (target_abis.empty()) {
            target_abis.emplace_back("auto");
        }
        fail_on = fail_on.empty() ? std::string("error") : toLowerAscii(fail_on);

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

        if (doc.contains("targets") && doc["targets"].is_object()) {
            const auto &targets = doc["targets"];
            readStringArray(targets, "cpu", target_abis);
            readStringArray(targets, "gpu", target_gpus);
            readPlatformPairs(targets, "pairs", target_pairs);
            readStringArray(targets, "domains", enabled_domains);
        }

        for (std::string &b : gpu_backends) {
            b = toLowerAscii(b);
        }
        for (std::string &g : target_gpus) {
            g = toLowerAscii(g);
        }
        for (std::string &d : enabled_domains) {
            d = toLowerAscii(d);
        }
        if (target_gpus.empty() && !gpu_backends.empty()) {
            target_gpus = gpu_backends;
        } else if (gpu_backends.empty() && !target_gpus.empty()) {
            gpu_backends = target_gpus;
        }
        if (target_abis.empty()) {
            target_abis.emplace_back("auto");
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
        readProfiles(doc, profiles);

        return true;
    }

    bool TraceqlConfig::applyProfile(std::string_view profile_name) {
        if (profile_name.empty()) {
            return false;
        }
        const auto it = profiles.find(toLowerAscii(profile_name));
        if (it == profiles.end()) {
            return false;
        }
        const ProfileOverride &ov = it->second;
        if (ov.auto_trace.has_value()) {
            auto_trace = *ov.auto_trace;
        }
        if (ov.auto_gpu.has_value()) {
            auto_gpu = *ov.auto_gpu;
        }
        if (ov.warnings_as_errors.has_value()) {
            warnings_as_errors = *ov.warnings_as_errors;
        }
        if (ov.fail_on.has_value()) {
            fail_on = ov.fail_on->empty() ? std::string("error") : toLowerAscii(*ov.fail_on);
        }
        for (const std::string &pat : ov.error_rules) {
            if (!pat.empty()) {
                error_rules.push_back(pat);
            }
        }
        for (const auto &[rule_id, sev] : ov.rule_severities) {
            rule_severities[rule_id] = toLowerAscii(sev);
        }
        if (!ov.enabled_domains.empty()) {
            enabled_domains = ov.enabled_domains;
        }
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

    TargetDomain TraceqlConfig::parseDomain(std::string_view s) noexcept {
        const std::string_view t = trimAscii(s);
        if (equalsIgnoreCaseAscii(t, "cpu")) {
            return TargetDomain::Cpu;
        }
        if (equalsIgnoreCaseAscii(t, "gpu")) {
            return TargetDomain::Gpu;
        }
        if (equalsIgnoreCaseAscii(t, "cpu-gpu") || equalsIgnoreCaseAscii(t, "cpu_gpu") ||
            equalsIgnoreCaseAscii(t, "cpugpu") || equalsIgnoreCaseAscii(t, "soc") ||
            equalsIgnoreCaseAscii(t, "pair") || equalsIgnoreCaseAscii(t, "uma")) {
            return TargetDomain::CpuGpu;
        }
        return TargetDomain::Any;
    }

    std::string_view TraceqlConfig::domainName(TargetDomain domain) noexcept {
        switch (domain) {
            case TargetDomain::Cpu:
                return "cpu";
            case TargetDomain::Gpu:
                return "gpu";
            case TargetDomain::CpuGpu:
                return "cpu-gpu";
            case TargetDomain::Any:
                return "any";
        }
        return "any";
    }

    bool TraceqlConfig::isKnownCpuTarget(std::string_view name) noexcept {
        const std::string_view t = trimAscii(name);
        return equalsIgnoreCaseAscii(t, "auto") || equalsIgnoreCaseAscii(t, "sysv-amd64") ||
               equalsIgnoreCaseAscii(t, "win64") || equalsIgnoreCaseAscii(t, "aapcs64") ||
               equalsIgnoreCaseAscii(t, "x86-microarch") || equalsIgnoreCaseAscii(t, "arm64-microarch") ||
               equalsIgnoreCaseAscii(t, "arm64-sve");
    }

    AbiProfile TraceqlConfig::getAbiProfile(std::string_view name) {
        const std::string lower = toLowerAscii(name);
        if (lower == "win64" || lower == "windows" || lower == "win" || lower == "msvc" || lower == "mingw") {
            return AbiProfile{"win64", 4, 4, true, 8, true, true};
        }
        if (lower == "aapcs64" || lower == "arm64" || lower == "aarch64") {
            return AbiProfile{"aapcs64", 8, 8, false, 16, true, true};
        }
        return AbiProfile{"sysv-amd64", 6, 8, false, 16, true, true};
    }

    GpuProfile TraceqlConfig::getGpuProfile(std::string_view name) {
        const std::string lower = toLowerAscii(trimAscii(name));
        if (lower == "adreno" || lower == "qualcomm-adreno") {
            return GpuProfile{"adreno", "qualcomm", true, 64, 256, true, "ubwc"};
        }
        if (lower == "mali" || lower == "arm-mali") {
            return GpuProfile{"mali", "arm", true, 16, 256, true, "afbc"};
        }
        if (lower == "immortalis") {
            return GpuProfile{"immortalis", "arm", true, 16, 256, true, "afbc"};
        }
        if (lower == "apple-tbdr" || lower == "apple") {
            return GpuProfile{"apple-tbdr", "apple", true, 32, 256, true, "none"};
        }
        if (lower == "amd-rdna" || lower == "rdna" || lower == "amd") {
            return GpuProfile{"amd-rdna", "amd", false, 32, 256, true, "dcc"};
        }
        if (lower == "intel-xe" || lower == "intel") {
            return GpuProfile{"intel-xe", "intel", false, 16, 256, true, "none"};
        }
        if (lower == "nvidia" || lower == "nv") {
            return GpuProfile{"nvidia", "nvidia", false, 32, 256, true, "none"};
        }
        if (lower == "vulkan" || lower == "vk") {
            return GpuProfile{"vulkan", "generic", false, 32, 256, false, "none"};
        }
        if (lower == "metal" || lower == "mtl") {
            return GpuProfile{"metal", "apple", true, 32, 256, true, "none"};
        }
        if (lower == "d3d12" || lower == "dx12") {
            return GpuProfile{"d3d12", "generic", false, 32, 256, false, "none"};
        }
        if (lower == "bgfx") {
            return GpuProfile{"bgfx", "generic", false, 32, 256, false, "none"};
        }
        if (lower == "opengl" || lower == "gl") {
            return GpuProfile{"opengl", "generic", false, 32, 256, false, "none"};
        }
        return GpuProfile{lower, "unknown", false, 32, 256, false, "none"};
    }

    PlatformPair TraceqlConfig::getPlatformPair(std::string_view name) {
        const std::string lower = toLowerAscii(trimAscii(name));
        if (lower == "snapdragon-adreno" || lower == "snapdragon") {
            return PlatformPair{"snapdragon-adreno", "aapcs64", "adreno", "uma"};
        }
        if (lower == "dimensity-mali" || lower == "dimensity") {
            return PlatformPair{"dimensity-mali", "aapcs64", "mali", "uma"};
        }
        if (lower == "apple-silicon" || lower == "apple") {
            return PlatformPair{"apple-silicon", "aapcs64", "apple-tbdr", "uma"};
        }
        if (lower == "desktop-win64" || lower == "win64") {
            return PlatformPair{"desktop-win64", "win64", "d3d12", "discrete"};
        }
        if (lower == "desktop-linux-amd64" || lower == "desktop-linux" || lower == "linux-amd64") {
            return PlatformPair{"desktop-linux-amd64", "sysv-amd64", "vulkan", "discrete"};
        }
        return PlatformPair{lower, "sysv-amd64", "vulkan", "discrete"};
    }

    bool TraceqlConfig::isTargetMatch(TargetDomain domain, std::string_view target,
                                      std::string_view triple) const noexcept {
        if (!enabled_domains.empty() && domain != TargetDomain::Any) {
            bool domain_ok = false;
            for (const std::string &d : enabled_domains) {
                if (d == "*" || equalsIgnoreCaseAscii(d, "any") || parseDomain(d) == domain) {
                    domain_ok = true;
                    break;
                }
            }
            if (!domain_ok) {
                return false;
            }
        }

        const std::string_view trimmed_target = trimAscii(target);
        if (trimmed_target.empty() || trimmed_target == "*" || domain == TargetDomain::Any) {
            return true;
        }

        auto token_matches = [&](std::string_view tok) noexcept -> bool {
            tok = trimAscii(tok);
            if (tok.empty() || tok == "*") {
                return true;
            }
            switch (domain) {
                case TargetDomain::Cpu: {
                    const std::string_view wanted = canonicalAbiName(tok);
                    if (target_abis.empty()) {
                        return equalsIgnoreCaseAscii(inferAbiNameFromTripleNoexcept(triple), wanted);
                    }
                    for (const std::string &abi : target_abis) {
                        const std::string_view resolved =
                            equalsIgnoreCaseAscii(abi, "auto") ? inferAbiNameFromTripleNoexcept(triple)
                                                               : canonicalAbiName(abi);
                        if (equalsIgnoreCaseAscii(resolved, wanted)) {
                            return true;
                        }
                    }
                    return false;
                }
                case TargetDomain::Gpu: {
                    if (target_gpus.empty()) {
                        return true;
                    }
                    for (const std::string &g : target_gpus) {
                        if (g == "*" || equalsIgnoreCaseAscii(g, tok)) {
                            return true;
                        }
                    }
                    return false;
                }
                case TargetDomain::CpuGpu: {
                    if (target_pairs.empty()) {
                        return true;
                    }
                    for (const PlatformPair &p : target_pairs) {
                        if (equalsIgnoreCaseAscii(p.name, tok) || equalsIgnoreCaseAscii(p.memory_model, tok) ||
                            equalsIgnoreCaseAscii(p.gpu, tok) || equalsIgnoreCaseAscii(p.cpu, tok)) {
                            return true;
                        }
                    }
                    return false;
                }
                case TargetDomain::Any:
                    return true;
            }
            return true;
        };

        size_t pos = 0;
        while (pos < trimmed_target.size()) {
            const size_t comma = trimmed_target.find(',', pos);
            const std::string_view tok = (comma == std::string_view::npos)
                                             ? trimmed_target.substr(pos)
                                             : trimmed_target.substr(pos, comma - pos);
            if (token_matches(tok)) {
                return true;
            }
            if (comma == std::string_view::npos) {
                break;
            }
            pos = comma + 1;
        }
        return false;
    }

    std::vector<AbiProfile> TraceqlConfig::resolveTargetAbis(std::string_view triple) const {
        std::vector<AbiProfile> resolved;
        auto push_unique = [&](AbiProfile profile) {
            for (const AbiProfile &existing : resolved) {
                if (existing.name == profile.name) {
                    return;
                }
            }
            resolved.push_back(std::move(profile));
        };

        if (target_abis.empty()) {
            push_unique(getAbiProfile(inferAbiNameFromTriple(triple)));
            return resolved;
        }

        for (const std::string &abi_name : target_abis) {
            if (toLowerAscii(abi_name) == "auto") {
                push_unique(getAbiProfile(inferAbiNameFromTriple(triple)));
            } else {
                push_unique(getAbiProfile(abi_name));
            }
        }

        if (resolved.empty()) {
            push_unique(getAbiProfile(inferAbiNameFromTriple(triple)));
        }
        return resolved;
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
