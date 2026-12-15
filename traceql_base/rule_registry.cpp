#include "traceql_base/rule_registry.h"

#include "traceql_base/traceql_config.h"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <fstream>
#include <nlohmann/json.hpp>
#include <sstream>

#if defined(__has_include)
#if __has_include(<dlfcn.h>)
#include <dlfcn.h>
#define TRACEQL_HAS_DLFCN 1
#endif
#endif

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

        bool containsBackend(const std::vector<std::string> &backends, std::string_view target) noexcept {
            const std::string target_lower = toLowerAscii(target);
            for (const std::string &b : backends) {
                if (toLowerAscii(b) == target_lower) {
                    return true;
                }
            }
            return false;
        }

        IrRuleKind parseRuleKind(std::string_view kind_str) noexcept {
            if (kind_str == "HotAlloc" || kind_str == "hot_alloc") {
                return IrRuleKind::HotAlloc;
            }
            if (kind_str == "GpuStateChurn" || kind_str == "gpu_state_churn") {
                return IrRuleKind::GpuStateChurn;
            }
            if (kind_str == "GpuSyncStall" || kind_str == "gpu_sync_stall") {
                return IrRuleKind::GpuSyncStall;
            }
            if (kind_str == "GpuShaderSubmit" || kind_str == "gpu_shader_submit") {
                return IrRuleKind::GpuShaderSubmit;
            }
            if (kind_str == "LockInLoop" || kind_str == "lock_in_loop") {
                return IrRuleKind::LockInLoop;
            }
            if (kind_str == "AssociativeLookup" || kind_str == "associative_lookup") {
                return IrRuleKind::AssociativeLookup;
            }
            return IrRuleKind::CustomCallPattern;
        }

        bool containsAny(std::string_view haystack, const std::vector<std::string> &needles) noexcept {
            if (haystack.empty()) {
                return false;
            }
            for (const std::string &needle : needles) {
                if (!needle.empty() && haystack.find(needle) != std::string_view::npos) {
                    return true;
                }
            }
            return false;
        }

        bool startsWithAny(std::string_view str, const std::vector<std::string> &prefixes) noexcept {
            if (str.empty()) {
                return false;
            }
            for (const std::string &prefix : prefixes) {
                if (!prefix.empty() && str.starts_with(prefix)) {
                    return true;
                }
            }
            return false;
        }

        bool matchesRule(const IrPatternRule &rule, std::string_view raw_name, std::string_view demangled_name,
                         uint32_t loop_depth, bool is_hot_fn) noexcept {
            if (rule.require_loop && loop_depth == 0) {
                return false;
            }
            if (rule.require_hot_or_loop && loop_depth == 0 && !is_hot_fn) {
                return false;
            }
            if (containsAny(raw_name, rule.exclude_substrings) ||
                containsAny(demangled_name, rule.exclude_substrings)) {
                return false;
            }
            for (const std::string &exact : rule.raw_exact) {
                if (!exact.empty() && raw_name == exact) {
                    return true;
                }
            }
            if (containsAny(demangled_name, rule.demangled_substrings) ||
                containsAny(raw_name, rule.demangled_substrings)) {
                return true;
            }
            return false;
        }

        void appendStringArray(const nlohmann::json &doc, const char *key, std::vector<std::string> &out,
                               bool lowercase = false) {
            if (!doc.contains(key) || !doc[key].is_array()) {
                return;
            }
            for (const auto &item : doc[key]) {
                if (item.is_string()) {
                    std::string val = item.get<std::string>();
                    if (!val.empty()) {
                        out.push_back(lowercase ? toLowerAscii(val) : std::move(val));
                    }
                }
            }
        }

        void readBool(const nlohmann::json &doc, const char *key, bool &out) {
            if (doc.contains(key) && doc[key].is_boolean()) {
                out = doc[key].get<bool>();
            }
        }

        std::string readStringOr(const nlohmann::json &doc, const char *key1, const char *key2,
                                 std::string_view fallback = {}) {
            if (key1 != nullptr && doc.contains(key1) && doc[key1].is_string()) {
                return doc[key1].get<std::string>();
            }
            if (key2 != nullptr && doc.contains(key2) && doc[key2].is_string()) {
                return doc[key2].get<std::string>();
            }
            return std::string(fallback);
        }

        bool isValidRulesDir(const std::filesystem::path &dir) noexcept {
            if (dir.empty()) {
                return false;
            }
            std::error_code ec;
            return std::filesystem::is_directory(dir, ec);
        }

    } // namespace

    std::filesystem::path RuleRegistry::discoverRulesDirectory(std::string_view override_dir) {
        if (!override_dir.empty()) {
            const std::filesystem::path candidate(override_dir);
            if (isValidRulesDir(candidate)) {
                return candidate;
            }
        }

        if (const char *env_dir = std::getenv("TRACEQL_RULES_DIR"); env_dir != nullptr && env_dir[0] != '\0') {
            const std::filesystem::path candidate(env_dir);
            if (isValidRulesDir(candidate)) {
                return candidate;
            }
        }

#ifdef TRACEQL_HAS_DLFCN
        {
            Dl_info dl_info{};
            if (dladdr(reinterpret_cast<const void *>(&RuleRegistry::discoverRulesDirectory), &dl_info) != 0 &&
                dl_info.dli_fname != nullptr) {
                const std::filesystem::path lib_path(dl_info.dli_fname);
                const std::filesystem::path candidate =
                    (lib_path.parent_path() / ".." / "datasets" / "rules").lexically_normal();
                if (isValidRulesDir(candidate)) {
                    return candidate;
                }
            }
        }
#endif

        {
            std::error_code ec;
            const std::filesystem::path exe_path = std::filesystem::read_symlink("/proc/self/exe", ec);
            if (!ec && !exe_path.empty()) {
                const std::filesystem::path candidate =
                    (exe_path.parent_path() / ".." / "datasets" / "rules").lexically_normal();
                if (isValidRulesDir(candidate)) {
                    return candidate;
                }
            }
        }

        {
            std::error_code ec;
            const std::filesystem::path cwd = std::filesystem::current_path(ec);
            if (!ec && !cwd.empty()) {
                const std::filesystem::path candidate = cwd / "datasets" / "rules";
                if (isValidRulesDir(candidate)) {
                    return candidate;
                }
            }
        }

#ifdef TRACEQL_DEFAULT_RULES_DIR
        {
            const std::filesystem::path candidate(TRACEQL_DEFAULT_RULES_DIR);
            if (isValidRulesDir(candidate)) {
                return candidate;
            }
        }
#endif

        return {};
    }

    bool RuleRegistry::loadFromDirectory(const std::filesystem::path &dir) {
        if (!isValidRulesDir(dir)) {
            return false;
        }

        std::error_code ec;
        std::vector<std::filesystem::path> json_files;
        for (const auto &entry : std::filesystem::directory_iterator(dir, ec)) {
            if (ec) {
                break;
            }
            if (entry.is_regular_file(ec) && entry.path().extension() == ".json") {
                json_files.push_back(entry.path());
            }
        }
        std::sort(json_files.begin(), json_files.end());

        bool loaded_any = false;
        for (const std::filesystem::path &file_path : json_files) {
            std::ifstream in(file_path, std::ios::binary);
            if (!in.is_open()) {
                continue;
            }
            std::ostringstream ss;
            ss << in.rdbuf();
            const nlohmann::json doc = nlohmann::json::parse(ss.str(), nullptr, false);
            if (doc.is_discarded() || !doc.is_object()) {
                continue;
            }

            loaded_any = true;
            appendStringArray(doc, "hotScopeTokens", hot_scope_tokens_, true);
            appendStringArray(doc, "hotFunctionNames", hot_function_names_, true);
            appendStringArray(doc, "systemRawPrefixes", system_raw_prefixes_);
            appendStringArray(doc, "systemDemangledPrefixes", system_demangled_prefixes_);
            appendStringArray(doc, "traceZoneMarkers", trace_zone_markers_);
            appendStringArray(doc, "framePresentApis", frame_present_apis_);

            if (doc.contains("rules") && doc["rules"].is_array()) {
                for (const auto &item : doc["rules"]) {
                    if (!item.is_object()) {
                        continue;
                    }
                    IrPatternRule rule;
                    rule.id = readStringOr(item, "id", nullptr);
                    rule.kind = parseRuleKind(readStringOr(item, "kind", nullptr));
                    rule.severity = readStringOr(item, "severity", nullptr, "Medium");
                    rule.category = readStringOr(item, "category", nullptr, "L1L3Locality");
                    rule.summary = readStringOr(item, "summary", nullptr);
                    rule.message_template = readStringOr(item, "messageTemplate", "message_template");
                    readBool(item, "requireLoop", rule.require_loop);
                    readBool(item, "require_loop", rule.require_loop);
                    readBool(item, "requireHotOrLoop", rule.require_hot_or_loop);
                    readBool(item, "require_hot_or_loop", rule.require_hot_or_loop);
                    appendStringArray(item, "rawExact", rule.raw_exact);
                    appendStringArray(item, "raw_exact", rule.raw_exact);
                    appendStringArray(item, "demangledSubstrings", rule.demangled_substrings);
                    appendStringArray(item, "demangled_substrings", rule.demangled_substrings);
                    appendStringArray(item, "excludeSubstrings", rule.exclude_substrings);
                    appendStringArray(item, "exclude_substrings", rule.exclude_substrings);
                    rule.backend = readStringOr(item, "backend", nullptr, "*");
                    if (!rule.id.empty()) {
                        rules_.push_back(std::move(rule));
                    }
                }
            }
        }

        return loaded_any;
    }

    RuleRegistry RuleRegistry::createDefault() {
        RuleRegistry reg;
        const std::filesystem::path dir = discoverRulesDirectory();
        if (!dir.empty()) {
            (void)reg.loadFromDirectory(dir);
        }
        return reg;
    }

    void RuleRegistry::appendApisToRule(std::string_view rule_id, const std::vector<std::string> &apis) {
        if (apis.empty()) {
            return;
        }
        IrPatternRule *fallback = nullptr;
        for (IrPatternRule &rule : rules_) {
            if (rule.id == rule_id) {
                if (rule.backend == "*") {
                    for (const std::string &api : apis) {
                        if (!api.empty()) {
                            rule.demangled_substrings.push_back(api);
                        }
                    }
                    return;
                }
                if (fallback == nullptr) {
                    fallback = &rule;
                }
            }
        }
        if (fallback != nullptr) {
            for (const std::string &api : apis) {
                if (!api.empty()) {
                    fallback->demangled_substrings.push_back(api);
                }
            }
        }
    }

    void RuleRegistry::mergeFromConfig(const TraceqlConfig &cfg) {
        if (!cfg.rules_dir.empty()) {
            const std::filesystem::path custom_dir = discoverRulesDirectory(cfg.rules_dir);
            if (!custom_dir.empty()) {
                rules_.clear();
                trace_zone_markers_.clear();
                frame_present_apis_.clear();
                hot_scope_tokens_.clear();
                hot_function_names_.clear();
                system_raw_prefixes_.clear();
                system_demangled_prefixes_.clear();
                (void)loadFromDirectory(custom_dir);
            }
        }

        for (const std::string &marker : cfg.trace_zone_markers) {
            if (!marker.empty()) {
                trace_zone_markers_.push_back(marker);
            }
        }
        for (const std::string &api : cfg.frame_present_apis) {
            if (!api.empty()) {
                frame_present_apis_.push_back(api);
            }
        }
        for (const std::string &hot_fn : cfg.hot_functions) {
            if (!hot_fn.empty()) {
                config_hot_functions_.push_back(hot_fn);
            }
        }

        rule_severities_ = cfg.rule_severities;

        if (!cfg.gpu_backends.empty()) {
            rules_.erase(std::remove_if(rules_.begin(), rules_.end(),
                                        [&](const IrPatternRule &rule) {
                                            return !rule.backend.empty() && rule.backend != "*" &&
                                                   !containsBackend(cfg.gpu_backends, rule.backend);
                                        }),
                         rules_.end());
        }

        appendApisToRule("perf/hot-path-alloc", cfg.hot_alloc_apis);
        appendApisToRule("gpu/state-churn", cfg.gpu_state_churn_apis);
        appendApisToRule("gpu/sync-stall", cfg.gpu_sync_stall_apis);
        appendApisToRule("gpu/shader-submit", cfg.gpu_shader_submit_apis);

        for (const CustomRuleConfig &cr : cfg.custom_rules) {
            IrPatternRule rule;
            rule.id = cr.id.empty() ? "custom/pattern-001" : cr.id;
            rule.kind = parseRuleKind(cr.kind);
            rule.severity = cr.severity.empty() ? "Medium" : cr.severity;
            rule.category = cr.category.empty() ? "L1L3Locality" : cr.category;
            rule.summary = cr.summary.empty() ? "Custom IR pattern match" : cr.summary;
            rule.message_template = cr.message_template;
            rule.require_loop = cr.require_loop;
            rule.require_hot_or_loop = cr.require_hot_or_loop;
            rule.raw_exact = cr.raw_exact;
            rule.demangled_substrings = cr.demangled_substrings;
            rule.exclude_substrings = cr.exclude_substrings;
            rule.backend = "*";

            rules_.erase(std::remove_if(rules_.begin(), rules_.end(),
                                        [&](const IrPatternRule &existing) { return existing.id == rule.id; }),
                         rules_.end());
            rules_.push_back(std::move(rule));
        }

        if (!rule_severities_.empty()) {
            rules_.erase(std::remove_if(rules_.begin(), rules_.end(),
                                        [&](const IrPatternRule &rule) { return !isRuleEnabled(rule.id); }),
                         rules_.end());
            for (IrPatternRule &rule : rules_) {
                const std::string_view sev = ruleSeverityOverride(rule.id);
                if (!sev.empty()) {
                    rule.severity = std::string(sev);
                }
            }
        }
    }

    bool RuleRegistry::isRuleEnabled(std::string_view rule_id) const noexcept {
        if (rule_severities_.empty()) {
            return true;
        }
        const auto it = rule_severities_.find(std::string(rule_id));
        if (it == rule_severities_.end()) {
            return true;
        }
        return toLowerAscii(it->second) != "off";
    }

    std::string_view RuleRegistry::ruleSeverityOverride(std::string_view rule_id) const noexcept {
        if (rule_severities_.empty()) {
            return {};
        }
        const auto it = rule_severities_.find(std::string(rule_id));
        if (it == rule_severities_.end()) {
            return {};
        }
        if (it->second == "off" || it->second == "OFF") {
            return {};
        }
        return it->second;
    }

    const IrPatternRule *RuleRegistry::matchCall(IrRuleKind kind, std::string_view raw_name,
                                                 std::string_view demangled_name, uint32_t loop_depth,
                                                 bool is_hot_fn) const noexcept {
        for (const IrPatternRule &rule : rules_) {
            if (rule.kind != kind) {
                continue;
            }
            if (matchesRule(rule, raw_name, demangled_name, loop_depth, is_hot_fn)) {
                return &rule;
            }
        }
        return nullptr;
    }

    bool RuleRegistry::isTraceZoneMarker(std::string_view raw_name, std::string_view demangled_name) const noexcept {
        return containsAny(raw_name, trace_zone_markers_) || containsAny(demangled_name, trace_zone_markers_);
    }

    bool RuleRegistry::isFramePresentCall(std::string_view raw_name, std::string_view demangled_name) const noexcept {
        return containsAny(raw_name, frame_present_apis_) || containsAny(demangled_name, frame_present_apis_);
    }

    bool RuleRegistry::isHotFunction(std::string_view fn_name) const noexcept {
        if (fn_name.empty()) {
            return false;
        }
        for (const std::string &pat : config_hot_functions_) {
            if (!pat.empty() && fn_name.find(pat) != std::string_view::npos) {
                return true;
            }
        }

        const std::string lower = toLowerAscii(fn_name);
        for (const std::string &tok : hot_scope_tokens_) {
            if (!tok.empty() && lower.find(tok) != std::string::npos) {
                return true;
            }
        }
        for (const std::string &name : hot_function_names_) {
            if (!name.empty() && lower == name) {
                return true;
            }
        }
        return false;
    }

    bool RuleRegistry::isSystemFunction(std::string_view raw_name, std::string_view demangled_name) const noexcept {
        return startsWithAny(raw_name, system_raw_prefixes_) ||
               startsWithAny(demangled_name, system_demangled_prefixes_);
    }

} // namespace traceql
