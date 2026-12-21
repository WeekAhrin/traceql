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

        int severityRank(std::string_view sev) noexcept {
            if (equalsIgnoreCaseAscii(sev, "error") || equalsIgnoreCaseAscii(sev, "critical") ||
                equalsIgnoreCaseAscii(sev, "high") || equalsIgnoreCaseAscii(sev, "fatal")) {
                return 3;
            }
            if (equalsIgnoreCaseAscii(sev, "warn") || equalsIgnoreCaseAscii(sev, "warning") ||
                equalsIgnoreCaseAscii(sev, "medium")) {
                return 2;
            }
            if (equalsIgnoreCaseAscii(sev, "info") || equalsIgnoreCaseAscii(sev, "note") ||
                equalsIgnoreCaseAscii(sev, "low")) {
                return 1;
            }
            return 0;
        }

        bool matchWildcardPattern(std::string_view pattern, std::string_view rule_id) noexcept {
            if (pattern.empty()) {
                return false;
            }
            if (pattern == rule_id) {
                return true;
            }
            if (pattern.back() == '*') {
                const std::string_view prefix = pattern.substr(0, pattern.size() - 1);
                return rule_id.starts_with(prefix);
            }
            return false;
        }

        const std::string *findRuleSeverityMatch(const std::unordered_map<std::string, std::string> &map,
                                                 std::string_view rule_id) noexcept {
            const std::string *best_wildcard = nullptr;
            size_t best_prefix_len = 0;
            bool has_wildcard = false;
            for (const auto &[pattern, severity] : map) {
                if (pattern == rule_id) {
                    return &severity;
                }
                if (!pattern.empty() && pattern.back() == '*') {
                    const std::string_view prefix(pattern.data(), pattern.size() - 1);
                    if (rule_id.starts_with(prefix) && (!has_wildcard || prefix.size() > best_prefix_len)) {
                        best_wildcard = &severity;
                        best_prefix_len = prefix.size();
                        has_wildcard = true;
                    }
                }
            }
            return best_wildcard;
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
            appendStringArray(doc, "shaderSdfTokens", shader_sdf_tokens_, true);
            appendStringArray(doc, "shader_sdf_tokens", shader_sdf_tokens_, true);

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
                    if (item.contains("domain") && item["domain"].is_string()) {
                        rule.domain = TraceqlConfig::parseDomain(item["domain"].get<std::string>());
                    } else if (rule.backend != "*" || rule.category == "Gpu") {
                        rule.domain = TargetDomain::Gpu;
                    }
                    rule.target = readStringOr(item, "target", nullptr, rule.backend.empty() ? "*" : rule.backend);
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
        config_ = cfg;
        warnings_as_errors_ = cfg.warnings_as_errors;
        fail_on_ = cfg.fail_on.empty() ? std::string("error") : toLowerAscii(cfg.fail_on);
        error_rules_ = cfg.error_rules;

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
                shader_sdf_tokens_.clear();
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
        for (const std::string &tok : cfg.shader_sdf_tokens) {
            if (!tok.empty()) {
                shader_sdf_tokens_.push_back(toLowerAscii(tok));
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
            rule.domain = cr.domain;
            rule.target = cr.target.empty() ? "*" : cr.target;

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

    TargetDomain RuleRegistry::parseDomain(std::string_view s) noexcept {
        return TraceqlConfig::parseDomain(s);
    }

    bool RuleRegistry::isRuleActiveForTargets(std::string_view rule_id, TargetDomain domain,
                                              std::string_view target) const noexcept {
        if (!isRuleEnabled(rule_id)) {
            return false;
        }
        if (domain != TargetDomain::Any && !rule_severities_.empty()) {
            const std::string_view dom = TraceqlConfig::domainName(domain);
            const std::string *best_override = nullptr;
            size_t best_score = 0;

            auto consider = [&](const std::string &pattern, const std::string &severity) noexcept {
                // Match "<domain>/<rule_id>" exact, "<domain>/<prefix>*", or "<domain>/<target>/<prefix>*"
                if (pattern.size() <= dom.size() + 1) {
                    return;
                }
                if (!pattern.starts_with(dom) || pattern[dom.size()] != '/') {
                    return;
                }
                const std::string_view rest(pattern.data() + dom.size() + 1, pattern.size() - dom.size() - 1);
                if (rest == rule_id) {
                    best_override = &severity;
                    best_score = pattern.size() + 10000;
                    return;
                }
                if (!target.empty() && target != "*" && rest.size() > target.size() + 1 &&
                    rest.starts_with(target) && rest[target.size()] == '/') {
                    const std::string_view sub = rest.substr(target.size() + 1);
                    if (sub == rule_id) {
                        best_override = &severity;
                        best_score = pattern.size() + 20000;
                        return;
                    }
                    if (!sub.empty() && sub.back() == '*' &&
                        rule_id.starts_with(sub.substr(0, sub.size() - 1))) {
                        const size_t score = pattern.size() + 1000;
                        if (score > best_score) {
                            best_override = &severity;
                            best_score = score;
                        }
                    }
                    return;
                }
                if (!rest.empty() && rest.back() == '*' &&
                    rule_id.starts_with(rest.substr(0, rest.size() - 1))) {
                    const size_t score = pattern.size();
                    if (score > best_score) {
                        best_override = &severity;
                        best_score = score;
                    }
                }
            };

            for (const auto &[pattern, severity] : rule_severities_) {
                consider(pattern, severity);
            }
            if (best_override != nullptr && equalsIgnoreCaseAscii(*best_override, "off")) {
                return false;
            }
        }
        return config_.isTargetMatch(domain, target);
    }

    bool RuleRegistry::isRuleEnabled(std::string_view rule_id) const noexcept {
        if (rule_severities_.empty()) {
            return true;
        }
        const std::string *matched = findRuleSeverityMatch(rule_severities_, rule_id);
        if (matched == nullptr) {
            return true;
        }
        return !equalsIgnoreCaseAscii(*matched, "off");
    }

    std::string_view RuleRegistry::ruleSeverityOverride(std::string_view rule_id) const noexcept {
        if (rule_severities_.empty()) {
            return {};
        }
        const std::string *matched = findRuleSeverityMatch(rule_severities_, rule_id);
        if (matched == nullptr || equalsIgnoreCaseAscii(*matched, "off")) {
            return {};
        }
        return *matched;
    }

    bool RuleRegistry::isRuleWarningAsError(std::string_view rule_id) const noexcept {
        if (warnings_as_errors_) {
            return true;
        }
        for (const std::string &pattern : error_rules_) {
            if (matchWildcardPattern(pattern, rule_id)) {
                return true;
            }
        }
        return false;
    }

    std::string_view RuleRegistry::effectiveSeverity(std::string_view rule_id,
                                                     std::string_view default_severity) const noexcept {
        const std::string *matched = findRuleSeverityMatch(rule_severities_, rule_id);
        if (matched != nullptr && equalsIgnoreCaseAscii(*matched, "off")) {
            return "off";
        }
        const std::string_view base = (matched != nullptr) ? std::string_view(*matched) : default_severity;
        if (severityRank(base) == 2 && isRuleWarningAsError(rule_id)) {
            return "error";
        }
        return base;
    }

    bool RuleRegistry::shouldFailBuild(std::string_view effective_severity) const noexcept {
        const int fail_rank = severityRank(fail_on_);
        if (fail_rank <= 0) {
            return false;
        }
        return severityRank(effective_severity) >= fail_rank;
    }

    void RuleRegistry::setRuleSeverity(std::string rule_id, std::string severity) {
        std::string normalized = toLowerAscii(severity);
        rule_severities_[rule_id] = normalized;
        config_.rule_severities[std::move(rule_id)] = std::move(normalized);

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

    void RuleRegistry::setWarningsAsErrors(bool enabled) {
        warnings_as_errors_ = enabled;
        config_.warnings_as_errors = enabled;
    }

    void RuleRegistry::setFailOn(std::string level) {
        fail_on_ = level.empty() ? std::string("error") : toLowerAscii(level);
        config_.fail_on = fail_on_;
    }

    void RuleRegistry::addErrorRule(std::string pattern) {
        if (pattern.empty()) {
            return;
        }
        error_rules_.push_back(pattern);
        config_.error_rules.push_back(std::move(pattern));
    }

    void RuleRegistry::setTargetAbis(std::vector<std::string> abis) {
        config_.target_abis = std::move(abis);
    }

    bool RuleRegistry::applyProfile(std::string_view profile_name) {
        if (!config_.applyProfile(profile_name)) {
            return false;
        }
        warnings_as_errors_ = config_.warnings_as_errors;
        fail_on_ = config_.fail_on.empty() ? std::string("error") : toLowerAscii(config_.fail_on);
        error_rules_ = config_.error_rules;
        rule_severities_ = config_.rule_severities;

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
        return true;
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
