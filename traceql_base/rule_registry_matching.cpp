#include "traceql_base/rule_registry.h"
#include "traceql_base/rule_registry_internal.h"

#include <algorithm>
#include <cctype>
#include <string>
#include <string_view>

namespace traceql {

    using namespace rule_detail;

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
