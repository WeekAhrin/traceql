#pragma once

#include "traceql_base/rule_registry.h"

#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace traceql::rule_detail {

    std::string toLowerAscii(std::string_view s);
    bool equalsIgnoreCaseAscii(std::string_view a, std::string_view b) noexcept;
    int severityRank(std::string_view sev) noexcept;
    bool matchWildcardPattern(std::string_view pattern, std::string_view rule_id) noexcept;
    const std::string *findRuleSeverityMatch(const std::unordered_map<std::string, std::string> &map,
                                             std::string_view rule_id) noexcept;
    bool containsBackend(const std::vector<std::string> &backends, std::string_view target) noexcept;
    bool containsAny(std::string_view haystack, const std::vector<std::string> &needles) noexcept;
    bool startsWithAny(std::string_view str, const std::vector<std::string> &prefixes) noexcept;
    bool matchesRule(const IrPatternRule &rule, std::string_view raw_name, std::string_view demangled_name,
                         uint32_t loop_depth, bool is_hot_fn) noexcept;

} // namespace traceql::rule_detail
