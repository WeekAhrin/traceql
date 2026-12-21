#pragma once

#include "traceql_analysis/dataset_loader.h"

#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

namespace traceql::dataset_detail {

        struct SigmaCondNode {
            enum class Kind { Ident, Not, And, Or, OneOf, AllOf };
            Kind kind = Kind::Ident;
            std::string target;
            std::unique_ptr<SigmaCondNode> left;
            std::unique_ptr<SigmaCondNode> right;
        };

        constexpr std::string_view kRegexPrefix = "\x01RE:";


    enum class SigmaModifier { None, Regex, Contains, StartsWith, EndsWith };

    std::string trim(std::string_view sv);
    std::string toLower(std::string_view sv);
    std::string stripQuotes(std::string_view sv);
    uint32_t severityToRisk(std::string_view sev);
    uint32_t categoryToDefaultRisk(std::string_view cat);
    std::string normalizeSymbolKey(std::string_view sym);
    void appendUnique(std::vector<std::string> &out, std::string value);
    std::vector<std::string> parseTomlStringList(std::string_view text);
    bool isIdentifierChar(char ch);
    bool containsWholeWord(std::string_view haystack, std::string_view word);
    std::string stripEqlNegationsAndComments(std::string_view query);
    std::string cleanElasticPattern(std::string val, bool allow_paths_and_wildcards);
    size_t coreTokenLength(std::string_view sv);
    void extractFieldQuotedValues(std::string_view query, std::string_view field_name,
                                      std::vector<std::string> &out, const std::vector<std::string_view> &ignore_list,
                                      bool allow_paths_and_wildcards = false, size_t min_core_len = 1);
    std::vector<std::string_view> splitEqlTopLevelAnd(std::string_view query);
    std::vector<std::string> extractElasticIndicatorsFromChunk(std::string_view pos_query);
    void extractElasticRuleIndicators(std::string_view query, std::string_view title, std::string_view description,
                                      DatasetRule &rule);
    bool isCommandOrPathIndicator(std::string_view ind);
    bool matchWildcardInsensitive(std::string_view pattern, std::string_view text);
    bool containsInsensitiveWordBoundary(std::string_view haystack, std::string_view needle);
    bool equalsInsensitive(std::string_view a, std::string_view b);
    bool isGenericEnvToken(std::string_view token);
    size_t countNonWildcardChars(std::string_view s);
    bool matchIndicatorPattern(std::string_view pattern, std::string_view indicator);
    bool selectionMatchesIndicators(const std::vector<std::string> &patterns,
                                    const std::vector<std::string> &indicators);
    bool selectionMatchesAllPatterns(const std::vector<std::string> &patterns,
                                     const std::vector<std::string> &indicators);
    bool evalRuleSelection(const DatasetRule &rule, const std::string &sel_name,
                           const std::vector<std::string> &indicators);
    bool evalSigmaCondNode(const SigmaCondNode &node, const DatasetRule &rule,
                           const std::vector<std::string> &indicators);
    bool hasSigmaAllModifier(std::string_view field_key);
    SigmaModifier parseSigmaFieldModifiers(std::string_view field_key);
    std::string applySigmaModifier(std::string val, SigmaModifier mod);
    bool isCleanApiSymbol(std::string_view sym);
    bool hasRegexMetacharacters(std::string_view sv);
    std::string_view extractStaticLiteralCore(std::string_view pattern);


    std::unique_ptr<SigmaCondNode> parseSigmaCondition(std::string_view cond);

} // namespace traceql::dataset_detail
