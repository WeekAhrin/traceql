#pragma once

#include "traceql_patterns/project_aggregator.h"

#include <nlohmann/json.hpp>
#include <string>
#include <string_view>
#include <vector>

namespace traceql::aggregator_detail {

    std::string_view trimView(std::string_view sv);
    bool endsWithInsensitive(std::string_view text, std::string_view suffix);
    bool isPseudoCaller(std::string_view caller);
    std::vector<std::string> splitTopLevelComma(std::string_view inner);
    void populateFromSignature(std::string_view signature, CallPatternRecord &rec);
    void populateFromPattern(std::string_view pattern, CallPatternRecord &rec);
    bool parseCallRecordFromJson(const nlohmann::json &obj, CallPatternRecord &rec);
    bool parseTaintSummaryFromJson(const nlohmann::json &obj, std::string &func_name, FunctionTaintSummary &summary);
    void appendUniqueTag(std::vector<std::string> &tags, std::string tag);
    bool hasTag(const std::vector<std::string> &tags, std::string_view tag);
    std::string escapeMermaidLabel(std::string_view text);
    std::string escapeDotString(std::string_view text);
    bool isDangerousSinkRecord(const CallPatternRecord &rec);

} // namespace traceql::aggregator_detail
