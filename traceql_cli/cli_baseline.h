#pragma once

#include "traceql_analysis/perf_analyzer.h"

#include <string>
#include <string_view>
#include <unordered_set>

namespace traceql {

    /// @brief Builds a stable fingerprint (`rule_id|normalized_file|function_or_type`) for baseline diffing.
    [[nodiscard]] std::string findingFingerprint(std::string_view rule_id, std::string_view file,
                                                 std::string_view function_or_type);

    /// @brief Loads baseline fingerprints from a minimal baseline JSON or prior `--emit-report` JSON.
    [[nodiscard]] bool loadBaselineFingerprints(const std::string &path, std::unordered_set<std::string> &out,
                                                std::string &error_out);

    /// @brief Writes sorted, deduplicated finding fingerprints from `report` to `path`.
    [[nodiscard]] bool writeBaselineFile(const std::string &path, const ProgramReport &report);

    /// @brief Writes `content` to `path`, creating parent directories as needed.
    [[nodiscard]] bool writeTextFile(const std::string &path, std::string_view content, std::string_view label);

} // namespace traceql
