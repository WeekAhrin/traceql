#pragma once

#include "traceql_analysis/perf_analyzer.h"

#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace traceql {

    /// @brief Writes `layouts` to a JSON ABI baseline snapshot file.
    bool writeAbiBaseline(const std::filesystem::path &path, const std::vector<StructLayoutMetric> &layouts);

    /// @brief Loads `StructLayoutMetric` records from either an ABI snapshot (`structs`)
    ///        or a full TraceQL report JSON (`worst_structs`).
    bool loadAbiBaseline(const std::filesystem::path &path, std::vector<StructLayoutMetric> &out_layouts);

    /// @brief Compares `current` struct layouts against `baseline` and emits `abi/layout-drift` findings.
    [[nodiscard]] std::vector<PerfFinding> checkAbiLayoutDrift(const std::vector<StructLayoutMetric> &baseline,
                                                               const std::vector<StructLayoutMetric> &current,
                                                               std::string_view baseline_label);

} // namespace traceql
