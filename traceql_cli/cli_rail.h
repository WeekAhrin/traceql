#pragma once

#include "traceql_analysis/perf_analyzer.h"
#include "traceql_base/traceql_config.h"
#if !defined(TRACEQL_HAS_CODEGEN_ANALYZER) || TRACEQL_HAS_CODEGEN_ANALYZER
#include "traceql_codegen/codegen_deps.h"
#endif

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace traceql {

    /// @brief Single row in the compact Rail / Timeline CLI output.
    struct RailStep {
        std::string label;
        uint32_t score{100};
        std::string status;
        std::string detail;
    };

    /// @brief Returns true if stdout is a TTY and `NO_COLOR` is unset/empty.
    [[nodiscard]] bool useCompactAnsiColors() noexcept;

    /// @brief Renders an ASCII progress bar like `[######....]` with optional ANSI color.
    [[nodiscard]] std::string renderRailBar(uint32_t score, bool ansi, size_t width = 10);

    /// @brief Computes normalized weighted-density exponential score (`0..100`) from `ScoringConfig`.
    [[nodiscard]] uint32_t computeWeightedDensityScore(const std::vector<PerfFinding> &findings, size_t scope_units,
                                                       const ScoringConfig &sc);

    /// @brief Formats a single Rail / Timeline row (`├─` or `╰─`).
    [[nodiscard]] std::string formatRailRow(std::string_view label, uint32_t score, std::string_view status,
                                            std::string_view detail, bool ansi, bool is_done = false);

    /// @brief Builds a `RailStep` summarizing a vector of `PerfFinding`s against `scope_units`.
    [[nodiscard]] RailStep makeFindingsRailStep(std::string label, const std::vector<PerfFinding> &findings,
                                                size_t scope_units, const ScoringConfig &sc,
                                                std::string_view clean_detail, std::string_view extra_suffix = {});

#if !defined(TRACEQL_HAS_CODEGEN_ANALYZER) || TRACEQL_HAS_CODEGEN_ANALYZER
    /// @brief Formats the non-compact `libs` / `confirm` / `dropped` / `imports` detail lines under `├─ deps`.
    void printBinaryDepsDetail(const BinaryDependencyInfo &bin_deps, const ReconciledDepsResult &reconciled);

    /// @brief Appends `"deps": {...}` into a serialized JSON report string when `bin_deps.tool_available`.
    void appendDepsJsonField(std::string &json_out, const BinaryDependencyInfo &bin_deps,
                             const ReconciledDepsResult &reconciled);

    /// @brief Runs declarative `interposition.verify` checks against `bin_deps` and appends findings to `report`.
    /// @return Number of verification findings emitted.
    size_t runInterposeVerification(const std::string &config_path, const BinaryDependencyInfo &bin_deps,
                                    const std::filesystem::path &binary_path, ProgramReport &report);
#endif

} // namespace traceql
