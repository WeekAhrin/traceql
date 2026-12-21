#pragma once

#include "traceql_analysis/perf_analyzer.h"
#include "traceql_codegen/codegen_deps.h"
#include "traceql_interpose/interpose_config.h"

#include <string_view>
#include <vector>

namespace traceql {

    /// @brief Evaluates declarative `InterposeVerifyConfig` rules against actual binary dependencies
    ///        (`DT_NEEDED`, `UND` imports, and optional defined symbols). Zero hardcoded library names.
    [[nodiscard]] std::vector<PerfFinding> verifyBinaryInterposition(
        const InterposeVerifyConfig &verify,
        const BinaryDependencyInfo &bin_deps,
        std::string_view binary_name,
        const std::vector<std::string> &present_symbols = {});

} // namespace traceql
