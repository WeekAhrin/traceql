#pragma once

#include "traceql_analysis/perf_analyzer.h"
#include "traceql_artifact/artifact_context.h"

#include <nlohmann/json.hpp>
#include <string>
#include <vector>

namespace traceql {

    struct BuiltinPassResult {
        bool ok{true};
        std::string summary;
        std::vector<PerfFinding> findings;
    };

    /// @brief Runs a built-in artifact pass (`deps`, `size-budget`, `hardening`).
    [[nodiscard]] BuiltinPassResult runBuiltinArtifactPass(const std::string &use_name, const ArtifactContext &ctx,
                                                           const nlohmann::json &options);

} // namespace traceql
