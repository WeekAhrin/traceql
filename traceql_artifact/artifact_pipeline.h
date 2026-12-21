#pragma once

#include "traceql_analysis/perf_analyzer.h"
#include "traceql_artifact/artifact_context.h"

#include <cstdint>
#include <nlohmann/json.hpp>
#include <string>
#include <vector>

namespace traceql {

    enum class ArtifactStage : uint8_t {
        Inspect = 0,
        Transform = 1,
        Verify = 2,
        Test = 3,
    };

    struct ArtifactPassSpec {
        std::string name;
        std::string kind; ///< "builtin", "python", "command", "plugin"
        std::string use;  ///< For kind=="builtin"
        std::string script;
        std::string plugin_path;
        std::vector<std::string> cmd;
        ArtifactStage stage{ArtifactStage::Verify};
        std::string fail_on{"error"};
        std::vector<std::string> profiles;
        uint32_t timeout_sec{60};
        nlohmann::json options = nlohmann::json::object();
    };

    struct ArtifactPipelineConfig {
        bool enabled{false};
        bool context_cache{true};
        std::vector<ArtifactPassSpec> passes;

        [[nodiscard]] static ArtifactPipelineConfig loadFromConfigFile(const std::string &config_path);
        [[nodiscard]] static ArtifactPipelineConfig parseFromJson(const nlohmann::json &artifact_obj,
                                                                  const std::string &base_dir = {});
    };

    struct ArtifactPassResult {
        std::string name;
        std::string kind;
        ArtifactStage stage{ArtifactStage::Verify};
        bool passed{true};
        bool skipped{false};
        bool artifact_modified{false};
        int exit_code{0};
        std::string summary;
        std::vector<PerfFinding> findings;
    };

    struct ArtifactPipelineResult {
        bool ok{true};
        ArtifactContext final_context;
        std::vector<ArtifactPassResult> pass_results;
        std::vector<PerfFinding> all_findings;
    };

    /// @brief Runs configured post-link artifact passes ordered by stage:
    ///        inspect -> transform -> verify -> test.
    [[nodiscard]] ArtifactPipelineResult runArtifactPipeline(const std::string &artifact_path,
                                                             const ArtifactPipelineConfig &cfg,
                                                             const std::string &project_build_dir = {},
                                                             const std::string &active_profile = {});

    [[nodiscard]] std::string_view artifactStageName(ArtifactStage stage) noexcept;

} // namespace traceql
