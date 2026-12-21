#pragma once

#include "traceql_analysis/perf_analyzer.h"
#include "traceql_base/rule_registry.h"

#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace traceql {

    /// @brief Recognized shader container or source format.
    enum class ShaderFormat {
        Auto = 0,
        Spirv,
        Glsl,
        Hlsl,
        Metal,
        Wgsl,
        BgfxSource,
        BgfxBinary
    };

    /// @brief Static metrics collected from a SPIR-V module, shader source, or bgfx container.
    struct ShaderStats {
        ShaderFormat format{ShaderFormat::Auto};
        std::string stage;
        uint32_t files_analyzed{0};
        uint32_t instruction_count{0};
        uint32_t texture_samples{0};
        uint32_t branches{0};
        uint32_t fp16_ops{0};
        uint32_t fp32_ops{0};
        uint32_t local_array_bytes{0};
        uint32_t uniforms{0};
        bool uses_discard{false};
        bool writes_frag_depth{false};
        bool has_subgroup_ops{false};
    };

    /// @brief Combined shader telemetry, gated performance findings, and tool notes.
    struct ShaderAnalysisResult {
        ShaderStats stats;
        std::vector<PerfFinding> findings;
        std::string tool_notes;
    };

    /// @brief Standalone analyzer for SPIR-V binaries, shader sources, and bgfx compiled containers.
    class ShaderAnalyzer {
      public:
        /// @brief Detects shader format from file extension and/or leading magic bytes.
        [[nodiscard]] static ShaderFormat detectFormat(const std::filesystem::path &path,
                                                       const std::vector<uint8_t> &bytes = {});

        /// @brief Reads and analyzes a single shader file against `rules`.
        [[nodiscard]] static ShaderAnalysisResult analyzeFile(const std::filesystem::path &path,
                                                              const RuleRegistry &rules);

        /// @brief Analyzes an in-memory shader buffer against `rules`.
        [[nodiscard]] static ShaderAnalysisResult analyzeBuffer(const std::vector<uint8_t> &bytes,
                                                                ShaderFormat format, std::string_view name,
                                                                const RuleRegistry &rules);

        /// @brief Recursively analyzes supported shader files under `dir` and aggregates results.
        [[nodiscard]] static ShaderAnalysisResult analyzeDirectory(const std::filesystem::path &dir,
                                                                   const RuleRegistry &rules);

        /// @brief Returns true if `tool_name` is found as an executable on `PATH`.
        [[nodiscard]] static bool isExternalToolAvailable(std::string_view tool_name) noexcept;

        /// @brief Runs `malioc --format=json` when installed and parses real cycle/register stats.
        [[nodiscard]] static std::vector<PerfFinding> analyzeWithMalioc(const std::filesystem::path &path,
                                                                        std::string_view core_name = {});

        /// @brief Runs AMD Radeon GPU Analyzer (`rga`) when installed on `PATH`; returns empty if absent.
        [[nodiscard]] static std::vector<PerfFinding> analyzeWithRga(const std::filesystem::path &path,
                                                                     std::string_view asic = "gfx1100",
                                                                     const RuleRegistry &rules = {});

        /// @brief Validates a SPIR-V file with `spirv-val` when installed on `PATH`.
        /// Returns `true` when valid or when `spirv-val` is unavailable, `false` with diagnostics when invalid.
        [[nodiscard]] static bool validateWithSpirvVal(const std::filesystem::path &path,
                                                       std::string *diagnostics = nullptr);
    };

} // namespace traceql
