#pragma once

#include "traceql_shader/shader_analyzer.h"

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace traceql::shader_detail {

    constexpr uint32_t kSpirvMagicLE = 0x07230203u;
    constexpr uint32_t kSpirvMagicBE = 0x03022307u;

    /// @brief Lowercases an ASCII string view.
    [[nodiscard]] std::string toLower(std::string_view s);

    /// @brief Returns true if `lower_text` contains any non-empty token in `tokens`.
    [[nodiscard]] bool containsAnyToken(std::string_view lower_text,
                                        const std::vector<std::string> &tokens) noexcept;

    /// @brief Reads a 32-bit little-endian integer from `p`.
    [[nodiscard]] uint32_t readU32LE(const uint8_t *p) noexcept;

    /// @brief Emits a `PerfFinding` gated through `rules.isRuleActiveForTargets` and `rules.effectiveSeverity`.
    void emitGatedFinding(std::vector<PerfFinding> &out, const RuleRegistry &rules, std::string_view rule_id,
                          std::string_view target, std::string_view default_sev_str, PerfSeverity default_sev,
                          PerfCategory category, std::string_view title, std::string_view file, uint32_t line,
                          uint32_t impact, std::string detail, std::string recommendation,
                          std::string_view func_or_type = {});

    /// @brief Analyzes a binary SPIR-V buffer (LE or BE), with optional SPIRV-Reflect and SPIRV-Cross hooks.
    [[nodiscard]] ShaderAnalysisResult analyzeSpirvBuffer(const std::vector<uint8_t> &bytes, std::string_view name,
                                                          const RuleRegistry &rules);

} // namespace traceql::shader_detail
