#pragma once

#include "traceql_shader/shader_analyzer.h"

#include <string_view>

namespace traceql::shader_detail {

    /// @brief Analyzes shader source (GLSL, HLSL, Metal/MSL, WGSL, bgfx `.sc`) with comment stripping.
    [[nodiscard]] ShaderAnalysisResult analyzeSourceBuffer(std::string_view raw_source, ShaderFormat format,
                                                           std::string_view name, const RuleRegistry &rules);

} // namespace traceql::shader_detail
