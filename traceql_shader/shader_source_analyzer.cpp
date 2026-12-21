#include "traceql_shader/shader_source_analyzer.h"

#include "traceql_shader/spirv_analyzer.h"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <regex>
#include <sstream>
#include <string>
#include <string_view>
#include <unordered_set>

namespace traceql::shader_detail {
    namespace {

        /// @brief Strips `//` and `/* ... */` comments while preserving line count and skipping string literals.
        [[nodiscard]] std::string stripCommentsPreservingLines(std::string_view src) {
            std::string out;
            out.reserve(src.size());
            size_t i = 0;
            const size_t n = src.size();
            while (i < n) {
                const char c = src[i];
                const char next = (i + 1 < n) ? src[i + 1] : '\0';
                if (c == '/' && next == '/') {
                    i += 2;
                    while (i < n && src[i] != '\n') {
                        out.push_back(' ');
                        ++i;
                    }
                    continue;
                }
                if (c == '/' && next == '*') {
                    out.push_back(' ');
                    out.push_back(' ');
                    i += 2;
                    while (i < n) {
                        if (src[i] == '*' && i + 1 < n && src[i + 1] == '/') {
                            out.push_back(' ');
                            out.push_back(' ');
                            i += 2;
                            break;
                        }
                        out.push_back(src[i] == '\n' ? '\n' : ' ');
                        ++i;
                    }
                    continue;
                }
                if (c == '"' || c == '\'') {
                    const char quote = c;
                    out.push_back(c);
                    ++i;
                    while (i < n) {
                        out.push_back(src[i]);
                        if (src[i] == '\\' && i + 1 < n) {
                            ++i;
                            out.push_back(src[i]);
                        } else if (src[i] == quote) {
                            ++i;
                            break;
                        }
                        ++i;
                    }
                    continue;
                }
                out.push_back(c);
                ++i;
            }
            return out;
        }

        [[nodiscard]] uint32_t lineNumberAt(std::string_view text, size_t offset) noexcept {
            uint32_t line = 1;
            const size_t limit = std::min(offset, text.size());
            for (size_t i = 0; i < limit; ++i) {
                if (text[i] == '\n') {
                    ++line;
                }
            }
            return line;
        }

        [[nodiscard]] bool isIdentChar(char c) noexcept {
            return std::isalnum(static_cast<unsigned char>(c)) || c == '_';
        }

        [[nodiscard]] size_t findWholeWord(std::string_view text, std::string_view word, size_t start = 0) noexcept {
            while (start < text.size()) {
                const size_t pos = text.find(word, start);
                if (pos == std::string_view::npos) {
                    return pos;
                }
                const bool left_ok = (pos == 0) || !isIdentChar(text[pos - 1]);
                const size_t end = pos + word.size();
                const bool right_ok = (end >= text.size()) || !isIdentChar(text[end]);
                if (left_ok && right_ok) {
                    return pos;
                }
                start = pos + 1;
            }
            return std::string_view::npos;
        }

        [[nodiscard]] uint32_t countWholeWord(std::string_view text, std::string_view word) noexcept {
            uint32_t count = 0;
            size_t pos = 0;
            while ((pos = findWholeWord(text, word, pos)) != std::string_view::npos) {
                ++count;
                pos += word.size();
            }
            return count;
        }

        [[nodiscard]] bool containsAnySubstring(std::string_view text,
                                                std::initializer_list<std::string_view> needles) noexcept {
            for (std::string_view needle : needles) {
                if (text.find(needle) != std::string_view::npos) {
                    return true;
                }
            }
            return false;
        }

        [[nodiscard]] uint32_t estimateGlslStructBytes(std::string_view body) noexcept {
            static const std::regex kDeclRe(
                R"(\b(mat4|mat3|float4x4|float3x3|vec4|ivec4|uvec4|float4|int4|uint4|vec3|ivec3|uvec3|float3|int3|uint3|vec2|ivec2|uvec2|float2|int2|uint2|float|int|uint|f32|i32|u32|half4|half2|half)\b\s+\w+(?:\s*\[\s*(\d+)\s*\])?)");
            uint32_t bytes = 0;
            const std::string s(body);
            auto it = std::sregex_iterator(s.begin(), s.end(), kDeclRe);
            auto end = std::sregex_iterator();
            for (; it != end; ++it) {
                const std::string type = (*it)[1].str();
                uint32_t elem_size = 4;
                if (type == "mat4" || type == "float4x4") {
                    elem_size = 64;
                } else if (type == "mat3" || type == "float3x3") {
                    elem_size = 48;
                } else if (type == "vec4" || type == "ivec4" || type == "uvec4" || type == "float4" || type == "int4" ||
                           type == "uint4") {
                    elem_size = 16;
                } else if (type == "vec3" || type == "ivec3" || type == "uvec3" || type == "float3" || type == "int3" ||
                           type == "uint3") {
                    elem_size = 16; // std140/cbuffer padded
                } else if (type == "vec2" || type == "ivec2" || type == "uvec2" || type == "float2" || type == "int2" ||
                           type == "uint2" || type == "half4") {
                    elem_size = 8;
                } else if (type == "half2") {
                    elem_size = 4;
                } else if (type == "half") {
                    elem_size = 2;
                }
                uint32_t count = 1;
                if ((*it)[2].matched) {
                    count = static_cast<uint32_t>(std::max(1, std::atoi((*it)[2].str().c_str())));
                }
                bytes += elem_size * count;
            }
            return bytes;
        }

    } // namespace

    ShaderAnalysisResult analyzeSourceBuffer(std::string_view raw_source, ShaderFormat format, std::string_view name,
                                             const RuleRegistry &rules) {
        ShaderAnalysisResult result;
        result.stats.format = format;
        result.stats.stage = "unknown";
        result.stats.files_analyzed = 1;

        const std::string code = stripCommentsPreservingLines(raw_source);
        const std::string low_name = toLower(name);

        // Detect stage from file name or shader qualifiers.
        if (containsAnySubstring(low_name, {".frag", ".ps", "_fs.", "fs_", ".pixel"}) ||
            containsAnySubstring(code, {"gl_FragColor", "gl_FragCoord", "gl_FragDepth", "SV_Target", "[[stage_in]]",
                                        "fragment ", "@fragment"})) {
            result.stats.stage = "fragment";
        } else if (containsAnySubstring(low_name, {".vert", ".vs", "_vs.", "vs_", ".vertex"}) ||
                   containsAnySubstring(code, {"gl_Position", "SV_Position", "[[position]]", "@vertex"})) {
            result.stats.stage = "vertex";
        } else if (containsAnySubstring(low_name, {".comp", ".cs", "_cs.", "cs_", ".compute"}) ||
                   containsAnySubstring(
                       code, {"local_size_x", "numthreads", "kernel ", "@compute", "@workgroup_size"})) {
            result.stats.stage = "compute";
        }
        const bool is_fragment = (result.stats.stage == "fragment");

        // Refine bgfx / MSL / WGSL format notes.
        if (format == ShaderFormat::BgfxSource ||
            containsAnySubstring(code, {"$input", "$output", "SAMPLER2D", "vec4_splat"})) {
            result.tool_notes = "bgfx shader source (.sc)";
        } else if (format == ShaderFormat::Metal ||
                   containsAnySubstring(code, {"simd_", "threadgroup", "[[position]]", "metal::"})) {
            result.tool_notes = "Metal/MSL shader source";
        } else if (format == ShaderFormat::Wgsl ||
                   containsAnySubstring(code, {"@fragment", "@compute", "@workgroup_size"})) {
            result.tool_notes = "WGSL shader source";
        }

        // Count approximate instruction lines.
        for (char c : code) {
            if (c == ';') {
                ++result.stats.instruction_count;
            }
        }

        // Discard / FragDepth detection (Early-ZS).
        const size_t discard_pos = findWholeWord(code, "discard");
        const size_t discard_frag_pos = findWholeWord(code, "discard_fragment");
        const size_t clip_pos = code.find("clip(");
        if (discard_pos != std::string::npos || discard_frag_pos != std::string::npos ||
            clip_pos != std::string::npos) {
            result.stats.uses_discard = true;
        }
        const size_t frag_depth_pos = std::min({findWholeWord(code, "gl_FragDepth"), findWholeWord(code, "SV_Depth"),
                                                code.find("[[depth("), code.find("@builtin(frag_depth)")});
        if (frag_depth_pos != std::string::npos) {
            result.stats.writes_frag_depth = true;
        }
        if (is_fragment && (result.stats.uses_discard || result.stats.writes_frag_depth)) {
            const size_t first_pos = std::min({discard_pos, discard_frag_pos, clip_pos, frag_depth_pos});
            emitGatedFinding(
                result.findings, rules, "mali/early-zs-discard-break", "mali,immortalis", "warn",
                PerfSeverity::Medium, PerfCategory::L1L3Locality,
                "Early-ZS disabled by discard/depth write in fragment shader", name,
                first_pos == std::string::npos ? 0 : lineNumberAt(code, first_pos), 75,
                result.stats.uses_discard && result.stats.writes_frag_depth
                    ? "Fragment shader contains discard/clip and explicit depth output."
                    : (result.stats.uses_discard ? "Fragment shader contains discard/clip."
                                                 : "Fragment shader writes explicit fragment depth."),
                "Avoid discard/clip and depth writes on opaque passes to preserve Early-ZS on Mali/Immortalis.",
                result.stats.stage);
        }

        // Subgroup / simdgroup assumptions.
        const bool has_subgroup = containsAnySubstring(
            code, {"gl_SubgroupSize", "subgroup", "WaveGetLaneCount", "WaveActive", "WavePrefix", "numSubgroups"});
        const bool has_metal_simd = containsAnySubstring(code, {"simd_", "simdgroup_", "threads_per_simdgroup"});
        result.stats.has_subgroup_ops = has_subgroup || has_metal_simd;

        const bool has_hardcoded_width =
            std::regex_search(
                code, std::regex(R"(\b(gl_SubgroupSize|WaveGetLaneCount\s*\(\s*\)|threads_per_simdgroup)\s*(==|!=|<|<=|>|>=)\s*(32|64)\b)")) ||
            std::regex_search(
                code, std::regex(R"(\b(32|64)\s*(==|!=|<|<=|>|>=)\s*(gl_SubgroupSize|WaveGetLaneCount\s*\(\s*\)|threads_per_simdgroup)\b)"));

        if (has_subgroup && has_hardcoded_width) {
            emitGatedFinding(result.findings, rules, "mali/subgroup-size-assumption", "mali,immortalis", "warn",
                             PerfSeverity::Medium, PerfCategory::BranchMispredict,
                             "Hardcoded subgroup width assumption (32/64)", name, 0, 65,
                             "Subgroup query compared against fixed 32 or 64 lane count.",
                             "Handle dynamic subgroup sizes across Mali/Immortalis/Adreno/Apple architectures.",
                             result.stats.stage);
        }
        if (has_metal_simd &&
            (has_hardcoded_width || std::regex_search(code, std::regex(R"(\bsimd(?:group)?_\w+\b)")))) {
            const bool hardcoded_32 = containsAnySubstring(code, {"32", "64"});
            if (has_hardcoded_width || hardcoded_32) {
                emitGatedFinding(result.findings, rules, "metal/simdgroup-assumption", "apple-tbdr", "warn",
                                 PerfSeverity::Medium, PerfCategory::BranchMispredict,
                                 "Metal simdgroup operation with potential fixed-width assumption", name, 0, 55,
                                 "Shader uses simd_/simdgroup_ operations alongside constant 32/64 width values.",
                                 "Pass [[threads_per_simdgroup]] dynamically instead of assuming a fixed width.",
                                 result.stats.stage);
            }
        }

        // FP16 vs FP32 ALU pressure.
        const uint32_t fp16_hits = countWholeWord(code, "half") + countWholeWord(code, "half2") +
                                   countWholeWord(code, "half3") + countWholeWord(code, "half4") +
                                   countWholeWord(code, "mediump") + countWholeWord(code, "lowp") +
                                   countWholeWord(code, "float16_t") + countWholeWord(code, "min16float") +
                                   countWholeWord(code, "rhalf") + countWholeWord(code, "rhalf2") +
                                   countWholeWord(code, "rhalf3") + countWholeWord(code, "rhalf4") +
                                   countWholeWord(code, "f16");
        const uint32_t fp32_hits = countWholeWord(code, "float") + countWholeWord(code, "vec2") +
                                   countWholeWord(code, "vec3") + countWholeWord(code, "vec4") +
                                   countWholeWord(code, "float2") + countWholeWord(code, "float3") +
                                   countWholeWord(code, "float4") + countWholeWord(code, "f32");
        result.stats.fp16_ops = fp16_hits;
        result.stats.fp32_ops = fp32_hits;

        const auto &sdf_tokens = rules.shaderSdfTokens();
        const bool is_sdf_shader =
            containsAnyToken(low_name, sdf_tokens) || containsAnyToken(toLower(code), sdf_tokens);
        const bool is_compute = (result.stats.stage == "compute");
        if ((is_fragment || is_compute) && fp16_hits == 0 && fp32_hits >= 12) {
            std::ostringstream oss;
            oss << fp32_hits << " FP32 type/variable declarations/usages with zero FP16/mediump hints.";
            const bool sdf_advisory = is_fragment && is_sdf_shader;
            emitGatedFinding(
                result.findings, rules, "adreno/fp32-alu-pressure", "adreno", sdf_advisory ? "low" : "warn",
                sdf_advisory ? PerfSeverity::Low : PerfSeverity::Medium, PerfCategory::L1L3Locality,
                "High FP32 ALU pressure without FP16/mediump precision", name, 0, sdf_advisory ? 35 : 65, oss.str(),
                sdf_advisory
                    ? "SDF/MSDF distance math typically requires FP32; use fp16 only for color/blend intermediates."
                    : "Annotate color, normal, and UV math with mediump/half/float16_t where full FP32 "
                      "range is unnecessary.",
                result.stats.stage);
        }

        // Local array / workgroup memory occupancy risk.
        static const std::regex kArrayRe(
            R"(\b(?:float|vec[234]|float[234]|int|uint|half|f32|f16)\s+\w+\s*\[\s*(\d+)\s*\])");
        uint32_t max_local_elems = 0;
        uint32_t local_arr_line = 0;
        for (auto it = std::sregex_iterator(code.begin(), code.end(), kArrayRe), end = std::sregex_iterator();
             it != end; ++it) {
            const uint32_t elems = static_cast<uint32_t>(std::max(0, std::atoi((*it)[1].str().c_str())));
            result.stats.local_array_bytes += elems * 16;
            if (elems >= 16 && elems > max_local_elems) {
                max_local_elems = elems;
                local_arr_line = lineNumberAt(code, static_cast<size_t>(it->position()));
            }
        }
        if (max_local_elems >= 16) {
            std::ostringstream oss;
            oss << "Array with " << max_local_elems
                << " elements may spill to scratch memory and reduce wave occupancy.";
            emitGatedFinding(result.findings, rules, "adreno/shader-wave-occupancy-risk", "adreno", "warn",
                             PerfSeverity::High, PerfCategory::L1L3Locality,
                             "Large local/shared array risks low wave occupancy", name, local_arr_line, 80, oss.str(),
                             "Move lookup tables to constant/storage buffers or compute inline.", result.stats.stage);
        }

        // Uniform / cbuffer counting and 256-byte alignment check.
        static const std::regex kUniformBlockRe(
            R"((?:cbuffer|layout\s*\([^)]*\)\s*uniform)\s+(\w+)\s*\{([^}]*)\})");
        for (auto it = std::sregex_iterator(code.begin(), code.end(), kUniformBlockRe), end = std::sregex_iterator();
             it != end; ++it) {
            ++result.stats.uniforms;
            const std::string block_name = (*it)[1].str();
            const std::string body = (*it)[2].str();
            const uint32_t est_bytes = estimateGlslStructBytes(body);
            if (est_bytes > 0 && (est_bytes % 256u) != 0u) {
                std::ostringstream oss;
                oss << "Uniform/cbuffer '" << block_name << "' estimated size is " << est_bytes
                    << " bytes (not a multiple of 256B).";
                emitGatedFinding(result.findings, rules, "gpu/cbuffer-unaligned-256b", "*", "info",
                                 PerfSeverity::Low, PerfCategory::CacheLineSplit,
                                 "Constant/uniform buffer not padded to 256-byte boundary", name,
                                 lineNumberAt(code, static_cast<size_t>(it->position())), 40, oss.str(),
                                 "Pad constant buffers to 256-byte alignment for optimal D3D12/Vulkan/Metal "
                                 "dynamic offset binding.",
                                 block_name);
            }
        }
        result.stats.uniforms += countWholeWord(code, "SAMPLER2D") + countWholeWord(code, "sampler2D");

        // Texture samples & dependent texture fetch detection.
        static const std::regex kSampleAssignRe(
            R"(\b(\w+)\s*=\s*(?:texture2D|texture|textureLod|textureGrad|\w+\.sample|\w+\.Sample)\s*\([^;]*;)");
        static const std::regex kSampleCallRe(
            R"((?:texture2D|texture|textureLod|textureGrad|\.\s*sample|\.\s*Sample)\s*\(\s*[^,]+,\s*([^,)]+))");
        std::unordered_set<std::string> sample_vars;
        for (auto it = std::sregex_iterator(code.begin(), code.end(), kSampleAssignRe), end = std::sregex_iterator();
             it != end; ++it) {
            sample_vars.insert((*it)[1].str());
        }
        bool dep_fetch = false;
        uint32_t dep_line = 0;
        for (auto it = std::sregex_iterator(code.begin(), code.end(), kSampleCallRe), end = std::sregex_iterator();
             it != end; ++it) {
            ++result.stats.texture_samples;
            const std::string coord_expr = (*it)[1].str();
            for (const std::string &sv : sample_vars) {
                if (findWholeWord(coord_expr, sv) != std::string::npos) {
                    dep_fetch = true;
                    if (dep_line == 0) {
                        dep_line = lineNumberAt(code, static_cast<size_t>(it->position()));
                    }
                    break;
                }
            }
        }
        if (dep_fetch) {
            emitGatedFinding(result.findings, rules, "shader/dependent-texture-fetch", "*", "warn",
                             PerfSeverity::Medium, PerfCategory::L1L3Locality,
                             "Dependent texture fetch detected in shader source", name, dep_line, 70,
                             "A texture sample coordinate expression references a variable assigned from an "
                             "earlier texture sample.",
                             "Compute UVs in the vertex shader or decouple texture lookups to hide latency.",
                             result.stats.stage);
        }

        // Dynamic branching in fragment shaders.
        const uint32_t if_count = countWholeWord(code, "if");
        const uint32_t switch_count = countWholeWord(code, "switch");
        result.stats.branches = if_count + switch_count;
        if (is_fragment && result.stats.branches >= 4) {
            std::ostringstream oss;
            oss << result.stats.branches << " conditional branch statements (if/switch) in fragment shader.";
            emitGatedFinding(result.findings, rules, "shader/dynamic-branch-in-fragment", "*", "warn",
                             PerfSeverity::Medium, PerfCategory::BranchMispredict,
                             "Dynamic branching in fragment shader", name, 0, 60, oss.str(),
                             "Prefer branchless mix/step/select or specialization constants on hot fragment paths.",
                             result.stats.stage);
        }

        // Tile-unfriendly blur pass detection.
        const bool has_loop = (findWholeWord(code, "for") != std::string::npos) ||
                              (findWholeWord(code, "while") != std::string::npos);
        static const std::regex kWideLoopRe(R"(for\s*\([^;]*;\s*\w+\s*<=?\s*(\d+)\s*;)");
        uint32_t max_loop_bound = 0;
        uint32_t blur_line = 0;
        for (auto it = std::sregex_iterator(code.begin(), code.end(), kWideLoopRe), end = std::sregex_iterator();
             it != end; ++it) {
            const uint32_t bound_val = static_cast<uint32_t>(std::max(0, std::atoi((*it)[1].str().c_str())));
            if (bound_val > max_loop_bound) {
                max_loop_bound = bound_val;
                blur_line = lineNumberAt(code, static_cast<size_t>(it->position()));
            }
        }
        const bool looks_like_blur = containsAnySubstring(low_name, {"blur", "gaussian", "kawase", "bokeh"}) ||
                                     containsAnySubstring(toLower(code), {"gaussian", "boxblur", "blurradius"});
        if (is_fragment && has_loop && result.stats.texture_samples > 0 &&
            (max_loop_bound >= 9 || (looks_like_blur && result.stats.texture_samples >= 4))) {
            std::ostringstream oss;
            oss << "Wide fragment sampling loop (bound=" << max_loop_bound
                << ", samples=" << result.stats.texture_samples << ") can thrash TBDR tile memory/bandwidth.";
            emitGatedFinding(result.findings, rules, "gpu/tile-unfriendly-blur-pass", "*", "warn",
                             PerfSeverity::Medium, PerfCategory::L1L3Locality,
                             "Tile-unfriendly wide blur/sampling pass", name, blur_line, 70, oss.str(),
                             "Replace wide Gaussian/box loops with Dual Kawase downsample/upsample passes.",
                             result.stats.stage);
        }

        return result;
    }

} // namespace traceql::shader_detail
