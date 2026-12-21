#include "traceql_shader/shader_analyzer.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <nlohmann/json.hpp>
#include <regex>
#include <sstream>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#if !defined(_WIN32)
#include <unistd.h>
#endif

#if defined(TRACEQL_HAS_SPIRV_REFLECT) && TRACEQL_HAS_SPIRV_REFLECT
#include <spirv_reflect.h>
#endif

#if defined(TRACEQL_HAS_SPIRV_CROSS) && TRACEQL_HAS_SPIRV_CROSS
#include <spirv_cross.hpp>
#endif

namespace traceql {
    namespace {

        constexpr uint32_t kSpirvMagicLE = 0x07230203u;
        constexpr uint32_t kSpirvMagicBE = 0x03022307u;

        // SPIR-V opcodes used by the lightweight parser.
        constexpr uint16_t kOpExtInst = 12;
        constexpr uint16_t kOpEntryPoint = 15;
        constexpr uint16_t kOpExecutionMode = 16;
        constexpr uint16_t kOpCapability = 17;
        constexpr uint16_t kOpTypeInt = 21;
        constexpr uint16_t kOpTypeFloat = 22;
        constexpr uint16_t kOpTypeVector = 23;
        constexpr uint16_t kOpTypeMatrix = 24;
        constexpr uint16_t kOpTypeArray = 28;
        constexpr uint16_t kOpTypePointer = 32;
        constexpr uint16_t kOpConstant = 43;
        constexpr uint16_t kOpFunctionCall = 57;
        constexpr uint16_t kOpVariable = 59;
        constexpr uint16_t kOpLoad = 61;
        constexpr uint16_t kOpAccessChain = 65;
        constexpr uint16_t kOpDecorate = 71;
        constexpr uint16_t kOpMemberDecorate = 72;
        constexpr uint16_t kOpVectorShuffle = 79;
        constexpr uint16_t kOpCompositeConstruct = 80;
        constexpr uint16_t kOpCompositeExtract = 81;
        constexpr uint16_t kOpCopyObject = 83;
        constexpr uint16_t kOpImageSampleImplicitLod = 87;
        constexpr uint16_t kOpImageSampleExplicitLod = 88;
        constexpr uint16_t kOpImageSampleDrefImplicitLod = 89;
        constexpr uint16_t kOpImageSampleDrefExplicitLod = 90;
        constexpr uint16_t kOpImageSampleProjImplicitLod = 95;
        constexpr uint16_t kOpImageSampleProjExplicitLod = 96;
        constexpr uint16_t kOpImageSampleProjDrefImplicitLod = 97;
        constexpr uint16_t kOpImageSampleProjDrefExplicitLod = 98;
        constexpr uint16_t kOpFConvert = 115;
        constexpr uint16_t kOpBitcast = 124;
        constexpr uint16_t kOpFNegate = 127;
        constexpr uint16_t kOpFAdd = 129;
        constexpr uint16_t kOpFSub = 131;
        constexpr uint16_t kOpFMul = 133;
        constexpr uint16_t kOpFDiv = 136;
        constexpr uint16_t kOpFRem = 138;
        constexpr uint16_t kOpFMod = 139;
        constexpr uint16_t kOpVectorTimesScalar = 142;
        constexpr uint16_t kOpMatrixTimesScalar = 143;
        constexpr uint16_t kOpVectorTimesMatrix = 144;
        constexpr uint16_t kOpMatrixTimesVector = 145;
        constexpr uint16_t kOpMatrixTimesMatrix = 146;
        constexpr uint16_t kOpOuterProduct = 147;
        constexpr uint16_t kOpDot = 148;
        constexpr uint16_t kOpIEqual = 170;
        constexpr uint16_t kOpINotEqual = 171;
        constexpr uint16_t kOpUGreaterThan = 172;
        constexpr uint16_t kOpSGreaterThan = 173;
        constexpr uint16_t kOpUGreaterThanEqual = 174;
        constexpr uint16_t kOpSGreaterThanEqual = 175;
        constexpr uint16_t kOpULessThan = 176;
        constexpr uint16_t kOpSLessThan = 177;
        constexpr uint16_t kOpULessThanEqual = 178;
        constexpr uint16_t kOpSLessThanEqual = 179;
        constexpr uint16_t kOpLoopMerge = 246;
        constexpr uint16_t kOpLabel = 248;
        constexpr uint16_t kOpBranchConditional = 250;
        constexpr uint16_t kOpKill = 252;
        constexpr uint16_t kOpGroupNonUniformBegin = 333;
        constexpr uint16_t kOpGroupNonUniformEnd = 368;
        constexpr uint16_t kOpDemoteToHelperInvocation = 5380;

        // SPIR-V enums.
        constexpr uint32_t kCapFloat16 = 9;
        constexpr uint32_t kCapGroupNonUniformBegin = 61;
        constexpr uint32_t kCapGroupNonUniformEnd = 68;
        constexpr uint32_t kCapSubgroupBallotKHR = 4423;
        constexpr uint32_t kCapSubgroupVoteKHR = 4431;

        constexpr uint32_t kExecModelVertex = 0;
        constexpr uint32_t kExecModelTessControl = 1;
        constexpr uint32_t kExecModelTessEval = 2;
        constexpr uint32_t kExecModelGeometry = 3;
        constexpr uint32_t kExecModelFragment = 4;
        constexpr uint32_t kExecModelGLCompute = 5;
        constexpr uint32_t kExecModelKernel = 6;

        constexpr uint32_t kExecModeLocalSize = 17;

        constexpr uint32_t kStorageUniformConstant = 0;
        constexpr uint32_t kStorageUniform = 2;
        constexpr uint32_t kStorageFunction = 7;
        constexpr uint32_t kStoragePushConstant = 9;

        constexpr uint32_t kDecRelaxedPrecision = 0;
        constexpr uint32_t kDecBuiltIn = 11;

        constexpr uint32_t kBuiltInFragDepth = 22;
        constexpr uint32_t kBuiltInSubgroupSize = 36;

        [[nodiscard]] std::string toLower(std::string_view s) {
            std::string out;
            out.reserve(s.size());
            for (unsigned char c : s) {
                out.push_back(static_cast<char>(std::tolower(c)));
            }
            return out;
        }

        [[nodiscard]] uint32_t byteSwap32(uint32_t v) noexcept {
            return ((v & 0x000000FFu) << 24) | ((v & 0x0000FF00u) << 8) | ((v & 0x00FF0000u) >> 8) |
                   ((v & 0xFF000000u) >> 24);
        }

        [[nodiscard]] uint32_t readU32LE(const uint8_t *p) noexcept {
            return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
                   (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
        }

        [[nodiscard]] uint16_t readU16LE(const uint8_t *p) noexcept {
            return static_cast<uint16_t>(static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8));
        }

        [[nodiscard]] bool isSpirvImageSampleOp(uint16_t opcode) noexcept {
            return (opcode >= kOpImageSampleImplicitLod && opcode <= kOpImageSampleDrefExplicitLod) ||
                   (opcode >= kOpImageSampleProjImplicitLod && opcode <= kOpImageSampleProjDrefExplicitLod);
        }

        [[nodiscard]] bool isSpirvFloatAluOp(uint16_t opcode) noexcept {
            switch (opcode) {
            case kOpFNegate:
            case kOpFAdd:
            case kOpFSub:
            case kOpFMul:
            case kOpFDiv:
            case kOpFRem:
            case kOpFMod:
            case kOpVectorTimesScalar:
            case kOpMatrixTimesScalar:
            case kOpVectorTimesMatrix:
            case kOpMatrixTimesVector:
            case kOpMatrixTimesMatrix:
            case kOpOuterProduct:
            case kOpDot:
                return true;
            default:
                return false;
            }
        }

        [[nodiscard]] bool isSpirvIntCompareOp(uint16_t opcode) noexcept {
            return opcode >= kOpIEqual && opcode <= kOpSLessThanEqual;
        }

        [[nodiscard]] bool isSpirvPropagationOp(uint16_t opcode) noexcept {
            return opcode == kOpVectorShuffle || opcode == kOpCompositeConstruct ||
                   opcode == kOpCompositeExtract || opcode == kOpCopyObject || opcode == kOpBitcast ||
                   opcode == kOpFConvert || opcode == kOpLoad || opcode == kOpAccessChain ||
                   opcode == kOpFAdd || opcode == kOpFSub || opcode == kOpFMul || opcode == kOpFDiv ||
                   opcode == kOpVectorTimesScalar || opcode == kOpExtInst;
        }

        [[nodiscard]] std::string_view executionModelName(uint32_t model) noexcept {
            switch (model) {
            case kExecModelVertex:
                return "vertex";
            case kExecModelTessControl:
                return "tess_control";
            case kExecModelTessEval:
                return "tess_eval";
            case kExecModelGeometry:
                return "geometry";
            case kExecModelFragment:
                return "fragment";
            case kExecModelGLCompute:
                return "compute";
            case kExecModelKernel:
                return "kernel";
            default:
                return "unknown";
            }
        }

        [[nodiscard]] PerfSeverity mapRuleSeverity(std::string_view eff, PerfSeverity fallback) noexcept {
            const std::string low = toLower(eff);
            if (low == "critical") {
                return PerfSeverity::Critical;
            }
            if (low == "error" || low == "high") {
                return PerfSeverity::High;
            }
            if (low == "warn" || low == "warning" || low == "medium") {
                return PerfSeverity::Medium;
            }
            if (low == "low") {
                return PerfSeverity::Low;
            }
            if (low == "info" || low == "note") {
                return PerfSeverity::Info;
            }
            return fallback;
        }

        void emitGatedFinding(std::vector<PerfFinding> &out, const RuleRegistry &rules, std::string_view rule_id,
                              std::string_view target, std::string_view default_sev_str, PerfSeverity default_sev,
                              PerfCategory category, std::string_view title, std::string_view file, uint32_t line,
                              uint32_t impact, std::string detail, std::string recommendation,
                              std::string_view func_or_type = {}) {
            if (!rules.isRuleActiveForTargets(rule_id, TargetDomain::Gpu, target)) {
                return;
            }
            const std::string_view eff = rules.effectiveSeverity(rule_id, default_sev_str);
            if (eff == "off") {
                return;
            }
            PerfFinding f;
            f.category = category;
            f.severity = mapRuleSeverity(eff, default_sev);
            f.rule_id = std::string(rule_id);
            f.title = std::string(title);
            f.function_or_type = std::string(func_or_type);
            f.file = std::string(file);
            f.line = line;
            f.column = 0;
            f.impact_score = impact;
            f.detail = std::move(detail);
            f.recommendation = std::move(recommendation);
            out.push_back(std::move(f));
        }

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

        [[nodiscard]] bool containsAnyToken(std::string_view lower_text,
                                            const std::vector<std::string> &tokens) noexcept {
            for (const std::string &token : tokens) {
                if (!token.empty() && lower_text.find(token) != std::string_view::npos) {
                    return true;
                }
            }
            return false;
        }

        [[nodiscard]] bool hasSpirvMagic(const std::vector<uint8_t> &bytes) noexcept {
            if (bytes.size() < 20) {
                return false;
            }
            const uint32_t magic = readU32LE(bytes.data());
            return magic == kSpirvMagicLE || magic == kSpirvMagicBE;
        }

        [[nodiscard]] bool hasBgfxBinaryMagic(const std::vector<uint8_t> &bytes) noexcept {
            if (bytes.size() < 12) {
                return false;
            }
            return (bytes[0] == 'V' || bytes[0] == 'F' || bytes[0] == 'C') && bytes[1] == 'S' && bytes[2] == 'H';
        }

        [[nodiscard]] bool readFileBytes(const std::filesystem::path &path, std::vector<uint8_t> &out) {
            std::ifstream in(path, std::ios::binary | std::ios::ate);
            if (!in) {
                return false;
            }
            const std::streamsize size = in.tellg();
            if (size < 0) {
                return false;
            }
            out.resize(static_cast<size_t>(size));
            in.seekg(0, std::ios::beg);
            if (size > 0 && !in.read(reinterpret_cast<char *>(out.data()), size)) {
                out.clear();
                return false;
            }
            return true;
        }

        struct SpirvTypeInfo {
            enum class Kind : uint8_t { Unknown = 0, Int, Float, Vector, Matrix, Array, Pointer };
            Kind kind{Kind::Unknown};
            uint32_t width{0};
            uint32_t elem_type{0};
            uint32_t count{0};
            uint32_t length_id{0};
            uint32_t storage_class{0};
        };

        [[nodiscard]] uint32_t spirvTypeBytes(uint32_t type_id,
                                              const std::unordered_map<uint32_t, SpirvTypeInfo> &types,
                                              const std::unordered_map<uint32_t, uint32_t> &constants,
                                              int depth = 0) noexcept {
            if (depth > 8) {
                return 0;
            }
            const auto it = types.find(type_id);
            if (it == types.end()) {
                return 0;
            }
            const SpirvTypeInfo &t = it->second;
            switch (t.kind) {
            case SpirvTypeInfo::Kind::Int:
            case SpirvTypeInfo::Kind::Float:
                return std::max<uint32_t>(1, t.width / 8);
            case SpirvTypeInfo::Kind::Vector:
            case SpirvTypeInfo::Kind::Matrix:
                return spirvTypeBytes(t.elem_type, types, constants, depth + 1) * t.count;
            case SpirvTypeInfo::Kind::Array: {
                const auto cit = constants.find(t.length_id);
                if (cit == constants.end()) {
                    return 0;
                }
                return spirvTypeBytes(t.elem_type, types, constants, depth + 1) * cit->second;
            }
            default:
                return 0;
            }
        }

        [[nodiscard]] uint32_t spirvScalarFloatWidth(uint32_t type_id,
                                                     const std::unordered_map<uint32_t, SpirvTypeInfo> &types,
                                                     int depth = 0) noexcept {
            if (depth > 8) {
                return 0;
            }
            const auto it = types.find(type_id);
            if (it == types.end()) {
                return 0;
            }
            const SpirvTypeInfo &t = it->second;
            if (t.kind == SpirvTypeInfo::Kind::Float) {
                return t.width;
            }
            if (t.kind == SpirvTypeInfo::Kind::Vector || t.kind == SpirvTypeInfo::Kind::Matrix) {
                return spirvScalarFloatWidth(t.elem_type, types, depth + 1);
            }
            return 0;
        }

        [[nodiscard]] bool spirvOpcodeHasResultTypeAndId(uint16_t opcode) noexcept {
            switch (opcode) {
            case kOpExtInst:
            case kOpConstant:
            case kOpFunctionCall:
            case kOpVariable:
            case kOpLoad:
            case kOpAccessChain:
            case kOpVectorShuffle:
            case kOpCompositeConstruct:
            case kOpCompositeExtract:
            case kOpCopyObject:
            case kOpFConvert:
            case kOpBitcast:
            case kOpFNegate:
            case kOpFAdd:
            case kOpFSub:
            case kOpFMul:
            case kOpFDiv:
            case kOpFRem:
            case kOpFMod:
            case kOpVectorTimesScalar:
            case kOpMatrixTimesScalar:
            case kOpVectorTimesMatrix:
            case kOpMatrixTimesVector:
            case kOpMatrixTimesMatrix:
            case kOpOuterProduct:
            case kOpDot:
                return true;
            default:
                return isSpirvImageSampleOp(opcode) || isSpirvIntCompareOp(opcode);
            }
        }

        [[nodiscard]] ShaderAnalysisResult analyzeSpirvBuffer(const std::vector<uint8_t> &bytes, std::string_view name,
                                                              const RuleRegistry &rules) {
            ShaderAnalysisResult result;
            result.stats.format = ShaderFormat::Spirv;
            result.stats.stage = "unknown";
            result.stats.files_analyzed = 1;

            if (bytes.size() < 20) {
                result.tool_notes = "SPIR-V buffer smaller than 20-byte header.";
                return result;
            }

            const uint32_t raw_magic = readU32LE(bytes.data());
            bool swap_bytes = false;
            if (raw_magic == kSpirvMagicLE) {
                swap_bytes = false;
            } else if (raw_magic == kSpirvMagicBE) {
                swap_bytes = true;
            } else {
                result.tool_notes = "Invalid SPIR-V magic header.";
                return result;
            }

            const size_t word_count = bytes.size() / 4;
            std::vector<uint32_t> words;
            words.reserve(word_count);
            for (size_t i = 0; i < word_count; ++i) {
                uint32_t w = readU32LE(bytes.data() + i * 4);
                if (swap_bytes) {
                    w = byteSwap32(w);
                }
                words.push_back(w);
            }

            const uint32_t version = words[1];
            const uint32_t bound = words[3];
            {
                std::ostringstream oss;
                oss << "SPIR-V " << ((version >> 16) & 0xFFu) << "." << ((version >> 8) & 0xFFu)
                    << (swap_bytes ? " (big-endian)" : " (little-endian)") << ", bound=" << bound;
                result.tool_notes = oss.str();
            }

            bool has_float16_cap = false;
            bool has_relaxed_precision = false;
            bool has_local_size_mode = false;
            bool is_fragment = false;
            bool is_compute = false;
            bool subgroup_size_hardcoded = false;
            uint32_t subgroup_size_const_val = 0;
            bool dependent_sample_found = false;
            uint32_t dependent_sample_line = 0;
            uint32_t spill_array_elements = 0;
            uint32_t spill_array_bytes = 0;
            uint32_t branches_in_loops = 0;
            uint32_t current_loop_merge = 0;
            bool in_loop = false;

            std::unordered_map<uint32_t, SpirvTypeInfo> types;
            std::unordered_map<uint32_t, uint32_t> constants;
            std::unordered_set<uint32_t> relaxed_ids;
            std::unordered_set<uint32_t> subgroup_size_ids;
            std::unordered_set<uint32_t> sample_tainted_ids;
            std::unordered_map<uint32_t, uint32_t> def_inst;
            std::unordered_map<uint32_t, uint32_t> last_use_inst;
            std::vector<uint32_t> barrier_or_sample_insts;

            size_t offset = 5;
            uint32_t inst_idx = 0;
            while (offset < words.size()) {
                const uint32_t header = words[offset];
                const uint16_t wc = static_cast<uint16_t>(header >> 16);
                const uint16_t op = static_cast<uint16_t>(header & 0xFFFFu);
                if (wc == 0 || offset + wc > words.size()) {
                    result.tool_notes += "; truncated instruction stream";
                    break;
                }
                const uint32_t *ins = words.data() + offset;
                ++result.stats.instruction_count;

                // Track simple live ranges for register pressure estimation.
                if (spirvOpcodeHasResultTypeAndId(op) && wc >= 3) {
                    const uint32_t res_id = ins[2];
                    def_inst[res_id] = inst_idx;
                    for (uint16_t k = 3; k < wc; ++k) {
                        const uint32_t operand = ins[k];
                        if (operand > 0 && operand < bound && def_inst.contains(operand)) {
                            last_use_inst[operand] = inst_idx;
                        }
                    }
                } else {
                    for (uint16_t k = 1; k < wc; ++k) {
                        const uint32_t operand = ins[k];
                        if (operand > 0 && operand < bound && def_inst.contains(operand)) {
                            last_use_inst[operand] = inst_idx;
                        }
                    }
                }

                switch (op) {
                case kOpCapability:
                    if (wc >= 2) {
                        const uint32_t cap = ins[1];
                        if (cap == kCapFloat16) {
                            has_float16_cap = true;
                        } else if ((cap >= kCapGroupNonUniformBegin && cap <= kCapGroupNonUniformEnd) ||
                                   cap == kCapSubgroupBallotKHR || cap == kCapSubgroupVoteKHR) {
                            result.stats.has_subgroup_ops = true;
                        }
                    }
                    break;
                case kOpEntryPoint:
                    if (wc >= 2) {
                        const uint32_t model = ins[1];
                        result.stats.stage = std::string(executionModelName(model));
                        if (model == kExecModelFragment) {
                            is_fragment = true;
                        } else if (model == kExecModelGLCompute || model == kExecModelKernel) {
                            is_compute = true;
                        }
                    }
                    break;
                case kOpExecutionMode:
                    if (wc >= 3 && ins[2] == kExecModeLocalSize) {
                        has_local_size_mode = true;
                    }
                    break;
                case kOpTypeInt:
                    if (wc >= 4) {
                        SpirvTypeInfo t;
                        t.kind = SpirvTypeInfo::Kind::Int;
                        t.width = ins[2];
                        types[ins[1]] = t;
                    }
                    break;
                case kOpTypeFloat:
                    if (wc >= 3) {
                        SpirvTypeInfo t;
                        t.kind = SpirvTypeInfo::Kind::Float;
                        t.width = ins[2];
                        types[ins[1]] = t;
                    }
                    break;
                case kOpTypeVector:
                    if (wc >= 4) {
                        SpirvTypeInfo t;
                        t.kind = SpirvTypeInfo::Kind::Vector;
                        t.elem_type = ins[2];
                        t.count = ins[3];
                        types[ins[1]] = t;
                    }
                    break;
                case kOpTypeMatrix:
                    if (wc >= 4) {
                        SpirvTypeInfo t;
                        t.kind = SpirvTypeInfo::Kind::Matrix;
                        t.elem_type = ins[2];
                        t.count = ins[3];
                        types[ins[1]] = t;
                    }
                    break;
                case kOpTypeArray:
                    if (wc >= 4) {
                        SpirvTypeInfo t;
                        t.kind = SpirvTypeInfo::Kind::Array;
                        t.elem_type = ins[2];
                        t.length_id = ins[3];
                        types[ins[1]] = t;
                    }
                    break;
                case kOpTypePointer:
                    if (wc >= 4) {
                        SpirvTypeInfo t;
                        t.kind = SpirvTypeInfo::Kind::Pointer;
                        t.storage_class = ins[2];
                        t.elem_type = ins[3];
                        types[ins[1]] = t;
                    }
                    break;
                case kOpConstant:
                    if (wc >= 4) {
                        constants[ins[2]] = ins[3];
                    }
                    break;
                case kOpDecorate:
                    if (wc >= 3) {
                        const uint32_t target = ins[1];
                        const uint32_t dec = ins[2];
                        if (dec == kDecRelaxedPrecision) {
                            has_relaxed_precision = true;
                            relaxed_ids.insert(target);
                        } else if (dec == kDecBuiltIn && wc >= 4) {
                            if (ins[3] == kBuiltInFragDepth) {
                                result.stats.writes_frag_depth = true;
                            } else if (ins[3] == kBuiltInSubgroupSize) {
                                result.stats.has_subgroup_ops = true;
                                subgroup_size_ids.insert(target);
                            }
                        }
                    }
                    break;
                case kOpMemberDecorate:
                    if (wc >= 4) {
                        const uint32_t dec = ins[3];
                        if (dec == kDecRelaxedPrecision) {
                            has_relaxed_precision = true;
                        } else if (dec == kDecBuiltIn && wc >= 5 && ins[4] == kBuiltInFragDepth) {
                            result.stats.writes_frag_depth = true;
                        }
                    }
                    break;
                case kOpVariable:
                    if (wc >= 4) {
                        const uint32_t ptr_type_id = ins[1];
                        const uint32_t storage_class = ins[3];
                        if (storage_class == kStorageUniformConstant || storage_class == kStorageUniform ||
                            storage_class == kStoragePushConstant) {
                            ++result.stats.uniforms;
                        } else if (storage_class == kStorageFunction) {
                            const auto pit = types.find(ptr_type_id);
                            if (pit != types.end() && pit->second.kind == SpirvTypeInfo::Kind::Pointer) {
                                const auto eit = types.find(pit->second.elem_type);
                                if (eit != types.end() && eit->second.kind == SpirvTypeInfo::Kind::Array) {
                                    const uint32_t total_bytes = spirvTypeBytes(pit->second.elem_type, types, constants);
                                    result.stats.local_array_bytes += total_bytes;
                                    const auto cit = constants.find(eit->second.length_id);
                                    const uint32_t elem_count = (cit != constants.end()) ? cit->second : 0;
                                    if (elem_count >= 16) {
                                        spill_array_elements = std::max(spill_array_elements, elem_count);
                                        spill_array_bytes = std::max(spill_array_bytes, total_bytes);
                                    }
                                }
                            }
                        }
                    }
                    break;
                case kOpLoad:
                    if (wc >= 4) {
                        if (subgroup_size_ids.contains(ins[3])) {
                            subgroup_size_ids.insert(ins[2]);
                        }
                        if (sample_tainted_ids.contains(ins[3])) {
                            sample_tainted_ids.insert(ins[2]);
                        }
                    }
                    break;
                case kOpKill:
                case kOpDemoteToHelperInvocation:
                    result.stats.uses_discard = true;
                    break;
                case kOpLoopMerge:
                    if (wc >= 2) {
                        in_loop = true;
                        current_loop_merge = ins[1];
                    }
                    break;
                case kOpLabel:
                    if (wc >= 2 && in_loop && ins[1] == current_loop_merge) {
                        in_loop = false;
                        current_loop_merge = 0;
                    }
                    break;
                case kOpBranchConditional:
                    ++result.stats.branches;
                    if (is_fragment && in_loop) {
                        ++branches_in_loops;
                    }
                    break;
                case kOpFunctionCall:
                    barrier_or_sample_insts.push_back(inst_idx);
                    break;
                default:
                    break;
                }

                if (op >= kOpGroupNonUniformBegin && op <= kOpGroupNonUniformEnd) {
                    result.stats.has_subgroup_ops = true;
                }

                // Image sample & dependent texture fetch detection.
                if (isSpirvImageSampleOp(op) && wc >= 5) {
                    ++result.stats.texture_samples;
                    barrier_or_sample_insts.push_back(inst_idx);
                    const uint32_t res_id = ins[2];
                    const uint32_t coord_id = ins[4];
                    if (sample_tainted_ids.contains(coord_id)) {
                        dependent_sample_found = true;
                        if (dependent_sample_line == 0) {
                            dependent_sample_line = inst_idx;
                        }
                    }
                    sample_tainted_ids.insert(res_id);
                } else if (isSpirvPropagationOp(op) && wc >= 4) {
                    const uint32_t res_id = ins[2];
                    for (uint16_t k = 3; k < wc; ++k) {
                        if (sample_tainted_ids.contains(ins[k])) {
                            sample_tainted_ids.insert(res_id);
                            break;
                        }
                    }
                }

                // FP16 vs FP32 ALU counting.
                if ((isSpirvFloatAluOp(op) || op == kOpExtInst) && wc >= 3) {
                    const uint32_t res_type = ins[1];
                    const uint32_t res_id = ins[2];
                    const uint32_t float_width = spirvScalarFloatWidth(res_type, types);
                    if (float_width == 16 || (float_width == 32 && relaxed_ids.contains(res_id))) {
                        ++result.stats.fp16_ops;
                    } else if (float_width >= 32) {
                        ++result.stats.fp32_ops;
                    }
                }

                // SubgroupSize compared to hardcoded 32/64 constant.
                if (isSpirvIntCompareOp(op) && wc >= 5) {
                    const uint32_t lhs = ins[3];
                    const uint32_t rhs = ins[4];
                    const bool lhs_sg = subgroup_size_ids.contains(lhs);
                    const bool rhs_sg = subgroup_size_ids.contains(rhs);
                    if (lhs_sg || rhs_sg) {
                        const uint32_t other = lhs_sg ? rhs : lhs;
                        const auto cit = constants.find(other);
                        if (cit != constants.end() && (cit->second == 32 || cit->second == 64)) {
                            subgroup_size_hardcoded = true;
                            subgroup_size_const_val = cit->second;
                        }
                    }
                }

                offset += wc;
                ++inst_idx;
            }

            // Estimate peak live SSA values spanning across calls/samples.
            uint32_t max_live_spanning = 0;
            for (uint32_t point : barrier_or_sample_insts) {
                uint32_t live = 0;
                for (const auto &[id, def_pos] : def_inst) {
                    const auto uit = last_use_inst.find(id);
                    if (uit != last_use_inst.end() && def_pos < point && uit->second > point) {
                        ++live;
                    }
                }
                max_live_spanning = std::max(max_live_spanning, live);
            }

            // Emit gated findings.
            if (is_fragment && (result.stats.uses_discard || result.stats.writes_frag_depth)) {
                std::string detail = result.stats.uses_discard ? "Fragment shader executes OpKill/OpDemote"
                                                               : "Fragment shader writes BuiltIn FragDepth";
                if (result.stats.uses_discard && result.stats.writes_frag_depth) {
                    detail = "Fragment shader executes OpKill/OpDemote and writes BuiltIn FragDepth";
                }
                emitGatedFinding(result.findings, rules, "mali/early-zs-discard-break", "mali,immortalis", "warn",
                                 PerfSeverity::Medium, PerfCategory::L1L3Locality,
                                 "Early-ZS disabled by discard/FragDepth in fragment shader", name, 0, 75,
                                 std::move(detail),
                                 "Avoid discard/OpDemote and FragDepth writes on opaque geometry to preserve Early-ZS "
                                 "and HSR on Mali/Immortalis TBDR GPUs.",
                                 result.stats.stage);
            }

            const std::string low_name = toLower(name);
            const bool is_sdf_spirv = containsAnyToken(low_name, rules.shaderSdfTokens());
            if ((is_fragment || is_compute) && !has_float16_cap && !has_relaxed_precision &&
                result.stats.fp32_ops >= 8 && result.stats.fp16_ops == 0) {
                std::ostringstream oss;
                oss << result.stats.fp32_ops
                    << " FP32 ALU ops detected with no Float16 capability or RelaxedPrecision decoration.";
                const bool sdf_advisory = is_fragment && is_sdf_spirv;
                emitGatedFinding(
                    result.findings, rules, "adreno/fp32-alu-pressure", "adreno", sdf_advisory ? "low" : "warn",
                    sdf_advisory ? PerfSeverity::Low : PerfSeverity::Medium, PerfCategory::L1L3Locality,
                    "High FP32 ALU pressure without FP16/RelaxedPrecision", name, 0, sdf_advisory ? 35 : 65,
                    oss.str(),
                    sdf_advisory
                        ? "SDF/MSDF distance math typically requires FP32; use fp16 only for color/blend intermediates."
                        : "Use mediump/float16_t/RelaxedPrecision for colors, normals, and UVs to double ALU "
                          "throughput and reduce register pressure on Adreno GPUs.",
                    result.stats.stage);
            }

            if (spill_array_elements >= 16) {
                std::ostringstream oss;
                oss << "Function-scoped local array with " << spill_array_elements << " elements (" << spill_array_bytes
                    << " bytes) risks register spilling and reduced wave occupancy.";
                emitGatedFinding(result.findings, rules, "adreno/shader-wave-occupancy-risk", "adreno", "warn",
                                 PerfSeverity::High, PerfCategory::L1L3Locality,
                                 "Local function array risks register spill / low wave occupancy", name, 0, 80,
                                 oss.str(),
                                 "Move large lookup tables to uniform/storage buffers or compute procedurally.",
                                 result.stats.stage);
            }

            if (subgroup_size_hardcoded || (result.stats.has_subgroup_ops && is_compute && has_local_size_mode)) {
                std::ostringstream sg_detail;
                if (subgroup_size_hardcoded) {
                    sg_detail << "SubgroupSize compared against hardcoded constant " << subgroup_size_const_val
                              << ".";
                } else {
                    sg_detail << "Compute shader combines subgroup operations with fixed LocalSize execution mode.";
                }
                emitGatedFinding(result.findings, rules, "mali/subgroup-size-assumption", "mali,immortalis", "warn",
                                 PerfSeverity::Medium, PerfCategory::BranchMispredict,
                                 "Subgroup size assumption may break across Mali/Immortalis cores", name, 0, 60,
                                 sg_detail.str(),
                                 "Query gl_SubgroupSize dynamically and avoid hardcoding 32 or 64 lanes.",
                                 result.stats.stage);
                emitGatedFinding(result.findings, rules, "metal/simdgroup-assumption", "apple-tbdr", "warn",
                                 PerfSeverity::Medium, PerfCategory::BranchMispredict,
                                 "Fixed subgroup/SIMD width assumption may affect Apple TBDR GPUs", name, 0, 55,
                                 sg_detail.str(),
                                 "Use runtime simdgroup size queries rather than assuming fixed 32/64 width.",
                                 result.stats.stage);
            }

            if (dependent_sample_found) {
                emitGatedFinding(result.findings, rules, "shader/dependent-texture-fetch", "*", "warn",
                                 PerfSeverity::Medium, PerfCategory::L1L3Locality,
                                 "Dependent texture fetch detected in SPIR-V", name, dependent_sample_line, 70,
                                 "An OpImageSample* coordinate operand depends on the result of a prior "
                                 "OpImageSample* instruction.",
                                 "Precompute UV offsets in the vertex shader or combine samples to hide texture "
                                 "latency.",
                                 result.stats.stage);
            }

            if (is_fragment && (branches_in_loops > 0 || result.stats.branches >= 4)) {
                std::ostringstream br_detail;
                br_detail << result.stats.branches << " conditional branch(es) in fragment shader ("
                          << branches_in_loops << " inside loops).";
                emitGatedFinding(result.findings, rules, "shader/dynamic-branch-in-fragment", "*", "warn",
                                 PerfSeverity::Medium, PerfCategory::BranchMispredict,
                                 "Dynamic branching in fragment shader", name, 0, 60, br_detail.str(),
                                 "Replace divergent fragment branches with branchless select/mix or shader "
                                 "permutations.",
                                 result.stats.stage);
            }

            if (max_live_spanning >= 32) {
                std::ostringstream rp_detail;
                rp_detail << "Peak " << max_live_spanning
                          << " live SSA values spanning across texture samples/function calls.";
                emitGatedFinding(result.findings, rules, "shader/high-register-pressure", "*", "warn",
                                 PerfSeverity::Medium, PerfCategory::L1L3Locality,
                                 "High live SSA register pressure across samples/calls", name, 0, 70, rp_detail.str(),
                                 "Narrow variable lifetimes, pack values into FP16/mediump, or split heavy passes.",
                                 result.stats.stage);
            }

#if defined(TRACEQL_HAS_SPIRV_REFLECT) && TRACEQL_HAS_SPIRV_REFLECT
            SpvReflectShaderModule reflect_mod{};
            if (spvReflectCreateShaderModule(bytes.size(), bytes.data(), &reflect_mod) == SPV_REFLECT_RESULT_SUCCESS) {
                uint32_t binding_count = 0;
                uint32_t push_const_count = 0;
                std::vector<SpvReflectDescriptorBinding *> bindings;
                std::vector<SpvReflectBlockVariable *> push_consts;

                if (spvReflectEnumerateDescriptorBindings(&reflect_mod, &binding_count, nullptr) ==
                        SPV_REFLECT_RESULT_SUCCESS &&
                    binding_count > 0) {
                    bindings.resize(binding_count);
                    spvReflectEnumerateDescriptorBindings(&reflect_mod, &binding_count, bindings.data());
                }
                if (spvReflectEnumeratePushConstantBlocks(&reflect_mod, &push_const_count, nullptr) ==
                        SPV_REFLECT_RESULT_SUCCESS &&
                    push_const_count > 0) {
                    push_consts.resize(push_const_count);
                    spvReflectEnumeratePushConstantBlocks(&reflect_mod, &push_const_count, push_consts.data());
                }

                result.stats.uniforms = binding_count + push_const_count;

                for (const SpvReflectDescriptorBinding *b : bindings) {
                    if (!b) {
                        continue;
                    }
                    const bool is_ubo = (b->descriptor_type == SPV_REFLECT_DESCRIPTOR_TYPE_UNIFORM_BUFFER ||
                                         b->descriptor_type == SPV_REFLECT_DESCRIPTOR_TYPE_UNIFORM_BUFFER_DYNAMIC);
                    if (is_ubo && b->block.size > 16 && (b->block.size % 256u) != 0u) {
                        std::ostringstream ubo_detail;
                        ubo_detail << "Uniform buffer '" << (b->name ? b->name : "ubo") << "' (set=" << b->set
                                   << ", binding=" << b->binding << ") size is " << b->block.size
                                   << " bytes (not a multiple of 256B).";
                        emitGatedFinding(result.findings, rules, "gpu/cbuffer-unaligned-256b", "*", "info",
                                         PerfSeverity::Low, PerfCategory::CacheLineSplit,
                                         "Uniform buffer not padded to 256-byte boundary", name, 0, 40,
                                         ubo_detail.str(),
                                         "Pad uniform/constant buffers to 256-byte alignment for optimal dynamic "
                                         "offset binding.",
                                         b->name ? std::string_view(b->name) : std::string_view("ubo"));
                    }
                }
                for (const SpvReflectBlockVariable *pc : push_consts) {
                    if (pc && pc->size > 16 && (pc->size % 256u) != 0u) {
                        std::ostringstream pc_detail;
                        pc_detail << "Push constant block '" << (pc->name ? pc->name : "push_constants")
                                  << "' size is " << pc->size << " bytes (not a multiple of 256B).";
                        emitGatedFinding(result.findings, rules, "gpu/cbuffer-unaligned-256b", "*", "info",
                                         PerfSeverity::Low, PerfCategory::CacheLineSplit,
                                         "Push constant block not padded to 256-byte boundary", name, 0, 40,
                                         pc_detail.str(),
                                         "Verify push constant block sizing/alignment against target GPU limits.",
                                         pc->name ? std::string_view(pc->name) : std::string_view("push_constants"));
                    }
                }

                std::ostringstream reflect_note;
                reflect_note << "; SPIRV-Reflect: " << binding_count << " bindings, " << push_const_count
                             << " push constants";
                result.tool_notes += reflect_note.str();
                spvReflectDestroyShaderModule(&reflect_mod);
            }
#endif

#if defined(TRACEQL_HAS_SPIRV_CROSS) && TRACEQL_HAS_SPIRV_CROSS
            try {
                spirv_cross::Compiler cross_compiler(words);
                const spirv_cross::ShaderResources resources = cross_compiler.get_shader_resources();
                const size_t ub_count = resources.uniform_buffers.size();
                const size_t sb_count = resources.storage_buffers.size();
                const size_t img_count = resources.sampled_images.size();
                const size_t pc_count = resources.push_constant_buffers.size();

                for (const auto &ub : resources.uniform_buffers) {
                    const auto &type = cross_compiler.get_type(ub.base_type_id);
                    const size_t size = cross_compiler.get_declared_struct_size(type);
                    if (size > 16 && (size % 256u) != 0u) {
                        std::ostringstream ubo_detail;
                        ubo_detail << "Uniform buffer '" << ub.name << "' size is " << size
                                   << " bytes (not a multiple of 256B, via SPIRV-Cross).";
                        emitGatedFinding(result.findings, rules, "gpu/cbuffer-unaligned-256b", "*", "info",
                                         PerfSeverity::Low, PerfCategory::CacheLineSplit,
                                         "Uniform buffer not padded to 256-byte boundary", name, 0, 40,
                                         ubo_detail.str(),
                                         "Pad uniform/constant buffers to 256-byte alignment for optimal dynamic "
                                         "offset binding.",
                                         ub.name);
                    }
                }

                std::ostringstream cross_note;
                cross_note << "; SPIRV-Cross: ub=" << ub_count << ", sb=" << sb_count << ", img=" << img_count
                           << ", pc=" << pc_count;
                result.tool_notes += cross_note.str();
            } catch (...) {
                result.tool_notes += "; SPIRV-Cross parse error";
            }
#endif

            return result;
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

        [[nodiscard]] ShaderAnalysisResult analyzeSourceBuffer(std::string_view raw_source, ShaderFormat format,
                                                               std::string_view name, const RuleRegistry &rules) {
            ShaderAnalysisResult result;
            result.stats.format = format;
            result.stats.stage = "unknown";
            result.stats.files_analyzed = 1;

            const std::string code = stripCommentsPreservingLines(raw_source);
            const std::string low_name = toLower(name);

            // Detect stage from file name or shader qualifiers.
            if (containsAnySubstring(low_name, {".frag", ".ps", "_fs.", "fs_", ".pixel"}) ||
                containsAnySubstring(code, {"gl_FragColor", "gl_FragCoord", "gl_FragDepth", "SV_Target",
                                            "[[stage_in]]", "fragment ", "@fragment"})) {
                result.stats.stage = "fragment";
            } else if (containsAnySubstring(low_name, {".vert", ".vs", "_vs.", "vs_", ".vertex"}) ||
                       containsAnySubstring(code, {"gl_Position", "SV_Position", "[[position]]", "@vertex"})) {
                result.stats.stage = "vertex";
            } else if (containsAnySubstring(low_name, {".comp", ".cs", "_cs.", "cs_", ".compute"}) ||
                       containsAnySubstring(code, {"local_size_x", "numthreads", "kernel ", "@compute",
                                                   "@workgroup_size"})) {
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
            const size_t frag_depth_pos = std::min({findWholeWord(code, "gl_FragDepth"),
                                                    findWholeWord(code, "SV_Depth"), code.find("[[depth("),
                                                    code.find("@builtin(frag_depth)")});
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
            const bool has_subgroup =
                containsAnySubstring(code, {"gl_SubgroupSize", "subgroup", "WaveGetLaneCount", "WaveActive",
                                            "WavePrefix", "numSubgroups"});
            const bool has_metal_simd =
                containsAnySubstring(code, {"simd_", "simdgroup_", "threads_per_simdgroup"});
            result.stats.has_subgroup_ops = has_subgroup || has_metal_simd;

            const bool has_hardcoded_width =
                std::regex_search(code, std::regex(R"(\b(gl_SubgroupSize|WaveGetLaneCount\s*\(\s*\)|threads_per_simdgroup)\s*(==|!=|<|<=|>|>=)\s*(32|64)\b)")) ||
                std::regex_search(code, std::regex(R"(\b(32|64)\s*(==|!=|<|<=|>|>=)\s*(gl_SubgroupSize|WaveGetLaneCount\s*\(\s*\)|threads_per_simdgroup)\b)"));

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
                    "High FP32 ALU pressure without FP16/mediump precision", name, 0, sdf_advisory ? 35 : 65,
                    oss.str(),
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
                                 "Large local/shared array risks low wave occupancy", name, local_arr_line, 80,
                                 oss.str(), "Move lookup tables to constant/storage buffers or compute inline.",
                                 result.stats.stage);
            }

            // Uniform / cbuffer counting and 256-byte alignment check.
            static const std::regex kUniformBlockRe(
                R"((?:cbuffer|layout\s*\([^)]*\)\s*uniform)\s+(\w+)\s*\{([^}]*)\})");
            for (auto it = std::sregex_iterator(code.begin(), code.end(), kUniformBlockRe),
                      end = std::sregex_iterator();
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
            for (auto it = std::sregex_iterator(code.begin(), code.end(), kSampleAssignRe),
                      end = std::sregex_iterator();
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
            const bool looks_like_blur =
                containsAnySubstring(low_name, {"blur", "gaussian", "kawase", "bokeh"}) ||
                containsAnySubstring(toLower(code), {"gaussian", "boxblur", "blurradius"});
            if (is_fragment && has_loop && result.stats.texture_samples > 0 &&
                (max_loop_bound >= 9 || (looks_like_blur && result.stats.texture_samples >= 4))) {
                std::ostringstream oss;
                oss << "Wide fragment sampling loop (bound=" << max_loop_bound
                    << ", samples=" << result.stats.texture_samples
                    << ") can thrash TBDR tile memory/bandwidth.";
                emitGatedFinding(result.findings, rules, "gpu/tile-unfriendly-blur-pass", "*", "warn",
                                 PerfSeverity::Medium, PerfCategory::L1L3Locality,
                                 "Tile-unfriendly wide blur/sampling pass", name, blur_line, 70, oss.str(),
                                 "Replace wide Gaussian/box loops with Dual Kawase downsample/upsample passes.",
                                 result.stats.stage);
            }

            return result;
        }

        [[nodiscard]] ShaderAnalysisResult analyzeBgfxBinaryBuffer(const std::vector<uint8_t> &bytes,
                                                                   std::string_view name, const RuleRegistry &rules) {
            ShaderAnalysisResult result;
            result.stats.format = ShaderFormat::BgfxBinary;
            result.stats.stage = "unknown";
            result.stats.files_analyzed = 1;

            if (bytes.size() < 12) {
                result.tool_notes = "bgfx binary too small.";
                return result;
            }

            if (bytes[0] == 'V') {
                result.stats.stage = "vertex";
            } else if (bytes[0] == 'F') {
                result.stats.stage = "fragment";
            } else if (bytes[0] == 'C') {
                result.stats.stage = "compute";
            }
            const uint8_t version = bytes[3];
            uint16_t uniform_count = 0;
            size_t pos = 12; // 4-byte magic+version + 4-byte hashIn + 4-byte hashOut
            if (pos + 2 <= bytes.size()) {
                uniform_count = readU16LE(bytes.data() + pos);
                pos += 2;
                // Skip uniform entries safely (bounded).
                for (uint16_t u = 0; u < uniform_count && pos < bytes.size(); ++u) {
                    const uint8_t name_len = bytes[pos++];
                    if (pos + name_len + 6 > bytes.size()) {
                        break;
                    }
                    pos += name_len;
                    pos += 6; // type(1) + num(1) + regIndex(2) + regCount(2)
                }
            }
            result.stats.uniforms = uniform_count;

            std::ostringstream notes;
            notes << "bgfx binary " << static_cast<char>(bytes[0]) << "SH v" << static_cast<unsigned>(version)
                  << ", uniforms=" << uniform_count;

            // Search for embedded SPIR-V magic inside the container payload.
            for (size_t i = 0; i + 20 <= bytes.size(); ++i) {
                const uint32_t m = readU32LE(bytes.data() + i);
                if (m == kSpirvMagicLE || m == kSpirvMagicBE) {
                    std::vector<uint8_t> spv(bytes.begin() + static_cast<ptrdiff_t>(i), bytes.end());
                    ShaderAnalysisResult spv_res = analyzeSpirvBuffer(spv, name, rules);
                    spv_res.stats.format = ShaderFormat::BgfxBinary;
                    if (spv_res.stats.stage == "unknown") {
                        spv_res.stats.stage = result.stats.stage;
                    }
                    spv_res.stats.uniforms = std::max(spv_res.stats.uniforms, result.stats.uniforms);
                    spv_res.tool_notes = notes.str() + " -> embedded " + spv_res.tool_notes;
                    return spv_res;
                }
            }

            // Detect DXBC / DXIL / MSL sections.
            const std::string_view raw_sv(reinterpret_cast<const char *>(bytes.data()), bytes.size());
            if (raw_sv.find("DXBC") != std::string_view::npos) {
                notes << ", payload=DXBC";
            } else if (raw_sv.find("DXIL") != std::string_view::npos) {
                notes << ", payload=DXIL";
            } else {
                const size_t msl_pos = raw_sv.find("#include <metal_stdlib>");
                if (msl_pos != std::string_view::npos) {
                    ShaderAnalysisResult msl_res = analyzeSourceBuffer(raw_sv.substr(msl_pos), ShaderFormat::Metal,
                                                                       name, rules);
                    msl_res.stats.format = ShaderFormat::BgfxBinary;
                    if (msl_res.stats.stage == "unknown") {
                        msl_res.stats.stage = result.stats.stage;
                    }
                    msl_res.tool_notes = notes.str() + " -> embedded MSL text";
                    return msl_res;
                }
            }

            result.tool_notes = notes.str();
            return result;
        }

        [[nodiscard]] bool isSafeShellArg(std::string_view s) noexcept {
            if (s.empty()) {
                return false;
            }
            for (char c : s) {
                if (!(std::isalnum(static_cast<unsigned char>(c)) || c == '/' || c == '\\' || c == '.' || c == '_' ||
                      c == '-' || c == ':' || c == '+')) {
                    return false;
                }
            }
            return true;
        }

    } // namespace

    ShaderFormat ShaderAnalyzer::detectFormat(const std::filesystem::path &path, const std::vector<uint8_t> &bytes) {
        if (hasSpirvMagic(bytes)) {
            return ShaderFormat::Spirv;
        }
        if (hasBgfxBinaryMagic(bytes)) {
            return ShaderFormat::BgfxBinary;
        }

        const std::string ext = toLower(path.extension().string());
        if (ext == ".spv" || ext == ".spirv") {
            return ShaderFormat::Spirv;
        }
        if (ext == ".glsl" || ext == ".vert" || ext == ".frag" || ext == ".comp" || ext == ".geom" || ext == ".tesc" ||
            ext == ".tese") {
            return ShaderFormat::Glsl;
        }
        if (ext == ".hlsl" || ext == ".hlsli" || ext == ".fx" || ext == ".ps" || ext == ".vs") {
            return ShaderFormat::Hlsl;
        }
        if (ext == ".metal" || ext == ".msl") {
            return ShaderFormat::Metal;
        }
        if (ext == ".wgsl") {
            return ShaderFormat::Wgsl;
        }
        if (ext == ".sc") {
            return ShaderFormat::BgfxSource;
        }
        if (ext == ".bin") {
            return ShaderFormat::BgfxBinary;
        }
        return ShaderFormat::Auto;
    }

    ShaderAnalysisResult ShaderAnalyzer::analyzeBuffer(const std::vector<uint8_t> &bytes, ShaderFormat format,
                                                       std::string_view name, const RuleRegistry &rules) {
        if (format == ShaderFormat::Auto) {
            format = detectFormat(std::filesystem::path(name), bytes);
        }

        switch (format) {
        case ShaderFormat::Spirv:
            return analyzeSpirvBuffer(bytes, name, rules);
        case ShaderFormat::BgfxBinary:
            return analyzeBgfxBinaryBuffer(bytes, name, rules);
        case ShaderFormat::Glsl:
        case ShaderFormat::Hlsl:
        case ShaderFormat::Metal:
        case ShaderFormat::Wgsl:
        case ShaderFormat::BgfxSource: {
            const std::string_view text(reinterpret_cast<const char *>(bytes.data()), bytes.size());
            return analyzeSourceBuffer(text, format, name, rules);
        }
        case ShaderFormat::Auto: {
            ShaderAnalysisResult empty;
            empty.tool_notes = "Unrecognized shader format.";
            return empty;
        }
        }
        return {};
    }

    ShaderAnalysisResult ShaderAnalyzer::analyzeFile(const std::filesystem::path &path, const RuleRegistry &rules) {
        std::vector<uint8_t> bytes;
        if (!readFileBytes(path, bytes)) {
            ShaderAnalysisResult err;
            err.tool_notes = "Failed to read shader file: " + path.string();
            return err;
        }
        const ShaderFormat fmt = detectFormat(path, bytes);
        return analyzeBuffer(bytes, fmt, path.string(), rules);
    }

    ShaderAnalysisResult ShaderAnalyzer::analyzeDirectory(const std::filesystem::path &dir, const RuleRegistry &rules) {
        ShaderAnalysisResult combined;
        std::error_code ec;
        if (!std::filesystem::exists(dir, ec) || !std::filesystem::is_directory(dir, ec)) {
            combined.tool_notes = "Directory does not exist: " + dir.string();
            return combined;
        }

        uint32_t files_analyzed = 0;
        std::vector<std::filesystem::path> files;
        for (const auto &entry : std::filesystem::recursive_directory_iterator(dir, ec)) {
            if (ec) {
                break;
            }
            if (!entry.is_regular_file(ec)) {
                continue;
            }
            const std::string lower_filename = toLower(entry.path().filename().string());
            if (lower_filename.ends_with(".def.sc")) {
                continue;
            }
            if (detectFormat(entry.path()) != ShaderFormat::Auto) {
                files.push_back(entry.path());
            }
        }
        std::sort(files.begin(), files.end());

        for (const auto &file : files) {
            ShaderAnalysisResult res = analyzeFile(file, rules);
            ++files_analyzed;
            combined.stats.instruction_count += res.stats.instruction_count;
            combined.stats.texture_samples += res.stats.texture_samples;
            combined.stats.branches += res.stats.branches;
            combined.stats.fp16_ops += res.stats.fp16_ops;
            combined.stats.fp32_ops += res.stats.fp32_ops;
            combined.stats.local_array_bytes += res.stats.local_array_bytes;
            combined.stats.uniforms += res.stats.uniforms;
            combined.stats.uses_discard = combined.stats.uses_discard || res.stats.uses_discard;
            combined.stats.writes_frag_depth = combined.stats.writes_frag_depth || res.stats.writes_frag_depth;
            combined.stats.has_subgroup_ops = combined.stats.has_subgroup_ops || res.stats.has_subgroup_ops;
            for (auto &f : res.findings) {
                combined.findings.push_back(std::move(f));
            }
        }

        combined.stats.files_analyzed = files_analyzed;
        combined.tool_notes = "Analyzed " + std::to_string(files_analyzed) + " shader file(s) in " + dir.string();
        return combined;
    }

    bool ShaderAnalyzer::isExternalToolAvailable(std::string_view tool_name) noexcept {
        if (tool_name.empty()) {
            return false;
        }
        const char *path_env = std::getenv("PATH");
        if (!path_env || path_env[0] == '\0') {
            return false;
        }
        try {
            const std::string_view path_sv(path_env);
#if defined(_WIN32)
            constexpr char kSep = ';';
#else
            constexpr char kSep = ':';
#endif
            size_t start = 0;
            while (start <= path_sv.size()) {
                const size_t end = path_sv.find(kSep, start);
                const std::string_view dir_sv =
                    (end == std::string_view::npos) ? path_sv.substr(start) : path_sv.substr(start, end - start);
                if (!dir_sv.empty()) {
                    std::filesystem::path candidate = std::filesystem::path(dir_sv) / std::string(tool_name);
                    std::error_code ec;
                    if (std::filesystem::is_regular_file(candidate, ec)) {
#if !defined(_WIN32)
                        if (::access(candidate.c_str(), X_OK) == 0) {
                            return true;
                        }
#else
                        return true;
#endif
                    }
                }
                if (end == std::string_view::npos) {
                    break;
                }
                start = end + 1;
            }
        } catch (...) {
            return false;
        }
        return false;
    }

    std::vector<PerfFinding> ShaderAnalyzer::analyzeWithMalioc(const std::filesystem::path &path,
                                                               std::string_view core_name) {
        std::vector<PerfFinding> findings;
        if (!isExternalToolAvailable("malioc")) {
            return findings;
        }
        const std::string path_str = path.string();
        if (!isSafeShellArg(path_str) || (!core_name.empty() && !isSafeShellArg(core_name))) {
            return findings;
        }

        std::string cmd = "malioc --format=json";
        if (!core_name.empty()) {
            cmd += " -c " + std::string(core_name);
        }
        cmd += " " + path_str + " 2>/dev/null";

#if defined(_WIN32)
        FILE *pipe = _popen(cmd.c_str(), "r");
#else
        FILE *pipe = ::popen(cmd.c_str(), "r");
#endif
        if (!pipe) {
            return findings;
        }
        std::string output;
        std::array<char, 4096> buf{};
        while (std::fgets(buf.data(), static_cast<int>(buf.size()), pipe) != nullptr) {
            output.append(buf.data());
        }
#if defined(_WIN32)
        _pclose(pipe);
#else
        ::pclose(pipe);
#endif
        if (output.empty()) {
            return findings;
        }

        try {
            const nlohmann::json j = nlohmann::json::parse(output);
            if (!j.contains("shaders") || !j["shaders"].is_array()) {
                return findings;
            }
            for (const auto &shader : j["shaders"]) {
                if (!shader.contains("variants") || !shader["variants"].is_array()) {
                    continue;
                }
                for (const auto &var : shader["variants"]) {
                    std::ostringstream detail;
                    if (var.contains("name") && var["name"].is_string()) {
                        detail << "variant=" << var["name"].get<std::string>() << " ";
                    }
                    if (var.contains("performance") && var["performance"].contains("longest_path_cycles")) {
                        const auto &cycles = var["performance"]["longest_path_cycles"];
                        if (cycles.contains("cycle_count") && cycles["cycle_count"].is_array()) {
                            detail << "longest_path_cycles=" << cycles["cycle_count"].dump() << " ";
                        }
                    }
                    if (var.contains("properties") && var["properties"].is_array()) {
                        for (const auto &prop : var["properties"]) {
                            if (prop.contains("name") && prop.contains("value") &&
                                prop["name"].get<std::string>() == "work_registers_used") {
                                detail << "work_registers_used=" << prop["value"].dump();
                            }
                        }
                    }
                    PerfFinding f;
                    f.category = PerfCategory::L1L3Locality;
                    f.severity = PerfSeverity::Info;
                    f.rule_id = "mali/malioc-stats";
                    f.title = "Mali Offline Compiler shader statistics";
                    f.file = path_str;
                    f.detail = detail.str();
                    f.recommendation = "Review Mali cycle counts and work register usage for occupancy targets.";
                    findings.push_back(std::move(f));
                }
            }
        } catch (...) {
            return {};
        }
        return findings;
    }

    std::vector<PerfFinding> ShaderAnalyzer::analyzeWithRga(const std::filesystem::path &path, std::string_view asic,
                                                            const RuleRegistry &rules) {
        std::vector<PerfFinding> findings;
        if (!isExternalToolAvailable("rga")) {
            return findings;
        }
        const std::string path_str = path.string();
        if (!isSafeShellArg(path_str) || (!asic.empty() && !isSafeShellArg(asic))) {
            return findings;
        }
        const std::string target_asic = asic.empty() ? std::string("gfx1100") : std::string(asic);
        const std::string cmd = "rga -s vk-spv-offline -c " + target_asic + " --comp " + path_str +
                                " --isa - 2>&1";

#if defined(_WIN32)
        FILE *pipe = _popen(cmd.c_str(), "r");
#else
        FILE *pipe = ::popen(cmd.c_str(), "r");
#endif
        if (!pipe) {
            return findings;
        }
        std::string output;
        std::array<char, 4096> buf{};
        while (std::fgets(buf.data(), static_cast<int>(buf.size()), pipe) != nullptr) {
            output.append(buf.data());
        }
#if defined(_WIN32)
        const int exit_code = _pclose(pipe);
#else
        const int exit_code = ::pclose(pipe);
#endif
        if (exit_code != 0 || output.empty()) {
            return findings;
        }

        // Summarize VGPR/SGPR/ISA stats if present in rga output.
        std::string summary = "ASIC=" + target_asic;
        static const std::regex kVgprRe(R"(VGPRs?\s*[:=]\s*(\d+))", std::regex::icase);
        static const std::regex kSgprRe(R"(SGPRs?\s*[:=]\s*(\d+))", std::regex::icase);
        std::smatch m;
        if (std::regex_search(output, m, kVgprRe)) {
            summary += ", VGPRs=" + m[1].str();
        }
        if (std::regex_search(output, m, kSgprRe)) {
            summary += ", SGPRs=" + m[1].str();
        }
        emitGatedFinding(findings, rules, "amd/rga-stats", "amd", "info", PerfSeverity::Info,
                         PerfCategory::L1L3Locality, "AMD Radeon GPU Analyzer shader statistics", path_str, 0, 10,
                         std::move(summary), "Review RGA VGPR/SGPR counts and wave occupancy for the target ASIC.");
        return findings;
    }

    bool ShaderAnalyzer::validateWithSpirvVal(const std::filesystem::path &path, std::string *diagnostics) {
        if (!isExternalToolAvailable("spirv-val")) {
            if (diagnostics) {
                *diagnostics = "spirv-val not available on PATH";
            }
            return true;
        }
        const std::string path_str = path.string();
        if (!isSafeShellArg(path_str)) {
            if (diagnostics) {
                *diagnostics = "Unsafe shader path rejected for spirv-val";
            }
            return false;
        }
        const std::string cmd = "spirv-val " + path_str + " 2>&1";

#if defined(_WIN32)
        FILE *pipe = _popen(cmd.c_str(), "r");
#else
        FILE *pipe = ::popen(cmd.c_str(), "r");
#endif
        if (!pipe) {
            if (diagnostics) {
                *diagnostics = "Failed to spawn spirv-val";
            }
            return true;
        }
        std::string output;
        std::array<char, 4096> buf{};
        while (std::fgets(buf.data(), static_cast<int>(buf.size()), pipe) != nullptr) {
            output.append(buf.data());
        }
#if defined(_WIN32)
        const int exit_code = _pclose(pipe);
#else
        const int exit_code = ::pclose(pipe);
#endif
        if (diagnostics) {
            *diagnostics = std::move(output);
        }
        return exit_code == 0;
    }

} // namespace traceql
