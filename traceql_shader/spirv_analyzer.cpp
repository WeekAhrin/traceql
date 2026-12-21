#include "traceql_shader/spirv_analyzer.h"

#include <algorithm>
#include <cctype>
#include <sstream>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#if defined(TRACEQL_HAS_SPIRV_REFLECT) && TRACEQL_HAS_SPIRV_REFLECT
#include <spirv_reflect.h>
#endif

#if defined(TRACEQL_HAS_SPIRV_CROSS) && TRACEQL_HAS_SPIRV_CROSS
#include <spirv_cross.hpp>
#endif

namespace traceql::shader_detail {
    namespace {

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

        [[nodiscard]] uint32_t byteSwap32(uint32_t v) noexcept {
            return ((v & 0x000000FFu) << 24) | ((v & 0x0000FF00u) << 8) | ((v & 0x00FF0000u) >> 8) |
                   ((v & 0xFF000000u) >> 24);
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

    } // namespace

    std::string toLower(std::string_view s) {
        std::string out;
        out.reserve(s.size());
        for (unsigned char c : s) {
            out.push_back(static_cast<char>(std::tolower(c)));
        }
        return out;
    }

    bool containsAnyToken(std::string_view lower_text, const std::vector<std::string> &tokens) noexcept {
        for (const std::string &token : tokens) {
            if (!token.empty() && lower_text.find(token) != std::string_view::npos) {
                return true;
            }
        }
        return false;
    }

    uint32_t readU32LE(const uint8_t *p) noexcept {
        return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
               (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
    }

    void emitGatedFinding(std::vector<PerfFinding> &out, const RuleRegistry &rules, std::string_view rule_id,
                          std::string_view target, std::string_view default_sev_str, PerfSeverity default_sev,
                          PerfCategory category, std::string_view title, std::string_view file, uint32_t line,
                          uint32_t impact, std::string detail, std::string recommendation,
                          std::string_view func_or_type) {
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

    ShaderAnalysisResult analyzeSpirvBuffer(const std::vector<uint8_t> &bytes, std::string_view name,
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
        if ((is_fragment || is_compute) && !has_float16_cap && !has_relaxed_precision && result.stats.fp32_ops >= 8 &&
            result.stats.fp16_ops == 0) {
            std::ostringstream oss;
            oss << result.stats.fp32_ops
                << " FP32 ALU ops detected with no Float16 capability or RelaxedPrecision decoration.";
            const bool sdf_advisory = is_fragment && is_sdf_spirv;
            emitGatedFinding(
                result.findings, rules, "adreno/fp32-alu-pressure", "adreno", sdf_advisory ? "low" : "warn",
                sdf_advisory ? PerfSeverity::Low : PerfSeverity::Medium, PerfCategory::L1L3Locality,
                "High FP32 ALU pressure without FP16/RelaxedPrecision", name, 0, sdf_advisory ? 35 : 65, oss.str(),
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
                             "Local function array risks register spill / low wave occupancy", name, 0, 80, oss.str(),
                             "Move large lookup tables to uniform/storage buffers or compute procedurally.",
                             result.stats.stage);
        }

        if (subgroup_size_hardcoded || (result.stats.has_subgroup_ops && is_compute && has_local_size_mode)) {
            std::ostringstream sg_detail;
            if (subgroup_size_hardcoded) {
                sg_detail << "SubgroupSize compared against hardcoded constant " << subgroup_size_const_val << ".";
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
            br_detail << result.stats.branches << " conditional branch(es) in fragment shader (" << branches_in_loops
                      << " inside loops).";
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
                                     "Uniform buffer not padded to 256-byte boundary", name, 0, 40, ubo_detail.str(),
                                     "Pad uniform/constant buffers to 256-byte alignment for optimal dynamic "
                                     "offset binding.",
                                     b->name ? std::string_view(b->name) : std::string_view("ubo"));
                }
            }
            for (const SpvReflectBlockVariable *pc : push_consts) {
                if (pc && pc->size > 16 && (pc->size % 256u) != 0u) {
                    std::ostringstream pc_detail;
                    pc_detail << "Push constant block '" << (pc->name ? pc->name : "push_constants") << "' size is "
                              << pc->size << " bytes (not a multiple of 256B).";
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
                                     "Uniform buffer not padded to 256-byte boundary", name, 0, 40, ubo_detail.str(),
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

} // namespace traceql::shader_detail
