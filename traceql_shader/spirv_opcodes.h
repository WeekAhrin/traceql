#pragma once

#include <cstdint>
#include <string_view>
#include <vector>

namespace traceql::shader_detail {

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


} // namespace traceql::shader_detail
