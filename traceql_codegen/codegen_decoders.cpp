#include "traceql_codegen/codegen_internal.h"

#include <algorithm>
#include <cstdint>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#if defined(TRACEQL_HAS_ZYDIS) && TRACEQL_HAS_ZYDIS
#include <Zydis/Zydis.h>
#endif

#if defined(TRACEQL_HAS_CAPSTONE) && TRACEQL_HAS_CAPSTONE
#include <capstone/capstone.h>
#endif

namespace traceql {

    using namespace codegen_detail;

    CodegenAnalysisResult CodegenAnalyzer::analyzeX86Bytes(const uint8_t *data, size_t size,
                                                           uint64_t base_addr,
                                                           std::string_view source_name,
                                                           const RuleRegistry &rules,
                                                           uint32_t max_icache_bytes) {
        CodegenAnalysisResult result;
#if defined(TRACEQL_HAS_ZYDIS) && TRACEQL_HAS_ZYDIS
        result.tool_available = true;
        result.tool_used = "zydis";
        if (!data || size == 0) {
            return result;
        }

        ZydisDecoder decoder;
        if (!ZYAN_SUCCESS(ZydisDecoderInit(&decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64))) {
            result.tool_available = false;
            result.notes = "Failed to initialize Zydis 64-bit decoder.";
            return result;
        }

        CodegenFunctionStats stats;
        stats.name.assign(source_name);
        stats.start_addr = base_addr;

        bool has_ret = false;
        uint64_t first_jcc_addr = 0;

        size_t offset = 0;
        while (offset < size) {
            ZydisDecodedInstruction insn;
            ZydisDecodedOperand operands[ZYDIS_MAX_OPERAND_COUNT];
            const ZyanStatus status =
                ZydisDecoderDecodeFull(&decoder, data + offset, size - offset, &insn, operands);
            if (!ZYAN_SUCCESS(status)) {
                ++offset;
                continue;
            }

            const uint64_t addr = base_addr + offset;
            stats.code_bytes += insn.length;
            stats.insn_count += 1;

            const char *mn_cstr = ZydisMnemonicGetString(insn.mnemonic);
            const std::string mn = mn_cstr ? toLowerCopy(mn_cstr) : std::string{};

            if (isConditionalJump(mn) && ((addr & 31ULL) + insn.length >= 32ULL)) {
                if (stats.jcc_boundary_hits == 0) {
                    first_jcc_addr = addr;
                }
                stats.jcc_boundary_hits += 1;
            }

            bool touches_rsp = false;
            bool touches_xmm_callee = false;
            for (ZyanU8 i = 0; i < insn.operand_count_visible; ++i) {
                const ZydisDecodedOperand &op = operands[i];
                if (op.type == ZYDIS_OPERAND_TYPE_MEMORY && op.mem.base == ZYDIS_REGISTER_RSP) {
                    touches_rsp = true;
                } else if (op.type == ZYDIS_OPERAND_TYPE_REGISTER) {
                    const ZydisRegister reg = op.reg.value;
                    if (reg >= ZYDIS_REGISTER_XMM6 && reg <= ZYDIS_REGISTER_XMM15) {
                        touches_xmm_callee = true;
                    }
                    if ((reg >= ZYDIS_REGISTER_YMM0 && reg <= ZYDIS_REGISTER_YMM31) ||
                        (reg >= ZYDIS_REGISTER_ZMM0 && reg <= ZYDIS_REGISTER_ZMM31)) {
                        stats.uses_ymm_zmm = true;
                    }
                }
            }

            if (touches_rsp && touches_xmm_callee &&
                (mn == "movaps" || mn == "vmovaps" || mn == "movdqa" || mn == "vmovdqa")) {
                stats.xmm_callee_spills += 1;
            }

            if (insn.mnemonic == ZYDIS_MNEMONIC_VZEROUPPER) {
                stats.has_vzeroupper = true;
            }
            if (insn.mnemonic == ZYDIS_MNEMONIC_RET) {
                has_ret = true;
            }

            offset += insn.length;
        }

        const std::string file_str(source_name);
        const bool is_excluded_sym =
            rules.isSystemFunction(stats.name, stats.name) ||
            rules.config().isSymbolExcluded(stats.name);
        if (is_excluded_sym) {
            result.functions.push_back(std::move(stats));
            return result;
        }
        const bool is_cold_clone = stats.name.find(".cold") != std::string::npos;
        const bool is_hot_fn = rules.isHotFunction(stats.name);
        if (!is_cold_clone &&
            rules.isRuleActiveForTargets("x86/jcc-32b-boundary", TargetDomain::Cpu, "x86-microarch") &&
            stats.jcc_boundary_hits > 0) {
            PerfFinding f;
            f.category = PerfCategory::BranchMispredict;
            f.severity = toPerfSeverity(
                rules.effectiveSeverity("x86/jcc-32b-boundary", is_hot_fn ? "medium" : "low"));
            f.rule_id = "x86/jcc-32b-boundary";
            f.title = "x86 conditional jump crosses or ends on a 32-byte boundary";
            f.function_or_type = stats.name;
            f.file = file_str;
            f.impact_score = std::min<uint32_t>(85, 35 + stats.jcc_boundary_hits * 10);
            f.detail = "Detected " + std::to_string(stats.jcc_boundary_hits) +
                       " conditional jump(s) crossing/ending on a 32B boundary (first at " +
                       formatHex(first_jcc_addr) + ").";
            f.recommendation =
                "Align hot loops or compile with -mbranches-within-32B-boundaries to avoid Intel JCC erratum stalls.";
            result.findings.push_back(std::move(f));
        }

        if (rules.isRuleActiveForTargets("abi/win64-xmm-callee-save-spill-asm", TargetDomain::Cpu, "win64") &&
            stats.xmm_callee_spills > 0) {
            PerfFinding f;
            f.category = PerfCategory::L1L3Locality;
            f.severity = toPerfSeverity(rules.effectiveSeverity("abi/win64-xmm-callee-save-spill-asm", "low"));
            f.rule_id = "abi/win64-xmm-callee-save-spill-asm";
            f.title = "Win64 callee-saved XMM register spill to stack";
            f.function_or_type = stats.name;
            f.file = file_str;
            f.impact_score = std::min<uint32_t>(65, 20 + stats.xmm_callee_spills * 5);
            f.detail = "Detected " + std::to_string(stats.xmm_callee_spills) +
                       " movaps/vmovaps/movdqa/vmovdqa spill(s) of xmm6..xmm15 to [rsp+...].";
            f.recommendation =
                "Keep hot leaf functions within volatile xmm0..xmm5 or reduce vector live ranges to avoid Win64 prologue/epilogue spills.";
            result.findings.push_back(std::move(f));
        }

        if (rules.isRuleActiveForTargets("x86/vzeroupper-missing-asm", TargetDomain::Cpu, "x86-microarch") &&
            stats.uses_ymm_zmm && has_ret && !stats.has_vzeroupper) {
            PerfFinding f;
            f.category = PerfCategory::L1L3Locality;
            f.severity = toPerfSeverity(rules.effectiveSeverity("x86/vzeroupper-missing-asm", "medium"));
            f.rule_id = "x86/vzeroupper-missing-asm";
            f.title = "Missing vzeroupper before return in AVX/AVX-512 function";
            f.function_or_type = stats.name;
            f.file = file_str;
            f.impact_score = 45;
            f.detail = "Function uses 256/512-bit vector registers (ymm/zmm) and returns without executing vzeroupper.";
            f.recommendation =
                "Emit vzeroupper before returning to legacy SSE callers to prevent AVX-SSE transition penalties.";
            result.findings.push_back(std::move(f));
        }

        if (rules.isRuleActiveForTargets("cache/icache-bloat-asm", TargetDomain::Cpu, "*") &&
            max_icache_bytes > 0 && stats.code_bytes > max_icache_bytes) {
            PerfFinding f;
            f.category = PerfCategory::L1L3Locality;
            f.severity = toPerfSeverity(rules.effectiveSeverity("cache/icache-bloat-asm", "medium"));
            f.rule_id = "cache/icache-bloat-asm";
            f.title = "Function machine code size exceeds I-cache threshold";
            f.function_or_type = stats.name;
            f.file = file_str;
            f.impact_score = std::min<uint32_t>(
                90, 40 + static_cast<uint32_t>(stats.code_bytes / std::max<uint32_t>(1, max_icache_bytes) * 15));
            f.detail = "Function emits " + std::to_string(stats.code_bytes) +
                       " bytes of machine code (threshold: " + std::to_string(max_icache_bytes) + " bytes).";
            f.recommendation =
                "Outline cold paths or tune inlining/unrolling thresholds to keep hot loops within L1 I-cache.";
            result.findings.push_back(std::move(f));
        }

        result.functions.push_back(std::move(stats));
#else
        (void)data;
        (void)size;
        (void)base_addr;
        (void)source_name;
        (void)rules;
        (void)max_icache_bytes;
        result.tool_available = false;
        result.notes = "Zydis not enabled (rebuild with -DTRACEQL_FETCH_CODEGEN_DEPS=ON)";
#endif
        return result;
    }

    CodegenAnalysisResult CodegenAnalyzer::analyzeArm64Bytes(const uint8_t *data, size_t size,
                                                             uint64_t base_addr,
                                                             std::string_view source_name,
                                                             const RuleRegistry &rules,
                                                             uint32_t max_icache_bytes) {
        CodegenAnalysisResult result;
#if defined(TRACEQL_HAS_CAPSTONE) && TRACEQL_HAS_CAPSTONE
        result.tool_available = true;
        result.tool_used = "capstone";
        if (!data || size == 0) {
            return result;
        }

        csh handle = 0;
        if (cs_open(CS_ARCH_ARM64, CS_MODE_ARM, &handle) != CS_ERR_OK) {
            result.tool_available = false;
            result.notes = "Failed to initialize Capstone ARM64 decoder.";
            return result;
        }

        CodegenFunctionStats stats;
        stats.name.assign(source_name);
        stats.start_addr = base_addr;

        cs_insn *insns = nullptr;
        const size_t count = cs_disasm(handle, data, size, base_addr, 0, &insns);
        for (size_t i = 0; i < count; ++i) {
            stats.code_bytes += insns[i].size;
            stats.insn_count += 1;
            const std::string mn = toLowerCopy(insns[i].mnemonic);
            if (isLlscInsn(mn)) {
                stats.llsc_ops += 1;
            }
        }
        if (insns) {
            cs_free(insns, count);
        }
        cs_close(&handle);

        const std::string file_str(source_name);
        if (rules.isRuleActiveForTargets("arm64/llsc-atomic-asm", TargetDomain::Cpu, "arm64-microarch") &&
            stats.llsc_ops > 0) {
            PerfFinding f;
            f.category = PerfCategory::BranchMispredict;
            f.severity = toPerfSeverity(rules.effectiveSeverity("arm64/llsc-atomic-asm", "medium"));
            f.rule_id = "arm64/llsc-atomic-asm";
            f.title = "ARM64 LL/SC atomic loop emitted instead of LSE";
            f.function_or_type = stats.name;
            f.file = file_str;
            f.impact_score = std::min<uint32_t>(80, 35 + stats.llsc_ops * 8);
            f.detail = "Detected " + std::to_string(stats.llsc_ops) +
                       " LL/SC instruction(s) (ldxr/stxr/ldaxr/stlxr).";
            f.recommendation =
                "Enable ARMv8.1-A LSE atomics (-march=armv8.1-a or -moutline-atomics) to use ldadd/cas/swp.";
            result.findings.push_back(std::move(f));
        }

        if (rules.isRuleActiveForTargets("cache/icache-bloat-asm", TargetDomain::Cpu, "*") &&
            max_icache_bytes > 0 && stats.code_bytes > max_icache_bytes) {
            PerfFinding f;
            f.category = PerfCategory::L1L3Locality;
            f.severity = toPerfSeverity(rules.effectiveSeverity("cache/icache-bloat-asm", "medium"));
            f.rule_id = "cache/icache-bloat-asm";
            f.title = "Function machine code size exceeds I-cache threshold";
            f.function_or_type = stats.name;
            f.file = file_str;
            f.impact_score = std::min<uint32_t>(
                90, 40 + static_cast<uint32_t>(stats.code_bytes / std::max<uint32_t>(1, max_icache_bytes) * 15));
            f.detail = "Function emits " + std::to_string(stats.code_bytes) +
                       " bytes of machine code (threshold: " + std::to_string(max_icache_bytes) + " bytes).";
            f.recommendation =
                "Outline cold paths or tune inlining/unrolling thresholds to keep hot loops within L1 I-cache.";
            result.findings.push_back(std::move(f));
        }

        result.functions.push_back(std::move(stats));
#else
        (void)data;
        (void)size;
        (void)base_addr;
        (void)source_name;
        (void)rules;
        (void)max_icache_bytes;
        result.tool_available = false;
        result.notes = "Capstone not enabled (rebuild with -DTRACEQL_FETCH_CODEGEN_DEPS=ON)";
#endif
        return result;
    }

} // namespace traceql
