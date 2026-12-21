#include "traceql_codegen/codegen_internal.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace traceql {

    using namespace codegen_detail;


    bool CodegenAnalyzer::isToolAvailable(std::string_view tool_name) noexcept {
        try {
            if (!isSafeToolName(tool_name)) {
                return false;
            }
            const char *path_env = std::getenv("PATH");
            if (!path_env || path_env[0] == '\0') {
                return false;
            }
#if defined(_WIN32)
            constexpr char kSep = ';';
#else
            constexpr char kSep = ':';
#endif
            const std::string_view path_sv(path_env);
            size_t start = 0;
            while (start <= path_sv.size()) {
                const size_t sep = path_sv.find(kSep, start);
                const std::string_view dir = sep == std::string_view::npos
                                                 ? path_sv.substr(start)
                                                 : path_sv.substr(start, sep - start);
                if (!dir.empty()) {
                    const std::filesystem::path candidate = std::filesystem::path(dir) / tool_name;
                    if (isExecutableFile(candidate)) {
                        return true;
                    }
#if defined(_WIN32)
                    if (candidate.extension().empty()) {
                        std::filesystem::path with_exe = candidate;
                        with_exe += ".exe";
                        if (isExecutableFile(with_exe)) {
                            return true;
                        }
                    }
#endif
                }
                if (sep == std::string_view::npos) {
                    break;
                }
                start = sep + 1;
            }
            return false;
        } catch (...) {
            return false;
        }
    }

    std::string CodegenAnalyzer::runMcaOnSnippet(std::string_view asm_snippet, std::string_view mcpu) {
        if (asm_snippet.empty() || !isToolAvailable("llvm-mca")) {
            return {};
        }
        std::error_code ec;
        const std::filesystem::path tmp_path =
            std::filesystem::temp_directory_path(ec) / "traceql_mca_snippet.s";
        if (ec) {
            return {};
        }
        {
            FILE *fp = std::fopen(tmp_path.string().c_str(), "wb");
            if (!fp) {
                return {};
            }
            (void)std::fwrite(asm_snippet.data(), 1, asm_snippet.size(), fp);
            (void)std::fclose(fp);
        }

        std::string cmd = "llvm-mca";
        if (!mcpu.empty() && isSafeToolName(mcpu)) {
            cmd += " -mcpu=";
            cmd += std::string(mcpu);
        }
        cmd += ' ';
        cmd += shellQuote(tmp_path.string());
        cmd += " 2>&1";

        std::string out = captureCommand(cmd);
        std::filesystem::remove(tmp_path, ec);
        return out;
    }

    CodegenAnalysisResult CodegenAnalyzer::analyzeBinary(const std::filesystem::path &binary_path,
                                                         const RuleRegistry &rules,
                                                         std::string_view hot_filter,
                                                         uint32_t max_icache_bytes) {
        CodegenAnalysisResult result;

        std::string tool;
        std::string flags;
        if (isToolAvailable("llvm-objdump")) {
            tool = "llvm-objdump";
            flags = "-d --demangle";
        } else if (isToolAvailable("objdump")) {
            tool = "objdump";
            flags = "-d -C";
        } else {
            result.tool_available = false;
            result.notes = "Neither llvm-objdump nor objdump found on PATH.";
            return result;
        }

        result.tool_available = true;
        result.tool_used = tool;

        std::error_code ec;
        if (!std::filesystem::exists(binary_path, ec) || ec) {
            result.notes = "Binary path does not exist: " + binary_path.string();
            return result;
        }

        const std::string cmd = tool + " " + flags + " " + shellQuote(binary_path.string()) + " 2>&1";
        const std::string disasm = captureCommand(cmd);
        if (disasm.empty()) {
            result.notes = tool + " produced no disassembly output for " + binary_path.string();
            return result;
        }

        result = analyzeDisassembly(disasm, binary_path.string(), rules, hot_filter, max_icache_bytes);
        result.tool_available = true;
        result.tool_used = tool;
        if (isToolAvailable("llvm-mca")) {
            if (!result.notes.empty()) {
                result.notes += " ";
            }
            result.notes += "llvm-mca is available on PATH.";
        }
        return result;
    }

    CodegenAnalysisResult CodegenAnalyzer::analyzeDisassembly(std::string_view disasm_text,
                                                              std::string_view source_name,
                                                              const RuleRegistry &rules,
                                                              std::string_view hot_filter,
                                                              uint32_t max_icache_bytes) {
        CodegenAnalysisResult result;
        result.tool_available = true;
        result.tool_used = "disassembly";

        struct ActiveFunc {
            CodegenFunctionStats stats;
            bool has_ret{false};
            bool included{true};
            uint64_t first_jcc_addr{0};
            uint32_t unpaired_ldp_stp_pairs{0};
            uint32_t arm64_mem_ops{0};
            Arm64MemOp prev_mem{};
        };

        ActiveFunc current;
        bool in_func = false;

        const bool jcc_active =
            rules.isRuleActiveForTargets("x86/jcc-32b-boundary", TargetDomain::Cpu, "x86-microarch");
        const bool win64_xmm_active =
            rules.isRuleActiveForTargets("abi/win64-xmm-callee-save-spill-asm", TargetDomain::Cpu, "win64");
        const bool vzeroupper_active =
            rules.isRuleActiveForTargets("x86/vzeroupper-missing-asm", TargetDomain::Cpu, "x86-microarch");
        const bool llsc_active =
            rules.isRuleActiveForTargets("arm64/llsc-atomic-asm", TargetDomain::Cpu, "arm64-microarch");
        const bool ldp_stp_active =
            rules.isRuleActiveForTargets("arm64/ldp-stp-unaligned-asm", TargetDomain::Cpu, "arm64-microarch");
        const bool icache_active =
            rules.isRuleActiveForTargets("cache/icache-bloat-asm", TargetDomain::Cpu, "*");

        const uint32_t icache_threshold =
            (max_icache_bytes == 4096 && rules.config().thresholds.max_stack_alloca_bytes > 0)
                ? rules.config().thresholds.max_stack_alloca_bytes
                : max_icache_bytes;

        auto finalizeFunction = [&](ActiveFunc &fn) {
            if (!fn.included || fn.stats.name.empty()) {
                return;
            }
            const std::string file_str(source_name);

            const bool is_excluded_sym =
                hot_filter.empty() &&
                (rules.isSystemFunction(fn.stats.name, fn.stats.name) ||
                 rules.config().isSymbolExcluded(fn.stats.name));

            if (is_excluded_sym) {
                result.functions.push_back(std::move(fn.stats));
                return;
            }

            const bool is_cold_clone = fn.stats.name.find(".cold") != std::string::npos;
            const bool is_hot_fn =
                (!hot_filter.empty() && fn.stats.name.find(hot_filter) != std::string::npos) ||
                rules.isHotFunction(fn.stats.name);

            if (jcc_active && !is_cold_clone && fn.stats.jcc_boundary_hits > 0) {
                PerfFinding f;
                f.category = PerfCategory::BranchMispredict;
                f.severity = toPerfSeverity(
                    rules.effectiveSeverity("x86/jcc-32b-boundary", is_hot_fn ? "medium" : "low"));
                f.rule_id = "x86/jcc-32b-boundary";
                f.title = "x86 conditional jump crosses or ends on a 32-byte boundary";
                f.function_or_type = fn.stats.name;
                f.file = file_str;
                f.impact_score = std::min<uint32_t>(85, 35 + fn.stats.jcc_boundary_hits * 10);
                f.detail = "Detected " + std::to_string(fn.stats.jcc_boundary_hits) +
                           " conditional jump(s) crossing/ending on a 32B boundary (first at " +
                           formatHex(fn.first_jcc_addr) + ").";
                f.recommendation =
                    "Align hot loops or compile with -mbranches-within-32B-boundaries to avoid Intel JCC erratum stalls.";
                result.findings.push_back(std::move(f));
            }

            if (win64_xmm_active && fn.stats.xmm_callee_spills > 0) {
                PerfFinding f;
                f.category = PerfCategory::L1L3Locality;
                f.severity = toPerfSeverity(rules.effectiveSeverity("abi/win64-xmm-callee-save-spill-asm", "low"));
                f.rule_id = "abi/win64-xmm-callee-save-spill-asm";
                f.title = "Win64 callee-saved XMM register spill to stack";
                f.function_or_type = fn.stats.name;
                f.file = file_str;
                f.impact_score = std::min<uint32_t>(65, 20 + fn.stats.xmm_callee_spills * 5);
                f.detail = "Detected " + std::to_string(fn.stats.xmm_callee_spills) +
                           " movaps/vmovaps/movdqa/vmovdqa spill(s) of xmm6..xmm15 to [rsp+...].";
                f.recommendation =
                    "Keep hot leaf functions within volatile xmm0..xmm5 or reduce vector live ranges to avoid Win64 prologue/epilogue spills.";
                result.findings.push_back(std::move(f));
            }

            if (vzeroupper_active && fn.stats.uses_ymm_zmm && fn.has_ret && !fn.stats.has_vzeroupper) {
                PerfFinding f;
                f.category = PerfCategory::L1L3Locality;
                f.severity = toPerfSeverity(rules.effectiveSeverity("x86/vzeroupper-missing-asm", "medium"));
                f.rule_id = "x86/vzeroupper-missing-asm";
                f.title = "Missing vzeroupper before return in AVX/AVX-512 function";
                f.function_or_type = fn.stats.name;
                f.file = file_str;
                f.impact_score = 45;
                f.detail = "Function uses 256/512-bit vector registers (ymm/zmm) and returns without executing vzeroupper.";
                f.recommendation =
                    "Emit vzeroupper before returning to legacy SSE callers to prevent AVX-SSE transition penalties.";
                result.findings.push_back(std::move(f));
            }

            if (llsc_active && fn.stats.llsc_ops > 0) {
                PerfFinding f;
                f.category = PerfCategory::BranchMispredict;
                f.severity = toPerfSeverity(rules.effectiveSeverity("arm64/llsc-atomic-asm", "medium"));
                f.rule_id = "arm64/llsc-atomic-asm";
                f.title = "ARM64 LL/SC atomic loop emitted instead of LSE";
                f.function_or_type = fn.stats.name;
                f.file = file_str;
                f.impact_score = std::min<uint32_t>(80, 35 + fn.stats.llsc_ops * 8);
                f.detail = "Detected " + std::to_string(fn.stats.llsc_ops) +
                           " LL/SC instruction(s) (ldxr/stxr/ldaxr/stlxr).";
                f.recommendation =
                    "Enable ARMv8.1-A LSE atomics (-march=armv8.1-a or -moutline-atomics) to use ldadd/cas/swp.";
                result.findings.push_back(std::move(f));
            }

            if (ldp_stp_active && fn.unpaired_ldp_stp_pairs >= 2 &&
                fn.arm64_mem_ops > 0 &&
                static_cast<double>(fn.unpaired_ldp_stp_pairs * 2) / static_cast<double>(fn.arm64_mem_ops) >= 0.4) {
                PerfFinding f;
                f.category = PerfCategory::L1L3Locality;
                f.severity = toPerfSeverity(rules.effectiveSeverity("arm64/ldp-stp-unaligned-asm", "low"));
                f.rule_id = "arm64/ldp-stp-unaligned-asm";
                f.title = "ARM64 adjacent ldr/str instructions could be paired as ldp/stp";
                f.function_or_type = fn.stats.name;
                f.file = file_str;
                f.impact_score = std::min<uint32_t>(60, 20 + fn.unpaired_ldp_stp_pairs * 5);
                f.detail = "Detected " + std::to_string(fn.unpaired_ldp_stp_pairs) +
                           " back-to-back adjacent ldr/str pair(s) out of " +
                           std::to_string(fn.arm64_mem_ops) + " load/store instruction(s).";
                f.recommendation =
                    "Align/group adjacent fields or inspect codegen barriers so the backend can emit ldp/stp pairs.";
                result.findings.push_back(std::move(f));
            }

            if (icache_active && icache_threshold > 0 && fn.stats.code_bytes > icache_threshold) {
                PerfFinding f;
                f.category = PerfCategory::L1L3Locality;
                f.severity = toPerfSeverity(rules.effectiveSeverity("cache/icache-bloat-asm", "medium"));
                f.rule_id = "cache/icache-bloat-asm";
                f.title = "Function machine code size exceeds I-cache threshold";
                f.function_or_type = fn.stats.name;
                f.file = file_str;
                f.impact_score = std::min<uint32_t>(
                    90, 40 + static_cast<uint32_t>(fn.stats.code_bytes / std::max<uint32_t>(1, icache_threshold) * 15));
                f.detail = "Function emits " + std::to_string(fn.stats.code_bytes) +
                           " bytes of machine code (threshold: " + std::to_string(icache_threshold) + " bytes).";
                f.recommendation =
                    "Outline cold paths or tune inlining/unrolling thresholds to keep hot loops within L1 I-cache.";
                result.findings.push_back(std::move(f));
            }

            result.functions.push_back(std::move(fn.stats));
        };

        size_t line_start = 0;
        while (line_start < disasm_text.size()) {
            const size_t nl = disasm_text.find('\n', line_start);
            std::string_view line = nl == std::string_view::npos
                                        ? disasm_text.substr(line_start)
                                        : disasm_text.substr(line_start, nl - line_start);
            if (!line.empty() && line.back() == '\r') {
                line.remove_suffix(1);
            }
            line_start = nl == std::string_view::npos ? disasm_text.size() : nl + 1;

            uint64_t hdr_addr = 0;
            std::string hdr_name;
            if (parseFunctionHeader(line, hdr_addr, hdr_name)) {
                if (in_func) {
                    finalizeFunction(current);
                }
                current = ActiveFunc{};
                current.stats.name = std::move(hdr_name);
                current.stats.start_addr = hdr_addr;
                current.included = hot_filter.empty() || current.stats.name.find(hot_filter) != std::string::npos;
                in_func = true;
                continue;
            }

            if (!in_func || !current.included) {
                continue;
            }

            ParsedInsn insn;
            if (!parseInsnLine(line, insn)) {
                continue;
            }

            current.stats.code_bytes += insn.byte_size;
            if (insn.mnemonic.empty()) {
                // Continuation encoding bytes for the previous instruction.
                continue;
            }
            current.stats.insn_count += 1;

            if (isConditionalJump(insn.mnemonic)) {
                if ((insn.addr & 31ULL) + insn.byte_size >= 32ULL) {
                    if (current.stats.jcc_boundary_hits == 0) {
                        current.first_jcc_addr = insn.addr;
                    }
                    current.stats.jcc_boundary_hits += 1;
                }
            }

            if (isXmmCalleeSaveSpill(insn.mnemonic, insn.operands)) {
                current.stats.xmm_callee_spills += 1;
            }

            if (insn.mnemonic == "vzeroupper") {
                current.stats.has_vzeroupper = true;
            }
            if (usesYmmOrZmm(insn.operands)) {
                current.stats.uses_ymm_zmm = true;
            }
            if (insn.mnemonic == "ret" || insn.mnemonic == "retq") {
                current.has_ret = true;
            }

            if (isLlscInsn(insn.mnemonic)) {
                current.stats.llsc_ops += 1;
            }

            Arm64MemOp mem;
            if (parseArm64MemOp(insn.mnemonic, insn.operands, mem)) {
                current.arm64_mem_ops += 1;
                if (current.prev_mem.valid &&
                    current.prev_mem.is_store == mem.is_store &&
                    current.prev_mem.reg_bytes == mem.reg_bytes &&
                    current.prev_mem.base_reg == mem.base_reg) {
                    const int64_t diff = mem.offset >= current.prev_mem.offset
                                             ? (mem.offset - current.prev_mem.offset)
                                             : (current.prev_mem.offset - mem.offset);
                    if (diff == static_cast<int64_t>(mem.reg_bytes)) {
                        current.unpaired_ldp_stp_pairs += 1;
                        current.prev_mem.valid = false;
                        continue;
                    }
                }
                current.prev_mem = std::move(mem);
            } else {
                current.prev_mem.valid = false;
            }
        }

        if (in_func) {
            finalizeFunction(current);
        }

        return result;
    }

} // namespace traceql
