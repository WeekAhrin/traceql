#include "traceql_ir/ir_internal.h"

#include "llvm/ADT/APInt.h"
#include "llvm/ADT/SmallPtrSet.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/ADT/StringRef.h"
#include "llvm/Analysis/LoopAccessAnalysis.h"
#include "llvm/Analysis/LoopInfo.h"
#include "llvm/Analysis/ScalarEvolution.h"
#include "llvm/Analysis/ScalarEvolutionExpressions.h"
#include "llvm/Analysis/TargetTransformInfo.h"
#include "llvm/Analysis/ValueTracking.h"
#include "llvm/Demangle/Demangle.h"
#include "llvm/IR/CFG.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/DataLayout.h"
#include "llvm/IR/DebugInfoMetadata.h"
#include "llvm/IR/DebugLoc.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/GlobalAlias.h"
#include "llvm/IR/GlobalVariable.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/InlineAsm.h"
#include "llvm/IR/InstrTypes.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/IntrinsicInst.h"
#include "llvm/IR/Metadata.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/Operator.h"
#include "llvm/Support/Casting.h"
#include "llvm/Support/raw_ostream.h"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstdlib>
#include <fstream>
#include <map>
#include <nlohmann/json.hpp>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace traceql::ir_internal {

    void checkAbiAndByValParams(IrPassContext &ctx, const llvm::Function &F, const std::string &caller_name,
                                const FunctionPerfMetric &fn_metric, bool has_loops) {
        bool skip_perf = false;
        (void)skip_perf;
    if (!skip_perf && (has_loops || fn_metric.is_hot_named)) {
        for (const llvm::Argument &Arg : F.args()) {
            if (!Arg.hasByValAttr()) {
                continue;
            }
            const llvm::TypeSize byval_sz = ctx.DL.getTypeAllocSize(Arg.getParamByValType());
            if (byval_sz.isScalable() || byval_sz.getFixedValue() <= ctx.thresholds.max_byval_bytes) {
                continue;
            }
            PerfFinding pf;
            pf.category = PerfCategory::L1L3Locality;
            pf.severity = PerfSeverity::Low;
            pf.rule_id = "perf/large-byval-param";
            pf.title = "Large by-value parameter in hot/looping function";
            pf.function_or_type = caller_name;
            pf.file = fn_metric.file;
            pf.line = fn_metric.line;
            pf.impact_score = byval_sz.getFixedValue() > 256 ? 40u : 25u;
            pf.detail = "Parameter #" + std::to_string(Arg.getArgNo()) + " is passed by value (" +
                        std::to_string(byval_sz.getFixedValue()) + " bytes copied per call)";
            pf.recommendation = "Pass by const reference or std::span/pointer to avoid copying per call.";
            emitPerfFinding(ctx.perf_findings, std::move(pf), ctx.rules, &ctx.fail_build_count);
        }
    }
    // --- abi/arg-register-spill: multi-ABI parameter register overflow check ---
    if (!skip_perf && ctx.rules.isRuleEnabled("abi/arg-register-spill") &&
        (fn_metric.is_hot_named || has_loops || ctx.thresholds.check_cold_abi) &&
        !F.hasFnAttribute(llvm::Attribute::AlwaysInline) && !F.isVarArg() && !F.arg_empty()) {
        const bool is_cxx_method = isCxxMethodName(caller_name);
        std::string spill_details;
        uint32_t max_overflow = 0;
        bool emitted_specific_abi_spill = false;

        for (const AbiProfile &prof : ctx.target_abis) {
            uint32_t int_count = 0;
            uint32_t fp_count = 0;
            bool saw_this = false;

            for (const llvm::Argument &Arg : F.args()) {
                if (Arg.hasStructRetAttr()) {
                    if (prof.counts_sret) {
                        ++int_count;
                    }
                    continue;
                }
                if (Arg.hasByValAttr()) {
                    ++int_count;
                    continue;
                }
                llvm::Type *Ty = Arg.getType();
                if (Ty->isFloatingPointTy() || Ty->isVectorTy()) {
                    ++fp_count;
                } else if (Ty->isPointerTy()) {
                    if (!saw_this && is_cxx_method) {
                        saw_this = true;
                        if (prof.counts_this) {
                            ++int_count;
                        }
                    } else {
                        ++int_count;
                    }
                } else if (Ty->isIntegerTy()) {
                    ++int_count;
                } else if (Ty->isStructTy() || Ty->isArrayTy()) {
                    const llvm::TypeSize sz = ctx.DL.getTypeAllocSize(Ty);
                    if (!sz.isScalable() && sz.getFixedValue() <= 16) {
                        int_count += static_cast<uint32_t>(
                            std::max<uint64_t>(1u, (sz.getFixedValue() + 7u) / 8u));
                    } else {
                        ++int_count;
                    }
                } else {
                    ++int_count;
                }
            }

            std::string abi_msg;
            if (prof.shared_slots) {
                const uint32_t total = int_count + fp_count;
                if (total > prof.int_regs) {
                    const uint32_t ov = total - prof.int_regs;
                    max_overflow = std::max(max_overflow, ov);
                    abi_msg = prof.name + ": " + std::to_string(total) + " slots (limit " +
                              std::to_string(prof.int_regs) + ", +" + std::to_string(ov) + " stack)";
                }
            } else {
                if (int_count > prof.int_regs) {
                    const uint32_t ov = int_count - prof.int_regs;
                    max_overflow = std::max(max_overflow, ov);
                    abi_msg = prof.name + ": " + std::to_string(int_count) + " int regs (limit " +
                              std::to_string(prof.int_regs) + ", +" + std::to_string(ov) + " stack)";
                }
                if (fp_count > prof.fp_regs) {
                    const uint32_t ov = fp_count - prof.fp_regs;
                    max_overflow = std::max(max_overflow, ov);
                    if (!abi_msg.empty()) {
                        abi_msg += ", ";
                    } else {
                        abi_msg = prof.name + ": ";
                    }
                    abi_msg += std::to_string(fp_count) + " fp regs (limit " +
                               std::to_string(prof.fp_regs) + ", +" + std::to_string(ov) + " stack)";
                }
            }
            if (!abi_msg.empty()) {
                if (!spill_details.empty()) {
                    spill_details += "; ";
                }
                spill_details += abi_msg;
            }
            // Per-ABI targeted ctx.rules (domain: "cpu", target: prof.name)
            if (prof.name == "sysv-amd64") {
                if (int_count > prof.int_regs) {
                    const size_t before = ctx.perf_findings.size();
                    emitSinglePerfFinding(
                        ctx.perf_findings, ctx.rules, &ctx.fail_build_count, TargetDomain::Cpu, "sysv-amd64",
                        PerfCategory::L1L3Locality, PerfSeverity::Medium, "abi/sysv-int-arg-spill",
                        "SysV AMD64 integer argument register spill", caller_name, fn_metric.file,
                        fn_metric.line, 0, 40u,
                        std::to_string(int_count) + " int/ptr args (limit " +
                            std::to_string(prof.int_regs) + ", +" +
                            std::to_string(int_count - prof.int_regs) + " stack)",
                        "Group parameters into a struct passed by const ref/pointer to stay within 6 GPRs.");
                    if (ctx.perf_findings.size() > before) {
                        emitted_specific_abi_spill = true;
                    }
                }
                if (fp_count > prof.fp_regs) {
                    const size_t before = ctx.perf_findings.size();
                    emitSinglePerfFinding(
                        ctx.perf_findings, ctx.rules, &ctx.fail_build_count, TargetDomain::Cpu, "sysv-amd64",
                        PerfCategory::L1L3Locality, PerfSeverity::Medium, "abi/sysv-xmm-arg-spill",
                        "SysV AMD64 XMM/FP argument register spill", caller_name, fn_metric.file,
                        fn_metric.line, 0, 40u,
                        std::to_string(fp_count) + " FP/vector args (limit " +
                            std::to_string(prof.fp_regs) + ", +" +
                            std::to_string(fp_count - prof.fp_regs) + " stack)",
                        "Pack scalar float parameters into a compact struct passed by const ref.");
                    if (ctx.perf_findings.size() > before) {
                        emitted_specific_abi_spill = true;
                    }
                }
            } else if (prof.name == "win64") {
                const uint32_t total = int_count + fp_count;
                if (total > prof.int_regs) {
                    const size_t before = ctx.perf_findings.size();
                    emitSinglePerfFinding(
                        ctx.perf_findings, ctx.rules, &ctx.fail_build_count, TargetDomain::Cpu, "win64",
                        PerfCategory::L1L3Locality, PerfSeverity::Medium, "abi/win64-shared-slot-spill",
                        "Win64 shared 4-slot argument register spill", caller_name, fn_metric.file,
                        fn_metric.line, 0, 45u,
                        std::to_string(total) + " shared slots (limit " +
                            std::to_string(prof.int_regs) + ", +" +
                            std::to_string(total - prof.int_regs) + " stack)",
                        "Win64 shares 4 slots between int and FP args; group parameters into a struct by const ref.");
                    if (ctx.perf_findings.size() > before) {
                        emitted_specific_abi_spill = true;
                    }
                }
                const bool is_internal_or_inline =
                    F.hasLocalLinkage() || F.hasFnAttribute(llvm::Attribute::InlineHint);
                llvm::Type *RetTy = F.getReturnType();
                const bool large_vec_or_fp_ret =
                    (RetTy->isVectorTy() && !ctx.DL.getTypeAllocSize(RetTy).isScalable() &&
                     ctx.DL.getTypeAllocSize(RetTy).getFixedValue() > 8);
                if (is_internal_or_inline && (fp_count >= 2 || large_vec_or_fp_ret) &&
                    caller_name.find("virtual") == std::string::npos) {
                    emitSinglePerfFinding(
                        ctx.perf_findings, ctx.rules, &ctx.fail_build_count, TargetDomain::Cpu, "win64",
                        PerfCategory::L1L3Locality, PerfSeverity::Low, "abi/win64-vectorcall-opportunity",
                        "Win64 __vectorcall candidate for FP/SIMD helper", caller_name, fn_metric.file,
                        fn_metric.line, 0, 25u,
                        "Internal/inline function passes " + std::to_string(fp_count) +
                            " FP/vector args under standard Win64 ABI",
                        "Mark hot internal math helpers __vectorcall on Win64 to pass up to 6 XMM/HVA args in registers.");
                }
            } else if (prof.name == "aapcs64") {
                if (int_count > prof.int_regs) {
                    const size_t before = ctx.perf_findings.size();
                    emitSinglePerfFinding(
                        ctx.perf_findings, ctx.rules, &ctx.fail_build_count, TargetDomain::Cpu, "aapcs64",
                        PerfCategory::L1L3Locality, PerfSeverity::Medium, "abi/aapcs64-int-arg-spill",
                        "AAPCS64 integer argument register spill", caller_name, fn_metric.file,
                        fn_metric.line, 0, 40u,
                        std::to_string(int_count) + " int/ptr args (limit " +
                            std::to_string(prof.int_regs) + ", +" +
                            std::to_string(int_count - prof.int_regs) + " stack)",
                        "Group parameters into a struct passed by const ref/pointer to stay within x0-x7.");
                    if (ctx.perf_findings.size() > before) {
                        emitted_specific_abi_spill = true;
                    }
                }
                if (fp_count > prof.fp_regs) {
                    const size_t before = ctx.perf_findings.size();
                    emitSinglePerfFinding(
                        ctx.perf_findings, ctx.rules, &ctx.fail_build_count, TargetDomain::Cpu, "aapcs64",
                        PerfCategory::L1L3Locality, PerfSeverity::Medium, "abi/aapcs64-fp-arg-spill",
                        "AAPCS64 FP/SIMD argument register spill", caller_name, fn_metric.file,
                        fn_metric.line, 0, 40u,
                        std::to_string(fp_count) + " FP/vector args (limit " +
                            std::to_string(prof.fp_regs) + ", +" +
                            std::to_string(fp_count - prof.fp_regs) + " stack)",
                        "Pack scalar FP parameters into a struct passed by const ref to stay within v0-v7.");
                    if (ctx.perf_findings.size() > before) {
                        emitted_specific_abi_spill = true;
                    }
                }
            }
        }

        if (!spill_details.empty() && !emitted_specific_abi_spill) {
            PerfFinding pf;
            pf.category = PerfCategory::L1L3Locality;
            pf.severity = (max_overflow >= ctx.thresholds.abi_overflow_high_args)
                              ? PerfSeverity::High
                              : PerfSeverity::Medium;
            pf.rule_id = "abi/arg-register-spill";
            pf.title = "Function arguments spill to stack registers";
            pf.function_or_type = caller_name;
            pf.file = fn_metric.file;
            pf.line = fn_metric.line;
            pf.impact_score = std::min<uint32_t>(80u, 30u + max_overflow * 10u);
            pf.detail = std::move(spill_details);
            pf.recommendation =
                "Group related parameters into a compact struct passed by const reference/pointer or reduce argument count to stay in ABI registers.";
            emitPerfFinding(ctx.perf_findings, std::move(pf), ctx.rules, &ctx.fail_build_count, TargetDomain::Cpu, "*");
        }
    }
    }

    void checkCallSretInLoop(IrPassContext &ctx, const llvm::Function &F, const std::string &caller_name,
                             const llvm::CallBase *CB, unsigned loop_depth) {
        const bool skip_perf = false;

        if (!skip_perf && !CB->isInlineAsm()) {
            if (loop_depth > 0) {
                for (unsigned ai = 0; ai < CB->arg_size(); ++ai) {
                    if (!CB->paramHasAttr(ai, llvm::Attribute::StructRet)) {
                        continue;
                    }
                    llvm::Type *sret_ty = CB->getParamStructRetType(ai);
                    if (sret_ty == nullptr) {
                        continue;
                    }
                    const llvm::TypeSize sret_sz = ctx.DL.getTypeAllocSize(sret_ty);
                    if (sret_sz.isScalable()) {
                        continue;
                    }
                    const uint64_t sret_bytes = sret_sz.getFixedValue();
                    if (sret_bytes > 16) {
                        std::string s_file;
                        uint32_t s_line = 0, s_col = 0;
                        populatePerfLocation(CB, F, ctx.config, s_file, s_line, s_col);
                        emitSinglePerfFinding(
                            ctx.perf_findings, ctx.rules, &ctx.fail_build_count, TargetDomain::Cpu, "sysv-amd64",
                            PerfCategory::L1L3Locality, PerfSeverity::Medium, "abi/sysv-sret-over-16b",
                            "SysV AMD64 hidden sret > 16 B in loop", caller_name, s_file, s_line, s_col,
                            40u, std::to_string(sret_bytes) + "-byte sret inside loop depth " +
                                     std::to_string(loop_depth),
                            "Hoist output buffer outside the loop and pass by reference.");
                        emitSinglePerfFinding(
                            ctx.perf_findings, ctx.rules, &ctx.fail_build_count, TargetDomain::Cpu, "aapcs64",
                            PerfCategory::L1L3Locality, PerfSeverity::Medium, "abi/aapcs64-sret-over-16b",
                            "AAPCS64 hidden sret > 16 B in loop", caller_name, s_file, s_line, s_col, 40u,
                            std::to_string(sret_bytes) + "-byte sret inside loop depth " +
                                std::to_string(loop_depth),
                            "Hoist output buffer outside the loop and pass by reference.");
                    }
                    if (sret_bytes > 8) {
                        std::string s_file;
                        uint32_t s_line = 0, s_col = 0;
                        populatePerfLocation(CB, F, ctx.config, s_file, s_line, s_col);
                        emitSinglePerfFinding(
                            ctx.perf_findings, ctx.rules, &ctx.fail_build_count, TargetDomain::Cpu, "win64",
                            PerfCategory::L1L3Locality, PerfSeverity::Medium, "abi/win64-sret-over-8b",
                            "Win64 hidden sret > 8 B in loop", caller_name, s_file, s_line, s_col, 45u,
                            std::to_string(sret_bytes) + "-byte sret inside loop depth " +
                                std::to_string(loop_depth),
                            "Win64 returns aggregates > 8 B via hidden sret pointer; hoist output buffer outside the loop.");
                    }
                    if (sret_bytes <= ctx.effective_sret_limit) {
                        continue;
                    }
                    PerfFinding pf;
                    pf.category = PerfCategory::L1L3Locality;
                    pf.severity = PerfSeverity::Medium;
                    pf.rule_id = "abi/large-sret-in-loop";
                    pf.title = "Large hidden sret return value in loop";
                    pf.function_or_type = caller_name;
                    populatePerfLocation(CB, F, ctx.config, pf.file, pf.line, pf.column);
                    pf.impact_score = 45u;
                    pf.detail = "Call inside loop depth " + std::to_string(loop_depth) +
                                " returns " + std::to_string(sret_bytes) +
                                "-byte struct via hidden sret pointer (limit " +
                                std::to_string(ctx.effective_sret_limit) + " bytes)";
                    pf.recommendation =
                        "Pass a pre-allocated output reference/buffer hoisted outside the loop instead of returning large structs by value.";
                    emitPerfFinding(ctx.perf_findings, std::move(pf), ctx.rules, &ctx.fail_build_count,
                                    TargetDomain::Cpu, "*");
                }
            }
        }
    }

    void checkFunctionPostAbiAndPlatform(IrPassContext &ctx, const llvm::Function &F,
                                         const std::string &caller_name, const FunctionPerfMetric &fn_metric,
                                         bool has_loops, const FunctionScanState &st) {
    const uint64_t stack_limit = (fn_metric.is_hot_named || has_loops)
                                     ? ctx.thresholds.max_hot_stack_alloca_bytes
                                     : ctx.thresholds.max_stack_alloca_bytes;
    if (st.total_static_alloca_bytes > stack_limit) {
        PerfFinding pf;
        pf.category = PerfCategory::L1L3Locality;
        pf.severity = (st.total_static_alloca_bytes > ctx.thresholds.max_stack_alloca_bytes)
                          ? PerfSeverity::High
                          : PerfSeverity::Medium;
        pf.rule_id = "abi/callee-stack-frame-large";
        pf.title = "Cumulative callee stack frame exceeds budget";
        pf.function_or_type = caller_name;
        pf.file = fn_metric.file;
        pf.line = fn_metric.line;
        pf.impact_score = (st.total_static_alloca_bytes > ctx.thresholds.max_stack_alloca_bytes) ? 65u : 40u;
        pf.detail = "Cumulative static allocas total " + std::to_string(st.total_static_alloca_bytes) +
                    " bytes (limit " + std::to_string(stack_limit) + " bytes" +
                    ((fn_metric.is_hot_named || has_loops) ? ", hot/looping" : "") + ")";
        pf.recommendation =
            "Move large local buffers to heap/arena or reusable scratch storage to reduce stack pressure and L1d thrashing.";
        const size_t before_stack_frame = ctx.perf_findings.size();
        emitPerfFinding(ctx.perf_findings, std::move(pf), ctx.rules, &ctx.fail_build_count,
                        TargetDomain::Cpu, "*");
        if (ctx.perf_findings.size() == before_stack_frame) {
            emitSinglePerfFinding(
                ctx.perf_findings, ctx.rules, &ctx.fail_build_count, TargetDomain::Cpu, "*",
                PerfCategory::L1L3Locality,
                (st.total_static_alloca_bytes > ctx.thresholds.max_stack_alloca_bytes) ? PerfSeverity::High
                                                                                : PerfSeverity::Medium,
                "cpp/stack-frame-bloat", "Cumulative stack frame exceeds budget", caller_name,
                fn_metric.file, fn_metric.line, 0,
                (st.total_static_alloca_bytes > ctx.thresholds.max_stack_alloca_bytes) ? 65u : 40u,
                "Cumulative static allocas total " + std::to_string(st.total_static_alloca_bytes) +
                    " bytes (limit " + std::to_string(stack_limit) + " bytes)",
                "Move large local buffers to heap/arena or reusable scratch storage.");
        }
    }

    if (!st.fn_has_non_asm_call && st.first_redzone_asm != nullptr) {
        std::string r_file;
        uint32_t r_line = 0, r_col = 0;
        populatePerfLocation(st.first_redzone_asm, F, ctx.config, r_file, r_line, r_col);
        emitSinglePerfFinding(
            ctx.perf_findings, ctx.rules, &ctx.fail_build_count, TargetDomain::Cpu, "sysv-amd64",
            PerfCategory::L1L3Locality, PerfSeverity::High, "abi/sysv-redzone-clobber-asm",
            "Leaf inline asm modifies RSP (SysV red-zone clobber risk)", caller_name, r_file, r_line,
            r_col, 70u,
            "Inline assembly modifies/clobbers rsp in a leaf function that may use the 128-byte SysV red zone",
            "Compile with -mno-red-zone or save/restore stack safely outside the red zone.");
    }

    if ((fn_metric.is_hot_named || has_loops) &&
        !F.hasFnAttribute(llvm::Attribute::AlwaysInline) && st.fn_live_fp_values > 6 &&
        st.fn_has_non_asm_call) {
        emitSinglePerfFinding(
            ctx.perf_findings, ctx.rules, &ctx.fail_build_count, TargetDomain::Cpu, "win64",
            PerfCategory::L1L3Locality, PerfSeverity::Low, "abi/win64-xmm-callee-save-spill",
            "High live FP/vector count across calls (Win64 XMM6-15 spill)", caller_name,
            fn_metric.file, fn_metric.line, 0, 30u,
            std::to_string(st.fn_live_fp_values) +
                " FP/vector values live across calls/loops (Win64 XMM6-15 are callee-saved)",
            "Reduce live FP temporaries across calls, inline callees, or pass compact SIMD structs.");
    }

    if (st.fn_has_wide_vec && st.fn_has_legacy_sse_or_ext_call && !st.fn_has_vzeroupper) {
        std::string a_file;
        uint32_t a_line = 0, a_col = 0;
        populatePerfLocation(st.first_avx_inst, F, ctx.config, a_file, a_line, a_col);
        emitSinglePerfFinding(
            ctx.perf_findings, ctx.rules, &ctx.fail_build_count, TargetDomain::Cpu, "x86-microarch",
            PerfCategory::L1L3Locality, PerfSeverity::Medium, "x86/avx-sse-transition",
            "Wide AVX/AVX-512 ops mixed with external/indirect call without vzeroupper", caller_name,
            a_file, a_line, a_col, 45u,
            "Function uses 256/512-bit vectors and calls external/indirect code without emitting vzeroupper",
            "Emit _mm256_zeroupper() or compile consistently with -mavx to avoid AVX->SSE transition penalties.");
    }

    if (st.fn_has_vk_map && !st.fn_has_vk_flush_or_inval) {
        std::string m_file;
        uint32_t m_line = 0, m_col = 0;
        populatePerfLocation(st.first_vk_map, F, ctx.config, m_file, m_line, m_col);
        emitSinglePerfFinding(
            ctx.perf_findings, ctx.rules, &ctx.fail_build_count, TargetDomain::CpuGpu,
            "uma-igpu,snapdragon-adreno,dimensity-mali", PerfCategory::L1L3Locality,
            PerfSeverity::Medium, "uma/missing-noncoherent-flush",
            "vkMapMemory without matching flush/invalidate in function", caller_name, m_file, m_line,
            m_col, 50u,
            "Mapped Vulkan memory is not explicitly flushed or invalidated in the same function",
            "Use HOST_COHERENT memory or call vkFlushMappedMemoryRanges/vkInvalidateMappedMemoryRanges.");
    }

    if (st.fn_has_thread_spawn && (fn_metric.is_hot_named || has_loops) && !st.fn_has_affinity_hint) {
        std::string t_file;
        uint32_t t_line = 0, t_col = 0;
        populatePerfLocation(st.first_thread_spawn, F, ctx.config, t_file, t_line, t_col);
        emitSinglePerfFinding(
            ctx.perf_findings, ctx.rules, &ctx.fail_build_count, TargetDomain::CpuGpu, "snapdragon-adreno",
            PerfCategory::L1L3Locality, PerfSeverity::Low, "qualcomm/prime-core-migration-hint",
            "Hot render thread lacks CPU affinity / APerformanceHint", caller_name, t_file, t_line,
            t_col, 30u,
            "Thread creation in hot/looping function has no sched_setaffinity or APerformanceHint call",
            "Pin frame threads or report work duration via APerformanceHintSession on Snapdragon SoCs.");
    }

    if ((st.eh_invoke_count > 0 || st.eh_landingpad_count > 0) &&
        (fn_metric.is_hot_named || has_loops)) {
        PerfFinding pf;
        pf.category = PerfCategory::L1L3Locality;
        pf.severity = PerfSeverity::Low;
        pf.rule_id = "perf/eh-landingpad-in-hot";
        pf.title = "Exception-handling invoke/landingpad in hot function";
        pf.function_or_type = caller_name;
        populatePerfLocation(st.first_eh_inst, F, ctx.config, pf.file, pf.line, pf.column);
        pf.impact_score = 30u;
        pf.detail = "Hot/looping function contains " + std::to_string(st.eh_invoke_count) +
                    " invoke(s) and " + std::to_string(st.eh_landingpad_count) +
                    " landingpad(s), constraining optimization and inflating I-cache/unwind tables";
        pf.recommendation =
            "Use noexcept or error-return paths (std::expected/status codes) on hot/looping functions.";
        emitPerfFinding(ctx.perf_findings, std::move(pf), ctx.rules, &ctx.fail_build_count);
    }
    }

} // namespace traceql::ir_internal
