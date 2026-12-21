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

    void checkInnermostLoopMicroarch(IrPassContext &ctx, const llvm::Function &F, const std::string &caller_name,
                                     const FunctionPerfMetric &fn_metric, llvm::Loop *L,
                                     const llvm::Instruction *loc_inst, bool has_ftz, bool emitted_denormal,
                                     FunctionScanState &st) {
    {
        uint32_t non_inlined_loop_calls = 0;
        uint32_t blur_pass_calls = 0;
        const llvm::Instruction *first_blur_call = nullptr;
        bool has_atomic_spin_load = false;
        bool has_pause_or_sleep = false;
        bool has_fp32_arith = false;
        bool has_i8_ext = false;
        bool has_int_mul = false;
        bool has_int_add = false;
        bool emitted_4k = false;
        bool emitted_split_cl = false;
        bool emitted_ldp_unaligned = false;
        bool emitted_neon_s2v = false;
        bool emitted_ldp_fwd = false;
        bool emitted_partial_reg = false;
        bool emitted_mfence = false;
        bool emitted_rep_movsb = false;
        bool emitted_lse = false;
        bool emitted_vcall = false;
        const llvm::Instruction *first_spin_load = nullptr;
        const llvm::Instruction *first_fp32_inst = nullptr;

        struct MemAccessInfo {
            const llvm::Value *base;
            int64_t offset;
            uint64_t size;
            bool is_store;
            const llvm::Instruction *inst;
        };
        llvm::SmallVector<MemAccessInfo, 16> loop_mem_accesses;
        const bool is_aarch64 = llvm::Triple(ctx.M.getTargetTriple()).isAArch64();

        for (const llvm::BasicBlock *LBB : L->blocks()) {
            for (const llvm::Instruction &WI : *LBB) {
                if (WI.getType()->isVectorTy() &&
                    !ctx.DL.getTypeAllocSize(WI.getType()).isScalable() &&
                    ctx.DL.getTypeAllocSize(WI.getType()).getFixedValue() >= 32) {
                    st.fn_has_wide_vec = true;
                    if (st.first_avx_inst == nullptr) {
                        st.first_avx_inst = &WI;
                    }
                }
                if (WI.getType()->isFPOrFPVectorTy() && !WI.getType()->isVectorTy() &&
                    llvm::isa<llvm::BinaryOperator>(&WI)) {
                    ++st.fn_live_fp_values;
                }
                if (const auto *BO = llvm::dyn_cast<llvm::BinaryOperator>(&WI)) {
                    const auto opc = BO->getOpcode();
                    if (opc == llvm::Instruction::FAdd || opc == llvm::Instruction::FMul) {
                        if (BO->getType()->getScalarType()->isFloatTy()) {
                            has_fp32_arith = true;
                            if (first_fp32_inst == nullptr) {
                                first_fp32_inst = &WI;
                            }
                        }
                    } else if (opc == llvm::Instruction::Mul) {
                        has_int_mul = true;
                    } else if (opc == llvm::Instruction::Add) {
                        has_int_add = true;
                    }
                } else if (const auto *Cast = llvm::dyn_cast<llvm::CastInst>(&WI)) {
                    if ((Cast->getOpcode() == llvm::Instruction::SExt ||
                         Cast->getOpcode() == llvm::Instruction::ZExt) &&
                        Cast->getSrcTy()->getScalarSizeInBits() == 8 &&
                        Cast->getDestTy()->getScalarSizeInBits() == 32) {
                        has_i8_ext = true;
                    } else if (!emitted_partial_reg &&
                               Cast->getOpcode() == llvm::Instruction::SExt &&
                               (Cast->getSrcTy()->isIntegerTy(8) ||
                                Cast->getSrcTy()->isIntegerTy(16)) &&
                               (Cast->getDestTy()->isIntegerTy(32) ||
                                Cast->getDestTy()->isIntegerTy(64))) {
                        if (llvm::isa<llvm::LoadInst>(Cast->getOperand(0)) ||
                            llvm::isa<llvm::BinaryOperator>(Cast->getOperand(0))) {
                            std::string w_file;
                            uint32_t w_line = 0, w_col = 0;
                            populatePerfLocation(&WI, F, ctx.config, w_file, w_line, w_col);
                            emitSinglePerfFinding(
                                ctx.perf_findings, ctx.rules, &ctx.fail_build_count, TargetDomain::Cpu,
                                "x86-microarch", PerfCategory::L1L3Locality, PerfSeverity::Low,
                                "x86/partial-register-stall",
                                "Narrow i8/i16 result widened inside loop", caller_name, w_file,
                                w_line, w_col, 25u,
                                "Narrow integer load/arith widened via sext inside innermost loop may cause partial-register stalls",
                                "Widen operands to 32-bit or use zero-extension (movzx/zext).");
                            emitted_partial_reg = true;
                        }
                    }
                } else if (!emitted_neon_s2v &&
                           (llvm::isa<llvm::InsertElementInst>(&WI) ||
                            llvm::isa<llvm::ExtractElementInst>(&WI))) {
                    const llvm::Value *scalar = nullptr;
                    if (const auto *IE = llvm::dyn_cast<llvm::InsertElementInst>(&WI)) {
                        scalar = IE->getOperand(1);
                    } else {
                        scalar = &WI;
                    }
                    if (scalar != nullptr && scalar->getType()->isIntegerTy() &&
                        !llvm::isa<llvm::Constant>(scalar) && !llvm::isa<llvm::LoadInst>(scalar)) {
                        std::string w_file;
                        uint32_t w_line = 0, w_col = 0;
                        populatePerfLocation(&WI, F, ctx.config, w_file, w_line, w_col);
                        emitSinglePerfFinding(
                            ctx.perf_findings, ctx.rules, &ctx.fail_build_count, TargetDomain::Cpu,
                            "arm64-microarch", PerfCategory::L1L3Locality, PerfSeverity::Low,
                            "arm64/neon-scalar-to-vector-stall",
                            "GPR-to-NEON lane transfer inside innermost loop", caller_name, w_file,
                            w_line, w_col, 30u,
                            "Integer scalar moved between GPR and vector register inside innermost loop",
                            "Keep loop arithmetic entirely in NEON vectors or scalar GPRs to avoid cross-domain latency.");
                        emitted_neon_s2v = true;
                    }
                } else if (const auto *FI = llvm::dyn_cast<llvm::FenceInst>(&WI)) {
                    if (!emitted_mfence &&
                        FI->getOrdering() == llvm::AtomicOrdering::SequentiallyConsistent) {
                        std::string w_file;
                        uint32_t w_line = 0, w_col = 0;
                        populatePerfLocation(&WI, F, ctx.config, w_file, w_line, w_col);
                        emitSinglePerfFinding(
                            ctx.perf_findings, ctx.rules, &ctx.fail_build_count, TargetDomain::Cpu,
                            "x86-microarch", PerfCategory::L1L3Locality, PerfSeverity::Medium,
                            "x86/mfence-vs-lock-add",
                            "Full seq_cst fence inside innermost loop", caller_name, w_file,
                            w_line, w_col, 50u,
                            "fence seq_cst emits mfence/lock-barrier inside innermost loop",
                            "Hoist fence outside loop or relax ordering to acquire/release.");
                        emitted_mfence = true;
                    }
                } else if (!emitted_lse && is_aarch64 && !hasTargetFeature(F, "+lse") &&
                           (llvm::isa<llvm::AtomicRMWInst>(&WI) ||
                            llvm::isa<llvm::AtomicCmpXchgInst>(&WI))) {
                    std::string w_file;
                    uint32_t w_line = 0, w_col = 0;
                    populatePerfLocation(&WI, F, ctx.config, w_file, w_line, w_col);
                    emitSinglePerfFinding(
                        ctx.perf_findings, ctx.rules, &ctx.fail_build_count, TargetDomain::Cpu,
                        "arm64-microarch", PerfCategory::L1L3Locality, PerfSeverity::Medium,
                        "arm64/missing-lse-atomics",
                        "ARM64 atomic loop compiled without +lse", caller_name, w_file, w_line,
                        w_col, 45u,
                        "Atomic RMW/CmpXchg on aarch64 lacks +lse (falls back to LL/SC loop)",
                        "Compile with -march=armv8.1-a or -moutline-atomics to emit LSE instructions.");
                    emitted_lse = true;
                } else if (const auto *MI = llvm::dyn_cast<llvm::MemIntrinsic>(&WI)) {
                    if (!emitted_rep_movsb && (llvm::isa<llvm::MemCpyInst>(MI) ||
                                               llvm::isa<llvm::MemMoveInst>(MI) ||
                                               llvm::isa<llvm::MemSetInst>(MI))) {
                        const auto *LenC = llvm::dyn_cast<llvm::ConstantInt>(MI->getLength());
                        const bool in_range =
                            (LenC == nullptr) ||
                            (LenC->getZExtValue() >= 17 && LenC->getZExtValue() <= 255);
                        if (in_range) {
                            std::string w_file;
                            uint32_t w_line = 0, w_col = 0;
                            populatePerfLocation(&WI, F, ctx.config, w_file, w_line, w_col);
                            emitSinglePerfFinding(
                                ctx.perf_findings, ctx.rules, &ctx.fail_build_count, TargetDomain::Cpu,
                                "x86-microarch", PerfCategory::L1L3Locality, PerfSeverity::Low,
                                "x86/rep-movsb-threshold",
                                "Medium/dynamic memcpy in loop hits rep movsb threshold",
                                caller_name, w_file, w_line, w_col, 30u,
                                LenC == nullptr
                                    ? "Dynamic-size mem intrinsic inside innermost loop"
                                    : ("Mem intrinsic of " +
                                       std::to_string(LenC->getZExtValue()) +
                                       " bytes (17..255 B) inside innermost loop"),
                                "Use fixed power-of-two/vectorized copies or hoist outside the loop.");
                            emitted_rep_movsb = true;
                        }
                    }
                } else if (const auto *CBW = llvm::dyn_cast<llvm::CallBase>(&WI)) {
                    if (CBW->isInlineAsm()) {
                        if (const auto *IA = llvm::dyn_cast<llvm::InlineAsm>(CBW->getCalledOperand())) {
                            const llvm::StringRef asm_s = IA->getAsmString();
                            if (!emitted_mfence && asm_s.contains("mfence")) {
                                std::string w_file;
                                uint32_t w_line = 0, w_col = 0;
                                populatePerfLocation(&WI, F, ctx.config, w_file, w_line, w_col);
                                emitSinglePerfFinding(
                                    ctx.perf_findings, ctx.rules, &ctx.fail_build_count, TargetDomain::Cpu,
                                    "x86-microarch", PerfCategory::L1L3Locality,
                                    PerfSeverity::Medium, "x86/mfence-vs-lock-add",
                                    "Inline asm mfence inside innermost loop", caller_name,
                                    w_file, w_line, w_col, 50u,
                                    "Inline assembly executes mfence inside innermost loop",
                                    "Prefer lock add [rsp], 0 or relaxed atomics outside the loop.");
                                emitted_mfence = true;
                            }
                            if (!emitted_partial_reg && asmTouchesPartialReg(asm_s)) {
                                std::string w_file;
                                uint32_t w_line = 0, w_col = 0;
                                populatePerfLocation(&WI, F, ctx.config, w_file, w_line, w_col);
                                emitSinglePerfFinding(
                                    ctx.perf_findings, ctx.rules, &ctx.fail_build_count, TargetDomain::Cpu,
                                    "x86-microarch", PerfCategory::L1L3Locality,
                                    PerfSeverity::Low, "x86/partial-register-stall",
                                    "Inline asm touches partial register in loop", caller_name,
                                    w_file, w_line, w_col, 25u,
                                    "Inline assembly references 8/16-bit partial register inside loop",
                                    "Use full 32/64-bit registers in hot loops to avoid partial-register stalls.");
                                emitted_partial_reg = true;
                            }
                            if (asm_s.contains("pause") || asm_s.contains("yield")) {
                                has_pause_or_sleep = true;
                            }
                            if (asm_s.contains("vzeroupper")) {
                                st.fn_has_vzeroupper = true;
                            }
                            if (asmModifiesRsp(asm_s, IA->getConstraintString()) &&
                                st.first_redzone_asm == nullptr) {
                                st.first_redzone_asm = &WI;
                            }
                        }
                    } else {
                        if (CBW->isIndirectCall()) {
                            ++non_inlined_loop_calls;
                            if (!emitted_vcall && isVtableIndirectLoad(CBW->getCalledOperand())) {
                                std::string w_file;
                                uint32_t w_line = 0, w_col = 0;
                                populatePerfLocation(&WI, F, ctx.config, w_file, w_line, w_col);
                                emitSinglePerfFinding(
                                    ctx.perf_findings, ctx.rules, &ctx.fail_build_count, TargetDomain::Cpu,
                                    "*", PerfCategory::BranchMispredict, PerfSeverity::High,
                                    "devirt/virtual-call-in-hot-loop",
                                    "Virtual/vtable indirect call inside innermost loop",
                                    caller_name, w_file, w_line, w_col, 65u,
                                    "Double-indirection vtable load feeds indirect call inside innermost loop",
                                    "Mark class/method final, devirtualize, or sort/batch calls by concrete type.");
                                emitted_vcall = true;
                            }
                        } else if (const llvm::Function *CF = CBW->getCalledFunction()) {
                            const llvm::StringRef craw = CF->getName();
                            const std::string cdem = demangleFunctionName(craw);
                            if (!CF->isIntrinsic()) {
                                ++non_inlined_loop_calls;
                            }
                            if (!emitted_mfence && craw == "llvm.x86.sse2.mfence") {
                                std::string w_file;
                                uint32_t w_line = 0, w_col = 0;
                                populatePerfLocation(&WI, F, ctx.config, w_file, w_line, w_col);
                                emitSinglePerfFinding(
                                    ctx.perf_findings, ctx.rules, &ctx.fail_build_count, TargetDomain::Cpu,
                                    "x86-microarch", PerfCategory::L1L3Locality,
                                    PerfSeverity::Medium, "x86/mfence-vs-lock-add",
                                    "llvm.x86.sse2.mfence inside innermost loop", caller_name,
                                    w_file, w_line, w_col, 50u,
                                    "Explicit mfence intrinsic inside innermost loop",
                                    "Prefer lock add [rsp], 0 or relaxed atomics.");
                                emitted_mfence = true;
                            }
                            if (isCallToPauseOrSleep(craw, cdem)) {
                                has_pause_or_sleep = true;
                            }
                            if (isLowerSubstring(cdem, "blur") ||
                                isLowerSubstring(cdem, "downsample") ||
                                isLowerSubstring(cdem, "upsample") ||
                                isLowerSubstring(cdem, "kawase")) {
                                ++blur_pass_calls;
                                if (first_blur_call == nullptr) {
                                    first_blur_call = &WI;
                                }
                            }
                        }
                    }
                }

                // Memory-access checks: 4K aliasing, split cache line, unaligned ldp/stp, store-load forwarding
                const llvm::Value *mem_ptr = nullptr;
                uint64_t mem_sz = 0;
                uint64_t mem_align = 0;
                bool is_store = false;
                if (const auto *LI_m = llvm::dyn_cast<llvm::LoadInst>(&WI)) {
                    if (LI_m->isAtomic()) {
                        has_atomic_spin_load = true;
                        if (first_spin_load == nullptr) {
                            first_spin_load = &WI;
                        }
                    }
                    const llvm::TypeSize ts = ctx.DL.getTypeStoreSize(LI_m->getType());
                    if (!ts.isScalable()) {
                        mem_ptr = LI_m->getPointerOperand();
                        mem_sz = ts.getFixedValue();
                        mem_align = LI_m->getAlign().value();
                    }
                } else if (const auto *SI_m = llvm::dyn_cast<llvm::StoreInst>(&WI)) {
                    const llvm::TypeSize ts =
                        ctx.DL.getTypeStoreSize(SI_m->getValueOperand()->getType());
                    if (!ts.isScalable()) {
                        mem_ptr = SI_m->getPointerOperand();
                        mem_sz = ts.getFixedValue();
                        mem_align = SI_m->getAlign().value();
                        is_store = true;
                    }
                }
                if (mem_ptr != nullptr && mem_sz > 0) {
                    const unsigned idx_bits =
                        ctx.DL.getIndexSizeInBits(mem_ptr->getType()->getPointerAddressSpace());
                    llvm::APInt off_ap(idx_bits, 0);
                    const llvm::Value *base =
                        mem_ptr->stripAndAccumulateConstantOffsets(ctx.DL, off_ap, true);
                    const int64_t off = off_ap.getSExtValue();
                    if (!emitted_split_cl && mem_sz >= 8 && mem_sz <= 64 &&
                        mem_align < std::min<uint64_t>(mem_sz, 8u) && off >= 0 &&
                        ((static_cast<uint64_t>(off) % 64u) + mem_sz > 64u)) {
                        std::string w_file;
                        uint32_t w_line = 0, w_col = 0;
                        populatePerfLocation(&WI, F, ctx.config, w_file, w_line, w_col);
                        emitSinglePerfFinding(
                            ctx.perf_findings, ctx.rules, &ctx.fail_build_count, TargetDomain::Cpu,
                            "x86-microarch", PerfCategory::CacheLineSplit, PerfSeverity::Medium,
                            "x86/split-cache-line-access",
                            "Unaligned access straddles 64 B cache line in loop", caller_name,
                            w_file, w_line, w_col, 45u,
                            std::to_string(mem_sz) + "-byte access at offset " +
                                std::to_string(off) + " with align " +
                                std::to_string(mem_align),
                            "Align buffer/fields to 64 B or natural element alignment to avoid split-line penalties.");
                        emitted_split_cl = true;
                    }
                    if (!emitted_ldp_unaligned && (mem_sz == 8 || mem_sz == 16) &&
                        mem_align < mem_sz) {
                        std::string w_file;
                        uint32_t w_line = 0, w_col = 0;
                        populatePerfLocation(&WI, F, ctx.config, w_file, w_line, w_col);
                        emitSinglePerfFinding(
                            ctx.perf_findings, ctx.rules, &ctx.fail_build_count, TargetDomain::Cpu,
                            "arm64-microarch", PerfCategory::CacheLineSplit, PerfSeverity::Low,
                            "arm64/ldp-stp-unaligned",
                            "Unaligned 8/16 B load/store in loop (ldp/stp risk)", caller_name,
                            w_file, w_line, w_col, 30u,
                            std::to_string(mem_sz) + "-byte access has alignment " +
                                std::to_string(mem_align),
                            "Align hot arrays/structs to " + std::to_string(mem_sz) +
                                " bytes for optimal ARM64 ldp/stp throughput.");
                        emitted_ldp_unaligned = true;
                    }
                    if (loop_mem_accesses.size() < 32) {
                        loop_mem_accesses.push_back({base, off, mem_sz, is_store, &WI});
                    }
                }
            }
        }

        for (size_t i = 0; i < loop_mem_accesses.size(); ++i) {
            for (size_t j = i + 1; j < loop_mem_accesses.size(); ++j) {
                const auto &a = loop_mem_accesses[i];
                const auto &b = loop_mem_accesses[j];
                if (a.base != b.base) {
                    continue;
                }
                if (!emitted_4k && a.is_store != b.is_store) {
                    const int64_t delta = a.offset > b.offset ? (a.offset - b.offset)
                                                              : (b.offset - a.offset);
                    if (delta >= 4096 && (delta % 4096) == 0) {
                        std::string w_file;
                        uint32_t w_line = 0, w_col = 0;
                        populatePerfLocation(b.inst, F, ctx.config, w_file, w_line, w_col);
                        emitSinglePerfFinding(
                            ctx.perf_findings, ctx.rules, &ctx.fail_build_count, TargetDomain::Cpu,
                            "x86-microarch", PerfCategory::L1L3Locality, PerfSeverity::Medium,
                            "x86/4k-aliasing-stride",
                            "4K memory aliasing between store and load in loop", caller_name,
                            w_file, w_line, w_col, 45u,
                            "Store/load offset delta is " + std::to_string(delta) +
                                " bytes (multiple of 4096)",
                            "Pad buffer stride by 64 B or avoid exact 4 KiB spacing between concurrently accessed arrays.");
                        emitted_4k = true;
                    }
                }
                if (!emitted_ldp_fwd && a.is_store && !b.is_store && a.size <= 4 &&
                    b.size >= 8 && a.offset == b.offset) {
                    std::string w_file;
                    uint32_t w_line = 0, w_col = 0;
                    populatePerfLocation(b.inst, F, ctx.config, w_file, w_line, w_col);
                    emitSinglePerfFinding(
                        ctx.perf_findings, ctx.rules, &ctx.fail_build_count, TargetDomain::Cpu,
                        "arm64-microarch", PerfCategory::L1L3Locality, PerfSeverity::Medium,
                        "arm64/ldp-store-load-forwarding",
                        "Narrow store followed by wider load (store-to-load stall)", caller_name,
                        w_file, w_line, w_col, 45u,
                        std::to_string(a.size) + "-byte store forwarded to " +
                            std::to_string(b.size) + "-byte load at same address",
                        "Match store and load widths or combine updates in a register before storing.");
                    emitted_ldp_fwd = true;
                }
            }
        }

        if (non_inlined_loop_calls >= 2) {
            std::string w_file;
            uint32_t w_line = 0, w_col = 0;
            populatePerfLocation(loc_inst, F, ctx.config, w_file, w_line, w_col);
            emitSinglePerfFinding(
                ctx.perf_findings, ctx.rules, &ctx.fail_build_count, TargetDomain::Cpu, "win64",
                PerfCategory::L1L3Locality, PerfSeverity::Low,
                "abi/win64-shadow-space-call-churn",
                "Multiple non-inlined calls in tight loop (Win64 shadow space)", caller_name,
                w_file, w_line, w_col, 25u,
                std::to_string(non_inlined_loop_calls) +
                    " non-inlined calls inside innermost loop",
                "Inline tiny helpers or batch work to reduce Win64 32-byte shadow-space call overhead.");
        }
        if (blur_pass_calls > 4) {
            std::string w_file;
            uint32_t w_line = 0, w_col = 0;
            populatePerfLocation(first_blur_call, F, ctx.config, w_file, w_line, w_col);
            emitSinglePerfFinding(
                ctx.perf_findings, ctx.rules, &ctx.fail_build_count, TargetDomain::Gpu,
                "adreno,mali,immortalis,apple-tbdr", PerfCategory::L1L3Locality,
                PerfSeverity::Medium, "gpu/tile-unfriendly-blur-pass",
                "High blur/downsample pass count in loop (TBDR bandwidth)", caller_name, w_file,
                w_line, w_col, 50u,
                std::to_string(blur_pass_calls) +
                    " blur/downsample/upsample calls inside loop",
                "Use Dual Kawase (2 passes) or reduce pyramid depth to minimize TBDR tile flushes.");
        }
        if (has_atomic_spin_load && !has_pause_or_sleep) {
            std::string w_file;
            uint32_t w_line = 0, w_col = 0;
            populatePerfLocation(first_spin_load, F, ctx.config, w_file, w_line, w_col);
            emitSinglePerfFinding(
                ctx.perf_findings, ctx.rules, &ctx.fail_build_count, TargetDomain::Cpu, "*",
                PerfCategory::L1L3Locality, PerfSeverity::Medium, "concurrency/spin-without-pause",
                "Spin-wait atomic load loop without pause/yield/wait", caller_name, w_file,
                w_line, w_col, 50u,
                "Innermost loop polls atomic load without pause/yield/sleep/futex backoff",
                "Insert _mm_pause() (x86) / __yield() (ARM64) or use atomic::wait() to avoid pipeline/power waste.");
            if (fn_metric.is_hot_named) {
                emitSinglePerfFinding(
                    ctx.perf_findings, ctx.rules, &ctx.fail_build_count, TargetDomain::CpuGpu,
                    "dimensity-mali", PerfCategory::L1L3Locality, PerfSeverity::Medium,
                    "mediatek/big-little-thermal-burst",
                    "Hot busy-spin loop risks big.LITTLE thermal throttling", caller_name,
                    w_file, w_line, w_col, 50u,
                    "Hot-named function spins on atomic load without sleep/wait backoff",
                    "Use event-driven waiting (futex/atomic::wait) to avoid sustained prime-core thermal burst.");
            }
        }
        if (has_i8_ext && has_int_mul && has_int_add && !hasTargetFeature(F, "+dotprod")) {
            std::string w_file;
            uint32_t w_line = 0, w_col = 0;
            populatePerfLocation(loc_inst, F, ctx.config, w_file, w_line, w_col);
            emitSinglePerfFinding(
                ctx.perf_findings, ctx.rules, &ctx.fail_build_count, TargetDomain::Cpu, "arm64-sve",
                PerfCategory::L1L3Locality, PerfSeverity::Low, "arm64/dot-product-opportunity",
                "i8->i32 multiply-add loop without +dotprod", caller_name, w_file, w_line, w_col,
                25u, "Loop extends i8 to i32 with mul+add without +dotprod target feature",
                "Enable -march=armv8.2-a+dotprod to lower to SDOT/UDOT instructions.");
        }
        if (has_fp32_arith && !hasTargetFeature(F, "+fp16") && !hasTargetFeature(F, "+bf16") &&
            !hasTargetFeature(F, "+sve2")) {
            std::string w_file;
            uint32_t w_line = 0, w_col = 0;
            populatePerfLocation(first_fp32_inst, F, ctx.config, w_file, w_line, w_col);
            emitSinglePerfFinding(
                ctx.perf_findings, ctx.rules, &ctx.fail_build_count, TargetDomain::Cpu, "arm64-sve",
                PerfCategory::L1L3Locality, PerfSeverity::Low,
                "arm64/sve2-bf16-fp16-opportunity",
                "Hot FP32 loop lacks +fp16/+bf16/+sve2 features", caller_name, w_file, w_line,
                w_col, 20u,
                "Scalar FP32 arithmetic loop compiled without +fp16/+bf16/+sve2",
                "Evaluate FP16/BF16 or SVE2 vectorization when precision allows.");
        }
        if (!has_ftz && !st.fn_has_mxcsr && emitted_denormal) {
            std::string w_file;
            uint32_t w_line = 0, w_col = 0;
            populatePerfLocation(loc_inst, F, ctx.config, w_file, w_line, w_col);
            emitSinglePerfFinding(
                ctx.perf_findings, ctx.rules, &ctx.fail_build_count, TargetDomain::Cpu, "x86-microarch",
                PerfCategory::L1L3Locality, PerfSeverity::Low, "x86/denormal-fp-unflushed",
                "Decaying FP loop on x86 without FTZ/DAZ", caller_name, w_file, w_line, w_col,
                30u, "Recurrent FP loop lacks denormal-fp-math flush attribute or MXCSR setup",
                "Set FTZ/DAZ in MXCSR or compile hot DSP/animation loops with -ffast-math / flush-to-zero.");
        }
    }
    }

} // namespace traceql::ir_internal
