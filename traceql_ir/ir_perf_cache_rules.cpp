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

    void checkInnermostLoopPerfAndCache(IrPassContext &ctx, llvm::Function &F, const std::string &caller_name,
                                        const FunctionPerfMetric &fn_metric, llvm::Loop *L,
                                        llvm::ScalarEvolution &SE, llvm::LoopAccessInfoManager &LAM,
                                        FunctionScanState &st) {
    const bool is_vectorized = hasLoopVectorizedMetadata(L);
    uint32_t scalar_arith = 0;
    uint32_t mem_ops = 0;
    bool has_non_unit_stride = false;
    const llvm::Instruction *loc_inst = nullptr;
    llvm::SmallVector<llvm::LoadInst *, 4> prefetch_loads;
    llvm::SmallPtrSet<const llvm::BasicBlock *, 8> prefetched_blocks;
    std::map<const llvm::StructType *, std::unordered_set<uint64_t>> struct_field_uses;
    std::map<const llvm::StructType *, const llvm::Instruction *> struct_loc_insts;

    for (llvm::BasicBlock *LBB : L->blocks()) {
        bool block_has_prefetch = false;
        for (const llvm::Instruction &ExistingI : *LBB) {
            if (const auto *II = llvm::dyn_cast<llvm::IntrinsicInst>(&ExistingI)) {
                if (II->getIntrinsicID() == llvm::Intrinsic::prefetch) {
                    block_has_prefetch = true;
                    break;
                }
            }
        }
        if (block_has_prefetch) {
            prefetched_blocks.insert(LBB);
        }

        for (llvm::Instruction &LI_inst : *LBB) {
            if (loc_inst == nullptr && LI_inst.getDebugLoc()) {
                loc_inst = &LI_inst;
            }
            if (auto *LoadI = llvm::dyn_cast<llvm::LoadInst>(&LI_inst)) {
                ++mem_ops;
                const llvm::SCEV *PtrSCEV = SE.getSCEV(LoadI->getPointerOperand());
                if (const auto *AR = llvm::dyn_cast<llvm::SCEVAddRecExpr>(PtrSCEV)) {
                    if (AR->getLoop() == L) {
                        const llvm::SCEV *Step = AR->getStepRecurrence(SE);
                        if (!Step->isZero()) {
                            if (ctx.auto_prefetch && !prefetched_blocks.contains(LBB)) {
                                prefetch_loads.push_back(LoadI);
                                prefetched_blocks.insert(LBB);
                            }
                            const llvm::TypeSize elem_sz = ctx.DL.getTypeStoreSize(LoadI->getType());
                            if (const auto *StepC = llvm::dyn_cast<llvm::SCEVConstant>(Step)) {
                                const int64_t step_val = StepC->getAPInt().getSExtValue();
                                const int64_t abs_step = step_val < 0 ? -step_val : step_val;
                                if (!elem_sz.isScalable() &&
                                    abs_step != static_cast<int64_t>(elem_sz.getFixedValue())) {
                                    has_non_unit_stride = true;
                                }
                            } else {
                                has_non_unit_stride = true;
                            }
                        }
                    }
                }
            } else if (auto *StoreI = llvm::dyn_cast<llvm::StoreInst>(&LI_inst)) {
                ++mem_ops;
                const llvm::SCEV *PtrSCEV = SE.getSCEV(StoreI->getPointerOperand());
                if (const auto *AR = llvm::dyn_cast<llvm::SCEVAddRecExpr>(PtrSCEV)) {
                    if (AR->getLoop() == L) {
                        const llvm::SCEV *Step = AR->getStepRecurrence(SE);
                        if (!Step->isZero()) {
                            const llvm::TypeSize elem_sz =
                                ctx.DL.getTypeStoreSize(StoreI->getValueOperand()->getType());
                            if (const auto *StepC = llvm::dyn_cast<llvm::SCEVConstant>(Step)) {
                                const int64_t step_val = StepC->getAPInt().getSExtValue();
                                const int64_t abs_step = step_val < 0 ? -step_val : step_val;
                                if (!elem_sz.isScalable() &&
                                    abs_step != static_cast<int64_t>(elem_sz.getFixedValue())) {
                                    has_non_unit_stride = true;
                                }
                            } else {
                                has_non_unit_stride = true;
                            }
                        }
                    }
                }
            } else if (const auto *GEP = llvm::dyn_cast<llvm::GetElementPtrInst>(&LI_inst)) {
                if (const auto *ST = llvm::dyn_cast<llvm::StructType>(GEP->getSourceElementType())) {
                    if (ST->getNumElements() >= 6 && GEP->getNumIndices() >= 2) {
                        if (const auto *FieldC = llvm::dyn_cast<llvm::ConstantInt>(GEP->getOperand(2))) {
                            struct_field_uses[ST].insert(FieldC->getZExtValue());
                            if (struct_loc_insts.find(ST) == struct_loc_insts.end() &&
                                GEP->getDebugLoc()) {
                                struct_loc_insts[ST] = GEP;
                            }
                        }
                    }
                }
            } else if (!LI_inst.getType()->isVectorTy()) {
                switch (LI_inst.getOpcode()) {
                case llvm::Instruction::FAdd:
                case llvm::Instruction::FSub:
                case llvm::Instruction::FMul:
                case llvm::Instruction::FDiv:
                case llvm::Instruction::Add:
                case llvm::Instruction::Mul:
                    ++scalar_arith;
                    break;
                default:
                    break;
                }
            }
        }
    }

    if (!is_vectorized && scalar_arith >= 6 && mem_ops >= 2) {
        const llvm::LoopAccessInfo &LAI = LAM.getInfo(*L);
        const bool can_vec_mem = LAI.canVectorizeMemory();
        const bool known_trip = SE.hasLoopInvariantBackedgeTakenCount(L);
        if (!LAI.getSymbolicStrides().empty()) {
            has_non_unit_stride = true;
        }

        PerfFinding pf;
        pf.category = PerfCategory::L1L3Locality;
        pf.severity = PerfSeverity::Low;
        pf.rule_id = "perf/missing-simd-vectorization";
        pf.title = "Non-vectorized scalar arithmetic inner loop";
        pf.function_or_type = caller_name;
        populatePerfLocation(loc_inst, F, ctx.config, pf.file, pf.line, pf.column);
        pf.impact_score = 20u;

        std::string blocker;
        if (!can_vec_mem) {
            blocker = "pointer aliasing / memory dependence";
            pf.recommendation =
                "Add __restrict qualifiers to pointer parameters or eliminate loop-carried memory dependencies.";
        } else if (!known_trip) {
            blocker = "unknown / non-invariant trip count";
            pf.recommendation =
                "Use a simple signed `< N` loop bound with a loop-invariant limit.";
        } else if (has_non_unit_stride) {
            blocker = "non-unit stride memory access";
            pf.recommendation =
                "Convert AoS to SoA layout for unit-stride access or add #pragma clang loop vectorize(enable).";
        } else {
            blocker = "missing vectorization metadata";
            pf.recommendation =
                "Use SoA data layout, __restrict pointers, or #pragma clang loop vectorize(enable) to enable auto-vectorization.";
        }

        pf.detail = "Innermost loop has " + std::to_string(scalar_arith) +
                    " scalar arithmetic ops and " + std::to_string(mem_ops) +
                    " memory ops (blocker: " + blocker + ")";
        emitPerfFinding(ctx.perf_findings, std::move(pf), ctx.rules, &ctx.fail_build_count);
    }

    if (mem_ops >= 4) {
        for (const auto &[ST, fields] : struct_field_uses) {
            if (!fields.empty() && fields.size() <= 3) {
                PerfFinding pf;
                pf.category = PerfCategory::CacheLineSplit;
                pf.severity = PerfSeverity::Medium;
                pf.rule_id = "perf/aos-layout-in-loop";
                pf.title = "Low struct field utilization in hot loop";
                pf.function_or_type = caller_name;
                const llvm::Instruction *dod_loc =
                    struct_loc_insts.count(ST) ? struct_loc_insts[ST] : loc_inst;
                populatePerfLocation(dod_loc, F, ctx.config, pf.file, pf.line, pf.column);
                pf.impact_score = 35u;
                pf.detail = "Hot loop touches only " + std::to_string(fields.size()) + "/" +
                            std::to_string(ST->getNumElements()) +
                            " fields of struct (AoS->SoA or Hot/Cold split candidate)";
                pf.recommendation =
                    "Split hot and cold struct fields or convert Array-of-Structs (AoS) to Struct-of-Arrays (SoA) to improve cache-line utilization.";
                emitPerfFinding(ctx.perf_findings, std::move(pf), ctx.rules, &ctx.fail_build_count);
            }
        }
    }

    // --- cache/missing-prefetch: pointer-array gather dereferenced in loop with no prefetch ---
    // Detects loops that load element pointers from a non-invariant address (array/vector of
    // pointers, child lists, SoA index tables) and then dereference or pass them on (tree walk,
    // dependent loads) without any llvm.prefetch in the loop. Works for non-affine indexing
    // (bitmask iteration, indirection tables) where SCEV strides are unavailable.
    const unsigned trip_count = SE.getSmallConstantTripCount(L);
    const bool is_small_trip =
        (trip_count > 0 && trip_count < ctx.thresholds.min_prefetch_trip_count);
    {
        bool loop_has_prefetch = false;
        const llvm::Instruction *first_prefetch_inst = nullptr;
        for (const llvm::BasicBlock *LBB : L->blocks()) {
            for (const llvm::Instruction &PI : *LBB) {
                if (const auto *II = llvm::dyn_cast<llvm::IntrinsicInst>(&PI)) {
                    if (II->getIntrinsicID() == llvm::Intrinsic::prefetch) {
                        loop_has_prefetch = true;
                        if (first_prefetch_inst == nullptr) {
                            first_prefetch_inst = &PI;
                        }
                    }
                }
            }
        }
        if (loop_has_prefetch && is_small_trip) {
            PerfFinding pf;
            pf.category = PerfCategory::L1L3Locality;
            pf.severity = PerfSeverity::Low;
            pf.rule_id = "cache/small-loop-prefetch-overhead";
            pf.title = "Software prefetch inside small constant-trip loop";
            pf.function_or_type = caller_name;
            populatePerfLocation(first_prefetch_inst, F, ctx.config, pf.file, pf.line, pf.column);
            pf.impact_score = 20u;
            pf.detail = "llvm.prefetch inside loop with known trip count " +
                        std::to_string(trip_count) + " (< " +
                        std::to_string(ctx.thresholds.min_prefetch_trip_count) + ")";
            pf.recommendation =
                "Remove software prefetch intrinsics from short loops where prefetch instructions add overhead without hiding memory latency.";
            emitPerfFinding(ctx.perf_findings, std::move(pf), ctx.rules, &ctx.fail_build_count);
        }
        if (!loop_has_prefetch && !is_small_trip) {
            uint32_t gathers = 0;
            bool recursive_walk = false;
            const llvm::Instruction *first_gather = nullptr;
            for (const llvm::BasicBlock *LBB : L->blocks()) {
                for (const llvm::Instruction &GI : *LBB) {
                    const auto *PtrLoad = llvm::dyn_cast<llvm::LoadInst>(&GI);
                    if (PtrLoad == nullptr || !PtrLoad->getType()->isPointerTy()) {
                        continue;
                    }
                    const llvm::Value *addr = PtrLoad->getPointerOperand();
                    if (llvm::isa<llvm::AllocaInst>(llvm::getUnderlyingObject(addr)) ||
                        SE.isLoopInvariant(SE.getSCEV(const_cast<llvm::Value *>(addr)), L)) {
                        continue;
                    }
                    if (traceLoadedPointerIsDataUse(PtrLoad, F, recursive_walk)) {
                        ++gathers;
                        if (first_gather == nullptr || (!first_gather->getDebugLoc() && GI.getDebugLoc())) {
                            first_gather = &GI;
                        }
                    }
                }
            }
            if (gathers > 0) {
                PerfFinding pf;
                pf.category = PerfCategory::L1L3Locality;
                pf.severity = recursive_walk ? PerfSeverity::High : PerfSeverity::Medium;
                pf.rule_id = "cache/missing-prefetch";
                pf.title = recursive_walk ? "Recursive pointer walk without software prefetch"
                                          : "Pointer-array gather without software prefetch";
                pf.function_or_type = caller_name;
                populatePerfLocation(first_gather, F, ctx.config, pf.file, pf.line, pf.column);
                pf.impact_score = recursive_walk ? 70u : 50u;
                pf.detail = std::to_string(gathers) +
                            " element pointer(s) loaded from non-invariant addresses and "
                            "dereferenced inside an innermost loop with no llvm.prefetch" +
                            (recursive_walk ? " (loop recurses into the same function: tree walk)"
                                            : "");
                pf.recommendation =
                    "Prefetch the element a few iterations ahead (__builtin_prefetch(next_ptr, 0, 3)) "
                    "or switch to a contiguous/SoA layout; keep the null/size check before prefetching.";
                emitPerfFinding(ctx.perf_findings, std::move(pf), ctx.rules, &ctx.fail_build_count);
            }
        }
    }

    // --- Stage 1 & 2 innermost-loop checks ---
    const bool has_ftz = hasFlushToZeroDenormalAttr(F);
    bool emitted_denormal = false;
    {
        bool emitted_int_div = false;
        uint32_t invariant_alias_loads = 0;
        const llvm::Instruction *first_inv_load = nullptr;

        if (!has_ftz) {
            if (const llvm::BasicBlock *Header = L->getHeader()) {
                for (const llvm::Instruction &HI : *Header) {
                    const auto *Phi = llvm::dyn_cast<llvm::PHINode>(&HI);
                    if (Phi == nullptr) {
                        break;
                    }
                    if (!Phi->getType()->isFPOrFPVectorTy()) {
                        continue;
                    }
                    for (unsigned ii = 0; ii < Phi->getNumIncomingValues(); ++ii) {
                        const llvm::BasicBlock *IncBB = Phi->getIncomingBlock(ii);
                        if (!L->contains(IncBB)) {
                            continue;
                        }
                        const auto *BO =
                            llvm::dyn_cast<llvm::BinaryOperator>(Phi->getIncomingValue(ii));
                        if (BO == nullptr) {
                            continue;
                        }
                        const auto opc = BO->getOpcode();
                        if ((opc == llvm::Instruction::FAdd || opc == llvm::Instruction::FSub ||
                             opc == llvm::Instruction::FMul) &&
                            phiFeedsValue(Phi, BO)) {
                            PerfFinding pf;
                            pf.category = PerfCategory::L1L3Locality;
                            pf.severity = PerfSeverity::Low;
                            pf.rule_id = "perf/fp-denormal-hazard";
                            pf.title = "Recurrent FP loop without flush-to-zero (denormal hazard)";
                            pf.function_or_type = caller_name;
                            populatePerfLocation(BO, F, ctx.config, pf.file, pf.line, pf.column);
                            pf.impact_score = 30u;
                            pf.detail =
                                "Loop-carried floating-point recurrence lacks denormal-fp-math=preserve-sign/positive-zero";
                            pf.recommendation =
                                "Enable FTZ/DAZ (-ffast-math or denormal-fp-math=preserve-sign) or clamp tiny values to zero.";
                            emitPerfFinding(ctx.perf_findings, std::move(pf), ctx.rules, &ctx.fail_build_count);
                            emitted_denormal = true;
                            break;
                        }
                    }
                    if (emitted_denormal) {
                        break;
                    }
                }
            }
        }

        for (const llvm::BasicBlock *LBB : L->blocks()) {
            for (const llvm::Instruction &LI2 : *LBB) {
                if (!emitted_int_div) {
                    if (const auto *BO = llvm::dyn_cast<llvm::BinaryOperator>(&LI2)) {
                        const auto opc = BO->getOpcode();
                        if (opc == llvm::Instruction::UDiv || opc == llvm::Instruction::SDiv ||
                            opc == llvm::Instruction::URem || opc == llvm::Instruction::SRem) {
                            if (!llvm::isa<llvm::Constant>(BO->getOperand(1))) {
                                PerfFinding pf;
                                pf.category = PerfCategory::L1L3Locality;
                                pf.severity = PerfSeverity::Medium;
                                pf.rule_id = "perf/int-div-mod-in-loop";
                                pf.title = "Integer division/modulo by non-constant inside loop";
                                pf.function_or_type = caller_name;
                                populatePerfLocation(&LI2, F, ctx.config, pf.file, pf.line, pf.column);
                                pf.impact_score = 45u;
                                pf.detail =
                                    "Variable integer div/rem inside innermost loop incurs high latency";
                                pf.recommendation =
                                    "Use power-of-two bitmasks/shifts or precompute a fast reciprocal multiplier outside the loop.";
                                emitPerfFinding(ctx.perf_findings, std::move(pf), ctx.rules,
                                                &ctx.fail_build_count);
                                emitted_int_div = true;
                            }
                        }
                    }
                }

                if (const auto *LoadI = llvm::dyn_cast<llvm::LoadInst>(&LI2)) {
                    if (!LoadI->isVolatile() && !LoadI->isAtomic()) {
                        const llvm::Value *Ptr = LoadI->getPointerOperand();
                        if (L->isLoopInvariant(Ptr)) {
                            const llvm::GlobalVariable *GV =
                                llvm::dyn_cast<llvm::GlobalVariable>(Ptr->stripPointerCasts());
                            if (GV == nullptr || !GV->isConstant()) {
                                ++invariant_alias_loads;
                                if (first_inv_load == nullptr ||
                                    (!first_inv_load->getDebugLoc() && LI2.getDebugLoc())) {
                                    first_inv_load = &LI2;
                                }
                            }
                        }
                    }
                } else if (llvm::isa<llvm::AtomicRMWInst>(&LI2) ||
                           llvm::isa<llvm::AtomicCmpXchgInst>(&LI2)) {
                    PerfFinding pf;
                    pf.category = PerfCategory::L1L3Locality;
                    pf.severity = PerfSeverity::Medium;
                    pf.rule_id = "concurrency/atomic-rmw-in-loop";
                    pf.title = "Atomic RMW/CmpXchg inside innermost loop";
                    pf.function_or_type = caller_name;
                    populatePerfLocation(&LI2, F, ctx.config, pf.file, pf.line, pf.column);
                    pf.impact_score = 55u;
                    pf.detail =
                        "Atomic read-modify-write inside innermost loop serializes memory ops and causes cache-line bouncing";
                    pf.recommendation =
                        "Accumulate locally in a register/local variable and perform a single atomic update after the loop.";
                    emitPerfFinding(ctx.perf_findings, std::move(pf), ctx.rules, &ctx.fail_build_count);
                } else if (const auto *MI = llvm::dyn_cast<llvm::MemIntrinsic>(&LI2)) {
                    if (llvm::isa<llvm::MemCpyInst>(MI) || llvm::isa<llvm::MemMoveInst>(MI) ||
                        llvm::isa<llvm::MemSetInst>(MI)) {
                        const auto *LenC = llvm::dyn_cast<llvm::ConstantInt>(MI->getLength());
                        const bool is_dynamic = (LenC == nullptr);
                        const uint64_t len = is_dynamic ? 0 : LenC->getZExtValue();
                        if (is_dynamic || len > ctx.thresholds.max_memcpy_in_loop_bytes) {
                            PerfFinding pf;
                            pf.category = PerfCategory::L1L3Locality;
                            pf.severity = PerfSeverity::Medium;
                            pf.rule_id = "cache/memcpy-in-loop";
                            pf.title = "Memory copy/set/move inside innermost loop";
                            pf.function_or_type = caller_name;
                            populatePerfLocation(&LI2, F, ctx.config, pf.file, pf.line, pf.column);
                            pf.impact_score = is_dynamic ? 50u : 45u;
                            const char *op_name = llvm::isa<llvm::MemSetInst>(MI)    ? "memset"
                                                  : llvm::isa<llvm::MemMoveInst>(MI) ? "memmove"
                                                                                     : "memcpy";
                            pf.detail = std::string(op_name) +
                                        (is_dynamic ? " with dynamic size"
                                                    : (" of " + std::to_string(len) + " bytes")) +
                                        " inside innermost loop";
                            pf.recommendation =
                                "Hoist bulk memory ops out of the loop, reuse buffers by index/swap, or keep inline copies small.";
                            emitPerfFinding(ctx.perf_findings, std::move(pf), ctx.rules,
                                            &ctx.fail_build_count);
                        }
                    }
                } else if (const auto *CB2 = llvm::dyn_cast<llvm::CallBase>(&LI2)) {
                    if (!CB2->isInlineAsm()) {
                        if (CB2->isIndirectCall()) {
                            PerfFinding pf;
                            pf.category = PerfCategory::BranchMispredict;
                            pf.severity = PerfSeverity::Medium;
                            pf.rule_id = "perf/indirect-call-in-loop";
                            pf.title = "Indirect call inside innermost loop";
                            pf.function_or_type = caller_name;
                            populatePerfLocation(&LI2, F, ctx.config, pf.file, pf.line, pf.column);
                            pf.impact_score = 60u;
                            pf.detail =
                                "Indirect call inside innermost loop inhibits inlining and risks BTB misprediction";
                            pf.recommendation =
                                "Hoist dispatch out of the loop, devirtualize, or use templates/static polymorphism.";
                            emitPerfFinding(ctx.perf_findings, std::move(pf), ctx.rules,
                                            &ctx.fail_build_count);
                        } else if (const llvm::Function *CF = CB2->getCalledFunction()) {
                            if (isFpTranscendentalLibcall(CF->getName())) {
                                PerfFinding pf;
                                pf.category = PerfCategory::L1L3Locality;
                                pf.severity = PerfSeverity::Medium;
                                pf.rule_id = "perf/fp-libcall-in-loop";
                                pf.title = "Transcendental FP libcall inside innermost loop";
                                pf.function_or_type = caller_name;
                                populatePerfLocation(&LI2, F, ctx.config, pf.file, pf.line, pf.column);
                                pf.impact_score = 45u;
                                pf.detail = "Call to '" + CF->getName().str() +
                                            "' inside innermost loop limits vectorization and adds high latency";
                                pf.recommendation =
                                    "Hoist invariant math out of the loop, use polynomial/LUT approximations, or vectorize via SIMD math library.";
                                emitPerfFinding(ctx.perf_findings, std::move(pf), ctx.rules,
                                                &ctx.fail_build_count);
                            }
                        }
                    }
                }
            }
        }

        if (invariant_alias_loads > 0) {
            PerfFinding pf;
            pf.category = PerfCategory::L1L3Locality;
            pf.severity = PerfSeverity::Low;
            pf.rule_id = "perf/loop-invariant-load-alias";
            pf.title = "Loop-invariant load not hoisted (likely aliasing)";
            pf.function_or_type = caller_name;
            populatePerfLocation(first_inv_load, F, ctx.config, pf.file, pf.line, pf.column);
            pf.impact_score = 30u;
            pf.detail = std::to_string(invariant_alias_loads) +
                        " non-volatile/non-atomic loop-invariant load(s) remain inside innermost loop";
            pf.recommendation =
                "Cache the loaded value in a local variable before the loop or add __restrict to prove no aliasing store.";
            emitPerfFinding(ctx.perf_findings, std::move(pf), ctx.rules, &ctx.fail_build_count,
                            TargetDomain::Cpu, "*");
        }
    }

        checkInnermostLoopMicroarch(ctx, F, caller_name, fn_metric, L, loc_inst, has_ftz, emitted_denormal, st);

    // --- perf/loop-invariant-divide: division by a loop-invariant value inside innermost loop ---
    for (const llvm::BasicBlock *LBB : L->blocks()) {
        for (const llvm::Instruction &DI : *LBB) {
            const auto *BO = llvm::dyn_cast<llvm::BinaryOperator>(&DI);
            if (BO == nullptr) {
                continue;
            }
            const auto opc = BO->getOpcode();
            if (opc != llvm::Instruction::FDiv && opc != llvm::Instruction::SDiv &&
                opc != llvm::Instruction::UDiv) {
                continue;
            }
            const llvm::Value *divisor = BO->getOperand(1);
            if (llvm::isa<llvm::Constant>(divisor) || !L->isLoopInvariant(divisor)) {
                continue;
            }
            PerfFinding pf;
            pf.category = PerfCategory::L1L3Locality;
            pf.severity = PerfSeverity::Low;
            pf.rule_id = "perf/loop-invariant-divide";
            pf.title = "Division by loop-invariant value inside loop";
            pf.function_or_type = caller_name;
            populatePerfLocation(&DI, F, ctx.config, pf.file, pf.line, pf.column);
            pf.impact_score = (opc == llvm::Instruction::FDiv) ? 25u : 30u;
            pf.detail = "Divide executes every iteration but the divisor never changes";
            pf.recommendation =
                "Hoist `1.0f / divisor` before the loop and multiply, or use a shift for powers of two.";
            emitPerfFinding(ctx.perf_findings, std::move(pf), ctx.rules, &ctx.fail_build_count);
            break;
        }
    }

    for (llvm::LoadInst *LoadI : prefetch_loads) {
        llvm::IRBuilder<> Builder(LoadI);
        llvm::Value *PrefetchPtr = Builder.CreateGEP(
            Builder.getInt8Ty(), LoadI->getPointerOperand(), Builder.getInt64(256),
            "traceql.prefetch.ptr");
        Builder.CreateIntrinsic(llvm::Intrinsic::prefetch, {PrefetchPtr->getType()},
                                {PrefetchPtr, Builder.getInt32(0), Builder.getInt32(3),
                                 Builder.getInt32(1)});
        ctx.modified_ir = true;
    }
    }

} // namespace traceql::ir_internal
