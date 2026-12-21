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

    void applyFunctionInstrumentation(IrPassContext &ctx, llvm::Function &F, const std::string &caller_name,
                                      FunctionPerfMetric &fn_metric, FunctionScanState &st) {
    if (ctx.auto_gpu && !st.gpu_submit_calls.empty()) {
        llvm::LLVMContext &Ctx = ctx.M.getContext();
        llvm::Type *VoidTy = llvm::Type::getVoidTy(Ctx);
        llvm::PointerType *PtrTy = llvm::PointerType::getUnqual(Ctx);
        llvm::FunctionCallee GpuEnterFn =
            ctx.M.getOrInsertFunction("__traceql_gpu_shader_enter", VoidTy, PtrTy);
        llvm::FunctionCallee GpuExitFn = ctx.M.getOrInsertFunction("__traceql_gpu_shader_exit", VoidTy);

        for (const auto &[CB, label] : st.gpu_submit_calls) {
            llvm::IRBuilder<> BeforeBuilder(CB);
            llvm::Value *LabelStr = BeforeBuilder.CreateGlobalString(label, "__traceql_gpu_label");
            BeforeBuilder.CreateCall(GpuEnterFn, {LabelStr});

            if (auto *II = llvm::dyn_cast<llvm::InvokeInst>(CB)) {
                llvm::IRBuilder<> NormalBuilder(&*II->getNormalDest()->getFirstInsertionPt());
                NormalBuilder.CreateCall(GpuExitFn);
                llvm::IRBuilder<> UnwindBuilder(&*II->getUnwindDest()->getFirstInsertionPt());
                UnwindBuilder.CreateCall(GpuExitFn);
            } else if (llvm::Instruction *NextInst = CB->getNextNode()) {
                llvm::IRBuilder<> AfterBuilder(NextInst);
                AfterBuilder.CreateCall(GpuExitFn);
            }
        }
        ctx.modified_ir = true;
    }

    if ((ctx.auto_trace || ctx.auto_gpu) && !st.frame_present_calls.empty()) {
        llvm::LLVMContext &Ctx = ctx.M.getContext();
        llvm::Type *VoidTy = llvm::Type::getVoidTy(Ctx);
        llvm::FunctionCallee FrameMarkFn = ctx.M.getOrInsertFunction("__traceql_frame_mark", VoidTy);

        for (llvm::CallBase *CB : st.frame_present_calls) {
            if (auto *II = llvm::dyn_cast<llvm::InvokeInst>(CB)) {
                llvm::IRBuilder<> NormalBuilder(&*II->getNormalDest()->getFirstInsertionPt());
                NormalBuilder.CreateCall(FrameMarkFn);
            } else if (llvm::Instruction *NextInst = CB->getNextNode()) {
                llvm::IRBuilder<> AfterBuilder(NextInst);
                AfterBuilder.CreateCall(FrameMarkFn);
            }
        }
        ctx.modified_ir = true;
    }

    const bool can_auto_trace = [&]() -> bool {
        if (F.isPresplitCoroutine() || F.hasFnAttribute(llvm::Attribute::Naked) ||
            F.hasFnAttribute(llvm::Attribute::AlwaysInline)) {
            return false;
        }
        if (caller_name.find("operator new") != std::string::npos ||
            caller_name.find("operator delete") != std::string::npos) {
            return false;
        }
        for (const llvm::BasicBlock &BB : F) {
            for (const llvm::Instruction &I : BB) {
                if (const auto *CI = llvm::dyn_cast<llvm::CallInst>(&I); CI && CI->isMustTailCall()) {
                    return false;
                }
            }
        }
        return true;
    }();

    if (ctx.auto_trace && can_auto_trace && !st.ann_no_auto_trace && !fn_metric.has_trace_zone &&
        (st.ann_force_trace || fn_metric.loop_depth > 0 || F.size() >= ctx.thresholds.auto_trace_min_blocks) &&
        caller_name.find("__traceql_") == std::string::npos &&
        F.getName().find("__traceql_") == llvm::StringRef::npos && !F.getEntryBlock().empty()) {
        llvm::LLVMContext &Ctx = ctx.M.getContext();
        llvm::Type *VoidTy = llvm::Type::getVoidTy(Ctx);
        llvm::PointerType *PtrTy = llvm::PointerType::getUnqual(Ctx);
        llvm::FunctionCallee EnterFn = ctx.M.getOrInsertFunction("__traceql_zone_enter", VoidTy, PtrTy);
        llvm::FunctionCallee ExitFn = ctx.M.getOrInsertFunction("__traceql_zone_exit", VoidTy);

        llvm::IRBuilder<> EntryBuilder(&*F.getEntryBlock().getFirstInsertionPt());
        llvm::Value *NameStr = EntryBuilder.CreateGlobalString(caller_name, "__traceql_fn_name");
        EntryBuilder.CreateCall(EnterFn, {NameStr});

        for (llvm::ReturnInst *RI : st.return_insts) {
            llvm::IRBuilder<> RetBuilder(RI);
            RetBuilder.CreateCall(ExitFn);
        }
        fn_metric.has_trace_zone = true;
        ctx.modified_ir = true;
    }
    }

} // namespace traceql::ir_internal
