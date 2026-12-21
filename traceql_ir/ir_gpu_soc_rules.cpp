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

    void checkGpuAndSocCallSite(IrPassContext &ctx, const llvm::Function &F, const std::string &caller_name,
                                const FunctionPerfMetric &fn_metric, const llvm::CallBase *CB,
                                llvm::StringRef callee_raw, const std::string &callee_demangled,
                                unsigned loop_depth, bool has_loops, FunctionScanState &st) {
        const llvm::Function *CalleeF = CB->getCalledFunction();
        if (CalleeF == nullptr) {
            return;
        }
    if (CalleeF->isDeclaration() && !CalleeF->isIntrinsic()) {
        st.fn_has_legacy_sse_or_ext_call = true;
    }
    if (callee_raw == "llvm.x86.avx.vzeroupper") {
        st.fn_has_vzeroupper = true;
    }
    if (callee_raw.contains("mxcsr") || callee_demangled.find("_MM_SET_FLUSH_ZERO") != std::string::npos) {
        st.fn_has_mxcsr = true;
    }
    if (loop_depth > 0 && isSharedPtrRefcountCall(callee_raw, callee_demangled)) {
        std::string c_file;
        uint32_t c_line = 0, c_col = 0;
        populatePerfLocation(CB, F, ctx.config, c_file, c_line, c_col);
        emitSinglePerfFinding(
            ctx.perf_findings, ctx.rules, &ctx.fail_build_count, TargetDomain::Cpu, "*",
            PerfCategory::L1L3Locality, PerfSeverity::Medium,
            "concurrency/shared-ptr-refcount-in-loop",
            "std::shared_ptr atomic refcount traffic in loop", caller_name, c_file, c_line,
            c_col, 55u, "Call to '" + callee_demangled + "' inside loop depth " +
                            std::to_string(loop_depth),
            "Pass raw pointer/reference or borrow once outside the loop instead of copying shared_ptr.");
    }
    if ((fn_metric.is_hot_named || has_loops) && isStdFunctionCall(callee_demangled)) {
        std::string c_file;
        uint32_t c_line = 0, c_col = 0;
        populatePerfLocation(CB, F, ctx.config, c_file, c_line, c_col);
        emitSinglePerfFinding(
            ctx.perf_findings, ctx.rules, &ctx.fail_build_count, TargetDomain::Cpu, "*",
            PerfCategory::BranchMispredict, PerfSeverity::Medium,
            "perf/std-function-in-hot-loop",
            "std::function type-erased call in hot/looping function", caller_name, c_file,
            c_line, c_col, 45u,
            "Call to '" + callee_demangled + "' incurs indirect call and possible heap alloc",
            "Use a template callable parameter or lightweight non-owning function_ref.");
    }
    // GPU & CPU-GPU API pattern checks
    if (callee_raw == "vkMapMemory" || callee_demangled.find("ID3D12Resource::Map") != std::string::npos) {
        st.fn_has_vk_map = true;
        if (st.first_vk_map == nullptr) {
            st.first_vk_map = CB;
        }
        if (loop_depth > 0) {
            std::string c_file;
            uint32_t c_line = 0, c_col = 0;
            populatePerfLocation(CB, F, ctx.config, c_file, c_line, c_col);
            emitSinglePerfFinding(
                ctx.perf_findings, ctx.rules, &ctx.fail_build_count, TargetDomain::CpuGpu,
                "discrete-pcie", PerfCategory::L1L3Locality, PerfSeverity::High,
                "gpu/per-draw-staging-upload",
                "Per-draw staging map inside loop", caller_name, c_file, c_line, c_col, 70u,
                "Call to '" + callee_demangled + "' inside loop depth " +
                    std::to_string(loop_depth),
                "Persistently map a ring/staging buffer once and sub-allocate per frame.");
        }
    }
    if (callee_raw == "vkFlushMappedMemoryRanges" ||
        callee_raw == "vkInvalidateMappedMemoryRanges") {
        st.fn_has_vk_flush_or_inval = true;
    }
    if (callee_raw == "pthread_create" || callee_demangled.find("std::thread") != std::string::npos) {
        st.fn_has_thread_spawn = true;
        if (st.first_thread_spawn == nullptr) {
            st.first_thread_spawn = CB;
        }
    }
    if (callee_raw == "sched_setaffinity" || callee_raw.contains("APerformanceHint")) {
        st.fn_has_affinity_hint = true;
    }
    if (loop_depth > 0 && (callee_raw == "vkCmdBeginRenderPass" ||
                           callee_raw == "glBindFramebuffer" ||
                           callee_demangled.find("setFrameBuffer") != std::string::npos)) {
        std::string c_file;
        uint32_t c_line = 0, c_col = 0;
        populatePerfLocation(CB, F, ctx.config, c_file, c_line, c_col);
        emitSinglePerfFinding(
            ctx.perf_findings, ctx.rules, &ctx.fail_build_count, TargetDomain::Gpu, "adreno",
            PerfCategory::L1L3Locality, PerfSeverity::High, "adreno/gmem-load-store-thrash",
            "Render-pass/framebuffer switch inside loop (GMEM thrash)", caller_name, c_file,
            c_line, c_col, 70u,
            "Call to '" + callee_demangled + "' inside loop depth " +
                std::to_string(loop_depth),
            "Batch draws into fewer render passes to avoid Adreno GMEM flush/reload.");
    }
    if (loop_depth > 0 && (callee_raw == "vkCmdCopyImageToBuffer" ||
                           callee_raw == "vkCmdCopyBufferToImage" ||
                           callee_raw == "vkCmdBlitImage")) {
        std::string c_file;
        uint32_t c_line = 0, c_col = 0;
        populatePerfLocation(CB, F, ctx.config, c_file, c_line, c_col);
        emitSinglePerfFinding(
            ctx.perf_findings, ctx.rules, &ctx.fail_build_count, TargetDomain::Gpu, "adreno",
            PerfCategory::L1L3Locality, PerfSeverity::Medium, "adreno/ubwc-compression-break",
            "Image copy/blit inside loop may break UBWC compression", caller_name, c_file,
            c_line, c_col, 50u,
            "Call to '" + callee_demangled + "' inside loop depth " +
                std::to_string(loop_depth),
            "Preserve UBWC-compatible layouts/usages and avoid per-iteration readback/blit.");
        if (callee_raw == "vkCmdCopyImageToBuffer" || callee_raw == "vkCmdBlitImage") {
            emitSinglePerfFinding(
                ctx.perf_findings, ctx.rules, &ctx.fail_build_count, TargetDomain::Gpu,
                "mali,immortalis", PerfCategory::L1L3Locality, PerfSeverity::Medium,
                "mali/afbc-compression-break",
                "Image copy/blit inside loop may break AFBC compression", caller_name, c_file,
                c_line, c_col, 50u,
                "Call to '" + callee_demangled + "' inside loop depth " +
                    std::to_string(loop_depth),
                "Avoid uncompressed image reads/blits in render loops to keep AFBC active.");
        }
    }
    if (loop_depth > 0 &&
        (callee_raw == "vkCmdClearAttachments" || callee_raw == "glClear" ||
         callee_raw == "vkCmdClearColorImage")) {
        std::string c_file;
        uint32_t c_line = 0, c_col = 0;
        populatePerfLocation(CB, F, ctx.config, c_file, c_line, c_col);
        emitSinglePerfFinding(
            ctx.perf_findings, ctx.rules, &ctx.fail_build_count, TargetDomain::Gpu, "mali,immortalis",
            PerfCategory::L1L3Locality, PerfSeverity::Medium,
            "mali/transaction-elimination-disabled",
            "Full clear inside loop may defeat Mali transaction elimination", caller_name,
            c_file, c_line, c_col, 45u,
            "Call to '" + callee_demangled + "' inside loop depth " +
                std::to_string(loop_depth),
            "Use scissored/damage-rect clears and loadOp=LOAD/CLEAR instead of mid-pass clears.");
        if (callee_raw == "vkCmdClearColorImage") {
            emitSinglePerfFinding(
                ctx.perf_findings, ctx.rules, &ctx.fail_build_count, TargetDomain::Gpu,
                "mali,immortalis", PerfCategory::L1L3Locality, PerfSeverity::Medium,
                "mali/afbc-compression-break",
                "vkCmdClearColorImage inside loop may break AFBC", caller_name, c_file,
                c_line, c_col, 45u,
                "Clear via render-pass loadOp instead of transfer clear inside loops.",
                "Prefer render-pass loadOp=CLEAR to keep AFBC compression enabled.");
        }
    }
    if ((fn_metric.is_hot_named || has_loops) &&
        (callee_raw == "vkCmdCopyBuffer" ||
         callee_demangled.find("CopyBufferRegion") != std::string::npos)) {
        std::string c_file;
        uint32_t c_line = 0, c_col = 0;
        populatePerfLocation(CB, F, ctx.config, c_file, c_line, c_col);
        emitSinglePerfFinding(
            ctx.perf_findings, ctx.rules, &ctx.fail_build_count, TargetDomain::CpuGpu,
            "uma-igpu,apple-silicon,snapdragon-adreno,dimensity-mali",
            PerfCategory::L1L3Locality, PerfSeverity::Medium, "uma/redundant-staging-copy",
            "Staging buffer copy on UMA/mobile hot path", caller_name, c_file, c_line, c_col,
            50u, "Call to '" + callee_demangled + "' copies between buffers on UMA target",
            "Use HOST_VISIBLE | DEVICE_LOCAL memory directly on UMA/SoC GPUs instead of staging copies.");
    }
    if (callee_raw == "vkCmdCopyBufferToImage" &&
        hasUnderAlignedAllocaArg(CB, ctx.thresholds.cache_line_bytes)) {
        std::string c_file;
        uint32_t c_line = 0, c_col = 0;
        populatePerfLocation(CB, F, ctx.config, c_file, c_line, c_col);
        emitSinglePerfFinding(
            ctx.perf_findings, ctx.rules, &ctx.fail_build_count, TargetDomain::CpuGpu,
            "uma-igpu,apple-silicon,snapdragon-adreno,dimensity-mali",
            PerfCategory::CacheLineSplit, PerfSeverity::Medium,
            "uma/mobile-dma-cacheline-align",
            "Under-aligned stack buffer passed to DMA image upload", caller_name, c_file,
            c_line, c_col, 45u,
            "Buffer alignment is below " + std::to_string(ctx.thresholds.cache_line_bytes) +
                " bytes",
            "Align DMA/staging buffers to cache_line_bytes to prevent split cache-line transactions.");
    }
    }

} // namespace traceql::ir_internal
