#pragma once

#include "traceql_analysis/perf_analyzer.h"
#include "traceql_base/rule_registry.h"
#include "traceql_base/traceql_config.h"
#include "traceql_patterns/call_pattern.h"

#include "llvm/ADT/SmallPtrSet.h"
#include "llvm/ADT/SmallVector.h"
#include "llvm/ADT/StringRef.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <unordered_set>
#include <utility>
#include <vector>

namespace llvm {
    class BasicBlock;
    class CallBase;
    class Constant;
    class DataLayout;
    class Function;
    class Instruction;
    class LoadInst;
    class Loop;
    class LoopAccessInfoManager;
    class Module;
    class PHINode;
    class ReturnInst;
    class ScalarEvolution;
    class Value;
} // namespace llvm

namespace traceql::ir_internal {

    struct FunctionScanState {
        bool ann_hot{false};
        bool ann_cold{false};
        bool ann_no_auto_trace{false};
        bool ann_force_trace{false};
        bool ann_no_alloc{false};
        bool ann_no_lock{false};
        bool ann_no_syscall{false};
        bool ann_no_global_write{false};
        bool ann_no_external_lib{false};
        std::vector<std::string> ann_forbid_libs;
        std::vector<std::string> ann_suppressed_rules;
        const llvm::Instruction *first_ptr_chase_inst{nullptr};
        uint64_t total_static_alloca_bytes{0};
        uint32_t eh_invoke_count{0};
        uint32_t eh_landingpad_count{0};
        const llvm::Instruction *first_eh_inst{nullptr};
        bool fn_has_non_asm_call{false};
        bool fn_has_wide_vec{false};
        bool fn_has_vzeroupper{false};
        bool fn_has_legacy_sse_or_ext_call{false};
        bool fn_has_mxcsr{false};
        bool fn_has_vk_map{false};
        bool fn_has_vk_flush_or_inval{false};
        bool fn_has_thread_spawn{false};
        bool fn_has_affinity_hint{false};
        uint32_t fn_live_fp_values{0};
        const llvm::Instruction *first_redzone_asm{nullptr};
        const llvm::Instruction *first_avx_inst{nullptr};
        const llvm::Instruction *first_vk_map{nullptr};
        const llvm::Instruction *first_thread_spawn{nullptr};
        llvm::SmallVector<llvm::ReturnInst *, 4> return_insts;
        llvm::SmallVector<std::pair<llvm::CallBase *, std::string>, 8> gpu_submit_calls;
        llvm::SmallVector<llvm::CallBase *, 4> frame_present_calls;
        std::unordered_map<const llvm::Loop *, uint32_t> loop_gpu_submits;
    };

    struct IrPassContext {
        llvm::Module &M;
        const llvm::DataLayout &DL;
        const TraceqlConfig &config;
        const RuleRegistry &rules;
        const ThresholdsConfig &thresholds;
        const std::vector<AbiProfile> &target_abis;
        uint64_t effective_sret_limit;
        bool auto_trace;
        bool auto_prefetch;
        bool auto_cold;
        bool auto_gpu;
        CallPatternCollector &collector;
        std::vector<PerfFinding> &perf_findings;
        size_t &fail_build_count;
        std::unordered_set<std::string> &seen_folded_strings;
        bool &modified_ir;
    };

    // Shared helpers (ir_helpers.cpp)
    bool isEnvTruthy(const char *value) noexcept;
    std::string shortCalleeName(std::string_view demangled);
    bool isSystemOrInternalFunction(const llvm::Function &F, std::string_view demangled,
                                    const RuleRegistry &rules) noexcept;
    bool dependsOnLoadOrCall(const llvm::Value *V, int depth = 0);
    bool isSystemOrExcludedPath(llvm::StringRef dir, llvm::StringRef file, const TraceqlConfig &config);
    bool isSystemOrExcludedPath(llvm::StringRef file, const TraceqlConfig &config);
    bool extractProjectLocation(const llvm::Instruction &I, const TraceqlConfig &config, std::string &file,
                                uint32_t &line, uint32_t &col);
    bool isColdErrorCalleeName(llvm::StringRef raw_name, std::string_view demangled_name) noexcept;
    bool isConditionalBlock(const llvm::BasicBlock &BB);
    bool hasLoopVectorizedMetadata(const llvm::Loop *L);
    void populatePerfLocation(const llvm::Instruction *I, const llvm::Function &F, const TraceqlConfig &config,
                              std::string &file, uint32_t &line, uint32_t &col);
    PerfSeverity mapConfigSeverity(std::string_view sev) noexcept;
    void emitPerfFinding(std::vector<PerfFinding> &out, PerfFinding pf, const RuleRegistry &rules,
                         size_t *fail_build_count = nullptr, TargetDomain domain = TargetDomain::Any,
                         std::string_view target = "*");
    void emitSinglePerfFinding(std::vector<PerfFinding> &out, const RuleRegistry &rules,
                               size_t *fail_build_count, TargetDomain domain, std::string_view target,
                               PerfCategory cat, PerfSeverity sev, std::string rule_id, std::string title,
                               const std::string &caller_name, const std::string &file, uint32_t line,
                               uint32_t col, uint32_t impact, std::string detail, std::string rec);
    bool hasTargetFeature(const llvm::Function &F, llvm::StringRef feat);
    bool isSharedPtrRefcountCall(llvm::StringRef raw, std::string_view demangled) noexcept;
    bool isStdFunctionCall(std::string_view demangled) noexcept;
    bool isVtableIndirectLoad(const llvm::Value *called_op);
    bool isLowerSubstring(std::string_view haystack, std::string_view needle) noexcept;
    bool asmModifiesRsp(llvm::StringRef asm_str, llvm::StringRef constraints) noexcept;
    bool asmTouchesPartialReg(llvm::StringRef asm_str) noexcept;
    bool isCallToPauseOrSleep(llvm::StringRef raw, std::string_view demangled) noexcept;
    bool hasUnderAlignedAllocaArg(const llvm::CallBase *CB, uint64_t required_align);
    bool isCxxMethodName(std::string_view demangled) noexcept;
    bool hasFlushToZeroDenormalAttr(const llvm::Function &F);
    bool isFpTranscendentalLibcall(llvm::StringRef name) noexcept;
    bool phiFeedsValue(const llvm::PHINode *Phi, const llvm::Value *V, int depth = 0);
    bool traceLoadedPointerIsDataUse(const llvm::LoadInst *PtrLoad, const llvm::Function &F,
                                     bool &recursive_walk);
    struct CrossTuLinkFacts;
    bool writeIrTelemetryJson(const std::string &path, const CallPatternCollector &collector,
                              const std::vector<PerfFinding> &perf_findings,
                              const std::vector<FunctionPerfMetric> &function_metrics,
                              size_t fail_build_count, const CrossTuLinkFacts *link_facts = nullptr);
    std::string demangleFunctionName(llvm::StringRef mangled);
    void populateDebugLocation(const llvm::Instruction &I, CallPatternRecord &rec);

    // ABI rules (ir_abi_rules.cpp)
    void checkAbiAndByValParams(IrPassContext &ctx, const llvm::Function &F, const std::string &caller_name,
                                const FunctionPerfMetric &fn_metric, bool has_loops);
    void checkCallSretInLoop(IrPassContext &ctx, const llvm::Function &F, const std::string &caller_name,
                             const llvm::CallBase *CB, unsigned loop_depth);
    void checkFunctionPostAbiAndPlatform(IrPassContext &ctx, const llvm::Function &F,
                                         const std::string &caller_name, const FunctionPerfMetric &fn_metric,
                                         bool has_loops, const FunctionScanState &st);

    // Perf & cache loop rules (ir_perf_cache_rules.cpp)
    void checkInnermostLoopPerfAndCache(IrPassContext &ctx, llvm::Function &F, const std::string &caller_name,
                                        const FunctionPerfMetric &fn_metric, llvm::Loop *L,
                                        llvm::ScalarEvolution &SE, llvm::LoopAccessInfoManager &LAM, FunctionScanState &st);

    // Microarch (x86/arm64/sve) & concurrency loop rules (ir_microarch_rules.cpp)
    void checkInnermostLoopMicroarch(IrPassContext &ctx, const llvm::Function &F, const std::string &caller_name,
                                     const FunctionPerfMetric &fn_metric, llvm::Loop *L,
                                     const llvm::Instruction *loc_inst, bool has_ftz, bool emitted_denormal,
                                     FunctionScanState &st);

    // GPU & CPU-GPU SoC call-site rules (ir_gpu_soc_rules.cpp)
    void checkGpuAndSocCallSite(IrPassContext &ctx, const llvm::Function &F, const std::string &caller_name,
                                const FunctionPerfMetric &fn_metric, const llvm::CallBase *CB,
                                llvm::StringRef callee_raw, const std::string &callee_demangled,
                                unsigned loop_depth, bool has_loops, FunctionScanState &st);

    // Security / indirect-call / string-recovery rules (ir_security_rules.cpp)
    bool isIntToPtrValue(const llvm::Value *val);
    bool functionHasIntToPtr(const llvm::Function &F);
    void recoverStackStringsInBasicBlock(const llvm::BasicBlock &BB, const llvm::DataLayout &DL,
                                         std::unordered_set<std::string> &seen_fn_strings,
                                         std::vector<std::pair<std::string, const llvm::Instruction *>> &out);
    void inspectSecurityCallSite(IrPassContext &ctx, const llvm::Function &F, const std::string &caller_name,
                                 const llvm::CallBase *CB, bool fn_has_inttoptr);
    void collectGlobalSecurityFindings(IrPassContext &ctx);

    // Instrumentation transforms (ir_instrument.cpp)
    void applyFunctionInstrumentation(IrPassContext &ctx, llvm::Function &F, const std::string &caller_name,
                                      FunctionPerfMetric &fn_metric, FunctionScanState &st);

} // namespace traceql::ir_internal
