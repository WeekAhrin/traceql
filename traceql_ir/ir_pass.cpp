#include "traceql_ir/ir_pass.h"
#include "traceql_ir/ir_annotations.h"
#include "traceql_ir/ir_internal.h"
#include "traceql_interpose/ir_interpose_pass.h"

#include "llvm/ADT/SmallVector.h"
#include "llvm/ADT/StringRef.h"
#include "llvm/Analysis/LoopAccessAnalysis.h"
#include "llvm/Analysis/LoopInfo.h"
#include "llvm/Analysis/ScalarEvolution.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/DataLayout.h"
#include "llvm/IR/DebugInfoMetadata.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/InstrTypes.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/IntrinsicInst.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/Operator.h"
#include "llvm/Pass.h"
#include "llvm/Passes/PassBuilder.h"
#if __has_include("llvm/Plugins/PassPlugin.h")
#include "llvm/Plugins/PassPlugin.h"
#else
#include "llvm/Passes/PassPlugin.h"
#endif
#include "llvm/Support/Casting.h"
#include "llvm/Support/CommandLine.h"
#include "llvm/Support/raw_ostream.h"

#include <algorithm>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <string>
#include <unordered_set>
#include <utility>
#include <vector>

namespace traceql {

    namespace {

        using namespace ir_internal;

        llvm::cl::opt<std::string>
            RuntimeDetectorIrOut("traceql-ir-out", llvm::cl::desc("Output path for TraceQL IR pass JSON telemetry"),
                                 llvm::cl::init(""));

        llvm::cl::opt<bool>
            RuntimeDetectorIrWarn("traceql-ir-warn",
                                  llvm::cl::desc("Emit stderr warnings for high-risk IR findings (risk_score >= 60)"),
                                  llvm::cl::init(false));

        llvm::cl::opt<bool>
            TraceqlAutoTrace("traceql-auto-trace",
                             llvm::cl::desc("Automatically instrument untraced hot/looping functions with TraceQL zones"),
                             llvm::cl::init(false));

        llvm::cl::opt<bool>
            TraceqlAutoPrefetch("traceql-auto-prefetch",
                                llvm::cl::desc("Automatically insert software prefetch intrinsics for strided loads in inner loops"),
                                llvm::cl::init(false));

        llvm::cl::opt<bool>
            TraceqlAutoCold("traceql-auto-cold",
                            llvm::cl::desc("Automatically annotate hot-named functions with Hot and error/logging functions with Cold"),
                            llvm::cl::init(false));

        llvm::cl::opt<bool>
            TraceqlAutoGpu("traceql-auto-gpu",
                           llvm::cl::desc("Automatically instrument GPU draw/dispatch/submit calls with TraceQL GPU shader zones"),
                           llvm::cl::init(false));

        llvm::cl::opt<std::string>
            TraceqlConfigPath("traceql-config",
                              llvm::cl::desc("Path to .traceql.json configuration file"),
                              llvm::cl::init(""));

        std::string resolveOutputPath() {
            if (!RuntimeDetectorIrOut.empty()) {
                return RuntimeDetectorIrOut;
            }
            if (const char *env_out = std::getenv("TRACEQL_IR_OUT")) {
                if (*env_out != '\0') {
                    return std::string(env_out);
                }
            }
            return {};
        }

        bool resolveWarnEnabled() noexcept {
            return RuntimeDetectorIrWarn || isEnvTruthy(std::getenv("TRACEQL_IR_WARN"));
        }

        bool resolveAutoTraceEnabled() noexcept {
            return TraceqlAutoTrace || isEnvTruthy(std::getenv("TRACEQL_AUTO_TRACE"));
        }

        bool resolveAutoPrefetchEnabled() noexcept {
            return TraceqlAutoPrefetch || isEnvTruthy(std::getenv("TRACEQL_AUTO_PREFETCH"));
        }

        bool resolveAutoColdEnabled() noexcept {
            return TraceqlAutoCold || isEnvTruthy(std::getenv("TRACEQL_AUTO_COLD"));
        }

        bool resolveAutoGpuEnabled(const TraceqlConfig &config) noexcept {
            return TraceqlAutoGpu || config.auto_gpu || isEnvTruthy(std::getenv("TRACEQL_AUTO_GPU"));
        }

        TraceqlConfig resolveTraceqlConfig(const llvm::Module &M) {
            TraceqlConfig cfg;
            if (!TraceqlConfigPath.empty()) {
                (void)cfg.loadFromFile(TraceqlConfigPath.getValue());
                return cfg;
            }
            if (const char *env_cfg = std::getenv("TRACEQL_CONFIG"); env_cfg != nullptr && *env_cfg != '\0') {
                (void)cfg.loadFromFile(env_cfg);
                return cfg;
            }
            std::filesystem::path start_dir;
            if (!M.getSourceFileName().empty()) {
                start_dir = std::filesystem::path(M.getSourceFileName()).parent_path();
            }
            if (start_dir.empty()) {
                std::error_code ec;
                start_dir = std::filesystem::current_path(ec);
            }
            return TraceqlConfig::discoverAndLoad(start_dir);
        }

        void scanDirectCallPatternRules(IrPassContext &ctx, const llvm::Function &F,
                                        const std::string &caller_name, FunctionPerfMetric &fn_metric,
                                        const llvm::BasicBlock &BB, const llvm::CallBase *CB,
                                        const llvm::Function *CalleeF, llvm::StringRef callee_raw,
                                        const std::string &callee_demangled, unsigned loop_depth,
                                        bool has_loops, FunctionScanState &st) {
            if ((fn_metric.is_hot_named || has_loops) && callee_raw == "__cxa_guard_acquire") {
                PerfFinding pf;
                pf.category = PerfCategory::L1L3Locality;
                pf.severity = PerfSeverity::Medium;
                pf.rule_id = "perf/non-const-static-local";
                pf.title = "Thread-safe static local init guard in hot function";
                pf.function_or_type = caller_name;
                populatePerfLocation(CB, F, ctx.config, pf.file, pf.line, pf.column);
                pf.impact_score = 40u;
                pf.detail = "Call to __cxa_guard_acquire checks/locks static initialization on the hot path";
                pf.recommendation =
                    "Use constexpr/constinit static data or hoist one-time initialization out of hot/looping functions.";
                emitPerfFinding(ctx.perf_findings, std::move(pf), ctx.rules, &ctx.fail_build_count);
            }
            if (ctx.rules.isTraceZoneMarker(callee_raw, callee_demangled)) {
                fn_metric.has_trace_zone = true;
            }
            if ((ctx.auto_trace || ctx.auto_gpu) && !F.isPresplitCoroutine() &&
                caller_name.find("__traceql_") == std::string::npos &&
                F.getName().find("__traceql_") == llvm::StringRef::npos &&
                ctx.rules.isFramePresentCall(callee_raw, callee_demangled)) {
                st.frame_present_calls.push_back(const_cast<llvm::CallBase *>(CB));
            }
            auto emitRule = [&](IrRuleKind kind, PerfCategory cat, PerfSeverity sev, uint32_t impact,
                                std::string detail, bool force_rule_sev = false, bool force_rule_cat = false) {
                if (const IrPatternRule *r =
                        ctx.rules.matchCall(kind, callee_raw, callee_demangled, loop_depth, fn_metric.is_hot_named)) {
                    if (kind == IrRuleKind::HotAlloc) {
                        fn_metric.hot_alloc_sites++;
                    }
                    PerfFinding pf;
                    pf.category = force_rule_cat ? parsePerfCategory(r->category) : cat;
                    pf.severity = force_rule_sev ? mapConfigSeverity(r->severity) : sev;
                    pf.rule_id = r->id;
                    pf.title = r->summary;
                    pf.function_or_type = caller_name;
                    populatePerfLocation(CB, F, ctx.config, pf.file, pf.line, pf.column);
                    pf.impact_score = (kind == IrRuleKind::CustomCallPattern)
                                          ? ((pf.severity == PerfSeverity::Critical) ? 85u
                                             : (pf.severity == PerfSeverity::High)   ? 70u
                                             : (pf.severity == PerfSeverity::Medium) ? 45u
                                                                                     : 20u)
                                          : impact;
                    pf.detail = std::move(detail);
                    pf.recommendation = r->message_template;
                    emitPerfFinding(ctx.perf_findings, std::move(pf), ctx.rules, &ctx.fail_build_count);
                }
            };
            const std::string where =
                (loop_depth > 0 ? ("inside loop (depth " + std::to_string(loop_depth) + ")")
                                : "inside hot-named function");
            emitRule(IrRuleKind::HotAlloc, PerfCategory::HotPathAlloc,
                     (loop_depth > 0 && fn_metric.is_hot_named) ? PerfSeverity::Critical : PerfSeverity::High,
                     (loop_depth > 0) ? 85u : 70u, "Call to '" + callee_demangled + "' " + where);
            if (st.ann_no_alloc) {
                if (const IrPatternRule *alloc_rule =
                        ctx.rules.matchCall(IrRuleKind::HotAlloc, callee_raw, callee_demangled, 1u, true)) {
                    (void)alloc_rule;
                    PerfFinding pf;
                    pf.category = PerfCategory::HotPathAlloc;
                    pf.severity = PerfSeverity::Critical;
                    pf.rule_id = "perf/no-alloc-violation";
                    pf.title = "Heap allocation inside [[clang::annotate(\"traceql::no_alloc\")]] function";
                    pf.function_or_type = caller_name;
                    populatePerfLocation(CB, F, ctx.config, pf.file, pf.line, pf.column);
                    pf.impact_score = 95u;
                    pf.detail = "Call to '" + callee_demangled + "' violates traceql::no_alloc contract.";
                    pf.recommendation = "Move allocation outside this function or use stack/arena storage.";
                    emitPerfFinding(ctx.perf_findings, std::move(pf), ctx.rules, &ctx.fail_build_count,
                                    TargetDomain::Cpu, "*");
                }
            }
            emitRule(IrRuleKind::LockInLoop, PerfCategory::L1L3Locality, PerfSeverity::High, 70u,
                     "Call to '" + callee_demangled + "' " + where, true, true);
            emitRule(IrRuleKind::AssociativeLookup, PerfCategory::L1L3Locality, PerfSeverity::Low, 30u,
                     "Call to '" + callee_demangled + "' inside loop (depth " + std::to_string(loop_depth) +
                         ") incurs pointer-chasing node lookups and poor L1/L3 cache locality",
                     true, true);
            emitRule(IrRuleKind::GpuStateChurn, PerfCategory::L1L3Locality, PerfSeverity::Medium, 35u,
                     "Call to '" + callee_demangled + "' inside loop (depth " + std::to_string(loop_depth) +
                         ") causes repeated GPU render-target, pipeline, or texture state switches");
            emitRule(IrRuleKind::GpuSyncStall, PerfCategory::L1L3Locality, PerfSeverity::High, 65u,
                     "Call to '" + callee_demangled + "' " + where + " stalls CPU/GPU pipelining");
            emitRule(IrRuleKind::CustomCallPattern, PerfCategory::L1L3Locality, PerfSeverity::Medium, 20u,
                     "Custom rule match on call to '" + callee_demangled + "'", true, true);

            if (const IrPatternRule *gpu_rule = ctx.rules.matchCall(
                    IrRuleKind::GpuShaderSubmit, callee_raw, callee_demangled, loop_depth, fn_metric.is_hot_named)) {
                if (ctx.auto_gpu && !F.isPresplitCoroutine() &&
                    caller_name.find("__traceql_") == std::string::npos &&
                    F.getName().find("__traceql_") == llvm::StringRef::npos) {
                    st.gpu_submit_calls.emplace_back(const_cast<llvm::CallBase *>(CB),
                                                     caller_name + " -> " + shortCalleeName(callee_demangled));
                }
                const llvm::Loop *L = nullptr;
                const bool unbatched_loop = (loop_depth > 0 && ++st.loop_gpu_submits[L] > 1);
                PerfFinding pf;
                pf.category = PerfCategory::L1L3Locality;
                pf.severity = unbatched_loop ? PerfSeverity::Medium : PerfSeverity::Info;
                pf.rule_id = unbatched_loop ? "gpu/unbatched-draw-loop" : gpu_rule->id;
                pf.title = unbatched_loop ? "Unbatched GPU draw/dispatch churn in loop" : gpu_rule->summary;
                pf.function_or_type = caller_name;
                populatePerfLocation(CB, F, ctx.config, pf.file, pf.line, pf.column);
                pf.impact_score = unbatched_loop ? 45u : 10u;
                pf.detail = "GPU submission '" + callee_demangled + "' " +
                            (loop_depth > 0 ? ("inside loop (depth " + std::to_string(loop_depth) + ")")
                                            : "in function");
                pf.recommendation =
                    unbatched_loop
                        ? "Combine or instance draw/dispatch submissions inside the loop to reduce GPU command churn."
                        : gpu_rule->message_template;
                emitPerfFinding(ctx.perf_findings, std::move(pf), ctx.rules, &ctx.fail_build_count);
            }
            if ((fn_metric.is_hot_named || has_loops) && isColdErrorCalleeName(callee_raw, callee_demangled) &&
                !CalleeF->hasFnAttribute(llvm::Attribute::Cold) && isConditionalBlock(BB)) {
                PerfFinding pf;
                pf.category = PerfCategory::L1L3Locality;
                pf.severity = PerfSeverity::Low;
                pf.rule_id = "cache/icache-bloat";
                pf.title = "Cold/error call in hot function lacks cold attribute";
                pf.function_or_type = caller_name;
                populatePerfLocation(CB, F, ctx.config, pf.file, pf.line, pf.column);
                pf.impact_score = 15u;
                pf.detail = "Call to '" + callee_demangled +
                            "' in conditional block lacks [[gnu::cold]] attribute, polluting hot I-cache";
                pf.recommendation =
                    "Mark error/cold helper with [[gnu::cold]] and the branch with [[unlikely]] to keep hot I-cache dense.";
                emitPerfFinding(ctx.perf_findings, std::move(pf), ctx.rules, &ctx.fail_build_count);
            }
        }

        void scanInstructionPerf(IrPassContext &ctx, const llvm::Function &F, const std::string &caller_name,
                                 FunctionPerfMetric &fn_metric, bool has_loops, unsigned loop_depth,
                                 llvm::Instruction &I, FunctionScanState &st) {
            if (auto *RI = llvm::dyn_cast<llvm::ReturnInst>(&I)) {
                st.return_insts.push_back(RI);
            }
            if (const auto *AI = llvm::dyn_cast<llvm::AllocaInst>(&I)) {
                if (!AI->isStaticAlloca()) {
                    emitSinglePerfFinding(
                        ctx.perf_findings, ctx.rules, &ctx.fail_build_count, TargetDomain::Cpu, "*",
                        PerfCategory::L1L3Locality, PerfSeverity::High, "abi/dynamic-alloca",
                        "Dynamic stack allocation (alloca / VLA)", caller_name, fn_metric.file,
                        fn_metric.line, 0, 70u,
                        "Non-static alloca prevents fixed stack frame layout and disables red-zone/frame optimizations",
                        "Replace dynamic alloca/VLA with fixed inline capacity + heap/arena fallback.");
                }
                llvm::TypeSize alloc_size = ctx.DL.getTypeAllocSize(AI->getAllocatedType());
                if (!alloc_size.isScalable()) {
                    uint64_t bytes = alloc_size.getFixedValue();
                    if (AI->isArrayAllocation()) {
                        if (const auto *ArrC = llvm::dyn_cast<llvm::ConstantInt>(AI->getArraySize())) {
                            bytes *= ArrC->getZExtValue();
                        }
                    }
                    if (AI->isStaticAlloca()) {
                        st.total_static_alloca_bytes += bytes;
                    }
                    fn_metric.max_stack_alloca_bytes = std::max(fn_metric.max_stack_alloca_bytes, bytes);
                    if (bytes > 4096 || (bytes > 512 && has_loops)) {
                        std::string a_file;
                        uint32_t a_line = 0, a_col = 0;
                        populatePerfLocation(&I, F, ctx.config, a_file, a_line, a_col);
                        emitSinglePerfFinding(
                            ctx.perf_findings, ctx.rules, &ctx.fail_build_count, TargetDomain::Cpu, "*",
                            PerfCategory::L1L3Locality, (bytes > 4096) ? PerfSeverity::High : PerfSeverity::Medium,
                            "cache/l1-strided-access", "Large stack allocation", caller_name, a_file, a_line, a_col,
                            (bytes > 4096) ? 75u : 45u,
                            "Stack alloca of " + std::to_string(bytes) + " bytes" +
                                (has_loops ? " in function with loops" : ""),
                            "Move large buffers to heap/arena or pre-allocated scratch storage outside hot loops.");
                    }
                }
            }
            if (llvm::isa<llvm::InvokeInst>(&I)) {
                ++st.eh_invoke_count;
                if (st.first_eh_inst == nullptr) {
                    st.first_eh_inst = &I;
                }
            } else if (llvm::isa<llvm::LandingPadInst>(&I)) {
                ++st.eh_landingpad_count;
                if (st.first_eh_inst == nullptr) {
                    st.first_eh_inst = &I;
                }
            }
            if (loop_depth == 0) {
                return;
            }
            bool is_seq_cst = false;
            if (const auto *RMW = llvm::dyn_cast<llvm::AtomicRMWInst>(&I)) {
                is_seq_cst = (RMW->getOrdering() == llvm::AtomicOrdering::SequentiallyConsistent);
            } else if (const auto *CX = llvm::dyn_cast<llvm::AtomicCmpXchgInst>(&I)) {
                is_seq_cst = (CX->getSuccessOrdering() == llvm::AtomicOrdering::SequentiallyConsistent ||
                              CX->getFailureOrdering() == llvm::AtomicOrdering::SequentiallyConsistent);
            } else if (const auto *AL = llvm::dyn_cast<llvm::LoadInst>(&I)) {
                is_seq_cst = (AL->isAtomic() && AL->getOrdering() == llvm::AtomicOrdering::SequentiallyConsistent);
            } else if (const auto *AS = llvm::dyn_cast<llvm::StoreInst>(&I)) {
                is_seq_cst = (AS->isAtomic() && AS->getOrdering() == llvm::AtomicOrdering::SequentiallyConsistent);
            }
            if (is_seq_cst) {
                std::string s_file;
                uint32_t s_line = 0, s_col = 0;
                populatePerfLocation(&I, F, ctx.config, s_file, s_line, s_col);
                emitSinglePerfFinding(
                    ctx.perf_findings, ctx.rules, &ctx.fail_build_count, TargetDomain::Cpu, "*",
                    PerfCategory::L1L3Locality, PerfSeverity::Medium, "concurrency/seq-cst-in-loop",
                    "Sequentially-consistent atomic inside loop", caller_name, s_file, s_line, s_col, 55u,
                    "memory_order_seq_cst atomic op inside loop depth " + std::to_string(loop_depth) +
                        " emits full memory barriers per iteration",
                    "Use relaxed/acquire/release ordering where sufficient, or batch updates locally outside the loop.");
            }
            if (const auto *LoadI = llvm::dyn_cast<llvm::LoadInst>(&I)) {
                const llvm::Value *ptr = LoadI->getPointerOperand()->stripPointerCasts();
                while (const auto *GEP = llvm::dyn_cast<llvm::GEPOperator>(ptr)) {
                    ptr = GEP->getPointerOperand()->stripPointerCasts();
                }
                if (llvm::isa<llvm::LoadInst>(ptr)) {
                    fn_metric.pointer_chasing_loads++;
                    if (st.first_ptr_chase_inst == nullptr) {
                        st.first_ptr_chase_inst = &I;
                    }
                }
            } else if (const auto *MI = llvm::dyn_cast<llvm::MemIntrinsic>(&I)) {
                if (llvm::isa<llvm::MemSetInst>(MI) || llvm::isa<llvm::MemCpyInst>(MI)) {
                    if (const auto *LenC = llvm::dyn_cast<llvm::ConstantInt>(MI->getLength())) {
                        const uint64_t len = LenC->getZExtValue();
                        if (len > 64) {
                            std::string m_file;
                            uint32_t m_line = 0, m_col = 0;
                            populatePerfLocation(&I, F, ctx.config, m_file, m_line, m_col);
                            emitSinglePerfFinding(
                                ctx.perf_findings, ctx.rules, &ctx.fail_build_count, TargetDomain::Cpu, "*",
                                PerfCategory::L1L3Locality, PerfSeverity::Medium, "cache/prefetch-opportunity",
                                "Bulk memory op inside loop", caller_name, m_file, m_line, m_col, 50u,
                                "llvm.mem" + std::string(llvm::isa<llvm::MemSetInst>(MI) ? "set" : "cpy") +
                                    " of " + std::to_string(len) + " bytes inside loop",
                                "Hoist invariant memset/memcpy out of the loop or use smaller cache-line-aligned writes.");
                        }
                    }
                }
            } else if (const auto *BI = llvm::dyn_cast<llvm::BranchInst>(&I)) {
                if (BI->isConditional()) {
                    fn_metric.loop_branches++;
                    if (BI->getMetadata(llvm::LLVMContext::MD_prof) == nullptr &&
                        dependsOnLoadOrCall(BI->getCondition())) {
                        fn_metric.unhinted_loop_branches++;
                    }
                }
            }
        }

    } // namespace

    llvm::PreservedAnalyses RuntimeDetectorIRPass::run(llvm::Module &M, llvm::ModuleAnalysisManager &MAM) {
        CallPatternCollector collector;
        const llvm::DataLayout &DL = M.getDataLayout();
        std::unordered_set<std::string> seen_folded_strings;
        std::vector<PerfFinding> perf_findings;
        std::vector<FunctionPerfMetric> function_metrics;
        const TraceqlConfig config = resolveTraceqlConfig(M);
        RuleRegistry rules = RuleRegistry::createDefault();
        rules.mergeFromConfig(config);
        const ThresholdsConfig &thresholds = rules.config().thresholds;
        const std::vector<AbiProfile> target_abis = rules.config().resolveTargetAbis(M.getTargetTriple().str());
        uint64_t effective_sret_limit = thresholds.max_sret_bytes;
        for (const AbiProfile &prof : target_abis) {
            effective_sret_limit = std::min<uint64_t>(effective_sret_limit, prof.max_sret_bytes);
        }
        size_t fail_build_count = 0;
        bool modified_ir = false;

        IrPassContext ctx{M,
                          DL,
                          config,
                          rules,
                          thresholds,
                          target_abis,
                          effective_sret_limit,
                          resolveAutoTraceEnabled() || config.auto_trace,
                          resolveAutoPrefetchEnabled(),
                          resolveAutoColdEnabled(),
                          resolveAutoGpuEnabled(config),
                          collector,
                          perf_findings,
                          fail_build_count,
                          seen_folded_strings,
                          modified_ir};

        llvm::FunctionAnalysisManager &FAM =
            MAM.getResult<llvm::FunctionAnalysisManagerModuleProxy>(M).getManager();
        const auto fn_annotations = collectFunctionAnnotations(M);

        for (llvm::Function &F : M) {
            if (ctx.auto_cold) {
                const llvm::StringRef raw_fn_name = F.getName();
                if ((raw_fn_name == "abort" || raw_fn_name == "fprintf" || raw_fn_name == "__cxa_throw") &&
                    !F.hasFnAttribute(llvm::Attribute::Cold) && !F.hasFnAttribute(llvm::Attribute::Hot)) {
                    F.addFnAttr(llvm::Attribute::Cold);
                    modified_ir = true;
                }
            }
            if (F.isDeclaration()) {
                continue;
            }

            const std::string caller_name = demangleFunctionName(F.getName());
            if (ctx.auto_cold && rules.isHotFunction(caller_name) &&
                !F.hasFnAttribute(llvm::Attribute::Hot) && !F.hasFnAttribute(llvm::Attribute::Cold)) {
                F.addFnAttr(llvm::Attribute::Hot);
                modified_ir = true;
            }
            const bool fn_has_inttoptr = functionHasIntToPtr(F);
            std::vector<std::pair<std::string, const llvm::Instruction *>> stack_strings;

            const auto ann_it = fn_annotations.find(&F);
            const FunctionAnnotations *fn_ann = (ann_it != fn_annotations.end()) ? &ann_it->second : nullptr;

            bool skip_perf = (fn_ann != nullptr && fn_ann->cold) ||
                             isSystemOrInternalFunction(F, caller_name, rules) ||
                             config.isSymbolExcluded(caller_name);
            llvm::LoopInfo *LI = skip_perf ? nullptr : &FAM.getResult<llvm::LoopAnalysis>(F);
            const bool has_loops = (LI != nullptr && !LI->empty());

            FunctionPerfMetric fn_metric;
            fn_metric.name = caller_name;
            fn_metric.is_hot_named = (fn_ann != nullptr && fn_ann->hot) || rules.isHotFunction(caller_name);
            if (!skip_perf) {
                const llvm::DISubprogram *SP = F.getSubprogram();
                if (SP != nullptr && !isSystemOrExcludedPath(SP->getDirectory(), SP->getFilename(), config)) {
                    fn_metric.file = SP->getFilename().str();
                    fn_metric.line = SP->getLine();
                } else {
                    uint32_t tmp_col = 0;
                    for (const llvm::BasicBlock &BB : F) {
                        for (const llvm::Instruction &Inst : BB) {
                            if (extractProjectLocation(Inst, config, fn_metric.file, fn_metric.line, tmp_col)) {
                                break;
                            }
                        }
                        if (!fn_metric.file.empty()) {
                            break;
                        }
                    }
                    if (fn_metric.file.empty() && SP != nullptr) {
                        fn_metric.file = SP->getFilename().str();
                        fn_metric.line = SP->getLine();
                    }
                }
                if (isSystemOrExcludedPath(fn_metric.file, config) ||
                    (SP != nullptr && isSystemOrExcludedPath(SP->getDirectory(), SP->getFilename(), config))) {
                    skip_perf = true;
                    LI = nullptr;
                }
            }

            if (!skip_perf) {
                checkAbiAndByValParams(ctx, F, caller_name, fn_metric, has_loops);
            }

            FunctionScanState st;
            if (fn_ann != nullptr) {
                st.ann_hot = fn_ann->hot;
                st.ann_cold = fn_ann->cold;
                st.ann_no_auto_trace = fn_ann->no_auto_trace;
                st.ann_force_trace = fn_ann->force_trace;
                st.ann_no_alloc = fn_ann->no_alloc;
                st.ann_suppressed_rules = fn_ann->suppressed_rules;
            }
            for (const llvm::Argument &Arg : F.args()) {
                if (Arg.getType()->isFPOrFPVectorTy()) {
                    ++st.fn_live_fp_values;
                }
            }

            for (llvm::BasicBlock &BB : F) {
                recoverStackStringsInBasicBlock(BB, DL, seen_folded_strings, stack_strings);
                const llvm::Loop *L = (LI != nullptr) ? LI->getLoopFor(&BB) : nullptr;
                const unsigned loop_depth = (L != nullptr) ? L->getLoopDepth() : 0u;
                fn_metric.loop_depth = std::max(fn_metric.loop_depth, loop_depth);

                for (llvm::Instruction &I : BB) {
                    if (!skip_perf) {
                        scanInstructionPerf(ctx, F, caller_name, fn_metric, has_loops, loop_depth, I, st);
                    }
                    const auto *CB = llvm::dyn_cast<llvm::CallBase>(&I);
                    if (CB == nullptr) {
                        continue;
                    }
                    if (!skip_perf && !CB->isInlineAsm()) {
                        if (loop_depth > 0) {
                            checkCallSretInLoop(ctx, F, caller_name, CB, loop_depth);
                        }
                        st.fn_has_non_asm_call = true;
                        if (CB->isIndirectCall()) {
                            st.fn_has_legacy_sse_or_ext_call = true;
                            if (loop_depth > 0) {
                                fn_metric.indirect_calls_in_loops++;
                                std::string c_file;
                                uint32_t c_line = 0, c_col = 0;
                                populatePerfLocation(&I, F, config, c_file, c_line, c_col);
                                emitSinglePerfFinding(
                                    perf_findings, rules, &fail_build_count, TargetDomain::Cpu, "*",
                                    PerfCategory::BranchMispredict, PerfSeverity::High, "branch/mispredict-loop",
                                    "Indirect call inside loop", caller_name, c_file, c_line, c_col, 75u,
                                    "Indirect call inside loop depth " + std::to_string(loop_depth) +
                                        " risks BTB misprediction and I-cache misses",
                                    "Devirtualize, hoist function-pointer dispatch out of the loop, or use static polymorphism.");
                            }
                        } else if (const llvm::Function *CalleeF = CB->getCalledFunction()) {
                            const llvm::StringRef callee_raw = CalleeF->getName();
                            const std::string callee_demangled = demangleFunctionName(callee_raw);
                            checkGpuAndSocCallSite(ctx, F, caller_name, fn_metric, CB, callee_raw, callee_demangled,
                                                   loop_depth, has_loops, st);
                            scanDirectCallPatternRules(ctx, F, caller_name, fn_metric, BB, CB, CalleeF, callee_raw,
                                                       callee_demangled, loop_depth, has_loops, st);
                        }
                    }
                    inspectSecurityCallSite(ctx, F, caller_name, CB, fn_has_inttoptr);
                }
            }

            for (const auto &[decoded, inst] : stack_strings) {
                CallPatternRecord rec;
                rec.caller_function = caller_name;
                rec.kind = "ir_folded_string";
                rec.symbol = "<ir_folded_string>";
                rec.behavior_category = "Benign";
                rec.behavior_tags = {"ir-folded-stack-string"};
                rec.risk_score = 0;
                rec.arg_literals = {decoded};
                if (inst != nullptr) {
                    populateDebugLocation(*inst, rec);
                }
                collector.add(std::move(rec));
            }

            if (!skip_perf) {
                const size_t pf_start = perf_findings.size();
                checkFunctionPostAbiAndPlatform(ctx, F, caller_name, fn_metric, has_loops, st);
                if (fn_metric.pointer_chasing_loads > 0) {
                    std::string p_file;
                    uint32_t p_line = 0, p_col = 0;
                    populatePerfLocation(st.first_ptr_chase_inst, F, config, p_file, p_line, p_col);
                    emitSinglePerfFinding(
                        perf_findings, rules, &fail_build_count, TargetDomain::Cpu, "*",
                        PerfCategory::L1L3Locality,
                        (fn_metric.pointer_chasing_loads >= thresholds.pointer_chasing_high_loads)
                            ? PerfSeverity::High
                            : PerfSeverity::Medium,
                        "cache/pointer-chasing", "Pointer chasing in loop", caller_name, p_file, p_line, p_col,
                        std::min<uint32_t>(85u, 45u + fn_metric.pointer_chasing_loads * 10u),
                        std::to_string(fn_metric.pointer_chasing_loads) +
                            " dependent pointer-chasing load(s) inside loop(s)",
                        "Flatten indirection into contiguous arrays/SoA or prefetch ahead of dependent loads.");
                }
                if (fn_metric.unhinted_loop_branches >= thresholds.unhinted_loop_branches_warn) {
                    const bool is_high_br =
                        (fn_metric.unhinted_loop_branches >= thresholds.unhinted_loop_branches_high);
                    emitSinglePerfFinding(
                        perf_findings, rules, &fail_build_count, TargetDomain::Cpu, "*",
                        PerfCategory::BranchMispredict,
                        is_high_br ? PerfSeverity::High : PerfSeverity::Medium,
                        "branch/unpredictable-hot", "Unhinted data-dependent branches in loop", caller_name,
                        fn_metric.file, fn_metric.line, 0, is_high_br ? 70u : 45u,
                        std::to_string(fn_metric.unhinted_loop_branches) +
                            " unhinted data-dependent conditional branches inside loop(s)",
                        "Add [[likely]]/[[unlikely]] hints, branchless select, or sort/partition data by predicate.");
                }
                if (LI != nullptr && !LI->empty()) {
                    llvm::ScalarEvolution &SE = FAM.getResult<llvm::ScalarEvolutionAnalysis>(F);
                    llvm::LoopAccessInfoManager &LAM = FAM.getResult<llvm::LoopAccessAnalysis>(F);
                    for (llvm::Loop *L : LI->getLoopsInPreorder()) {
                        if (!L->isInnermost()) {
                            continue;
                        }
                        checkInnermostLoopPerfAndCache(ctx, F, caller_name, fn_metric, L, SE, LAM, st);
                    }
                }
                applyFunctionInstrumentation(ctx, F, caller_name, fn_metric, st);
                if (!ctx.auto_trace && !fn_metric.has_trace_zone &&
                    (fn_metric.loop_depth > 0 || fn_metric.is_hot_named || fn_metric.hot_alloc_sites > 0)) {
                    emitSinglePerfFinding(
                        perf_findings, rules, &fail_build_count, TargetDomain::Any, "*",
                        PerfCategory::TraceCoverage, PerfSeverity::Low, "trace/missing-hot-zone",
                        "Hot/looping function lacks trace zone", caller_name, fn_metric.file, fn_metric.line, 0,
                        15u, "Non-trivial hot/looping function has no Tracy/TraceQL instrumentation",
                        "Add ZoneScoped or enable -traceql-auto-trace for automatic zone instrumentation.");
                }
                if (fn_ann != nullptr && fn_ann->max_stack_bytes > 0 &&
                    st.total_static_alloca_bytes > fn_ann->max_stack_bytes) {
                    emitSinglePerfFinding(
                        perf_findings, rules, &fail_build_count, TargetDomain::Cpu, "*",
                        PerfCategory::L1L3Locality, PerfSeverity::Critical, "perf/stack-budget-exceeded",
                        "Function exceeded traceql::max_stack budget", caller_name, fn_metric.file, fn_metric.line,
                        0, 95u,
                        "Static stack alloca " + std::to_string(st.total_static_alloca_bytes) +
                            "B exceeds traceql::max_stack:" + std::to_string(fn_ann->max_stack_bytes) + "B.",
                        "Move large buffers to heap/arena or static scratch storage.");
                }
                if (fn_ann != nullptr && fn_ann->max_icache_bytes > 0) {
                    uint64_t est_bytes = 0;
                    for (const llvm::BasicBlock &BB : F) {
                        for (const llvm::Instruction &I : BB) {
                            if (!I.isDebugOrPseudoInst()) {
                                est_bytes += 4u;
                            }
                        }
                    }
                    if (est_bytes > fn_ann->max_icache_bytes) {
                        emitSinglePerfFinding(
                            perf_findings, rules, &fail_build_count, TargetDomain::Cpu, "*",
                            PerfCategory::L1L3Locality, PerfSeverity::Critical, "perf/icache-budget-exceeded",
                            "Function exceeded traceql::max_icache budget", caller_name, fn_metric.file,
                            fn_metric.line, 0, 90u,
                            "Estimated code size ~" + std::to_string(est_bytes) +
                                "B exceeds traceql::max_icache:" + std::to_string(fn_ann->max_icache_bytes) + "B.",
                            "Outline cold branches or split the function to keep it within L1 I-cache.");
                    }
                }
                if (fn_ann != nullptr && !fn_ann->suppressed_rules.empty()) {
                    perf_findings.erase(
                        std::remove_if(perf_findings.begin() + static_cast<std::ptrdiff_t>(pf_start),
                                       perf_findings.end(),
                                       [&](const PerfFinding &pf) { return fn_ann->isRuleSuppressed(pf.rule_id); }),
                        perf_findings.end());
                }
                function_metrics.push_back(std::move(fn_metric));
            }
        }

        collectGlobalSecurityFindings(ctx);

        const InterposeConfig interpose_cfg = resolveInterposeConfig(M, TraceqlConfigPath.getValue());
        if (interpose_cfg.enabled && !interpose_cfg.rewrites.empty()) {
            const IrInterposeStats istats = applyIrInterposition(M, interpose_cfg);
            if (istats.calls_rewritten > 0) {
                modified_ir = true;
            }
        }

        const std::string out_path = resolveOutputPath();
        if (!out_path.empty()) {
            if (!writeIrTelemetryJson(out_path, collector, perf_findings, function_metrics, fail_build_count)) {
                llvm::errs() << "[traceql-ir] failed to write JSON output to: " << out_path << "\n";
            }
        }
        if (resolveWarnEnabled()) {
            for (const CallPatternRecord &rec : collector.records()) {
                if (rec.risk_score >= thresholds.security_warn_risk_score) {
                    llvm::errs() << "[traceql-ir] risk=" << rec.risk_score << " category=" << rec.behavior_category
                                 << " kind=" << rec.kind << " symbol=" << rec.symbol
                                 << " caller=" << rec.caller_function;
                    if (!rec.source_file.empty() || rec.line != 0) {
                        llvm::errs() << " (" << rec.source_file << ":" << rec.line << ":" << rec.column << ")";
                    }
                    llvm::errs() << "\n";
                }
            }
        }
        return modified_ir ? llvm::PreservedAnalyses::none() : llvm::PreservedAnalyses::all();
    }

} // namespace traceql

extern "C" LLVM_ATTRIBUTE_WEAK ::llvm::PassPluginLibraryInfo llvmGetPassPluginInfo() {
    return {LLVM_PLUGIN_API_VERSION, "TraceQLIR", LLVM_VERSION_STRING, [](llvm::PassBuilder &PB) {
                PB.registerPipelineStartEPCallback([](llvm::ModulePassManager &MPM, llvm::OptimizationLevel Level) {
                    if (Level == llvm::OptimizationLevel::O0) {
                        MPM.addPass(traceql::RuntimeDetectorIRPass());
                    }
                });
                PB.registerOptimizerLastEPCallback(
                    [](llvm::ModulePassManager &MPM, llvm::OptimizationLevel Level, llvm::ThinOrFullLTOPhase) {
                        if (Level != llvm::OptimizationLevel::O0) {
                            MPM.addPass(traceql::RuntimeDetectorIRPass());
                        }
                    });
                PB.registerPipelineParsingCallback([](llvm::StringRef Name, llvm::ModulePassManager &MPM,
                                                      llvm::ArrayRef<llvm::PassBuilder::PipelineElement>) {
                    if (Name == "traceql-ir") {
                        MPM.addPass(traceql::RuntimeDetectorIRPass());
                        return true;
                    }
                    return false;
                });
            }};
}
