#include "traceql_ir/ir_pass.h"
#include "traceql_analysis/behavior_classifier.h"
#include "traceql_analysis/entropy_analyzer.h"
#include "traceql_analysis/perf_analyzer.h"
#include "traceql_base/rule_registry.h"
#include "traceql_base/traceql_config.h"
#include "traceql_ir/ir_asm_classifier.h"
#include "traceql_patterns/call_pattern.h"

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
#include <cctype>
#include <cstdint>
#include <cstdlib>
#include <fstream>
#include <map>
#include <nlohmann/json.hpp>
#include <string>
#include <string_view>
#include <unordered_set>
#include <utility>
#include <vector>

namespace traceql {

    namespace {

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

        bool isEnvTruthy(const char *value) noexcept {
            if (value == nullptr || *value == '\0') {
                return false;
            }
            const std::string_view sv(value);
            if (sv == "0" || sv == "false" || sv == "FALSE" || sv == "off" || sv == "OFF" || sv == "no") {
                return false;
            }
            return true;
        }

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
            if (RuntimeDetectorIrWarn) {
                return true;
            }
            return isEnvTruthy(std::getenv("TRACEQL_IR_WARN"));
        }

        bool resolveAutoTraceEnabled() noexcept {
            if (TraceqlAutoTrace) {
                return true;
            }
            return isEnvTruthy(std::getenv("TRACEQL_AUTO_TRACE"));
        }

        bool resolveAutoPrefetchEnabled() noexcept {
            if (TraceqlAutoPrefetch) {
                return true;
            }
            return isEnvTruthy(std::getenv("TRACEQL_AUTO_PREFETCH"));
        }

        bool resolveAutoColdEnabled() noexcept {
            if (TraceqlAutoCold) {
                return true;
            }
            return isEnvTruthy(std::getenv("TRACEQL_AUTO_COLD"));
        }

        bool resolveAutoGpuEnabled(const TraceqlConfig &config) noexcept {
            if (TraceqlAutoGpu || config.auto_gpu) {
                return true;
            }
            return isEnvTruthy(std::getenv("TRACEQL_AUTO_GPU"));
        }

        std::string shortCalleeName(std::string_view demangled) {
            const size_t paren = demangled.find('(');
            if (paren != std::string_view::npos) {
                return std::string(demangled.substr(0, paren));
            }
            return std::string(demangled);
        }

        bool isSystemOrInternalFunction(const llvm::Function &F, std::string_view demangled,
                                        const RuleRegistry &rules) noexcept {
            return F.isIntrinsic() || rules.isSystemFunction(F.getName(), demangled);
        }

        bool dependsOnLoadOrCall(const llvm::Value *V, int depth = 0) {
            if (V == nullptr || depth > 4) {
                return false;
            }
            if (llvm::isa<llvm::LoadInst>(V) || llvm::isa<llvm::CallBase>(V)) {
                return true;
            }
            if (const auto *CI = llvm::dyn_cast<llvm::CmpInst>(V)) {
                return dependsOnLoadOrCall(CI->getOperand(0), depth + 1) ||
                       dependsOnLoadOrCall(CI->getOperand(1), depth + 1);
            }
            if (const auto *Cast = llvm::dyn_cast<llvm::CastInst>(V)) {
                return dependsOnLoadOrCall(Cast->getOperand(0), depth + 1);
            }
            if (const auto *UO = llvm::dyn_cast<llvm::UnaryOperator>(V)) {
                return dependsOnLoadOrCall(UO->getOperand(0), depth + 1);
            }
            if (const auto *BO = llvm::dyn_cast<llvm::BinaryOperator>(V)) {
                return dependsOnLoadOrCall(BO->getOperand(0), depth + 1) ||
                       dependsOnLoadOrCall(BO->getOperand(1), depth + 1);
            }
            return false;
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

        bool isSystemOrExcludedPath(llvm::StringRef dir, llvm::StringRef file, const TraceqlConfig &config) {
            if (config.isPathExcluded(std::string_view(dir.data(), dir.size())) ||
                config.isPathExcluded(std::string_view(file.data(), file.size()))) {
                return true;
            }
            if (!dir.empty() && !file.empty()) {
                std::string combined;
                combined.reserve(dir.size() + 1 + file.size());
                combined.append(dir.data(), dir.size());
                if (dir.back() != '/' && file.front() != '/') {
                    combined.push_back('/');
                }
                combined.append(file.data(), file.size());
                return config.isPathExcluded(combined);
            }
            return false;
        }

        bool isSystemOrExcludedPath(llvm::StringRef file, const TraceqlConfig &config) {
            return isSystemOrExcludedPath(llvm::StringRef{}, file, config);
        }

        bool extractProjectLocation(const llvm::Instruction &I, const TraceqlConfig &config, std::string &file,
                                    uint32_t &line, uint32_t &col) {
            const llvm::DILocation *innermost = I.getDebugLoc().get();
            if (innermost == nullptr) {
                return false;
            }
            const llvm::DILocation *chosen = innermost;
            for (const llvm::DILocation *DL = innermost; DL != nullptr; DL = DL->getInlinedAt()) {
                const llvm::StringRef dir = DL->getDirectory();
                const llvm::StringRef fname = DL->getFilename();
                if (!fname.empty() && !isSystemOrExcludedPath(dir, fname, config)) {
                    chosen = DL;
                    break;
                }
            }
            file = chosen->getFilename().str();
            line = chosen->getLine();
            col = chosen->getColumn();
            return true;
        }

        bool isColdErrorCalleeName(llvm::StringRef raw_name, std::string_view demangled_name) noexcept {
            if (raw_name == "abort" || raw_name == "fprintf" || raw_name == "__cxa_throw" ||
                raw_name == "throw" || raw_name.contains("throw")) {
                return true;
            }
            return demangled_name.find("throw") != std::string_view::npos;
        }

        bool isConditionalBlock(const llvm::BasicBlock &BB) {
            if (BB.isEntryBlock()) {
                return false;
            }
            for (const llvm::BasicBlock *Pred : llvm::predecessors(&BB)) {
                const llvm::Instruction *Term = Pred->getTerminator();
                if (const auto *BI = llvm::dyn_cast_or_null<llvm::BranchInst>(Term)) {
                    if (BI->isConditional()) {
                        return true;
                    }
                } else if (llvm::isa_and_nonnull<llvm::SwitchInst>(Term)) {
                    return true;
                }
            }
            return false;
        }

        bool hasLoopVectorizedMetadata(const llvm::Loop *L) {
            if (L == nullptr) {
                return false;
            }
            const llvm::MDNode *LoopID = L->getLoopID();
            if (LoopID == nullptr) {
                return false;
            }
            for (unsigned i = 1; i < LoopID->getNumOperands(); ++i) {
                const auto *MD = llvm::dyn_cast<llvm::MDNode>(LoopID->getOperand(i));
                if (MD == nullptr || MD->getNumOperands() == 0) {
                    continue;
                }
                if (const auto *Name = llvm::dyn_cast<llvm::MDString>(MD->getOperand(0))) {
                    if (Name->getString() == "llvm.loop.isvectorized") {
                        if (MD->getNumOperands() >= 2) {
                            if (const auto *CI =
                                    llvm::mdconst::dyn_extract_or_null<llvm::ConstantInt>(MD->getOperand(1))) {
                                return !CI->isZero();
                            }
                        }
                        return true;
                    }
                }
            }
            return false;
        }

        void populatePerfLocation(const llvm::Instruction *I, const llvm::Function &F, const TraceqlConfig &config,
                                  std::string &file, uint32_t &line, uint32_t &col) {
            if (I != nullptr && extractProjectLocation(*I, config, file, line, col)) {
                if (!file.empty()) {
                    return;
                }
            }
            if (const llvm::DISubprogram *SP = F.getSubprogram()) {
                file = SP->getFilename().str();
                if (line == 0) {
                    line = SP->getLine();
                }
            }
        }

        PerfSeverity mapConfigSeverity(std::string_view sev) noexcept {
            std::string lower;
            lower.reserve(sev.size());
            for (const unsigned char c : sev) {
                lower.push_back(static_cast<char>(std::tolower(c)));
            }
            if (lower == "info") {
                return PerfSeverity::Info;
            }
            if (lower == "low") {
                return PerfSeverity::Low;
            }
            if (lower == "warn" || lower == "warning" || lower == "medium") {
                return PerfSeverity::Medium;
            }
            if (lower == "error" || lower == "high") {
                return PerfSeverity::High;
            }
            if (lower == "critical") {
                return PerfSeverity::Critical;
            }
            return PerfSeverity::Medium;
        }

        void emitPerfFinding(std::vector<PerfFinding> &out, PerfFinding pf, const RuleRegistry &rules,
                             size_t *fail_build_count = nullptr,
                             TargetDomain domain = TargetDomain::Any,
                             std::string_view target = "*") {
            if (!rules.isRuleActiveForTargets(pf.rule_id, domain, target)) {
                return;
            }
            const std::string_view default_sev = perfSeverityName(pf.severity);
            const std::string_view eff_sev = rules.effectiveSeverity(pf.rule_id, default_sev);
            if (eff_sev == "off" || eff_sev == "none") {
                return;
            }
            pf.severity = mapConfigSeverity(eff_sev);
            if (fail_build_count != nullptr && rules.shouldFailBuild(eff_sev)) {
                ++(*fail_build_count);
            }
            out.push_back(std::move(pf));
        }

        bool hasTargetFeature(const llvm::Function &F, llvm::StringRef feat) {
            if (!F.hasFnAttribute("target-features")) {
                return false;
            }
            const llvm::StringRef tf = F.getFnAttribute("target-features").getValueAsString();
            size_t pos = 0;
            while (pos < tf.size()) {
                const size_t comma = tf.find(',', pos);
                const llvm::StringRef tok =
                    (comma == llvm::StringRef::npos) ? tf.substr(pos) : tf.substr(pos, comma - pos);
                if (tok == feat) {
                    return true;
                }
                if (comma == llvm::StringRef::npos) {
                    break;
                }
                pos = comma + 1;
            }
            return false;
        }

        bool isSharedPtrRefcountCall(llvm::StringRef raw, std::string_view demangled) noexcept {
            return raw.contains("_M_add_ref_copy") || raw.contains("_M_release") ||
                   raw.contains("_Sp_counted_base") || raw.contains("__shared_weak_count") ||
                   demangled.find("_Sp_counted_base") != std::string_view::npos ||
                   demangled.find("__shared_weak_count") != std::string_view::npos;
        }

        bool isStdFunctionCall(std::string_view demangled) noexcept {
            return demangled.find("std::function<") != std::string_view::npos ||
                   demangled.find("std::__1::function<") != std::string_view::npos;
        }

        bool isVtableIndirectLoad(const llvm::Value *called_op) {
            const llvm::Value *V = called_op->stripPointerCasts();
            const auto *LI1 = llvm::dyn_cast<llvm::LoadInst>(V);
            if (LI1 == nullptr) {
                return false;
            }
            const llvm::Value *ptr = LI1->getPointerOperand()->stripPointerCasts();
            for (int step = 0; step < 3; ++step) {
                if (const auto *GEP = llvm::dyn_cast<llvm::GEPOperator>(ptr)) {
                    ptr = GEP->getPointerOperand()->stripPointerCasts();
                } else {
                    break;
                }
            }
            return llvm::isa<llvm::LoadInst>(ptr);
        }

        bool isLowerSubstring(std::string_view haystack, std::string_view needle) noexcept {
            if (needle.empty() || haystack.size() < needle.size()) {
                return false;
            }
            for (size_t i = 0; i + needle.size() <= haystack.size(); ++i) {
                bool match = true;
                for (size_t j = 0; j < needle.size(); ++j) {
                    const char hc = static_cast<char>(std::tolower(static_cast<unsigned char>(haystack[i + j])));
                    if (hc != needle[j]) {
                        match = false;
                        break;
                    }
                }
                if (match) {
                    return true;
                }
            }
            return false;
        }

        bool asmModifiesRsp(llvm::StringRef asm_str, llvm::StringRef constraints) noexcept {
            if (constraints.contains("~{rsp}") || constraints.contains("~{sp}")) {
                return true;
            }
            return asm_str.contains("%rsp") || asm_str.contains("rsp,") || asm_str.contains("sub rsp") ||
                   asm_str.contains("add rsp");
        }

        bool asmTouchesPartialReg(llvm::StringRef asm_str) noexcept {
            return asm_str.contains("%al") || asm_str.contains("%ah") || asm_str.contains("%ax") ||
                   asm_str.contains("%bl") || asm_str.contains("%bh") || asm_str.contains("%bx") ||
                   asm_str.contains("%cl") || asm_str.contains("%ch") || asm_str.contains("%cx") ||
                   asm_str.contains("%dl") || asm_str.contains("%dh") || asm_str.contains("%dx");
        }

        bool isCallToPauseOrSleep(llvm::StringRef raw, std::string_view demangled) noexcept {
            if (raw == "llvm.x86.sse2.pause" || raw == "llvm.aarch64.hint" || raw == "sched_yield" ||
                raw == "nanosleep" || raw == "usleep" || raw == "sleep" || raw == "syscall" ||
                raw.contains("futex") || (raw.contains("atomic") && raw.contains("wait"))) {
                return true;
            }
            return isLowerSubstring(demangled, "yield") || isLowerSubstring(demangled, "sleep") ||
                   isLowerSubstring(demangled, "futex") || isLowerSubstring(demangled, "wait(");
        }

        bool hasUnderAlignedAllocaArg(const llvm::CallBase *CB, uint64_t required_align) {
            for (unsigned i = 0; i < CB->arg_size(); ++i) {
                const llvm::Value *arg = CB->getArgOperand(i)->stripPointerCasts();
                if (const auto *AI = llvm::dyn_cast<llvm::AllocaInst>(arg)) {
                    if (AI->getAlign().value() < required_align) {
                        return true;
                    }
                }
            }
            return false;
        }

        void emitSinglePerfFinding(std::vector<PerfFinding> &out, const RuleRegistry &rules,
                                   size_t *fail_build_count, TargetDomain domain, std::string_view target,
                                   PerfCategory cat, PerfSeverity sev, std::string rule_id, std::string title,
                                   const std::string &caller_name, const std::string &file, uint32_t line,
                                   uint32_t col, uint32_t impact, std::string detail, std::string rec) {
            PerfFinding pf;
            pf.category = cat;
            pf.severity = sev;
            pf.rule_id = std::move(rule_id);
            pf.title = std::move(title);
            pf.function_or_type = caller_name;
            pf.file = file;
            pf.line = line;
            pf.column = col;
            pf.impact_score = impact;
            pf.detail = std::move(detail);
            pf.recommendation = std::move(rec);
            emitPerfFinding(out, std::move(pf), rules, fail_build_count, domain, target);
        }

        bool isCxxMethodName(std::string_view demangled) noexcept {
            const size_t paren = demangled.find('(');
            const std::string_view base = (paren != std::string_view::npos) ? demangled.substr(0, paren) : demangled;
            const size_t sep = base.rfind("::");
            if (sep == std::string_view::npos) {
                return false;
            }
            const std::string_view member = base.substr(sep + 2);
            if (member.empty()) {
                return false;
            }
            // Exclude obvious free-function namespaces / non-member names only weakly;
            // callers should also check that the candidate `this` arg is a pointer.
            return base.find("(anonymous namespace)") == std::string_view::npos || sep > base.find(")::");
        }

        bool hasFlushToZeroDenormalAttr(const llvm::Function &F) {
            if (!F.hasFnAttribute("denormal-fp-math")) {
                return false;
            }
            const llvm::StringRef val = F.getFnAttribute("denormal-fp-math").getValueAsString();
            return val == "preserve-sign" || val == "positive-zero" ||
                   val.starts_with("preserve-sign,") || val.starts_with("positive-zero,");
        }

        bool isFpTranscendentalLibcall(llvm::StringRef name) noexcept {
            if (name.starts_with("llvm.")) {
                name = name.drop_front(5);
                if (const size_t dot = name.find('.'); dot != llvm::StringRef::npos) {
                    name = name.substr(0, dot);
                }
            }
            if (name.size() > 1 && (name.back() == 'f' || name.back() == 'l')) {
                const llvm::StringRef stem = name.drop_back(1);
                if (stem == "sin" || stem == "cos" || stem == "tan" || stem == "pow" || stem == "exp" ||
                    stem == "log" || stem == "fmod" || stem == "exp2" || stem == "log2" || stem == "log10") {
                    return true;
                }
            }
            return name == "sin" || name == "cos" || name == "tan" || name == "pow" || name == "exp" ||
                   name == "log" || name == "fmod" || name == "exp2" || name == "log2" || name == "log10";
        }

        bool phiFeedsValue(const llvm::PHINode *Phi, const llvm::Value *V, int depth = 0) {
            if (V == nullptr || depth > 4) {
                return false;
            }
            if (V == Phi) {
                return true;
            }
            if (const auto *BO = llvm::dyn_cast<llvm::BinaryOperator>(V)) {
                return phiFeedsValue(Phi, BO->getOperand(0), depth + 1) ||
                       phiFeedsValue(Phi, BO->getOperand(1), depth + 1);
            }
            if (const auto *Sel = llvm::dyn_cast<llvm::SelectInst>(V)) {
                return phiFeedsValue(Phi, Sel->getTrueValue(), depth + 1) ||
                       phiFeedsValue(Phi, Sel->getFalseValue(), depth + 1);
            }
            if (const auto *Cast = llvm::dyn_cast<llvm::CastInst>(V)) {
                return phiFeedsValue(Phi, Cast->getOperand(0), depth + 1);
            }
            return false;
        }

        bool traceLoadedPointerIsDataUse(const llvm::LoadInst *PtrLoad, const llvm::Function &F,
                                         bool &recursive_walk) {
            llvm::SmallVector<const llvm::Value *, 16> worklist;
            llvm::SmallPtrSet<const llvm::Value *, 32> visited;
            worklist.push_back(PtrLoad);
            visited.insert(PtrLoad);

            bool dereferenced_data = false;
            bool reaches_indirect_callee = false;

            while (!worklist.empty()) {
                const llvm::Value *Cur = worklist.pop_back_val();
                for (const llvm::User *U : Cur->users()) {
                    if (const auto *CBU = llvm::dyn_cast<llvm::CallBase>(U)) {
                        // Function-pointer/delegate tables: the loaded pointer is only the callee (code).
                        if (CBU->getCalledOperand() == Cur) {
                            reaches_indirect_callee = true;
                            continue;
                        }
                        if (CBU->getCalledFunction() == &F) {
                            recursive_walk = true;
                        }
                        dereferenced_data = true;
                    } else if (const auto *LU = llvm::dyn_cast<llvm::LoadInst>(U)) {
                        if (LU->getPointerOperand() == Cur) {
                            dereferenced_data = true;
                        }
                    } else if (const auto *SU = llvm::dyn_cast<llvm::StoreInst>(U)) {
                        if (SU->getPointerOperand() == Cur) {
                            dereferenced_data = true;
                        }
                    } else if (const auto *GU = llvm::dyn_cast<llvm::GetElementPtrInst>(U)) {
                        if (GU->getPointerOperand() == Cur) {
                            if (visited.insert(GU).second && visited.size() < 64) {
                                worklist.push_back(GU);
                            }
                        }
                    } else if (llvm::isa<llvm::PHINode>(U) || llvm::isa<llvm::SelectInst>(U) ||
                               llvm::isa<llvm::BitCastInst>(U) || llvm::isa<llvm::AddrSpaceCastInst>(U)) {
                        if (visited.insert(U).second && visited.size() < 64) {
                            worklist.push_back(U);
                        }
                    }
                }
            }

            if (reaches_indirect_callee && !dereferenced_data) {
                return false;
            }
            return dereferenced_data;
        }

        bool writeIrTelemetryJson(const std::string &path, const CallPatternCollector &collector,
                                  const std::vector<PerfFinding> &perf_findings,
                                  const std::vector<FunctionPerfMetric> &function_metrics,
                                  size_t fail_build_count) {
            nlohmann::json doc = nlohmann::json::parse(collector.toJson(), nullptr, false);
            if (doc.is_discarded() || !doc.is_object()) {
                return collector.writeJsonFile(path);
            }

            nlohmann::json findings_arr = nlohmann::json::array();
            for (const PerfFinding &pf : perf_findings) {
                findings_arr.push_back(pf.toJson());
            }
            doc["perf_findings"] = std::move(findings_arr);

            nlohmann::json metrics_arr = nlohmann::json::array();
            for (const FunctionPerfMetric &fm : function_metrics) {
                metrics_arr.push_back(fm.toJson());
            }
            doc["function_metrics"] = std::move(metrics_arr);
            doc["fail_build_count"] = fail_build_count;

            std::ofstream out(path);
            if (!out.is_open()) {
                return false;
            }
            out << doc.dump(2) << '\n';
            return out.good();
        }

        std::string demangleFunctionName(llvm::StringRef mangled) {
            if (mangled.empty()) {
                return "<unknown>";
            }
            return llvm::demangle(mangled.str());
        }

        bool isIntToPtrValue(const llvm::Value *val) {
            if (val == nullptr) {
                return false;
            }
            const llvm::Value *stripped = val->stripPointerCasts();
            if (llvm::isa<llvm::IntToPtrInst>(stripped)) {
                return true;
            }
            if (const auto *CE = llvm::dyn_cast<llvm::ConstantExpr>(stripped)) {
                return CE->getOpcode() == llvm::Instruction::IntToPtr;
            }
            return false;
        }

        bool functionHasIntToPtr(const llvm::Function &F) {
            for (const llvm::BasicBlock &BB : F) {
                for (const llvm::Instruction &I : BB) {
                    if (llvm::isa<llvm::IntToPtrInst>(&I)) {
                        return true;
                    }
                    for (const llvm::Use &U : I.operands()) {
                        if (isIntToPtrValue(U.get())) {
                            return true;
                        }
                    }
                }
            }
            return false;
        }

        void populateDebugLocation(const llvm::Instruction &I, CallPatternRecord &rec) {
            const llvm::DebugLoc &DL = I.getDebugLoc();
            if (!DL) {
                return;
            }
            rec.line = DL.getLine();
            rec.column = DL.getCol();
            if (const auto *Scope = llvm::dyn_cast_or_null<llvm::DIScope>(DL.getScope())) {
                rec.source_file = Scope->getFilename().str();
            }
        }

        void appendUniqueFunction(const llvm::Function *F, llvm::SmallVectorImpl<const llvm::Function *> &out) {
            if (F == nullptr || out.size() >= 16) {
                return;
            }
            for (const llvm::Function *existing : out) {
                if (existing == F) {
                    return;
                }
            }
            out.push_back(F);
        }

        void collectFunctionsFromConstant(const llvm::Constant *C, llvm::SmallVectorImpl<const llvm::Function *> &out,
                                          int depth = 0) {
            if (C == nullptr || depth > 3 || out.size() >= 16) {
                return;
            }
            const llvm::Value *stripped = C->stripPointerCasts();
            if (const auto *F = llvm::dyn_cast<llvm::Function>(stripped)) {
                appendUniqueFunction(F, out);
                return;
            }
            if (const auto *GA = llvm::dyn_cast<llvm::GlobalAlias>(stripped)) {
                if (const auto *Aliasee = GA->getAliasee()) {
                    collectFunctionsFromConstant(Aliasee, out, depth + 1);
                }
                return;
            }
            if (llvm::isa<llvm::ConstantArray>(stripped) || llvm::isa<llvm::ConstantStruct>(stripped)) {
                const auto *Agg = llvm::cast<llvm::Constant>(stripped);
                const unsigned n = std::min<unsigned>(Agg->getNumOperands(), 32u);
                for (unsigned i = 0; i < n && out.size() < 16; ++i) {
                    if (const auto *Elem = llvm::dyn_cast<llvm::Constant>(Agg->getOperand(i))) {
                        collectFunctionsFromConstant(Elem, out, depth + 1);
                    }
                }
            }
        }

        void resolveIrIndirectTargetsImpl(const llvm::Value *callee_val,
                                          llvm::SmallVectorImpl<const llvm::Function *> &out,
                                          llvm::SmallPtrSetImpl<const llvm::Value *> &visited, int depth) {
            if (callee_val == nullptr || depth > 4 || out.size() >= 16) {
                return;
            }
            const llvm::Value *V = callee_val->stripPointerCasts();
            if (!visited.insert(V).second) {
                return;
            }

            if (const auto *F = llvm::dyn_cast<llvm::Function>(V)) {
                appendUniqueFunction(F, out);
                return;
            }
            if (const auto *GA = llvm::dyn_cast<llvm::GlobalAlias>(V)) {
                resolveIrIndirectTargetsImpl(GA->getAliasee(), out, visited, depth + 1);
                return;
            }
            if (const auto *Sel = llvm::dyn_cast<llvm::SelectInst>(V)) {
                resolveIrIndirectTargetsImpl(Sel->getTrueValue(), out, visited, depth + 1);
                resolveIrIndirectTargetsImpl(Sel->getFalseValue(), out, visited, depth + 1);
                return;
            }
            if (const auto *Phi = llvm::dyn_cast<llvm::PHINode>(V)) {
                const unsigned n = std::min<unsigned>(Phi->getNumIncomingValues(), 8u);
                for (unsigned i = 0; i < n && out.size() < 16; ++i) {
                    resolveIrIndirectTargetsImpl(Phi->getIncomingValue(i), out, visited, depth + 1);
                }
                return;
            }
            if (const auto *LI = llvm::dyn_cast<llvm::LoadInst>(V)) {
                const llvm::Value *ptr = LI->getPointerOperand()->stripPointerCasts();
                for (int step = 0; step < 4; ++step) {
                    if (const auto *GEP = llvm::dyn_cast<llvm::GEPOperator>(ptr)) {
                        ptr = GEP->getPointerOperand()->stripPointerCasts();
                    } else {
                        break;
                    }
                }
                if (const auto *GV = llvm::dyn_cast<llvm::GlobalVariable>(ptr)) {
                    if (GV->hasInitializer() && GV->isConstant()) {
                        collectFunctionsFromConstant(GV->getInitializer(), out, 0);
                    }
                }
            }
        }

        void resolveIrIndirectTargets(const llvm::Value *callee_val, llvm::SmallVectorImpl<const llvm::Function *> &out,
                                      int depth = 0) {
            llvm::SmallPtrSet<const llvm::Value *, 16> visited;
            resolveIrIndirectTargetsImpl(callee_val, out, visited, depth);
        }

        std::string extractPrintableLiteralFromConstant(const llvm::Constant *C, int depth = 0) {
            if (C == nullptr || depth > 2) {
                return {};
            }
            if (const auto *CDS = llvm::dyn_cast<llvm::ConstantDataSequential>(C)) {
                if (CDS->getElementByteSize() != 1) {
                    return {};
                }
                llvm::StringRef raw = CDS->getRawDataValues();
                while (!raw.empty() && raw.back() == '\0') {
                    raw = raw.drop_back(1);
                }
                if (raw.size() < 2 || raw.size() > 512) {
                    return {};
                }
                for (const char ch : raw) {
                    const unsigned char uc = static_cast<unsigned char>(ch);
                    if (uc < 0x20 || uc > 0x7e) {
                        return {};
                    }
                }
                return raw.str();
            }
            if (const auto *CS = llvm::dyn_cast<llvm::ConstantStruct>(C)) {
                if (CS->getNumOperands() > 0) {
                    if (const auto *Elem = llvm::dyn_cast<llvm::Constant>(CS->getOperand(0))) {
                        return extractPrintableLiteralFromConstant(Elem, depth + 1);
                    }
                }
            }
            return {};
        }

        std::vector<std::string> extractCallArgLiterals(const llvm::CallBase *CB) {
            std::vector<std::string> literals;
            std::unordered_set<std::string> seen;
            const unsigned n = std::min<unsigned>(CB->arg_size(), 16u);
            for (unsigned i = 0; i < n; ++i) {
                const llvm::Value *arg = CB->getArgOperand(i)->stripPointerCasts();
                for (int step = 0; step < 4; ++step) {
                    if (const auto *GEP = llvm::dyn_cast<llvm::GEPOperator>(arg)) {
                        arg = GEP->getPointerOperand()->stripPointerCasts();
                    } else {
                        break;
                    }
                }
                if (const auto *GV = llvm::dyn_cast<llvm::GlobalVariable>(arg)) {
                    if (GV->hasInitializer()) {
                        std::string lit = extractPrintableLiteralFromConstant(GV->getInitializer());
                        if (!lit.empty() && seen.insert(lit).second) {
                            literals.push_back(std::move(lit));
                        }
                    }
                }
            }
            return literals;
        }

        void collectStringsFromConstant(const llvm::Constant *C, std::vector<std::string> &out,
                                        std::unordered_set<std::string> &seen, int depth = 0) {
            if (C == nullptr || depth > 2 || out.size() >= 256) {
                return;
            }
            if (const auto *CDS = llvm::dyn_cast<llvm::ConstantDataSequential>(C)) {
                if (CDS->getElementByteSize() == 1) {
                    const llvm::StringRef raw = CDS->getRawDataValues();
                    std::string decoded = sanitizeRecoveredIrBytes(std::string_view(raw.data(), raw.size()));
                    if (!decoded.empty() && seen.insert(decoded).second) {
                        out.push_back(std::move(decoded));
                    }
                }
                return;
            }
            if (const auto *CS = llvm::dyn_cast<llvm::ConstantStruct>(C)) {
                const unsigned n = std::min<unsigned>(CS->getNumOperands(), 16u);
                for (unsigned i = 0; i < n && out.size() < 256; ++i) {
                    if (const auto *Elem = llvm::dyn_cast<llvm::Constant>(CS->getOperand(i))) {
                        collectStringsFromConstant(Elem, out, seen, depth + 1);
                    }
                }
            }
        }

        void recoverStackStringsInBasicBlock(const llvm::BasicBlock &BB, const llvm::DataLayout &DL,
                                             std::unordered_set<std::string> &seen_fn_strings,
                                             std::vector<std::pair<std::string, const llvm::Instruction *>> &out) {
            if (out.size() >= 64) {
                return;
            }

            struct AllocaBuffer {
                std::map<int64_t, uint8_t> bytes;
                const llvm::Instruction *first_inst{nullptr};
            };
            std::map<const llvm::Value *, AllocaBuffer> alloca_stores;

            for (const llvm::Instruction &I : BB) {
                const auto *SI = llvm::dyn_cast<llvm::StoreInst>(&I);
                if (SI == nullptr) {
                    continue;
                }
                const llvm::Value *val_op = SI->getValueOperand();
                const auto *CI = llvm::dyn_cast<llvm::ConstantInt>(val_op);
                const auto *CDV = llvm::dyn_cast<llvm::ConstantDataVector>(val_op);
                if (CI == nullptr && (CDV == nullptr || CDV->getElementByteSize() != 1)) {
                    continue;
                }
                if (CI != nullptr) {
                    const unsigned bits = CI->getBitWidth();
                    if (bits != 8 && bits != 16 && bits != 32 && bits != 64) {
                        continue;
                    }
                }

                llvm::APInt offset_ap(DL.getIndexSizeInBits(SI->getPointerAddressSpace()), 0);
                const llvm::Value *base = SI->getPointerOperand()->stripAndAccumulateConstantOffsets(
                    DL, offset_ap, /*AllowNonInbounds=*/true);
                if (!llvm::isa<llvm::AllocaInst>(base)) {
                    continue;
                }

                const int64_t base_offset = offset_ap.getSExtValue();
                AllocaBuffer &buf = alloca_stores[base];
                if (buf.first_inst == nullptr) {
                    buf.first_inst = SI;
                }

                if (CI != nullptr) {
                    const uint64_t val = CI->getZExtValue();
                    const unsigned num_bytes = CI->getBitWidth() / 8;
                    for (unsigned b = 0; b < num_bytes; ++b) {
                        const uint8_t byte = static_cast<uint8_t>((val >> (8u * b)) & 0xffu);
                        buf.bytes[base_offset + static_cast<int64_t>(b)] = byte;
                    }
                } else if (CDV != nullptr) {
                    const llvm::StringRef raw = CDV->getRawDataValues();
                    for (size_t b = 0; b < raw.size() && b < 256; ++b) {
                        buf.bytes[base_offset + static_cast<int64_t>(b)] = static_cast<uint8_t>(raw[b]);
                    }
                }
            }

            for (const auto &[base, buf] : alloca_stores) {
                (void)base;
                std::string current;
                int64_t prev_offset = 0;
                bool has_prev = false;

                auto flushRun = [&]() {
                    if (out.size() < 64 && isUsefulRecoveredIrString(current) &&
                        seen_fn_strings.insert(current).second) {
                        out.emplace_back(current, buf.first_inst);
                    }
                    current.clear();
                    has_prev = false;
                };

                for (const auto &[offset, byte] : buf.bytes) {
                    const bool is_printable = (byte >= 0x20 && byte <= 0x7e);
                    if (!is_printable || (has_prev && offset != prev_offset + 1)) {
                        flushRun();
                        if (!is_printable) {
                            continue;
                        }
                    }
                    if (current.size() < 512) {
                        current.push_back(static_cast<char>(byte));
                    }
                    prev_offset = offset;
                    has_prev = true;
                }
                flushRun();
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
        const bool auto_trace = resolveAutoTraceEnabled() || config.auto_trace;
        const bool auto_prefetch = resolveAutoPrefetchEnabled();
        const bool auto_cold = resolveAutoColdEnabled();
        const bool auto_gpu = resolveAutoGpuEnabled(config);
        bool modified_ir = false;

        llvm::FunctionAnalysisManager &FAM =
            MAM.getResult<llvm::FunctionAnalysisManagerModuleProxy>(M).getManager();

        for (llvm::Function &F : M) {
            if (auto_cold) {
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
            if (auto_cold && rules.isHotFunction(caller_name) &&
                !F.hasFnAttribute(llvm::Attribute::Hot) && !F.hasFnAttribute(llvm::Attribute::Cold)) {
                F.addFnAttr(llvm::Attribute::Hot);
                modified_ir = true;
            }
            const bool fn_has_inttoptr = functionHasIntToPtr(F);
            std::vector<std::pair<std::string, const llvm::Instruction *>> stack_strings;

            bool skip_perf = isSystemOrInternalFunction(F, caller_name, rules) || config.isSymbolExcluded(caller_name);
            llvm::LoopInfo *LI = skip_perf ? nullptr : &FAM.getResult<llvm::LoopAnalysis>(F);
            const bool has_loops = (LI != nullptr && !LI->empty());

            FunctionPerfMetric fn_metric;
            fn_metric.name = caller_name;
            fn_metric.is_hot_named = rules.isHotFunction(caller_name);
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
            if (!skip_perf && (has_loops || fn_metric.is_hot_named)) {
                for (const llvm::Argument &Arg : F.args()) {
                    if (!Arg.hasByValAttr()) {
                        continue;
                    }
                    const llvm::TypeSize byval_sz = DL.getTypeAllocSize(Arg.getParamByValType());
                    if (byval_sz.isScalable() || byval_sz.getFixedValue() <= thresholds.max_byval_bytes) {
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
                    emitPerfFinding(perf_findings, std::move(pf), rules, &fail_build_count);
                }
            }
            // --- abi/arg-register-spill: multi-ABI parameter register overflow check ---
            if (!skip_perf && rules.isRuleEnabled("abi/arg-register-spill") &&
                (fn_metric.is_hot_named || has_loops || thresholds.check_cold_abi) &&
                !F.hasFnAttribute(llvm::Attribute::AlwaysInline) && !F.isVarArg() && !F.arg_empty()) {
                const bool is_cxx_method = isCxxMethodName(caller_name);
                std::string spill_details;
                uint32_t max_overflow = 0;
                bool emitted_specific_abi_spill = false;

                for (const AbiProfile &prof : target_abis) {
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
                            const llvm::TypeSize sz = DL.getTypeAllocSize(Ty);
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
                    // Per-ABI targeted rules (domain: "cpu", target: prof.name)
                    if (prof.name == "sysv-amd64") {
                        if (int_count > prof.int_regs) {
                            const size_t before = perf_findings.size();
                            emitSinglePerfFinding(
                                perf_findings, rules, &fail_build_count, TargetDomain::Cpu, "sysv-amd64",
                                PerfCategory::L1L3Locality, PerfSeverity::Medium, "abi/sysv-int-arg-spill",
                                "SysV AMD64 integer argument register spill", caller_name, fn_metric.file,
                                fn_metric.line, 0, 40u,
                                std::to_string(int_count) + " int/ptr args (limit " +
                                    std::to_string(prof.int_regs) + ", +" +
                                    std::to_string(int_count - prof.int_regs) + " stack)",
                                "Group parameters into a struct passed by const ref/pointer to stay within 6 GPRs.");
                            if (perf_findings.size() > before) {
                                emitted_specific_abi_spill = true;
                            }
                        }
                        if (fp_count > prof.fp_regs) {
                            const size_t before = perf_findings.size();
                            emitSinglePerfFinding(
                                perf_findings, rules, &fail_build_count, TargetDomain::Cpu, "sysv-amd64",
                                PerfCategory::L1L3Locality, PerfSeverity::Medium, "abi/sysv-xmm-arg-spill",
                                "SysV AMD64 XMM/FP argument register spill", caller_name, fn_metric.file,
                                fn_metric.line, 0, 40u,
                                std::to_string(fp_count) + " FP/vector args (limit " +
                                    std::to_string(prof.fp_regs) + ", +" +
                                    std::to_string(fp_count - prof.fp_regs) + " stack)",
                                "Pack scalar float parameters into a compact struct passed by const ref.");
                            if (perf_findings.size() > before) {
                                emitted_specific_abi_spill = true;
                            }
                        }
                    } else if (prof.name == "win64") {
                        const uint32_t total = int_count + fp_count;
                        if (total > prof.int_regs) {
                            const size_t before = perf_findings.size();
                            emitSinglePerfFinding(
                                perf_findings, rules, &fail_build_count, TargetDomain::Cpu, "win64",
                                PerfCategory::L1L3Locality, PerfSeverity::Medium, "abi/win64-shared-slot-spill",
                                "Win64 shared 4-slot argument register spill", caller_name, fn_metric.file,
                                fn_metric.line, 0, 45u,
                                std::to_string(total) + " shared slots (limit " +
                                    std::to_string(prof.int_regs) + ", +" +
                                    std::to_string(total - prof.int_regs) + " stack)",
                                "Win64 shares 4 slots between int and FP args; group parameters into a struct by const ref.");
                            if (perf_findings.size() > before) {
                                emitted_specific_abi_spill = true;
                            }
                        }
                        const bool is_internal_or_inline =
                            F.hasLocalLinkage() || F.hasFnAttribute(llvm::Attribute::InlineHint);
                        llvm::Type *RetTy = F.getReturnType();
                        const bool large_vec_or_fp_ret =
                            (RetTy->isVectorTy() && !DL.getTypeAllocSize(RetTy).isScalable() &&
                             DL.getTypeAllocSize(RetTy).getFixedValue() > 8);
                        if (is_internal_or_inline && (fp_count >= 2 || large_vec_or_fp_ret) &&
                            caller_name.find("virtual") == std::string::npos) {
                            emitSinglePerfFinding(
                                perf_findings, rules, &fail_build_count, TargetDomain::Cpu, "win64",
                                PerfCategory::L1L3Locality, PerfSeverity::Low, "abi/win64-vectorcall-opportunity",
                                "Win64 __vectorcall candidate for FP/SIMD helper", caller_name, fn_metric.file,
                                fn_metric.line, 0, 25u,
                                "Internal/inline function passes " + std::to_string(fp_count) +
                                    " FP/vector args under standard Win64 ABI",
                                "Mark hot internal math helpers __vectorcall on Win64 to pass up to 6 XMM/HVA args in registers.");
                        }
                    } else if (prof.name == "aapcs64") {
                        if (int_count > prof.int_regs) {
                            const size_t before = perf_findings.size();
                            emitSinglePerfFinding(
                                perf_findings, rules, &fail_build_count, TargetDomain::Cpu, "aapcs64",
                                PerfCategory::L1L3Locality, PerfSeverity::Medium, "abi/aapcs64-int-arg-spill",
                                "AAPCS64 integer argument register spill", caller_name, fn_metric.file,
                                fn_metric.line, 0, 40u,
                                std::to_string(int_count) + " int/ptr args (limit " +
                                    std::to_string(prof.int_regs) + ", +" +
                                    std::to_string(int_count - prof.int_regs) + " stack)",
                                "Group parameters into a struct passed by const ref/pointer to stay within x0-x7.");
                            if (perf_findings.size() > before) {
                                emitted_specific_abi_spill = true;
                            }
                        }
                        if (fp_count > prof.fp_regs) {
                            const size_t before = perf_findings.size();
                            emitSinglePerfFinding(
                                perf_findings, rules, &fail_build_count, TargetDomain::Cpu, "aapcs64",
                                PerfCategory::L1L3Locality, PerfSeverity::Medium, "abi/aapcs64-fp-arg-spill",
                                "AAPCS64 FP/SIMD argument register spill", caller_name, fn_metric.file,
                                fn_metric.line, 0, 40u,
                                std::to_string(fp_count) + " FP/vector args (limit " +
                                    std::to_string(prof.fp_regs) + ", +" +
                                    std::to_string(fp_count - prof.fp_regs) + " stack)",
                                "Pack scalar FP parameters into a struct passed by const ref to stay within v0-v7.");
                            if (perf_findings.size() > before) {
                                emitted_specific_abi_spill = true;
                            }
                        }
                    }
                }

                if (!spill_details.empty() && !emitted_specific_abi_spill) {
                    PerfFinding pf;
                    pf.category = PerfCategory::L1L3Locality;
                    pf.severity = (max_overflow >= 3) ? PerfSeverity::High : PerfSeverity::Medium;
                    pf.rule_id = "abi/arg-register-spill";
                    pf.title = "Function arguments spill to stack registers";
                    pf.function_or_type = caller_name;
                    pf.file = fn_metric.file;
                    pf.line = fn_metric.line;
                    pf.impact_score = std::min<uint32_t>(80u, 30u + max_overflow * 10u);
                    pf.detail = std::move(spill_details);
                    pf.recommendation =
                        "Group related parameters into a compact struct passed by const reference/pointer or reduce argument count to stay in ABI registers.";
                    emitPerfFinding(perf_findings, std::move(pf), rules, &fail_build_count, TargetDomain::Cpu, "*");
                }
            }
            const llvm::Instruction *first_ptr_chase_inst = nullptr;
            uint64_t total_static_alloca_bytes = 0;
            uint32_t eh_invoke_count = 0;
            uint32_t eh_landingpad_count = 0;
            const llvm::Instruction *first_eh_inst = nullptr;
            bool fn_has_non_asm_call = false;
            bool fn_has_wide_vec = false;
            bool fn_has_vzeroupper = false;
            bool fn_has_legacy_sse_or_ext_call = false;
            bool fn_has_mxcsr = false;
            bool fn_has_vk_map = false;
            bool fn_has_vk_flush_or_inval = false;
            bool fn_has_thread_spawn = false;
            bool fn_has_affinity_hint = false;
            uint32_t fn_live_fp_values = 0;
            for (const llvm::Argument &Arg : F.args()) {
                if (Arg.getType()->isFPOrFPVectorTy()) {
                    ++fn_live_fp_values;
                }
            }
            const llvm::Instruction *first_redzone_asm = nullptr;
            const llvm::Instruction *first_avx_inst = nullptr;
            const llvm::Instruction *first_vk_map = nullptr;
            const llvm::Instruction *first_thread_spawn = nullptr;
            llvm::SmallVector<llvm::ReturnInst *, 4> return_insts;
            llvm::SmallVector<std::pair<llvm::CallBase *, std::string>, 8> gpu_submit_calls;
            llvm::SmallVector<llvm::CallBase *, 4> frame_present_calls;
            std::unordered_map<const llvm::Loop *, uint32_t> loop_gpu_submits;

            for (llvm::BasicBlock &BB : F) {
                recoverStackStringsInBasicBlock(BB, DL, seen_folded_strings, stack_strings);
                const llvm::Loop *L = (LI != nullptr) ? LI->getLoopFor(&BB) : nullptr;
                const unsigned loop_depth = (L != nullptr) ? L->getLoopDepth() : 0u;
                fn_metric.loop_depth = std::max(fn_metric.loop_depth, loop_depth);

                for (llvm::Instruction &I : BB) {
                    if (!skip_perf) {
                        if (auto *RI = llvm::dyn_cast<llvm::ReturnInst>(&I)) {
                            return_insts.push_back(RI);
                        }

                        if (const auto *AI = llvm::dyn_cast<llvm::AllocaInst>(&I)) {
                            if (!AI->isStaticAlloca()) {
                                PerfFinding pf;
                                pf.category = PerfCategory::L1L3Locality;
                                pf.severity = PerfSeverity::High;
                                pf.rule_id = "abi/dynamic-alloca";
                                pf.title = "Dynamic stack allocation (alloca / VLA)";
                                pf.function_or_type = caller_name;
                                populatePerfLocation(&I, F, config, pf.file, pf.line, pf.column);
                                pf.impact_score = 70u;
                                pf.detail = "Non-static alloca prevents fixed stack frame layout and disables red-zone/frame optimizations";
                                pf.recommendation =
                                    "Replace dynamic alloca/VLA with fixed inline capacity + heap/arena fallback.";
                                emitPerfFinding(perf_findings, std::move(pf), rules, &fail_build_count);
                            }
                            llvm::TypeSize alloc_size = DL.getTypeAllocSize(AI->getAllocatedType());
                            if (!alloc_size.isScalable()) {
                                uint64_t bytes = alloc_size.getFixedValue();
                                if (AI->isArrayAllocation()) {
                                    if (const auto *ArrC = llvm::dyn_cast<llvm::ConstantInt>(AI->getArraySize())) {
                                        bytes *= ArrC->getZExtValue();
                                    }
                                }
                                if (AI->isStaticAlloca()) {
                                    total_static_alloca_bytes += bytes;
                                }
                                fn_metric.max_stack_alloca_bytes =
                                    std::max(fn_metric.max_stack_alloca_bytes, bytes);
                                if (bytes > 4096 || (bytes > 512 && has_loops)) {
                                    PerfFinding pf;
                                    pf.category = PerfCategory::L1L3Locality;
                                    pf.severity = (bytes > 4096) ? PerfSeverity::High : PerfSeverity::Medium;
                                    pf.rule_id = "cache/l1-strided-access";
                                    pf.title = "Large stack allocation";
                                    pf.function_or_type = caller_name;
                                    populatePerfLocation(&I, F, config, pf.file, pf.line, pf.column);
                                    pf.impact_score = (bytes > 4096) ? 75u : 45u;
                                    pf.detail = "Stack alloca of " + std::to_string(bytes) + " bytes" +
                                                (has_loops ? " in function with loops" : "");
                                    pf.recommendation =
                                        "Move large buffers to heap/arena or pre-allocated scratch storage outside hot loops.";
                                    emitPerfFinding(perf_findings, std::move(pf), rules, &fail_build_count);
                                }
                            }
                        }

                        if (llvm::isa<llvm::InvokeInst>(&I)) {
                            ++eh_invoke_count;
                            if (first_eh_inst == nullptr) {
                                first_eh_inst = &I;
                            }
                        } else if (llvm::isa<llvm::LandingPadInst>(&I)) {
                            ++eh_landingpad_count;
                            if (first_eh_inst == nullptr) {
                                first_eh_inst = &I;
                            }
                        }

                        if (loop_depth > 0) {
                            bool is_seq_cst = false;
                            if (const auto *RMW = llvm::dyn_cast<llvm::AtomicRMWInst>(&I)) {
                                is_seq_cst = (RMW->getOrdering() == llvm::AtomicOrdering::SequentiallyConsistent);
                            } else if (const auto *CX = llvm::dyn_cast<llvm::AtomicCmpXchgInst>(&I)) {
                                is_seq_cst = (CX->getSuccessOrdering() == llvm::AtomicOrdering::SequentiallyConsistent ||
                                              CX->getFailureOrdering() == llvm::AtomicOrdering::SequentiallyConsistent);
                            } else if (const auto *AL = llvm::dyn_cast<llvm::LoadInst>(&I)) {
                                is_seq_cst = (AL->isAtomic() &&
                                              AL->getOrdering() == llvm::AtomicOrdering::SequentiallyConsistent);
                            } else if (const auto *AS = llvm::dyn_cast<llvm::StoreInst>(&I)) {
                                is_seq_cst = (AS->isAtomic() &&
                                              AS->getOrdering() == llvm::AtomicOrdering::SequentiallyConsistent);
                            }
                            if (is_seq_cst) {
                                PerfFinding pf;
                                pf.category = PerfCategory::L1L3Locality;
                                pf.severity = PerfSeverity::Medium;
                                pf.rule_id = "concurrency/seq-cst-in-loop";
                                pf.title = "Sequentially-consistent atomic inside loop";
                                pf.function_or_type = caller_name;
                                populatePerfLocation(&I, F, config, pf.file, pf.line, pf.column);
                                pf.impact_score = 55u;
                                pf.detail = "memory_order_seq_cst atomic op inside loop depth " +
                                            std::to_string(loop_depth) + " emits full memory barriers per iteration";
                                pf.recommendation =
                                    "Use relaxed/acquire/release ordering where sufficient, or batch updates in a local variable outside the loop.";
                                emitPerfFinding(perf_findings, std::move(pf), rules, &fail_build_count);
                            }
                        }

                        if (loop_depth > 0) {
                            if (const auto *LoadI = llvm::dyn_cast<llvm::LoadInst>(&I)) {
                                const llvm::Value *ptr = LoadI->getPointerOperand()->stripPointerCasts();
                                while (const auto *GEP = llvm::dyn_cast<llvm::GEPOperator>(ptr)) {
                                    ptr = GEP->getPointerOperand()->stripPointerCasts();
                                }
                                if (llvm::isa<llvm::LoadInst>(ptr)) {
                                    fn_metric.pointer_chasing_loads++;
                                    if (first_ptr_chase_inst == nullptr) {
                                        first_ptr_chase_inst = &I;
                                    }
                                }
                            } else if (const auto *MI = llvm::dyn_cast<llvm::MemIntrinsic>(&I)) {
                                if (llvm::isa<llvm::MemSetInst>(MI) || llvm::isa<llvm::MemCpyInst>(MI)) {
                                    if (const auto *LenC = llvm::dyn_cast<llvm::ConstantInt>(MI->getLength())) {
                                        const uint64_t len = LenC->getZExtValue();
                                        if (len > 64) {
                                            PerfFinding pf;
                                            pf.category = PerfCategory::L1L3Locality;
                                            pf.severity = PerfSeverity::Medium;
                                            pf.rule_id = "cache/prefetch-opportunity";
                                            pf.title = "Bulk memory op inside loop";
                                            pf.function_or_type = caller_name;
                                            populatePerfLocation(&I, F, config, pf.file, pf.line, pf.column);
                                            pf.impact_score = 50u;
                                            pf.detail = "llvm.mem" +
                                                        std::string(llvm::isa<llvm::MemSetInst>(MI) ? "set" : "cpy") +
                                                        " of " + std::to_string(len) + " bytes inside loop";
                                            pf.recommendation =
                                                "Hoist invariant memset/memcpy out of the loop or use smaller cache-line-aligned writes.";
                                            emitPerfFinding(perf_findings, std::move(pf), rules, &fail_build_count);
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
                    }

                    const auto *CB = llvm::dyn_cast<llvm::CallBase>(&I);
                    if (CB == nullptr) {
                        continue;
                    }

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
                                const llvm::TypeSize sret_sz = DL.getTypeAllocSize(sret_ty);
                                if (sret_sz.isScalable()) {
                                    continue;
                                }
                                const uint64_t sret_bytes = sret_sz.getFixedValue();
                                if (sret_bytes > 16) {
                                    std::string s_file;
                                    uint32_t s_line = 0, s_col = 0;
                                    populatePerfLocation(&I, F, config, s_file, s_line, s_col);
                                    emitSinglePerfFinding(
                                        perf_findings, rules, &fail_build_count, TargetDomain::Cpu, "sysv-amd64",
                                        PerfCategory::L1L3Locality, PerfSeverity::Medium, "abi/sysv-sret-over-16b",
                                        "SysV AMD64 hidden sret > 16 B in loop", caller_name, s_file, s_line, s_col,
                                        40u, std::to_string(sret_bytes) + "-byte sret inside loop depth " +
                                                 std::to_string(loop_depth),
                                        "Hoist output buffer outside the loop and pass by reference.");
                                    emitSinglePerfFinding(
                                        perf_findings, rules, &fail_build_count, TargetDomain::Cpu, "aapcs64",
                                        PerfCategory::L1L3Locality, PerfSeverity::Medium, "abi/aapcs64-sret-over-16b",
                                        "AAPCS64 hidden sret > 16 B in loop", caller_name, s_file, s_line, s_col, 40u,
                                        std::to_string(sret_bytes) + "-byte sret inside loop depth " +
                                            std::to_string(loop_depth),
                                        "Hoist output buffer outside the loop and pass by reference.");
                                }
                                if (sret_bytes > 8) {
                                    std::string s_file;
                                    uint32_t s_line = 0, s_col = 0;
                                    populatePerfLocation(&I, F, config, s_file, s_line, s_col);
                                    emitSinglePerfFinding(
                                        perf_findings, rules, &fail_build_count, TargetDomain::Cpu, "win64",
                                        PerfCategory::L1L3Locality, PerfSeverity::Medium, "abi/win64-sret-over-8b",
                                        "Win64 hidden sret > 8 B in loop", caller_name, s_file, s_line, s_col, 45u,
                                        std::to_string(sret_bytes) + "-byte sret inside loop depth " +
                                            std::to_string(loop_depth),
                                        "Win64 returns aggregates > 8 B via hidden sret pointer; hoist output buffer outside the loop.");
                                }
                                if (sret_bytes <= effective_sret_limit) {
                                    continue;
                                }
                                PerfFinding pf;
                                pf.category = PerfCategory::L1L3Locality;
                                pf.severity = PerfSeverity::Medium;
                                pf.rule_id = "abi/large-sret-in-loop";
                                pf.title = "Large hidden sret return value in loop";
                                pf.function_or_type = caller_name;
                                populatePerfLocation(&I, F, config, pf.file, pf.line, pf.column);
                                pf.impact_score = 45u;
                                pf.detail = "Call inside loop depth " + std::to_string(loop_depth) +
                                            " returns " + std::to_string(sret_bytes) +
                                            "-byte struct via hidden sret pointer (limit " +
                                            std::to_string(effective_sret_limit) + " bytes)";
                                pf.recommendation =
                                    "Pass a pre-allocated output reference/buffer hoisted outside the loop instead of returning large structs by value.";
                                emitPerfFinding(perf_findings, std::move(pf), rules, &fail_build_count,
                                                TargetDomain::Cpu, "*");
                            }
                        }
                        if (!CB->isInlineAsm()) {
                            fn_has_non_asm_call = true;
                        }
                        if (CB->isIndirectCall()) {
                            fn_has_legacy_sse_or_ext_call = true;
                            if (loop_depth > 0) {
                                fn_metric.indirect_calls_in_loops++;
                                PerfFinding pf;
                                pf.category = PerfCategory::BranchMispredict;
                                pf.severity = PerfSeverity::High;
                                pf.rule_id = "branch/mispredict-loop";
                                pf.title = "Indirect call inside loop";
                                pf.function_or_type = caller_name;
                                populatePerfLocation(&I, F, config, pf.file, pf.line, pf.column);
                                pf.impact_score = 75u;
                                pf.detail = "Indirect call inside loop depth " + std::to_string(loop_depth) +
                                            " risks BTB misprediction and I-cache misses";
                                pf.recommendation =
                                    "Devirtualize, hoist function-pointer dispatch out of the loop, or use static polymorphism.";
                                emitPerfFinding(perf_findings, std::move(pf), rules, &fail_build_count);
                            }
                        } else if (const llvm::Function *CalleeF = CB->getCalledFunction()) {
                            const llvm::StringRef callee_raw = CalleeF->getName();
                            const std::string callee_demangled = demangleFunctionName(callee_raw);
                            if (CalleeF->isDeclaration() && !CalleeF->isIntrinsic()) {
                                fn_has_legacy_sse_or_ext_call = true;
                            }
                            if (callee_raw == "llvm.x86.avx.vzeroupper") {
                                fn_has_vzeroupper = true;
                            }
                            if (callee_raw.contains("mxcsr") || callee_demangled.find("_MM_SET_FLUSH_ZERO") != std::string::npos) {
                                fn_has_mxcsr = true;
                            }
                            if (loop_depth > 0 && isSharedPtrRefcountCall(callee_raw, callee_demangled)) {
                                std::string c_file;
                                uint32_t c_line = 0, c_col = 0;
                                populatePerfLocation(&I, F, config, c_file, c_line, c_col);
                                emitSinglePerfFinding(
                                    perf_findings, rules, &fail_build_count, TargetDomain::Cpu, "*",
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
                                populatePerfLocation(&I, F, config, c_file, c_line, c_col);
                                emitSinglePerfFinding(
                                    perf_findings, rules, &fail_build_count, TargetDomain::Cpu, "*",
                                    PerfCategory::BranchMispredict, PerfSeverity::Medium,
                                    "perf/std-function-in-hot-loop",
                                    "std::function type-erased call in hot/looping function", caller_name, c_file,
                                    c_line, c_col, 45u,
                                    "Call to '" + callee_demangled + "' incurs indirect call and possible heap alloc",
                                    "Use a template callable parameter or lightweight non-owning function_ref.");
                            }
                            // GPU & CPU-GPU API pattern checks
                            if (callee_raw == "vkMapMemory" || callee_demangled.find("ID3D12Resource::Map") != std::string::npos) {
                                fn_has_vk_map = true;
                                if (first_vk_map == nullptr) {
                                    first_vk_map = &I;
                                }
                                if (loop_depth > 0) {
                                    std::string c_file;
                                    uint32_t c_line = 0, c_col = 0;
                                    populatePerfLocation(&I, F, config, c_file, c_line, c_col);
                                    emitSinglePerfFinding(
                                        perf_findings, rules, &fail_build_count, TargetDomain::CpuGpu,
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
                                fn_has_vk_flush_or_inval = true;
                            }
                            if (callee_raw == "pthread_create" || callee_demangled.find("std::thread") != std::string::npos) {
                                fn_has_thread_spawn = true;
                                if (first_thread_spawn == nullptr) {
                                    first_thread_spawn = &I;
                                }
                            }
                            if (callee_raw == "sched_setaffinity" || callee_raw.contains("APerformanceHint")) {
                                fn_has_affinity_hint = true;
                            }
                            if (loop_depth > 0 && (callee_raw == "vkCmdBeginRenderPass" ||
                                                   callee_raw == "glBindFramebuffer" ||
                                                   callee_demangled.find("setFrameBuffer") != std::string::npos)) {
                                std::string c_file;
                                uint32_t c_line = 0, c_col = 0;
                                populatePerfLocation(&I, F, config, c_file, c_line, c_col);
                                emitSinglePerfFinding(
                                    perf_findings, rules, &fail_build_count, TargetDomain::Gpu, "adreno",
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
                                populatePerfLocation(&I, F, config, c_file, c_line, c_col);
                                emitSinglePerfFinding(
                                    perf_findings, rules, &fail_build_count, TargetDomain::Gpu, "adreno",
                                    PerfCategory::L1L3Locality, PerfSeverity::Medium, "adreno/ubwc-compression-break",
                                    "Image copy/blit inside loop may break UBWC compression", caller_name, c_file,
                                    c_line, c_col, 50u,
                                    "Call to '" + callee_demangled + "' inside loop depth " +
                                        std::to_string(loop_depth),
                                    "Preserve UBWC-compatible layouts/usages and avoid per-iteration readback/blit.");
                                if (callee_raw == "vkCmdCopyImageToBuffer" || callee_raw == "vkCmdBlitImage") {
                                    emitSinglePerfFinding(
                                        perf_findings, rules, &fail_build_count, TargetDomain::Gpu,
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
                                populatePerfLocation(&I, F, config, c_file, c_line, c_col);
                                emitSinglePerfFinding(
                                    perf_findings, rules, &fail_build_count, TargetDomain::Gpu, "mali,immortalis",
                                    PerfCategory::L1L3Locality, PerfSeverity::Medium,
                                    "mali/transaction-elimination-disabled",
                                    "Full clear inside loop may defeat Mali transaction elimination", caller_name,
                                    c_file, c_line, c_col, 45u,
                                    "Call to '" + callee_demangled + "' inside loop depth " +
                                        std::to_string(loop_depth),
                                    "Use scissored/damage-rect clears and loadOp=LOAD/CLEAR instead of mid-pass clears.");
                                if (callee_raw == "vkCmdClearColorImage") {
                                    emitSinglePerfFinding(
                                        perf_findings, rules, &fail_build_count, TargetDomain::Gpu,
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
                                populatePerfLocation(&I, F, config, c_file, c_line, c_col);
                                emitSinglePerfFinding(
                                    perf_findings, rules, &fail_build_count, TargetDomain::CpuGpu,
                                    "uma-igpu,apple-silicon,snapdragon-adreno,dimensity-mali",
                                    PerfCategory::L1L3Locality, PerfSeverity::Medium, "uma/redundant-staging-copy",
                                    "Staging buffer copy on UMA/mobile hot path", caller_name, c_file, c_line, c_col,
                                    50u, "Call to '" + callee_demangled + "' copies between buffers on UMA target",
                                    "Use HOST_VISIBLE | DEVICE_LOCAL memory directly on UMA/SoC GPUs instead of staging copies.");
                            }
                            if (callee_raw == "vkCmdCopyBufferToImage" &&
                                hasUnderAlignedAllocaArg(CB, thresholds.cache_line_bytes)) {
                                std::string c_file;
                                uint32_t c_line = 0, c_col = 0;
                                populatePerfLocation(&I, F, config, c_file, c_line, c_col);
                                emitSinglePerfFinding(
                                    perf_findings, rules, &fail_build_count, TargetDomain::CpuGpu,
                                    "uma-igpu,apple-silicon,snapdragon-adreno,dimensity-mali",
                                    PerfCategory::CacheLineSplit, PerfSeverity::Medium,
                                    "uma/mobile-dma-cacheline-align",
                                    "Under-aligned stack buffer passed to DMA image upload", caller_name, c_file,
                                    c_line, c_col, 45u,
                                    "Buffer alignment is below " + std::to_string(thresholds.cache_line_bytes) +
                                        " bytes",
                                    "Align DMA/staging buffers to cache_line_bytes to prevent split cache-line transactions.");
                            }
                            if ((fn_metric.is_hot_named || has_loops) && callee_raw == "__cxa_guard_acquire") {
                                PerfFinding pf;
                                pf.category = PerfCategory::L1L3Locality;
                                pf.severity = PerfSeverity::Medium;
                                pf.rule_id = "perf/non-const-static-local";
                                pf.title = "Thread-safe static local init guard in hot function";
                                pf.function_or_type = caller_name;
                                populatePerfLocation(&I, F, config, pf.file, pf.line, pf.column);
                                pf.impact_score = 40u;
                                pf.detail = "Call to __cxa_guard_acquire checks/locks static initialization on the hot path";
                                pf.recommendation =
                                    "Use constexpr/constinit static data or hoist one-time initialization out of hot/looping functions.";
                                emitPerfFinding(perf_findings, std::move(pf), rules, &fail_build_count);
                            }
                            if (rules.isTraceZoneMarker(callee_raw, callee_demangled)) {
                                fn_metric.has_trace_zone = true;
                            }
                            if ((auto_trace || auto_gpu) && !F.isPresplitCoroutine() &&
                                caller_name.find("__traceql_") == std::string::npos &&
                                F.getName().find("__traceql_") == llvm::StringRef::npos &&
                                rules.isFramePresentCall(callee_raw, callee_demangled)) {
                                frame_present_calls.push_back(const_cast<llvm::CallBase *>(CB));
                            }
                            if (const IrPatternRule *alloc_rule = rules.matchCall(
                                    IrRuleKind::HotAlloc, callee_raw, callee_demangled, loop_depth,
                                    fn_metric.is_hot_named)) {
                                fn_metric.hot_alloc_sites++;
                                PerfFinding pf;
                                pf.category = PerfCategory::HotPathAlloc;
                                pf.severity = (loop_depth > 0 && fn_metric.is_hot_named) ? PerfSeverity::Critical
                                                                                         : PerfSeverity::High;
                                pf.rule_id = alloc_rule->id;
                                pf.title = alloc_rule->summary;
                                pf.function_or_type = caller_name;
                                populatePerfLocation(&I, F, config, pf.file, pf.line, pf.column);
                                pf.impact_score = (loop_depth > 0) ? 85u : 70u;
                                pf.detail = "Call to '" + callee_demangled + "' " +
                                            (loop_depth > 0 ? ("inside loop (depth " + std::to_string(loop_depth) + ")")
                                                            : "inside hot-named function");
                                pf.recommendation = alloc_rule->message_template;
                                emitPerfFinding(perf_findings, std::move(pf), rules, &fail_build_count);
                            }
                            if (const IrPatternRule *lock_rule = rules.matchCall(
                                    IrRuleKind::LockInLoop, callee_raw, callee_demangled, loop_depth,
                                    fn_metric.is_hot_named)) {
                                PerfFinding pf;
                                pf.category = parsePerfCategory(lock_rule->category);
                                pf.severity = mapConfigSeverity(lock_rule->severity);
                                pf.rule_id = lock_rule->id;
                                pf.title = lock_rule->summary;
                                pf.function_or_type = caller_name;
                                populatePerfLocation(&I, F, config, pf.file, pf.line, pf.column);
                                pf.impact_score = 70u;
                                pf.detail = "Call to '" + callee_demangled + "' " +
                                            (loop_depth > 0 ? ("inside loop (depth " + std::to_string(loop_depth) + ")")
                                                            : "inside hot-named function");
                                pf.recommendation = lock_rule->message_template;
                                emitPerfFinding(perf_findings, std::move(pf), rules, &fail_build_count);
                            }
                            if (const IrPatternRule *assoc_rule = rules.matchCall(
                                    IrRuleKind::AssociativeLookup, callee_raw, callee_demangled, loop_depth,
                                    fn_metric.is_hot_named)) {
                                PerfFinding pf;
                                pf.category = parsePerfCategory(assoc_rule->category);
                                pf.severity = mapConfigSeverity(assoc_rule->severity);
                                pf.rule_id = assoc_rule->id;
                                pf.title = assoc_rule->summary;
                                pf.function_or_type = caller_name;
                                populatePerfLocation(&I, F, config, pf.file, pf.line, pf.column);
                                pf.impact_score = 30u;
                                pf.detail = "Call to '" + callee_demangled + "' inside loop (depth " +
                                            std::to_string(loop_depth) +
                                            ") incurs pointer-chasing node lookups and poor L1/L3 cache locality";
                                pf.recommendation = assoc_rule->message_template;
                                emitPerfFinding(perf_findings, std::move(pf), rules, &fail_build_count);
                            }
                            if (const IrPatternRule *churn_rule = rules.matchCall(
                                    IrRuleKind::GpuStateChurn, callee_raw, callee_demangled, loop_depth,
                                    fn_metric.is_hot_named)) {
                                PerfFinding pf;
                                pf.category = PerfCategory::L1L3Locality;
                                pf.severity = PerfSeverity::Medium;
                                pf.rule_id = churn_rule->id;
                                pf.title = churn_rule->summary;
                                pf.function_or_type = caller_name;
                                populatePerfLocation(&I, F, config, pf.file, pf.line, pf.column);
                                pf.impact_score = 35u;
                                pf.detail = "Call to '" + callee_demangled + "' inside loop (depth " +
                                            std::to_string(loop_depth) +
                                            ") causes repeated GPU render-target, pipeline, or texture state switches";
                                pf.recommendation = churn_rule->message_template;
                                emitPerfFinding(perf_findings, std::move(pf), rules, &fail_build_count);
                            }
                            if (const IrPatternRule *stall_rule = rules.matchCall(
                                    IrRuleKind::GpuSyncStall, callee_raw, callee_demangled, loop_depth,
                                    fn_metric.is_hot_named)) {
                                PerfFinding pf;
                                pf.category = PerfCategory::L1L3Locality;
                                pf.severity = PerfSeverity::High;
                                pf.rule_id = stall_rule->id;
                                pf.title = stall_rule->summary;
                                pf.function_or_type = caller_name;
                                populatePerfLocation(&I, F, config, pf.file, pf.line, pf.column);
                                pf.impact_score = 65u;
                                pf.detail = "Call to '" + callee_demangled + "' " +
                                            (loop_depth > 0 ? ("inside loop (depth " + std::to_string(loop_depth) + ")")
                                                            : "inside hot-named function") +
                                            " stalls CPU/GPU pipelining";
                                pf.recommendation = stall_rule->message_template;
                                emitPerfFinding(perf_findings, std::move(pf), rules, &fail_build_count);
                            }
                            if (const IrPatternRule *gpu_rule = rules.matchCall(
                                    IrRuleKind::GpuShaderSubmit, callee_raw, callee_demangled, loop_depth,
                                    fn_metric.is_hot_named)) {
                                if (auto_gpu && !F.isPresplitCoroutine() &&
                                    caller_name.find("__traceql_") == std::string::npos &&
                                    F.getName().find("__traceql_") == llvm::StringRef::npos) {
                                    gpu_submit_calls.emplace_back(
                                        const_cast<llvm::CallBase *>(CB),
                                        caller_name + " -> " + shortCalleeName(callee_demangled));
                                }
                                const bool unbatched_loop = (L != nullptr && ++loop_gpu_submits[L] > 1);
                                PerfFinding pf;
                                pf.category = PerfCategory::L1L3Locality;
                                pf.severity = unbatched_loop ? PerfSeverity::Medium : PerfSeverity::Info;
                                pf.rule_id = unbatched_loop ? "gpu/unbatched-draw-loop" : gpu_rule->id;
                                pf.title = unbatched_loop ? "Unbatched GPU draw/dispatch churn in loop"
                                                          : gpu_rule->summary;
                                pf.function_or_type = caller_name;
                                populatePerfLocation(&I, F, config, pf.file, pf.line, pf.column);
                                pf.impact_score = unbatched_loop ? 45u : 10u;
                                pf.detail = "GPU submission '" + callee_demangled + "' " +
                                            (loop_depth > 0 ? ("inside loop (depth " + std::to_string(loop_depth) + ")")
                                                            : "in function");
                                pf.recommendation = unbatched_loop
                                                        ? "Combine or instance draw/dispatch submissions inside the loop to reduce GPU command churn."
                                                        : gpu_rule->message_template;
                                emitPerfFinding(perf_findings, std::move(pf), rules, &fail_build_count);
                            }
                            if (const IrPatternRule *custom_rule = rules.matchCall(
                                    IrRuleKind::CustomCallPattern, callee_raw, callee_demangled, loop_depth,
                                    fn_metric.is_hot_named)) {
                                PerfFinding pf;
                                pf.category = parsePerfCategory(custom_rule->category);
                                pf.severity = mapConfigSeverity(custom_rule->severity);
                                pf.rule_id = custom_rule->id;
                                pf.title = custom_rule->summary;
                                pf.function_or_type = caller_name;
                                populatePerfLocation(&I, F, config, pf.file, pf.line, pf.column);
                                pf.impact_score = (pf.severity == PerfSeverity::Critical) ? 85u
                                                  : (pf.severity == PerfSeverity::High)   ? 70u
                                                  : (pf.severity == PerfSeverity::Medium) ? 45u
                                                                                          : 20u;
                                pf.detail = "Custom rule match on call to '" + callee_demangled + "'";
                                pf.recommendation = custom_rule->message_template;
                                emitPerfFinding(perf_findings, std::move(pf), rules, &fail_build_count);
                            }
                            if ((fn_metric.is_hot_named || has_loops) &&
                                isColdErrorCalleeName(callee_raw, callee_demangled) &&
                                !CalleeF->hasFnAttribute(llvm::Attribute::Cold) &&
                                isConditionalBlock(BB)) {
                                PerfFinding pf;
                                pf.category = PerfCategory::L1L3Locality;
                                pf.severity = PerfSeverity::Low;
                                pf.rule_id = "cache/icache-bloat";
                                pf.title = "Cold/error call in hot function lacks cold attribute";
                                pf.function_or_type = caller_name;
                                populatePerfLocation(&I, F, config, pf.file, pf.line, pf.column);
                                pf.impact_score = 15u;
                                pf.detail = "Call to '" + callee_demangled +
                                            "' in conditional block lacks [[gnu::cold]] attribute, polluting hot I-cache";
                                pf.recommendation =
                                    "Mark error/cold helper with [[gnu::cold]] and the branch with [[unlikely]] to keep hot I-cache dense.";
                                emitPerfFinding(perf_findings, std::move(pf), rules, &fail_build_count);
                            }
                        }
                    }

                    if (CB->isInlineAsm()) {
                        const auto *IA = llvm::dyn_cast<llvm::InlineAsm>(CB->getCalledOperand());
                        if (IA == nullptr) {
                            continue;
                        }
                        const IrAsmFinding finding = classifyInlineAsm(IA->getAsmString());
                        if (!finding.matched) {
                            continue;
                        }

                        CallPatternRecord rec;
                        rec.caller_function = caller_name;
                        rec.kind = "ir_inline_asm";
                        rec.symbol = "__asm_" + finding.mnemonic;
                        rec.is_inline_asm = true;
                        rec.behavior_category = finding.category;
                        rec.behavior_tags = {finding.tag};
                        rec.risk_score = finding.risk_score;
                        populateDebugLocation(I, rec);
                        collector.add(std::move(rec));
                        continue;
                    }

                    if (CB->getCalledFunction() == nullptr) {
                        const llvm::Value *called_op = CB->getCalledOperand();
                        const bool is_inttoptr_call = isIntToPtrValue(called_op) || fn_has_inttoptr;

                        if (is_inttoptr_call) {
                            CallPatternRecord rec;
                            rec.caller_function = caller_name;
                            rec.is_indirect_call = true;
                            populateDebugLocation(I, rec);
                            rec.kind = "ir_inttoptr_exec";
                            rec.symbol = "<ir_inttoptr_call>";
                            rec.behavior_category = "MemoryProtection";
                            rec.behavior_tags = {"ir-inttoptr-exec"};
                            rec.tainted_exec_flow = true;
                            rec.risk_score = 80;
                            collector.add(std::move(rec));
                            continue;
                        }

                        llvm::SmallVector<const llvm::Function *, 8> resolved_targets;
                        resolveIrIndirectTargets(called_op, resolved_targets);
                        if (!resolved_targets.empty()) {
                            const std::vector<std::string> arg_literals = extractCallArgLiterals(CB);
                            for (const llvm::Function *TargetF : resolved_targets) {
                                BehaviorFeatures features;
                                features.call_kind = "indirect";
                                features.resolved_from_symbol = true;
                                features.is_variadic = TargetF->isVarArg();
                                features.string_literals = arg_literals;
                                features.caller_function = caller_name;

                                const BehaviorAssessment assessment = BehaviorClassifier::classify(features);
                                uint32_t risk = assessment.risk_score;
                                if (TargetF->isDeclaration() && risk < 55) {
                                    risk = 55;
                                }

                                CallPatternRecord rec;
                                rec.caller_function = caller_name;
                                rec.kind = "ir_resolved_indirect_call";
                                rec.symbol = TargetF->getName().str();
                                rec.is_indirect_call = true;
                                rec.arg_literals = arg_literals;
                                rec.behavior_category = getBehaviorCategoryName(assessment.primary_category);
                                if (rec.behavior_category == "Benign") {
                                    rec.behavior_category = "IndirectCall";
                                }
                                rec.behavior_tags = {"ir-resolved-indirect-call"};
                                for (const std::string &tag : assessment.tags) {
                                    if (std::find(rec.behavior_tags.begin(), rec.behavior_tags.end(), tag) ==
                                        rec.behavior_tags.end()) {
                                        rec.behavior_tags.push_back(tag);
                                    }
                                }
                                rec.risk_score = risk;
                                rec.behavior_rationale = assessment.rationale;
                                populateDebugLocation(I, rec);
                                collector.add(std::move(rec));
                            }
                            continue;
                        }

                        CallPatternRecord rec;
                        rec.caller_function = caller_name;
                        rec.is_indirect_call = true;
                        populateDebugLocation(I, rec);
                        rec.kind = "ir_indirect_call";
                        rec.symbol = "<ir_indirect_call>";
                        rec.behavior_category = "IndirectCall";
                        rec.behavior_tags = {"ir-indirect-call"};
                        rec.risk_score = 30;
                        collector.add(std::move(rec));
                    }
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
                const uint64_t stack_limit = (fn_metric.is_hot_named || has_loops)
                                                 ? thresholds.max_hot_stack_alloca_bytes
                                                 : thresholds.max_stack_alloca_bytes;
                if (total_static_alloca_bytes > stack_limit) {
                    PerfFinding pf;
                    pf.category = PerfCategory::L1L3Locality;
                    pf.severity = (total_static_alloca_bytes > thresholds.max_stack_alloca_bytes)
                                      ? PerfSeverity::High
                                      : PerfSeverity::Medium;
                    pf.rule_id = "abi/callee-stack-frame-large";
                    pf.title = "Cumulative callee stack frame exceeds budget";
                    pf.function_or_type = caller_name;
                    pf.file = fn_metric.file;
                    pf.line = fn_metric.line;
                    pf.impact_score = (total_static_alloca_bytes > thresholds.max_stack_alloca_bytes) ? 65u : 40u;
                    pf.detail = "Cumulative static allocas total " + std::to_string(total_static_alloca_bytes) +
                                " bytes (limit " + std::to_string(stack_limit) + " bytes" +
                                ((fn_metric.is_hot_named || has_loops) ? ", hot/looping" : "") + ")";
                    pf.recommendation =
                        "Move large local buffers to heap/arena or reusable scratch storage to reduce stack pressure and L1d thrashing.";
                    const size_t before_stack_frame = perf_findings.size();
                    emitPerfFinding(perf_findings, std::move(pf), rules, &fail_build_count,
                                    TargetDomain::Cpu, "*");
                    if (perf_findings.size() == before_stack_frame) {
                        emitSinglePerfFinding(
                            perf_findings, rules, &fail_build_count, TargetDomain::Cpu, "*",
                            PerfCategory::L1L3Locality,
                            (total_static_alloca_bytes > thresholds.max_stack_alloca_bytes) ? PerfSeverity::High
                                                                                            : PerfSeverity::Medium,
                            "cpp/stack-frame-bloat", "Cumulative stack frame exceeds budget", caller_name,
                            fn_metric.file, fn_metric.line, 0,
                            (total_static_alloca_bytes > thresholds.max_stack_alloca_bytes) ? 65u : 40u,
                            "Cumulative static allocas total " + std::to_string(total_static_alloca_bytes) +
                                " bytes (limit " + std::to_string(stack_limit) + " bytes)",
                            "Move large local buffers to heap/arena or reusable scratch storage.");
                    }
                }

                if (!fn_has_non_asm_call && first_redzone_asm != nullptr) {
                    std::string r_file;
                    uint32_t r_line = 0, r_col = 0;
                    populatePerfLocation(first_redzone_asm, F, config, r_file, r_line, r_col);
                    emitSinglePerfFinding(
                        perf_findings, rules, &fail_build_count, TargetDomain::Cpu, "sysv-amd64",
                        PerfCategory::L1L3Locality, PerfSeverity::High, "abi/sysv-redzone-clobber-asm",
                        "Leaf inline asm modifies RSP (SysV red-zone clobber risk)", caller_name, r_file, r_line,
                        r_col, 70u,
                        "Inline assembly modifies/clobbers rsp in a leaf function that may use the 128-byte SysV red zone",
                        "Compile with -mno-red-zone or save/restore stack safely outside the red zone.");
                }

                if ((fn_metric.is_hot_named || has_loops) &&
                    !F.hasFnAttribute(llvm::Attribute::AlwaysInline) && fn_live_fp_values > 6 &&
                    fn_has_non_asm_call) {
                    emitSinglePerfFinding(
                        perf_findings, rules, &fail_build_count, TargetDomain::Cpu, "win64",
                        PerfCategory::L1L3Locality, PerfSeverity::Low, "abi/win64-xmm-callee-save-spill",
                        "High live FP/vector count across calls (Win64 XMM6-15 spill)", caller_name,
                        fn_metric.file, fn_metric.line, 0, 30u,
                        std::to_string(fn_live_fp_values) +
                            " FP/vector values live across calls/loops (Win64 XMM6-15 are callee-saved)",
                        "Reduce live FP temporaries across calls, inline callees, or pass compact SIMD structs.");
                }

                if (fn_has_wide_vec && fn_has_legacy_sse_or_ext_call && !fn_has_vzeroupper) {
                    std::string a_file;
                    uint32_t a_line = 0, a_col = 0;
                    populatePerfLocation(first_avx_inst, F, config, a_file, a_line, a_col);
                    emitSinglePerfFinding(
                        perf_findings, rules, &fail_build_count, TargetDomain::Cpu, "x86-microarch",
                        PerfCategory::L1L3Locality, PerfSeverity::Medium, "x86/avx-sse-transition",
                        "Wide AVX/AVX-512 ops mixed with external/indirect call without vzeroupper", caller_name,
                        a_file, a_line, a_col, 45u,
                        "Function uses 256/512-bit vectors and calls external/indirect code without emitting vzeroupper",
                        "Emit _mm256_zeroupper() or compile consistently with -mavx to avoid AVX->SSE transition penalties.");
                }

                if (fn_has_vk_map && !fn_has_vk_flush_or_inval) {
                    std::string m_file;
                    uint32_t m_line = 0, m_col = 0;
                    populatePerfLocation(first_vk_map, F, config, m_file, m_line, m_col);
                    emitSinglePerfFinding(
                        perf_findings, rules, &fail_build_count, TargetDomain::CpuGpu,
                        "uma-igpu,snapdragon-adreno,dimensity-mali", PerfCategory::L1L3Locality,
                        PerfSeverity::Medium, "uma/missing-noncoherent-flush",
                        "vkMapMemory without matching flush/invalidate in function", caller_name, m_file, m_line,
                        m_col, 50u,
                        "Mapped Vulkan memory is not explicitly flushed or invalidated in the same function",
                        "Use HOST_COHERENT memory or call vkFlushMappedMemoryRanges/vkInvalidateMappedMemoryRanges.");
                }

                if (fn_has_thread_spawn && (fn_metric.is_hot_named || has_loops) && !fn_has_affinity_hint) {
                    std::string t_file;
                    uint32_t t_line = 0, t_col = 0;
                    populatePerfLocation(first_thread_spawn, F, config, t_file, t_line, t_col);
                    emitSinglePerfFinding(
                        perf_findings, rules, &fail_build_count, TargetDomain::CpuGpu, "snapdragon-adreno",
                        PerfCategory::L1L3Locality, PerfSeverity::Low, "qualcomm/prime-core-migration-hint",
                        "Hot render thread lacks CPU affinity / APerformanceHint", caller_name, t_file, t_line,
                        t_col, 30u,
                        "Thread creation in hot/looping function has no sched_setaffinity or APerformanceHint call",
                        "Pin frame threads or report work duration via APerformanceHintSession on Snapdragon SoCs.");
                }

                if ((eh_invoke_count > 0 || eh_landingpad_count > 0) &&
                    (fn_metric.is_hot_named || has_loops)) {
                    PerfFinding pf;
                    pf.category = PerfCategory::L1L3Locality;
                    pf.severity = PerfSeverity::Low;
                    pf.rule_id = "perf/eh-landingpad-in-hot";
                    pf.title = "Exception-handling invoke/landingpad in hot function";
                    pf.function_or_type = caller_name;
                    populatePerfLocation(first_eh_inst, F, config, pf.file, pf.line, pf.column);
                    pf.impact_score = 30u;
                    pf.detail = "Hot/looping function contains " + std::to_string(eh_invoke_count) +
                                " invoke(s) and " + std::to_string(eh_landingpad_count) +
                                " landingpad(s), constraining optimization and inflating I-cache/unwind tables";
                    pf.recommendation =
                        "Use noexcept or error-return paths (std::expected/status codes) on hot/looping functions.";
                    emitPerfFinding(perf_findings, std::move(pf), rules, &fail_build_count);
                }

                if (fn_metric.pointer_chasing_loads > 0) {
                    PerfFinding pf;
                    pf.category = PerfCategory::L1L3Locality;
                    pf.severity =
                        (fn_metric.pointer_chasing_loads >= 3) ? PerfSeverity::High : PerfSeverity::Medium;
                    pf.rule_id = "cache/pointer-chasing";
                    pf.title = "Pointer chasing in loop";
                    pf.function_or_type = caller_name;
                    populatePerfLocation(first_ptr_chase_inst, F, config, pf.file, pf.line, pf.column);
                    pf.impact_score = std::min<uint32_t>(85u, 45u + fn_metric.pointer_chasing_loads * 10u);
                    pf.detail = std::to_string(fn_metric.pointer_chasing_loads) +
                                " dependent pointer-chasing load(s) inside loop(s)";
                    pf.recommendation =
                        "Flatten indirection into contiguous arrays/SoA or prefetch ahead of dependent loads.";
                    emitPerfFinding(perf_findings, std::move(pf), rules, &fail_build_count);
                }

                if (fn_metric.unhinted_loop_branches >= 4) {
                    PerfFinding pf;
                    pf.category = PerfCategory::BranchMispredict;
                    pf.severity =
                        (fn_metric.unhinted_loop_branches >= 6) ? PerfSeverity::High : PerfSeverity::Medium;
                    pf.rule_id = "branch/unpredictable-hot";
                    pf.title = "Unhinted data-dependent branches in loop";
                    pf.function_or_type = caller_name;
                    pf.file = fn_metric.file;
                    pf.line = fn_metric.line;
                    pf.impact_score = (fn_metric.unhinted_loop_branches >= 6) ? 70u : 45u;
                    pf.detail = std::to_string(fn_metric.unhinted_loop_branches) +
                                " unhinted data-dependent conditional branches inside loop(s)";
                    pf.recommendation =
                        "Add [[likely]]/[[unlikely]] hints, branchless select, or sort/partition data by predicate.";
                    emitPerfFinding(perf_findings, std::move(pf), rules, &fail_build_count);
                }

                if (LI != nullptr && !LI->empty()) {
                    llvm::ScalarEvolution &SE = FAM.getResult<llvm::ScalarEvolutionAnalysis>(F);
                    llvm::LoopAccessInfoManager &LAM = FAM.getResult<llvm::LoopAccessAnalysis>(F);

                    for (llvm::Loop *L : LI->getLoopsInPreorder()) {
                        if (!L->isInnermost()) {
                            continue;
                        }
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
                                                if (auto_prefetch && !prefetched_blocks.contains(LBB)) {
                                                    prefetch_loads.push_back(LoadI);
                                                    prefetched_blocks.insert(LBB);
                                                }
                                                const llvm::TypeSize elem_sz = DL.getTypeStoreSize(LoadI->getType());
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
                                                    DL.getTypeStoreSize(StoreI->getValueOperand()->getType());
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
                            populatePerfLocation(loc_inst, F, config, pf.file, pf.line, pf.column);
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
                            emitPerfFinding(perf_findings, std::move(pf), rules, &fail_build_count);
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
                                    populatePerfLocation(dod_loc, F, config, pf.file, pf.line, pf.column);
                                    pf.impact_score = 35u;
                                    pf.detail = "Hot loop touches only " + std::to_string(fields.size()) + "/" +
                                                std::to_string(ST->getNumElements()) +
                                                " fields of struct (AoS->SoA or Hot/Cold split candidate)";
                                    pf.recommendation =
                                        "Split hot and cold struct fields or convert Array-of-Structs (AoS) to Struct-of-Arrays (SoA) to improve cache-line utilization.";
                                    emitPerfFinding(perf_findings, std::move(pf), rules, &fail_build_count);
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
                            (trip_count > 0 && trip_count < thresholds.min_prefetch_trip_count);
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
                                populatePerfLocation(first_prefetch_inst, F, config, pf.file, pf.line, pf.column);
                                pf.impact_score = 20u;
                                pf.detail = "llvm.prefetch inside loop with known trip count " +
                                            std::to_string(trip_count) + " (< " +
                                            std::to_string(thresholds.min_prefetch_trip_count) + ")";
                                pf.recommendation =
                                    "Remove software prefetch intrinsics from short loops where prefetch instructions add overhead without hiding memory latency.";
                                emitPerfFinding(perf_findings, std::move(pf), rules, &fail_build_count);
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
                                    populatePerfLocation(first_gather, F, config, pf.file, pf.line, pf.column);
                                    pf.impact_score = recursive_walk ? 70u : 50u;
                                    pf.detail = std::to_string(gathers) +
                                                " element pointer(s) loaded from non-invariant addresses and "
                                                "dereferenced inside an innermost loop with no llvm.prefetch" +
                                                (recursive_walk ? " (loop recurses into the same function: tree walk)"
                                                                : "");
                                    pf.recommendation =
                                        "Prefetch the element a few iterations ahead (__builtin_prefetch(next_ptr, 0, 3)) "
                                        "or switch to a contiguous/SoA layout; keep the null/size check before prefetching.";
                                    emitPerfFinding(perf_findings, std::move(pf), rules, &fail_build_count);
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
                                                populatePerfLocation(BO, F, config, pf.file, pf.line, pf.column);
                                                pf.impact_score = 30u;
                                                pf.detail =
                                                    "Loop-carried floating-point recurrence lacks denormal-fp-math=preserve-sign/positive-zero";
                                                pf.recommendation =
                                                    "Enable FTZ/DAZ (-ffast-math or denormal-fp-math=preserve-sign) or clamp tiny values to zero.";
                                                emitPerfFinding(perf_findings, std::move(pf), rules, &fail_build_count);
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
                                                    populatePerfLocation(&LI2, F, config, pf.file, pf.line, pf.column);
                                                    pf.impact_score = 45u;
                                                    pf.detail =
                                                        "Variable integer div/rem inside innermost loop incurs high latency";
                                                    pf.recommendation =
                                                        "Use power-of-two bitmasks/shifts or precompute a fast reciprocal multiplier outside the loop.";
                                                    emitPerfFinding(perf_findings, std::move(pf), rules,
                                                                    &fail_build_count);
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
                                        populatePerfLocation(&LI2, F, config, pf.file, pf.line, pf.column);
                                        pf.impact_score = 55u;
                                        pf.detail =
                                            "Atomic read-modify-write inside innermost loop serializes memory ops and causes cache-line bouncing";
                                        pf.recommendation =
                                            "Accumulate locally in a register/local variable and perform a single atomic update after the loop.";
                                        emitPerfFinding(perf_findings, std::move(pf), rules, &fail_build_count);
                                    } else if (const auto *MI = llvm::dyn_cast<llvm::MemIntrinsic>(&LI2)) {
                                        if (llvm::isa<llvm::MemCpyInst>(MI) || llvm::isa<llvm::MemMoveInst>(MI) ||
                                            llvm::isa<llvm::MemSetInst>(MI)) {
                                            const auto *LenC = llvm::dyn_cast<llvm::ConstantInt>(MI->getLength());
                                            const bool is_dynamic = (LenC == nullptr);
                                            const uint64_t len = is_dynamic ? 0 : LenC->getZExtValue();
                                            if (is_dynamic || len > thresholds.max_memcpy_in_loop_bytes) {
                                                PerfFinding pf;
                                                pf.category = PerfCategory::L1L3Locality;
                                                pf.severity = PerfSeverity::Medium;
                                                pf.rule_id = "cache/memcpy-in-loop";
                                                pf.title = "Memory copy/set/move inside innermost loop";
                                                pf.function_or_type = caller_name;
                                                populatePerfLocation(&LI2, F, config, pf.file, pf.line, pf.column);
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
                                                emitPerfFinding(perf_findings, std::move(pf), rules,
                                                                &fail_build_count);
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
                                                populatePerfLocation(&LI2, F, config, pf.file, pf.line, pf.column);
                                                pf.impact_score = 60u;
                                                pf.detail =
                                                    "Indirect call inside innermost loop inhibits inlining and risks BTB misprediction";
                                                pf.recommendation =
                                                    "Hoist dispatch out of the loop, devirtualize, or use templates/static polymorphism.";
                                                emitPerfFinding(perf_findings, std::move(pf), rules,
                                                                &fail_build_count);
                                            } else if (const llvm::Function *CF = CB2->getCalledFunction()) {
                                                if (isFpTranscendentalLibcall(CF->getName())) {
                                                    PerfFinding pf;
                                                    pf.category = PerfCategory::L1L3Locality;
                                                    pf.severity = PerfSeverity::Medium;
                                                    pf.rule_id = "perf/fp-libcall-in-loop";
                                                    pf.title = "Transcendental FP libcall inside innermost loop";
                                                    pf.function_or_type = caller_name;
                                                    populatePerfLocation(&LI2, F, config, pf.file, pf.line, pf.column);
                                                    pf.impact_score = 45u;
                                                    pf.detail = "Call to '" + CF->getName().str() +
                                                                "' inside innermost loop limits vectorization and adds high latency";
                                                    pf.recommendation =
                                                        "Hoist invariant math out of the loop, use polynomial/LUT approximations, or vectorize via SIMD math library.";
                                                    emitPerfFinding(perf_findings, std::move(pf), rules,
                                                                    &fail_build_count);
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
                                populatePerfLocation(first_inv_load, F, config, pf.file, pf.line, pf.column);
                                pf.impact_score = 30u;
                                pf.detail = std::to_string(invariant_alias_loads) +
                                            " non-volatile/non-atomic loop-invariant load(s) remain inside innermost loop";
                                pf.recommendation =
                                    "Cache the loaded value in a local variable before the loop or add __restrict to prove no aliasing store.";
                                emitPerfFinding(perf_findings, std::move(pf), rules, &fail_build_count,
                                                TargetDomain::Cpu, "*");
                            }
                        }

                        // --- Wave 3: microarch (x86/arm64/sve), concurrency, win64 shadow churn, TBDR blur ---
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
                            const bool is_aarch64 = llvm::Triple(M.getTargetTriple()).isAArch64();

                            for (const llvm::BasicBlock *LBB : L->blocks()) {
                                for (const llvm::Instruction &WI : *LBB) {
                                    if (WI.getType()->isVectorTy() &&
                                        !DL.getTypeAllocSize(WI.getType()).isScalable() &&
                                        DL.getTypeAllocSize(WI.getType()).getFixedValue() >= 32) {
                                        fn_has_wide_vec = true;
                                        if (first_avx_inst == nullptr) {
                                            first_avx_inst = &WI;
                                        }
                                    }
                                    if (WI.getType()->isFPOrFPVectorTy() && !WI.getType()->isVectorTy() &&
                                        llvm::isa<llvm::BinaryOperator>(&WI)) {
                                        ++fn_live_fp_values;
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
                                                populatePerfLocation(&WI, F, config, w_file, w_line, w_col);
                                                emitSinglePerfFinding(
                                                    perf_findings, rules, &fail_build_count, TargetDomain::Cpu,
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
                                            populatePerfLocation(&WI, F, config, w_file, w_line, w_col);
                                            emitSinglePerfFinding(
                                                perf_findings, rules, &fail_build_count, TargetDomain::Cpu,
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
                                            populatePerfLocation(&WI, F, config, w_file, w_line, w_col);
                                            emitSinglePerfFinding(
                                                perf_findings, rules, &fail_build_count, TargetDomain::Cpu,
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
                                        populatePerfLocation(&WI, F, config, w_file, w_line, w_col);
                                        emitSinglePerfFinding(
                                            perf_findings, rules, &fail_build_count, TargetDomain::Cpu,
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
                                                populatePerfLocation(&WI, F, config, w_file, w_line, w_col);
                                                emitSinglePerfFinding(
                                                    perf_findings, rules, &fail_build_count, TargetDomain::Cpu,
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
                                                    populatePerfLocation(&WI, F, config, w_file, w_line, w_col);
                                                    emitSinglePerfFinding(
                                                        perf_findings, rules, &fail_build_count, TargetDomain::Cpu,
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
                                                    populatePerfLocation(&WI, F, config, w_file, w_line, w_col);
                                                    emitSinglePerfFinding(
                                                        perf_findings, rules, &fail_build_count, TargetDomain::Cpu,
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
                                                    fn_has_vzeroupper = true;
                                                }
                                                if (asmModifiesRsp(asm_s, IA->getConstraintString()) &&
                                                    first_redzone_asm == nullptr) {
                                                    first_redzone_asm = &WI;
                                                }
                                            }
                                        } else {
                                            if (CBW->isIndirectCall()) {
                                                ++non_inlined_loop_calls;
                                                if (!emitted_vcall && isVtableIndirectLoad(CBW->getCalledOperand())) {
                                                    std::string w_file;
                                                    uint32_t w_line = 0, w_col = 0;
                                                    populatePerfLocation(&WI, F, config, w_file, w_line, w_col);
                                                    emitSinglePerfFinding(
                                                        perf_findings, rules, &fail_build_count, TargetDomain::Cpu,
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
                                                    populatePerfLocation(&WI, F, config, w_file, w_line, w_col);
                                                    emitSinglePerfFinding(
                                                        perf_findings, rules, &fail_build_count, TargetDomain::Cpu,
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
                                        const llvm::TypeSize ts = DL.getTypeStoreSize(LI_m->getType());
                                        if (!ts.isScalable()) {
                                            mem_ptr = LI_m->getPointerOperand();
                                            mem_sz = ts.getFixedValue();
                                            mem_align = LI_m->getAlign().value();
                                        }
                                    } else if (const auto *SI_m = llvm::dyn_cast<llvm::StoreInst>(&WI)) {
                                        const llvm::TypeSize ts =
                                            DL.getTypeStoreSize(SI_m->getValueOperand()->getType());
                                        if (!ts.isScalable()) {
                                            mem_ptr = SI_m->getPointerOperand();
                                            mem_sz = ts.getFixedValue();
                                            mem_align = SI_m->getAlign().value();
                                            is_store = true;
                                        }
                                    }
                                    if (mem_ptr != nullptr && mem_sz > 0) {
                                        const unsigned idx_bits =
                                            DL.getIndexSizeInBits(mem_ptr->getType()->getPointerAddressSpace());
                                        llvm::APInt off_ap(idx_bits, 0);
                                        const llvm::Value *base =
                                            mem_ptr->stripAndAccumulateConstantOffsets(DL, off_ap, true);
                                        const int64_t off = off_ap.getSExtValue();
                                        if (!emitted_split_cl && mem_sz >= 8 && mem_sz <= 64 &&
                                            mem_align < std::min<uint64_t>(mem_sz, 8u) && off >= 0 &&
                                            ((static_cast<uint64_t>(off) % 64u) + mem_sz > 64u)) {
                                            std::string w_file;
                                            uint32_t w_line = 0, w_col = 0;
                                            populatePerfLocation(&WI, F, config, w_file, w_line, w_col);
                                            emitSinglePerfFinding(
                                                perf_findings, rules, &fail_build_count, TargetDomain::Cpu,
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
                                            populatePerfLocation(&WI, F, config, w_file, w_line, w_col);
                                            emitSinglePerfFinding(
                                                perf_findings, rules, &fail_build_count, TargetDomain::Cpu,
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
                                            populatePerfLocation(b.inst, F, config, w_file, w_line, w_col);
                                            emitSinglePerfFinding(
                                                perf_findings, rules, &fail_build_count, TargetDomain::Cpu,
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
                                        populatePerfLocation(b.inst, F, config, w_file, w_line, w_col);
                                        emitSinglePerfFinding(
                                            perf_findings, rules, &fail_build_count, TargetDomain::Cpu,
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
                                populatePerfLocation(loc_inst, F, config, w_file, w_line, w_col);
                                emitSinglePerfFinding(
                                    perf_findings, rules, &fail_build_count, TargetDomain::Cpu, "win64",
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
                                populatePerfLocation(first_blur_call, F, config, w_file, w_line, w_col);
                                emitSinglePerfFinding(
                                    perf_findings, rules, &fail_build_count, TargetDomain::Gpu,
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
                                populatePerfLocation(first_spin_load, F, config, w_file, w_line, w_col);
                                emitSinglePerfFinding(
                                    perf_findings, rules, &fail_build_count, TargetDomain::Cpu, "*",
                                    PerfCategory::L1L3Locality, PerfSeverity::Medium, "concurrency/spin-without-pause",
                                    "Spin-wait atomic load loop without pause/yield/wait", caller_name, w_file,
                                    w_line, w_col, 50u,
                                    "Innermost loop polls atomic load without pause/yield/sleep/futex backoff",
                                    "Insert _mm_pause() (x86) / __yield() (ARM64) or use atomic::wait() to avoid pipeline/power waste.");
                                if (fn_metric.is_hot_named) {
                                    emitSinglePerfFinding(
                                        perf_findings, rules, &fail_build_count, TargetDomain::CpuGpu,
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
                                populatePerfLocation(loc_inst, F, config, w_file, w_line, w_col);
                                emitSinglePerfFinding(
                                    perf_findings, rules, &fail_build_count, TargetDomain::Cpu, "arm64-sve",
                                    PerfCategory::L1L3Locality, PerfSeverity::Low, "arm64/dot-product-opportunity",
                                    "i8->i32 multiply-add loop without +dotprod", caller_name, w_file, w_line, w_col,
                                    25u, "Loop extends i8 to i32 with mul+add without +dotprod target feature",
                                    "Enable -march=armv8.2-a+dotprod to lower to SDOT/UDOT instructions.");
                            }
                            if (has_fp32_arith && !hasTargetFeature(F, "+fp16") && !hasTargetFeature(F, "+bf16") &&
                                !hasTargetFeature(F, "+sve2")) {
                                std::string w_file;
                                uint32_t w_line = 0, w_col = 0;
                                populatePerfLocation(first_fp32_inst, F, config, w_file, w_line, w_col);
                                emitSinglePerfFinding(
                                    perf_findings, rules, &fail_build_count, TargetDomain::Cpu, "arm64-sve",
                                    PerfCategory::L1L3Locality, PerfSeverity::Low,
                                    "arm64/sve2-bf16-fp16-opportunity",
                                    "Hot FP32 loop lacks +fp16/+bf16/+sve2 features", caller_name, w_file, w_line,
                                    w_col, 20u,
                                    "Scalar FP32 arithmetic loop compiled without +fp16/+bf16/+sve2",
                                    "Evaluate FP16/BF16 or SVE2 vectorization when precision allows.");
                            }
                            if (!has_ftz && !fn_has_mxcsr && emitted_denormal) {
                                std::string w_file;
                                uint32_t w_line = 0, w_col = 0;
                                populatePerfLocation(loc_inst, F, config, w_file, w_line, w_col);
                                emitSinglePerfFinding(
                                    perf_findings, rules, &fail_build_count, TargetDomain::Cpu, "x86-microarch",
                                    PerfCategory::L1L3Locality, PerfSeverity::Low, "x86/denormal-fp-unflushed",
                                    "Decaying FP loop on x86 without FTZ/DAZ", caller_name, w_file, w_line, w_col,
                                    30u, "Recurrent FP loop lacks denormal-fp-math flush attribute or MXCSR setup",
                                    "Set FTZ/DAZ in MXCSR or compile hot DSP/animation loops with -ffast-math / flush-to-zero.");
                            }
                        }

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
                                populatePerfLocation(&DI, F, config, pf.file, pf.line, pf.column);
                                pf.impact_score = (opc == llvm::Instruction::FDiv) ? 25u : 30u;
                                pf.detail = "Divide executes every iteration but the divisor never changes";
                                pf.recommendation =
                                    "Hoist `1.0f / divisor` before the loop and multiply, or use a shift for powers of two.";
                                emitPerfFinding(perf_findings, std::move(pf), rules, &fail_build_count);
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
                            modified_ir = true;
                        }
                    }
                }

                if (auto_gpu && !gpu_submit_calls.empty()) {
                    llvm::LLVMContext &Ctx = M.getContext();
                    llvm::Type *VoidTy = llvm::Type::getVoidTy(Ctx);
                    llvm::PointerType *PtrTy = llvm::PointerType::getUnqual(Ctx);
                    llvm::FunctionCallee GpuEnterFn =
                        M.getOrInsertFunction("__traceql_gpu_shader_enter", VoidTy, PtrTy);
                    llvm::FunctionCallee GpuExitFn = M.getOrInsertFunction("__traceql_gpu_shader_exit", VoidTy);

                    for (const auto &[CB, label] : gpu_submit_calls) {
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
                    modified_ir = true;
                }

                if ((auto_trace || auto_gpu) && !frame_present_calls.empty()) {
                    llvm::LLVMContext &Ctx = M.getContext();
                    llvm::Type *VoidTy = llvm::Type::getVoidTy(Ctx);
                    llvm::FunctionCallee FrameMarkFn = M.getOrInsertFunction("__traceql_frame_mark", VoidTy);

                    for (llvm::CallBase *CB : frame_present_calls) {
                        if (auto *II = llvm::dyn_cast<llvm::InvokeInst>(CB)) {
                            llvm::IRBuilder<> NormalBuilder(&*II->getNormalDest()->getFirstInsertionPt());
                            NormalBuilder.CreateCall(FrameMarkFn);
                        } else if (llvm::Instruction *NextInst = CB->getNextNode()) {
                            llvm::IRBuilder<> AfterBuilder(NextInst);
                            AfterBuilder.CreateCall(FrameMarkFn);
                        }
                    }
                    modified_ir = true;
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

                if (auto_trace && can_auto_trace && !fn_metric.has_trace_zone &&
                    (fn_metric.loop_depth > 0 || F.size() >= 3) &&
                    caller_name.find("__traceql_") == std::string::npos &&
                    F.getName().find("__traceql_") == llvm::StringRef::npos && !F.getEntryBlock().empty()) {
                    llvm::LLVMContext &Ctx = M.getContext();
                    llvm::Type *VoidTy = llvm::Type::getVoidTy(Ctx);
                    llvm::PointerType *PtrTy = llvm::PointerType::getUnqual(Ctx);
                    llvm::FunctionCallee EnterFn = M.getOrInsertFunction("__traceql_zone_enter", VoidTy, PtrTy);
                    llvm::FunctionCallee ExitFn = M.getOrInsertFunction("__traceql_zone_exit", VoidTy);

                    llvm::IRBuilder<> EntryBuilder(&*F.getEntryBlock().getFirstInsertionPt());
                    llvm::Value *NameStr = EntryBuilder.CreateGlobalString(caller_name, "__traceql_fn_name");
                    EntryBuilder.CreateCall(EnterFn, {NameStr});

                    for (llvm::ReturnInst *RI : return_insts) {
                        llvm::IRBuilder<> RetBuilder(RI);
                        RetBuilder.CreateCall(ExitFn);
                    }
                    fn_metric.has_trace_zone = true;
                    modified_ir = true;
                }

                if (!fn_metric.has_trace_zone &&
                    (fn_metric.loop_depth > 0 || fn_metric.is_hot_named || fn_metric.hot_alloc_sites > 0)) {
                    PerfFinding pf;
                    pf.category = PerfCategory::TraceCoverage;
                    pf.severity = PerfSeverity::Low;
                    pf.rule_id = "trace/missing-hot-zone";
                    pf.title = "Hot/looping function lacks trace zone";
                    pf.function_or_type = caller_name;
                    pf.file = fn_metric.file;
                    pf.line = fn_metric.line;
                    pf.impact_score = 15u;
                    pf.detail = "Non-trivial hot/looping function has no Tracy/TraceQL instrumentation";
                    pf.recommendation =
                        "Add ZoneScoped or enable -traceql-auto-trace for automatic zone instrumentation.";
                    emitPerfFinding(perf_findings, std::move(pf), rules, &fail_build_count);
                }

                function_metrics.push_back(std::move(fn_metric));
            }
        }

        std::vector<std::string> global_strings;
        for (const llvm::GlobalVariable &GV : M.globals()) {
            if (!GV.hasInitializer()) {
                continue;
            }

            collectStringsFromConstant(GV.getInitializer(), global_strings, seen_folded_strings);

            const auto *CDS = llvm::dyn_cast<llvm::ConstantDataSequential>(GV.getInitializer());
            if (CDS == nullptr || CDS->getElementByteSize() != 1 || CDS->getNumElements() < 32) {
                continue;
            }

            const llvm::StringRef raw = CDS->getRawDataValues();
            const double ent =
                EntropyAnalyzer::computeByteEntropy(reinterpret_cast<const uint8_t *>(raw.data()), raw.size());
            if (ent >= 7.2) {
                CallPatternRecord rec;
                rec.caller_function = "<global>";
                rec.kind = "ir_high_entropy_global";
                rec.symbol = GV.getName().str();
                rec.arg_entropy = ent;
                rec.has_high_entropy_literal = true;
                rec.behavior_category = "Obfuscation";
                rec.behavior_tags = {"ir-high-entropy-global"};
                rec.risk_score = 60;
                collector.add(std::move(rec));
            }
        }

        for (const std::string &decoded : global_strings) {
            CallPatternRecord rec;
            rec.caller_function = "<global>";
            rec.kind = "ir_folded_string";
            rec.symbol = "<ir_folded_string>";
            rec.behavior_category = "Benign";
            rec.behavior_tags = {"ir-folded-global-string"};
            rec.risk_score = 0;
            rec.arg_literals = {decoded};
            collector.add(std::move(rec));
        }

        const std::string out_path = resolveOutputPath();
        if (!out_path.empty()) {
            if (!writeIrTelemetryJson(out_path, collector, perf_findings, function_metrics, fail_build_count)) {
                llvm::errs() << "[traceql-ir] failed to write JSON output to: " << out_path << "\n";
            }
        }

        if (resolveWarnEnabled()) {
            for (const CallPatternRecord &rec : collector.records()) {
                if (rec.risk_score >= 60) {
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
