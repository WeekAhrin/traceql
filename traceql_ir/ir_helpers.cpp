#include "traceql_ir/ir_init_order.h"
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

    bool dependsOnLoadOrCall(const llvm::Value *V, int depth) {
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
                         size_t *fail_build_count,
                         TargetDomain domain,
                         std::string_view target) {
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

    bool phiFeedsValue(const llvm::PHINode *Phi, const llvm::Value *V, int depth) {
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
                              size_t fail_build_count, const CrossTuLinkFacts *link_facts) {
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
        if (link_facts != nullptr) {
            appendCrossTuLinkFactsJson(doc, *link_facts);
        }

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

} // namespace traceql::ir_internal
