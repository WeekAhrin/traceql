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

        void emitPerfFinding(std::vector<PerfFinding> &out, PerfFinding pf, const RuleRegistry &rules) {
            if (!rules.isRuleEnabled(pf.rule_id)) {
                return;
            }
            const std::string_view sev_override = rules.ruleSeverityOverride(pf.rule_id);
            if (!sev_override.empty()) {
                pf.severity = mapConfigSeverity(sev_override);
            }
            out.push_back(std::move(pf));
        }

        bool writeIrTelemetryJson(const std::string &path, const CallPatternCollector &collector,
                                  const std::vector<PerfFinding> &perf_findings,
                                  const std::vector<FunctionPerfMetric> &function_metrics) {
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
            const llvm::Instruction *first_ptr_chase_inst = nullptr;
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
                            llvm::TypeSize alloc_size = DL.getTypeAllocSize(AI->getAllocatedType());
                            if (!alloc_size.isScalable()) {
                                uint64_t bytes = alloc_size.getFixedValue();
                                if (AI->isArrayAllocation()) {
                                    if (const auto *ArrC = llvm::dyn_cast<llvm::ConstantInt>(AI->getArraySize())) {
                                        bytes *= ArrC->getZExtValue();
                                    }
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
                                    emitPerfFinding(perf_findings, std::move(pf), rules);
                                }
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
                                            emitPerfFinding(perf_findings, std::move(pf), rules);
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
                        if (CB->isIndirectCall()) {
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
                                emitPerfFinding(perf_findings, std::move(pf), rules);
                            }
                        } else if (const llvm::Function *CalleeF = CB->getCalledFunction()) {
                            const llvm::StringRef callee_raw = CalleeF->getName();
                            const std::string callee_demangled = demangleFunctionName(callee_raw);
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
                                emitPerfFinding(perf_findings, std::move(pf), rules);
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
                                emitPerfFinding(perf_findings, std::move(pf), rules);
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
                                emitPerfFinding(perf_findings, std::move(pf), rules);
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
                                emitPerfFinding(perf_findings, std::move(pf), rules);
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
                                emitPerfFinding(perf_findings, std::move(pf), rules);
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
                                emitPerfFinding(perf_findings, std::move(pf), rules);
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
                                emitPerfFinding(perf_findings, std::move(pf), rules);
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
                                emitPerfFinding(perf_findings, std::move(pf), rules);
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
                    emitPerfFinding(perf_findings, std::move(pf), rules);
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
                    emitPerfFinding(perf_findings, std::move(pf), rules);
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
                            emitPerfFinding(perf_findings, std::move(pf), rules);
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
                                    emitPerfFinding(perf_findings, std::move(pf), rules);
                                }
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
                    emitPerfFinding(perf_findings, std::move(pf), rules);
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
            if (!writeIrTelemetryJson(out_path, collector, perf_findings, function_metrics)) {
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
