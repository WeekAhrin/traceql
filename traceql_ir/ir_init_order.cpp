#include "traceql_ir/ir_init_order.h"

#include "llvm/IR/Constants.h"
#include "llvm/IR/DebugInfoMetadata.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/GlobalVariable.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Module.h"

#include <algorithm>
#include <unordered_set>

namespace traceql::ir_internal {

    namespace {

        bool isRelevantGlobal(const llvm::GlobalVariable &GV) {
            if (GV.isConstant() || GV.getName().empty()) {
                return false;
            }
            const llvm::StringRef name = GV.getName();
            if (name.starts_with("llvm.") || name.starts_with(".str") || name.starts_with("__dso_handle") ||
                name.starts_with("_ZTV") || name.starts_with("_ZTI") || name.starts_with("_ZTS") ||
                name.starts_with("__cxa_") || name.starts_with("_ZGV")) {
                return false;
            }
            return GV.hasExternalLinkage() || GV.isDeclaration();
        }

        bool isExportedUserFunction(const llvm::Function &F) {
            if (F.isDeclaration() || F.isIntrinsic() || !F.hasExternalLinkage()) {
                return false;
            }
            const llvm::StringRef name = F.getName();
            if (name.empty() || name == "main" || name == "wmain" || name == "WinMain" || name.starts_with("llvm.") ||
                name.starts_with("_GLOBAL__sub_I_") || name.starts_with("__cxx_global_") ||
                name.starts_with("__clang_call_terminate") || name.starts_with("__cxa_")) {
                return false;
            }
            return true;
        }

        void collectCtorGlobals(const llvm::Function &F, std::unordered_set<std::string> &defined_globals,
                                std::unordered_set<std::string> &used_globals,
                                std::unordered_set<const llvm::Function *> &visited, int depth) {
            if (depth > 2 || !visited.insert(&F).second) {
                return;
            }
            for (const llvm::BasicBlock &BB : F) {
                for (const llvm::Instruction &I : BB) {
                    if (const auto *SI = llvm::dyn_cast<llvm::StoreInst>(&I)) {
                        if (const auto *GV = llvm::dyn_cast<llvm::GlobalVariable>(SI->getPointerOperand()->stripPointerCasts())) {
                            if (isRelevantGlobal(*GV)) {
                                if (GV->isDeclaration()) {
                                    used_globals.insert(GV->getName().str());
                                } else {
                                    defined_globals.insert(GV->getName().str());
                                }
                            }
                        }
                    } else if (const auto *LI = llvm::dyn_cast<llvm::LoadInst>(&I)) {
                        if (const auto *GV = llvm::dyn_cast<llvm::GlobalVariable>(LI->getPointerOperand()->stripPointerCasts())) {
                            if (isRelevantGlobal(*GV)) {
                                used_globals.insert(GV->getName().str());
                            }
                        }
                    } else if (const auto *CB = llvm::dyn_cast<llvm::CallBase>(&I)) {
                        for (unsigned i = 0; i < CB->arg_size(); ++i) {
                            const llvm::Value *arg = CB->getArgOperand(i)->stripPointerCasts();
                            if (const auto *GV = llvm::dyn_cast<llvm::GlobalVariable>(arg)) {
                                if (isRelevantGlobal(*GV)) {
                                    if (GV->isDeclaration()) {
                                        used_globals.insert(GV->getName().str());
                                    } else {
                                        defined_globals.insert(GV->getName().str());
                                    }
                                }
                            }
                        }
                        if (const llvm::Function *callee = CB->getCalledFunction()) {
                            if (!callee->isDeclaration() && !callee->isIntrinsic() &&
                                (callee->hasInternalLinkage() || callee->getName().starts_with("__cxx_global_var_init"))) {
                                collectCtorGlobals(*callee, defined_globals, used_globals, visited, depth + 1);
                            }
                        }
                    }
                }
            }
        }

        void extractSorted(const std::unordered_set<std::string> &s, std::vector<std::string> &out) {
            out.assign(s.begin(), s.end());
            std::sort(out.begin(), out.end());
        }

    } // namespace

    CrossTuLinkFacts collectCrossTuLinkFacts(const llvm::Module &M) {
        CrossTuLinkFacts facts;
        facts.tu = M.getSourceFileName().empty() ? M.getName().str() : M.getSourceFileName();

        if (const llvm::GlobalVariable *ctors = M.getNamedGlobal("llvm.global_ctors")) {
            if (ctors->hasInitializer()) {
                if (const auto *arr = llvm::dyn_cast<llvm::ConstantArray>(ctors->getInitializer())) {
                    for (unsigned i = 0; i < arr->getNumOperands(); ++i) {
                        const auto *entry = llvm::dyn_cast<llvm::ConstantStruct>(arr->getOperand(i));
                        if (entry == nullptr || entry->getNumOperands() < 2) {
                            continue;
                        }
                        uint32_t priority = 65535;
                        if (const auto *prio_ci = llvm::dyn_cast<llvm::ConstantInt>(entry->getOperand(0))) {
                            priority = static_cast<uint32_t>(prio_ci->getZExtValue());
                        }
                        const auto *ctor_fn = llvm::dyn_cast<llvm::Function>(entry->getOperand(1)->stripPointerCasts());
                        if (ctor_fn == nullptr || ctor_fn->isDeclaration()) {
                            continue;
                        }
                        GlobalCtorFact cf;
                        cf.tu = facts.tu;
                        cf.ctor = ctor_fn->getName().str();
                        cf.priority = priority;
                        if (const llvm::DISubprogram *SP = ctor_fn->getSubprogram()) {
                            cf.file = SP->getFilename().str();
                            cf.line = SP->getLine();
                        }
                        std::unordered_set<std::string> def_set;
                        std::unordered_set<std::string> use_set;
                        std::unordered_set<const llvm::Function *> visited;
                        collectCtorGlobals(*ctor_fn, def_set, use_set, visited, 0);
                        // If a global is defined in this ctor and also read after, don't treat it as an external dep.
                        for (const std::string &dg : def_set) {
                            use_set.erase(dg);
                        }
                        if (!def_set.empty() || !use_set.empty()) {
                            extractSorted(def_set, cf.defined_globals);
                            extractSorted(use_set, cf.used_globals);
                            facts.global_ctors.push_back(std::move(cf));
                        }
                    }
                }
            }
        }

        std::unordered_set<std::string> exported;
        std::unordered_set<std::string> referenced;
        for (const llvm::Function &F : M) {
            if (isExportedUserFunction(F)) {
                exported.insert(F.getName().str());
            }
            if (F.isDeclaration()) {
                continue;
            }
            for (const llvm::BasicBlock &BB : F) {
                for (const llvm::Instruction &I : BB) {
                    if (const auto *CB = llvm::dyn_cast<llvm::CallBase>(&I)) {
                        if (const llvm::Function *callee = CB->getCalledFunction()) {
                            if (!callee->isIntrinsic() && !callee->getName().empty()) {
                                referenced.insert(callee->getName().str());
                            }
                        }
                        for (unsigned a = 0; a < CB->arg_size(); ++a) {
                            if (const auto *fn_arg = llvm::dyn_cast<llvm::Function>(CB->getArgOperand(a)->stripPointerCasts())) {
                                if (!fn_arg->isIntrinsic() && !fn_arg->getName().empty()) {
                                    referenced.insert(fn_arg->getName().str());
                                }
                            }
                        }
                    } else if (const auto *SI = llvm::dyn_cast<llvm::StoreInst>(&I)) {
                        if (const auto *fn_val = llvm::dyn_cast<llvm::Function>(SI->getValueOperand()->stripPointerCasts())) {
                            if (!fn_val->isIntrinsic() && !fn_val->getName().empty()) {
                                referenced.insert(fn_val->getName().str());
                            }
                        }
                    }
                }
            }
        }
        extractSorted(exported, facts.exported_symbols);
        extractSorted(referenced, facts.referenced_symbols);
        return facts;
    }

    void appendCrossTuLinkFactsJson(nlohmann::json &doc, const CrossTuLinkFacts &facts) {
        if (!facts.global_ctors.empty()) {
            nlohmann::json arr = nlohmann::json::array();
            for (const GlobalCtorFact &cf : facts.global_ctors) {
                arr.push_back({
                    {"tu", cf.tu},
                    {"ctor", cf.ctor},
                    {"priority", cf.priority},
                    {"file", cf.file},
                    {"line", cf.line},
                    {"defined_globals", cf.defined_globals},
                    {"used_globals", cf.used_globals},
                });
            }
            doc["global_ctors"] = std::move(arr);
        }
        if (!facts.exported_symbols.empty()) {
            doc["exported_symbols"] = facts.exported_symbols;
        }
        if (!facts.referenced_symbols.empty()) {
            doc["referenced_symbols"] = facts.referenced_symbols;
        }
    }

} // namespace traceql::ir_internal
