#include "traceql_ir/ir_annotations.h"

#include "llvm/ADT/StringRef.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/GlobalVariable.h"
#include "llvm/IR/Module.h"

#include <cstdlib>
#include <filesystem>

namespace traceql::ir_internal {

    bool FunctionAnnotations::isRuleSuppressed(const std::string &rule_id) const noexcept {
        for (const std::string &pat : suppressed_rules) {
            if (pat == rule_id || pat == "*") {
                return true;
            }
            if (!pat.empty() && pat.back() == '*') {
                const llvm::StringRef prefix(pat.data(), pat.size() - 1);
                if (llvm::StringRef(rule_id).starts_with(prefix)) {
                    return true;
                }
            }
        }
        return false;
    }

    std::unordered_map<const llvm::Function *, FunctionAnnotations>
    collectFunctionAnnotations(const llvm::Module &M) {
        std::unordered_map<const llvm::Function *, FunctionAnnotations> result;
        const llvm::GlobalVariable *ann = M.getNamedGlobal("llvm.global.annotations");
        if (ann == nullptr || !ann->hasInitializer()) {
            return result;
        }
        const auto *arr = llvm::dyn_cast<llvm::ConstantArray>(ann->getInitializer());
        if (arr == nullptr) {
            return result;
        }
        for (const llvm::Use &op : arr->operands()) {
            const auto *cs = llvm::dyn_cast<llvm::ConstantStruct>(op.get());
            if (cs == nullptr || cs->getNumOperands() < 2) {
                continue;
            }
            const auto *fn = llvm::dyn_cast<llvm::Function>(cs->getOperand(0)->stripPointerCasts());
            const auto *str_gv = llvm::dyn_cast<llvm::GlobalVariable>(cs->getOperand(1)->stripPointerCasts());
            if (fn == nullptr || str_gv == nullptr || !str_gv->hasInitializer()) {
                continue;
            }
            const auto *str_data = llvm::dyn_cast<llvm::ConstantDataArray>(str_gv->getInitializer());
            if (str_data == nullptr || !str_data->isCString()) {
                continue;
            }
            const llvm::StringRef tag = str_data->getAsCString();
            if (!tag.starts_with("traceql::")) {
                continue;
            }
            FunctionAnnotations &fa = result[fn];
            if (tag == "traceql::hot") {
                fa.hot = true;
            } else if (tag == "traceql::cold") {
                fa.cold = true;
            } else if (tag == "traceql::no_auto_trace") {
                fa.no_auto_trace = true;
            } else if (tag == "traceql::force_trace") {
                fa.force_trace = true;
            } else if (tag == "traceql::no_alloc") {
                fa.no_alloc = true;
            } else if (tag == "traceql::no_interpose" || tag == "traceql::provider") {
                fa.no_interpose = true;
            } else if (tag.starts_with("traceql::suppress:")) {
                fa.suppressed_rules.push_back(tag.substr(18).str());
            } else if (tag.starts_with("traceql::max_stack:")) {
                unsigned long long val = 0;
                if (!tag.substr(19).getAsInteger(10, val)) {
                    fa.max_stack_bytes = static_cast<uint64_t>(val);
                }
            } else if (tag.starts_with("traceql::max_icache:")) {
                unsigned long long val = 0;
                if (!tag.substr(20).getAsInteger(10, val)) {
                    fa.max_icache_bytes = static_cast<uint64_t>(val);
                }
            }
        }
        return result;
    }

    InterposeConfig resolveInterposeConfig(const llvm::Module &M, const std::string &explicit_path) {
        InterposeConfig icfg;
        if (!explicit_path.empty()) {
            (void)icfg.loadFromFile(explicit_path);
            return icfg;
        }
        if (const char *env_cfg = std::getenv("TRACEQL_CONFIG"); env_cfg != nullptr && *env_cfg != '\0') {
            (void)icfg.loadFromFile(env_cfg);
            return icfg;
        }
        std::filesystem::path cur;
        if (!M.getSourceFileName().empty()) {
            cur = std::filesystem::path(M.getSourceFileName()).parent_path();
        }
        if (cur.empty()) {
            std::error_code ec;
            cur = std::filesystem::current_path(ec);
        }
        std::error_code ec;
        for (int depth = 0; depth < 8 && !cur.empty(); ++depth) {
            const auto cand = cur / ".traceql.json";
            if (std::filesystem::is_regular_file(cand, ec)) {
                (void)icfg.loadFromFile(cand);
                return icfg;
            }
            if (cur == cur.parent_path()) {
                break;
            }
            cur = cur.parent_path();
        }
        return icfg;
    }

} // namespace traceql::ir_internal
