#include "traceql_ir/ir_annotations.h"
#include "traceql_ir/ir_internal.h"

#include "llvm/ADT/StringRef.h"
#include "llvm/Demangle/Demangle.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/GlobalVariable.h"
#include "llvm/IR/InlineAsm.h"
#include "llvm/IR/Instructions.h"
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
            } else if (tag == "traceql::no_lock") {
                fa.no_lock = true;
            } else if (tag == "traceql::no_syscall") {
                fa.no_syscall = true;
            } else if (tag == "traceql::pure" || tag == "traceql::no_global_write") {
                fa.no_global_write = true;
            } else if (tag == "traceql::no_external_lib") {
                fa.no_external_lib = true;
            } else if (tag.starts_with("traceql::forbid_lib:")) {
                fa.forbid_libs.push_back(tag.substr(20).str());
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

    void enforceAnnotationContracts(IrPassContext &ctx, const llvm::Function &F,
                                    const std::string &caller_name,
                                    const traceql::FunctionPerfMetric &fn_metric,
                                    const FunctionScanState &st, const FunctionAnnotations &ann) {
        if (ann.max_stack_bytes > 0 && st.total_static_alloca_bytes > ann.max_stack_bytes) {
            emitSinglePerfFinding(
                ctx.perf_findings, ctx.rules, &ctx.fail_build_count, TargetDomain::Cpu, "*",
                PerfCategory::L1L3Locality, PerfSeverity::Critical, "perf/stack-budget-exceeded",
                "Function exceeded traceql::max_stack budget", caller_name, fn_metric.file, fn_metric.line, 0,
                95u,
                "Static stack alloca " + std::to_string(st.total_static_alloca_bytes) +
                    "B exceeds traceql::max_stack:" + std::to_string(ann.max_stack_bytes) + "B.",
                "Move large buffers to heap/arena or static scratch storage.");
        }
        if (ann.max_icache_bytes > 0) {
            uint64_t est_bytes = 0;
            for (const llvm::BasicBlock &BB : F) {
                for (const llvm::Instruction &I : BB) {
                    if (!I.isDebugOrPseudoInst()) {
                        est_bytes += 4u;
                    }
                }
            }
            if (est_bytes > ann.max_icache_bytes) {
                emitSinglePerfFinding(
                    ctx.perf_findings, ctx.rules, &ctx.fail_build_count, TargetDomain::Cpu, "*",
                    PerfCategory::L1L3Locality, PerfSeverity::Critical, "perf/icache-budget-exceeded",
                    "Function exceeded traceql::max_icache budget", caller_name, fn_metric.file, fn_metric.line,
                    0, 90u,
                    "Estimated code size ~" + std::to_string(est_bytes) +
                        "B exceeds traceql::max_icache:" + std::to_string(ann.max_icache_bytes) + "B.",
                    "Outline cold branches or split the function to keep it within L1 I-cache.");
            }
        }
        if (!ann.no_lock && !ann.no_syscall && !ann.no_global_write && !ann.no_external_lib &&
            ann.forbid_libs.empty()) {
            return;
        }
        for (const llvm::BasicBlock &BB : F) {
            for (const llvm::Instruction &I : BB) {
                if (ann.no_global_write) {
                    const llvm::Value *ptr = nullptr;
                    if (const auto *SI = llvm::dyn_cast<llvm::StoreInst>(&I)) {
                        ptr = SI->getPointerOperand();
                    } else if (const auto *AI = llvm::dyn_cast<llvm::AtomicRMWInst>(&I)) {
                        ptr = AI->getPointerOperand();
                    } else if (const auto *CI = llvm::dyn_cast<llvm::AtomicCmpXchgInst>(&I)) {
                        ptr = CI->getPointerOperand();
                    }
                    if (ptr != nullptr && llvm::isa<llvm::GlobalVariable>(ptr->stripPointerCasts())) {
                        std::string f_file;
                        uint32_t f_line = 0, f_col = 0;
                        populatePerfLocation(&I, F, ctx.config, f_file, f_line, f_col);
                        emitSinglePerfFinding(
                            ctx.perf_findings, ctx.rules, &ctx.fail_build_count, TargetDomain::Cpu, "*",
                            PerfCategory::L1L3Locality, PerfSeverity::Critical, "perf/global-write-violation",
                            "Global/static write inside traceql::no_global_write/pure function", caller_name,
                            f_file, f_line, f_col, 90u,
                            "Store targets global variable '" + ptr->stripPointerCasts()->getName().str() + "'.",
                            "Pass state explicitly by reference or keep writes local to the stack frame.");
                    }
                }
                const auto *CB = llvm::dyn_cast<llvm::CallBase>(&I);
                if (CB == nullptr) {
                    continue;
                }
                if (ann.no_syscall && CB->isInlineAsm()) {
                    const auto *IA = llvm::dyn_cast<llvm::InlineAsm>(CB->getCalledOperand());
                    if (IA != nullptr && IA->getAsmString().find("syscall") != std::string::npos) {
                        std::string f_file;
                        uint32_t f_line = 0, f_col = 0;
                        populatePerfLocation(CB, F, ctx.config, f_file, f_line, f_col);
                        emitSinglePerfFinding(
                            ctx.perf_findings, ctx.rules, &ctx.fail_build_count, TargetDomain::Cpu, "*",
                            PerfCategory::L1L3Locality, PerfSeverity::Critical, "perf/no-syscall-violation",
                            "Inline syscall inside traceql::no_syscall function", caller_name, f_file, f_line,
                            f_col, 95u, "Inline assembly executes a raw syscall instruction.",
                            "Move syscall I/O out of this function or delegate via a worker queue.");
                    }
                    continue;
                }
                const llvm::Function *callee = CB->getCalledFunction();
                if (callee == nullptr || callee->isIntrinsic()) {
                    continue;
                }
                const llvm::StringRef raw = callee->getName();
                const std::string dem = llvm::demangle(raw.str());
                if (ann.no_lock && ctx.rules.matchCall(IrRuleKind::LockInLoop, raw, dem, 1u, true) != nullptr) {
                    std::string f_file;
                    uint32_t f_line = 0, f_col = 0;
                    populatePerfLocation(CB, F, ctx.config, f_file, f_line, f_col);
                    emitSinglePerfFinding(
                        ctx.perf_findings, ctx.rules, &ctx.fail_build_count, TargetDomain::Cpu, "*",
                        PerfCategory::L1L3Locality, PerfSeverity::Critical, "perf/no-lock-violation",
                        "Lock acquisition inside traceql::no_lock function", caller_name, f_file, f_line, f_col,
                        95u, "Call to '" + dem + "' violates traceql::no_lock contract.",
                        "Replace with lock-free atomics/queues or move locking outside this path.");
                }
                if (ann.no_syscall && (raw == "syscall" || raw == "open" || raw == "read" || raw == "write" ||
                                       raw == "popen" || raw == "fopen" || raw == "futex")) {
                    std::string f_file;
                    uint32_t f_line = 0, f_col = 0;
                    populatePerfLocation(CB, F, ctx.config, f_file, f_line, f_col);
                    emitSinglePerfFinding(
                        ctx.perf_findings, ctx.rules, &ctx.fail_build_count, TargetDomain::Cpu, "*",
                        PerfCategory::L1L3Locality, PerfSeverity::Critical, "perf/no-syscall-violation",
                        "Syscall/blocking OS call inside traceql::no_syscall function", caller_name, f_file,
                        f_line, f_col, 95u, "Call to '" + dem + "' violates traceql::no_syscall contract.",
                        "Defer OS/syscall work off this execution path.");
                }
                if ((ann.no_external_lib || !ann.forbid_libs.empty()) && callee->isDeclaration()) {
                    std::string f_file;
                    uint32_t f_line = 0, f_col = 0;
                    populatePerfLocation(CB, F, ctx.config, f_file, f_line, f_col);
                    emitSinglePerfFinding(
                        ctx.perf_findings, ctx.rules, &ctx.fail_build_count, TargetDomain::Cpu, "*",
                        PerfCategory::L1L3Locality, PerfSeverity::High, "deps/annotated-external-call",
                        "External declaration call inside traceql::no_external_lib/forbid_lib function",
                        caller_name, f_file, f_line, f_col, 75u,
                        "Call to external symbol '" + dem + "' requires post-link verification against forbid_lib.",
                        "Inline, interpose via traceql_interpose, or verify with --check-abi/--freestanding-check.");
                }
            }
        }
    }

} // namespace traceql::ir_internal
