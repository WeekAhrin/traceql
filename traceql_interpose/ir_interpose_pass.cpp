#include "traceql_interpose/ir_interpose_pass.h"

#include "llvm/Demangle/Demangle.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/DebugInfoMetadata.h"
#include "llvm/IR/DebugLoc.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/GlobalVariable.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/InstrTypes.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/Type.h"
#include "llvm/Support/CommandLine.h"
#include "llvm/Support/raw_ostream.h"

#include <string>
#include <unordered_set>
#include <vector>

namespace traceql {

    namespace {

        llvm::cl::opt<bool> TraceqlInterposeLog(
            "traceql-interpose-log",
            llvm::cl::desc("Emit real-time notes for each TraceQL IR interposition rewrite"),
            llvm::cl::init(false));

        void logRewrite(const llvm::Module &M, const llvm::CallBase *CB, const char *mode_name,
                        const std::string &from, const std::string &to) {
            std::string file = M.getSourceFileName();
            unsigned line = 0;
            unsigned col = 0;
            if (const llvm::DebugLoc &dl = CB->getDebugLoc(); dl) {
                line = dl.getLine();
                col = dl.getCol();
                if (const auto *scope = llvm::dyn_cast_or_null<llvm::DIScope>(dl.getScope())) {
                    if (!scope->getFilename().empty()) {
                        file = scope->getFilename().str();
                    }
                }
            }
            if (file.empty()) {
                file = "<module>";
            }
            llvm::errs() << file << ":" << line << ":" << col
                         << ": note: interpose [" << mode_name << "] '" << from << "' -> '" << to
                         << "' [-Winterpose/rewrite]\n";
        }

        llvm::Value *materializeConstArg(llvm::LLVMContext &Ctx, const InterposeArgSpec &spec) {
            switch (spec.kind) {
                case InterposeArgSpec::Kind::I64Const:
                    return llvm::ConstantInt::get(llvm::Type::getInt64Ty(Ctx), static_cast<uint64_t>(spec.value));
                case InterposeArgSpec::Kind::NullPtr:
                    return llvm::ConstantPointerNull::get(llvm::PointerType::getUnqual(Ctx));
                case InterposeArgSpec::Kind::I32Const:
                default:
                    return llvm::ConstantInt::get(llvm::Type::getInt32Ty(Ctx), static_cast<uint64_t>(spec.value));
            }
        }

        std::string stripAbiDemangle(const std::string &raw) {
            return llvm::demangle(raw);
        }

        // Collects functions tagged with `[[clang::annotate("traceql::no_interpose")]]` or `traceql::provider`.
        std::unordered_set<const llvm::Function *> collectAnnotatedSkipFunctions(const llvm::Module &M) {
            std::unordered_set<const llvm::Function *> skipped;
            const llvm::GlobalVariable *ann = M.getNamedGlobal("llvm.global.annotations");
            if (ann == nullptr || !ann->hasInitializer()) {
                return skipped;
            }
            const auto *arr = llvm::dyn_cast<llvm::ConstantArray>(ann->getInitializer());
            if (arr == nullptr) {
                return skipped;
            }
            for (const llvm::Use &op : arr->operands()) {
                const auto *cs = llvm::dyn_cast<llvm::ConstantStruct>(op.get());
                if (cs == nullptr || cs->getNumOperands() < 2) {
                    continue;
                }
                const auto *fn = llvm::dyn_cast<llvm::Function>(cs->getOperand(0)->stripPointerCasts());
                const auto *str_gv =
                    llvm::dyn_cast<llvm::GlobalVariable>(cs->getOperand(1)->stripPointerCasts());
                if (fn == nullptr || str_gv == nullptr || !str_gv->hasInitializer()) {
                    continue;
                }
                const auto *str_data = llvm::dyn_cast<llvm::ConstantDataArray>(str_gv->getInitializer());
                if (str_data == nullptr || !str_data->isCString()) {
                    continue;
                }
                const llvm::StringRef tag = str_data->getAsCString();
                if (tag == "traceql::no_interpose" || tag == "traceql::provider") {
                    skipped.insert(fn);
                }
            }
            return skipped;
        }

        // Builds a remapped AttributeList preserving ABI attributes (`sret`, `byval`, `inreg`,
        // `zeroext`, `signext`, `nonnull`, `noalias`, `align`, etc.) for Proxy and Table calls.
        llvm::AttributeList buildRemappedAttrs(llvm::LLVMContext &Ctx, const llvm::CallBase *CB,
                                               llvm::ArrayRef<int> new_to_old_arg) {
            const llvm::AttributeList orig = CB->getAttributes();
            llvm::AttrBuilder ret_attrs(Ctx, orig.getRetAttrs());
            llvm::AttrBuilder fn_attrs(Ctx, orig.getFnAttrs());
            llvm::SmallVector<std::pair<unsigned, llvm::AttributeSet>, 8> param_pairs;
            for (size_t new_i = 0; new_i < new_to_old_arg.size(); ++new_i) {
                const int old_i = new_to_old_arg[new_i];
                if (old_i >= 0 && static_cast<unsigned>(old_i) < CB->arg_size()) {
                    const llvm::AttributeSet pa = orig.getParamAttrs(static_cast<unsigned>(old_i));
                    if (pa.hasAttributes()) {
                        param_pairs.emplace_back(static_cast<unsigned>(new_i), pa);
                    }
                }
            }
            llvm::AttributeList result;
            if (orig.getFnAttrs().hasAttributes()) {
                result = result.addFnAttributes(Ctx, fn_attrs);
            }
            if (orig.getRetAttrs().hasAttributes()) {
                result = result.addRetAttributes(Ctx, ret_attrs);
            }
            for (const auto &[idx, pa] : param_pairs) {
                result = result.addParamAttributes(Ctx, idx, llvm::AttrBuilder(Ctx, pa));
            }
            return result;
        }

        llvm::CallBase *emitReplacementCall(llvm::CallBase *CB, llvm::FunctionCallee callee,
                                            llvm::ArrayRef<llvm::Value *> args,
                                            const llvm::AttributeList &attrs) {
            llvm::IRBuilder<> Builder(CB);
            llvm::CallBase *NewCB = nullptr;
            if (auto *II = llvm::dyn_cast<llvm::InvokeInst>(CB)) {
                auto *NewII = Builder.CreateInvoke(callee, II->getNormalDest(), II->getUnwindDest(), args);
                NewII->setCallingConv(II->getCallingConv());
                NewII->setAttributes(attrs);
                NewCB = NewII;
            } else {
                auto *NewCI = Builder.CreateCall(callee, args);
                NewCI->setCallingConv(CB->getCallingConv());
                NewCI->setAttributes(attrs);
                NewCB = NewCI;
            }
            NewCB->setDebugLoc(CB->getDebugLoc());
            if (!CB->getType()->isVoidTy()) {
                CB->replaceAllUsesWith(NewCB);
            }
            CB->eraseFromParent();
            return NewCB;
        }

    } // namespace

    IrInterposeStats applyIrInterposition(llvm::Module &M, const InterposeConfig &cfg) {
        IrInterposeStats stats;
        if (!cfg.enabled || cfg.rewrites.empty()) {
            return stats;
        }

        struct PendingRewrite {
            llvm::CallBase *call{nullptr};
            const InterposeRewriteRule *rule{nullptr};
            std::string callee_name;
        };
        std::vector<PendingRewrite> worklist;

        const auto skipped_fns = collectAnnotatedSkipFunctions(M);
        for (llvm::Function &F : M) {
            if (F.isDeclaration() || skipped_fns.contains(&F)) {
                continue;
            }
            const std::string caller_raw = F.getName().str();
            for (llvm::BasicBlock &BB : F) {
                for (llvm::Instruction &I : BB) {
                    auto *CB = llvm::dyn_cast<llvm::CallBase>(&I);
                    if (CB == nullptr || CB->isInlineAsm()) {
                        continue;
                    }
                    llvm::Function *Callee = CB->getCalledFunction();
                    if (Callee == nullptr) {
                        continue;
                    }
                    if (Callee->isIntrinsic()) {
                        continue;
                    }
                    const std::string callee_raw = Callee->getName().str();
                    const std::string callee_dem = stripAbiDemangle(callee_raw);
                    const InterposeRewriteRule *rule = cfg.matchCall(callee_raw, callee_dem);
                    if (rule == nullptr) {
                        continue;
                    }
                    // Guard against self-recursion inside the provider function itself.
                    if (caller_raw == rule->to || callee_raw == rule->to) {
                        continue;
                    }
                    worklist.push_back(PendingRewrite{CB, rule, callee_raw});
                }
            }
        }

        llvm::LLVMContext &Ctx = M.getContext();
        llvm::PointerType *PtrTy = llvm::PointerType::getUnqual(Ctx);

        const bool emit_log = cfg.verbose || TraceqlInterposeLog;
        for (const PendingRewrite &item : worklist) {
            llvm::CallBase *CB = item.call;
            const InterposeRewriteRule &rule = *item.rule;
            llvm::FunctionType *OrigFT = CB->getFunctionType();

            if (rule.mode == InterposeMode::Direct) {
                if (emit_log) {
                    logRewrite(M, CB, "direct", item.callee_name, rule.to);
                }
                llvm::FunctionCallee target = M.getOrInsertFunction(rule.to, OrigFT);
                if (auto *Fn = llvm::dyn_cast<llvm::Function>(target.getCallee())) {
                    CB->setCalledFunction(Fn);
                } else {
                    std::vector<llvm::Value *> args;
                    std::vector<int> arg_idx_map;
                    args.reserve(CB->arg_size());
                    arg_idx_map.reserve(CB->arg_size());
                    for (unsigned i = 0; i < CB->arg_size(); ++i) {
                        args.push_back(CB->getArgOperand(i));
                        arg_idx_map.push_back(static_cast<int>(i));
                    }
                    emitReplacementCall(CB, target, args, buildRemappedAttrs(Ctx, CB, arg_idx_map));
                }
                ++stats.calls_rewritten;
                ++stats.direct_rewrites;
                continue;
            }

            if (rule.mode == InterposeMode::Table) {
                if (emit_log) {
                    logRewrite(M, CB, "table", item.callee_name, rule.to);
                }
                llvm::GlobalVariable *Slot = M.getNamedGlobal(rule.to);
                if (Slot == nullptr) {
                    Slot = new llvm::GlobalVariable(M, PtrTy, false, llvm::GlobalValue::ExternalLinkage, nullptr,
                                                    rule.to);
                }
                llvm::IRBuilder<> Builder(CB);
                llvm::Value *FnPtr = Builder.CreateLoad(PtrTy, Slot, rule.to + ".fn");
                std::vector<llvm::Value *> args;
                std::vector<int> arg_idx_map;
                args.reserve(CB->arg_size());
                arg_idx_map.reserve(CB->arg_size());
                for (unsigned i = 0; i < CB->arg_size(); ++i) {
                    args.push_back(CB->getArgOperand(i));
                    arg_idx_map.push_back(static_cast<int>(i));
                }
                emitReplacementCall(CB, llvm::FunctionCallee(OrigFT, FnPtr), args,
                                    buildRemappedAttrs(Ctx, CB, arg_idx_map));
                ++stats.calls_rewritten;
                ++stats.table_rewrites;
                continue;
            }

            // Proxy mode: supports extra leading/trailing context args and arbitrary argument reordering.
            if (emit_log) {
                logRewrite(M, CB, "proxy", item.callee_name, rule.to);
            }
            std::vector<llvm::Value *> new_args;
            std::vector<llvm::Type *> new_param_tys;
            std::vector<int> new_to_old_arg;
            // Preserve `sret` in slot 0 when original call returns a large object via hidden pointer.
            const bool has_sret0 = CB->arg_size() > 0 && CB->paramHasAttr(0, llvm::Attribute::StructRet);
            unsigned start_orig = 0;
            if (has_sret0) {
                llvm::Value *v = CB->getArgOperand(0);
                new_args.push_back(v);
                new_param_tys.push_back(v->getType());
                new_to_old_arg.push_back(0);
                start_orig = 1;
            }
            for (const InterposeArgSpec &spec : rule.prepend_args) {
                llvm::Value *v = materializeConstArg(Ctx, spec);
                new_args.push_back(v);
                new_param_tys.push_back(v->getType());
                new_to_old_arg.push_back(-1);
            }
            if (rule.arg_map.empty()) {
                for (unsigned i = start_orig; i < CB->arg_size(); ++i) {
                    llvm::Value *v = CB->getArgOperand(i);
                    new_args.push_back(v);
                    new_param_tys.push_back(v->getType());
                    new_to_old_arg.push_back(static_cast<int>(i));
                }
            } else {
                for (int idx : rule.arg_map) {
                    const int mapped = has_sret0 ? (idx + 1) : idx;
                    if (mapped >= 0 && static_cast<unsigned>(mapped) < CB->arg_size()) {
                        llvm::Value *v = CB->getArgOperand(static_cast<unsigned>(mapped));
                        new_args.push_back(v);
                        new_param_tys.push_back(v->getType());
                        new_to_old_arg.push_back(mapped);
                    }
                }
            }
            for (const InterposeArgSpec &spec : rule.append_args) {
                llvm::Value *v = materializeConstArg(Ctx, spec);
                new_args.push_back(v);
                new_param_tys.push_back(v->getType());
                new_to_old_arg.push_back(-1);
            }
            llvm::FunctionType *ProxyFT =
                llvm::FunctionType::get(OrigFT->getReturnType(), new_param_tys, false);
            llvm::FunctionCallee proxy_callee = M.getOrInsertFunction(rule.to, ProxyFT);
            emitReplacementCall(CB, proxy_callee, new_args, buildRemappedAttrs(Ctx, CB, new_to_old_arg));
            ++stats.calls_rewritten;
            ++stats.proxy_rewrites;
        }

        return stats;
    }

} // namespace traceql
