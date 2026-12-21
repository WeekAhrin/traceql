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

        llvm::CallBase *emitReplacementCall(llvm::CallBase *CB, llvm::FunctionCallee callee,
                                            llvm::ArrayRef<llvm::Value *> args) {
            llvm::IRBuilder<> Builder(CB);
            llvm::CallBase *NewCB = nullptr;
            if (auto *II = llvm::dyn_cast<llvm::InvokeInst>(CB)) {
                auto *NewII = Builder.CreateInvoke(callee, II->getNormalDest(), II->getUnwindDest(), args);
                NewII->setCallingConv(II->getCallingConv());
                NewCB = NewII;
            } else {
                auto *NewCI = Builder.CreateCall(callee, args);
                NewCI->setCallingConv(CB->getCallingConv());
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

        for (llvm::Function &F : M) {
            if (F.isDeclaration()) {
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
                    args.reserve(CB->arg_size());
                    for (unsigned i = 0; i < CB->arg_size(); ++i) {
                        args.push_back(CB->getArgOperand(i));
                    }
                    emitReplacementCall(CB, target, args);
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
                args.reserve(CB->arg_size());
                for (unsigned i = 0; i < CB->arg_size(); ++i) {
                    args.push_back(CB->getArgOperand(i));
                }
                emitReplacementCall(CB, llvm::FunctionCallee(OrigFT, FnPtr), args);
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
            for (const InterposeArgSpec &spec : rule.prepend_args) {
                llvm::Value *v = materializeConstArg(Ctx, spec);
                new_args.push_back(v);
                new_param_tys.push_back(v->getType());
            }
            if (rule.arg_map.empty()) {
                for (unsigned i = 0; i < CB->arg_size(); ++i) {
                    llvm::Value *v = CB->getArgOperand(i);
                    new_args.push_back(v);
                    new_param_tys.push_back(v->getType());
                }
            } else {
                for (int idx : rule.arg_map) {
                    if (idx >= 0 && static_cast<unsigned>(idx) < CB->arg_size()) {
                        llvm::Value *v = CB->getArgOperand(static_cast<unsigned>(idx));
                        new_args.push_back(v);
                        new_param_tys.push_back(v->getType());
                    }
                }
            }
            for (const InterposeArgSpec &spec : rule.append_args) {
                llvm::Value *v = materializeConstArg(Ctx, spec);
                new_args.push_back(v);
                new_param_tys.push_back(v->getType());
            }
            llvm::FunctionType *ProxyFT =
                llvm::FunctionType::get(OrigFT->getReturnType(), new_param_tys, false);
            llvm::FunctionCallee proxy_callee = M.getOrInsertFunction(rule.to, ProxyFT);
            emitReplacementCall(CB, proxy_callee, new_args);
            ++stats.calls_rewritten;
            ++stats.proxy_rewrites;
        }

        return stats;
    }

} // namespace traceql
