#include "traceql_interpose/ir_interpose_pass.h"

#include "llvm/Demangle/Demangle.h"
#include "llvm/IR/BasicBlock.h"
#include "llvm/IR/Constants.h"
#include "llvm/IR/DebugInfoMetadata.h"
#include "llvm/IR/DebugLoc.h"
#include "llvm/IR/DerivedTypes.h"
#include "llvm/IR/Function.h"
#include "llvm/IR/GlobalVariable.h"
#include "llvm/IR/IRBuilder.h"
#include "llvm/IR/InstrTypes.h"
#include "llvm/IR/Instructions.h"
#include "llvm/IR/Intrinsics.h"
#include "llvm/IR/Module.h"
#include "llvm/IR/Type.h"
#include "llvm/Support/CommandLine.h"
#include "llvm/Support/raw_ostream.h"

#include <cctype>
#include <string>
#include <unordered_set>
#include <vector>

namespace traceql {

    namespace {

        llvm::cl::opt<bool> TraceqlInterposeLog(
            "traceql-interpose-log",
            llvm::cl::desc("Emit real-time notes for each TraceQL IR interposition rewrite"),
            llvm::cl::init(false));

        void logRewrite(const llvm::Module &M, const llvm::Instruction *Inst, const char *mode_name,
                        const std::string &from, const std::string &to) {
            std::string file = M.getSourceFileName();
            unsigned line = 0;
            unsigned col = 0;
            if (const llvm::DebugLoc &dl = Inst->getDebugLoc(); dl) {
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

        std::string sanitizeSymbolForIdent(std::string_view name) {
            std::string out;
            out.reserve(name.size());
            for (const unsigned char ch : name) {
                if (std::isalnum(ch) || ch == '_') {
                    out.push_back(static_cast<char>(ch));
                } else {
                    out.push_back('_');
                }
            }
            return out;
        }

        std::string expandSymbolTemplate(std::string tmpl, std::string_view symbol) {
            constexpr std::string_view kToken = "{symbol}";
            size_t pos = 0;
            while ((pos = tmpl.find(kToken, pos)) != std::string::npos) {
                tmpl.replace(pos, kToken.size(), symbol);
                pos += symbol.size();
            }
            return tmpl;
        }

        std::string joinLibraryList(const InterposeRewriteRule &rule) {
            std::string out = rule.library;
            for (const std::string &fb : rule.fallback_libs) {
                if (!fb.empty()) {
                    if (!out.empty()) {
                        out.push_back('|');
                    }
                    out += fb;
                }
            }
            return out;
        }

        bool isLazyDlHelperSymbol(std::string_view name) noexcept {
            return name == "tq_prov_dl_resolve_slot" ||
                   name == "tq_prov_dlopen_cached" ||
                   name == "tq_prov_dlsym_cached" ||
                   name == "tq_prov_gfx_set_proc_loader";
        }

        llvm::GlobalVariable *getOrCreateCStringGlobal(llvm::Module &M, const std::string &name,
                                                       const std::string &value) {
            if (auto *existing = M.getNamedGlobal(name)) {
                return existing;
            }
            llvm::Constant *init = llvm::ConstantDataArray::getString(M.getContext(), value, true);
            auto *gv = new llvm::GlobalVariable(M, init->getType(), true, llvm::GlobalValue::PrivateLinkage, init, name);
            gv->setUnnamedAddr(llvm::GlobalValue::UnnamedAddr::Global);
            gv->setAlignment(llvm::Align(1));
            return gv;
        }

        llvm::GlobalVariable *getOrCreateLazyDlSlot(llvm::Module &M, const std::string &callee_name) {
            const std::string slot_name = "__tq_dl_slot_" + sanitizeSymbolForIdent(callee_name);
            if (auto *existing = M.getNamedGlobal(slot_name)) {
                return existing;
            }
            llvm::PointerType *PtrTy = llvm::PointerType::getUnqual(M.getContext());
            auto *gv = new llvm::GlobalVariable(
                M, PtrTy, false, llvm::GlobalValue::LinkOnceODRLinkage,
                llvm::ConstantPointerNull::get(PtrTy), slot_name);
            gv->setAlignment(llvm::Align(sizeof(void *)));
            gv->setVisibility(llvm::GlobalValue::HiddenVisibility);
            return gv;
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

        const char *mapMathIntrinsicName(llvm::Intrinsic::ID iid, bool is_f32) noexcept {
            switch (iid) {
                case llvm::Intrinsic::sin:       return is_f32 ? "sinf"       : "sin";
                case llvm::Intrinsic::cos:       return is_f32 ? "cosf"       : "cos";
                case llvm::Intrinsic::tan:       return is_f32 ? "tanf"       : "tan";
                case llvm::Intrinsic::asin:      return is_f32 ? "asinf"      : "asin";
                case llvm::Intrinsic::acos:      return is_f32 ? "acosf"      : "acos";
                case llvm::Intrinsic::atan:      return is_f32 ? "atanf"      : "atan";
                case llvm::Intrinsic::atan2:     return is_f32 ? "atan2f"     : "atan2";
                case llvm::Intrinsic::sinh:      return is_f32 ? "sinhf"      : "sinh";
                case llvm::Intrinsic::cosh:      return is_f32 ? "coshf"      : "cosh";
                case llvm::Intrinsic::tanh:      return is_f32 ? "tanhf"      : "tanh";
                case llvm::Intrinsic::sqrt:      return is_f32 ? "sqrtf"      : "sqrt";
                case llvm::Intrinsic::pow:       return is_f32 ? "powf"       : "pow";
                case llvm::Intrinsic::floor:     return is_f32 ? "floorf"     : "floor";
                case llvm::Intrinsic::ceil:      return is_f32 ? "ceilf"      : "ceil";
                case llvm::Intrinsic::round:     return is_f32 ? "roundf"     : "round";
                case llvm::Intrinsic::trunc:     return is_f32 ? "truncf"     : "trunc";
                case llvm::Intrinsic::rint:      return is_f32 ? "rintf"      : "rint";
                case llvm::Intrinsic::nearbyint: return is_f32 ? "nearbyintf" : "nearbyint";
                case llvm::Intrinsic::log:       return is_f32 ? "logf"       : "log";
                case llvm::Intrinsic::log2:      return is_f32 ? "log2f"      : "log2";
                case llvm::Intrinsic::log10:     return is_f32 ? "log10f"     : "log10";
                case llvm::Intrinsic::exp:       return is_f32 ? "expf"       : "exp";
                case llvm::Intrinsic::exp2:      return is_f32 ? "exp2f"      : "exp2";
                case llvm::Intrinsic::fma:       return is_f32 ? "fmaf"       : "fma";
                case llvm::Intrinsic::copysign:  return is_f32 ? "copysignf"  : "copysign";
                case llvm::Intrinsic::ldexp:     return is_f32 ? "ldexpf"     : "ldexp";
                default:                         return nullptr;
            }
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

        llvm::FunctionType *buildScalarMathFnType(llvm::CallBase *CB, llvm::Type *scalar_ret_ty) {
            std::vector<llvm::Type *> param_tys;
            param_tys.reserve(CB->arg_size());
            for (unsigned i = 0; i < CB->arg_size(); ++i) {
                param_tys.push_back(CB->getArgOperand(i)->getType()->getScalarType());
            }
            return llvm::FunctionType::get(scalar_ret_ty, param_tys, false);
        }

        llvm::Value *emitScalarizedVectorMathCall(llvm::IRBuilder<> &Builder, llvm::Module &M,
                                                  const std::string &target_name,
                                                  llvm::FixedVectorType *vty,
                                                  llvm::ArrayRef<llvm::Value *> operands,
                                                  const llvm::DebugLoc &dl) {
            llvm::Type *elem_ty = vty->getElementType();
            std::vector<llvm::Type *> param_tys;
            param_tys.reserve(operands.size());
            for (llvm::Value *op : operands) {
                param_tys.push_back(op->getType()->getScalarType());
            }
            llvm::FunctionType *scalar_ft = llvm::FunctionType::get(elem_ty, param_tys, false);
            llvm::FunctionCallee target = M.getOrInsertFunction(target_name, scalar_ft);
            llvm::Value *vec = llvm::PoisonValue::get(vty);
            const unsigned lanes = vty->getNumElements();
            for (unsigned lane = 0; lane < lanes; ++lane) {
                std::vector<llvm::Value *> call_args;
                call_args.reserve(operands.size());
                for (llvm::Value *op : operands) {
                    if (op->getType()->isVectorTy()) {
                        call_args.push_back(Builder.CreateExtractElement(op, Builder.getInt32(lane)));
                    } else {
                        call_args.push_back(op);
                    }
                }
                llvm::CallInst *ci = Builder.CreateCall(target, call_args);
                ci->setDebugLoc(dl);
                vec = Builder.CreateInsertElement(vec, ci, Builder.getInt32(lane));
            }
            return vec;
        }

    } // namespace

    IrInterposeStats applyIrInterposition(llvm::Module &M, const InterposeConfig &cfg) {
        IrInterposeStats stats;
        if (!cfg.enabled || cfg.rewrites.empty()) {
            return stats;
        }

        struct PendingRewrite {
            llvm::CallBase *call{nullptr};
            llvm::BinaryOperator *frem{nullptr};
            llvm::ResumeInst *resume{nullptr};
            const InterposeRewriteRule *rule{nullptr};
            const InterposeRewriteRule *cos_rule{nullptr}; // Used for llvm.sincos
            std::string callee_name;
            llvm::Intrinsic::ID intrinsic_id{llvm::Intrinsic::not_intrinsic};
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
                    // Rewrite `resume` terminator when `_Unwind_Resume` is interposed directly.
                    if (auto *RI = llvm::dyn_cast<llvm::ResumeInst>(&I)) {
                        const InterposeRewriteRule *rule = cfg.matchCall("_Unwind_Resume", "_Unwind_Resume");
                        if (rule != nullptr && rule->mode == InterposeMode::Direct && caller_raw != rule->to) {
                            PendingRewrite pr;
                            pr.resume = RI;
                            pr.rule = rule;
                            pr.callee_name = "_Unwind_Resume";
                            worklist.push_back(std::move(pr));
                        }
                        continue;
                    }

                    // Rewrite floating-point remainder (`frem` -> `fmod`/`fmodf`) before backend lowers it to libm.
                    if (auto *BO = llvm::dyn_cast<llvm::BinaryOperator>(&I);
                        BO != nullptr && BO->getOpcode() == llvm::Instruction::FRem) {
                        llvm::Type *Ty = BO->getType();
                        llvm::Type *ElemTy = Ty->getScalarType();
                        const bool is_f32 = ElemTy->isFloatTy();
                        const bool is_f64 = ElemTy->isDoubleTy();
                        const bool is_supported_shape =
                            (is_f32 || is_f64) && (!Ty->isVectorTy() || llvm::isa<llvm::FixedVectorType>(Ty));
                        if (is_supported_shape) {
                            const char *name = is_f32 ? "fmodf" : "fmod";
                            const InterposeRewriteRule *rule = cfg.matchCall(name, name);
                            if (rule != nullptr && rule->mode == InterposeMode::Direct && caller_raw != rule->to) {
                                PendingRewrite pr;
                                pr.frem = BO;
                                pr.rule = rule;
                                pr.callee_name = name;
                                worklist.push_back(std::move(pr));
                            }
                        }
                        continue;
                    }

                    auto *CB = llvm::dyn_cast<llvm::CallBase>(&I);
                    if (CB == nullptr || CB->isInlineAsm()) {
                        continue;
                    }
                    llvm::Function *Callee = CB->getCalledFunction();
                    if (Callee == nullptr) {
                        continue;
                    }
                    if (Callee->isIntrinsic()) {
                        const llvm::Intrinsic::ID iid = Callee->getIntrinsicID();
                        const char *mem_name = nullptr;
                        if (iid == llvm::Intrinsic::memcpy) {
                            mem_name = "memcpy";
                        } else if (iid == llvm::Intrinsic::memset) {
                            mem_name = "memset";
                        } else if (iid == llvm::Intrinsic::memmove) {
                            mem_name = "memmove";
                        }
                        if (mem_name != nullptr && CB->arg_size() >= 3) {
                            const InterposeRewriteRule *mrule = cfg.matchCall(mem_name, mem_name);
                            if (mrule != nullptr && mrule->mode == InterposeMode::Direct && caller_raw != mrule->to) {
                                PendingRewrite pr;
                                pr.call = CB;
                                pr.rule = mrule;
                                pr.callee_name = mem_name;
                                pr.intrinsic_id = iid;
                                worklist.push_back(std::move(pr));
                            }
                            continue;
                        }

                        // Handle llvm.sincos returning {T, T} or {<N x T>, <N x T>}.
                        if (iid == llvm::Intrinsic::sincos && CB->arg_size() == 1) {
                            if (auto *STy = llvm::dyn_cast<llvm::StructType>(CB->getType());
                                STy != nullptr && STy->getNumElements() == 2) {
                                llvm::Type *PartTy = STy->getElementType(0);
                                llvm::Type *ElemTy = PartTy->getScalarType();
                                const bool is_f32 = ElemTy->isFloatTy();
                                const bool is_f64 = ElemTy->isDoubleTy();
                                const bool ok_shape =
                                    (is_f32 || is_f64) &&
                                    (!PartTy->isVectorTy() || llvm::isa<llvm::FixedVectorType>(PartTy));
                                if (ok_shape) {
                                    const char *sin_name = is_f32 ? "sinf" : "sin";
                                    const char *cos_name = is_f32 ? "cosf" : "cos";
                                    const InterposeRewriteRule *srule = cfg.matchCall(sin_name, sin_name);
                                    const InterposeRewriteRule *crule = cfg.matchCall(cos_name, cos_name);
                                    if (srule != nullptr && crule != nullptr &&
                                        srule->mode == InterposeMode::Direct &&
                                        crule->mode == InterposeMode::Direct &&
                                        caller_raw != srule->to && caller_raw != crule->to) {
                                        PendingRewrite pr;
                                        pr.call = CB;
                                        pr.rule = srule;
                                        pr.cos_rule = crule;
                                        pr.callee_name = is_f32 ? "sincosf" : "sincos";
                                        pr.intrinsic_id = iid;
                                        worklist.push_back(std::move(pr));
                                    }
                                }
                            }
                            continue;
                        }

                        // Handle integer-returning rounding intrinsics (`llvm.lround`, `llvm.llround`).
                        if ((iid == llvm::Intrinsic::lround || iid == llvm::Intrinsic::llround) &&
                            CB->arg_size() == 1) {
                            llvm::Type *ArgTy = CB->getArgOperand(0)->getType();
                            if (ArgTy->isFloatTy() || ArgTy->isDoubleTy()) {
                                const bool is_f32 = ArgTy->isFloatTy();
                                const char *rname = (iid == llvm::Intrinsic::lround)
                                    ? (is_f32 ? "lroundf" : "lround")
                                    : (is_f32 ? "llroundf" : "llround");
                                const InterposeRewriteRule *mrule = cfg.matchCall(rname, rname);
                                if (mrule != nullptr && mrule->mode == InterposeMode::Direct &&
                                    caller_raw != mrule->to) {
                                    PendingRewrite pr;
                                    pr.call = CB;
                                    pr.rule = mrule;
                                    pr.callee_name = rname;
                                    pr.intrinsic_id = iid;
                                    worklist.push_back(std::move(pr));
                                }
                            }
                            continue;
                        }

                        llvm::Type *RetTy = CB->getType();
                        llvm::Type *ElemTy = RetTy->getScalarType();
                        const bool is_f32 = ElemTy->isFloatTy();
                        const bool is_f64 = ElemTy->isDoubleTy();
                        const bool ok_shape =
                            (is_f32 || is_f64) && (!RetTy->isVectorTy() || llvm::isa<llvm::FixedVectorType>(RetTy));
                        if (ok_shape) {
                            const char *math_name = mapMathIntrinsicName(iid, is_f32);
                            if (math_name != nullptr) {
                                const InterposeRewriteRule *mrule = cfg.matchCall(math_name, math_name);
                                if (mrule != nullptr && mrule->mode == InterposeMode::Direct && caller_raw != mrule->to) {
                                    PendingRewrite pr;
                                    pr.call = CB;
                                    pr.rule = mrule;
                                    pr.callee_name = math_name;
                                    pr.intrinsic_id = iid;
                                    worklist.push_back(std::move(pr));
                                }
                            }
                        }
                        continue;
                    }

                    const std::string callee_raw = Callee->getName().str();
                    if (isLazyDlHelperSymbol(callee_raw)) {
                        continue;
                    }
                    const std::string callee_dem = stripAbiDemangle(callee_raw);
                    const InterposeRewriteRule *rule = cfg.matchCall(callee_raw, callee_dem);
                    if (rule == nullptr) {
                        continue;
                    }
                    // LazyDl only rewrites external declarations so wildcards never hijack local helpers.
                    if (rule->mode == InterposeMode::LazyDl && !Callee->isDeclaration()) {
                        continue;
                    }
                    // Guard against self-recursion inside the provider function itself.
                    if (caller_raw == rule->to || callee_raw == rule->to) {
                        continue;
                    }
                    PendingRewrite pr;
                    pr.call = CB;
                    pr.rule = rule;
                    pr.callee_name = callee_raw;
                    worklist.push_back(std::move(pr));
                }
            }
        }

        llvm::LLVMContext &Ctx = M.getContext();
        llvm::PointerType *PtrTy = llvm::PointerType::getUnqual(Ctx);

        const bool emit_log = cfg.verbose || TraceqlInterposeLog;
        for (const PendingRewrite &item : worklist) {
            const InterposeRewriteRule &rule = *item.rule;

            // 0. Unwind resume terminator (`resume` -> `tq_prov_unwind_resume` + `unreachable`).
            if (item.resume != nullptr) {
                llvm::ResumeInst *RI = item.resume;
                if (emit_log) {
                    logRewrite(M, RI, "resume", item.callee_name, rule.to);
                }
                llvm::IRBuilder<> Builder(RI);
                llvm::Value *Val = RI->getValue();
                llvm::Value *ExcPtr = nullptr;
                if (Val->getType()->isStructTy() &&
                    llvm::cast<llvm::StructType>(Val->getType())->getNumElements() > 0 &&
                    llvm::cast<llvm::StructType>(Val->getType())->getElementType(0)->isPointerTy()) {
                    ExcPtr = Builder.CreateExtractValue(Val, {0}, "tq.exc");
                } else if (Val->getType()->isPointerTy()) {
                    ExcPtr = Val;
                } else {
                    ExcPtr = llvm::ConstantPointerNull::get(PtrTy);
                }
                llvm::FunctionType *ResumeFT =
                    llvm::FunctionType::get(llvm::Type::getVoidTy(Ctx), {PtrTy}, false);
                llvm::FunctionCallee target = M.getOrInsertFunction(rule.to, ResumeFT);
                llvm::CallInst *ci = Builder.CreateCall(target, {ExcPtr});
                ci->setDebugLoc(RI->getDebugLoc());
                Builder.CreateUnreachable();
                RI->eraseFromParent();
                ++stats.calls_rewritten;
                ++stats.direct_rewrites;
                continue;
            }

            // 1. Floating-point remainder (`frem` -> `fmod`/`fmodf`).
            if (item.frem != nullptr) {
                llvm::BinaryOperator *BO = item.frem;
                if (emit_log) {
                    logRewrite(M, BO, "frem", item.callee_name, rule.to);
                }
                llvm::IRBuilder<> Builder(BO);
                llvm::Value *Result = nullptr;
                if (auto *VTy = llvm::dyn_cast<llvm::FixedVectorType>(BO->getType())) {
                    Result = emitScalarizedVectorMathCall(
                        Builder, M, rule.to, VTy, {BO->getOperand(0), BO->getOperand(1)}, BO->getDebugLoc());
                } else {
                    llvm::Type *Ty = BO->getType();
                    llvm::FunctionType *FT = llvm::FunctionType::get(Ty, {Ty, Ty}, false);
                    llvm::FunctionCallee target = M.getOrInsertFunction(rule.to, FT);
                    llvm::CallInst *ci = Builder.CreateCall(target, {BO->getOperand(0), BO->getOperand(1)});
                    ci->setDebugLoc(BO->getDebugLoc());
                    Result = ci;
                }
                BO->replaceAllUsesWith(Result);
                BO->eraseFromParent();
                ++stats.calls_rewritten;
                ++stats.direct_rewrites;
                continue;
            }

            llvm::CallBase *CB = item.call;
            llvm::FunctionType *OrigFT = CB->getFunctionType();

            // 2. Lowered memory and math intrinsics (scalar and fixed-width vector).
            if (item.intrinsic_id != llvm::Intrinsic::not_intrinsic) {
                if (emit_log) {
                    logRewrite(M, CB, "intrinsic", item.callee_name, rule.to);
                }
                llvm::IRBuilder<> Builder(CB);
                if (item.intrinsic_id == llvm::Intrinsic::memcpy ||
                    item.intrinsic_id == llvm::Intrinsic::memset ||
                    item.intrinsic_id == llvm::Intrinsic::memmove) {
                    llvm::Type *I64Ty = llvm::Type::getInt64Ty(Ctx);
                    llvm::Type *I32Ty = llvm::Type::getInt32Ty(Ctx);
                    llvm::Value *Dst = CB->getArgOperand(0);
                    llvm::Value *Arg1 = CB->getArgOperand(1);
                    llvm::Value *Len = Builder.CreateZExtOrTrunc(CB->getArgOperand(2), I64Ty);
                    llvm::Type *Arg1Ty = PtrTy;
                    if (item.intrinsic_id == llvm::Intrinsic::memset) {
                        Arg1 = Builder.CreateZExtOrTrunc(Arg1, I32Ty);
                        Arg1Ty = I32Ty;
                    }
                    llvm::FunctionType *MemFT = llvm::FunctionType::get(PtrTy, {PtrTy, Arg1Ty, I64Ty}, false);
                    llvm::FunctionCallee target = M.getOrInsertFunction(rule.to, MemFT);
                    llvm::CallInst *NewCI = Builder.CreateCall(target, {Dst, Arg1, Len});
                    NewCI->setDebugLoc(CB->getDebugLoc());
                    CB->eraseFromParent();
                } else if (item.intrinsic_id == llvm::Intrinsic::sincos && item.cos_rule != nullptr) {
                    auto *STy = llvm::cast<llvm::StructType>(CB->getType());
                    llvm::Type *PartTy = STy->getElementType(0);
                    llvm::Value *Arg = CB->getArgOperand(0);
                    llvm::Value *SinVal = nullptr;
                    llvm::Value *CosVal = nullptr;
                    if (auto *VTy = llvm::dyn_cast<llvm::FixedVectorType>(PartTy)) {
                        SinVal = emitScalarizedVectorMathCall(Builder, M, rule.to, VTy, {Arg}, CB->getDebugLoc());
                        CosVal = emitScalarizedVectorMathCall(Builder, M, item.cos_rule->to, VTy, {Arg}, CB->getDebugLoc());
                    } else {
                        llvm::FunctionType *UnaryFT = llvm::FunctionType::get(PartTy, {PartTy}, false);
                        llvm::CallInst *sc = Builder.CreateCall(M.getOrInsertFunction(rule.to, UnaryFT), {Arg});
                        sc->setDebugLoc(CB->getDebugLoc());
                        llvm::CallInst *cc = Builder.CreateCall(M.getOrInsertFunction(item.cos_rule->to, UnaryFT), {Arg});
                        cc->setDebugLoc(CB->getDebugLoc());
                        SinVal = sc;
                        CosVal = cc;
                    }
                    llvm::Value *Agg = llvm::PoisonValue::get(STy);
                    Agg = Builder.CreateInsertValue(Agg, SinVal, {0});
                    Agg = Builder.CreateInsertValue(Agg, CosVal, {1});
                    CB->replaceAllUsesWith(Agg);
                    CB->eraseFromParent();
                } else if (auto *VTy = llvm::dyn_cast<llvm::FixedVectorType>(CB->getType())) {
                    std::vector<llvm::Value *> operands;
                    operands.reserve(CB->arg_size());
                    for (unsigned i = 0; i < CB->arg_size(); ++i) {
                        operands.push_back(CB->getArgOperand(i));
                    }
                    llvm::Value *VecRes =
                        emitScalarizedVectorMathCall(Builder, M, rule.to, VTy, operands, CB->getDebugLoc());
                    CB->replaceAllUsesWith(VecRes);
                    CB->eraseFromParent();
                } else {
                    std::vector<llvm::Value *> args;
                    std::vector<int> arg_idx_map;
                    args.reserve(CB->arg_size());
                    arg_idx_map.reserve(CB->arg_size());
                    for (unsigned i = 0; i < CB->arg_size(); ++i) {
                        args.push_back(CB->getArgOperand(i));
                        arg_idx_map.push_back(static_cast<int>(i));
                    }
                    llvm::FunctionType *ScalarFT = buildScalarMathFnType(CB, CB->getType());
                    llvm::FunctionCallee target = M.getOrInsertFunction(rule.to, ScalarFT);
                    emitReplacementCall(CB, target, args, buildRemappedAttrs(Ctx, CB, arg_idx_map));
                }
                ++stats.calls_rewritten;
                ++stats.direct_rewrites;
                continue;
            }

            // 3. Direct call rewrite.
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

            // 4. Table dispatch rewrite (supports `{symbol}` template for per-symbol slots).
            if (rule.mode == InterposeMode::Table) {
                const std::string slot_name = expandSymbolTemplate(rule.to, item.callee_name);
                if (emit_log) {
                    logRewrite(M, CB, "table", item.callee_name, slot_name);
                }
                llvm::GlobalVariable *Slot = M.getNamedGlobal(slot_name);
                if (Slot == nullptr) {
                    Slot = new llvm::GlobalVariable(M, PtrTy, false, llvm::GlobalValue::ExternalLinkage, nullptr,
                                                    slot_name);
                }
                llvm::IRBuilder<> Builder(CB);
                llvm::Value *FnPtr = Builder.CreateLoad(PtrTy, Slot, slot_name + ".fn");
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

            // 5. LazyDl: per-symbol atomic slot + cold dlopen/dlsym resolve block.
            if (rule.mode == InterposeMode::LazyDl) {
                const std::string lib_list = joinLibraryList(rule);
                if (emit_log) {
                    logRewrite(M, CB, "lazy_dl", item.callee_name, lib_list + ":" + item.callee_name);
                }
                llvm::Function *ParentFn = CB->getFunction();
                llvm::GlobalVariable *Slot = getOrCreateLazyDlSlot(M, item.callee_name);
                llvm::GlobalVariable *LibsGV = getOrCreateCStringGlobal(
                    M, ".tq.dl.libs." + sanitizeSymbolForIdent(lib_list), lib_list);
                llvm::GlobalVariable *SymGV = getOrCreateCStringGlobal(
                    M, ".tq.dl.sym." + sanitizeSymbolForIdent(item.callee_name), item.callee_name);

                llvm::BasicBlock *OrigBB = CB->getParent();
                llvm::BasicBlock *CallBB = OrigBB->splitBasicBlock(CB, "tq.dl.call");
                // Remove the unconditional branch emitted by splitBasicBlock so we can insert the null check.
                OrigBB->getTerminator()->eraseFromParent();

                llvm::BasicBlock *ResolveBB =
                    llvm::BasicBlock::Create(Ctx, "tq.dl.resolve", ParentFn, CallBB);

                llvm::IRBuilder<> OrigB(OrigBB);
                llvm::LoadInst *CachedPtr = OrigB.CreateLoad(PtrTy, Slot, "tq.dl.fp0");
                CachedPtr->setAtomic(llvm::AtomicOrdering::Acquire);
                CachedPtr->setAlignment(llvm::Align(sizeof(void *)));
                llvm::Value *IsNull = OrigB.CreateICmpEQ(
                    CachedPtr, llvm::ConstantPointerNull::get(PtrTy), "tq.dl.miss");
                OrigB.CreateCondBr(IsNull, ResolveBB, CallBB);

                llvm::IRBuilder<> ResB(ResolveBB);
                llvm::FunctionType *ResolverFT =
                    llvm::FunctionType::get(PtrTy, {PtrTy, PtrTy, PtrTy}, false);
                llvm::FunctionCallee ResolverFn = M.getOrInsertFunction(rule.to, ResolverFT);
                llvm::Value *ResolvedPtr = ResB.CreateCall(ResolverFn, {Slot, LibsGV, SymGV}, "tq.dl.fp1");
                ResB.CreateBr(CallBB);

                llvm::IRBuilder<> PhiB(&CallBB->front());
                llvm::PHINode *FnPtr = PhiB.CreatePHI(PtrTy, 2, "tq.dl.fp");
                FnPtr->addIncoming(CachedPtr, OrigBB);
                FnPtr->addIncoming(ResolvedPtr, ResolveBB);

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

            // 6. Proxy mode: supports extra leading/trailing context args and arbitrary argument reordering.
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
