#include "traceql_plugin/ast_internal.h"
#include "traceql_analysis/entropy_analyzer.h"
#include "traceql_base/binary_symbol_parser.h"
#include "traceql_base/remote_symbol_resolver.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <map>
#include <queue>

#if CLANG_PLUGIN_AVAILABLE
#include "clang/AST/Attr.h"
#include "clang/AST/GlobalDecl.h"
#include "clang/AST/RecordLayout.h"
#include "clang/Analysis/CFG.h"
#include "llvm/Support/raw_ostream.h"
#endif

namespace traceql {

#if CLANG_PLUGIN_AVAILABLE
    using namespace ast_detail;

    void RuntimeDependencyVisitor::inspectFunction(const clang::FunctionDecl *FD, clang::SourceLocation call_loc,
                                                   const char *usage_type, const clang::CallExpr *call_expr,
                                                   const clang::CXXConstructExpr *ctor_expr,
                                                   const ExtractedCallTelemetry *arg_telemetry) {
        std::string header_filename;
        const bool in_system = findSystemHeaderDecl(FD, header_filename);
        const bool is_builtin = (FD->getBuiltinID() != 0);

        // Internal project function defined in user code (not a system header, not a builtin)
        if (!in_system && !is_builtin && FD->hasBody()) {
            if (collector_ && call_expr) {
                CallPatternRecord rec;
                rec.caller_function = current_caller_;
                rec.symbol = FD->getNameAsString();
                const std::string mangled = mangleDeclName(FD);
                rec.mangled_symbol = mangled.empty() ? rec.symbol : mangled;
                rec.library = "intra-tu";
                rec.category = "IntraTU";
                rec.kind = "intra_tu_call";
                rec.return_type = FD->getReturnType().getAsString();
                rec.is_variadic = FD->isVariadic();
                for (const clang::ParmVarDecl *param : FD->parameters()) {
                    rec.param_types.push_back(param->getType().getAsString());
                }
                collectArgLiterals(call_expr, rec.arg_literals);
                rec.behavior_category = "Benign";
                rec.risk_score = 0;
                const FunctionTaintSummary *callee_sum = summary_table_.findSummary(FD->getQualifiedNameAsString());
                if (!callee_sum) {
                    callee_sum = summary_table_.findSummary(FD->getNameAsString());
                }
                if (callee_sum) {
                    for (const uint32_t sink_idx : callee_sum->param_sinks) {
                        if (sink_idx < call_expr->getNumArgs()) {
                            if (const uintptr_t arg_key = resolveTaintKey(call_expr->getArg(sink_idx))) {
                                if (taint_tracker_.isTainted(arg_key)) {
                                    rec.behavior_tags.push_back("tainted_buffer_exec_flow");
                                    rec.risk_score = 35;
                                    break;
                                }
                            }
                        }
                    }
                }
                rec.is_intra_tu_call = true;
                rec.is_auto_init_entrypoint = current_is_auto_init_;
                rec.entrypoint_kind = current_entrypoint_kind_;
                fillPresumedLocation(call_loc, rec.source_file, rec.line, rec.column);
                collector_->add(std::move(rec));
            }
            return;
        }

        if (header_filename.empty() && FD->getLocation().isValid()) {
            header_filename = sm_.getFilename(FD->getLocation()).str();
        }

        const std::string name = FD->getNameAsString();
        const std::string mangled = mangleDeclName(FD);

        // 1. Dynamic library export resolution (unmangled first, then mangled C++ ABI name)
        auto &registry = DynamicSymbolRegistry::instance();
        std::string resolved_lib_name;
        auto dyn_match = registry.findLibraryForSymbol(name);
        if (dyn_match.empty() && !mangled.empty()) {
            dyn_match = registry.findLibraryForSymbol(mangled);
        }
        if (!dyn_match.empty()) {
            resolved_lib_name = std::string(dyn_match);
        }

        // 2. Physical header path metadata (zero hardcoded library names)
        HeaderPathInfo header_info{};
        if (!header_filename.empty()) {
            header_info = classifyHeaderPath(header_filename, platform_);
        }

        // 3. Remote / manifest resolver fallback if still unresolved
        if (resolved_lib_name.empty()) {
            auto remote_match = RemoteSymbolResolver::instance().lookup(name);
            if (!remote_match.empty()) {
                resolved_lib_name = std::string(remote_match);
            }
        }

        const bool is_external_dependency = in_system || is_builtin || !FD->hasBody() || !resolved_lib_name.empty();

        if (!is_external_dependency) {
            return;
        }

        if (resolved_lib_name.empty()) {
            if (is_builtin) {
                resolved_lib_name = "compiler-builtin";
            } else if (FD->hasBody() && !header_info.module_hint.empty()) {
                resolved_lib_name = "header-inline (" + header_info.module_hint + ")";
            } else if (!header_filename.empty()) {
                resolved_lib_name = header_filename;
            } else {
                resolved_lib_name = "unresolved external symbol";
            }
        }

        const std::string category =
            is_builtin ? "CompilerBuiltin"
                       : (!header_info.module_hint.empty() ? header_info.module_hint : "ExternalSymbol");

        if (collector_) {
            CallPatternRecord rec;
            rec.caller_function = current_caller_;
            rec.symbol = name;
            rec.mangled_symbol = mangled.empty() ? name : mangled;
            rec.library = resolved_lib_name;
            rec.category = category;
            rec.kind = usage_type ? usage_type : "call";
            rec.return_type = FD->getReturnType().getAsString();
            rec.is_variadic = FD->isVariadic();
            for (const clang::ParmVarDecl *param : FD->parameters()) {
                rec.param_types.push_back(param->getType().getAsString());
            }

            bool all_const = true;
            if (call_expr) {
                for (const clang::Expr *arg : call_expr->arguments()) {
                    bool arg_const = false;
                    rec.arg_shapes.push_back(classifyArgShape(arg, arg_const));
                    all_const = all_const && arg_const;
                }
                collectArgLiterals(call_expr, rec.arg_literals);
            } else if (ctor_expr) {
                for (const clang::Expr *arg : ctor_expr->arguments()) {
                    bool arg_const = false;
                    rec.arg_shapes.push_back(classifyArgShape(arg, arg_const));
                    all_const = all_const && arg_const;
                }
            } else {
                all_const = false;
            }
            rec.all_args_constant = all_const && !rec.arg_shapes.empty();

            fillPresumedLocation(call_loc, rec.source_file, rec.line, rec.column);

            BehaviorFeatures features;
            features.target_os = HeaderClassifier::platformToTargetOS(platform_);
            if (rec.kind == "operator new") {
                features.call_kind = "new";
            } else if (rec.kind == "operator delete") {
                features.call_kind = "delete";
            } else if (rec.kind == "constructor") {
                features.call_kind = "construct";
            } else {
                features.call_kind = "direct";
            }
            features.return_type = rec.return_type;
            features.param_types = rec.param_types;
            features.arg_shapes = rec.arg_shapes;
            features.is_variadic = rec.is_variadic;
            features.is_system_header = in_system;
            features.inside_loop = (loop_depth_ > 0);
            features.has_bitwise_xor_loop = current_fn_has_xor_loop_;
            features.has_crypto_or_hash_constant = current_fn_has_crypto_hash_;
            features.crypto_hash_tags = current_fn_crypto_hash_tags_;
            features.is_auto_init_entrypoint = current_is_auto_init_;
            features.entrypoint_kind = current_entrypoint_kind_;
            features.caller_function = current_caller_;
            collectBehaviorArgFeatures(call_expr, arg_telemetry, features);
            const BehaviorAssessment pre = BehaviorClassifier::classify(features);
            applyTaintExecCheck(call_expr, pre.primary_category, name, features);
            classifyAndPopulateRecord(rec, features);

            collector_->add(std::move(rec));
        }

        const bool is_real_runtime_dep = !is_builtin && (!FD->hasBody() || !resolved_lib_name.empty());
        if (is_real_runtime_dep) {
            reportExternal(name, usage_type, category, resolved_lib_name,
                           header_filename.empty() ? std::string_view("built-in/extern")
                                                   : std::string_view(header_filename),
                           is_builtin, call_loc);
        }
    }

    void RuntimeDependencyVisitor::fillPresumedLocation(clang::SourceLocation loc, std::string &file, unsigned &line,
                                                        unsigned &column) const {
        const clang::PresumedLoc ploc = sm_.getPresumedLoc(loc);
        if (ploc.isValid()) {
            file = ploc.getFilename() ? ploc.getFilename() : "";
            line = ploc.getLine();
            column = ploc.getColumn();
        }
    }

    bool RuntimeDependencyVisitor::extractResolverInfo(const clang::CallExpr *call, LocalPtrOrigin &out) const {
        if (!call)
            return false;
        if (const clang::FunctionDecl *callee_fd = call->getDirectCallee()) {
            out.resolver_symbol = callee_fd->getNameAsString();
        } else if (const clang::Expr *callee_expr = call->getCallee()) {
            const clang::Expr *stripped = callee_expr->IgnoreParenCasts();
            if (const auto *DRE = llvm::dyn_cast<clang::DeclRefExpr>(stripped)) {
                out.resolver_symbol = DRE->getNameInfo().getAsString();
            } else if (const auto *ME = llvm::dyn_cast<clang::MemberExpr>(stripped)) {
                out.resolver_symbol = ME->getMemberDecl() ? ME->getMemberDecl()->getNameAsString() : "<member>";
            }
        }
        if (out.resolver_symbol.empty()) {
            return false;
        }

        for (const clang::Expr *arg : call->arguments()) {
            if (!arg)
                continue;
            if (const auto *SL = llvm::dyn_cast<clang::StringLiteral>(arg->IgnoreParenImpCasts())) {
                out.target_hint = SL->getString().str();
                break;
            }
        }
        const clang::QualType ret_ty = call->getType();
        const bool opaque_ret =
            ret_ty->isVoidPointerType() || ret_ty.getAsString() == "FARPROC" || ret_ty.getAsString() == "PROC";
        if (!opaque_ret && out.target_hint.empty()) {
            return false;
        }
        return true;
    }

    void RuntimeDependencyVisitor::trackPointerOriginFromExpr(const clang::VarDecl *target_var, const clang::Expr *rhs,
                                                              clang::SourceLocation loc) {
        if (!target_var || !rhs)
            return;
        const clang::Expr *stripped = rhs->IgnoreParenCasts();

        if (const auto *call = llvm::dyn_cast<clang::CallExpr>(stripped)) {
            LocalPtrOrigin origin;
            if (extractResolverInfo(call, origin)) {
                const clang::PresumedLoc ploc = sm_.getPresumedLoc(loc);
                origin.resolved_line = ploc.isValid() ? ploc.getLine() : 0;
                local_ptr_origins_[target_var] = std::move(origin);
            }
            return;
        }

        if (const auto *DRE = llvm::dyn_cast<clang::DeclRefExpr>(stripped)) {
            if (const auto *src_var = llvm::dyn_cast_or_null<clang::VarDecl>(DRE->getDecl())) {
                const auto it = local_ptr_origins_.find(src_var);
                if (it != local_ptr_origins_.end()) {
                    local_ptr_origins_[target_var] = it->second;
                }
            }
            return;
        }

        if (const auto *ME = llvm::dyn_cast<clang::MemberExpr>(stripped)) {
            if (const auto *field = llvm::dyn_cast_or_null<clang::FieldDecl>(ME->getMemberDecl())) {
                const auto it = captured_field_origins_.find(field);
                if (it != captured_field_origins_.end()) {
                    local_ptr_origins_[target_var] = it->second;
                }
            }
        }
    }

    BehaviorCategory RuntimeDependencyVisitor::classifyCallExprCategory(const clang::CallExpr *CE,
                                                                        std::string *out_symbol) const {
        if (!CE)
            return BehaviorCategory::Benign;
        const clang::FunctionDecl *FD = CE->getDirectCallee();
        if (!FD)
            return BehaviorCategory::Benign;

        const std::string sym = FD->getNameAsString();
        if (out_symbol) {
            *out_symbol = sym;
        }

        BehaviorFeatures features;
        features.target_os = HeaderClassifier::platformToTargetOS(platform_);
        features.call_kind = "direct";
        features.return_type = FD->getReturnType().getAsString();
        features.is_variadic = FD->isVariadic();
        features.is_system_header = FD->getLocation().isValid() && sm_.isInSystemHeader(FD->getLocation());
        features.inside_loop = (loop_depth_ > 0);
        features.has_bitwise_xor_loop = current_fn_has_xor_loop_;
        features.caller_function = current_caller_;
        for (const clang::ParmVarDecl *param : FD->parameters()) {
            features.param_types.push_back(param->getType().getAsString());
        }
        for (const clang::Expr *arg : CE->arguments()) {
            bool is_const = false;
            features.arg_shapes.push_back(classifyArgShape(arg, is_const));
        }

        ExtractedCallTelemetry tel;
        collectCallArgumentTelemetry(CE, tel);
        collectBehaviorArgFeatures(CE, &tel, features);
        return BehaviorClassifier::classify(features).primary_category;
    }

    uintptr_t RuntimeDependencyVisitor::resolveTaintKey(const clang::Expr *expr) const {
        const clang::Expr *clean = stripTaintExpr(expr);
        if (!clean)
            return 0;
        if (const auto *DRE = llvm::dyn_cast<clang::DeclRefExpr>(clean)) {
            if (const auto *VD = llvm::dyn_cast_or_null<clang::VarDecl>(DRE->getDecl())) {
                return TaintTracker::toKey(VD);
            }
            return 0;
        }
        const std::string key = extractExprTaintKey(clean);
        if (key.empty())
            return 0;
        auto [it, inserted] = synthetic_taint_keys_.emplace(key, 0);
        if (inserted) {
            it->second = (next_synthetic_taint_key_ << 1) | 1ULL;
            ++next_synthetic_taint_key_;
        }
        return it->second;
    }

    uint32_t RuntimeDependencyVisitor::getExprParamFlowMask(const clang::Expr *expr) const {
        if (!expr)
            return 0;
        const clang::Expr *clean = expr->IgnoreParenCasts();
        if (const uintptr_t key = resolveTaintKey(clean)) {
            const auto it = current_fn_param_flow_.find(key);
            return (it != current_fn_param_flow_.end()) ? it->second : 0;
        }
        if (const auto *BO = llvm::dyn_cast<clang::BinaryOperator>(clean)) {
            return getExprParamFlowMask(BO->getLHS()) | getExprParamFlowMask(BO->getRHS());
        }
        if (const auto *UO = llvm::dyn_cast<clang::UnaryOperator>(clean)) {
            return getExprParamFlowMask(UO->getSubExpr());
        }
        return 0;
    }

    void RuntimeDependencyVisitor::recordParamSinkMask(uint32_t param_mask) {
        for (uint32_t bit = 0; bit < 32; ++bit) {
            if ((param_mask & (1u << bit)) != 0 &&
                std::find(current_fn_summary_.param_sinks.begin(), current_fn_summary_.param_sinks.end(), bit) ==
                    current_fn_summary_.param_sinks.end()) {
                current_fn_summary_.param_sinks.push_back(bit);
            }
        }
    }

    void RuntimeDependencyVisitor::recordParamToParamFlow(uint32_t src_param_mask, uint32_t dst_param_idx) {
        for (uint32_t bit = 0; bit < 32; ++bit) {
            if ((src_param_mask & (1u << bit)) != 0) {
                const std::pair<uint32_t, uint32_t> edge(bit, dst_param_idx);
                if (std::find(current_fn_summary_.param_to_param.begin(), current_fn_summary_.param_to_param.end(),
                              edge) == current_fn_summary_.param_to_param.end()) {
                    current_fn_summary_.param_to_param.push_back(edge);
                }
            }
        }
    }

    void RuntimeDependencyVisitor::applyInterproceduralCallSummary(const clang::FunctionDecl *FD,
                                                                   const clang::CallExpr *CE, CallPatternRecord *) {
        if (!FD || !CE)
            return;
        const FunctionTaintSummary *summary = summary_table_.findSummary(FD->getQualifiedNameAsString());
        if (!summary) {
            summary = summary_table_.findSummary(FD->getNameAsString());
        }
        if (!summary)
            return;

        for (const auto &[src_idx, dst_idx] : summary->param_to_param) {
            if (src_idx < CE->getNumArgs() && dst_idx < CE->getNumArgs()) {
                const uintptr_t src_key = resolveTaintKey(CE->getArg(src_idx));
                const uintptr_t dst_key = resolveTaintKey(CE->getArg(dst_idx));
                if (src_key != 0 && dst_key != 0) {
                    taint_tracker_.assignAlias(dst_key, src_key, FD->getNameAsString());
                    const uint32_t src_mask = getExprParamFlowMask(CE->getArg(src_idx));
                    if (src_mask != 0) {
                        current_fn_param_flow_[dst_key] |= src_mask;
                    }
                }
            }
        }

        for (const uint32_t sink_idx : summary->param_sinks) {
            if (sink_idx < CE->getNumArgs()) {
                if (const uintptr_t arg_key = resolveTaintKey(CE->getArg(sink_idx))) {
                    if (taint_tracker_.isTainted(arg_key)) {
                        taint_tracker_.addTaint(arg_key, TaintKind::ExecProtect, FD->getNameAsString());
                    }
                    const uint32_t arg_mask = getExprParamFlowMask(CE->getArg(sink_idx));
                    if (arg_mask != 0) {
                        recordParamSinkMask(arg_mask);
                    }
                }
            }
        }
    }

    void RuntimeDependencyVisitor::updateTaintFromAssignment(const clang::VarDecl *target_var, const clang::Expr *rhs) {
        if (!target_var)
            return;
        updateTaintFromAssignment(TaintTracker::toKey(target_var), target_var->getNameAsString(), rhs);
    }

    void RuntimeDependencyVisitor::updateTaintFromAssignment(uintptr_t dst_key, std::string_view dst_name,
                                                             const clang::Expr *rhs) {
        if (dst_key == 0 || !rhs)
            return;
        const clang::Expr *stripped = rhs->IgnoreParenCasts();

        if (const auto *call = llvm::dyn_cast<clang::CallExpr>(stripped)) {
            std::string sym;
            const BehaviorCategory cat = classifyCallExprCategory(call, &sym);
            if (cat == BehaviorCategory::MemoryAllocation) {
                taint_tracker_.addTaint(dst_key, TaintKind::MemoryAlloc, sym);
            } else if (cat == BehaviorCategory::DynamicResolution) {
                taint_tracker_.addTaint(dst_key, TaintKind::DynamicResolve, sym);
            }

            if (const clang::FunctionDecl *callee = call->getDirectCallee()) {
                const FunctionTaintSummary *summary = summary_table_.findSummary(callee->getQualifiedNameAsString());
                if (!summary) {
                    summary = summary_table_.findSummary(callee->getNameAsString());
                }
                if (summary) {
                    const std::string &origin =
                        summary->origin_symbol.empty() ? callee->getNameAsString() : summary->origin_symbol;
                    static constexpr TaintKind kAllKinds[] = {
                        TaintKind::MemoryAlloc, TaintKind::DynamicResolve, TaintKind::HighEntropyBlob,
                        TaintKind::StackString, TaintKind::ExecProtect,
                    };
                    for (const TaintKind k : kAllKinds) {
                        if ((summary->return_taint_mask & static_cast<uint32_t>(k)) != 0) {
                            taint_tracker_.addTaint(dst_key, k, origin);
                        }
                    }
                    for (const uint32_t p_idx : summary->param_to_return) {
                        if (p_idx < call->getNumArgs()) {
                            if (const uintptr_t arg_key = resolveTaintKey(call->getArg(p_idx))) {
                                taint_tracker_.assignAlias(dst_key, arg_key, callee->getNameAsString());
                            }
                            const uint32_t arg_mask = getExprParamFlowMask(call->getArg(p_idx));
                            if (arg_mask != 0) {
                                current_fn_param_flow_[dst_key] |= arg_mask;
                            }
                        }
                    }
                }
            }
            return;
        }

        if (const uintptr_t src_key = resolveTaintKey(stripped)) {
            taint_tracker_.assignAlias(dst_key, src_key, dst_name);
            const auto p_it = current_fn_param_flow_.find(src_key);
            if (p_it != current_fn_param_flow_.end()) {
                current_fn_param_flow_[dst_key] |= p_it->second;
            }
            return;
        }

        if (const auto *BO = llvm::dyn_cast<clang::BinaryOperator>(stripped)) {
            const uintptr_t lhs_key = resolveTaintKey(BO->getLHS());
            const uintptr_t rhs_key = resolveTaintKey(BO->getRHS());
            taint_tracker_.propagateBinary(dst_key, lhs_key, rhs_key, dst_name);
            const uint32_t combined_mask = getExprParamFlowMask(BO->getLHS()) | getExprParamFlowMask(BO->getRHS());
            if (combined_mask != 0) {
                current_fn_param_flow_[dst_key] |= combined_mask;
            }
        }
    }

    void RuntimeDependencyVisitor::propagateMemCopyTaint(const clang::FunctionDecl *FD, const clang::CallExpr *CE) {
        if (!FD || !CE || CE->getNumArgs() < 2 || CE->getNumArgs() > 3)
            return;
        if (FD->getNumParams() < 2 || FD->getNumParams() > 3)
            return;

        const clang::QualType p0 = FD->getParamDecl(0)->getType();
        const clang::QualType p1 = FD->getParamDecl(1)->getType();
        if (!p0->isPointerType() || !p1->isPointerType())
            return;
        if (p0->getPointeeType().isConstQualified())
            return;
        if (FD->getNumParams() == 3 && !FD->getParamDecl(2)->getType()->isIntegerType())
            return;

        const std::string name = FD->getNameAsString();
        const bool known_copy_name = name == "memcpy" || name == "memmove" || name == "wmemcpy" || name == "wmemmove" ||
                                     name == "strcpy" || name == "strncpy" || name == "RtlCopyMemory" ||
                                     name == "RtlMoveMemory" || name == "CopyMemory" || name == "__builtin_memcpy" ||
                                     name == "__builtin_memmove";
        const bool structural_void_copy =
            p0->isVoidPointerType() && p1->isVoidPointerType() && p1->getPointeeType().isConstQualified();

        if (!known_copy_name && !structural_void_copy)
            return;

        const uintptr_t dst_key = resolveTaintKey(CE->getArg(0));
        const uintptr_t src_key = resolveTaintKey(CE->getArg(1));
        if (dst_key != 0 && src_key != 0) {
            taint_tracker_.propagateBinary(dst_key, src_key, 0, name);
            const uint32_t src_mask = getExprParamFlowMask(CE->getArg(1));
            if (src_mask != 0) {
                current_fn_param_flow_[dst_key] |= src_mask;
                if (const clang::VarDecl *dst_var = extractVarDeclFromExpr(CE->getArg(0))) {
                    if (const auto *dst_pvd = llvm::dyn_cast<clang::ParmVarDecl>(dst_var)) {
                        const auto p_it = current_fn_param_indices_.find(dst_pvd);
                        if (p_it != current_fn_param_indices_.end()) {
                            recordParamToParamFlow(src_mask, p_it->second);
                        }
                    }
                }
            }
        }
    }

    void RuntimeDependencyVisitor::applyTaintExecCheck(const clang::CallExpr *CE, BehaviorCategory cat,
                                                       std::string_view sym, BehaviorFeatures &features) {
        if (!CE)
            return;
        if (cat != BehaviorCategory::MemoryProtection && cat != BehaviorCategory::IndirectCall &&
            cat != BehaviorCategory::ProcessThreadOp) {
            return;
        }

        auto checkKey = [&](uintptr_t key) {
            if (key == 0)
                return;
            if (taint_tracker_.hasTaintedExecFlow(key) || taint_tracker_.hasTaint(key, TaintKind::MemoryAlloc) ||
                taint_tracker_.hasTaint(key, TaintKind::HighEntropyBlob)) {
                features.has_tainted_exec_flow = true;
            }
            if (cat == BehaviorCategory::MemoryProtection) {
                taint_tracker_.addTaint(key, TaintKind::ExecProtect, sym);
            }
            const auto p_it = current_fn_param_flow_.find(key);
            if (p_it != current_fn_param_flow_.end()) {
                recordParamSinkMask(p_it->second);
            }
        };

        if (cat == BehaviorCategory::IndirectCall) {
            checkKey(resolveTaintKey(CE->getCallee()));
        }
        for (const clang::Expr *arg : CE->arguments()) {
            checkKey(resolveTaintKey(arg));
        }
    }

    bool RuntimeDependencyVisitor::extractBytesFromInitList(const clang::InitListExpr *ILE,
                                                            std::vector<uint8_t> &out_bytes) const {
        if (!ILE || ILE->getNumInits() == 0)
            return false;
        const clang::ASTContext &ctx = ci_.getASTContext();
        out_bytes.clear();
        out_bytes.reserve(ILE->getNumInits());

        for (const clang::Expr *elem : ILE->inits()) {
            if (!elem)
                continue;
            const clang::Expr *clean = elem->IgnoreParenImpCasts();
            if (clean->isValueDependent() || clean->isTypeDependent() || !clean->getType()->isIntegerType()) {
                out_bytes.clear();
                return false;
            }
            clang::Expr::EvalResult eval_res;
            if (!clean->EvaluateAsInt(eval_res, ctx)) {
                out_bytes.clear();
                return false;
            }
            const uint64_t val = eval_res.Val.getInt().getZExtValue();
            if (val > 0xFF) {
                out_bytes.clear();
                return false;
            }
            out_bytes.push_back(static_cast<uint8_t>(val));
        }
        return !out_bytes.empty();
    }

#endif // CLANG_PLUGIN_AVAILABLE

} // namespace traceql
