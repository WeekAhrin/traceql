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

    bool RuntimeDependencyVisitor::VisitCallExpr(clang::CallExpr *CE) {
        if (!CE)
            return true;
        const clang::SourceLocation call_loc = CE->getBeginLoc();
        if (isSystemOrExcludedLoc(call_loc))
            return true;

        if (const clang::Expr *callee = CE->getCallee()) {
            if (const auto *DRE = llvm::dyn_cast<clang::DeclRefExpr>(callee->IgnoreParenImpCasts())) {
                call_callee_refs_.insert(DRE);
            }
        }

        const clang::FunctionDecl *FD = CE->getDirectCallee();
        if (!FD) {
            if (has_current_fn_perf_ && loop_depth_ > 0) {
                current_fn_perf_.indirect_calls_in_loops++;
                PerfFinding pf;
                pf.category = PerfCategory::BranchMispredict;
                pf.severity = PerfSeverity::High;
                pf.rule_id = "branch/mispredict-loop";
                pf.title = "Indirect call inside loop";
                pf.function_or_type = current_fn_perf_.name;
                unsigned col = 0;
                fillPresumedLocation(call_loc, pf.file, pf.line, col);
                pf.column = col;
                pf.impact_score = 75u;
                pf.detail = "Indirect call inside loop depth " + std::to_string(loop_depth_);
                pf.recommendation =
                    "Devirtualize, hoist function-pointer dispatch out of the loop, or use static polymorphism.";
                perf_findings_.push_back(std::move(pf));
            }
            inspectIndirectCall(CE, call_loc);
            return true;
        }

        if (has_current_fn_perf_) {
            const std::string callee_name = FD->getNameAsString();
            const std::string callee_qname = FD->getQualifiedNameAsString();
            if (isTraceZoneIdentifier(callee_name) || isTraceZoneIdentifier(callee_qname)) {
                current_fn_perf_.has_trace_zone = true;
            }
            if (const auto *MCE = llvm::dyn_cast<clang::CXXMemberCallExpr>(CE)) {
                const clang::Expr *obj = MCE->getImplicitObjectArgument();
                const clang::ValueDecl *obj_decl = nullptr;
                if (obj) {
                    if (const auto *DRE = llvm::dyn_cast<clang::DeclRefExpr>(obj->IgnoreParenImpCasts())) {
                        obj_decl = DRE->getDecl();
                    }
                }
                if (obj_decl && callee_name == "reserve") {
                    reserved_containers_.insert(obj_decl);
                }
                if ((loop_depth_ > 0 || current_fn_perf_.is_hot_named) && isHotAllocAstFunctionName(callee_name)) {
                    const bool is_reserved_push =
                        obj_decl && (callee_name == "push_back" || callee_name == "emplace_back") &&
                        reserved_containers_.count(obj_decl) > 0;
                    if (!is_reserved_push) {
                        recordHotAllocSite(callee_name, call_loc);
                    }
                }
            } else if ((loop_depth_ > 0 || current_fn_perf_.is_hot_named) && isHotAllocAstFunctionName(callee_name)) {
                recordHotAllocSite(callee_name, call_loc);
            }
        }

        if (const auto *MCE = llvm::dyn_cast<clang::CXXMemberCallExpr>(CE)) {
            emitVirtualOverrideCalls(MCE, call_loc);
            const std::string mname = FD->getNameAsString();
            if ((mname == "lock" || mname == "unlock") && MCE->getNumArgs() == 0 &&
                !isRaiiLockGuardType(MCE->getObjectType())) {
                const std::string lock_name = extractLockExprName(MCE->getImplicitObjectArgument());
                if (!lock_name.empty()) {
                    if (mname == "lock") {
                        handleLockAcquisition(lock_name, call_loc);
                    } else {
                        handleLockRelease(lock_name);
                    }
                }
            }
        } else {
            const std::string fn_name = FD->getNameAsString();
            if ((fn_name == "pthread_mutex_lock" || fn_name == "pthread_mutex_unlock") && CE->getNumArgs() >= 1) {
                const std::string lock_name = extractLockExprName(CE->getArg(0));
                if (!lock_name.empty()) {
                    if (fn_name == "pthread_mutex_lock") {
                        handleLockAcquisition(lock_name, call_loc);
                    } else {
                        handleLockRelease(lock_name);
                    }
                }
            }
        }

        {
            const std::string fn_name = FD->getNameAsString();
            if ((fn_name == "free" || fn_name == "munmap") && CE->getNumArgs() >= 1) {
                if (const auto *arg_dre = llvm::dyn_cast<clang::DeclRefExpr>(CE->getArg(0)->IgnoreParenCasts())) {
                    free_arg_refs_.insert(arg_dre);
                }
                if (const clang::VarDecl *arg_vd = extractVarDeclFromExpr(CE->getArg(0))) {
                    if (freed_vars_.count(arg_vd) > 0) {
                        emitLifetimeRecord("double_free", "double_free", "double_free", arg_vd->getNameAsString(), 85,
                                           call_loc);
                    } else {
                        freed_vars_.insert(arg_vd);
                    }
                }
            } else {
                for (unsigned i = 0; i < CE->getNumArgs(); ++i) {
                    if (const clang::VarDecl *arg_vd = extractVarDeclFromExpr(CE->getArg(i))) {
                        if (freed_vars_.count(arg_vd) > 0) {
                            emitUseAfterFree(arg_vd, CE->getArg(i)->getBeginLoc());
                        }
                    }
                }
            }
        }

        propagateMemCopyTaint(FD, CE);
        applyInterproceduralCallSummary(FD, CE);
        trackStringAssemblyCall(CE);

        ExtractedCallTelemetry tel;
        collectCallArgumentTelemetry(CE, tel);

        inspectFunction(FD, call_loc, "call", CE, nullptr, &tel);

        if (!tel.arg_entropies.empty() || !tel.arg_bitmasks.empty()) {
            tel.caller_function = current_caller_;
            tel.symbol = FD->getNameAsString();
            tel.is_indirect = false;
            tel.is_auto_init_entrypoint = current_is_auto_init_;
            tel.entrypoint_kind = current_entrypoint_kind_;
            fillPresumedLocation(call_loc, tel.source_file, tel.line, tel.column);
            extracted_telemetry_.push_back(std::move(tel));
        }
        return true;
    }

    bool RuntimeDependencyVisitor::VisitDeclRefExpr(clang::DeclRefExpr *DRE) {
        if (!DRE || call_callee_refs_.count(DRE))
            return true;
        const clang::SourceLocation ref_loc = DRE->getBeginLoc();
        if (ref_loc.isInvalid() || sm_.isInSystemHeader(ref_loc))
            return true;

        const clang::ValueDecl *VD = DRE->getDecl();
        if (const auto *FD = llvm::dyn_cast_or_null<clang::FunctionDecl>(VD)) {
            inspectFunction(FD, ref_loc, "pointer reference");
        }
        return true;
    }

    bool RuntimeDependencyVisitor::VisitVarDecl(clang::VarDecl *VD) {
        if (!VD)
            return true;
        const clang::SourceLocation loc = VD->getLocation();
        if (loc.isInvalid() || sm_.isInSystemHeader(loc))
            return true;

        // 2b. concurrency/false-sharing-atomic-array (cpu, *): variable arrays of atomics with stride < cache line.
        if (!isSystemOrExcludedLoc(loc) &&
            rules_.isRuleActiveForTargets("concurrency/false-sharing-atomic-array", TargetDomain::Cpu, "*")) {
            const clang::ASTContext &ctx = ci_.getASTContext();
            if (const auto *CAT = ctx.getAsConstantArrayType(VD->getType());
                CAT && CAT->getSize().getZExtValue() >= 2ULL) {
                const clang::QualType elem_ty = CAT->getElementType();
                if (!elem_ty.isNull() && !elem_ty->isDependentType() && !elem_ty->isIncompleteType() &&
                    typeContainsStdAtomic(elem_ty)) {
                    const uint64_t cache_line_bytes =
                        std::max<uint64_t>(16ULL, rules_.config().thresholds.cache_line_bytes);
                    const uint64_t elem_size = static_cast<uint64_t>(ctx.getTypeSizeInChars(elem_ty).getQuantity());
                    if (elem_size > 0 && elem_size < cache_line_bytes) {
                        const std::string_view eff_sev =
                            rules_.effectiveSeverity("concurrency/false-sharing-atomic-array", "medium");
                        if (eff_sev != "off") {
                            PerfFinding pf;
                            pf.category = PerfCategory::CacheLineSplit;
                            pf.severity = perfSeverityFromString(eff_sev, PerfSeverity::Medium);
                            pf.rule_id = "concurrency/false-sharing-atomic-array";
                            pf.title = "Atomic array element stride smaller than cache line";
                            pf.function_or_type = VD->getQualifiedNameAsString();
                            unsigned vcol = 0;
                            fillPresumedLocation(loc, pf.file, pf.line, vcol);
                            pf.column = vcol;
                            pf.impact_score = 70u;
                            pf.detail = "Variable '" + VD->getNameAsString() + "' is an array of " +
                                        std::to_string(CAT->getSize().getZExtValue()) +
                                        " atomic element(s) with stride " + std::to_string(elem_size) + "B (< " +
                                        std::to_string(cache_line_bytes) + "B)";
                            pf.recommendation = "Wrap each element in an alignas(" +
                                                std::to_string(cache_line_bytes) +
                                                ") struct to avoid cross-thread false sharing.";
                            perf_findings_.push_back(std::move(pf));
                        }
                    }
                }
            }
        }

        if (isLocalNonStaticVar(VD)) {
            local_vars_.insert(VD);
            if (has_current_fn_perf_ &&
                (isTraceZoneIdentifier(VD->getNameAsString()) || isTraceZoneIdentifier(VD->getType().getAsString()))) {
                current_fn_perf_.has_trace_zone = true;
            }
            if (isRaiiLockGuardType(VD->getType()) && VD->hasInit()) {
                const clang::Expr *init_expr = VD->getInit()->IgnoreParenImpCasts();
                if (const auto *EWC = llvm::dyn_cast<clang::ExprWithCleanups>(init_expr)) {
                    init_expr = EWC->getSubExpr()->IgnoreParenImpCasts();
                }
                if (const auto *CCE = llvm::dyn_cast<clang::CXXConstructExpr>(init_expr)) {
                    for (unsigned i = 0; i < CCE->getNumArgs(); ++i) {
                        const std::string lock_name = extractLockExprName(CCE->getArg(i));
                        if (!lock_name.empty()) {
                            scoped_guards_.insert(lock_name);
                        }
                    }
                }
            }
        }

        if (!VD->hasInit())
            return true;

        if (VD->hasLocalStorage()) {
            if (VD->getType()->isPointerType()) {
                trackPointerOriginFromExpr(VD, VD->getInit(), loc);
            }
            updateTaintFromAssignment(VD, VD->getInit());
            if (current_fn_decoded_var_strings_.find(VD) == current_fn_decoded_var_strings_.end()) {
                std::string assembled;
                if (extractAssembledStringLiteral(VD->getInit(), assembled) && !assembled.empty()) {
                    current_fn_decoded_var_strings_[VD] = std::move(assembled);
                }
            }
        }

        const clang::Expr *init = VD->getInit()->IgnoreParenImpCasts();
        if (const auto *SL = llvm::dyn_cast<clang::StringLiteral>(init)) {
            const llvm::StringRef bytes = SL->getBytes();
            const std::string_view sv(bytes.data(), bytes.size());
            ByteBlobEntropyRecord rec;
            rec.caller_function = current_caller_;
            rec.var_name = VD->getNameAsString();
            rec.byte_length = sv.size();
            rec.shannon_entropy = EntropyAnalyzer::computeShannonEntropy(sv);
            rec.is_high_entropy = EntropyAnalyzer::isHighEntropyString(sv);
            rec.is_string_literal = true;
            fillPresumedLocation(loc, rec.source_file, rec.line, rec.column);
            if (rec.is_high_entropy) {
                taint_tracker_.addTaint(TaintTracker::toKey(VD), TaintKind::HighEntropyBlob, rec.var_name);
            }
            if (collector_ && rec.is_high_entropy) {
                CallPatternRecord pat;
                pat.caller_function = rec.caller_function;
                pat.symbol = rec.var_name;
                pat.mangled_symbol = rec.var_name;
                pat.library = "data-blob";
                pat.category = "ObfuscatedPayload";
                pat.kind = "high_entropy_string";
                pat.return_type = VD->getType().getAsString();
                pat.all_args_constant = true;
                pat.source_file = rec.source_file;
                pat.line = rec.line;
                pat.column = rec.column;

                BehaviorFeatures features;
                features.target_os = HeaderClassifier::platformToTargetOS(platform_);
                features.call_kind = "data_blob";
                features.return_type = pat.return_type;
                features.arg_entropies.push_back(rec.shannon_entropy);
                features.max_arg_entropy = rec.shannon_entropy;
                features.has_high_entropy_literal = true;
                features.inside_loop = (loop_depth_ > 0);
                features.has_bitwise_xor_loop = current_fn_has_xor_loop_;
                features.has_crypto_or_hash_constant = current_fn_has_crypto_hash_;
                features.crypto_hash_tags = current_fn_crypto_hash_tags_;
                features.is_auto_init_entrypoint = current_is_auto_init_;
                features.entrypoint_kind = current_entrypoint_kind_;
                features.caller_function = current_caller_;
                classifyAndPopulateRecord(pat, features);
                collector_->add(std::move(pat));
            }
            byte_blob_entropies_.push_back(std::move(rec));
        } else if (const auto *ILE = llvm::dyn_cast<clang::InitListExpr>(init)) {
            std::vector<uint8_t> bytes;
            if (extractBytesFromInitList(ILE, bytes)) {
                ByteBlobEntropyRecord rec;
                rec.caller_function = current_caller_;
                rec.var_name = VD->getNameAsString();
                rec.byte_length = bytes.size();
                rec.shannon_entropy = EntropyAnalyzer::computeByteEntropy(bytes.data(), bytes.size());
                rec.is_high_entropy = EntropyAnalyzer::isLikelyEncryptedOrPacked(bytes.data(), bytes.size());
                rec.is_string_literal = false;
                fillPresumedLocation(loc, rec.source_file, rec.line, rec.column);
                if (rec.is_high_entropy) {
                    taint_tracker_.addTaint(TaintTracker::toKey(VD), TaintKind::HighEntropyBlob, rec.var_name);
                }
                if (collector_ && rec.is_high_entropy) {
                    CallPatternRecord pat;
                    pat.caller_function = rec.caller_function;
                    pat.symbol = rec.var_name;
                    pat.mangled_symbol = rec.var_name;
                    pat.library = "data-blob";
                    pat.category = "ObfuscatedPayload";
                    pat.kind = "high_entropy_bytes";
                    pat.return_type = VD->getType().getAsString();
                    pat.all_args_constant = true;
                    pat.source_file = rec.source_file;
                    pat.line = rec.line;
                    pat.column = rec.column;

                    BehaviorFeatures features;
                    features.target_os = HeaderClassifier::platformToTargetOS(platform_);
                    features.call_kind = "data_blob";
                    features.return_type = pat.return_type;
                    features.arg_entropies.push_back(rec.shannon_entropy);
                    features.max_arg_entropy = rec.shannon_entropy;
                    features.has_high_entropy_literal = true;
                    features.inside_loop = (loop_depth_ > 0);
                    features.has_bitwise_xor_loop = current_fn_has_xor_loop_;
                    features.has_crypto_or_hash_constant = current_fn_has_crypto_hash_;
                    features.crypto_hash_tags = current_fn_crypto_hash_tags_;
                    features.is_auto_init_entrypoint = current_is_auto_init_;
                    features.entrypoint_kind = current_entrypoint_kind_;
                    features.caller_function = current_caller_;
                    classifyAndPopulateRecord(pat, features);
                    collector_->add(std::move(pat));
                }
                byte_blob_entropies_.push_back(std::move(rec));
            }
        }
        return true;
    }

    bool RuntimeDependencyVisitor::VisitBinaryOperator(clang::BinaryOperator *BO) {
        if (!BO)
            return true;
        const clang::SourceLocation loc = BO->getOperatorLoc();
        if (loc.isInvalid() || sm_.isInSystemHeader(loc))
            return true;

        if (BO->getOpcode() == clang::BO_Assign) {
            const clang::Expr *lhs = BO->getLHS()->IgnoreParenImpCasts();
            if (const auto *DRE = llvm::dyn_cast<clang::DeclRefExpr>(lhs)) {
                if (const auto *VD = llvm::dyn_cast_or_null<clang::VarDecl>(DRE->getDecl())) {
                    freed_vars_.erase(VD);
                    if (VD->hasLocalStorage()) {
                        if (VD->getType()->isPointerType()) {
                            trackPointerOriginFromExpr(VD, BO->getRHS(), loc);
                        }
                        updateTaintFromAssignment(VD, BO->getRHS());
                    }
                }
            } else if (llvm::isa<clang::MemberExpr>(lhs)) {
                const clang::Expr *rhs = BO->getRHS()->IgnoreParenCasts();
                if (const auto *UO = llvm::dyn_cast<clang::UnaryOperator>(rhs)) {
                    if (UO->getOpcode() == clang::UO_AddrOf) {
                        if (const clang::VarDecl *VD = extractVarDeclFromExpr(UO->getSubExpr())) {
                            if (isLocalNonStaticVar(VD)) {
                                emitLifetimeRecord("lifetime_stack_escape", "stack_escape", "stack_escape",
                                                   VD->getNameAsString(), 75, loc);
                            }
                        }
                    }
                } else if (const auto *RDRE = llvm::dyn_cast<clang::DeclRefExpr>(rhs)) {
                    if (const auto *VD = llvm::dyn_cast_or_null<clang::VarDecl>(RDRE->getDecl())) {
                        if (isLocalNonStaticVar(VD) && VD->getType()->isArrayType()) {
                            emitLifetimeRecord("lifetime_stack_escape", "stack_escape", "stack_escape",
                                               VD->getNameAsString(), 75, loc);
                        }
                    }
                }
                const std::string lhs_key_str = extractExprTaintKey(lhs);
                if (!lhs_key_str.empty()) {
                    if (const uintptr_t dst_key = resolveTaintKey(lhs)) {
                        updateTaintFromAssignment(dst_key, lhs_key_str, BO->getRHS());
                    }
                }
            } else if (const auto *UO = llvm::dyn_cast<clang::UnaryOperator>(lhs)) {
                if (UO->getOpcode() == clang::UO_Deref) {
                    if (const auto *base_vd = extractVarDeclFromExpr(UO->getSubExpr())) {
                        if (const auto *PVD = llvm::dyn_cast<clang::ParmVarDecl>(base_vd)) {
                            const auto p_it = current_fn_param_indices_.find(PVD);
                            if (p_it != current_fn_param_indices_.end()) {
                                const uint32_t rhs_mask = getExprParamFlowMask(BO->getRHS());
                                recordParamToParamFlow(rhs_mask, p_it->second);
                            }
                        }
                    }
                }
            } else {
                const std::string lhs_key_str = extractExprTaintKey(lhs);
                if (!lhs_key_str.empty()) {
                    if (const uintptr_t dst_key = resolveTaintKey(lhs)) {
                        updateTaintFromAssignment(dst_key, lhs_key_str, BO->getRHS());
                    }
                }
            }
        }
        return true;
    }

    bool RuntimeDependencyVisitor::VisitUnaryOperator(clang::UnaryOperator *UO) {
        if (!UO)
            return true;
        const clang::SourceLocation loc = UO->getOperatorLoc();
        if (loc.isInvalid() || sm_.isInSystemHeader(loc))
            return true;
        if (UO->getOpcode() == clang::UO_Deref) {
            if (const clang::VarDecl *VD = extractVarDeclFromExpr(UO->getSubExpr())) {
                if (freed_vars_.count(VD) > 0) {
                    emitUseAfterFree(VD, loc);
                }
            }
        }
        return true;
    }

    bool RuntimeDependencyVisitor::VisitMemberExpr(clang::MemberExpr *ME) {
        if (!ME || !ME->isArrow())
            return true;
        const clang::SourceLocation loc = ME->getMemberLoc();
        if (loc.isInvalid() || sm_.isInSystemHeader(loc))
            return true;
        if (const clang::VarDecl *VD = extractVarDeclFromExpr(ME->getBase())) {
            if (freed_vars_.count(VD) > 0) {
                emitUseAfterFree(VD, loc);
            }
        }
        return true;
    }

    bool RuntimeDependencyVisitor::VisitArraySubscriptExpr(clang::ArraySubscriptExpr *ASE) {
        if (!ASE)
            return true;
        const clang::SourceLocation loc = ASE->getBeginLoc();
        if (loc.isInvalid() || sm_.isInSystemHeader(loc))
            return true;
        if (const clang::VarDecl *VD = extractVarDeclFromExpr(ASE->getBase())) {
            if (freed_vars_.count(VD) > 0) {
                emitUseAfterFree(VD, loc);
            }
        }
        return true;
    }

    bool RuntimeDependencyVisitor::VisitReturnStmt(clang::ReturnStmt *RS) {
        if (!RS)
            return true;
        const clang::SourceLocation loc = RS->getReturnLoc();
        if (loc.isInvalid() || sm_.isInSystemHeader(loc))
            return true;

        for (const std::string &lock_name : held_locks_) {
            if (scoped_guards_.count(lock_name) == 0 && collector_) {
                CallPatternRecord pat;
                pat.caller_function = current_caller_;
                pat.symbol = lock_name;
                pat.mangled_symbol = lock_name;
                pat.library = "concurrency";
                pat.category = "LockLeak";
                pat.kind = "lock_unclosed";
                pat.behavior_category = "Concurrency";
                pat.risk_score = 60;
                pat.behavior_tags.push_back("lock_unclosed");
                setLifetimeFieldIfPresent(pat, "lock_unclosed");
                setLockFieldsIfPresent(pat, lock_name, "");
                pat.is_auto_init_entrypoint = current_is_auto_init_;
                pat.entrypoint_kind = current_entrypoint_kind_;
                fillPresumedLocation(loc, pat.source_file, pat.line, pat.column);
                collector_->add(std::move(pat));
            }
        }

        if (!RS->getRetValue())
            return true;

        if (const clang::VarDecl *dangling_vd = findDanglingLocalVar(RS->getRetValue(), current_fn_return_type_)) {
            emitLifetimeRecord("lifetime_dangling", "dangling_view", "dangling_view", dangling_vd->getNameAsString(),
                               75, loc, current_fn_return_type_.getAsString());
        }

        const clang::Expr *ret_val = RS->getRetValue()->IgnoreParenCasts();
        if (const auto *call = llvm::dyn_cast<clang::CallExpr>(ret_val)) {
            std::string sym;
            const BehaviorCategory cat = classifyCallExprCategory(call, &sym);
            if (cat == BehaviorCategory::MemoryAllocation) {
                current_fn_summary_.return_taint_mask |= static_cast<uint32_t>(TaintKind::MemoryAlloc);
                if (current_fn_summary_.origin_symbol.empty()) {
                    current_fn_summary_.origin_symbol = sym;
                }
            } else if (cat == BehaviorCategory::DynamicResolution) {
                current_fn_summary_.return_taint_mask |= static_cast<uint32_t>(TaintKind::DynamicResolve);
                if (current_fn_summary_.origin_symbol.empty()) {
                    current_fn_summary_.origin_symbol = sym;
                }
            } else if (const clang::FunctionDecl *callee = call->getDirectCallee()) {
                const FunctionTaintSummary *callee_sum = summary_table_.findSummary(callee->getQualifiedNameAsString());
                if (!callee_sum) {
                    callee_sum = summary_table_.findSummary(callee->getNameAsString());
                }
                if (callee_sum) {
                    current_fn_summary_.return_taint_mask |= callee_sum->return_taint_mask;
                    if (current_fn_summary_.origin_symbol.empty() && !callee_sum->origin_symbol.empty()) {
                        current_fn_summary_.origin_symbol = callee_sum->origin_symbol;
                    }
                    for (const uint32_t p_idx : callee_sum->param_to_return) {
                        if (p_idx < call->getNumArgs()) {
                            const uint32_t arg_mask = getExprParamFlowMask(call->getArg(p_idx));
                            for (uint32_t bit = 0; bit < 32; ++bit) {
                                if ((arg_mask & (1u << bit)) != 0 &&
                                    std::find(current_fn_summary_.param_to_return.begin(),
                                              current_fn_summary_.param_to_return.end(),
                                              bit) == current_fn_summary_.param_to_return.end()) {
                                    current_fn_summary_.param_to_return.push_back(bit);
                                }
                            }
                        }
                    }
                }
            }
            return true;
        }

        if (const uintptr_t key = resolveTaintKey(ret_val)) {
            const TaintState &state = taint_tracker_.getTaint(key);
            if (!state.empty()) {
                current_fn_summary_.return_taint_mask |= state.mask;
                if (current_fn_summary_.origin_symbol.empty()) {
                    current_fn_summary_.origin_symbol = state.origin_symbol;
                }
            }
        }

        const uint32_t param_mask = getExprParamFlowMask(ret_val);
        for (uint32_t bit = 0; bit < 32; ++bit) {
            if ((param_mask & (1u << bit)) != 0 &&
                std::find(current_fn_summary_.param_to_return.begin(), current_fn_summary_.param_to_return.end(),
                          bit) == current_fn_summary_.param_to_return.end()) {
                current_fn_summary_.param_to_return.push_back(bit);
            }
        }
        return true;
    }

    bool RuntimeDependencyVisitor::VisitCXXMethodDecl(clang::CXXMethodDecl *MD) {
        if (!MD || !MD->isUserProvided() || !MD->doesThisDeclarationHaveABody() || MD->isDeleted() ||
            MD->isDefaulted() || MD->isDependentContext() || MD->isInvalidDecl()) {
            return true;
        }
        if (isSystemOrExcludedLoc(MD->getLocation()) || !rules_.isRuleEnabled("perf/missing-noexcept-move")) {
            return true;
        }
        const auto *Ctor = llvm::dyn_cast<clang::CXXConstructorDecl>(MD);
        const bool is_move_ctor = Ctor && Ctor->isMoveConstructor();
        const bool is_move_assign = !Ctor && MD->isMoveAssignmentOperator();
        if (!is_move_ctor && !is_move_assign) {
            return true;
        }
        const auto *FPT = MD->getType()->getAs<clang::FunctionProtoType>();
        if (!FPT || FPT->isNothrow() || FPT->getExceptionSpecType() == clang::EST_DependentNoexcept) {
            return true;
        }
        const std::string_view eff_sev = rules_.effectiveSeverity("perf/missing-noexcept-move", "medium");
        if (eff_sev == "off") {
            return true;
        }
        PerfFinding pf;
        pf.category = PerfCategory::L1L3Locality;
        pf.severity = perfSeverityFromString(eff_sev, PerfSeverity::Medium);
        pf.rule_id = "perf/missing-noexcept-move";
        pf.title = is_move_ctor ? "Move constructor is not noexcept" : "Move assignment operator is not noexcept";
        pf.function_or_type = MD->getQualifiedNameAsString();
        unsigned col = 0;
        fillPresumedLocation(MD->getLocation(), pf.file, pf.line, col);
        pf.column = col;
        pf.impact_score = 50u;
        pf.detail =
            "Missing noexcept forces std::vector and other containers to fall back to copying on reallocation.";
        pf.recommendation = "Add noexcept (or conditional noexcept(...)) if the move operation cannot throw.";
        perf_findings_.push_back(std::move(pf));
        return true;
    }

#endif // CLANG_PLUGIN_AVAILABLE

} // namespace traceql
