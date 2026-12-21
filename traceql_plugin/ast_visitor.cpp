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

    RuntimeDependencyVisitor::RuntimeDependencyVisitor(clang::CompilerInstance &ci, unsigned diag_id,
                                                       TargetPlatform platform, CallPatternCollector *collector,
                                                       TraceqlConfig config)
        : ci_(ci), sm_(ci.getSourceManager()), diags_(ci.getDiagnostics()), diag_id_(diag_id), platform_(platform),
          collector_(collector), config_(std::move(config)), mangle_ctx_(ci.getASTContext().createMangleContext()) {
        rules_.mergeFromConfig(config_);
    }

    bool RuntimeDependencyVisitor::isSystemOrExcludedLoc(clang::SourceLocation loc) const {
        if (loc.isInvalid() || sm_.isInSystemHeader(loc)) {
            return true;
        }
        const clang::PresumedLoc ploc = sm_.getPresumedLoc(loc);
        if (!ploc.isValid() || !ploc.getFilename()) {
            return false;
        }
        return config_.isPathExcluded(ploc.getFilename());
    }

    bool RuntimeDependencyVisitor::TraverseTranslationUnitDecl(clang::TranslationUnitDecl *TUD) {
        if (!TUD)
            return true;
        virtual_overrides_.clear();
        VirtualOverrideCollector collector(sm_, virtual_overrides_);
        collector.TraverseTranslationUnitDecl(TUD);
        return clang::RecursiveASTVisitor<RuntimeDependencyVisitor>::TraverseTranslationUnitDecl(TUD);
    }

    bool RuntimeDependencyVisitor::TraverseStmt(clang::Stmt *S) {
        if (!S)
            return true;
        if (current_unreachable_stmts_.count(S)) {
            return true;
        }
        if (auto *IS = llvm::dyn_cast<clang::IfStmt>(S)) {
            if (!VisitIfStmt(IS))
                return false;
            if (IS->getInit() && !TraverseStmt(IS->getInit()))
                return false;
            if (IS->getConditionVariableDeclStmt() && !TraverseStmt(IS->getConditionVariableDeclStmt()))
                return false;
            if (IS->getCond() && !TraverseStmt(IS->getCond()))
                return false;

            const auto saved_freed = freed_vars_;
            if (IS->getThen() && !TraverseStmt(IS->getThen()))
                return false;
            const bool then_terminates = stmtTerminatesControlFlow(IS->getThen());
            auto then_freed = std::move(freed_vars_);

            freed_vars_ = saved_freed;
            bool else_terminates = false;
            if (IS->getElse()) {
                if (!TraverseStmt(IS->getElse()))
                    return false;
                else_terminates = stmtTerminatesControlFlow(IS->getElse());
            }

            if (then_terminates && else_terminates) {
                freed_vars_ = saved_freed;
            } else if (then_terminates) {
                if (!IS->getElse()) {
                    freed_vars_ = saved_freed;
                }
            } else if (else_terminates || !IS->getElse()) {
                freed_vars_ = std::move(then_freed);
            } else {
                for (const clang::VarDecl *vd : then_freed) {
                    freed_vars_.insert(vd);
                }
            }
            return true;
        }
        return clang::RecursiveASTVisitor<RuntimeDependencyVisitor>::TraverseStmt(S);
    }

    bool RuntimeDependencyVisitor::TraverseFunctionDecl(clang::FunctionDecl *FD) {
        return traverseFunctionWithContext(
            FD, [&]() { return clang::RecursiveASTVisitor<RuntimeDependencyVisitor>::TraverseFunctionDecl(FD); });
    }

    bool RuntimeDependencyVisitor::TraverseCXXMethodDecl(clang::CXXMethodDecl *MD) {
        return traverseFunctionWithContext(
            MD, [&]() { return clang::RecursiveASTVisitor<RuntimeDependencyVisitor>::TraverseCXXMethodDecl(MD); });
    }

    template <typename TraverseFn>
    bool RuntimeDependencyVisitor::traverseFunctionWithContext(clang::FunctionDecl *FD, TraverseFn &&traverse_fn) {
        if (!FD)
            return true;
        const bool is_user_body = FD->doesThisDeclarationHaveABody() && !isSystemOrExcludedLoc(FD->getLocation()) &&
                                  !config_.isSymbolExcluded(FD->getQualifiedNameAsString());

        bool is_lambda_call_op = false;
        if (const auto *MD = llvm::dyn_cast<clang::CXXMethodDecl>(FD)) {
            if (MD->getParent() && MD->getParent()->isLambda()) {
                is_lambda_call_op = true;
            }
        }

        std::string prev_caller;
        llvm::DenseMap<const clang::VarDecl *, LocalPtrOrigin> prev_origins;
        bool prev_has_xor_loop = false;
        unsigned prev_loop_depth = 0;
        bool prev_is_auto_init = false;
        std::string prev_entrypoint_kind;
        bool prev_has_crypto_hash = false;
        std::vector<std::string> prev_crypto_hash_tags;
        bool prev_has_stack_string = false;
        std::vector<std::string> prev_stack_strings;
        llvm::DenseMap<const clang::VarDecl *, std::string> prev_decoded_var_strings;
        bool prev_has_cff = false;
        TaintTracker prev_taint_tracker;
        FunctionTaintSummary prev_fn_summary;
        llvm::DenseMap<const clang::ParmVarDecl *, uint32_t> prev_param_indices;
        llvm::DenseMap<uintptr_t, uint32_t> prev_param_flow;
        llvm::SmallPtrSet<const clang::Stmt *, 32> prev_unreachable_stmts;
        std::vector<std::string> prev_held_locks;
        std::unordered_set<std::string> prev_scoped_guards;
        std::unordered_set<const clang::VarDecl *> prev_local_vars;
        std::unordered_set<const clang::VarDecl *> prev_freed_vars;
        llvm::SmallPtrSet<const clang::DeclRefExpr *, 16> prev_free_arg_refs;
        clang::QualType prev_fn_return_type;
        FunctionPerfMetric prev_fn_perf;
        bool prev_has_fn_perf = false;
        llvm::SmallPtrSet<const clang::IfStmt *, 8> prev_hinted_ifs;
        std::unordered_set<const clang::ValueDecl *> prev_reserved;
        if (is_user_body) {
            prev_fn_perf = std::move(current_fn_perf_);
            prev_has_fn_perf = has_current_fn_perf_;
            prev_hinted_ifs = std::move(hinted_if_stmts_);
            hinted_if_stmts_.clear();
            prev_reserved = std::move(reserved_containers_);
            reserved_containers_.clear();
            current_fn_perf_ = FunctionPerfMetric{};
            current_fn_perf_.name = FD->getQualifiedNameAsString();
            {
                unsigned col_tmp = 0;
                fillPresumedLocation(FD->getLocation(), current_fn_perf_.file, current_fn_perf_.line, col_tmp);
            }
            current_fn_perf_.is_hot_named =
                isHotFunctionName(current_fn_perf_.name) || config_.isHotFunction(current_fn_perf_.name);
            has_current_fn_perf_ = true;

            prev_held_locks = std::move(held_locks_);
            held_locks_.clear();
            prev_scoped_guards = std::move(scoped_guards_);
            scoped_guards_.clear();
            prev_local_vars = std::move(local_vars_);
            local_vars_.clear();
            prev_freed_vars = std::move(freed_vars_);
            freed_vars_.clear();
            prev_free_arg_refs = std::move(free_arg_refs_);
            free_arg_refs_.clear();
            prev_fn_return_type = current_fn_return_type_;
            current_fn_return_type_ = FD->getReturnType();
            prev_caller = std::move(current_caller_);
            current_caller_ = FD->getQualifiedNameAsString();
            prev_origins = std::move(local_ptr_origins_);
            local_ptr_origins_.clear();
            if (is_lambda_call_op) {
                local_ptr_origins_ = pending_lambda_var_origins_;
            }

            prev_unreachable_stmts = std::move(current_unreachable_stmts_);
            computeUnreachableStmts(FD, ci_.getASTContext(), current_unreachable_stmts_);

            prev_has_xor_loop = current_fn_has_xor_loop_;
            prev_loop_depth = loop_depth_;
            loop_depth_ = 0;
            current_fn_has_xor_loop_ = containsBitwiseXorLoop(FD->getBody(), &current_unreachable_stmts_);

            prev_is_auto_init = current_is_auto_init_;
            prev_entrypoint_kind = std::move(current_entrypoint_kind_);
            if (!is_lambda_call_op) {
                current_is_auto_init_ = false;
                current_entrypoint_kind_.clear();
                detectAutoInitEntrypoint(FD, current_is_auto_init_, current_entrypoint_kind_);
            } else {
                current_entrypoint_kind_ = prev_entrypoint_kind;
            }

            prev_has_crypto_hash = current_fn_has_crypto_hash_;
            prev_crypto_hash_tags = std::move(current_fn_crypto_hash_tags_);
            CryptoHashDetectionResult crypto_res =
                detectCryptoAndHashConstants(ci_.getASTContext(), FD->getBody(), &current_unreachable_stmts_);
            current_fn_has_crypto_hash_ = crypto_res.has_constant;
            current_fn_crypto_hash_tags_ = std::move(crypto_res.tags);

            prev_has_stack_string = current_fn_has_stack_string_;
            prev_stack_strings = std::move(current_fn_stack_strings_);
            prev_decoded_var_strings = std::move(current_fn_decoded_var_strings_);
            current_fn_decoded_var_strings_.clear();
            prev_has_cff = current_fn_has_cff_;
            prev_taint_tracker = std::move(taint_tracker_);
            taint_tracker_.clear();

            prev_fn_summary = std::move(current_fn_summary_);
            current_fn_summary_ = FunctionTaintSummary{};
            prev_param_indices = std::move(current_fn_param_indices_);
            current_fn_param_indices_.clear();
            prev_param_flow = std::move(current_fn_param_flow_);
            current_fn_param_flow_.clear();
            for (unsigned i = 0; i < FD->getNumParams() && i < 32; ++i) {
                if (const clang::ParmVarDecl *PVD = FD->getParamDecl(i)) {
                    current_fn_param_indices_[PVD] = i;
                    current_fn_param_flow_[TaintTracker::toKey(PVD)] = (1u << i);
                }
            }

            std::vector<StackStringEntry> stack_entries =
                detectStackStringsInBody(ci_.getASTContext(), FD->getBody(), &current_unreachable_stmts_);
            std::vector<StackStringEntry> xor_entries =
                detectXorDecodedStringsInBody(ci_.getASTContext(), FD->getBody(), &current_unreachable_stmts_);
            for (auto &xe : xor_entries) {
                stack_entries.push_back(std::move(xe));
            }

            current_fn_has_stack_string_ = !stack_entries.empty();
            current_fn_stack_strings_.clear();
            for (const auto &entry : stack_entries) {
                if (std::find(current_fn_stack_strings_.begin(), current_fn_stack_strings_.end(), entry.value) ==
                    current_fn_stack_strings_.end()) {
                    current_fn_stack_strings_.push_back(entry.value);
                }
                if (entry.var) {
                    current_fn_decoded_var_strings_[entry.var] = entry.value;
                    taint_tracker_.addTaint(TaintTracker::toKey(entry.var), TaintKind::StackString, entry.value);
                }
            }

            clang::SourceLocation cff_loc;
            current_fn_has_cff_ = detectCffDispatcher(FD->getBody(), cff_loc, &current_unreachable_stmts_);

            if (collector_ && !stack_entries.empty()) {
                for (const auto &entry : stack_entries) {
                    CallPatternRecord pat;
                    pat.caller_function = current_caller_;
                    pat.symbol = entry.value;
                    pat.mangled_symbol = entry.value;
                    pat.library = "stack-string";
                    pat.category = "ObfuscatedPayload";
                    pat.kind = "stack_string";
                    pat.return_type = entry.var ? entry.var->getType().getAsString() : "char[]";
                    pat.all_args_constant = true;
                    pat.arg_literals.push_back(entry.value);
                    const clang::SourceLocation emit_loc = entry.loc.isValid() ? entry.loc : FD->getLocation();
                    fillPresumedLocation(emit_loc, pat.source_file, pat.line, pat.column);

                    BehaviorFeatures features;
                    features.target_os = HeaderClassifier::platformToTargetOS(platform_);
                    features.call_kind = "data_blob";
                    features.return_type = pat.return_type;
                    features.inside_loop = (loop_depth_ > 0);
                    features.has_bitwise_xor_loop = current_fn_has_xor_loop_;
                    features.has_crypto_or_hash_constant = current_fn_has_crypto_hash_;
                    features.crypto_hash_tags = current_fn_crypto_hash_tags_;
                    features.has_stack_string = true;
                    features.reconstructed_stack_strings.push_back(entry.value);
                    features.string_literals.push_back(entry.value);
                    features.has_cff_dispatcher = current_fn_has_cff_;
                    features.is_auto_init_entrypoint = current_is_auto_init_;
                    features.entrypoint_kind = current_entrypoint_kind_;
                    features.caller_function = current_caller_;
                    classifyAndPopulateRecord(pat, features);
                    collector_->add(std::move(pat));
                }
            }

            if (collector_ && current_fn_has_cff_) {
                CallPatternRecord pat;
                pat.caller_function = current_caller_;
                pat.symbol = "cff_dispatcher";
                pat.mangled_symbol = "cff_dispatcher";
                pat.library = "control-flow";
                pat.category = "ObfuscatedPayload";
                pat.kind = "cff_dispatcher";
                pat.return_type = FD->getReturnType().getAsString();
                const clang::SourceLocation emit_loc = cff_loc.isValid() ? cff_loc : FD->getLocation();
                fillPresumedLocation(emit_loc, pat.source_file, pat.line, pat.column);

                BehaviorFeatures features;
                features.target_os = HeaderClassifier::platformToTargetOS(platform_);
                features.call_kind = "direct";
                features.return_type = pat.return_type;
                features.inside_loop = true;
                features.has_bitwise_xor_loop = current_fn_has_xor_loop_;
                features.has_crypto_or_hash_constant = current_fn_has_crypto_hash_;
                features.crypto_hash_tags = current_fn_crypto_hash_tags_;
                features.has_stack_string = current_fn_has_stack_string_;
                features.reconstructed_stack_strings = current_fn_stack_strings_;
                features.has_cff_dispatcher = true;
                features.is_auto_init_entrypoint = current_is_auto_init_;
                features.entrypoint_kind = current_entrypoint_kind_;
                features.caller_function = current_caller_;
                classifyAndPopulateRecord(pat, features);
                collector_->add(std::move(pat));
            }

            if (collector_ && crypto_res.has_loop_pattern) {
                CallPatternRecord pat;
                pat.caller_function = current_caller_;
                pat.symbol =
                    current_fn_crypto_hash_tags_.empty() ? "crypto_hash_loop" : current_fn_crypto_hash_tags_.front();
                pat.mangled_symbol = pat.symbol;
                pat.library = "crypto-hash";
                pat.category = "CryptoOrApiHash";
                pat.kind = "crypto_hash_loop";
                pat.return_type = FD->getReturnType().getAsString();
                const clang::SourceLocation emit_loc =
                    crypto_res.first_loc.isValid() ? crypto_res.first_loc : FD->getLocation();
                fillPresumedLocation(emit_loc, pat.source_file, pat.line, pat.column);

                BehaviorFeatures features;
                features.target_os = HeaderClassifier::platformToTargetOS(platform_);
                features.call_kind = "direct";
                features.return_type = pat.return_type;
                features.inside_loop = true;
                features.has_bitwise_xor_loop = current_fn_has_xor_loop_;
                features.has_crypto_or_hash_constant = true;
                features.crypto_hash_tags = current_fn_crypto_hash_tags_;
                features.is_auto_init_entrypoint = current_is_auto_init_;
                features.entrypoint_kind = current_entrypoint_kind_;
                features.caller_function = current_caller_;
                classifyAndPopulateRecord(pat, features);
                collector_->add(std::move(pat));
            }
        }
        const bool ok = traverse_fn();
        if (is_user_body) {
            if (!current_fn_summary_.param_sinks.empty() || current_fn_summary_.return_taint_mask != 0 ||
                !current_fn_summary_.param_to_param.empty() || !current_fn_summary_.param_to_return.empty()) {
                summary_table_.recordSummary(current_caller_, current_fn_summary_);
            }
            current_caller_ = std::move(prev_caller);
            local_ptr_origins_ = std::move(prev_origins);
            current_fn_has_xor_loop_ = prev_has_xor_loop;
            loop_depth_ = prev_loop_depth;
            current_is_auto_init_ = prev_is_auto_init;
            current_entrypoint_kind_ = std::move(prev_entrypoint_kind);
            current_fn_has_crypto_hash_ = prev_has_crypto_hash;
            current_fn_crypto_hash_tags_ = std::move(prev_crypto_hash_tags);
            current_fn_has_stack_string_ = prev_has_stack_string;
            current_fn_stack_strings_ = std::move(prev_stack_strings);
            current_fn_decoded_var_strings_ = std::move(prev_decoded_var_strings);
            current_fn_has_cff_ = prev_has_cff;
            taint_tracker_ = std::move(prev_taint_tracker);
            current_fn_summary_ = std::move(prev_fn_summary);
            current_fn_param_indices_ = std::move(prev_param_indices);
            current_fn_param_flow_ = std::move(prev_param_flow);
            current_unreachable_stmts_ = std::move(prev_unreachable_stmts);
            held_locks_ = std::move(prev_held_locks);
            scoped_guards_ = std::move(prev_scoped_guards);
            local_vars_ = std::move(prev_local_vars);
            freed_vars_ = std::move(prev_freed_vars);
            free_arg_refs_ = std::move(prev_free_arg_refs);
            current_fn_return_type_ = prev_fn_return_type;

            if (has_current_fn_perf_) {
                if (current_fn_perf_.unhinted_loop_branches >= 3 &&
                    rules_.isRuleEnabled("branch/mispredict-loop")) {
                    const PerfSeverity default_sev =
                        (current_fn_perf_.unhinted_loop_branches >= 6) ? PerfSeverity::High : PerfSeverity::Medium;
                    const std::string_view default_sev_str =
                        (current_fn_perf_.unhinted_loop_branches >= 6) ? "high" : "medium";
                    const std::string_view eff_sev =
                        rules_.effectiveSeverity("branch/mispredict-loop", default_sev_str);
                    if (eff_sev != "off") {
                        PerfFinding pf;
                        pf.category = PerfCategory::BranchMispredict;
                        pf.severity = perfSeverityFromString(eff_sev, default_sev);
                        pf.rule_id = "branch/mispredict-loop";
                        pf.title = "Unhinted branches in loop";
                        pf.function_or_type = current_fn_perf_.name;
                        pf.file = current_fn_perf_.file;
                        pf.line = current_fn_perf_.line;
                        pf.impact_score = (current_fn_perf_.unhinted_loop_branches >= 6) ? 70u : 45u;
                        pf.detail = std::to_string(current_fn_perf_.unhinted_loop_branches) +
                                    " unhinted if-statement(s) inside loop(s)";
                        pf.recommendation =
                            "Add [[likely]]/[[unlikely]] hints, branchless select, or hoist invariant checks.";
                        perf_findings_.push_back(std::move(pf));
                    }
                }
                if ((current_fn_perf_.loop_depth > 0 || current_fn_perf_.unhinted_loop_branches >= 2 ||
                     current_fn_perf_.hot_alloc_sites > 0 || current_fn_perf_.is_hot_named) &&
                    !current_fn_perf_.has_trace_zone && rules_.isRuleEnabled("trace/missing-hot-zone")) {
                    const std::string_view eff_sev = rules_.effectiveSeverity("trace/missing-hot-zone", "low");
                    if (eff_sev != "off") {
                        PerfFinding pf;
                        pf.category = PerfCategory::TraceCoverage;
                        pf.severity = perfSeverityFromString(eff_sev, PerfSeverity::Low);
                        pf.rule_id = "trace/missing-hot-zone";
                        pf.title = "Hot/looping function lacks trace zone";
                        pf.function_or_type = current_fn_perf_.name;
                        pf.file = current_fn_perf_.file;
                        pf.line = current_fn_perf_.line;
                        pf.impact_score = 15u;
                        pf.detail = "Non-trivial hot/looping function has no Tracy/TraceQL instrumentation";
                        pf.recommendation =
                            "Add ZoneScoped or enable -traceql-auto-trace for automatic zone instrumentation.";
                        perf_findings_.push_back(std::move(pf));
                    }
                }
                if (rules_.isRuleEnabled("abi/non-trivial-byval-pass") &&
                    !llvm::isa<clang::CXXConstructorDecl>(FD) && !llvm::isa<clang::CXXDestructorDecl>(FD) &&
                    FD->getOverloadedOperator() != clang::OO_Equal && !FD->isDeleted() && !FD->isDefaulted()) {
                    const bool is_hot_or_loop = current_fn_perf_.is_hot_named || (current_fn_perf_.loop_depth > 0);
                    const bool check_cold = rules_.config().thresholds.check_cold_abi;
                    if (is_hot_or_loop || check_cold) {
                        const PerfSeverity default_sev = is_hot_or_loop ? PerfSeverity::Medium : PerfSeverity::Low;
                        const std::string_view default_sev_str = is_hot_or_loop ? "medium" : "low";
                        const std::string_view eff_sev =
                            rules_.effectiveSeverity("abi/non-trivial-byval-pass", default_sev_str);
                        if (eff_sev != "off") {
                            const clang::ASTContext &ctx = ci_.getASTContext();
                            const uint64_t ptr_size =
                                static_cast<uint64_t>(ctx.getTypeSizeInChars(ctx.VoidPtrTy).getQuantity());
                            const uint64_t max_trivial_byval = 2ULL * ptr_size;
                            for (const clang::ParmVarDecl *PVD : FD->parameters()) {
                                if (!PVD || PVD->isInvalidDecl()) {
                                    continue;
                                }
                                const clang::QualType ty = PVD->getType();
                                if (ty.isNull() || ty->isDependentType() || ty->isIncompleteType() ||
                                    ty->isReferenceType() || ty->isPointerType() || isTrivialStdWrapper(ty, ctx)) {
                                    continue;
                                }
                                const uint64_t param_bytes =
                                    static_cast<uint64_t>(ctx.getTypeSizeInChars(ty).getQuantity());
                                const bool non_trivial = !ty.isTriviallyCopyableType(ctx);
                                if (!non_trivial && param_bytes <= max_trivial_byval) {
                                    continue;
                                }
                                if (isParamMovedInBody(PVD, FD->getBody())) {
                                    continue;
                                }
                                PerfFinding pf;
                                pf.category = PerfCategory::L1L3Locality;
                                pf.severity = perfSeverityFromString(eff_sev, default_sev);
                                pf.rule_id = "abi/non-trivial-byval-pass";
                                pf.title = "Non-trivial or large parameter passed by value";
                                pf.function_or_type = current_fn_perf_.name;
                                unsigned col = 0;
                                fillPresumedLocation(PVD->getLocation(), pf.file, pf.line, col);
                                pf.column = col;
                                pf.impact_score = is_hot_or_loop ? 55u : 25u;
                                pf.detail = "Parameter '" + PVD->getNameAsString() + "' (" + ty.getAsString() +
                                            ", " + std::to_string(param_bytes) + "B" +
                                            (non_trivial ? ", non-trivially copyable" : "") + ") is passed by value" +
                                            (is_hot_or_loop ? " in hot/looping function" : "");
                                pf.recommendation =
                                    "Pass by const reference ('const T&') or lightweight view (std::string_view / "
                                    "std::span).";
                                perf_findings_.push_back(std::move(pf));
                            }
                        }
                    }
                }
                function_metrics_.push_back(std::move(current_fn_perf_));
            }
            current_fn_perf_ = std::move(prev_fn_perf);
            has_current_fn_perf_ = prev_has_fn_perf;
            reserved_containers_ = std::move(prev_reserved);
            hinted_if_stmts_ = std::move(prev_hinted_ifs);
        }
        return ok;
    }

#endif // CLANG_PLUGIN_AVAILABLE

} // namespace traceql
