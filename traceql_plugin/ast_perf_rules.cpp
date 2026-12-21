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

    bool RuntimeDependencyVisitor::TraverseLambdaExpr(clang::LambdaExpr *LE) {
        if (!LE)
            return true;
        const clang::SourceLocation loc = LE->getBeginLoc();
        if (loc.isInvalid() || sm_.isInSystemHeader(loc)) {
            return clang::RecursiveASTVisitor<RuntimeDependencyVisitor>::TraverseLambdaExpr(LE);
        }

        auto prev_pending_vars = std::move(pending_lambda_var_origins_);
        pending_lambda_var_origins_.clear();
        auto prev_captured_fields = captured_field_origins_;

        if (const clang::CXXRecordDecl *lambda_class = LE->getLambdaClass()) {
            llvm::DenseMap<const clang::ValueDecl *, clang::FieldDecl *> capture_fields;
            clang::FieldDecl *this_capture = nullptr;
            lambda_class->getCaptureFields(capture_fields, this_capture);

            for (const auto &kv : capture_fields) {
                const auto *captured_var = llvm::dyn_cast_or_null<clang::VarDecl>(kv.first);
                const clang::FieldDecl *capture_field = kv.second;
                if (!captured_var)
                    continue;

                auto it = local_ptr_origins_.find(captured_var);
                if (it == local_ptr_origins_.end() && captured_var->hasInit()) {
                    if (const auto *DRE =
                            llvm::dyn_cast<clang::DeclRefExpr>(captured_var->getInit()->IgnoreParenCasts())) {
                        if (const auto *init_var = llvm::dyn_cast_or_null<clang::VarDecl>(DRE->getDecl())) {
                            it = local_ptr_origins_.find(init_var);
                        }
                    }
                }
                if (it != local_ptr_origins_.end()) {
                    pending_lambda_var_origins_[captured_var] = it->second;
                    if (capture_field) {
                        captured_field_origins_[capture_field] = it->second;
                    }
                }
            }
        }

        const bool ok = clang::RecursiveASTVisitor<RuntimeDependencyVisitor>::TraverseLambdaExpr(LE);
        pending_lambda_var_origins_ = std::move(prev_pending_vars);
        captured_field_origins_ = std::move(prev_captured_fields);
        return ok;
    }

    bool RuntimeDependencyVisitor::TraverseForStmt(clang::ForStmt *S) {
        if (!S)
            return true;
        const bool in_user = S->getBeginLoc().isValid() && !sm_.isInSystemHeader(S->getBeginLoc());
        if (in_user) {
            ++loop_depth_;
            if (has_current_fn_perf_) {
                current_fn_perf_.loop_depth = std::max<uint32_t>(current_fn_perf_.loop_depth, loop_depth_);
            }
        }
        const bool ok = clang::RecursiveASTVisitor<RuntimeDependencyVisitor>::TraverseForStmt(S);
        if (in_user)
            --loop_depth_;
        return ok;
    }

    bool RuntimeDependencyVisitor::TraverseWhileStmt(clang::WhileStmt *S) {
        if (!S)
            return true;
        const bool in_user = S->getBeginLoc().isValid() && !sm_.isInSystemHeader(S->getBeginLoc());
        if (in_user) {
            ++loop_depth_;
            if (has_current_fn_perf_) {
                current_fn_perf_.loop_depth = std::max<uint32_t>(current_fn_perf_.loop_depth, loop_depth_);
            }
        }
        const bool ok = clang::RecursiveASTVisitor<RuntimeDependencyVisitor>::TraverseWhileStmt(S);
        if (in_user)
            --loop_depth_;
        return ok;
    }

    bool RuntimeDependencyVisitor::TraverseDoStmt(clang::DoStmt *S) {
        if (!S)
            return true;
        const bool in_user = S->getBeginLoc().isValid() && !sm_.isInSystemHeader(S->getBeginLoc());
        if (in_user) {
            ++loop_depth_;
            if (has_current_fn_perf_) {
                current_fn_perf_.loop_depth = std::max<uint32_t>(current_fn_perf_.loop_depth, loop_depth_);
            }
        }
        const bool ok = clang::RecursiveASTVisitor<RuntimeDependencyVisitor>::TraverseDoStmt(S);
        if (in_user)
            --loop_depth_;
        return ok;
    }

    bool RuntimeDependencyVisitor::TraverseCXXForRangeStmt(clang::CXXForRangeStmt *S) {
        if (!S)
            return true;
        const bool in_user = S->getBeginLoc().isValid() && !sm_.isInSystemHeader(S->getBeginLoc());
        if (in_user) {
            ++loop_depth_;
            if (has_current_fn_perf_) {
                current_fn_perf_.loop_depth = std::max<uint32_t>(current_fn_perf_.loop_depth, loop_depth_);
            }
            if (!isSystemOrExcludedLoc(S->getBeginLoc()) && rules_.isRuleEnabled("perf/copy-in-range-for")) {
                if (const clang::VarDecl *VD = S->getLoopVariable(); VD && !VD->isInvalidDecl()) {
                    const clang::QualType ty = VD->getType();
                    if (!ty.isNull() && !ty->isDependentType() && !ty->isIncompleteType() &&
                        !ty->isReferenceType() && !ty->isPointerType()) {
                        const clang::ASTContext &ctx = ci_.getASTContext();
                        const uint64_t type_bytes =
                            static_cast<uint64_t>(ctx.getTypeSizeInChars(ty).getQuantity());
                        const bool non_trivial = !ty.isTriviallyCopyableType(ctx);
                        if (non_trivial || type_bytes > 16ULL) {
                            const std::string_view eff_sev =
                                rules_.effectiveSeverity("perf/copy-in-range-for", "medium");
                            if (eff_sev != "off") {
                                PerfFinding pf;
                                pf.category = PerfCategory::L1L3Locality;
                                pf.severity = perfSeverityFromString(eff_sev, PerfSeverity::Medium);
                                pf.rule_id = "perf/copy-in-range-for";
                                pf.title = "Range-for loop copies element by value";
                                pf.function_or_type = has_current_fn_perf_ ? current_fn_perf_.name : current_caller_;
                                unsigned col = 0;
                                fillPresumedLocation(VD->getLocation(), pf.file, pf.line, col);
                                pf.column = col;
                                pf.impact_score = non_trivial ? 60u : 45u;
                                pf.detail = "Loop variable '" + VD->getNameAsString() + "' (" + ty.getAsString() +
                                            ", " + std::to_string(type_bytes) + "B" +
                                            (non_trivial ? ", non-trivially copyable" : "") +
                                            ") is copied on each iteration.";
                                pf.recommendation =
                                    "Use 'const auto &' (or 'auto &' if mutating) to avoid per-iteration copies.";
                                perf_findings_.push_back(std::move(pf));
                            }
                        }
                    }
                }
            }
        }
        const bool ok = clang::RecursiveASTVisitor<RuntimeDependencyVisitor>::TraverseCXXForRangeStmt(S);
        if (in_user)
            --loop_depth_;
        return ok;
    }

    bool RuntimeDependencyVisitor::TraverseAttributedStmt(clang::AttributedStmt *AS) {
        if (!AS)
            return true;
        if (hasLikelyOrUnlikelyAttr(AS)) {
            if (const auto *IS = llvm::dyn_cast_or_null<clang::IfStmt>(AS->getSubStmt())) {
                hinted_if_stmts_.insert(IS);
            }
        }
        return clang::RecursiveASTVisitor<RuntimeDependencyVisitor>::TraverseAttributedStmt(AS);
    }

    bool RuntimeDependencyVisitor::VisitIfStmt(clang::IfStmt *IS) {
        if (!IS || !has_current_fn_perf_ || loop_depth_ == 0)
            return true;
        const clang::SourceLocation loc = IS->getIfLoc();
        if (isSystemOrExcludedLoc(loc))
            return true;

        current_fn_perf_.loop_branches++;
        const bool has_hint = (hinted_if_stmts_.count(IS) > 0) || hasLikelyOrUnlikelyAttr(IS->getThen()) ||
                              hasLikelyOrUnlikelyAttr(IS->getElse());
        if (!has_hint) {
            current_fn_perf_.unhinted_loop_branches++;
        }
        return true;
    }

    bool RuntimeDependencyVisitor::VisitCXXRecordDecl(clang::CXXRecordDecl *D) {
        if (!D || !D->isThisDeclarationADefinition() || D->isDependentType() || D->isInvalidDecl()) {
            return true;
        }
        if (D->isLambda() || D->isUnion()) {
            return true;
        }
        const clang::SourceLocation loc = D->getLocation();
        if (isSystemOrExcludedLoc(loc)) {
            return true;
        }

        const clang::ASTContext &ctx = ci_.getASTContext();
        const clang::ASTRecordLayout &layout = ctx.getASTRecordLayout(D);
        const uint64_t size_bytes = static_cast<uint64_t>(layout.getSize().getQuantity());
        const uint64_t align_bytes = static_cast<uint64_t>(layout.getAlignment().getQuantity());

        const uint64_t cache_line_bytes = std::max<uint64_t>(16ULL, rules_.config().thresholds.cache_line_bytes);
        struct FieldCacheInfo {
            std::string name;
            uint64_t offset_bytes = 0;
            bool is_atomic = false;
            bool is_mutable = false;
            bool is_aligned_sep = false;
        };
        std::vector<FieldCacheInfo> cache_fields;

        uint64_t field_bytes_sum = 0;
        for (const clang::CXXBaseSpecifier &base : D->bases()) {
            if (const auto *base_rec = base.getType()->getAsCXXRecordDecl()) {
                if (base_rec->isThisDeclarationADefinition() && !base_rec->isDependentType()) {
                    const clang::ASTRecordLayout &base_layout = ctx.getASTRecordLayout(base_rec);
                    field_bytes_sum += static_cast<uint64_t>(base_layout.getNonVirtualSize().getQuantity());
                }
            }
        }
        if (D->isPolymorphic() && D->getNumBases() == 0) {
            field_bytes_sum += static_cast<uint64_t>(ctx.getTypeSizeInChars(ctx.VoidPtrTy).getQuantity());
        }
        uint64_t prev_end_bytes = field_bytes_sum;
        uint64_t intentional_align_padding = 0;
        bool any_cacheline_aligned_field = false;
        uint32_t field_count = 0;
        for (const clang::FieldDecl *FD : D->fields()) {
            const uint32_t field_idx = field_count;
            ++field_count;
            uint64_t field_size = 0;
            if (!FD->isBitField() && !FD->getType()->isIncompleteType()) {
                field_size = static_cast<uint64_t>(ctx.getTypeSizeInChars(FD->getType()).getQuantity());
                field_bytes_sum += field_size;
            }
            const uint64_t offset_bytes = static_cast<uint64_t>(layout.getFieldOffset(field_idx)) / 8ULL;
            const uint64_t decl_align = static_cast<uint64_t>(ctx.getDeclAlign(FD).getQuantity());
            const bool has_cacheline_align = (decl_align >= cache_line_bytes);
            const bool is_cacheline_aligned = has_cacheline_align || FD->hasAttr<clang::AlignedAttr>();
            if (is_cacheline_aligned) {
                any_cacheline_aligned_field = true;
                if (offset_bytes > prev_end_bytes) {
                    const uint64_t gap = offset_bytes - prev_end_bytes;
                    intentional_align_padding += std::min<uint64_t>(gap, cache_line_bytes - 1ULL);
                }
            }
            prev_end_bytes = std::max(prev_end_bytes, offset_bytes + field_size);
            const bool is_atomic = isStdAtomicType(FD->getType());
            const bool is_mutable = !FD->getType().isConstQualified();
            std::string field_name = FD->getNameAsString();
            if (field_name.empty()) {
                field_name = "<unnamed_" + std::to_string(field_idx) + ">";
            }
            cache_fields.push_back(
                FieldCacheInfo{std::move(field_name), offset_bytes, is_atomic, is_mutable, has_cacheline_align});
        }
        if (any_cacheline_aligned_field && size_bytes > prev_end_bytes) {
            const uint64_t tail_gap = size_bytes - prev_end_bytes;
            intentional_align_padding += std::min<uint64_t>(tail_gap, cache_line_bytes - 1ULL);
        }
        const uint64_t raw_padding_bytes = (size_bytes > field_bytes_sum) ? (size_bytes - field_bytes_sum) : 0ULL;
        const uint64_t padding_bytes =
            (raw_padding_bytes > intentional_align_padding) ? (raw_padding_bytes - intentional_align_padding) : 0ULL;
        const uint32_t cache_lines = static_cast<uint32_t>((size_bytes + 63ULL) / 64ULL);

        StructLayoutMetric slm;
        slm.name = D->getQualifiedNameAsString();
        if (slm.name.empty()) {
            slm.name = D->getNameAsString();
        }
        slm.size_bytes = size_bytes;
        slm.align_bytes = align_bytes;
        slm.padding_bytes = padding_bytes;
        slm.cache_lines = cache_lines;
        slm.field_count = field_count;
        for (const clang::AnnotateAttr *ann : D->specific_attrs<clang::AnnotateAttr>()) {
            if (ann->getAnnotation() == "traceql::abi_stable") {
                slm.abi_stable = true;
                break;
            }
        }
        unsigned col = 0;
        fillPresumedLocation(loc, slm.file, slm.line, col);
        struct_layouts_.push_back(slm);

        if (D->isPolymorphic()) {
            ClassHierarchyInfo chi;
            chi.name = slm.name;
            for (const clang::CXXBaseSpecifier &base : D->bases()) {
                if (const auto *base_rec = base.getType()->getAsCXXRecordDecl()) {
                    std::string base_name = base_rec->getQualifiedNameAsString();
                    if (base_name.empty()) {
                        base_name = base_rec->getNameAsString();
                    }
                    if (!base_name.empty()) {
                        chi.bases.push_back(std::move(base_name));
                    }
                }
            }
            chi.is_final = D->hasAttr<clang::FinalAttr>();
            chi.is_abstract = D->isAbstract();
            chi.file = slm.file;
            chi.line = slm.line;
            class_hierarchy_.push_back(std::move(chi));
        }

        const uint64_t pad_warn = config_.thresholds.struct_padding_warn_bytes;
        const uint64_t pad_high = config_.thresholds.struct_padding_high_bytes;
        if (padding_bytes >= pad_warn && padding_bytes * 4 > size_bytes) {
            PerfFinding pf;
            pf.category = PerfCategory::CacheLineSplit;
            pf.severity = (padding_bytes >= pad_high) ? PerfSeverity::High : PerfSeverity::Medium;
            pf.rule_id = "cache/struct-padding";
            pf.title = "Excessive struct padding";
            pf.function_or_type = slm.name;
            pf.file = slm.file;
            pf.line = slm.line;
            pf.column = col;
            pf.impact_score = std::min<uint32_t>(85u, 40u + static_cast<uint32_t>(padding_bytes));
            pf.detail = "Struct size=" + std::to_string(size_bytes) + "B, padding=" + std::to_string(padding_bytes) +
                        "B (" + std::to_string(field_count) + " fields)";
            pf.recommendation = "Reorder fields from largest to smallest alignment to eliminate padding holes.";
            perf_findings_.push_back(std::move(pf));
        }

        if (size_bytes > 64 && field_count >= 4 && rules_.isRuleEnabled("cache/struct-padding")) {
            const PerfSeverity default_sev = (cache_lines > 2) ? PerfSeverity::High : PerfSeverity::Medium;
            const std::string_view default_sev_str = (cache_lines > 2) ? "high" : "medium";
            const std::string_view eff_sev = rules_.effectiveSeverity("cache/struct-padding", default_sev_str);
            if (eff_sev != "off") {
                PerfFinding pf;
                pf.category = PerfCategory::CacheLineSplit;
                pf.severity = perfSeverityFromString(eff_sev, default_sev);
                pf.rule_id = "cache/struct-padding";
                pf.title = "Struct spans multiple 64B cache lines";
                pf.function_or_type = slm.name;
                pf.file = slm.file;
                pf.line = slm.line;
                pf.column = col;
                pf.impact_score = std::min<uint32_t>(80u, 30u + cache_lines * 10u);
                pf.detail = "Struct size=" + std::to_string(size_bytes) + "B spans " + std::to_string(cache_lines) +
                            " cache lines across " + std::to_string(field_count) + " fields";
                pf.recommendation = "Split hot/cold fields (SoA) or pack hot fields into the first 64B cache line.";
                perf_findings_.push_back(std::move(pf));
            }
        }

        if (rules_.isRuleEnabled("cache/false-sharing-risk")) {
            bool emitted_false_sharing = false;
            for (size_t i = 0; i < cache_fields.size() && !emitted_false_sharing; ++i) {
                const FieldCacheInfo &a = cache_fields[i];
                for (size_t j = i + 1; j < cache_fields.size(); ++j) {
                    const FieldCacheInfo &b = cache_fields[j];
                    if ((a.offset_bytes / cache_line_bytes) != (b.offset_bytes / cache_line_bytes)) {
                        continue;
                    }
                    if (a.is_aligned_sep && b.is_aligned_sep) {
                        continue;
                    }
                    const bool both_atomic = a.is_atomic && b.is_atomic;
                    const bool atomic_and_mutable_non_atomic =
                        (size_bytes >= 16) &&
                        ((a.is_atomic && !b.is_atomic && b.is_mutable) ||
                         (b.is_atomic && !a.is_atomic && a.is_mutable));
                    if (both_atomic || atomic_and_mutable_non_atomic) {
                        const PerfSeverity default_sev = both_atomic ? PerfSeverity::High : PerfSeverity::Medium;
                        const std::string_view default_sev_str = both_atomic ? "high" : "medium";
                        const std::string_view eff_sev =
                            rules_.effectiveSeverity("cache/false-sharing-risk", default_sev_str);
                        if (eff_sev != "off") {
                            PerfFinding pf;
                            pf.category = PerfCategory::CacheLineSplit;
                            pf.severity = perfSeverityFromString(eff_sev, default_sev);
                            pf.rule_id = "cache/false-sharing-risk";
                            pf.title = "Potential false sharing on " + std::to_string(cache_line_bytes) +
                                       "B cache line";
                            pf.function_or_type = slm.name;
                            pf.file = slm.file;
                            pf.line = slm.line;
                            pf.column = col;
                            pf.impact_score = both_atomic ? 80u : 60u;
                            pf.detail = "Fields '" + a.name + "' (offset " + std::to_string(a.offset_bytes) +
                                        "B) and '" + b.name + "' (offset " + std::to_string(b.offset_bytes) +
                                        "B) share " + std::to_string(cache_line_bytes) + "B cache line " +
                                        std::to_string(a.offset_bytes / cache_line_bytes);
                            pf.recommendation = "Separate contended fields with alignas(" +
                                                std::to_string(cache_line_bytes) +
                                                ") or std::hardware_destructive_interference_size.";
                            perf_findings_.push_back(std::move(pf));
                            emitted_false_sharing = true;
                        }
                        break;
                    }
                }
            }
        }

        // 1. cache/apple-silicon-false-sharing (cpu, aapcs64): 128B cache line separation.
        if (rules_.isRuleActiveForTargets("cache/apple-silicon-false-sharing", TargetDomain::Cpu, "aapcs64")) {
            bool emitted_apple_fs = false;
            for (size_t i = 0; i < cache_fields.size() && !emitted_apple_fs; ++i) {
                const FieldCacheInfo &a = cache_fields[i];
                for (size_t j = i + 1; j < cache_fields.size(); ++j) {
                    const FieldCacheInfo &b = cache_fields[j];
                    const uint64_t dist =
                        (a.offset_bytes >= b.offset_bytes) ? (a.offset_bytes - b.offset_bytes)
                                                           : (b.offset_bytes - a.offset_bytes);
                    if (dist >= 128ULL || (a.offset_bytes / 128ULL) != (b.offset_bytes / 128ULL)) {
                        continue;
                    }
                    const bool both_atomic = a.is_atomic && b.is_atomic;
                    const bool atomic_and_mutable =
                        (size_bytes >= 16) &&
                        ((a.is_atomic && !b.is_atomic && b.is_mutable) ||
                         (b.is_atomic && !a.is_atomic && a.is_mutable));
                    if (both_atomic || atomic_and_mutable) {
                        const PerfSeverity default_sev = both_atomic ? PerfSeverity::High : PerfSeverity::Medium;
                        const std::string_view default_sev_str = both_atomic ? "high" : "medium";
                        const std::string_view eff_sev =
                            rules_.effectiveSeverity("cache/apple-silicon-false-sharing", default_sev_str);
                        if (eff_sev != "off") {
                            PerfFinding pf;
                            pf.category = PerfCategory::CacheLineSplit;
                            pf.severity = perfSeverityFromString(eff_sev, default_sev);
                            pf.rule_id = "cache/apple-silicon-false-sharing";
                            pf.title = "Potential false sharing on 128B Apple Silicon cache line";
                            pf.function_or_type = slm.name;
                            pf.file = slm.file;
                            pf.line = slm.line;
                            pf.column = col;
                            pf.impact_score = both_atomic ? 75u : 55u;
                            pf.detail = "Fields '" + a.name + "' (offset " + std::to_string(a.offset_bytes) +
                                        "B) and '" + b.name + "' (offset " + std::to_string(b.offset_bytes) +
                                        "B) are only " + std::to_string(dist) +
                                        "B apart (within 128B Apple Silicon cache line)";
                            pf.recommendation =
                                "Use alignas(128) (alignas(64) is insufficient on Apple Silicon) to separate "
                                "contended fields.";
                            perf_findings_.push_back(std::move(pf));
                            emitted_apple_fs = true;
                        }
                        break;
                    }
                }
            }
        }

        // 2. concurrency/false-sharing-atomic-array (cpu, *): member arrays of atomics with stride < cache line.
        if (rules_.isRuleActiveForTargets("concurrency/false-sharing-atomic-array", TargetDomain::Cpu, "*")) {
            const std::string_view eff_sev =
                rules_.effectiveSeverity("concurrency/false-sharing-atomic-array", "medium");
            if (eff_sev != "off") {
                for (const clang::FieldDecl *FD : D->fields()) {
                    const auto *CAT = ctx.getAsConstantArrayType(FD->getType());
                    if (!CAT || CAT->getSize().getZExtValue() < 2ULL) {
                        continue;
                    }
                    const clang::QualType elem_ty = CAT->getElementType();
                    if (elem_ty.isNull() || elem_ty->isDependentType() || elem_ty->isIncompleteType()) {
                        continue;
                    }
                    if (!typeContainsStdAtomic(elem_ty)) {
                        continue;
                    }
                    const uint64_t elem_size = static_cast<uint64_t>(ctx.getTypeSizeInChars(elem_ty).getQuantity());
                    if (elem_size > 0 && elem_size < cache_line_bytes) {
                        PerfFinding pf;
                        pf.category = PerfCategory::CacheLineSplit;
                        pf.severity = perfSeverityFromString(eff_sev, PerfSeverity::Medium);
                        pf.rule_id = "concurrency/false-sharing-atomic-array";
                        pf.title = "Atomic array element stride smaller than cache line";
                        pf.function_or_type = slm.name + "::" + FD->getNameAsString();
                        unsigned fcol = 0;
                        fillPresumedLocation(FD->getLocation(), pf.file, pf.line, fcol);
                        pf.column = fcol;
                        pf.impact_score = 70u;
                        pf.detail = "Field '" + FD->getNameAsString() + "' is an array of " +
                                    std::to_string(CAT->getSize().getZExtValue()) + " atomic element(s) with stride " +
                                    std::to_string(elem_size) + "B (< " + std::to_string(cache_line_bytes) + "B)";
                        pf.recommendation = "Wrap each element in an alignas(" + std::to_string(cache_line_bytes) +
                                            ") struct to avoid cross-thread false sharing.";
                        perf_findings_.push_back(std::move(pf));
                    }
                }
            }
        }

        const std::string lower_rec_name = toLowerCopy(D->getNameAsString());

        // 3. gpu/ring-buffer-false-sharing (cpu-gpu, discrete-pcie,uma-igpu,apple-silicon).
        if (rules_.isRuleActiveForTargets("gpu/ring-buffer-false-sharing", TargetDomain::CpuGpu,
                                          "discrete-pcie,uma-igpu,apple-silicon") &&
            containsAnySubstring(lower_rec_name, {"ring", "queue", "circular", "channel", "fifo"})) {
            auto is_prod_name = [](std::string_view n) {
                return containsAnySubstring(n, {"head", "write", "prod"});
            };
            auto is_cons_name = [](std::string_view n) {
                return containsAnySubstring(n, {"tail", "read", "cons"});
            };
            bool emitted_ring_fs = false;
            for (size_t i = 0; i < cache_fields.size() && !emitted_ring_fs; ++i) {
                const FieldCacheInfo &a = cache_fields[i];
                const std::string a_low = toLowerCopy(a.name);
                const bool a_prod = is_prod_name(a_low);
                const bool a_cons = is_cons_name(a_low);
                if (!a_prod && !a_cons) {
                    continue;
                }
                for (size_t j = i + 1; j < cache_fields.size(); ++j) {
                    const FieldCacheInfo &b = cache_fields[j];
                    const std::string b_low = toLowerCopy(b.name);
                    const bool opposite = (a_prod && is_cons_name(b_low)) || (a_cons && is_prod_name(b_low));
                    if (!opposite) {
                        continue;
                    }
                    if ((a.offset_bytes / cache_line_bytes) != (b.offset_bytes / cache_line_bytes)) {
                        continue;
                    }
                    if (a.is_aligned_sep && b.is_aligned_sep) {
                        continue;
                    }
                    const std::string_view eff_sev =
                        rules_.effectiveSeverity("gpu/ring-buffer-false-sharing", "high");
                    if (eff_sev != "off") {
                        PerfFinding pf;
                        pf.category = PerfCategory::CacheLineSplit;
                        pf.severity = perfSeverityFromString(eff_sev, PerfSeverity::High);
                        pf.rule_id = "gpu/ring-buffer-false-sharing";
                        pf.title = "Ring/queue producer and consumer indices share cache line";
                        pf.function_or_type = slm.name;
                        pf.file = slm.file;
                        pf.line = slm.line;
                        pf.column = col;
                        pf.impact_score = 75u;
                        pf.detail = "Fields '" + a.name + "' (offset " + std::to_string(a.offset_bytes) +
                                    "B) and '" + b.name + "' (offset " + std::to_string(b.offset_bytes) +
                                    "B) share " + std::to_string(cache_line_bytes) + "B cache line";
                        pf.recommendation = "Separate producer/consumer indices with alignas(" +
                                            std::to_string(cache_line_bytes) + ").";
                        perf_findings_.push_back(std::move(pf));
                        emitted_ring_fs = true;
                    }
                    break;
                }
            }
        }

        // 4. gpu/cbuffer-unaligned-256b (gpu, vulkan,d3d12,metal).
        if (rules_.isRuleActiveForTargets("gpu/cbuffer-unaligned-256b", TargetDomain::Gpu, "vulkan,d3d12,metal") &&
            (containsAnySubstring(lower_rec_name, {"cbuffer", "constantbuffer", "uniformbuffer", "uniforms"}) ||
             containsWordInsensitive(lower_rec_name, "ubo")) &&
            size_bytes > 16ULL && (size_bytes % 256ULL) != 0ULL) {
            const std::string_view eff_sev = rules_.effectiveSeverity("gpu/cbuffer-unaligned-256b", "medium");
            if (eff_sev != "off") {
                PerfFinding pf;
                pf.category = PerfCategory::CacheLineSplit;
                pf.severity = perfSeverityFromString(eff_sev, PerfSeverity::Medium);
                pf.rule_id = "gpu/cbuffer-unaligned-256b";
                pf.title = "Constant/uniform buffer struct size not 256B-aligned";
                pf.function_or_type = slm.name;
                pf.file = slm.file;
                pf.line = slm.line;
                pf.column = col;
                pf.impact_score = 50u;
                pf.detail = "Struct '" + slm.name + "' size=" + std::to_string(size_bytes) +
                            "B is not a multiple of 256B required for dynamic UBO/CBV offsets";
                pf.recommendation = "Pad or align the struct to a multiple of 256 bytes for Vulkan/D3D12/Metal buffers.";
                perf_findings_.push_back(std::move(pf));
            }
        }
        return true;
    }


#endif // CLANG_PLUGIN_AVAILABLE

} // namespace traceql
