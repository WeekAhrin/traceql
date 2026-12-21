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

    void RuntimeDependencyVisitor::collectCallArgumentTelemetry(const clang::CallExpr *CE,
                                                                ExtractedCallTelemetry &out) const {
        if (!CE)
            return;
        const clang::ASTContext &ctx = ci_.getASTContext();

        unsigned idx = 0;
        for (const clang::Expr *arg : CE->arguments()) {
            if (!arg) {
                ++idx;
                continue;
            }
            const clang::Expr *clean = arg->IgnoreParenImpCasts();

            if (const auto *SL = llvm::dyn_cast<clang::StringLiteral>(clean)) {
                const llvm::StringRef bytes = SL->getBytes();
                const std::string_view sv(bytes.data(), bytes.size());
                ArgEntropyInfo info;
                info.arg_index = idx;
                info.byte_length = sv.size();
                info.shannon_entropy = EntropyAnalyzer::computeShannonEntropy(sv);
                info.is_high_entropy = EntropyAnalyzer::isHighEntropyString(sv);
                info.is_byte_array = false;
                out.max_arg_entropy = std::max(out.max_arg_entropy, info.shannon_entropy);
                out.arg_entropies.push_back(info);
            } else {
                const clang::InitListExpr *ILE = llvm::dyn_cast<clang::InitListExpr>(clean);
                if (!ILE) {
                    if (const auto *CLE = llvm::dyn_cast<clang::CompoundLiteralExpr>(clean)) {
                        ILE = llvm::dyn_cast_or_null<clang::InitListExpr>(
                            CLE->getInitializer() ? CLE->getInitializer()->IgnoreParenImpCasts() : nullptr);
                    }
                }
                if (ILE) {
                    std::vector<uint8_t> bytes;
                    if (extractBytesFromInitList(ILE, bytes)) {
                        ArgEntropyInfo info;
                        info.arg_index = idx;
                        info.byte_length = bytes.size();
                        info.shannon_entropy = EntropyAnalyzer::computeByteEntropy(bytes.data(), bytes.size());
                        info.is_high_entropy = EntropyAnalyzer::isLikelyEncryptedOrPacked(bytes.data(), bytes.size());
                        info.is_byte_array = true;
                        out.max_arg_entropy = std::max(out.max_arg_entropy, info.shannon_entropy);
                        out.arg_entropies.push_back(info);
                    }
                }
            }

            if (isInspectableBitmaskExpr(clean)) {
                clang::Expr::EvalResult eval_res;
                if (clean->EvaluateAsInt(eval_res, ctx)) {
                    ArgBitmaskInfo binfo;
                    binfo.arg_index = idx;
                    binfo.value = eval_res.Val.getInt().getZExtValue();
                    collectOrComponents(clean, ctx, binfo.or_components, binfo.is_or_expression);
                    out.arg_bitmasks.push_back(std::move(binfo));
                }
            }

            ++idx;
        }
    }

    void RuntimeDependencyVisitor::inspectIndirectCall(const clang::CallExpr *CE, clang::SourceLocation call_loc) {
        if (!CE)
            return;
        ExtractedCallTelemetry tel;
        tel.caller_function = current_caller_;
        tel.is_indirect = true;
        tel.is_auto_init_entrypoint = current_is_auto_init_;
        tel.entrypoint_kind = current_entrypoint_kind_;
        fillPresumedLocation(call_loc, tel.source_file, tel.line, tel.column);

        const clang::Expr *callee = CE->getCallee();
        const clang::Expr *walk = callee;
        while (walk) {
            walk = walk->IgnoreParens();
            if (const auto *cast = llvm::dyn_cast<clang::CastExpr>(walk)) {
                if (!llvm::isa<clang::ImplicitCastExpr>(cast) &&
                    (cast->getType()->isFunctionPointerType() || cast->getType()->isMemberFunctionPointerType())) {
                    tel.has_fn_ptr_cast = true;
                    tel.cast_kind = classifyExplicitCastKind(cast);
                    break;
                }
                walk = cast->getSubExpr();
            } else {
                break;
            }
        }

        const clang::Expr *stripped = callee ? callee->IgnoreParenCasts() : nullptr;
        if (const auto *DRE = llvm::dyn_cast_or_null<clang::DeclRefExpr>(stripped)) {
            if (const auto *VD = llvm::dyn_cast_or_null<clang::VarDecl>(DRE->getDecl())) {
                tel.symbol = VD->getNameAsString();
                const auto it = local_ptr_origins_.find(VD);
                if (it != local_ptr_origins_.end()) {
                    tel.indirect_kind = "local_var_resolved";
                    tel.resolver_symbol = it->second.resolver_symbol;
                    tel.resolved_target_hint = it->second.target_hint;
                } else {
                    tel.indirect_kind = VD->hasLocalStorage() ? "local_var" : "global_var";
                }
            } else {
                tel.symbol = DRE->getNameInfo().getAsString();
                tel.indirect_kind = "decl_ref";
            }
        } else if (const auto *ME = llvm::dyn_cast_or_null<clang::MemberExpr>(stripped)) {
            tel.symbol = ME->getMemberDecl() ? ME->getMemberDecl()->getNameAsString() : "<member>";
            if (const auto *field = llvm::dyn_cast_or_null<clang::FieldDecl>(ME->getMemberDecl())) {
                const auto it = captured_field_origins_.find(field);
                if (it != captured_field_origins_.end()) {
                    tel.indirect_kind = "lambda_capture_resolved";
                    tel.resolver_symbol = it->second.resolver_symbol;
                    tel.resolved_target_hint = it->second.target_hint;
                } else {
                    tel.indirect_kind = "member_expr";
                }
            } else {
                tel.indirect_kind = "member_expr";
            }
        } else if (const auto *inner_call = llvm::dyn_cast_or_null<clang::CallExpr>(stripped)) {
            tel.indirect_kind = "call_result";
            LocalPtrOrigin origin;
            if (extractResolverInfo(inner_call, origin)) {
                tel.resolver_symbol = origin.resolver_symbol;
                tel.resolved_target_hint = origin.target_hint;
                tel.symbol = origin.resolver_symbol;
            } else {
                tel.symbol = "<call_result>";
            }
        } else if (llvm::isa_and_nonnull<clang::IntegerLiteral>(stripped)) {
            tel.indirect_kind = "hardcoded_addr";
            tel.symbol = "<int_addr>";
        } else if (llvm::isa_and_nonnull<clang::ArraySubscriptExpr>(stripped)) {
            tel.indirect_kind = "subscript";
            tel.symbol = "<table_entry>";
        } else {
            tel.indirect_kind = "expr";
            tel.symbol = callee ? callee->getType().getAsString() : "<indirect>";
        }

        collectCallArgumentTelemetry(CE, tel);

        if (collector_) {
            CallPatternRecord pat;
            pat.caller_function = current_caller_;
            pat.symbol = tel.symbol;
            pat.mangled_symbol = tel.symbol;
            pat.library = tel.resolver_symbol.empty() ? "indirect-call" : ("dynamic:" + tel.resolver_symbol);
            pat.category = "IndirectCall";
            pat.kind = "indirect";
            pat.return_type = CE->getType().getAsString();
            bool all_const = true;
            for (const clang::Expr *arg : CE->arguments()) {
                bool arg_const = false;
                pat.arg_shapes.push_back(classifyArgShape(arg, arg_const));
                all_const = all_const && arg_const;
            }
            collectArgLiterals(CE, pat.arg_literals);
            pat.all_args_constant = all_const && !pat.arg_shapes.empty();
            pat.source_file = tel.source_file;
            pat.line = tel.line;
            pat.column = tel.column;
            if (!tel.resolver_symbol.empty()) {
                pat.resolved_from_symbol = tel.resolved_target_hint.empty()
                                               ? tel.resolver_symbol
                                               : (tel.resolver_symbol + ":" + tel.resolved_target_hint);
            }

            BehaviorFeatures features;
            features.target_os = HeaderClassifier::platformToTargetOS(platform_);
            features.call_kind = "indirect";
            features.return_type = pat.return_type;
            features.arg_shapes = pat.arg_shapes;
            features.resolved_from_symbol = !pat.resolved_from_symbol.empty();
            features.inside_loop = (loop_depth_ > 0);
            features.has_bitwise_xor_loop = current_fn_has_xor_loop_;
            features.has_crypto_or_hash_constant = current_fn_has_crypto_hash_;
            features.crypto_hash_tags = current_fn_crypto_hash_tags_;
            features.is_auto_init_entrypoint = current_is_auto_init_;
            features.entrypoint_kind = current_entrypoint_kind_;
            features.caller_function = current_caller_;
            collectBehaviorArgFeatures(CE, &tel, features);
            applyTaintExecCheck(CE, BehaviorCategory::IndirectCall, tel.symbol, features);
            classifyAndPopulateRecord(pat, features);

            collector_->add(std::move(pat));
        }

        extracted_telemetry_.push_back(std::move(tel));
    }

    void RuntimeDependencyVisitor::handleLockAcquisition(const std::string &lock_name, clang::SourceLocation loc) {
        if (!held_locks_.empty()) {
            const std::string &prev = held_locks_.back();
            if (prev != lock_name && collector_) {
                CallPatternRecord pat;
                pat.caller_function = current_caller_;
                pat.symbol = lock_name;
                pat.mangled_symbol = lock_name;
                pat.library = "concurrency";
                pat.category = "LockOrder";
                pat.kind = "lock_acquire";
                pat.behavior_category = "Concurrency";
                pat.behavior_tags.push_back("lock_acquire");
                setLockFieldsIfPresent(pat, lock_name, prev);
                pat.is_auto_init_entrypoint = current_is_auto_init_;
                pat.entrypoint_kind = current_entrypoint_kind_;
                fillPresumedLocation(loc, pat.source_file, pat.line, pat.column);
                collector_->add(std::move(pat));
            }
        }
        held_locks_.push_back(lock_name);
    }

    void RuntimeDependencyVisitor::handleLockRelease(const std::string &lock_name) {
        for (auto it = held_locks_.rbegin(); it != held_locks_.rend(); ++it) {
            if (*it == lock_name) {
                held_locks_.erase(std::next(it).base());
                break;
            }
        }
    }

    void RuntimeDependencyVisitor::emitLifetimeRecord(std::string_view kind, std::string_view lifetime_kind,
                                                      std::string_view tag, std::string_view symbol,
                                                      uint32_t risk_score, clang::SourceLocation loc,
                                                      std::string_view ret_type) {
        if (!collector_)
            return;
        CallPatternRecord pat;
        pat.caller_function = current_caller_;
        pat.symbol = std::string(symbol);
        pat.mangled_symbol = pat.symbol;
        pat.library = "lifetime";
        pat.category = "MemorySafety";
        pat.kind = std::string(kind);
        pat.return_type = std::string(ret_type);
        pat.behavior_category = "MemorySafety";
        pat.risk_score = risk_score;
        pat.behavior_tags.emplace_back(tag);
        setLifetimeFieldIfPresent(pat, lifetime_kind);
        pat.is_auto_init_entrypoint = current_is_auto_init_;
        pat.entrypoint_kind = current_entrypoint_kind_;
        fillPresumedLocation(loc, pat.source_file, pat.line, pat.column);
        collector_->add(std::move(pat));
    }

    void RuntimeDependencyVisitor::emitUseAfterFree(const clang::VarDecl *VD, clang::SourceLocation loc) {
        if (!VD)
            return;
        emitLifetimeRecord("use_after_free", "use_after_free", "use_after_free", VD->getNameAsString(), 85, loc);
    }

    bool RuntimeDependencyVisitor::VisitStringLiteral(clang::StringLiteral *SL) {
        if (!SL || SL->getLength() < 24 || (!SL->isOrdinary() && !SL->isUTF8())) {
            return true;
        }
        const clang::SourceLocation loc = SL->getBeginLoc();
        if (isSystemOrExcludedLoc(loc)) {
            return true;
        }
        const llvm::StringRef raw = SL->getString();
        const std::string_view text(raw.data(), raw.size());
        const bool looks_like_shader = containsAnySubstring(
            text, {"gl_FragColor", "gl_SubgroupSize", "gl_FragDepth", "void main(", "SV_Target", "cbuffer",
                   "local_size_x"});
        if (!looks_like_shader) {
            return true;
        }
        const bool is_fragment_shader =
            containsAnySubstring(text, {"gl_FragColor", "gl_FragDepth", "SV_Target", "out vec4", "fragColor",
                                        "gl_FragCoord", "@fragment", "[[stage(fragment)]]"});
        const std::string owner = has_current_fn_perf_ ? current_fn_perf_.name : current_caller_;
        std::string file;
        unsigned line = 0;
        unsigned col = 0;
        fillPresumedLocation(loc, file, line, col);

        // 5a. adreno/fp32-alu-pressure (gpu, adreno)
        if (is_fragment_shader &&
            rules_.isRuleActiveForTargets("adreno/fp32-alu-pressure", TargetDomain::Gpu, "adreno") &&
            text.find("highp") != std::string_view::npos) {
            const std::string lower = toLowerCopy(text);
            if (containsAnySubstring(lower, {"color", "uv", "normal", "blend", "frag"})) {
                const std::string_view eff_sev = rules_.effectiveSeverity("adreno/fp32-alu-pressure", "medium");
                if (eff_sev != "off") {
                    PerfFinding pf;
                    pf.category = PerfCategory::L1L3Locality;
                    pf.severity = perfSeverityFromString(eff_sev, PerfSeverity::Medium);
                    pf.rule_id = "adreno/fp32-alu-pressure";
                    pf.title = "Fragment shader uses highp FP32 ALU precision";
                    pf.function_or_type = owner;
                    pf.file = file;
                    pf.line = line;
                    pf.column = col;
                    pf.impact_score = 45u;
                    pf.detail = "Embedded fragment shader uses 'highp' on color/UV/normal/blend math.";
                    pf.recommendation = "Prefer mediump/fp16 for color, UV, and blending math on Adreno GPUs.";
                    perf_findings_.push_back(std::move(pf));
                }
            }
        }

        // 5b. adreno/shader-wave-occupancy-risk (gpu, adreno)
        if (rules_.isRuleActiveForTargets("adreno/shader-wave-occupancy-risk", TargetDomain::Gpu, "adreno")) {
            if (const uint64_t arr_len = findLargeShaderArrayDecl(text); arr_len >= 16ULL) {
                const std::string_view eff_sev =
                    rules_.effectiveSeverity("adreno/shader-wave-occupancy-risk", "medium");
                if (eff_sev != "off") {
                    PerfFinding pf;
                    pf.category = PerfCategory::L1L3Locality;
                    pf.severity = perfSeverityFromString(eff_sev, PerfSeverity::Medium);
                    pf.rule_id = "adreno/shader-wave-occupancy-risk";
                    pf.title = "Large local array in embedded shader risks low occupancy";
                    pf.function_or_type = owner;
                    pf.file = file;
                    pf.line = line;
                    pf.column = col;
                    pf.impact_score = 50u;
                    pf.detail = "Embedded shader declares a local array of length " + std::to_string(arr_len) +
                                " (>= 16), which may spill registers to private memory.";
                    pf.recommendation = "Use a UBO/SSBO lookup or unroll smaller fixed windows to preserve wave occupancy.";
                    perf_findings_.push_back(std::move(pf));
                }
            }
        }

        // 5c. mali/early-zs-discard-break (gpu, mali,immortalis)
        if (is_fragment_shader &&
            rules_.isRuleActiveForTargets("mali/early-zs-discard-break", TargetDomain::Gpu, "mali,immortalis") &&
            (text.find("discard;") != std::string_view::npos || text.find("gl_FragDepth") != std::string_view::npos)) {
            const std::string_view eff_sev = rules_.effectiveSeverity("mali/early-zs-discard-break", "medium");
            if (eff_sev != "off") {
                PerfFinding pf;
                pf.category = PerfCategory::BranchMispredict;
                pf.severity = perfSeverityFromString(eff_sev, PerfSeverity::Medium);
                pf.rule_id = "mali/early-zs-discard-break";
                pf.title = "Fragment shader disables early-ZS via discard/FragDepth";
                pf.function_or_type = owner;
                pf.file = file;
                pf.line = line;
                pf.column = col;
                pf.impact_score = 55u;
                pf.detail = "Embedded fragment shader contains 'discard;' or writes 'gl_FragDepth'.";
                pf.recommendation =
                    "Separate opaque and alpha-tested passes or avoid depth writes to keep early-ZS enabled on Mali.";
                perf_findings_.push_back(std::move(pf));
            }
        }

        // 5d. mali/subgroup-size-assumption (gpu, mali,immortalis)
        if (rules_.isRuleActiveForTargets("mali/subgroup-size-assumption", TargetDomain::Gpu, "mali,immortalis")) {
            std::string matched;
            if (hasHardcodedSubgroupOrLocalSize(text, matched)) {
                const std::string_view eff_sev = rules_.effectiveSeverity("mali/subgroup-size-assumption", "medium");
                if (eff_sev != "off") {
                    PerfFinding pf;
                    pf.category = PerfCategory::L1L3Locality;
                    pf.severity = perfSeverityFromString(eff_sev, PerfSeverity::Medium);
                    pf.rule_id = "mali/subgroup-size-assumption";
                    pf.title = "Embedded shader assumes hardcoded subgroup/workgroup size";
                    pf.function_or_type = owner;
                    pf.file = file;
                    pf.line = line;
                    pf.column = col;
                    pf.impact_score = 45u;
                    pf.detail = "Embedded shader contains hardcoded '" + matched + "'.";
                    pf.recommendation =
                        "Query subgroup size dynamically or use VK_EXT_subgroup_size_control on Mali/Immortalis GPUs.";
                    perf_findings_.push_back(std::move(pf));
                }
            }
        }
        return true;
    }

    void RuntimeDependencyVisitor::recordHotAllocSite(std::string_view alloc_name, clang::SourceLocation loc) {
        if (!has_current_fn_perf_ || isSystemOrExcludedLoc(loc))
            return;
        current_fn_perf_.hot_alloc_sites++;
        PerfFinding pf;
        pf.category = PerfCategory::HotPathAlloc;
        pf.severity = (loop_depth_ > 0 && current_fn_perf_.is_hot_named) ? PerfSeverity::Critical : PerfSeverity::High;
        pf.rule_id = "perf/hot-path-alloc";
        pf.title = "Hot-path heap allocation";
        pf.function_or_type = current_fn_perf_.name;
        unsigned col = 0;
        fillPresumedLocation(loc, pf.file, pf.line, col);
        pf.column = col;
        pf.impact_score = (loop_depth_ > 0) ? 85u : 70u;
        pf.detail = "Call to '" + std::string(alloc_name) + "' " +
                    (loop_depth_ > 0 ? ("inside loop (depth " + std::to_string(loop_depth_) + ")")
                                    : "inside hot-named function");
        pf.recommendation = "Pre-allocate buffers or use arena/inline storage to keep hot paths allocation-free.";
        perf_findings_.push_back(std::move(pf));
    }

#endif // CLANG_PLUGIN_AVAILABLE

} // namespace traceql
