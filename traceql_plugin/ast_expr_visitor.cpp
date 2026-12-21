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

    bool RuntimeDependencyVisitor::VisitCastExpr(clang::CastExpr *CE) {
        if (!CE || llvm::isa<clang::ImplicitCastExpr>(CE))
            return true;
        const clang::SourceLocation loc = CE->getBeginLoc();
        if (loc.isInvalid() || sm_.isInSystemHeader(loc))
            return true;

        const clang::QualType target_type = CE->getType();
        if (target_type->isFunctionPointerType() || target_type->isMemberFunctionPointerType()) {
            const clang::Expr *sub = CE->getSubExpr();
            if (sub && sub->IgnoreParenImpCasts()->getType()->isNullPtrType()) {
                return true;
            }
            FunctionPointerCastRecord rec;
            rec.caller_function = current_caller_;
            rec.cast_kind = classifyExplicitCastKind(CE);
            if (sub) {
                rec.source_type = sub->getType().getAsString();
            }
            rec.target_type = target_type.getAsString();
            rec.from_integer = (CE->getCastKind() == clang::CK_IntegralToPointer);
            fillPresumedLocation(loc, rec.source_file, rec.line, rec.column);
            if (collector_) {
                CallPatternRecord pat;
                pat.caller_function = rec.caller_function;
                pat.symbol = rec.cast_kind;
                pat.mangled_symbol = rec.target_type;
                pat.library = "cast";
                pat.category = "FunctionPointerCast";
                pat.kind = "fn_ptr_cast";
                pat.return_type = rec.target_type;
                if (!rec.source_type.empty()) {
                    pat.param_types.push_back(rec.source_type);
                }
                pat.source_file = rec.source_file;
                pat.line = rec.line;
                pat.column = rec.column;

                BehaviorFeatures features;
                features.target_os = HeaderClassifier::platformToTargetOS(platform_);
                features.call_kind = "fn_ptr_cast";
                features.return_type = pat.return_type;
                features.param_types = pat.param_types;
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
            fp_casts_.push_back(std::move(rec));
        }
        return true;
    }

    bool RuntimeDependencyVisitor::VisitGCCAsmStmt(clang::GCCAsmStmt *GAS) {
        if (!GAS)
            return true;
        const clang::SourceLocation loc = GAS->getAsmLoc();
        if (loc.isInvalid() || sm_.isInSystemHeader(loc))
            return true;

        std::string asm_str = GAS->generateAsmString(ci_.getASTContext());
        if (asm_str.empty() && GAS->getAsmStringExpr()) {
            if (const auto *SL = llvm::dyn_cast<clang::StringLiteral>(GAS->getAsmStringExpr()->IgnoreParenImpCasts())) {
                asm_str = SL->getString().str();
            }
        }

        std::string lower_asm = asm_str;
        std::transform(lower_asm.begin(), lower_asm.end(), lower_asm.begin(),
                       [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });

        InlineAsmRecord rec;
        rec.caller_function = current_caller_;
        rec.asm_template = std::move(asm_str);
        rec.is_volatile = GAS->isVolatile();
        fillPresumedLocation(loc, rec.source_file, rec.line, rec.column);

        static constexpr std::array<std::string_view, 5> kMnemonicPatterns = {"syscall", "svc", "sysenter", "rdtsc",
                                                                              "cpuid"};
        for (const std::string_view pat : kMnemonicPatterns) {
            if (containsAsmMnemonic(lower_asm, pat)) {
                rec.matched_instructions.emplace_back(pat);
            }
        }
        if (containsInt80(lower_asm)) {
            rec.matched_instructions.emplace_back("int 0x80");
        }
        if (lower_asm.find("fs:") != std::string::npos) {
            rec.matched_instructions.emplace_back("fs:");
        }
        if (lower_asm.find("gs:") != std::string::npos) {
            rec.matched_instructions.emplace_back("gs:");
        }

        if (collector_) {
            CallPatternRecord pat;
            pat.caller_function = rec.caller_function;
            pat.symbol = rec.matched_instructions.empty() ? "inline_asm" : rec.matched_instructions.front();
            pat.mangled_symbol = pat.symbol;
            pat.library = "inline-asm";
            pat.category = "InlineAsm";
            pat.kind = "inline_asm";
            pat.return_type = "void";
            pat.source_file = rec.source_file;
            pat.line = rec.line;
            pat.column = rec.column;

            BehaviorFeatures features;
            features.target_os = HeaderClassifier::platformToTargetOS(platform_);
            features.call_kind = "inline_asm";
            features.asm_text = rec.asm_template;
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

        inline_asm_records_.push_back(std::move(rec));
        return true;
    }

    bool RuntimeDependencyVisitor::VisitCXXNewExpr(clang::CXXNewExpr *NE) {
        if (!NE)
            return true;
        const clang::SourceLocation loc = NE->getBeginLoc();
        if (isSystemOrExcludedLoc(loc))
            return true;

        if (const clang::FunctionDecl *op_new = NE->getOperatorNew()) {
            if (!op_new->isReservedGlobalPlacementOperator()) {
                if (has_current_fn_perf_ && (loop_depth_ > 0 || current_fn_perf_.is_hot_named)) {
                    recordHotAllocSite("operator new", loc);
                }
                inspectFunction(op_new, loc, "operator new");
            }
        }
        return true;
    }

    bool RuntimeDependencyVisitor::VisitCXXDeleteExpr(clang::CXXDeleteExpr *DE) {
        if (!DE)
            return true;
        const clang::SourceLocation loc = DE->getBeginLoc();
        if (loc.isInvalid() || sm_.isInSystemHeader(loc))
            return true;

        if (const clang::FunctionDecl *op_del = DE->getOperatorDelete()) {
            inspectFunction(op_del, loc, "operator delete");
        }
        return true;
    }

    bool RuntimeDependencyVisitor::VisitCXXThrowExpr(clang::CXXThrowExpr *TE) {
        if (!TE)
            return true;
        const clang::SourceLocation loc = TE->getBeginLoc();
        if (loc.isInvalid() || sm_.isInSystemHeader(loc))
            return true;

        reportExternal("__cxa_throw", "C++ throw", "C++ABI", "libstdc++/libc++/vcruntime", "compiler/eh_abi", false,
                       loc);
        return true;
    }

    bool RuntimeDependencyVisitor::VisitCXXTypeidExpr(clang::CXXTypeidExpr *TE) {
        if (!TE)
            return true;
        const clang::SourceLocation loc = TE->getBeginLoc();
        if (loc.isInvalid() || sm_.isInSystemHeader(loc))
            return true;

        reportExternal("typeid", "C++ RTTI", "C++ABI", "libstdc++/libc++/vcruntime", "compiler/rtti", false, loc);
        return true;
    }

    bool RuntimeDependencyVisitor::VisitCXXConstructExpr(clang::CXXConstructExpr *CE) {
        if (!CE)
            return true;
        const clang::SourceLocation loc = CE->getBeginLoc();
        if (loc.isInvalid() || sm_.isInSystemHeader(loc))
            return true;

        if (const clang::CXXConstructorDecl *CD = CE->getConstructor()) {
            if (has_current_fn_perf_ && isTraceZoneIdentifier(CD->getQualifiedNameAsString())) {
                current_fn_perf_.has_trace_zone = true;
            }
            if (!CD->isTrivial()) {
                inspectFunction(CD, loc, "constructor", nullptr, CE);
            }
        }
        return true;
    }

    bool RuntimeDependencyVisitor::findSystemHeaderDecl(const clang::FunctionDecl *FD, std::string &out_header) const {
        auto checkLoc = [&](clang::SourceLocation loc) -> bool {
            if (loc.isValid() && sm_.isInSystemHeader(loc)) {
                out_header = sm_.getFilename(loc).str();
                return true;
            }
            return false;
        };

        if (checkLoc(FD->getLocation()))
            return true;
        for (const clang::FunctionDecl *redecl : FD->redecls()) {
            if (checkLoc(redecl->getLocation()))
                return true;
        }
        if (const clang::FunctionDecl *pattern = FD->getTemplateInstantiationPattern()) {
            if (checkLoc(pattern->getLocation()))
                return true;
        }
        return false;
    }

    void RuntimeDependencyVisitor::reportExternal(std::string_view name, const char *usage_type,
                                                  std::string_view category, std::string_view library,
                                                  std::string_view header, bool replaceable,
                                                  clang::SourceLocation loc) {
        (void)header;
        (void)replaceable;
        unsigned target_diag = diag_id_;
        std::string_view rule_flag = "deps/external";
        if (category == "C++ABI") {
            rule_flag = "deps/cpp-abi";
        } else if (library.rfind("header-inline", 0) == 0) {
            rule_flag = "deps/header-inline";
        }
        if (diag_policy_.diag_warn_id != 0 || diag_policy_.diag_error_id != 0 || diag_policy_.diag_note_id != 0) {
            const AstDiagLevel level = diag_policy_.levelForExternal(category, library);
            target_diag = diag_policy_.diagIdForLevel(level);
            if (target_diag == 0) {
                return;
            }
        }
        diags_.Report(loc, target_diag) << std::string(name) << usage_type << getPlatformName(platform_)
                                        << std::string(library) << std::string(rule_flag);
    }

    std::string RuntimeDependencyVisitor::mangleDeclName(const clang::FunctionDecl *FD) const {
        if (!mangle_ctx_ || !FD || !mangle_ctx_->shouldMangleDeclName(FD)) {
            return {};
        }
        std::string mangled;
        llvm::raw_string_ostream os(mangled);
        if (const auto *CD = llvm::dyn_cast<clang::CXXConstructorDecl>(FD)) {
            mangle_ctx_->mangleName(clang::GlobalDecl(CD, clang::Ctor_Complete), os);
        } else if (const auto *DD = llvm::dyn_cast<clang::CXXDestructorDecl>(FD)) {
            mangle_ctx_->mangleName(clang::GlobalDecl(DD, clang::Dtor_Complete), os);
        } else {
            mangle_ctx_->mangleName(clang::GlobalDecl(FD), os);
        }
        os.flush();
        return mangled;
    }

    std::string RuntimeDependencyVisitor::classifyArgShape(const clang::Expr *arg, bool &is_const_out) const {
        if (!arg) {
            is_const_out = false;
            return "unknown";
        }
        const clang::Expr *clean = arg->IgnoreParenImpCasts();
        const std::string type_str = clean->getType().getAsString();

        if (llvm::isa<clang::StringLiteral>(clean) || llvm::isa<clang::IntegerLiteral>(clean) ||
            llvm::isa<clang::FloatingLiteral>(clean) || llvm::isa<clang::CharacterLiteral>(clean) ||
            llvm::isa<clang::CXXBoolLiteralExpr>(clean)) {
            is_const_out = true;
            return "lit:" + type_str;
        }
        if (llvm::isa<clang::CXXNullPtrLiteralExpr>(clean)) {
            is_const_out = true;
            return "null:" + type_str;
        }
        if (!clean->isValueDependent() && !clean->isTypeDependent() && !clean->getType().isNull() &&
            !clean->getType()->isIncompleteType() && clean->isEvaluatable(ci_.getASTContext())) {
            is_const_out = true;
            return "const:" + type_str;
        }
        if (llvm::isa<clang::DeclRefExpr>(clean)) {
            is_const_out = false;
            return "var:" + type_str;
        }
        is_const_out = false;
        return "expr:" + type_str;
    }

    bool RuntimeDependencyVisitor::extractAssembledStringLiteral(const clang::Expr *expr, std::string &out,
                                                                 unsigned depth) const {
        if (!expr || depth > 16)
            return false;
        constexpr size_t kMaxAssembledLen = 1024;

        const clang::Expr *clean = expr;
        while (clean) {
            const clang::Expr *next = clean->IgnoreParenCasts();
            if (const auto *EWC = llvm::dyn_cast<clang::ExprWithCleanups>(next)) {
                next = EWC->getSubExpr();
            } else if (const auto *MTE = llvm::dyn_cast<clang::MaterializeTemporaryExpr>(next)) {
                next = MTE->getSubExpr();
            } else if (const auto *BTE = llvm::dyn_cast<clang::CXXBindTemporaryExpr>(next)) {
                next = BTE->getSubExpr();
            } else if (const auto *CE_expr = llvm::dyn_cast<clang::ConstantExpr>(next)) {
                next = CE_expr->getSubExpr();
            } else if (next == clean) {
                break;
            }
            clean = next;
        }
        if (!clean)
            return false;

        if (const auto *SL = llvm::dyn_cast<clang::StringLiteral>(clean)) {
            if (SL->isOrdinary() || SL->isUTF8()) {
                const llvm::StringRef sr = SL->getString();
                out.assign(sr.data(), std::min(sr.size(), kMaxAssembledLen));
                return true;
            }
            return false;
        }

        if (const auto *MCE = llvm::dyn_cast<clang::CXXMemberCallExpr>(clean)) {
            if (const clang::CXXMethodDecl *MD = MCE->getMethodDecl()) {
                const std::string mname = MD->getNameAsString();
                if ((mname == "c_str" || mname == "data") && MCE->getNumArgs() == 0) {
                    return extractAssembledStringLiteral(MCE->getImplicitObjectArgument(), out, depth + 1);
                }
            }
        }

        if (const auto *CCE = llvm::dyn_cast<clang::CXXConstructExpr>(clean)) {
            if (CCE->getNumArgs() >= 1) {
                bool rest_default = true;
                for (unsigned i = 1; i < CCE->getNumArgs(); ++i) {
                    if (!llvm::isa<clang::CXXDefaultArgExpr>(CCE->getArg(i))) {
                        rest_default = false;
                        break;
                    }
                }
                if (rest_default) {
                    return extractAssembledStringLiteral(CCE->getArg(0), out, depth + 1);
                }
            }
            return false;
        }

        if (const auto *OCE = llvm::dyn_cast<clang::CXXOperatorCallExpr>(clean)) {
            if (OCE->getOperator() == clang::OO_Plus && OCE->getNumArgs() == 2) {
                std::string lhs;
                std::string rhs;
                if (extractAssembledStringLiteral(OCE->getArg(0), lhs, depth + 1) &&
                    extractAssembledStringLiteral(OCE->getArg(1), rhs, depth + 1)) {
                    out = std::move(lhs);
                    if (out.size() < kMaxAssembledLen) {
                        const size_t avail = kMaxAssembledLen - out.size();
                        out.append(rhs, 0, std::min(rhs.size(), avail));
                    }
                    return true;
                }
            }
            return false;
        }

        if (const auto *BO = llvm::dyn_cast<clang::BinaryOperator>(clean)) {
            if (BO->getOpcode() == clang::BO_Add) {
                std::string lhs;
                std::string rhs;
                if (extractAssembledStringLiteral(BO->getLHS(), lhs, depth + 1) &&
                    extractAssembledStringLiteral(BO->getRHS(), rhs, depth + 1)) {
                    out = std::move(lhs);
                    if (out.size() < kMaxAssembledLen) {
                        const size_t avail = kMaxAssembledLen - out.size();
                        out.append(rhs, 0, std::min(rhs.size(), avail));
                    }
                    return true;
                }
            }
            return false;
        }

        if (const clang::VarDecl *vd = extractVarDeclFromExpr(clean)) {
            const auto it = current_fn_decoded_var_strings_.find(vd);
            if (it != current_fn_decoded_var_strings_.end()) {
                out = it->second;
                return true;
            }
        }

        return false;
    }

    void RuntimeDependencyVisitor::trackStringAssemblyCall(const clang::CallExpr *CE) {
        if (!CE)
            return;
        constexpr size_t kMaxAssembledLen = 1024;

        if (const auto *OCE = llvm::dyn_cast<clang::CXXOperatorCallExpr>(CE)) {
            const auto op = OCE->getOperator();
            if ((op == clang::OO_PlusEqual || op == clang::OO_Equal) && OCE->getNumArgs() == 2) {
                const clang::VarDecl *vd = extractVarDeclFromExpr(OCE->getArg(0));
                if (vd && vd->hasLocalStorage()) {
                    std::string rhs;
                    if (extractAssembledStringLiteral(OCE->getArg(1), rhs)) {
                        if (op == clang::OO_Equal) {
                            current_fn_decoded_var_strings_[vd] = std::move(rhs);
                        } else {
                            std::string &cur = current_fn_decoded_var_strings_[vd];
                            if (cur.size() < kMaxAssembledLen) {
                                const size_t avail = kMaxAssembledLen - cur.size();
                                cur.append(rhs, 0, std::min(rhs.size(), avail));
                            }
                        }
                    }
                }
            }
            return;
        }

        if (const auto *MCE = llvm::dyn_cast<clang::CXXMemberCallExpr>(CE)) {
            if (const clang::CXXMethodDecl *MD = MCE->getMethodDecl()) {
                const std::string mname = MD->getNameAsString();
                if ((mname == "append" || mname == "assign") && MCE->getNumArgs() >= 1) {
                    bool rest_default = true;
                    for (unsigned i = 1; i < MCE->getNumArgs(); ++i) {
                        if (!llvm::isa<clang::CXXDefaultArgExpr>(MCE->getArg(i))) {
                            rest_default = false;
                            break;
                        }
                    }
                    if (rest_default) {
                        const clang::VarDecl *vd = extractVarDeclFromExpr(MCE->getImplicitObjectArgument());
                        if (vd && vd->hasLocalStorage()) {
                            std::string rhs;
                            if (extractAssembledStringLiteral(MCE->getArg(0), rhs)) {
                                if (mname == "assign") {
                                    current_fn_decoded_var_strings_[vd] = std::move(rhs);
                                } else {
                                    std::string &cur = current_fn_decoded_var_strings_[vd];
                                    if (cur.size() < kMaxAssembledLen) {
                                        const size_t avail = kMaxAssembledLen - cur.size();
                                        cur.append(rhs, 0, std::min(rhs.size(), avail));
                                    }
                                }
                            }
                        }
                    }
                }
            }
            return;
        }

        const clang::FunctionDecl *FD = CE->getDirectCallee();
        if (!FD)
            return;
        const std::string callee_name = FD->getNameAsString();
        unsigned fmt_idx = 0;
        unsigned first_arg_idx = 0;
        if (callee_name == "snprintf") {
            if (CE->getNumArgs() < 3)
                return;
            fmt_idx = 2;
            first_arg_idx = 3;
        } else if (callee_name == "sprintf") {
            if (CE->getNumArgs() < 2)
                return;
            fmt_idx = 1;
            first_arg_idx = 2;
        } else if (callee_name == "__builtin___snprintf_chk") {
            if (CE->getNumArgs() < 5)
                return;
            fmt_idx = 4;
            first_arg_idx = 5;
        } else if (callee_name == "__builtin___sprintf_chk") {
            if (CE->getNumArgs() < 4)
                return;
            fmt_idx = 3;
            first_arg_idx = 4;
        } else {
            return;
        }

        const clang::VarDecl *dst_vd = extractVarDeclFromExpr(CE->getArg(0));
        if (!dst_vd || !dst_vd->hasLocalStorage())
            return;

        std::string fmt;
        if (!extractAssembledStringLiteral(CE->getArg(fmt_idx), fmt))
            return;

        std::string assembled;
        unsigned arg_idx = first_arg_idx;
        for (size_t i = 0; i < fmt.size(); ++i) {
            if (fmt[i] != '%') {
                if (assembled.size() < kMaxAssembledLen) {
                    assembled.push_back(fmt[i]);
                }
                continue;
            }
            if (i + 1 >= fmt.size())
                return;
            if (fmt[i + 1] == '%') {
                if (assembled.size() < kMaxAssembledLen) {
                    assembled.push_back('%');
                }
                ++i;
                continue;
            }
            if (fmt[i + 1] == 's') {
                if (arg_idx >= CE->getNumArgs())
                    return;
                std::string arg_str;
                if (!extractAssembledStringLiteral(CE->getArg(arg_idx), arg_str))
                    return;
                ++arg_idx;
                if (assembled.size() < kMaxAssembledLen) {
                    const size_t avail = kMaxAssembledLen - assembled.size();
                    assembled.append(arg_str, 0, std::min(arg_str.size(), avail));
                }
                ++i;
                continue;
            }
            return;
        }
        current_fn_decoded_var_strings_[dst_vd] = std::move(assembled);
    }

    void RuntimeDependencyVisitor::collectArgLiterals(const clang::CallExpr *CE, std::vector<std::string> &out) const {
        if (!CE)
            return;
        constexpr size_t kMaxLiteralLen = 512;
        constexpr size_t kMaxLiteralsPerCall = 16;

        auto addUnique = [&](std::string_view text) {
            if (text.empty() || out.size() >= kMaxLiteralsPerCall)
                return;
            std::string clipped(text.substr(0, std::min(text.size(), kMaxLiteralLen)));
            if (std::find(out.begin(), out.end(), clipped) == out.end()) {
                out.push_back(std::move(clipped));
            }
        };

        for (const clang::Expr *arg : CE->arguments()) {
            if (!arg)
                continue;
            std::string assembled;
            if (extractAssembledStringLiteral(arg, assembled)) {
                addUnique(assembled);
            }
        }
    }

    void RuntimeDependencyVisitor::emitVirtualOverrideCalls(const clang::CXXMemberCallExpr *MCE,
                                                            clang::SourceLocation call_loc) {
        if (!MCE || !collector_)
            return;
        const clang::CXXMethodDecl *MD = MCE->getMethodDecl();
        if (!MD || !MD->isVirtual())
            return;

        const clang::CXXMethodDecl *canon_base = MD->getCanonicalDecl();
        const auto it = virtual_overrides_.find(canon_base);
        if (it == virtual_overrides_.end())
            return;

        for (const clang::CXXMethodDecl *override_md : it->second) {
            if (!override_md)
                continue;
            if (override_md == canon_base && MD->hasBody())
                continue;

            CallPatternRecord rec;
            rec.caller_function = current_caller_;
            rec.symbol = override_md->getQualifiedNameAsString();
            const std::string mangled = mangleDeclName(override_md);
            rec.mangled_symbol = mangled.empty() ? rec.symbol : mangled;
            rec.library = "intra-tu";
            rec.category = "IntraTU";
            rec.kind = "virtual_override_call";
            rec.return_type = override_md->getReturnType().getAsString();
            rec.is_variadic = override_md->isVariadic();
            for (const clang::ParmVarDecl *param : override_md->parameters()) {
                rec.param_types.push_back(param->getType().getAsString());
            }
            collectArgLiterals(MCE, rec.arg_literals);
            rec.behavior_category = "Benign";
            rec.risk_score = 0;
            rec.is_intra_tu_call = true;
            rec.is_auto_init_entrypoint = current_is_auto_init_;
            rec.entrypoint_kind = current_entrypoint_kind_;
            fillPresumedLocation(call_loc, rec.source_file, rec.line, rec.column);
            collector_->add(std::move(rec));
        }
    }

    void RuntimeDependencyVisitor::collectBehaviorArgFeatures(const clang::CallExpr *CE,
                                                              const ExtractedCallTelemetry *arg_telemetry,
                                                              BehaviorFeatures &features) const {
        if (arg_telemetry) {
            features.max_arg_entropy = arg_telemetry->max_arg_entropy;
            for (const auto &ae : arg_telemetry->arg_entropies) {
                features.arg_entropies.push_back(ae.shannon_entropy);
                if (ae.is_high_entropy) {
                    features.has_high_entropy_literal = true;
                }
            }
            for (const auto &bm : arg_telemetry->arg_bitmasks) {
                features.numeric_constants.push_back(bm.value);
            }
        }
        if (CE) {
            for (const clang::Expr *arg : CE->arguments()) {
                if (!arg)
                    continue;
                if (const auto *SL = llvm::dyn_cast<clang::StringLiteral>(arg->IgnoreParenImpCasts())) {
                    if (SL->isOrdinary() || SL->isUTF8()) {
                        features.string_literals.push_back(SL->getString().str());
                    }
                }
            }
        }
        if (current_fn_has_stack_string_) {
            features.has_stack_string = true;
            features.reconstructed_stack_strings = current_fn_stack_strings_;
            for (const auto &s : current_fn_stack_strings_) {
                if (std::find(features.string_literals.begin(), features.string_literals.end(), s) ==
                    features.string_literals.end()) {
                    features.string_literals.push_back(s);
                }
            }
        }
        if (current_fn_has_cff_) {
            features.has_cff_dispatcher = true;
        }
    }

    void RuntimeDependencyVisitor::classifyAndPopulateRecord(CallPatternRecord &rec,
                                                             const BehaviorFeatures &features) const {
        BehaviorAssessment assessment = BehaviorClassifier::classify(features);
        rec.behavior_category = getBehaviorCategoryName(assessment.primary_category);
        rec.behavior_tags = std::move(assessment.tags);
        rec.risk_score = assessment.risk_score;
        rec.arg_entropy = features.max_arg_entropy;
        rec.has_high_entropy_literal = features.has_high_entropy_literal;
        rec.is_indirect_call =
            (features.call_kind == "indirect" || features.call_kind == "fn_ptr_cast" || features.resolved_from_symbol);
        rec.is_inline_asm = (features.call_kind == "inline_asm");
        rec.behavior_rationale = std::move(assessment.rationale);
        rec.is_auto_init_entrypoint = features.is_auto_init_entrypoint;
        rec.entrypoint_kind = features.entrypoint_kind;
    }

#endif // CLANG_PLUGIN_AVAILABLE

} // namespace traceql
