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
    namespace ast_detail {

        class CffDispatcherDetector : public clang::RecursiveASTVisitor<CffDispatcherDetector> {
          public:
            explicit CffDispatcherDetector(const llvm::SmallPtrSet<const clang::Stmt *, 32> *unreachable = nullptr)
                : unreachable_(unreachable) {
            }

            bool TraverseStmt(clang::Stmt *S) {
                if (!S || detected_)
                    return !detected_;
                if (unreachable_ && unreachable_->count(S))
                    return true;
                return clang::RecursiveASTVisitor<CffDispatcherDetector>::TraverseStmt(S);
            }

            bool TraverseLambdaExpr(clang::LambdaExpr *) {
                return true;
            }
            bool TraverseFunctionDecl(clang::FunctionDecl *) {
                return true;
            }

            bool TraverseWhileStmt(clang::WhileStmt *S) {
                ++loop_depth_;
                const bool ok = clang::RecursiveASTVisitor<CffDispatcherDetector>::TraverseWhileStmt(S);
                --loop_depth_;
                return ok;
            }

            bool TraverseForStmt(clang::ForStmt *S) {
                ++loop_depth_;
                const bool ok = clang::RecursiveASTVisitor<CffDispatcherDetector>::TraverseForStmt(S);
                --loop_depth_;
                return ok;
            }

            bool TraverseDoStmt(clang::DoStmt *S) {
                ++loop_depth_;
                const bool ok = clang::RecursiveASTVisitor<CffDispatcherDetector>::TraverseDoStmt(S);
                --loop_depth_;
                return ok;
            }

            bool TraverseCXXForRangeStmt(clang::CXXForRangeStmt *S) {
                ++loop_depth_;
                const bool ok = clang::RecursiveASTVisitor<CffDispatcherDetector>::TraverseCXXForRangeStmt(S);
                --loop_depth_;
                return ok;
            }

            bool VisitSwitchStmt(clang::SwitchStmt *SS) {
                if (detected_ || !SS || loop_depth_ == 0)
                    return true;
                const clang::VarDecl *state_var = extractVarDeclFromExpr(SS->getCond());
                if (!state_var)
                    return true;

                llvm::SmallPtrSet<const clang::CaseStmt *, 8> mutating_cases;
                if (auto *body_cs = llvm::dyn_cast_or_null<clang::CompoundStmt>(SS->getBody())) {
                    const clang::CaseStmt *current_case = nullptr;
                    for (clang::Stmt *stmt : body_cs->body()) {
                        if (!stmt)
                            continue;
                        if (auto *CS = llvm::dyn_cast<clang::CaseStmt>(stmt)) {
                            clang::Stmt *sub = CS;
                            while (auto *inner_cs = llvm::dyn_cast_or_null<clang::CaseStmt>(sub)) {
                                current_case = inner_cs;
                                sub = inner_cs->getSubStmt();
                            }
                            if (current_case && stmtMutatesVar(sub, state_var)) {
                                mutating_cases.insert(current_case);
                            }
                        } else if (llvm::isa<clang::DefaultStmt>(stmt)) {
                            current_case = nullptr;
                        } else {
                            if (current_case && stmtMutatesVar(stmt, state_var)) {
                                mutating_cases.insert(current_case);
                            }
                            if (llvm::isa<clang::BreakStmt>(stmt) || llvm::isa<clang::ReturnStmt>(stmt)) {
                                current_case = nullptr;
                            }
                        }
                    }
                }

                if (mutating_cases.size() >= 3) {
                    detected_ = true;
                    switch_loc_ = SS->getSwitchLoc();
                }
                return true;
            }

            [[nodiscard]] bool detected() const noexcept {
                return detected_;
            }
            [[nodiscard]] clang::SourceLocation switch_loc() const noexcept {
                return switch_loc_;
            }

          private:
            const llvm::SmallPtrSet<const clang::Stmt *, 32> *unreachable_{nullptr};
            unsigned loop_depth_{0};
            bool detected_{false};
            clang::SourceLocation switch_loc_;
        };

        bool detectCffDispatcher(clang::Stmt *body, clang::SourceLocation &out_loc,
                                 const llvm::SmallPtrSet<const clang::Stmt *, 32> *unreachable) {
            if (!body)
                return false;
            CffDispatcherDetector detector(unreachable);
            detector.TraverseStmt(body);
            out_loc = detector.switch_loc();
            return detector.detected();
        }

        const clang::Expr *extractBranchCondition(const clang::Stmt *term) {
            if (!term)
                return nullptr;
            if (const auto *IS = llvm::dyn_cast<clang::IfStmt>(term)) {
                return IS->getCond();
            }
            if (const auto *WS = llvm::dyn_cast<clang::WhileStmt>(term)) {
                return WS->getCond();
            }
            if (const auto *FS = llvm::dyn_cast<clang::ForStmt>(term)) {
                return FS->getCond();
            }
            if (const auto *DS = llvm::dyn_cast<clang::DoStmt>(term)) {
                return DS->getCond();
            }
            if (const auto *CO = llvm::dyn_cast<clang::ConditionalOperator>(term)) {
                return CO->getCond();
            }
            return nullptr;
        }

        void computeUnreachableStmts(clang::FunctionDecl *FD, clang::ASTContext &ctx,
                                     llvm::SmallPtrSet<const clang::Stmt *, 32> &out_unreachable) {
            out_unreachable.clear();
            if (!FD || !FD->hasBody() || FD->isImplicit() || FD->isTemplated())
                return;

            clang::CFG::BuildOptions opts;
            opts.PruneTriviallyFalseEdges = true;
            std::unique_ptr<clang::CFG> cfg = clang::CFG::buildCFG(FD, FD->getBody(), &ctx, opts);
            if (!cfg)
                return;

            llvm::SmallPtrSet<const clang::CFGBlock *, 32> reachable_blocks;
            std::queue<const clang::CFGBlock *> worklist;
            const clang::CFGBlock *entry = &cfg->getEntry();
            reachable_blocks.insert(entry);
            worklist.push(entry);

            while (!worklist.empty()) {
                const clang::CFGBlock *block = worklist.front();
                worklist.pop();
                if (!block)
                    continue;

                const clang::Expr *cond = extractBranchCondition(block->getTerminatorStmt());
                if (cond && !cond->isValueDependent() && !cond->isTypeDependent() && block->succ_size() == 2) {
                    bool cond_val = false;
                    if (cond->EvaluateAsBooleanCondition(cond_val, ctx)) {
                        auto it = block->succ_begin();
                        const clang::CFGBlock *chosen =
                            cond_val ? it[0].getReachableBlock() : it[1].getReachableBlock();
                        if (chosen && reachable_blocks.insert(chosen).second) {
                            worklist.push(chosen);
                        }
                        continue;
                    }
                }

                for (const auto &succ : block->succs()) {
                    const clang::CFGBlock *succ_block = succ.getReachableBlock();
                    if (succ_block && reachable_blocks.insert(succ_block).second) {
                        worklist.push(succ_block);
                    }
                }
            }

            llvm::SmallPtrSet<const clang::Stmt *, 32> reachable_stmts;
            for (const clang::CFGBlock *block : reachable_blocks) {
                if (!block)
                    continue;
                if (const clang::Stmt *term = block->getTerminatorStmt()) {
                    reachable_stmts.insert(term);
                }
                for (const clang::CFGElement &elem : *block) {
                    if (const auto cs = elem.getAs<clang::CFGStmt>()) {
                        if (cs->getStmt()) {
                            reachable_stmts.insert(cs->getStmt());
                        }
                    }
                }
            }

            for (const clang::CFGBlock *block : *cfg) {
                if (!block || reachable_blocks.count(block))
                    continue;
                for (const clang::CFGElement &elem : *block) {
                    if (const auto cs = elem.getAs<clang::CFGStmt>()) {
                        if (const clang::Stmt *S = cs->getStmt()) {
                            if (!reachable_stmts.count(S)) {
                                out_unreachable.insert(S);
                            }
                        }
                    }
                }
            }
        }

        bool hasLikelyOrUnlikelyAttr(const clang::Stmt *S) {
            const auto *AS = llvm::dyn_cast_or_null<clang::AttributedStmt>(S);
            if (!AS) {
                return false;
            }
            for (const clang::Attr *A : AS->getAttrs()) {
                if (llvm::isa<clang::LikelyAttr>(A) || llvm::isa<clang::UnlikelyAttr>(A)) {
                    return true;
                }
            }
            return false;
        }

        bool isHotAllocAstFunctionName(std::string_view name) noexcept {
            return name == "malloc" || name == "calloc" || name == "realloc" || name == "push_back" ||
                   name == "emplace_back";
        }

        bool isTraceZoneIdentifier(std::string_view name) noexcept {
            return name.find("tracy") != std::string_view::npos ||
                   name.find("ZoneScoped") != std::string_view::npos ||
                   name.find("___tracy") != std::string_view::npos ||
                   name.find("TRACE_") != std::string_view::npos ||
                   name.find("__traceql_zone_enter") != std::string_view::npos;
        }

        bool isLocalNonStaticVar(const clang::VarDecl *VD) {
            return VD && VD->hasLocalStorage() && !VD->isStaticLocal() && !llvm::isa<clang::ParmVarDecl>(VD);
        }

        bool isRaiiLockGuardType(clang::QualType qt) {
            if (qt.isNull())
                return false;
            const clang::QualType canon = qt.getCanonicalType().getUnqualifiedType();
            const clang::CXXRecordDecl *RD = canon->getAsCXXRecordDecl();
            if (!RD || !RD->isInStdNamespace())
                return false;
            const llvm::StringRef name = RD->getName();
            return name == "lock_guard" || name == "unique_lock" || name == "scoped_lock" || name == "shared_lock";
        }

        std::string extractLockExprName(const clang::Expr *expr) {
            if (!expr)
                return {};
            const clang::Expr *clean = expr->IgnoreParenImpCasts();
            for (unsigned depth = 0; depth < 8 && clean; ++depth) {
                if (const auto *BTE = llvm::dyn_cast<clang::CXXBindTemporaryExpr>(clean)) {
                    clean = BTE->getSubExpr()->IgnoreParenImpCasts();
                    continue;
                }
                if (const auto *MTE = llvm::dyn_cast<clang::MaterializeTemporaryExpr>(clean)) {
                    clean = MTE->getSubExpr()->IgnoreParenImpCasts();
                    continue;
                }
                if (const auto *UO = llvm::dyn_cast<clang::UnaryOperator>(clean)) {
                    if (UO->getOpcode() == clang::UO_AddrOf || UO->getOpcode() == clang::UO_Deref) {
                        clean = UO->getSubExpr()->IgnoreParenImpCasts();
                        continue;
                    }
                }
                break;
            }
            if (!clean)
                return {};
            if (const auto *DRE = llvm::dyn_cast<clang::DeclRefExpr>(clean)) {
                if (const clang::ValueDecl *VD = DRE->getDecl()) {
                    return VD->getNameAsString();
                }
                return {};
            }
            if (const auto *ME = llvm::dyn_cast<clang::MemberExpr>(clean)) {
                const clang::ValueDecl *MD = ME->getMemberDecl();
                if (!MD)
                    return {};
                const std::string member_name = MD->getNameAsString();
                if (member_name.empty())
                    return {};
                const clang::Expr *base = ME->getBase() ? ME->getBase()->IgnoreParenImpCasts() : nullptr;
                if (llvm::isa_and_nonnull<clang::CXXThisExpr>(base)) {
                    return "this->" + member_name;
                }
                const std::string base_name = extractLockExprName(base);
                if (!base_name.empty()) {
                    return base_name + (ME->isArrow() ? "->" : ".") + member_name;
                }
                return member_name;
            }
            if (const auto *ASE = llvm::dyn_cast<clang::ArraySubscriptExpr>(clean)) {
                const std::string base_name = extractLockExprName(ASE->getBase());
                if (!base_name.empty()) {
                    return base_name + "[...]";
                }
            }
            return {};
        }

        bool isStringViewOrSpanType(clang::QualType qt) {
            if (qt.isNull())
                return false;
            const clang::QualType canon = qt.getCanonicalType().getUnqualifiedType();
            const clang::CXXRecordDecl *RD = canon->getAsCXXRecordDecl();
            if (!RD || !RD->isInStdNamespace())
                return false;
            const llvm::StringRef name = RD->getName();
            return name == "basic_string_view" || name == "span";
        }

        bool isOwningContainerType(clang::QualType qt) {
            if (qt.isNull())
                return false;
            const clang::QualType canon = qt.getCanonicalType().getUnqualifiedType();
            const clang::CXXRecordDecl *RD = canon->getAsCXXRecordDecl();
            if (!RD || !RD->isInStdNamespace())
                return false;
            const llvm::StringRef name = RD->getName();
            return name == "basic_string" || name == "vector" || name == "array";
        }

        const clang::VarDecl *findDanglingLocalVar(const clang::Expr *expr, clang::QualType ret_type) {
            if (!expr || ret_type.isNull())
                return nullptr;
            const clang::QualType ret_canon = ret_type.getCanonicalType().getUnqualifiedType();
            const bool is_ptr = ret_canon->isPointerType();
            const bool is_ref = ret_canon->isReferenceType();
            const bool is_view = isStringViewOrSpanType(ret_canon);
            if (!is_ptr && !is_ref && !is_view)
                return nullptr;

            bool saw_addr_of = false;
            bool saw_container_data_call = false;
            const clang::Expr *cur = expr;

            for (unsigned depth = 0; depth < 16 && cur; ++depth) {
                cur = cur->IgnoreParenImpCasts();
                if (const auto *EWC = llvm::dyn_cast<clang::ExprWithCleanups>(cur)) {
                    cur = EWC->getSubExpr();
                    continue;
                }
                if (const auto *MTE = llvm::dyn_cast<clang::MaterializeTemporaryExpr>(cur)) {
                    cur = MTE->getSubExpr();
                    continue;
                }
                if (const auto *BTE = llvm::dyn_cast<clang::CXXBindTemporaryExpr>(cur)) {
                    cur = BTE->getSubExpr();
                    continue;
                }
                if (const auto *CE = llvm::dyn_cast<clang::CastExpr>(cur)) {
                    cur = CE->getSubExpr();
                    continue;
                }
                if (const auto *UO = llvm::dyn_cast<clang::UnaryOperator>(cur)) {
                    if (UO->getOpcode() == clang::UO_AddrOf) {
                        saw_addr_of = true;
                        cur = UO->getSubExpr();
                        continue;
                    }
                    break;
                }
                if (const auto *CCE = llvm::dyn_cast<clang::CXXConstructExpr>(cur)) {
                    if (CCE->getNumArgs() >= 1 && (is_view || isStringViewOrSpanType(CCE->getType()))) {
                        cur = CCE->getArg(0);
                        continue;
                    }
                    break;
                }
                if (const auto *MCE = llvm::dyn_cast<clang::CXXMemberCallExpr>(cur)) {
                    const clang::FunctionDecl *MD = MCE->getDirectCallee();
                    const std::string mname = MD ? MD->getNameAsString() : std::string{};
                    if (mname == "c_str" || mname == "data" || mname == "begin" ||
                        mname.rfind("operator basic_string_view", 0) == 0) {
                        saw_container_data_call = true;
                        cur = MCE->getImplicitObjectArgument();
                        continue;
                    }
                    break;
                }
                if (llvm::isa<clang::MemberExpr>(cur) || llvm::isa<clang::CXXThisExpr>(cur)) {
                    return nullptr;
                }
                break;
            }

            if (!cur)
                return nullptr;
            if (const auto *DRE = llvm::dyn_cast<clang::DeclRefExpr>(cur)) {
                if (const auto *VD = llvm::dyn_cast_or_null<clang::VarDecl>(DRE->getDecl())) {
                    if (!isLocalNonStaticVar(VD))
                        return nullptr;
                    const clang::QualType vd_type = VD->getType().getCanonicalType().getUnqualifiedType();
                    if (saw_addr_of)
                        return VD;
                    if (is_ref) {
                        return vd_type->isReferenceType() ? nullptr : VD;
                    }
                    if (is_ptr) {
                        if (vd_type->isArrayType() || saw_container_data_call)
                            return VD;
                        return nullptr;
                    }
                    if (is_view) {
                        if (vd_type->isArrayType() || isOwningContainerType(vd_type) || saw_container_data_call) {
                            return VD;
                        }
                        return nullptr;
                    }
                }
            }
            return nullptr;
        }

        bool stmtTerminatesControlFlow(const clang::Stmt *S) {
            if (!S) {
                return false;
            }
            if (llvm::isa<clang::ReturnStmt>(S) || llvm::isa<clang::BreakStmt>(S) ||
                llvm::isa<clang::ContinueStmt>(S) || llvm::isa<clang::GotoStmt>(S)) {
                return true;
            }
            if (const auto *EWC = llvm::dyn_cast<clang::ExprWithCleanups>(S)) {
                return stmtTerminatesControlFlow(EWC->getSubExpr());
            }
            if (const auto *CE = llvm::dyn_cast<clang::CastExpr>(S)) {
                return stmtTerminatesControlFlow(CE->getSubExpr());
            }
            if (llvm::isa<clang::CXXThrowExpr>(S)) {
                return true;
            }
            if (const auto *AS = llvm::dyn_cast<clang::AttributedStmt>(S)) {
                return stmtTerminatesControlFlow(AS->getSubStmt());
            }
            if (const auto *CS = llvm::dyn_cast<clang::CompoundStmt>(S)) {
                if (CS->body_empty()) {
                    return false;
                }
                return stmtTerminatesControlFlow(CS->body_back());
            }
            if (const auto *IS = llvm::dyn_cast<clang::IfStmt>(S)) {
                return IS->getElse() != nullptr && stmtTerminatesControlFlow(IS->getThen()) &&
                       stmtTerminatesControlFlow(IS->getElse());
            }
            return false;
        }

        PerfSeverity perfSeverityFromString(std::string_view sev, PerfSeverity fallback) noexcept {
            if (sev == "critical") {
                return PerfSeverity::Critical;
            }
            if (sev == "high" || sev == "error" || sev == "fatal") {
                return PerfSeverity::High;
            }
            if (sev == "medium" || sev == "warn" || sev == "warning") {
                return PerfSeverity::Medium;
            }
            if (sev == "low" || sev == "info" || sev == "note") {
                return PerfSeverity::Low;
            }
            return fallback;
        }

        bool isStdAtomicType(clang::QualType qt) {
            const clang::QualType canon = qt.getCanonicalType().getNonReferenceType();
            if (const auto *RD = canon->getAsCXXRecordDecl()) {
                const std::string qname = RD->getQualifiedNameAsString();
                if (qname == "std::atomic" || qname.rfind("std::atomic<", 0) == 0 ||
                    qname == "std::__1::atomic" || qname.rfind("std::__1::atomic<", 0) == 0 ||
                    qname.rfind("std::__atomic_base<", 0) == 0) {
                    return true;
                }
            }
            return false;
        }

        bool typeContainsStdAtomic(clang::QualType qt, unsigned depth) {
            if (qt.isNull() || depth > 3) {
                return false;
            }
            if (isStdAtomicType(qt)) {
                return true;
            }
            const clang::QualType canon = qt.getCanonicalType().getNonReferenceType();
            const auto *RD = canon->getAsCXXRecordDecl();
            if (!RD || !RD->isThisDeclarationADefinition() || RD->isDependentType()) {
                return false;
            }
            for (const clang::FieldDecl *FD : RD->fields()) {
                if (typeContainsStdAtomic(FD->getType(), depth + 1)) {
                    return true;
                }
            }
            return false;
        }

        std::string toLowerCopy(std::string_view sv) {
            std::string out;
            out.reserve(sv.size());
            for (char ch : sv) {
                out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(ch))));
            }
            return out;
        }

        bool containsAnySubstring(std::string_view haystack, std::initializer_list<std::string_view> needles) {
            for (std::string_view n : needles) {
                if (haystack.find(n) != std::string_view::npos) {
                    return true;
                }
            }
            return false;
        }

        bool containsWordInsensitive(std::string_view lower_haystack, std::string_view lower_word) {
            size_t pos = 0;
            while ((pos = lower_haystack.find(lower_word, pos)) != std::string_view::npos) {
                const bool left_ok = (pos == 0) || isWordBoundaryChar(lower_haystack[pos - 1]);
                const size_t end = pos + lower_word.size();
                const bool right_ok = (end == lower_haystack.size()) || isWordBoundaryChar(lower_haystack[end]);
                if (left_ok && right_ok) {
                    return true;
                }
                pos = end;
            }
            return false;
        }

        uint64_t findLargeShaderArrayDecl(std::string_view text) {
            size_t pos = 0;
            while ((pos = text.find('[', pos)) != std::string_view::npos) {
                // Skip C++/GLSL attributes like [[...]]
                if (pos + 1 < text.size() && text[pos + 1] == '[') {
                    pos += 2;
                    continue;
                }
                size_t cur = pos + 1;
                while (cur < text.size() && std::isspace(static_cast<unsigned char>(text[cur]))) {
                    ++cur;
                }
                if (cur < text.size() && std::isdigit(static_cast<unsigned char>(text[cur]))) {
                    uint64_t val = 0;
                    while (cur < text.size() && std::isdigit(static_cast<unsigned char>(text[cur]))) {
                        val = val * 10ULL + static_cast<uint64_t>(text[cur] - '0');
                        if (val > 1000000ULL) {
                            break;
                        }
                        ++cur;
                    }
                    while (cur < text.size() && std::isspace(static_cast<unsigned char>(text[cur]))) {
                        ++cur;
                    }
                    if (cur < text.size() && text[cur] == ']' && val >= 16ULL) {
                        // Look ahead for ';' or '=' to prefer declarations over indexing like arr[16]
                        size_t after = cur + 1;
                        while (after < text.size() && std::isspace(static_cast<unsigned char>(text[after]))) {
                            ++after;
                        }
                        if (after < text.size() && (text[after] == ';' || text[after] == '=' || text[after] == '[')) {
                            return val;
                        }
                    }
                }
                ++pos;
            }
            return 0;
        }

        bool hasHardcodedSubgroupOrLocalSize(std::string_view text, std::string &matched_out) {
            auto check_token_value = [&](std::string_view token, std::string_view op) -> bool {
                size_t pos = 0;
                while ((pos = text.find(token, pos)) != std::string_view::npos) {
                    size_t cur = pos + token.size();
                    while (cur < text.size() && std::isspace(static_cast<unsigned char>(text[cur]))) {
                        ++cur;
                    }
                    if (cur + op.size() <= text.size() && text.substr(cur, op.size()) == op) {
                        cur += op.size();
                        while (cur < text.size() && std::isspace(static_cast<unsigned char>(text[cur]))) {
                            ++cur;
                        }
                        if (cur + 2 <= text.size()) {
                            const std::string_view num = text.substr(cur, 2);
                            const size_t after = cur + 2;
                            const bool boundary = (after == text.size()) || isWordBoundaryChar(text[after]);
                            if (boundary && (num == "32" || num == "64")) {
                                matched_out = std::string(token) + " " + std::string(op) + " " + std::string(num);
                                return true;
                            }
                        }
                    }
                    pos += token.size();
                }
                return false;
            };
            return check_token_value("gl_SubgroupSize", "==") || check_token_value("local_size_x", "=");
        }

        bool isTrivialStdWrapper(clang::QualType qt, const clang::ASTContext &ctx) {
            const clang::QualType canon = qt.getCanonicalType().getNonReferenceType();
            const auto *RD = canon->getAsCXXRecordDecl();
            if (!RD) {
                return false;
            }
            const std::string qname = RD->getQualifiedNameAsString();
            auto starts_with = [&](std::string_view prefix) {
                return qname.size() >= prefix.size() &&
                       std::string_view(qname).substr(0, prefix.size()) == prefix;
            };
            if (starts_with("std::basic_string_view") || starts_with("std::__1::basic_string_view") ||
                starts_with("std::span") || starts_with("std::__1::span")) {
                return true;
            }
            if ((starts_with("std::optional") || starts_with("std::__1::optional")) &&
                canon.isTriviallyCopyableType(ctx)) {
                return true;
            }
            return false;
        }

        class MovedParamDetector : public clang::RecursiveASTVisitor<MovedParamDetector> {
          public:
            explicit MovedParamDetector(const clang::ParmVarDecl *param) : param_(param) {}

            bool found() const noexcept { return found_; }

            bool VisitCallExpr(clang::CallExpr *CE) {
                if (found_ || !CE || CE->getNumArgs() != 1) {
                    return !found_;
                }
                const clang::FunctionDecl *FD = CE->getDirectCallee();
                if (!FD) {
                    return true;
                }
                const std::string qname = FD->getQualifiedNameAsString();
                if (qname == "std::move" || qname == "std::__1::move" || qname == "std::forward" ||
                    qname == "std::__1::forward") {
                    if (const auto *DRE = llvm::dyn_cast<clang::DeclRefExpr>(CE->getArg(0)->IgnoreParenImpCasts())) {
                        if (DRE->getDecl() == param_) {
                            found_ = true;
                            return false;
                        }
                    }
                }
                return true;
            }

          private:
            const clang::ParmVarDecl *param_{nullptr};
            bool found_{false};
        };

        bool isParamMovedInBody(const clang::ParmVarDecl *PVD, clang::Stmt *body) {
            if (!PVD || !body) {
                return false;
            }
            MovedParamDetector detector(PVD);
            detector.TraverseStmt(body);
            return detector.found();
        }


    } // namespace ast_detail

#endif // CLANG_PLUGIN_AVAILABLE

} // namespace traceql
