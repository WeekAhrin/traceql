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

        bool isWordBoundaryChar(char ch) {
            return !std::isalnum(static_cast<unsigned char>(ch)) && ch != '_';
        }

        bool containsAsmMnemonic(std::string_view lower_asm, std::string_view mnemonic) {
            size_t pos = 0;
            while ((pos = lower_asm.find(mnemonic, pos)) != std::string_view::npos) {
                const bool left_ok = (pos == 0) || isWordBoundaryChar(lower_asm[pos - 1]);
                const size_t end = pos + mnemonic.size();
                const bool right_ok = (end == lower_asm.size()) || isWordBoundaryChar(lower_asm[end]);
                if (left_ok && right_ok) {
                    return true;
                }
                pos = end;
            }
            return false;
        }

        bool containsInt80(std::string_view lower_asm) {
            size_t pos = 0;
            while ((pos = lower_asm.find("int", pos)) != std::string_view::npos) {
                const bool left_ok = (pos == 0) || isWordBoundaryChar(lower_asm[pos - 1]);
                size_t cur = pos + 3;
                if (left_ok && cur < lower_asm.size() && std::isspace(static_cast<unsigned char>(lower_asm[cur]))) {
                    while (cur < lower_asm.size() && std::isspace(static_cast<unsigned char>(lower_asm[cur]))) {
                        ++cur;
                    }
                    if (cur < lower_asm.size() && lower_asm[cur] == '$') {
                        ++cur;
                    }
                    if (lower_asm.substr(cur, 4) == "0x80") {
                        const size_t end = cur + 4;
                        if (end == lower_asm.size() || isWordBoundaryChar(lower_asm[end])) {
                            return true;
                        }
                    }
                }
                pos += 3;
            }
            return false;
        }

        const char *classifyExplicitCastKind(const clang::CastExpr *CE) {
            if (llvm::isa<clang::CXXReinterpretCastExpr>(CE)) {
                return "reinterpret_cast";
            }
            if (llvm::isa<clang::CStyleCastExpr>(CE)) {
                return "c_style_cast";
            }
            if (llvm::isa<clang::CXXFunctionalCastExpr>(CE)) {
                return "functional_cast";
            }
            if (llvm::isa<clang::CXXStaticCastExpr>(CE)) {
                return "static_cast";
            }
            return "cast";
        }

        void collectOrComponents(const clang::Expr *expr, const clang::ASTContext &ctx, std::vector<uint64_t> &out,
                                 bool &is_or) {
            if (!expr)
                return;
            const clang::Expr *clean = expr->IgnoreParenImpCasts();
            if (const auto *BO = llvm::dyn_cast<clang::BinaryOperator>(clean)) {
                if (BO->getOpcode() == clang::BO_Or) {
                    is_or = true;
                    collectOrComponents(BO->getLHS(), ctx, out, is_or);
                    collectOrComponents(BO->getRHS(), ctx, out, is_or);
                    return;
                }
            }
            if (!clean->isValueDependent() && !clean->isTypeDependent() && clean->getType()->isIntegerType()) {
                clang::Expr::EvalResult eval_res;
                if (clean->EvaluateAsInt(eval_res, ctx)) {
                    out.push_back(eval_res.Val.getInt().getZExtValue());
                }
            }
        }

        bool isInspectableBitmaskExpr(const clang::Expr *clean) {
            if (!clean || clean->isValueDependent() || clean->isTypeDependent()) {
                return false;
            }
            if (!clean->getType()->isIntegerType() || clean->getType()->isBooleanType()) {
                return false;
            }
            if (llvm::isa<clang::IntegerLiteral>(clean)) {
                return true;
            }
            if (const auto *DRE = llvm::dyn_cast<clang::DeclRefExpr>(clean)) {
                return llvm::isa<clang::EnumConstantDecl>(DRE->getDecl());
            }
            if (const auto *BO = llvm::dyn_cast<clang::BinaryOperator>(clean)) {
                return BO->getOpcode() == clang::BO_Or || BO->getOpcode() == clang::BO_Shl;
            }
            if (const auto *UO = llvm::dyn_cast<clang::UnaryOperator>(clean)) {
                return UO->getOpcode() == clang::UO_Not;
            }
            return false;
        }

        bool isBufferOrPointerAccess(const clang::Expr *expr) {
            if (!expr)
                return false;
            const clang::Expr *clean = expr->IgnoreParenImpCasts();
            if (llvm::isa<clang::ArraySubscriptExpr>(clean)) {
                return true;
            }
            if (const auto *UO = llvm::dyn_cast<clang::UnaryOperator>(clean)) {
                if (UO->getOpcode() == clang::UO_Deref) {
                    return true;
                }
            }
            if (const auto *OCE = llvm::dyn_cast<clang::CXXOperatorCallExpr>(clean)) {
                const auto op = OCE->getOperator();
                if (op == clang::OO_Subscript || op == clang::OO_Star) {
                    return true;
                }
            }
            if (const auto *DRE = llvm::dyn_cast<clang::DeclRefExpr>(clean)) {
                const clang::QualType ty = DRE->getType();
                return ty->isPointerType() || ty->isArrayType();
            }
            return false;
        }

        class XorLoopDetector : public clang::RecursiveASTVisitor<XorLoopDetector> {
          public:
            explicit XorLoopDetector(const llvm::SmallPtrSet<const clang::Stmt *, 32> *unreachable = nullptr)
                : unreachable_(unreachable) {
            }

            bool found() const noexcept {
                return found_;
            }

            bool TraverseStmt(clang::Stmt *S) {
                if (!S || found_)
                    return !found_;
                if (unreachable_ && unreachable_->count(S))
                    return true;
                return clang::RecursiveASTVisitor<XorLoopDetector>::TraverseStmt(S);
            }

            bool TraverseLambdaExpr(clang::LambdaExpr *) {
                // Nested lambdas have their own FunctionDecl traversal.
                return true;
            }

            bool TraverseForStmt(clang::ForStmt *S) {
                if (!S || found_)
                    return !found_;
                ++loop_depth_;
                const bool ok = clang::RecursiveASTVisitor<XorLoopDetector>::TraverseForStmt(S);
                --loop_depth_;
                return ok && !found_;
            }

            bool TraverseWhileStmt(clang::WhileStmt *S) {
                if (!S || found_)
                    return !found_;
                ++loop_depth_;
                const bool ok = clang::RecursiveASTVisitor<XorLoopDetector>::TraverseWhileStmt(S);
                --loop_depth_;
                return ok && !found_;
            }

            bool TraverseDoStmt(clang::DoStmt *S) {
                if (!S || found_)
                    return !found_;
                ++loop_depth_;
                const bool ok = clang::RecursiveASTVisitor<XorLoopDetector>::TraverseDoStmt(S);
                --loop_depth_;
                return ok && !found_;
            }

            bool TraverseCXXForRangeStmt(clang::CXXForRangeStmt *S) {
                if (!S || found_)
                    return !found_;
                ++loop_depth_;
                const bool ok = clang::RecursiveASTVisitor<XorLoopDetector>::TraverseCXXForRangeStmt(S);
                --loop_depth_;
                return ok && !found_;
            }

            bool VisitBinaryOperator(clang::BinaryOperator *BO) {
                if (found_ || loop_depth_ == 0 || !BO)
                    return !found_;
                const auto op = BO->getOpcode();
                if (op == clang::BO_XorAssign) {
                    if (isBufferOrPointerAccess(BO->getLHS())) {
                        found_ = true;
                        return false;
                    }
                } else if (op == clang::BO_Xor) {
                    if (isBufferOrPointerAccess(BO->getLHS()) || isBufferOrPointerAccess(BO->getRHS())) {
                        found_ = true;
                        return false;
                    }
                }
                return true;
            }

          private:
            const llvm::SmallPtrSet<const clang::Stmt *, 32> *unreachable_{nullptr};
            bool found_{false};
            unsigned loop_depth_{0};
        };

        bool containsBitwiseXorLoop(clang::Stmt *body,
                                    const llvm::SmallPtrSet<const clang::Stmt *, 32> *unreachable) {
            if (!body)
                return false;
            XorLoopDetector detector(unreachable);
            detector.TraverseStmt(body);
            return detector.found();
        }

        void detectAutoInitEntrypoint(const clang::FunctionDecl *FD, bool &is_auto_init, std::string &entrypoint_kind) {
            is_auto_init = false;
            entrypoint_kind.clear();
            if (!FD)
                return;

            if (FD->hasAttr<clang::ConstructorAttr>()) {
                is_auto_init = true;
                entrypoint_kind = "constructor";
                return;
            }
            if (FD->hasAttr<clang::DestructorAttr>()) {
                is_auto_init = true;
                entrypoint_kind = "destructor";
                return;
            }
            if (const clang::IdentifierInfo *II = FD->getIdentifier()) {
                const llvm::StringRef name = II->getName();
                if (name == "DllMain") {
                    is_auto_init = true;
                    entrypoint_kind = "dllmain";
                    return;
                }
                if (name == "JNI_OnLoad") {
                    is_auto_init = true;
                    entrypoint_kind = "jni_onload";
                    return;
                }
            }
            if (const auto *SA = FD->getAttr<clang::SectionAttr>()) {
                const llvm::StringRef sec = SA->getName();
                if (sec.contains(".CRT$XL")) {
                    is_auto_init = true;
                    entrypoint_kind = "tls_callback";
                    return;
                }
                if (sec.contains(".init_array") || sec.contains(".preinit_array")) {
                    is_auto_init = true;
                    entrypoint_kind = "constructor";
                    return;
                }
            }
        }


        class CryptoHashLoopDetector : public clang::RecursiveASTVisitor<CryptoHashLoopDetector> {
          public:
            explicit CryptoHashLoopDetector(const clang::ASTContext &ctx,
                                            const llvm::SmallPtrSet<const clang::Stmt *, 32> *unreachable = nullptr)
                : ctx_(ctx), unreachable_(unreachable) {
            }

            bool TraverseStmt(clang::Stmt *S) {
                if (!S)
                    return true;
                if (unreachable_ && unreachable_->count(S))
                    return true;
                return clang::RecursiveASTVisitor<CryptoHashLoopDetector>::TraverseStmt(S);
            }

            bool TraverseLambdaExpr(clang::LambdaExpr *) {
                // Nested lambdas have their own FunctionDecl traversal.
                return true;
            }

            bool TraverseForStmt(clang::ForStmt *S) {
                if (!S)
                    return true;
                ++loop_depth_;
                const bool ok = clang::RecursiveASTVisitor<CryptoHashLoopDetector>::TraverseForStmt(S);
                --loop_depth_;
                return ok;
            }

            bool TraverseWhileStmt(clang::WhileStmt *S) {
                if (!S)
                    return true;
                ++loop_depth_;
                const bool ok = clang::RecursiveASTVisitor<CryptoHashLoopDetector>::TraverseWhileStmt(S);
                --loop_depth_;
                return ok;
            }

            bool TraverseDoStmt(clang::DoStmt *S) {
                if (!S)
                    return true;
                ++loop_depth_;
                const bool ok = clang::RecursiveASTVisitor<CryptoHashLoopDetector>::TraverseDoStmt(S);
                --loop_depth_;
                return ok;
            }

            bool TraverseCXXForRangeStmt(clang::CXXForRangeStmt *S) {
                if (!S)
                    return true;
                ++loop_depth_;
                const bool ok = clang::RecursiveASTVisitor<CryptoHashLoopDetector>::TraverseCXXForRangeStmt(S);
                --loop_depth_;
                return ok;
            }

            bool VisitIntegerLiteral(clang::IntegerLiteral *IL) {
                if (!IL)
                    return true;
                const uint64_t val = IL->getValue().getLimitedValue();
                if (val == 0x811c9dc5ULL || val == 0x01000193ULL || val == 0xcbf29ce484222325ULL ||
                    val == 0x100000001b3ULL) {
                    addTag("fnv1a_hash", IL->getBeginLoc(), loop_depth_ > 0);
                } else if (val == 0xedb88320ULL || val == 0x04c11db7ULL) {
                    addTag("crc32_poly", IL->getBeginLoc(), loop_depth_ > 0);
                } else if (val == 0x61707865ULL || val == 0x3320646eULL || val == 0x79622d32ULL ||
                           val == 0x6b206574ULL) {
                    addTag("chacha20_const", IL->getBeginLoc(), loop_depth_ > 0);
                } else if (val == 5381ULL) {
                    saw_5381_ = true;
                    if (!djb2_loc_.isValid()) {
                        djb2_loc_ = IL->getBeginLoc();
                    }
                }
                return true;
            }

            bool VisitBinaryOperator(clang::BinaryOperator *BO) {
                if (!BO || loop_depth_ == 0)
                    return true;
                const auto op = BO->getOpcode();
                if (op == clang::BO_Shl) {
                    uint64_t rhs_val = 0;
                    if (evalConstInt(BO->getRHS(), rhs_val)) {
                        if (rhs_val == 5ULL) {
                            saw_djb2_step_in_loop_ = true;
                            if (!djb2_loc_.isValid())
                                djb2_loc_ = BO->getOperatorLoc();
                        } else if (rhs_val == 19ULL) {
                            saw_ror13_shl19_ = true;
                            if (!ror13_loc_.isValid())
                                ror13_loc_ = BO->getOperatorLoc();
                        }
                    }
                } else if (op == clang::BO_Shr) {
                    uint64_t rhs_val = 0;
                    if (evalConstInt(BO->getRHS(), rhs_val) && rhs_val == 13ULL) {
                        saw_ror13_shr13_ = true;
                        if (!ror13_loc_.isValid())
                            ror13_loc_ = BO->getOperatorLoc();
                    }
                } else if (op == clang::BO_Mul || op == clang::BO_MulAssign) {
                    uint64_t lhs_val = 0;
                    uint64_t rhs_val = 0;
                    if ((evalConstInt(BO->getRHS(), rhs_val) && rhs_val == 33ULL) ||
                        (op == clang::BO_Mul && evalConstInt(BO->getLHS(), lhs_val) && lhs_val == 33ULL)) {
                        saw_djb2_step_in_loop_ = true;
                        if (!djb2_loc_.isValid())
                            djb2_loc_ = BO->getOperatorLoc();
                    }
                }
                return true;
            }

            bool VisitInitListExpr(clang::InitListExpr *ILE) {
                if (!ILE || ILE->getNumInits() < 16)
                    return true;
                static constexpr std::array<uint64_t, 4> kAesSboxPrefix = {0x63, 0x7c, 0x77, 0x7b};
                for (unsigned i = 0; i < 4; ++i) {
                    uint64_t b = 0;
                    if (!evalConstInt(ILE->getInit(i), b) || b != kAesSboxPrefix[i]) {
                        return true;
                    }
                }
                addTag("aes_sbox", ILE->getBeginLoc(), loop_depth_ > 0);
                return true;
            }

            CryptoHashDetectionResult finalize() {
                if (saw_5381_ && saw_djb2_step_in_loop_) {
                    addTag("djb2_hash", djb2_loc_, true);
                }
                if (saw_ror13_shr13_ && saw_ror13_shl19_) {
                    addTag("ror13_hash", ror13_loc_, true);
                }
                return std::move(result_);
            }

          private:
            bool evalConstInt(const clang::Expr *expr, uint64_t &out) const {
                if (!expr)
                    return false;
                const clang::Expr *clean = expr->IgnoreParenImpCasts();
                if (clean->isValueDependent() || clean->isTypeDependent() || !clean->getType()->isIntegerType()) {
                    return false;
                }
                clang::Expr::EvalResult eval_res;
                if (!clean->EvaluateAsInt(eval_res, ctx_)) {
                    return false;
                }
                out = eval_res.Val.getInt().getZExtValue();
                return true;
            }

            void addTag(std::string_view tag, clang::SourceLocation loc, bool in_loop) {
                result_.has_constant = true;
                if (in_loop) {
                    result_.has_loop_pattern = true;
                }
                if (!result_.first_loc.isValid() && loc.isValid()) {
                    result_.first_loc = loc;
                }
                if (std::find(result_.tags.begin(), result_.tags.end(), tag) == result_.tags.end()) {
                    result_.tags.emplace_back(tag);
                }
            }

            const clang::ASTContext &ctx_;
            const llvm::SmallPtrSet<const clang::Stmt *, 32> *unreachable_{nullptr};
            unsigned loop_depth_{0};
            bool saw_5381_{false};
            bool saw_djb2_step_in_loop_{false};
            bool saw_ror13_shr13_{false};
            bool saw_ror13_shl19_{false};
            clang::SourceLocation djb2_loc_;
            clang::SourceLocation ror13_loc_;
            CryptoHashDetectionResult result_;
        };

        CryptoHashDetectionResult
        detectCryptoAndHashConstants(const clang::ASTContext &ctx, clang::Stmt *body,
                                     const llvm::SmallPtrSet<const clang::Stmt *, 32> *unreachable) {
            if (!body)
                return {};
            CryptoHashLoopDetector detector(ctx, unreachable);
            detector.TraverseStmt(body);
            return detector.finalize();
        }

    } // namespace ast_detail

#endif // CLANG_PLUGIN_AVAILABLE

} // namespace traceql
