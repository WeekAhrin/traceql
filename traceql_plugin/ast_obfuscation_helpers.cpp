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

        const clang::VarDecl *extractVarDeclFromExpr(const clang::Expr *expr) {
            if (!expr)
                return nullptr;
            const clang::Expr *clean = expr->IgnoreParenCasts();
            if (const auto *UO = llvm::dyn_cast<clang::UnaryOperator>(clean)) {
                if (UO->getOpcode() == clang::UO_AddrOf || UO->getOpcode() == clang::UO_Deref) {
                    clean = UO->getSubExpr()->IgnoreParenCasts();
                }
            }
            if (const auto *ASE = llvm::dyn_cast<clang::ArraySubscriptExpr>(clean)) {
                clean = ASE->getBase()->IgnoreParenCasts();
            }
            if (const auto *DRE = llvm::dyn_cast<clang::DeclRefExpr>(clean)) {
                return llvm::dyn_cast_or_null<clang::VarDecl>(DRE->getDecl());
            }
            return nullptr;
        }

        const clang::Expr *stripTaintExpr(const clang::Expr *expr) {
            while (expr) {
                expr = expr->IgnoreParenCasts();
                if (const auto *UO = llvm::dyn_cast<clang::UnaryOperator>(expr)) {
                    if (UO->getOpcode() == clang::UO_Deref || UO->getOpcode() == clang::UO_AddrOf) {
                        expr = UO->getSubExpr();
                        continue;
                    }
                }
                break;
            }
            return expr;
        }

        std::string extractExprTaintKey(const clang::Expr *expr) {
            const clang::Expr *clean = stripTaintExpr(expr);
            if (!clean)
                return {};
            if (const auto *DRE = llvm::dyn_cast<clang::DeclRefExpr>(clean)) {
                if (const auto *VD = llvm::dyn_cast_or_null<clang::VarDecl>(DRE->getDecl())) {
                    return VD->getNameAsString();
                }
                return {};
            }
            if (const auto *ME = llvm::dyn_cast<clang::MemberExpr>(clean)) {
                const clang::ValueDecl *member_decl = ME->getMemberDecl();
                if (!member_decl)
                    return {};
                const std::string member_name = member_decl->getNameAsString();
                if (member_name.empty())
                    return {};
                const clang::Expr *base = stripTaintExpr(ME->getBase());
                if (llvm::isa_and_nonnull<clang::CXXThisExpr>(base)) {
                    if (const auto *RD = llvm::dyn_cast_or_null<clang::RecordDecl>(member_decl->getDeclContext())) {
                        const std::string rec_name = RD->getNameAsString();
                        if (!rec_name.empty()) {
                            return rec_name + "::" + member_name;
                        }
                    }
                    return "this." + member_name;
                }
                const std::string base_key = extractExprTaintKey(ME->getBase());
                if (!base_key.empty()) {
                    return base_key + "." + member_name;
                }
                return {};
            }
            if (const auto *ASE = llvm::dyn_cast<clang::ArraySubscriptExpr>(clean)) {
                const std::string base_key = extractExprTaintKey(ASE->getBase());
                if (!base_key.empty()) {
                    return base_key + "[]";
                }
                return {};
            }
            return {};
        }

        bool extractPrintableAsciiOrNull(const clang::Expr *expr, char &out_ch, bool &is_null) {
            is_null = false;
            if (!expr)
                return false;
            const clang::Expr *clean = expr->IgnoreParenImpCasts();
            if (const auto *CL = llvm::dyn_cast<clang::CharacterLiteral>(clean)) {
                const unsigned val = CL->getValue();
                if (val == 0) {
                    is_null = true;
                    out_ch = '\0';
                    return true;
                }
                if (val >= 0x20 && val <= 0x7e) {
                    out_ch = static_cast<char>(val);
                    return true;
                }
                return false;
            }
            if (const auto *IL = llvm::dyn_cast<clang::IntegerLiteral>(clean)) {
                const llvm::APInt &ap = IL->getValue();
                if (ap.getBitWidth() <= 64) {
                    const uint64_t val = ap.getZExtValue();
                    if (val == 0) {
                        is_null = true;
                        out_ch = '\0';
                        return true;
                    }
                    if (val >= 0x20 && val <= 0x7e) {
                        out_ch = static_cast<char>(val);
                        return true;
                    }
                }
            }
            return false;
        }


        class StackStringDetector : public clang::RecursiveASTVisitor<StackStringDetector> {
          public:
            explicit StackStringDetector(const clang::ASTContext &ctx,
                                         const llvm::SmallPtrSet<const clang::Stmt *, 32> *unreachable = nullptr)
                : ctx_(ctx), unreachable_(unreachable) {
            }

            bool TraverseStmt(clang::Stmt *S) {
                if (!S)
                    return true;
                if (unreachable_ && unreachable_->count(S))
                    return true;
                return clang::RecursiveASTVisitor<StackStringDetector>::TraverseStmt(S);
            }

            bool TraverseLambdaExpr(clang::LambdaExpr *) {
                return true;
            }
            bool TraverseFunctionDecl(clang::FunctionDecl *) {
                return true;
            }

            bool VisitVarDecl(clang::VarDecl *VD) {
                if (!VD || !VD->hasInit())
                    return true;
                const clang::Expr *init = VD->getInit()->IgnoreParenImpCasts();
                const auto *ILE = llvm::dyn_cast<clang::InitListExpr>(init);
                if (!ILE || ILE->getNumInits() < 6)
                    return true;

                std::string reconstructed;
                reconstructed.reserve(ILE->getNumInits());
                bool saw_null = false;
                for (unsigned i = 0; i < ILE->getNumInits(); ++i) {
                    char ch = '\0';
                    bool is_null = false;
                    if (!extractPrintableAsciiOrNull(ILE->getInit(i), ch, is_null)) {
                        return true;
                    }
                    if (is_null) {
                        saw_null = true;
                        continue;
                    }
                    if (saw_null) {
                        return true;
                    }
                    reconstructed.push_back(ch);
                }
                if (reconstructed.size() >= 6) {
                    results_.push_back(StackStringEntry{VD, std::move(reconstructed), VD->getLocation()});
                }
                return true;
            }

            bool VisitBinaryOperator(clang::BinaryOperator *BO) {
                if (!BO || BO->getOpcode() != clang::BO_Assign)
                    return true;
                const auto *ASE = llvm::dyn_cast<clang::ArraySubscriptExpr>(BO->getLHS()->IgnoreParenImpCasts());
                if (!ASE)
                    return true;
                const clang::VarDecl *base_vd = extractVarDeclFromExpr(ASE->getBase());
                if (!base_vd)
                    return true;

                const clang::Expr *idx_expr = ASE->getIdx()->IgnoreParenImpCasts();
                if (idx_expr->isValueDependent() || idx_expr->isTypeDependent() ||
                    !idx_expr->getType()->isIntegerType()) {
                    return true;
                }
                clang::Expr::EvalResult eval_res;
                if (!idx_expr->EvaluateAsInt(eval_res, ctx_)) {
                    return true;
                }
                const uint64_t idx = eval_res.Val.getInt().getZExtValue();

                char ch = '\0';
                bool is_null = false;
                if (!extractPrintableAsciiOrNull(BO->getRHS(), ch, is_null)) {
                    return true;
                }
                auto &entry = subscript_chars_[base_vd];
                if (!entry.first_loc.isValid()) {
                    entry.first_loc = BO->getOperatorLoc();
                }
                entry.chars[idx] = is_null ? '\0' : ch;
                return true;
            }

            std::vector<StackStringEntry> finalize() {
                for (const auto &[vd, data] : subscript_chars_) {
                    std::string current;
                    uint64_t expected_idx = 0;
                    bool active = false;
                    for (const auto &[idx, ch] : data.chars) {
                        if (ch == '\0') {
                            if (active && current.size() >= 6) {
                                results_.push_back(StackStringEntry{vd, current, data.first_loc});
                            }
                            current.clear();
                            active = false;
                            continue;
                        }
                        if (!active || idx != expected_idx) {
                            if (active && current.size() >= 6) {
                                results_.push_back(StackStringEntry{vd, current, data.first_loc});
                            }
                            current.clear();
                            current.push_back(ch);
                            expected_idx = idx + 1;
                            active = true;
                        } else {
                            current.push_back(ch);
                            expected_idx = idx + 1;
                        }
                    }
                    if (active && current.size() >= 6) {
                        results_.push_back(StackStringEntry{vd, std::move(current), data.first_loc});
                    }
                }
                return std::move(results_);
            }

          private:
            struct SubscriptBuffer {
                clang::SourceLocation first_loc;
                std::map<uint64_t, char> chars;
            };

            const clang::ASTContext &ctx_;
            const llvm::SmallPtrSet<const clang::Stmt *, 32> *unreachable_{nullptr};
            std::map<const clang::VarDecl *, SubscriptBuffer> subscript_chars_;
            std::vector<StackStringEntry> results_;
        };

        std::vector<StackStringEntry>
        detectStackStringsInBody(const clang::ASTContext &ctx, clang::Stmt *body,
                                 const llvm::SmallPtrSet<const clang::Stmt *, 32> *unreachable) {
            if (!body)
                return {};
            StackStringDetector detector(ctx, unreachable);
            detector.TraverseStmt(body);
            return detector.finalize();
        }

        bool isPrintableXorDecodedString(std::string_view text) {
            if (text.size() < 4)
                return false;
            for (const char c : text) {
                const unsigned char uc = static_cast<unsigned char>(c);
                const bool ok = (uc >= 0x20 && uc <= 0x7e) || c == '\t' || c == '\n' || c == '\r';
                if (!ok)
                    return false;
            }
            return true;
        }

        bool containsInlineXorOp(const clang::Expr *expr) {
            if (!expr)
                return false;
            const clang::Expr *clean = expr->IgnoreParenCasts();
            if (const auto *BO = llvm::dyn_cast<clang::BinaryOperator>(clean)) {
                if (BO->getOpcode() == clang::BO_Xor) {
                    return true;
                }
                return containsInlineXorOp(BO->getLHS()) || containsInlineXorOp(BO->getRHS());
            }
            return false;
        }

        class StaticXorStringDeobfuscator : public clang::RecursiveASTVisitor<StaticXorStringDeobfuscator> {
          public:
            explicit StaticXorStringDeobfuscator(
                const clang::ASTContext &ctx, const llvm::SmallPtrSet<const clang::Stmt *, 32> *unreachable = nullptr)
                : ctx_(ctx), unreachable_(unreachable) {
            }

            bool TraverseStmt(clang::Stmt *S) {
                if (!S)
                    return true;
                if (unreachable_ && unreachable_->count(S))
                    return true;
                return clang::RecursiveASTVisitor<StaticXorStringDeobfuscator>::TraverseStmt(S);
            }

            bool TraverseLambdaExpr(clang::LambdaExpr *) {
                return true;
            }
            bool TraverseFunctionDecl(clang::FunctionDecl *) {
                return true;
            }

            bool TraverseForStmt(clang::ForStmt *S) {
                if (!S)
                    return true;
                ++loop_depth_;
                const bool ok = clang::RecursiveASTVisitor<StaticXorStringDeobfuscator>::TraverseForStmt(S);
                --loop_depth_;
                return ok;
            }

            bool TraverseWhileStmt(clang::WhileStmt *S) {
                if (!S)
                    return true;
                ++loop_depth_;
                const bool ok = clang::RecursiveASTVisitor<StaticXorStringDeobfuscator>::TraverseWhileStmt(S);
                --loop_depth_;
                return ok;
            }

            bool TraverseDoStmt(clang::DoStmt *S) {
                if (!S)
                    return true;
                ++loop_depth_;
                const bool ok = clang::RecursiveASTVisitor<StaticXorStringDeobfuscator>::TraverseDoStmt(S);
                --loop_depth_;
                return ok;
            }

            bool TraverseCXXForRangeStmt(clang::CXXForRangeStmt *S) {
                if (!S)
                    return true;
                const clang::VarDecl *loop_vd = S->getLoopVariable();
                const clang::VarDecl *range_vd = extractVarDeclFromExpr(S->getRangeInit());
                const bool pushed = (loop_vd && range_vd);
                if (pushed) {
                    range_bindings_.emplace_back(loop_vd, range_vd);
                }
                ++loop_depth_;
                const bool ok = clang::RecursiveASTVisitor<StaticXorStringDeobfuscator>::TraverseCXXForRangeStmt(S);
                --loop_depth_;
                if (pushed) {
                    range_bindings_.pop_back();
                }
                return ok;
            }

            bool VisitVarDecl(clang::VarDecl *VD) {
                if (!VD || !VD->hasInit())
                    return true;
                const clang::Expr *init = VD->getInit()->IgnoreParenImpCasts();

                if (const auto *SL = llvm::dyn_cast<clang::StringLiteral>(init)) {
                    if (SL->isOrdinary() || SL->isUTF8()) {
                        const llvm::StringRef bytes = SL->getBytes();
                        if (bytes.size() >= 4) {
                            EncodedArrayData data;
                            data.loc = VD->getLocation();
                            data.bytes.reserve(bytes.size());
                            for (char ch : bytes) {
                                data.bytes.push_back(static_cast<uint8_t>(ch));
                            }
                            encoded_arrays_[VD] = std::move(data);
                        }
                    }
                    return true;
                }

                if (const auto *ILE = llvm::dyn_cast<clang::InitListExpr>(init)) {
                    if (ILE->getNumInits() < 4)
                        return true;
                    std::vector<uint8_t> bytes;
                    bytes.reserve(ILE->getNumInits());
                    bool has_inline_xor = false;
                    for (const clang::Expr *elem : ILE->inits()) {
                        if (!elem)
                            return true;
                        if (containsInlineXorOp(elem)) {
                            has_inline_xor = true;
                        }
                        const clang::Expr *clean = elem->IgnoreParenImpCasts();
                        if (clean->isValueDependent() || clean->isTypeDependent() ||
                            !clean->getType()->isIntegerType()) {
                            return true;
                        }
                        clang::Expr::EvalResult eval_res;
                        if (!clean->EvaluateAsInt(eval_res, ctx_)) {
                            return true;
                        }
                        const int64_t sval = eval_res.Val.getInt().getSExtValue();
                        if (sval < -128 || sval > 255) {
                            return true;
                        }
                        bytes.push_back(static_cast<uint8_t>(sval & 0xFF));
                    }

                    if (has_inline_xor) {
                        std::string decoded;
                        for (const uint8_t b : bytes) {
                            if (b == 0)
                                break;
                            decoded.push_back(static_cast<char>(b));
                        }
                        if (isPrintableXorDecodedString(decoded)) {
                            results_.push_back(StackStringEntry{VD, std::move(decoded), VD->getLocation()});
                        }
                    } else {
                        encoded_arrays_[VD] = EncodedArrayData{VD->getLocation(), std::move(bytes)};
                    }
                }
                return true;
            }

            bool VisitBinaryOperator(clang::BinaryOperator *BO) {
                if (!BO || loop_depth_ == 0)
                    return true;
                const auto op = BO->getOpcode();
                if (op == clang::BO_XorAssign) {
                    const clang::VarDecl *target = resolveTargetVar(BO->getLHS());
                    uint8_t key = 0;
                    if (target && evalConstByteKey(BO->getRHS(), key)) {
                        xor_ops_.push_back(XorOp{target, target, key, BO->getOperatorLoc()});
                    }
                } else if (op == clang::BO_Assign) {
                    const clang::VarDecl *dst = resolveTargetVar(BO->getLHS());
                    if (const auto *xor_bo =
                            llvm::dyn_cast<clang::BinaryOperator>(BO->getRHS()->IgnoreParenImpCasts())) {
                        if (xor_bo->getOpcode() == clang::BO_Xor) {
                            uint8_t key = 0;
                            const clang::VarDecl *src = nullptr;
                            if (evalConstByteKey(xor_bo->getRHS(), key)) {
                                src = resolveTargetVar(xor_bo->getLHS());
                            } else if (evalConstByteKey(xor_bo->getLHS(), key)) {
                                src = resolveTargetVar(xor_bo->getRHS());
                            }
                            if (src) {
                                xor_ops_.push_back(XorOp{src, dst ? dst : src, key, BO->getOperatorLoc()});
                            }
                        }
                    }
                }
                return true;
            }

            std::vector<StackStringEntry> finalize() {
                for (const auto &op : xor_ops_) {
                    const auto it = encoded_arrays_.find(op.src);
                    if (it == encoded_arrays_.end())
                        continue;
                    std::string decoded;
                    decoded.reserve(it->second.bytes.size());
                    for (const uint8_t b : it->second.bytes) {
                        const uint8_t dec = static_cast<uint8_t>(b ^ op.key);
                        if (dec == 0)
                            break;
                        decoded.push_back(static_cast<char>(dec));
                    }
                    if (!isPrintableXorDecodedString(decoded))
                        continue;
                    const clang::SourceLocation emit_loc = op.loc.isValid() ? op.loc : it->second.loc;
                    results_.push_back(StackStringEntry{op.src, decoded, emit_loc});
                    if (op.dst && op.dst != op.src) {
                        results_.push_back(StackStringEntry{op.dst, std::move(decoded), emit_loc});
                    }
                }
                return std::move(results_);
            }

          private:
            struct EncodedArrayData {
                clang::SourceLocation loc;
                std::vector<uint8_t> bytes;
            };

            struct XorOp {
                const clang::VarDecl *src{nullptr};
                const clang::VarDecl *dst{nullptr};
                uint8_t key{0};
                clang::SourceLocation loc;
            };

            const clang::VarDecl *resolveTargetVar(const clang::Expr *expr) const {
                const clang::VarDecl *vd = extractVarDeclFromExpr(expr);
                if (!vd)
                    return nullptr;
                for (auto it = range_bindings_.rbegin(); it != range_bindings_.rend(); ++it) {
                    if (it->first == vd) {
                        return it->second;
                    }
                }
                return vd;
            }

            bool evalConstByteKey(const clang::Expr *expr, uint8_t &out_key) const {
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
                const uint64_t val = eval_res.Val.getInt().getZExtValue();
                const uint8_t key = static_cast<uint8_t>(val & 0xFF);
                if (key == 0)
                    return false;
                out_key = key;
                return true;
            }

            const clang::ASTContext &ctx_;
            const llvm::SmallPtrSet<const clang::Stmt *, 32> *unreachable_{nullptr};
            unsigned loop_depth_{0};
            std::vector<std::pair<const clang::VarDecl *, const clang::VarDecl *>> range_bindings_;
            std::map<const clang::VarDecl *, EncodedArrayData> encoded_arrays_;
            std::vector<XorOp> xor_ops_;
            std::vector<StackStringEntry> results_;
        };

        std::vector<StackStringEntry>
        detectXorDecodedStringsInBody(const clang::ASTContext &ctx, clang::Stmt *body,
                                      const llvm::SmallPtrSet<const clang::Stmt *, 32> *unreachable) {
            if (!body)
                return {};
            StaticXorStringDeobfuscator deobf(ctx, unreachable);
            deobf.TraverseStmt(body);
            return deobf.finalize();
        }

        class StateVarMutationChecker : public clang::RecursiveASTVisitor<StateVarMutationChecker> {
          public:
            explicit StateVarMutationChecker(const clang::VarDecl *target) : target_(target) {
            }

            bool TraverseSwitchStmt(clang::SwitchStmt *) {
                return true;
            }
            bool TraverseLambdaExpr(clang::LambdaExpr *) {
                return true;
            }
            bool TraverseFunctionDecl(clang::FunctionDecl *) {
                return true;
            }

            bool VisitBinaryOperator(clang::BinaryOperator *BO) {
                if (BO && BO->isAssignmentOp()) {
                    if (extractVarDeclFromExpr(BO->getLHS()) == target_) {
                        mutated_ = true;
                    }
                }
                return true;
            }

            bool VisitUnaryOperator(clang::UnaryOperator *UO) {
                if (UO && UO->isIncrementDecrementOp()) {
                    if (extractVarDeclFromExpr(UO->getSubExpr()) == target_) {
                        mutated_ = true;
                    }
                }
                return true;
            }

            [[nodiscard]] bool mutated() const noexcept {
                return mutated_;
            }

          private:
            const clang::VarDecl *target_;
            bool mutated_{false};
        };

        bool stmtMutatesVar(clang::Stmt *S, const clang::VarDecl *target) {
            if (!S || !target)
                return false;
            StateVarMutationChecker checker(target);
            checker.TraverseStmt(S);
            return checker.mutated();
        }

    } // namespace ast_detail

#endif // CLANG_PLUGIN_AVAILABLE

} // namespace traceql
