#pragma once

#include "traceql_plugin/ast_visitor.h"

#include <initializer_list>
#include <string>
#include <string_view>
#include <vector>

#if CLANG_PLUGIN_AVAILABLE

namespace traceql::ast_detail {

    struct CryptoHashDetectionResult {
        bool has_constant{false};
        bool has_loop_pattern{false};
        std::vector<std::string> tags;
        clang::SourceLocation first_loc;
    };

    struct StackStringEntry {
        const clang::VarDecl *var{nullptr};
        std::string value;
        clang::SourceLocation loc;
    };

    bool isWordBoundaryChar(char ch);
    bool containsAsmMnemonic(std::string_view lower_asm, std::string_view mnemonic);
    bool containsInt80(std::string_view lower_asm);
    const char *classifyExplicitCastKind(const clang::CastExpr *CE);
    void collectOrComponents(const clang::Expr *expr, const clang::ASTContext &ctx, std::vector<uint64_t> &out,
                             bool &is_or);
    bool isInspectableBitmaskExpr(const clang::Expr *clean);
    bool isBufferOrPointerAccess(const clang::Expr *expr);
    bool containsBitwiseXorLoop(clang::Stmt *body,
                                const llvm::SmallPtrSet<const clang::Stmt *, 32> *unreachable = nullptr);
    void detectAutoInitEntrypoint(const clang::FunctionDecl *FD, bool &is_auto_init, std::string &entrypoint_kind);
    CryptoHashDetectionResult
    detectCryptoAndHashConstants(const clang::ASTContext &ctx, clang::Stmt *body,
                                 const llvm::SmallPtrSet<const clang::Stmt *, 32> *unreachable = nullptr);
    const clang::VarDecl *extractVarDeclFromExpr(const clang::Expr *expr);
    const clang::Expr *stripTaintExpr(const clang::Expr *expr);
    std::string extractExprTaintKey(const clang::Expr *expr);
    bool extractPrintableAsciiOrNull(const clang::Expr *expr, char &out_ch, bool &is_null);
    std::vector<StackStringEntry>
    detectStackStringsInBody(const clang::ASTContext &ctx, clang::Stmt *body,
                             const llvm::SmallPtrSet<const clang::Stmt *, 32> *unreachable = nullptr);
    bool isPrintableXorDecodedString(std::string_view text);
    bool containsInlineXorOp(const clang::Expr *expr);
    std::vector<StackStringEntry>
    detectXorDecodedStringsInBody(const clang::ASTContext &ctx, clang::Stmt *body,
                                  const llvm::SmallPtrSet<const clang::Stmt *, 32> *unreachable = nullptr);
    bool stmtMutatesVar(clang::Stmt *S, const clang::VarDecl *target);
    bool detectCffDispatcher(clang::Stmt *body, clang::SourceLocation &out_loc,
                             const llvm::SmallPtrSet<const clang::Stmt *, 32> *unreachable = nullptr);
    void computeUnreachableStmts(clang::FunctionDecl *FD, clang::ASTContext &ctx,
                                 llvm::SmallPtrSet<const clang::Stmt *, 32> &unreachable_out);

    class VirtualOverrideCollector : public clang::RecursiveASTVisitor<VirtualOverrideCollector> {
      public:
        VirtualOverrideCollector(clang::SourceManager &sm,
                                 llvm::DenseMap<const clang::CXXMethodDecl *,
                                                std::vector<const clang::CXXMethodDecl *>> &overrides)
            : sm_(sm), overrides_(overrides) {
        }

        bool VisitCXXMethodDecl(clang::CXXMethodDecl *MD) {
            if (!MD || !MD->isVirtual()) {
                return true;
            }
            const clang::SourceLocation loc = MD->getLocation();
            if (loc.isInvalid() || sm_.isInSystemHeader(loc)) {
                return true;
            }
            for (const clang::CXXMethodDecl *base : MD->overridden_methods()) {
                overrides_[base].push_back(MD);
            }
            return true;
        }

      private:
        clang::SourceManager &sm_;
        llvm::DenseMap<const clang::CXXMethodDecl *, std::vector<const clang::CXXMethodDecl *>> &overrides_;
    };

    template <typename T>
    void setLockFieldsIfPresent(T &rec, const std::string &lock_name, const std::string &prev_lock) {
        if constexpr (requires { rec.lock_name; }) {
            rec.lock_name = lock_name;
        }
        if constexpr (requires { rec.lock_held_prev; }) {
            rec.lock_held_prev = prev_lock;
        }
    }

    template <typename T>
    void setLifetimeFieldIfPresent(T &rec, std::string_view lk) {
        if constexpr (requires { rec.lifetime_kind; }) {
            rec.lifetime_kind = std::string(lk);
        }
    }

    bool hasLikelyOrUnlikelyAttr(const clang::Stmt *S);
    bool isHotAllocAstFunctionName(std::string_view name) noexcept;
    bool isTraceZoneIdentifier(std::string_view name) noexcept;
    bool isLocalNonStaticVar(const clang::VarDecl *VD);
    bool isRaiiLockGuardType(clang::QualType qt);
    std::string extractLockExprName(const clang::Expr *expr);
    bool isStringViewOrSpanType(clang::QualType qt);
    bool isOwningContainerType(clang::QualType qt);
    const clang::VarDecl *findDanglingLocalVar(const clang::Expr *expr, clang::QualType ret_type);
    bool stmtTerminatesControlFlow(const clang::Stmt *S);
    PerfSeverity perfSeverityFromString(std::string_view sev, PerfSeverity fallback) noexcept;
    bool isStdAtomicType(clang::QualType qt);
    bool typeContainsStdAtomic(clang::QualType qt, unsigned depth = 0);
    std::string toLowerCopy(std::string_view sv);
    bool containsAnySubstring(std::string_view haystack, std::initializer_list<std::string_view> needles);
    bool containsWordInsensitive(std::string_view lower_haystack, std::string_view lower_word);
    uint64_t findLargeShaderArrayDecl(std::string_view text);
    bool hasHardcodedSubgroupOrLocalSize(std::string_view text, std::string &matched_out);
    bool isTrivialStdWrapper(clang::QualType qt, const clang::ASTContext &ctx);
    bool isParamMovedInBody(const clang::ParmVarDecl *PVD, clang::Stmt *body);

} // namespace traceql::ast_detail

#endif // CLANG_PLUGIN_AVAILABLE
