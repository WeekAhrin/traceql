#pragma once

#include "traceql_interpose/interpose_config.h"

#include <cstdint>
#include <string>
#include <unordered_map>
#include <vector>

namespace llvm {
    class Function;
    class Module;
} // namespace llvm

namespace traceql {
    struct FunctionPerfMetric;
} // namespace traceql

namespace traceql::ir_internal {

    struct FunctionAnnotations {
        bool hot{false};
        bool cold{false};
        bool no_auto_trace{false};
        bool force_trace{false};
        bool no_alloc{false};
        bool no_lock{false};
        bool no_syscall{false};
        bool no_global_write{false};
        bool no_external_lib{false};
        bool no_interpose{false};
        uint64_t max_stack_bytes{0};  ///< 0 = use global threshold.
        uint64_t max_icache_bytes{0}; ///< 0 = disabled.
        std::vector<std::string> forbid_libs;
        std::vector<std::string> suppressed_rules;

        [[nodiscard]] bool isRuleSuppressed(const std::string &rule_id) const noexcept;
    };

    /// @brief Scans `llvm.global.annotations` in `M` for `[[clang::annotate("traceql::...")]]` tags.
    [[nodiscard]] std::unordered_map<const llvm::Function *, FunctionAnnotations>
    collectFunctionAnnotations(const llvm::Module &M);

    /// @brief Discovers and loads the `"interposition"` section from explicit flag, env, or `.traceql.json`.
    [[nodiscard]] InterposeConfig resolveInterposeConfig(const llvm::Module &M, const std::string &explicit_path);

    /// @brief Enforces function-level annotation contracts (`max_stack`, `max_icache`, `no_lock`,
    ///        `no_syscall`, `no_global_write`/`pure`, `no_external_lib`, `forbid_lib:*`).
    struct IrPassContext;
    struct FunctionScanState;
    void enforceAnnotationContracts(IrPassContext &ctx, const llvm::Function &F,
                                    const std::string &caller_name,
                                    const traceql::FunctionPerfMetric &fn_metric,
                                    const FunctionScanState &st, const FunctionAnnotations &ann);

} // namespace traceql::ir_internal
