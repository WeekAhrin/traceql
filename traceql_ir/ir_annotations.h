#pragma once

#include "traceql_interpose/interpose_config.h"

#include <string>
#include <unordered_map>
#include <vector>

namespace llvm {
    class Function;
    class Module;
} // namespace llvm

namespace traceql::ir_internal {

    struct FunctionAnnotations {
        bool hot{false};
        bool cold{false};
        bool no_auto_trace{false};
        bool force_trace{false};
        bool no_alloc{false};
        bool no_interpose{false};
        std::vector<std::string> suppressed_rules;

        [[nodiscard]] bool isRuleSuppressed(const std::string &rule_id) const noexcept;
    };

    /// @brief Scans `llvm.global.annotations` in `M` for `[[clang::annotate("traceql::...")]]` tags.
    [[nodiscard]] std::unordered_map<const llvm::Function *, FunctionAnnotations>
    collectFunctionAnnotations(const llvm::Module &M);

    /// @brief Discovers and loads the `"interposition"` section from explicit flag, env, or `.traceql.json`.
    [[nodiscard]] InterposeConfig resolveInterposeConfig(const llvm::Module &M, const std::string &explicit_path);

} // namespace traceql::ir_internal
