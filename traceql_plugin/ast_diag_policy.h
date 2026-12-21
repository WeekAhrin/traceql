#pragma once

#include "traceql_base/traceql_config.h"

#include <string_view>

namespace traceql {

    enum class AstDiagLevel : uint8_t {
        Off = 0,
        Note,
        Warning,
        Error,
    };

    /// @brief Dedicated compile-time diagnostic policy for TraceQL.so AST checks.
    ///        Mirrors C++ `-W...`, `-Wno-...`, and `-Werror=...` behavior per rule
    ///        so diagnostics can warn or fail compilation directly at the call site.
    struct AstDiagPolicy {
        AstDiagLevel external_deps{AstDiagLevel::Warning}; ///< `!FD->hasBody()` or matched shared lib export
        AstDiagLevel header_inline{AstDiagLevel::Off};     ///< `header-inline` stdlib/template calls
        AstDiagLevel cpp_abi{AstDiagLevel::Warning};       ///< `__cxa_throw`, `typeid` (EH/RTTI)

        unsigned diag_note_id{0};
        unsigned diag_warn_id{0};
        unsigned diag_error_id{0};

        /// @brief Resolves a channel level from `.traceql.json` `rules` + `werror` settings.
        void applyConfig(const TraceqlConfig &config);

        /// @brief Parses a single plugin arg like `--Werror`, `--Werror=deps/external`,
        ///        `--Wno-deps/external`, `--Wdeps/header-inline`. Returns true if handled.
        bool applyPluginFlag(std::string_view arg);

        /// @brief Resolves the Clang diagnostic ID for a given level (0 means suppressed).
        [[nodiscard]] unsigned diagIdForLevel(AstDiagLevel level) const noexcept;

        /// @brief Resolves the channel level for a `reportExternal` call.
        [[nodiscard]] AstDiagLevel levelForExternal(std::string_view category,
                                                    std::string_view library) const noexcept;
    };

} // namespace traceql
