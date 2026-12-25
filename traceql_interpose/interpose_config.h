#pragma once

#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace traceql {

    enum class InterposeMode : uint8_t {
        Direct, ///< Same signature: replace callee directly with `to`.
        Proxy,  ///< Different signature: prepend/append/remap arguments when calling `to`.
        Table,  ///< Indirect dispatch via global function pointer slot `to` (e.g. dlopen table).
        LazyDl, ///< Per-symbol atomic lazy dlopen/dlsym slot resolved via `to` (default: tq_prov_dl_resolve_slot).
    };

    struct InterposeArgSpec {
        enum class Kind : uint8_t {
            I32Const,
            I64Const,
            NullPtr,
        };
        Kind kind{Kind::I32Const};
        int64_t value{0};
    };

    struct InterposeRewriteRule {
        std::string id;
        std::string from;                       ///< Raw/mangled name, demangled name, or glob (`*`, `?`).
        std::string to;                         ///< Provider symbol (Direct/Proxy/LazyDl resolver) or global fn-ptr slot (Table, supports `{symbol}`).
        std::string library;                    ///< Primary shared library name for `LazyDl` (e.g. `libOpenGL.so.0`).
        std::vector<std::string> fallback_libs; ///< Optional fallback library names for `LazyDl` (e.g. `libGL.so.1`).
        std::string provider;                   ///< Optional hint path (e.g. `runtime/adapter.cpp`) for diagnostics/docs.
        InterposeMode mode{InterposeMode::Direct};
        std::vector<InterposeArgSpec> prepend_args;
        std::vector<InterposeArgSpec> append_args;
        std::vector<int> arg_map; ///< Optional 0-based index remap of original call args (empty = identity).
    };

    struct InterposeVerifyConfig {
        std::vector<std::string> forbid_libs;    ///< Glob patterns forbidden in DT_NEEDED (e.g. `libm.so.*`).
        std::vector<std::string> forbid_symbols; ///< Glob patterns forbidden in UND imports.
        std::vector<std::string> require_symbols; ///< Symbols that must appear in defined/imported table.
        std::string severity{"error"};            ///< `error`, `warn`, `info`, or `off`.
    };

    struct InterposeConfig {
        bool enabled{true};
        bool verbose{false}; ///< Emit real-time `note: interpose [...]` diagnostics during compilation.
        std::vector<InterposeRewriteRule> rewrites;
        InterposeVerifyConfig verify;

        /// @brief Loads the `"interposition"` section from a JSON config file.
        bool loadFromFile(const std::filesystem::path &path);

        /// @brief Loads the `"interposition"` section from a JSON text string.
        bool loadFromJsonText(std::string_view json_text);

        /// @brief Finds the first matching rewrite rule for a call (checks raw/mangled then demangled).
        [[nodiscard]] const InterposeRewriteRule *matchCall(std::string_view raw_name,
                                                            std::string_view demangled_name) const noexcept;

        /// @brief Returns true if `pattern` (with `*` and `?` wildcards) matches `text`.
        [[nodiscard]] static bool matchesGlob(std::string_view pattern, std::string_view text) noexcept;
    };

} // namespace traceql
