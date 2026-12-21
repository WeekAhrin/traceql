#pragma once

#include <filesystem>
#include <string>
#include <string_view>
#include <vector>

namespace traceql {

    struct CallPatternRecord;

    struct BinaryDependencyInfo {
        bool tool_available{false};
        std::string tool_used;
        std::vector<std::string> needed_libs;
        std::vector<std::string> imported_symbols;
    };

    struct ReconciledDepItem {
        std::string symbol;
        std::string mangled_symbol;
        std::string library;
        std::string caller;
        std::string file;
        unsigned line{0};
    };

    struct ReconciledDepsResult {
        std::vector<ReconciledDepItem> confirmed;
        std::vector<ReconciledDepItem> eliminated_in_link;
        std::vector<std::string> binary_only;
    };

    // Parses output of `llvm-readelf -d --dyn-syms` / `readelf -d --dyn-syms`.
    [[nodiscard]] BinaryDependencyInfo parseReadelfDeps(std::string_view text);

    // Parses output of `otool -L` and `nm -u` (macOS Mach-O).
    [[nodiscard]] BinaryDependencyInfo parseMachODeps(std::string_view otool_text, std::string_view nm_text);

    // Extracts real DT_NEEDED / imported symbols from a compiled binary.
    [[nodiscard]] BinaryDependencyInfo extractBinaryDependencies(const std::filesystem::path &binary_path);

    // Cross-checks AST call-site candidates against actual linker imports.
    [[nodiscard]] ReconciledDepsResult reconcileExternalDeps(const std::vector<CallPatternRecord> &ast_calls,
                                                             const BinaryDependencyInfo &bin_deps);

} // namespace traceql
