#pragma once

#include <cstddef>
#include <filesystem>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace traceql {

    struct CallPatternRecord;

    struct ResolvedLibDeps {
        std::string soname;
        std::string resolved_path;
        std::vector<std::string> symbols; ///< Demangled names when available, otherwise raw.
    };

    struct BinaryDependencyInfo {
        bool tool_available{false};
        std::string tool_used;
        size_t internal_defined_count{0};
        std::vector<std::string> needed_libs;
        std::vector<std::string> imported_symbols;
        std::vector<ResolvedLibDeps> libs_by_name;
        std::vector<std::string> unused_libs;
        std::vector<std::string> unresolved_imports;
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

    // Demangles an Itanium C++ ABI symbol name when supported; returns raw otherwise.
    [[nodiscard]] std::string demangleSymbolIfPossible(std::string_view raw);

    // Parses output of `llvm-readelf -d --dyn-syms --wide` / `readelf -d --dyn-syms --wide`.
    [[nodiscard]] BinaryDependencyInfo parseReadelfDeps(std::string_view text);

    // Parses output of `ldd <binary>` into `soname -> resolved_path`.
    [[nodiscard]] std::unordered_map<std::string, std::string> parseLddPaths(std::string_view ldd_text);

    // Parses output of `otool -L` and `nm -u` (macOS Mach-O).
    [[nodiscard]] BinaryDependencyInfo parseMachODeps(std::string_view otool_text, std::string_view nm_text);

    // Groups `imported_symbols` by their defining `DT_NEEDED` library using `sym_to_lib`.
    void groupImportsByLibrary(BinaryDependencyInfo &info,
                               const std::unordered_map<std::string, std::string> &ldd_paths,
                               const std::unordered_map<std::string, std::string> &sym_to_lib);

    // Extracts real DT_NEEDED, imported symbols, and per-library bindings from a compiled binary.
    [[nodiscard]] BinaryDependencyInfo extractBinaryDependencies(const std::filesystem::path &binary_path);

    // Cross-checks AST call-site candidates against actual linker imports.
    [[nodiscard]] ReconciledDepsResult reconcileExternalDeps(const std::vector<CallPatternRecord> &ast_calls,
                                                             const BinaryDependencyInfo &bin_deps);

} // namespace traceql
