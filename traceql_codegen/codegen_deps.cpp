#include "traceql_codegen/codegen_deps.h"

#include "traceql_base/binary_symbol_parser.h"
#include "traceql_codegen/codegen_internal.h"
#include "traceql_patterns/call_pattern.h"

#include <algorithm>
#include <cstdlib>
#include <nlohmann/json.hpp>
#include <sstream>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#if defined(__GNUC__) || defined(__clang__)
#include <cxxabi.h>
#endif

namespace traceql {

    using namespace codegen_detail;

    namespace {

        void pushUnique(std::vector<std::string> &out, std::unordered_set<std::string> &seen, std::string value) {
            if (value.empty()) {
                return;
            }
            if (seen.insert(value).second) {
                out.push_back(std::move(value));
            }
        }

        // Strip ELF symbol version suffixes like "malloc@GLIBC_2.2.5" or "foo@@GLIBCXX_3.4".
        [[nodiscard]] std::string_view stripSymbolVersion(std::string_view sym) noexcept {
            const size_t at = sym.find('@');
            return (at == std::string_view::npos) ? sym : sym.substr(0, at);
        }

        [[nodiscard]] bool isHeaderInlineLabel(std::string_view lib) noexcept {
            return lib.rfind("header-inline", 0) == 0 || lib == "compiler-builtin";
        }

        [[nodiscard]] std::string extractBracketValue(std::string_view line) {
            const size_t lb = line.find('[');
            const size_t rb = line.find(']', lb == std::string_view::npos ? 0 : lb + 1);
            if (lb == std::string_view::npos || rb == std::string_view::npos || rb <= lb + 1) {
                return {};
            }
            return std::string(trimView(line.substr(lb + 1, rb - lb - 1)));
        }

        void indexExportsFromNm(const std::string &so_path, const std::string &soname,
                                std::unordered_map<std::string, std::string> &sym_to_lib) {
            if (!CodegenAnalyzer::isToolAvailable("nm")) {
                return;
            }
            const std::string out =
                captureCommand("nm -D --defined-only " + shellQuote(so_path) + " 2>/dev/null");
            std::istringstream iss(out);
            std::string line;
            while (std::getline(iss, line)) {
                std::istringstream row(line);
                std::string addr, type, sym;
                if (!(row >> addr >> type >> sym)) {
                    continue;
                }
                const std::string clean(stripSymbolVersion(sym));
                if (!clean.empty() && !sym_to_lib.contains(clean)) {
                    sym_to_lib.emplace(clean, soname);
                }
            }
        }

    } // namespace

    std::string demangleSymbolIfPossible(std::string_view raw) {
        if (raw.empty()) {
            return {};
        }
#if defined(__GNUC__) || defined(__clang__)
        if (raw.size() >= 2 && raw[0] == '_' && raw[1] == 'Z') {
            int status = 0;
            std::string null_term(raw);
            char *demangled = abi::__cxa_demangle(null_term.c_str(), nullptr, nullptr, &status);
            if (status == 0 && demangled != nullptr) {
                std::string out(demangled);
                std::free(demangled);
                return out;
            }
            if (demangled != nullptr) {
                std::free(demangled);
            }
        }
#endif
        return std::string(raw);
    }

    BinaryDependencyInfo parseReadelfDeps(std::string_view text) {
        BinaryDependencyInfo info;
        std::unordered_set<std::string> seen_libs;
        std::unordered_set<std::string> seen_syms;

        std::istringstream iss{std::string(text)};
        std::string line;
        while (std::getline(iss, line)) {
            if (line.find("(NEEDED)") != std::string::npos) {
                std::string lib = extractBracketValue(line);
                if (!lib.empty()) {
                    pushUnique(info.needed_libs, seen_libs, std::move(lib));
                }
                continue;
            }

            std::istringstream row(line);
            std::vector<std::string> tokens;
            std::string tok;
            while (row >> tok) {
                tokens.push_back(std::move(tok));
            }
            if (tokens.size() < 8) {
                continue;
            }
            if (tokens[6] == "UND") {
                // Weak undefined symbols (e.g. __gmon_start__, _ITM_*) are optional by ELF spec.
                if (tokens[4] == "WEAK") {
                    continue;
                }
                const std::string_view sym = stripSymbolVersion(tokens[7]);
                if (!sym.empty() && sym != "_") {
                    pushUnique(info.imported_symbols, seen_syms, std::string(sym));
                }
            } else if (tokens[3] == "FUNC" && tokens[6] != "ABS") {
                ++info.internal_defined_count;
            }
        }
        return info;
    }

    std::unordered_map<std::string, std::string> parseLddPaths(std::string_view ldd_text) {
        std::unordered_map<std::string, std::string> result;
        std::istringstream iss{std::string(ldd_text)};
        std::string line;
        while (std::getline(iss, line)) {
            const size_t arrow = line.find("=>");
            if (arrow == std::string::npos) {
                continue;
            }
            const std::string_view sv(line);
            const std::string_view soname = trimView(sv.substr(0, arrow));
            std::string_view rhs = trimView(sv.substr(arrow + 2));
            const size_t sp = rhs.find(' ');
            if (sp != std::string_view::npos) {
                rhs = rhs.substr(0, sp);
            }
            if (!soname.empty() && !rhs.empty() && rhs.front() == '/') {
                result.emplace(std::string(soname), std::string(rhs));
            }
        }
        return result;
    }

    BinaryDependencyInfo parseMachODeps(std::string_view otool_text, std::string_view nm_text) {
        BinaryDependencyInfo info;
        std::unordered_set<std::string> seen_libs;
        std::unordered_set<std::string> seen_syms;

        {
            std::istringstream iss{std::string(otool_text)};
            std::string line;
            bool first = true;
            while (std::getline(iss, line)) {
                if (first) {
                    first = false;
                    continue;
                }
                const std::string_view trimmed = trimView(line);
                if (trimmed.empty()) {
                    continue;
                }
                const size_t sp = trimmed.find(' ');
                const std::string_view lib = (sp == std::string_view::npos) ? trimmed : trimmed.substr(0, sp);
                pushUnique(info.needed_libs, seen_libs, std::string(lib));
            }
        }
        {
            std::istringstream iss{std::string(nm_text)};
            std::string line;
            while (std::getline(iss, line)) {
                std::string_view sym = trimView(line);
                if (sym.size() > 1 && sym[0] == '_') {
                    sym.remove_prefix(1);
                }
                pushUnique(info.imported_symbols, seen_syms, std::string(sym));
            }
        }
        return info;
    }

    BinaryDependencyInfo parsePeDeps(std::string_view objdump_text) {
        BinaryDependencyInfo info;
        std::unordered_set<std::string> seen_libs;
        std::unordered_set<std::string> seen_syms;
        std::string current_dll;
        ResolvedLibDeps *current_lib = nullptr;

        std::istringstream iss{std::string(objdump_text)};
        std::string line;
        while (std::getline(iss, line)) {
            const std::string_view sv = trimView(line);
            if (sv.rfind("DLL Name:", 0) == 0) {
                current_dll = std::string(trimView(sv.substr(9)));
                if (!current_dll.empty()) {
                    pushUnique(info.needed_libs, seen_libs, current_dll);
                    ResolvedLibDeps entry;
                    entry.soname = current_dll;
                    info.libs_by_name.push_back(std::move(entry));
                    current_lib = &info.libs_by_name.back();
                } else {
                    current_lib = nullptr;
                }
                continue;
            }
            if (current_lib == nullptr || sv.empty()) {
                continue;
            }
            // llvm-objdump -p import line format:
            //   <hint/ord>  <name>  (or 0x... 0x... <name>)
            if (sv.find("vma:") != std::string_view::npos || sv.find("Hint/Ord") != std::string_view::npos ||
                sv.find("Member") != std::string_view::npos || sv.find("Import Lookup") != std::string_view::npos ||
                sv.find("Import Address") != std::string_view::npos) {
                continue;
            }
            std::istringstream row{std::string(sv)};
            std::vector<std::string> tokens;
            std::string tok;
            while (row >> tok) {
                tokens.push_back(std::move(tok));
            }
            if (tokens.size() >= 2 && std::isdigit(static_cast<unsigned char>(tokens[0][0]))) {
                const std::string &sym = tokens.back();
                if (!sym.empty() && sym != "<none>" && sym.front() != '<') {
                    const std::string dem = demangleSymbolIfPossible(sym);
                    pushUnique(info.imported_symbols, seen_syms, sym);
                    current_lib->symbols.push_back(dem);
                }
            }
        }
        return info;
    }

    void groupImportsByLibrary(BinaryDependencyInfo &info,
                               const std::unordered_map<std::string, std::string> &ldd_paths,
                               const std::unordered_map<std::string, std::string> &sym_to_lib) {
        info.libs_by_name.clear();
        info.unused_libs.clear();
        info.unresolved_imports.clear();

        std::unordered_map<std::string, size_t> lib_index;
        info.libs_by_name.reserve(info.needed_libs.size());
        for (const std::string &soname : info.needed_libs) {
            ResolvedLibDeps entry;
            entry.soname = soname;
            if (auto it = ldd_paths.find(soname); it != ldd_paths.end()) {
                entry.resolved_path = it->second;
            }
            lib_index.emplace(soname, info.libs_by_name.size());
            info.libs_by_name.push_back(std::move(entry));
        }

        for (const std::string &sym : info.imported_symbols) {
            const std::string clean(stripSymbolVersion(sym));
            auto it = sym_to_lib.find(clean);
            if (it == sym_to_lib.end()) {
                info.unresolved_imports.push_back(demangleSymbolIfPossible(clean));
                continue;
            }
            auto lib_it = lib_index.find(it->second);
            if (lib_it == lib_index.end()) {
                info.unresolved_imports.push_back(demangleSymbolIfPossible(clean));
                continue;
            }
            info.libs_by_name[lib_it->second].symbols.push_back(demangleSymbolIfPossible(clean));
        }

        for (const auto &entry : info.libs_by_name) {
            if (entry.symbols.empty()) {
                info.unused_libs.push_back(entry.soname);
            }
        }
    }

    void classifyLibOrigins(BinaryDependencyInfo &info, const std::filesystem::path &project_build_dir) {
        info.project_lib_count = 0;
        info.external_lib_count = 0;
        info.external_import_count = 0;

        std::string canonical_build_prefix;
        if (!project_build_dir.empty()) {
            std::error_code ec;
            const std::filesystem::path norm = std::filesystem::weakly_canonical(project_build_dir, ec);
            if (!ec) {
                canonical_build_prefix = norm.generic_string();
                if (!canonical_build_prefix.empty() && canonical_build_prefix.back() != '/') {
                    canonical_build_prefix.push_back('/');
                }
            }
        }

        for (auto &lib : info.libs_by_name) {
            bool is_project = false;
            if (!canonical_build_prefix.empty() && !lib.resolved_path.empty()) {
                std::error_code ec;
                const std::string lib_norm = std::filesystem::weakly_canonical(lib.resolved_path, ec).generic_string();
                if (!ec && lib_norm.rfind(canonical_build_prefix, 0) == 0) {
                    is_project = true;
                }
            }
            if (is_project) {
                lib.origin = DepOrigin::ProjectShared;
                ++info.project_lib_count;
            } else {
                lib.origin = DepOrigin::External;
                ++info.external_lib_count;
                info.external_import_count += lib.symbols.size();
            }
        }
    }

    BinaryDependencyInfo extractBinaryDependencies(const std::filesystem::path &binary_path,
                                                   const std::filesystem::path &project_build_dir) {
        BinaryDependencyInfo info;
        const std::string quoted_bin = shellQuote(binary_path.string());

        for (std::string_view tool : {"llvm-readelf", "readelf"}) {
            if (CodegenAnalyzer::isToolAvailable(tool)) {
                const std::string out =
                    captureCommand(std::string(tool) + " -d --dyn-syms --wide " + quoted_bin + " 2>/dev/null");
                info = parseReadelfDeps(out);
                info.tool_available = true;
                info.tool_used = std::string(tool);

                std::unordered_map<std::string, std::string> ldd_paths;
                if (CodegenAnalyzer::isToolAvailable("ldd")) {
                    ldd_paths = parseLddPaths(captureCommand("ldd " + quoted_bin + " 2>/dev/null"));
                }

                std::unordered_map<std::string, std::string> sym_to_lib;
                for (const std::string &soname : info.needed_libs) {
                    auto pit = ldd_paths.find(soname);
                    if (pit == ldd_paths.end()) {
                        continue;
                    }
                    std::vector<std::string> exports;
                    std::string parsed_soname;
                    if (parseElfExports(pit->second, exports, parsed_soname) && !exports.empty()) {
                        for (const std::string &sym : exports) {
                            const std::string clean(stripSymbolVersion(sym));
                            if (!clean.empty() && !sym_to_lib.contains(clean)) {
                                sym_to_lib.emplace(clean, soname);
                            }
                        }
                    } else {
                        indexExportsFromNm(pit->second, soname, sym_to_lib);
                    }
                }
                groupImportsByLibrary(info, ldd_paths, sym_to_lib);
                classifyLibOrigins(info, project_build_dir);
                return info;
            }
        }

        if (CodegenAnalyzer::isToolAvailable("otool") && CodegenAnalyzer::isToolAvailable("nm")) {
            const std::string otool_out = captureCommand("otool -L " + quoted_bin + " 2>/dev/null");
            const std::string nm_out = captureCommand("nm -u " + quoted_bin + " 2>/dev/null");
            info = parseMachODeps(otool_out, nm_out);
            info.tool_available = true;
            info.tool_used = "otool+nm";
            return info;
        }

        if (CodegenAnalyzer::isToolAvailable("llvm-objdump")) {
            const std::string out = captureCommand("llvm-objdump -p " + quoted_bin + " 2>/dev/null");
            if (out.find("DLL Name:") != std::string::npos) {
                info = parsePeDeps(out);
                info.tool_available = true;
                info.tool_used = "llvm-objdump";
                classifyLibOrigins(info, project_build_dir);
                return info;
            }
        }

        return info;
    }

    ReconciledDepsResult reconcileExternalDeps(const std::vector<CallPatternRecord> &ast_calls,
                                               const BinaryDependencyInfo &bin_deps) {
        ReconciledDepsResult result;
        std::unordered_set<std::string> bin_syms;
        bin_syms.reserve(bin_deps.imported_symbols.size() * 2 + 1);
        for (const std::string &sym : bin_deps.imported_symbols) {
            bin_syms.insert(sym);
            bin_syms.insert(std::string(stripSymbolVersion(sym)));
        }

        std::unordered_set<std::string> matched_bin_syms;
        std::unordered_set<std::string> seen_ast_keys;

        for (const CallPatternRecord &rec : ast_calls) {
            if (rec.is_intra_tu_call || isHeaderInlineLabel(rec.library)) {
                continue;
            }
            const std::string key = !rec.mangled_symbol.empty() ? rec.mangled_symbol : rec.symbol;
            if (key.empty()) {
                continue;
            }

            ReconciledDepItem item;
            item.symbol = rec.symbol;
            item.mangled_symbol = rec.mangled_symbol;
            item.library = rec.library;
            item.caller = rec.caller_function;
            item.file = rec.source_file;
            item.line = rec.line;

            const bool matched_mangled = !rec.mangled_symbol.empty() && bin_syms.contains(rec.mangled_symbol);
            const bool matched_plain = !rec.symbol.empty() && bin_syms.contains(rec.symbol);
            if (matched_mangled || matched_plain) {
                if (matched_mangled) {
                    matched_bin_syms.insert(rec.mangled_symbol);
                }
                if (matched_plain) {
                    matched_bin_syms.insert(rec.symbol);
                }
                if (seen_ast_keys.insert("C|" + key + "|" + rec.source_file + ":" + std::to_string(rec.line)).second) {
                    result.confirmed.push_back(std::move(item));
                }
            } else {
                if (seen_ast_keys.insert("E|" + key).second) {
                    result.eliminated_in_link.push_back(std::move(item));
                }
            }
        }

        for (const std::string &sym : bin_deps.imported_symbols) {
            const std::string stripped(stripSymbolVersion(sym));
            if (!matched_bin_syms.contains(sym) && !matched_bin_syms.contains(stripped)) {
                result.binary_only.push_back(sym);
            }
        }
        return result;
    }

    std::string formatBinaryDepsJson(const BinaryDependencyInfo &info, const ReconciledDepsResult &reconciled) {
        nlohmann::json libs_arr = nlohmann::json::array();
        for (const auto &lib : info.libs_by_name) {
            libs_arr.push_back({
                {"soname", lib.soname},
                {"resolved_path", lib.resolved_path},
                {"origin", lib.origin == DepOrigin::ProjectShared ? "project" : "external"},
                {"unused", lib.symbols.empty()},
                {"symbols", lib.symbols},
            });
        }
        nlohmann::json confirmed_arr = nlohmann::json::array();
        for (const auto &c : reconciled.confirmed) {
            confirmed_arr.push_back({
                {"symbol", c.symbol},
                {"mangled_symbol", c.mangled_symbol},
                {"library", c.library},
                {"file", c.file},
                {"line", c.line},
            });
        }
        nlohmann::json doc = {
            {"tool_used", info.tool_used},
            {"internal_defined_count", info.internal_defined_count},
            {"project_lib_count", info.project_lib_count},
            {"external_lib_count", info.external_lib_count},
            {"external_import_count", info.external_import_count},
            {"needed_libs", info.needed_libs},
            {"unused_libs", info.unused_libs},
            {"unresolved_imports", info.unresolved_imports},
            {"libraries", std::move(libs_arr)},
            {"ast_confirmed", std::move(confirmed_arr)},
            {"ast_dropped_count", reconciled.eliminated_in_link.size()},
        };
        return doc.dump(2);
    }

} // namespace traceql
