#include "traceql_codegen/codegen_deps.h"

#include "traceql_codegen/codegen_internal.h"
#include "traceql_patterns/call_pattern.h"

#include <algorithm>
#include <sstream>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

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

    } // namespace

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

            // Dynamic symbol table row:
            //   12: 0000000000000000 0 FUNC GLOBAL DEFAULT UND malloc@GLIBC_2.2.5 (2)
            if (line.find(" UND ") == std::string::npos) {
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
            if (tokens[6] != "UND") {
                continue;
            }
            const std::string_view sym = stripSymbolVersion(tokens[7]);
            if (sym.empty() || sym == "_") {
                continue;
            }
            pushUnique(info.imported_symbols, seen_syms, std::string(sym));
        }
        return info;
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

    BinaryDependencyInfo extractBinaryDependencies(const std::filesystem::path &binary_path) {
        BinaryDependencyInfo info;
        const std::string quoted_bin = shellQuote(binary_path.string());

        for (std::string_view tool : {"llvm-readelf", "readelf"}) {
            if (CodegenAnalyzer::isToolAvailable(tool)) {
                const std::string out =
                    captureCommand(std::string(tool) + " -d --dyn-syms --wide " + quoted_bin + " 2>/dev/null");
                info = parseReadelfDeps(out);
                info.tool_available = true;
                info.tool_used = std::string(tool);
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

} // namespace traceql
