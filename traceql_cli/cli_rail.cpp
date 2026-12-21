#include "traceql_cli/cli_rail.h"
#if !defined(TRACEQL_HAS_CODEGEN_ANALYZER) || TRACEQL_HAS_CODEGEN_ANALYZER
#include "traceql_codegen/codegen_internal.h"
#include "traceql_interpose/interpose_config.h"
#include "traceql_interpose/interpose_verifier.h"
#endif

#include <iostream>
#include <unordered_map>

#include <algorithm>
#include <cmath>
#include <cstdlib>
#include <filesystem>
#include <iomanip>
#include <sstream>
#include <unistd.h>

namespace traceql {

    bool useCompactAnsiColors() noexcept {
        if (const char *no_color = std::getenv("NO_COLOR"); no_color != nullptr && no_color[0] != '\0') {
            return false;
        }
        return isatty(STDOUT_FILENO) != 0;
    }

    std::string renderRailBar(uint32_t score, bool ansi, size_t width) {
        const uint32_t clamped = std::min<uint32_t>(100U, score);
        const size_t filled =
            static_cast<size_t>(std::lround((static_cast<double>(clamped) / 100.0) * static_cast<double>(width)));
        std::string bar;
        bar.reserve(width + 16);
        bar.push_back('[');
        if (ansi) {
            bar += (clamped >= 85U) ? "\033[32m" : (clamped >= 60U ? "\033[33m" : "\033[31m");
        }
        for (size_t i = 0; i < width; ++i) {
            bar.push_back((i < filled) ? '#' : '.');
        }
        if (ansi) {
            bar += "\033[0m";
        }
        bar.push_back(']');
        return bar;
    }

    uint32_t computeWeightedDensityScore(const std::vector<PerfFinding> &findings, size_t scope_units,
                                         const ScoringConfig &sc) {
        if (findings.empty()) {
            return 100U;
        }
        double weighted_sum = 0.0;
        for (const auto &f : findings) {
            switch (f.severity) {
            case PerfSeverity::Critical:
                weighted_sum += sc.weight_critical;
                break;
            case PerfSeverity::High:
                weighted_sum += sc.weight_high;
                break;
            case PerfSeverity::Medium:
                weighted_sum += sc.weight_medium;
                break;
            case PerfSeverity::Low:
                weighted_sum += sc.weight_low;
                break;
            case PerfSeverity::Info:
                weighted_sum += sc.weight_info;
                break;
            }
        }
        const double weighted_density = weighted_sum / std::max(1.0, static_cast<double>(scope_units));
        return static_cast<uint32_t>(
            std::clamp<int>(static_cast<int>(std::lround(100.0 * std::exp(-sc.decay_factor * weighted_density))), 0,
                            100));
    }

    std::string formatRailRow(std::string_view label, uint32_t score, std::string_view status, std::string_view detail,
                              bool ansi, bool is_done) {
        std::ostringstream out;
        out << (is_done ? "\xe2\x94\x94\xe2\x94\x80 " : "\xe2\x94\x9c\xe2\x94\x80 ") << std::left << std::setw(8)
            << label << " " << std::right << std::setw(3) << score << "% " << renderRailBar(score, ansi, 10) << "  "
            << std::left << std::setw(7) << status;
        if (!detail.empty()) {
            out << "  " << detail;
        }
        out << "\n";
        return out.str();
    }

    RailStep makeFindingsRailStep(std::string label, const std::vector<PerfFinding> &findings, size_t scope_units,
                                  const ScoringConfig &sc, std::string_view clean_detail,
                                  std::string_view extra_suffix) {
        RailStep step;
        step.label = std::move(label);
        step.score = computeWeightedDensityScore(findings, scope_units, sc);
        if (findings.empty()) {
            step.status = "ok";
            step.detail = std::string(clean_detail) + std::string(extra_suffix);
            return step;
        }

        size_t err_count = 0;
        size_t warn_count = 0;
        size_t info_count = 0;
        const PerfFinding *top = nullptr;
        for (const auto &f : findings) {
            if (f.severity == PerfSeverity::Critical || f.severity == PerfSeverity::High) {
                ++err_count;
            } else if (f.severity == PerfSeverity::Medium) {
                ++warn_count;
            } else {
                ++info_count;
            }
            if (top == nullptr || static_cast<int>(f.severity) > static_cast<int>(top->severity) ||
                (f.severity == top->severity && f.impact_score > top->impact_score)) {
                top = &f;
            }
        }
        if (err_count > 0) {
            step.status = std::to_string(err_count) + " err";
        } else if (warn_count > 0) {
            step.status = std::to_string(warn_count) + " warn";
        } else {
            step.status = std::to_string(info_count) + " info";
        }

        std::ostringstream det;
        if (top != nullptr) {
            if (!top->file.empty()) {
                det << std::filesystem::path(top->file).filename().string();
                if (top->line > 0) {
                    det << ":" << top->line;
                }
                det << "  ";
            }
            det << top->rule_id;
        }
        det << extra_suffix;
        step.detail = det.str();
        return step;
    }

#if !defined(TRACEQL_HAS_CODEGEN_ANALYZER) || TRACEQL_HAS_CODEGEN_ANALYZER
    void printBinaryDepsDetail(const BinaryDependencyInfo &bin_deps, const ReconciledDepsResult &reconciled) {
        if (!bin_deps.tool_available || (bin_deps.needed_libs.empty() && bin_deps.imported_symbols.empty())) {
            return;
        }
        if (!bin_deps.libs_by_name.empty()) {
            std::unordered_map<std::string, std::string> sym_loc;
            for (const auto &c : reconciled.confirmed) {
                if (c.file.empty() || c.line == 0) {
                    continue;
                }
                const std::string loc = c.file + ":" + std::to_string(c.line);
                if (!c.symbol.empty()) {
                    sym_loc.emplace(c.symbol, loc);
                }
                if (!c.mangled_symbol.empty()) {
                    sym_loc.emplace(c.mangled_symbol, loc);
                }
            }
            if (bin_deps.internal_defined_count > 0) {
                std::cout << "\xe2\x94\x82   internal: " << bin_deps.internal_defined_count
                          << " defined funcs (.o / static)\n";
            }
            for (const auto &lib : bin_deps.libs_by_name) {
                const char *origin_tag =
                    (lib.origin == DepOrigin::ProjectShared) ? " [project]" : " [external]";
                std::cout << "\xe2\x94\x82   " << lib.soname << origin_tag;
                if (!lib.resolved_path.empty()) {
                    std::cout << " (" << lib.resolved_path << ")";
                }
                if (lib.symbols.empty()) {
                    std::cout << " — unused (0 direct imports, consider -Wl,--as-needed)\n";
                    continue;
                }
                std::cout << " — " << lib.symbols.size() << " symbol" << (lib.symbols.size() == 1 ? "" : "s") << ":\n";
                const size_t limit = std::min<size_t>(12, lib.symbols.size());
                std::cout << "\xe2\x94\x82     ";
                for (size_t i = 0; i < limit; ++i) {
                    if (i > 0) {
                        std::cout << ", ";
                    }
                    std::cout << lib.symbols[i];
                    if (auto lit = sym_loc.find(lib.symbols[i]); lit != sym_loc.end()) {
                        std::cout << " (" << lit->second << ")";
                    }
                }
                if (lib.symbols.size() > limit) {
                    std::cout << " (+" << (lib.symbols.size() - limit) << " more)";
                }
                std::cout << "\n";
            }
            if (!bin_deps.unresolved_imports.empty()) {
                const size_t limit = std::min<size_t>(12, bin_deps.unresolved_imports.size());
                std::cout << "\xe2\x94\x82   weak/unresolved — " << bin_deps.unresolved_imports.size() << " symbol"
                          << (bin_deps.unresolved_imports.size() == 1 ? "" : "s") << ":\n\xe2\x94\x82     ";
                for (size_t i = 0; i < limit; ++i) {
                    if (i > 0) {
                        std::cout << ", ";
                    }
                    std::cout << bin_deps.unresolved_imports[i];
                }
                if (bin_deps.unresolved_imports.size() > limit) {
                    std::cout << " (+" << (bin_deps.unresolved_imports.size() - limit) << " more)";
                }
                std::cout << "\n";
            }
        } else {
            if (!bin_deps.needed_libs.empty()) {
                std::cout << "\xe2\x94\x82   libs:    ";
                for (size_t i = 0; i < bin_deps.needed_libs.size(); ++i) {
                    if (i > 0) {
                        std::cout << ", ";
                    }
                    std::cout << bin_deps.needed_libs[i];
                }
                std::cout << "\n";
            }
            if (!bin_deps.imported_symbols.empty()) {
                const size_t limit = std::min<size_t>(12, bin_deps.imported_symbols.size());
                std::cout << "\xe2\x94\x82   imports: ";
                for (size_t i = 0; i < limit; ++i) {
                    if (i > 0) {
                        std::cout << ", ";
                    }
                    std::cout << bin_deps.imported_symbols[i];
                }
                if (bin_deps.imported_symbols.size() > limit) {
                    std::cout << " (+" << (bin_deps.imported_symbols.size() - limit) << " more)";
                }
                std::cout << "\n";
            }
        }
        if (!reconciled.confirmed.empty()) {
            const size_t limit = std::min<size_t>(10, reconciled.confirmed.size());
            std::cout << "\xe2\x94\x82   confirm: ";
            for (size_t i = 0; i < limit; ++i) {
                if (i > 0) {
                    std::cout << ", ";
                }
                const auto &c = reconciled.confirmed[i];
                std::cout << c.symbol;
                if (!c.file.empty() && c.line > 0) {
                    std::cout << " (" << c.file << ":" << c.line << ")";
                }
            }
            if (reconciled.confirmed.size() > limit) {
                std::cout << " (+" << (reconciled.confirmed.size() - limit) << " more)";
            }
            std::cout << "\n";
        }
        if (!reconciled.eliminated_in_link.empty()) {
            const size_t limit = std::min<size_t>(10, reconciled.eliminated_in_link.size());
            std::cout << "\xe2\x94\x82   dropped: ";
            for (size_t i = 0; i < limit; ++i) {
                if (i > 0) {
                    std::cout << ", ";
                }
                std::cout << reconciled.eliminated_in_link[i].symbol;
            }
            if (reconciled.eliminated_in_link.size() > limit) {
                std::cout << " (+" << (reconciled.eliminated_in_link.size() - limit) << " more)";
            }
            std::cout << "\n";
        }
    }

    void appendDepsJsonField(std::string &json_out, const BinaryDependencyInfo &bin_deps,
                             const ReconciledDepsResult &reconciled) {
        if (!bin_deps.tool_available) {
            return;
        }
        const size_t close = json_out.rfind('}');
        if (close != std::string::npos) {
            json_out.insert(close, ",\n  \"deps\": " + formatBinaryDepsJson(bin_deps, reconciled) + "\n");
        }
    }

    size_t runInterposeVerification(const std::string &config_path, const BinaryDependencyInfo &bin_deps,
                                    const std::filesystem::path &binary_path, ProgramReport &report) {
        InterposeConfig icfg;
        if (!config_path.empty()) {
            if (!icfg.loadFromFile(config_path)) {
                return 0;
            }
        } else {
            std::error_code ec;
            std::filesystem::path cur = std::filesystem::current_path(ec);
            for (int depth = 0; depth < 8 && !cur.empty(); ++depth) {
                const auto cand = cur / ".traceql.json";
                if (std::filesystem::is_regular_file(cand, ec)) {
                    if (!icfg.loadFromFile(cand)) {
                        return 0;
                    }
                    break;
                }
                if (cur == cur.parent_path()) {
                    break;
                }
                cur = cur.parent_path();
            }
        }
        if (!icfg.enabled || (icfg.verify.forbid_libs.empty() && icfg.verify.forbid_symbols.empty() &&
                              icfg.verify.require_symbols.empty())) {
            return 0;
        }

        // Collect defined symbols from the binary so `requireSymbols` works for linked provider .cpp files.
        std::vector<std::string> defined_syms;
        if (!icfg.verify.require_symbols.empty() && CodegenAnalyzer::isToolAvailable("nm")) {
            const std::string nm_out = codegen_detail::captureCommand(
                "nm --defined-only " + codegen_detail::shellQuote(binary_path.string()) + " 2>/dev/null");
            std::istringstream iss(nm_out);
            std::string line;
            while (std::getline(iss, line)) {
                std::istringstream row(line);
                std::string addr, type, sym;
                if (row >> addr >> type >> sym) {
                    defined_syms.push_back(std::move(sym));
                }
            }
        }

        std::vector<PerfFinding> vfindings =
            verifyBinaryInterposition(icfg.verify, bin_deps, binary_path.filename().string(), defined_syms);
        const size_t count = vfindings.size();
        for (auto &vf : vfindings) {
            report.perf_findings.push_back(std::move(vf));
        }
        return count;
    }
#endif

} // namespace traceql
