#include "traceql_analysis/perf_analyzer.h"

#include <algorithm>
#include <cmath>
#if !defined(_WIN32)
#include <unistd.h>
#endif
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <nlohmann/json.hpp>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace traceql {

    namespace {
        std::string formatDelta(int64_t delta) {
            if (delta > 0) {
                return "+" + std::to_string(delta);
            }
            return std::to_string(delta);
        }
    } // namespace

    namespace {

        bool useAnsiColors() noexcept {
            if (const char *no_color = std::getenv("NO_COLOR"); no_color != nullptr && no_color[0] != '\0') {
                return false;
            }
#if defined(_WIN32)
            return false;
#else
            return isatty(STDOUT_FILENO) != 0;
#endif
        }

        std::string renderBar(uint32_t score, bool ansi, size_t width = 10) {
            const uint32_t clamped = std::min<uint32_t>(100U, score);
            const size_t filled =
                static_cast<size_t>(std::lround((static_cast<double>(clamped) / 100.0) * static_cast<double>(width)));
            std::string bar = "[";
            if (ansi) {
                bar += (clamped >= 85U) ? "\033[32m" : (clamped >= 60U ? "\033[33m" : "\033[31m");
            }
            for (size_t i = 0; i < width; ++i) {
                bar += (i < filled) ? '#' : '.';
            }
            if (ansi) {
                bar += "\033[0m";
            }
            bar += "]";
            return bar;
        }

        std::string ruleDisableHint(std::string_view rule_id) {
            const size_t slash = rule_id.find('/');
            if (slash == std::string_view::npos) {
                return std::string("-Wno-") + std::string(rule_id);
            }
            return std::string("-Wno-") + std::string(rule_id.substr(0, slash + 1)) + "*";
        }

        void writeRailBarRow(std::ostringstream &out, std::string_view branch, std::string_view label, uint32_t score,
                             bool ansi, std::string_view status, std::string_view extra = {}) {
            out << branch << " " << std::left << std::setw(9) << label << " " << std::right << std::setw(3) << score
                << "% " << renderBar(score, ansi) << "  " << std::left << std::setw(7) << status;
            if (!extra.empty()) {
                out << " " << extra;
            }
            out << "\n";
        }

    } // namespace

    std::string PerfAnalyzer::toTerminalReport(const ProgramReport &report, size_t top_n) {
        const bool ansi = useAnsiColors();
        const char *c_bold = ansi ? "\033[1m" : "";
        const char *c_dim = ansi ? "\033[2m" : "";
        const char *c_reset = ansi ? "\033[0m" : "";
        const char *c_red = ansi ? "\033[31m" : "";
        const char *c_yellow = ansi ? "\033[33m" : "";
        const char *c_cyan = ansi ? "\033[36m" : "";

        size_t actionable = 0;
        size_t advisory = 0;
        for (const auto &f : report.perf_findings) {
            if (f.severity == PerfSeverity::Critical || f.severity == PerfSeverity::High ||
                f.severity == PerfSeverity::Medium) {
                ++actionable;
            } else {
                ++advisory;
            }
        }

        std::ostringstream out;
        out << "\n" << c_dim << "┌" << c_reset << " " << c_bold << "traceql " << report.project_name << c_reset;
        if (report.total_tus > 0 || report.total_functions > 0) {
            out << "  " << c_dim << "(" << report.total_tus << " TUs, " << report.total_functions << " funcs, "
                << report.total_structs << " structs)" << c_reset;
        }
        out << "\n";

        if (report.total_tus > 0 || report.total_functions > 0) {
            writeRailBarRow(out, "├─", "cache", report.sub_scores.cache_locality, ansi,
                            report.sub_scores.cache_locality >= 85 ? "ok" : "warn");
            writeRailBarRow(out, "├─", "branch", report.sub_scores.branch_predictability, ansi,
                            report.sub_scores.branch_predictability >= 85 ? "ok" : "warn");
            writeRailBarRow(out, "├─", "alloc", report.sub_scores.hot_path_alloc_safety, ansi,
                            report.sub_scores.hot_path_alloc_safety >= 85 ? "ok" : "warn");
            writeRailBarRow(out, "├─", "locks", report.sub_scores.concurrency_locks, ansi,
                            report.sub_scores.concurrency_locks >= 85 ? "ok" : "warn");
            writeRailBarRow(out, "├─", "security", report.sub_scores.behavioral_security, ansi,
                            report.sub_scores.behavioral_security >= 85 ? "ok" : "warn");
            std::ostringstream cov_extra;
            cov_extra << std::fixed << std::setprecision(0) << report.trace_coverage_pct << "% traced";
            writeRailBarRow(out, "├─", "coverage", report.sub_scores.trace_coverage, ansi,
                            report.sub_scores.trace_coverage >= 85 ? "ok" : "warn", cov_extra.str());
        }

        const size_t perf_limit = std::min(top_n, report.perf_findings.size());
        if (perf_limit > 0) {
            for (size_t i = 0; i < perf_limit; ++i) {
                const auto &f = report.perf_findings[i];
                const char *sev_color =
                    (f.severity == PerfSeverity::Critical || f.severity == PerfSeverity::High)
                        ? c_red
                        : (f.severity == PerfSeverity::Medium ? c_yellow : c_cyan);
                out << "│   " << sev_color << "! [" << perfSeverityName(f.severity) << "]" << c_reset << " " << c_bold
                    << f.rule_id << c_reset;
                if (!f.file.empty()) {
                    out << "  " << c_dim << f.file << ":" << f.line << c_reset;
                }
                out << "\n";
                if (!f.detail.empty()) {
                    out << "│     " << f.detail << "\n";
                }
                if (!f.recommendation.empty()) {
                    out << "│     " << c_dim << "fix: " << f.recommendation << "  (" << ruleDisableHint(f.rule_id)
                        << ")" << c_reset << "\n";
                }
            }
        }

        const size_t beh_limit = std::min<size_t>(5, report.behavior_findings.size());
        if (beh_limit > 0) {
            for (size_t i = 0; i < beh_limit; ++i) {
                const auto &b = report.behavior_findings[i];
                out << "│   " << c_red << "! [" << b.severity << "]" << c_reset << " " << c_bold << b.rule_id << c_reset
                    << "  " << b.title << " " << c_dim << "(risk=" << b.risk_score << ", caller=" << b.caller << ")"
                    << c_reset << "\n";
            }
        }

        std::ostringstream total_extra;
        if (report.perf_findings.empty() && report.behavior_findings.empty()) {
            total_extra << "clean";
        } else {
            total_extra << actionable << " actionable, " << advisory << " advisory";
            if (!report.behavior_findings.empty()) {
                total_extra << ", " << report.behavior_findings.size() << " security";
            }
        }
        const char *done_status = (actionable == 0 && report.behavior_findings.empty()) ? "ok" : "warn";
        writeRailBarRow(out, "└─", "done", report.overall_score, ansi, done_status, total_extra.str());
        out << "\n";
        return out.str();
    }

    std::string PerfAnalyzer::toCompareReport(const ProgramReport &curr, const std::string &prev_report_json_path) {
        std::ifstream in(prev_report_json_path, std::ios::binary);
        if (!in.is_open()) {
            return "[traceql] compare: unable to open previous report: " + prev_report_json_path + "\n";
        }
        std::ostringstream ss;
        ss << in.rdbuf();
        const nlohmann::json prev = nlohmann::json::parse(ss.str(), nullptr, false);
        if (prev.is_discarded() || !prev.is_object()) {
            return "[traceql] compare: invalid JSON in previous report: " + prev_report_json_path + "\n";
        }

        const uint32_t prev_overall = prev.value("overall_score", 0U);
        const std::string prev_grade = prev.value("grade", std::string("?"));
        const nlohmann::json prev_sub =
            (prev.contains("sub_scores") && prev["sub_scores"].is_object()) ? prev["sub_scores"] : nlohmann::json::object();

        const uint32_t prev_cache = prev_sub.value("cache_locality", 0U);
        const uint32_t prev_branch = prev_sub.value("branch_predictability", 0U);
        const uint32_t prev_alloc = prev_sub.value("hot_path_alloc_safety", 0U);
        const uint32_t prev_sec = prev_sub.value("behavioral_security", 0U);
        const uint32_t prev_lock = prev_sub.value("concurrency_locks", 0U);
        const uint32_t prev_trace = prev_sub.value("trace_coverage", 0U);

        const size_t prev_perf_cnt =
            (prev.contains("perf_findings") && prev["perf_findings"].is_array()) ? prev["perf_findings"].size() : 0U;
        const size_t prev_beh_cnt =
            (prev.contains("behavior_findings") && prev["behavior_findings"].is_array()) ? prev["behavior_findings"].size() : 0U;

        const auto deltaU32 = [&](uint32_t c, uint32_t p) {
            return formatDelta(static_cast<int64_t>(c) - static_cast<int64_t>(p));
        };
        const auto deltaSz = [&](size_t c, size_t p) {
            return formatDelta(static_cast<int64_t>(c) - static_cast<int64_t>(p));
        };

        std::ostringstream out;
        out << "\n----------------------------------------------------------------------\n";
        out << "  TraceQL Report Delta vs " << prev_report_json_path << "\n";
        out << "----------------------------------------------------------------------\n";
        out << "  Overall Score : " << prev_overall << " (" << prev_grade << ") -> " << curr.overall_score << " ("
            << curr.grade << ")  [" << deltaU32(curr.overall_score, prev_overall) << "]\n";
        out << "  Sub-Scores:\n";
        out << "    Cache & L1/L3 Locality : " << std::setw(3) << prev_cache << " -> " << std::setw(3)
            << curr.sub_scores.cache_locality << "  (" << deltaU32(curr.sub_scores.cache_locality, prev_cache) << ")\n";
        out << "    Branch Predictability  : " << std::setw(3) << prev_branch << " -> " << std::setw(3)
            << curr.sub_scores.branch_predictability << "  ("
            << deltaU32(curr.sub_scores.branch_predictability, prev_branch) << ")\n";
        out << "    Hot-Path Alloc Safety  : " << std::setw(3) << prev_alloc << " -> " << std::setw(3)
            << curr.sub_scores.hot_path_alloc_safety << "  ("
            << deltaU32(curr.sub_scores.hot_path_alloc_safety, prev_alloc) << ")\n";
        out << "    Behavioral & Taint Risk: " << std::setw(3) << prev_sec << " -> " << std::setw(3)
            << curr.sub_scores.behavioral_security << "  (" << deltaU32(curr.sub_scores.behavioral_security, prev_sec)
            << ")\n";
        out << "    Concurrency & Locks    : " << std::setw(3) << prev_lock << " -> " << std::setw(3)
            << curr.sub_scores.concurrency_locks << "  (" << deltaU32(curr.sub_scores.concurrency_locks, prev_lock)
            << ")\n";
        out << "    Trace Coverage         : " << std::setw(3) << prev_trace << " -> " << std::setw(3)
            << curr.sub_scores.trace_coverage << "  (" << deltaU32(curr.sub_scores.trace_coverage, prev_trace) << ")\n";
        out << "  Findings:\n";
        out << "    Hardware / Perf        : " << prev_perf_cnt << " -> " << curr.perf_findings.size() << "  ("
            << deltaSz(curr.perf_findings.size(), prev_perf_cnt) << ")\n";
        out << "    Behavioral / Security  : " << prev_beh_cnt << " -> " << curr.behavior_findings.size() << "  ("
            << deltaSz(curr.behavior_findings.size(), prev_beh_cnt) << ")\n";
        out << "======================================================================\n";
        return out.str();
    }

    std::string PerfAnalyzer::toJsonReport(const ProgramReport &report) {
        nlohmann::json perf_arr = nlohmann::json::array();
        for (const auto &f : report.perf_findings) {
            perf_arr.push_back(f.toJson());
        }
        nlohmann::json structs_arr = nlohmann::json::array();
        for (const auto &s : report.worst_structs) {
            structs_arr.push_back(s.toJson());
        }
        nlohmann::json funcs_arr = nlohmann::json::array();
        for (const auto &fn : report.hot_functions) {
            funcs_arr.push_back(fn.toJson());
        }
        nlohmann::json beh_arr = nlohmann::json::array();
        for (const auto &b : report.behavior_findings) {
            beh_arr.push_back({
                {"rule_id", b.rule_id},
                {"title", b.title},
                {"severity", b.severity},
                {"caller", b.caller},
                {"file", b.file},
                {"line", b.line},
                {"risk_score", b.risk_score},
                {"indicators", b.indicators},
            });
        }

        const nlohmann::json doc = {
            {"project_name", report.project_name},
            {"overall_score", report.overall_score},
            {"grade", report.grade},
            {"summary",
             {
                 {"total_tus", report.total_tus},
                 {"total_functions", report.total_functions},
                 {"total_structs", report.total_structs},
                 {"traced_functions", report.traced_functions},
                 {"total_calls", report.total_calls},
                 {"trace_coverage_pct", report.trace_coverage_pct},
             }},
            {"sub_scores",
             {
                 {"cache_locality", report.sub_scores.cache_locality},
                 {"branch_predictability", report.sub_scores.branch_predictability},
                 {"hot_path_alloc_safety", report.sub_scores.hot_path_alloc_safety},
                 {"behavioral_security", report.sub_scores.behavioral_security},
                 {"concurrency_locks", report.sub_scores.concurrency_locks},
                 {"trace_coverage", report.sub_scores.trace_coverage},
             }},
            {"perf_findings", std::move(perf_arr)},
            {"worst_structs", std::move(structs_arr)},
            {"hot_functions", std::move(funcs_arr)},
            {"behavior_findings", std::move(beh_arr)},
        };
        return doc.dump(2);
    }

    std::string PerfAnalyzer::toMarkdownReport(const ProgramReport &report) {
        std::ostringstream out;
        out << "# TraceQL Program Analysis Report: `" << report.project_name << "`\n\n";
        out << "**Overall Score:** **" << report.overall_score << "/100** (Grade **" << report.grade << "**)\n\n";
        out << "- **TUs analyzed:** " << report.total_tus << "\n";
        out << "- **Functions analyzed:** " << report.total_functions << " (" << report.traced_functions
            << " traced, " << std::fixed << std::setprecision(1) << report.trace_coverage_pct
            << "% hot coverage)\n";
        out << "- **Structs audited:** " << report.total_structs << "\n";
        out << "- **Call sites:** " << report.total_calls << "\n\n";

        out << "## Sub-Scores\n\n";
        out << "| Axis | Score |\n|---|---|\n";
        out << "| Cache & L1/L3 Locality | " << report.sub_scores.cache_locality << " / 100 |\n";
        out << "| Branch Predictability | " << report.sub_scores.branch_predictability << " / 100 |\n";
        out << "| Hot-Path Alloc Safety | " << report.sub_scores.hot_path_alloc_safety << " / 100 |\n";
        out << "| Behavioral & Taint Risk | " << report.sub_scores.behavioral_security << " / 100 |\n";
        out << "| Concurrency & Locks | " << report.sub_scores.concurrency_locks << " / 100 |\n";
        out << "| Trace Coverage | " << report.sub_scores.trace_coverage << " / 100 |\n\n";

        if (!report.perf_findings.empty()) {
            out << "## Hardware & Performance Findings (" << report.perf_findings.size() << ")\n\n";
            out << "| Severity | Rule | Symbol / Type | Location | Detail |\n|---|---|---|---|---|\n";
            const size_t limit = std::min<size_t>(50, report.perf_findings.size());
            for (size_t i = 0; i < limit; ++i) {
                const auto &f = report.perf_findings[i];
                out << "| " << perfSeverityName(f.severity) << " | `" << f.rule_id << "` | `"
                    << f.function_or_type << "` | `" << f.file << ":" << f.line << "` | " << f.detail << " |\n";
            }
            out << "\n";
        }
        return out.str();
    }

    std::string PerfAnalyzer::toSarifReport(const ProgramReport &report) {
        nlohmann::json results = nlohmann::json::array();
        for (const auto &f : report.perf_findings) {
            std::string level = "warning";
            if (f.severity == PerfSeverity::Critical || f.severity == PerfSeverity::High) {
                level = "error";
            } else if (f.severity == PerfSeverity::Info || f.severity == PerfSeverity::Low) {
                level = "note";
            }
            results.push_back({
                {"ruleId", f.rule_id},
                {"level", level},
                {"message", {{"text", f.title + ": " + f.detail}}},
                {"locations",
                 nlohmann::json::array({{
                     {"physicalLocation",
                      {{"artifactLocation", {{"uri", f.file}}},
                       {"region", {{"startLine", std::max(1U, f.line)}, {"startColumn", std::max(1U, f.column)}}}}},
                 }})},
            });
        }
        const nlohmann::json sarif = {
            {"version", "2.1.0"},
            {"$schema", "https://json.schemastore.org/sarif-2.1.0.json"},
            {"runs",
             nlohmann::json::array({{
                 {"tool", {{"driver", {{"name", "TraceQL"}, {"version", "2.0.0"}}}}},
                 {"results", std::move(results)},
             }})},
        };
        return sarif.dump(2);
    }

    std::string PerfAnalyzer::generateUnifiedPatch(const ProgramReport &report) {
        std::map<std::string, std::vector<FixItEdit>> edits_by_file;
        for (const PerfFinding &pf : report.perf_findings) {
            for (const FixItEdit &fx : pf.fixits) {
                if (fx.file.empty() || fx.line == 0 || fx.find_text.empty() || fx.find_text == fx.replace_text) {
                    continue;
                }
                edits_by_file[fx.file].push_back(fx);
            }
        }

        std::ostringstream out;
        for (auto &[file_path, edits] : edits_by_file) {
            std::ifstream ifs(file_path);
            if (!ifs.is_open()) {
                continue;
            }
            std::vector<std::string> lines;
            std::string line_buf;
            while (std::getline(ifs, line_buf)) {
                lines.push_back(std::move(line_buf));
            }
            if (lines.empty()) {
                continue;
            }

            std::sort(edits.begin(), edits.end(), [](const FixItEdit &a, const FixItEdit &b) {
                if (a.line != b.line) {
                    return a.line < b.line;
                }
                if (a.find_text != b.find_text) {
                    return a.find_text < b.find_text;
                }
                return a.replace_text < b.replace_text;
            });

            std::map<size_t, std::string> replaced_lines;
            for (const FixItEdit &fx : edits) {
                if (fx.line == 0 || fx.line > lines.size()) {
                    continue;
                }
                const size_t idx = static_cast<size_t>(fx.line - 1);
                if (replaced_lines.find(idx) != replaced_lines.end()) {
                    continue;
                }
                const std::string &orig = lines[idx];
                if (!fx.replace_text.empty() && orig.find(fx.replace_text) != std::string::npos) {
                    continue;
                }
                const size_t pos = orig.find(fx.find_text);
                if (pos == std::string::npos) {
                    continue;
                }
                if (orig.find(fx.find_text, pos + 1) != std::string::npos) {
                    continue;
                }
                std::string updated = orig;
                updated.replace(pos, fx.find_text.size(), fx.replace_text);
                replaced_lines.emplace(idx, std::move(updated));
            }

            if (replaced_lines.empty()) {
                continue;
            }

            out << "--- a/" << file_path << "\n";
            out << "+++ b/" << file_path << "\n";

            struct HunkRange {
                size_t start;
                size_t end;
            };
            std::vector<HunkRange> hunks;
            for (const auto &[idx, _] : replaced_lines) {
                const size_t ctx_start = (idx >= 2) ? (idx - 2) : 0;
                const size_t ctx_end = std::min(lines.size(), idx + 3);
                if (!hunks.empty() && ctx_start <= hunks.back().end) {
                    hunks.back().end = std::max(hunks.back().end, ctx_end);
                } else {
                    hunks.push_back({ctx_start, ctx_end});
                }
            }

            for (const HunkRange &h : hunks) {
                const size_t count = h.end - h.start;
                out << "@@ -" << (h.start + 1) << "," << count << " +" << (h.start + 1) << "," << count << " @@\n";
                for (size_t i = h.start; i < h.end; ++i) {
                    const auto it = replaced_lines.find(i);
                    if (it != replaced_lines.end()) {
                        out << "-" << lines[i] << "\n";
                        out << "+" << it->second << "\n";
                    } else {
                        out << " " << lines[i] << "\n";
                    }
                }
            }
        }
        return out.str();
    }

    size_t PerfAnalyzer::applyFixIts(const ProgramReport &report) {
        std::map<std::string, std::vector<FixItEdit>> edits_by_file;
        std::set<std::string> seen_exact;
        for (const PerfFinding &pf : report.perf_findings) {
            for (const FixItEdit &fx : pf.fixits) {
                if (fx.file.empty() || fx.line == 0 || fx.find_text.empty() || fx.find_text == fx.replace_text) {
                    continue;
                }
                std::error_code ec;
                const std::filesystem::path canon = std::filesystem::weakly_canonical(fx.file, ec);
                const std::string key_file = (!ec && !canon.empty()) ? canon.string() : fx.file;
                const std::string exact_key =
                    key_file + '\x1f' + std::to_string(fx.line) + '\x1f' + fx.find_text + '\x1f' + fx.replace_text;
                if (!seen_exact.insert(exact_key).second) {
                    continue;
                }
                FixItEdit normalized = fx;
                normalized.file = key_file;
                edits_by_file[key_file].push_back(std::move(normalized));
            }
        }

        size_t total_applied = 0;
        for (auto &[file_path, edits] : edits_by_file) {
            std::ifstream ifs(file_path, std::ios::binary);
            if (!ifs.is_open()) {
                continue;
            }
            std::vector<std::string> lines;
            std::string line_buf;
            while (std::getline(ifs, line_buf)) {
                lines.push_back(std::move(line_buf));
            }
            ifs.close();
            if (lines.empty()) {
                continue;
            }

            std::map<size_t, std::vector<const FixItEdit *>> by_line;
            for (const FixItEdit &fx : edits) {
                if (fx.line > 0 && fx.line <= lines.size()) {
                    by_line[static_cast<size_t>(fx.line - 1)].push_back(&fx);
                }
            }

            size_t file_edits = 0;
            for (const auto &[idx, line_edits] : by_line) {
                std::string &orig = lines[idx];
                struct PlannedSpan {
                    size_t start;
                    size_t end;
                    const FixItEdit *fx;
                };
                std::vector<PlannedSpan> spans;
                for (const FixItEdit *fx : line_edits) {
                    if (!fx->replace_text.empty() && orig.find(fx->replace_text) != std::string::npos) {
                        continue;
                    }
                    const size_t pos = orig.find(fx->find_text);
                    if (pos == std::string::npos || orig.find(fx->find_text, pos + 1) != std::string::npos) {
                        continue;
                    }
                    spans.push_back({pos, pos + fx->find_text.size(), fx});
                }
                if (spans.empty()) {
                    continue;
                }
                std::sort(spans.begin(), spans.end(), [](const PlannedSpan &a, const PlannedSpan &b) {
                    return a.start < b.start;
                });

                std::vector<PlannedSpan> accepted;
                for (const PlannedSpan &sp : spans) {
                    if (!accepted.empty() && sp.start < accepted.back().end) {
                        std::cerr << "[traceql] fix: skipping conflicting edit in " << file_path << ":" << (idx + 1)
                                  << " ('" << sp.fx->find_text << "' overlaps '" << accepted.back().fx->find_text
                                  << "')\n";
                        continue;
                    }
                    accepted.push_back(sp);
                }
                // Apply right-to-left so earlier byte offsets remain valid.
                for (auto it = accepted.rbegin(); it != accepted.rend(); ++it) {
                    orig.replace(it->start, it->end - it->start, it->fx->replace_text);
                    ++file_edits;
                }
            }
            if (file_edits == 0) {
                continue;
            }
            std::ofstream ofs(file_path, std::ios::binary | std::ios::trunc);
            if (!ofs.is_open()) {
                continue;
            }
            for (const std::string &l : lines) {
                ofs << l << '\n';
            }
            if (ofs.good()) {
                total_applied += file_edits;
            }
        }
        return total_applied;
    }

} // namespace traceql
