#include "traceql_analysis/perf_analyzer.h"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdlib>
#include <fstream>
#include <iomanip>
#include <map>
#include <sstream>
#include <unordered_set>
#if !defined(_WIN32)
#include <unistd.h>
#endif

namespace traceql {

    std::string_view perfCategoryName(PerfCategory cat) noexcept {
        switch (cat) {
        case PerfCategory::CacheLineSplit:
            return "cache_line_split";
        case PerfCategory::L1L3Locality:
            return "l1_l3_locality";
        case PerfCategory::BranchMispredict:
            return "branch_mispredict";
        case PerfCategory::HotPathAlloc:
            return "hot_path_alloc";
        case PerfCategory::TraceCoverage:
            return "trace_coverage";
        }
        return "l1_l3_locality";
    }

    PerfCategory parsePerfCategory(std::string_view name) noexcept {
        if (name == "cache_line_split")
            return PerfCategory::CacheLineSplit;
        if (name == "l1_l3_locality")
            return PerfCategory::L1L3Locality;
        if (name == "branch_mispredict")
            return PerfCategory::BranchMispredict;
        if (name == "hot_path_alloc")
            return PerfCategory::HotPathAlloc;
        if (name == "trace_coverage")
            return PerfCategory::TraceCoverage;
        return PerfCategory::L1L3Locality;
    }

    std::string_view perfSeverityName(PerfSeverity sev) noexcept {
        switch (sev) {
        case PerfSeverity::Info:
            return "info";
        case PerfSeverity::Low:
            return "low";
        case PerfSeverity::Medium:
            return "medium";
        case PerfSeverity::High:
            return "high";
        case PerfSeverity::Critical:
            return "critical";
        }
        return "medium";
    }

    PerfSeverity parsePerfSeverity(std::string_view name) noexcept {
        if (name == "info")
            return PerfSeverity::Info;
        if (name == "low")
            return PerfSeverity::Low;
        if (name == "medium")
            return PerfSeverity::Medium;
        if (name == "high")
            return PerfSeverity::High;
        if (name == "critical")
            return PerfSeverity::Critical;
        return PerfSeverity::Medium;
    }

    bool isHotFunctionName(std::string_view name) noexcept {
        std::string lower;
        lower.reserve(name.size());
        for (const unsigned char c : name) {
            lower.push_back(static_cast<char>(std::tolower(c)));
        }
        static constexpr std::string_view kHotTokens[] = {
            "::draw", "::tick", "::update", "::render", "::onevent", "::paint",
            "::layout", "::submit", "::flush", "::dispatch", "::composite", "::processframe"};
        for (const std::string_view tok : kHotTokens) {
            if (lower.find(tok) != std::string_view::npos) {
                return true;
            }
        }
        return lower == "draw" || lower == "tick" || lower == "update" || lower == "render" ||
               lower == "onevent" || lower == "paint";
    }

    nlohmann::json PerfFinding::toJson() const {
        nlohmann::json fixits_arr = nlohmann::json::array();
        for (const auto &fx : fixits) {
            fixits_arr.push_back({
                {"file", fx.file},
                {"line", fx.line},
                {"find_text", fx.find_text},
                {"replace_text", fx.replace_text},
                {"rule_id", fx.rule_id},
            });
        }
        return {
            {"category", std::string(perfCategoryName(category))},
            {"severity", std::string(perfSeverityName(severity))},
            {"rule_id", rule_id},
            {"title", title},
            {"function_or_type", function_or_type},
            {"file", file},
            {"line", line},
            {"column", column},
            {"impact_score", impact_score},
            {"detail", detail},
            {"recommendation", recommendation},
            {"fixits", std::move(fixits_arr)},
        };
    }

    PerfFinding PerfFinding::fromJson(const nlohmann::json &j) {
        PerfFinding f;
        f.category = parsePerfCategory(j.value("category", "l1_l3_locality"));
        f.severity = parsePerfSeverity(j.value("severity", "medium"));
        f.rule_id = j.value("rule_id", "");
        f.title = j.value("title", "");
        f.function_or_type = j.value("function_or_type", "");
        f.file = j.value("file", "");
        f.line = j.value("line", 0U);
        f.column = j.value("column", 0U);
        f.impact_score = j.value("impact_score", 0U);
        f.detail = j.value("detail", "");
        f.recommendation = j.value("recommendation", "");
        if (j.contains("fixits") && j["fixits"].is_array()) {
            for (const auto &fj : j["fixits"]) {
                if (!fj.is_object()) {
                    continue;
                }
                FixItEdit fx;
                fx.file = fj.value("file", "");
                fx.line = fj.value("line", 0U);
                fx.find_text = fj.value("find_text", "");
                fx.replace_text = fj.value("replace_text", "");
                fx.rule_id = fj.value("rule_id", "");
                f.fixits.push_back(std::move(fx));
            }
        }
        return f;
    }

    nlohmann::json StructLayoutMetric::toJson() const {
        return {
            {"name", name},
            {"size_bytes", size_bytes},
            {"align_bytes", align_bytes},
            {"padding_bytes", padding_bytes},
            {"cache_lines", cache_lines},
            {"field_count", field_count},
            {"abi_stable", abi_stable},
            {"file", file},
            {"line", line},
        };
    }

    StructLayoutMetric StructLayoutMetric::fromJson(const nlohmann::json &j) {
        StructLayoutMetric s;
        s.name = j.value("name", "");
        s.size_bytes = j.value("size_bytes", uint64_t{0});
        s.align_bytes = j.value("align_bytes", uint64_t{0});
        s.padding_bytes = j.value("padding_bytes", uint64_t{0});
        s.cache_lines = j.value("cache_lines", 0U);
        s.field_count = j.value("field_count", 0U);
        s.abi_stable = j.value("abi_stable", false);
        s.file = j.value("file", "");
        s.line = j.value("line", 0U);
        return s;
    }

    nlohmann::json FunctionPerfMetric::toJson() const {
        return {
            {"name", name},
            {"file", file},
            {"line", line},
            {"loop_depth", loop_depth},
            {"loop_branches", loop_branches},
            {"unhinted_loop_branches", unhinted_loop_branches},
            {"indirect_calls_in_loops", indirect_calls_in_loops},
            {"pointer_chasing_loads", pointer_chasing_loads},
            {"hot_alloc_sites", hot_alloc_sites},
            {"max_stack_alloca_bytes", max_stack_alloca_bytes},
            {"has_trace_zone", has_trace_zone},
            {"is_hot_named", is_hot_named},
        };
    }

    FunctionPerfMetric FunctionPerfMetric::fromJson(const nlohmann::json &j) {
        FunctionPerfMetric m;
        m.name = j.value("name", "");
        m.file = j.value("file", "");
        m.line = j.value("line", 0U);
        m.loop_depth = j.value("loop_depth", 0U);
        m.loop_branches = j.value("loop_branches", 0U);
        m.unhinted_loop_branches = j.value("unhinted_loop_branches", 0U);
        m.indirect_calls_in_loops = j.value("indirect_calls_in_loops", 0U);
        m.pointer_chasing_loads = j.value("pointer_chasing_loads", 0U);
        m.hot_alloc_sites = j.value("hot_alloc_sites", 0U);
        m.max_stack_alloca_bytes = j.value("max_stack_alloca_bytes", uint64_t{0});
        m.has_trace_zone = j.value("has_trace_zone", false);
        m.is_hot_named = j.value("is_hot_named", false);
        return m;
    }

    namespace {

        uint32_t penaltyForSeverity(PerfSeverity sev, uint32_t impact) noexcept {
            const uint32_t base = [&]() -> uint32_t {
                switch (sev) {
                case PerfSeverity::Critical:
                    return 14;
                case PerfSeverity::High:
                    return 8;
                case PerfSeverity::Medium:
                    return 4;
                case PerfSeverity::Low:
                    return 2;
                case PerfSeverity::Info:
                    return 0;
                }
                return 2;
            }();
            return base + (impact / 25U);
        }

        uint32_t clampScore(double raw) noexcept {
            if (raw <= 0.0)
                return 0;
            if (raw >= 100.0)
                return 100;
            return static_cast<uint32_t>(std::lround(raw));
        }

        uint32_t applyDiminishingPenalty(uint32_t raw_penalty, double func_scale) noexcept {
            if (raw_penalty == 0)
                return 100;
            const double scale = std::max(func_scale, 1.0);
            const double normalized = static_cast<double>(raw_penalty) / scale;
            const double score = 100.0 * std::exp(-normalized / 85.0);
            return clampScore(score);
        }

        bool matchesHotspotName(std::string_view finding_sym, std::string_view hotspot_name) noexcept {
            if (finding_sym.empty() || hotspot_name.empty()) {
                return false;
            }
            if (finding_sym == hotspot_name) {
                return true;
            }
            if (finding_sym.size() > hotspot_name.size() + 2 &&
                finding_sym.ends_with(hotspot_name) &&
                finding_sym.substr(finding_sym.size() - hotspot_name.size() - 2, 2) == "::") {
                return true;
            }
            if (hotspot_name.size() > finding_sym.size() + 2 &&
                hotspot_name.ends_with(finding_sym) &&
                hotspot_name.substr(hotspot_name.size() - finding_sym.size() - 2, 2) == "::") {
                return true;
            }
            return false;
        }

        void boostHotspotFindings(std::vector<PerfFinding> &findings,
                                  const std::vector<RuntimeHotspot> &hotspots) noexcept {
            if (hotspots.empty()) {
                return;
            }
            for (auto &f : findings) {
                for (const auto &h : hotspots) {
                    if (h.calls > 0 && h.total_ns >= 100000ULL &&
                        matchesHotspotName(f.function_or_type, h.function_name)) {
                        f.impact_score = std::min(100U, f.impact_score + 15U);
                        break;
                    }
                }
            }
        }

        std::string formatDelta(int64_t delta) {
            if (delta > 0) {
                return "+" + std::to_string(delta);
            }
            return std::to_string(delta);
        }

    } // namespace

    std::string PerfAnalyzer::computeGrade(uint32_t score) noexcept {
        if (score >= 95)
            return "A+";
        if (score >= 90)
            return "A";
        if (score >= 80)
            return "B";
        if (score >= 70)
            return "C";
        if (score >= 55)
            return "D";
        return "F";
    }

    ProgramReport PerfAnalyzer::buildReport(std::string_view project_name, size_t total_tus, size_t total_calls,
                                            std::vector<StructLayoutMetric> structs,
                                            std::vector<FunctionPerfMetric> funcs,
                                            std::vector<PerfFinding> perf_findings,
                                            std::vector<ReportBehaviorSummary> behavior_findings,
                                            const std::vector<RuntimeHotspot> *runtime_hotspots) {
        if (runtime_hotspots != nullptr) {
            boostHotspotFindings(perf_findings, *runtime_hotspots);
        }

        ProgramReport report;
        report.project_name = project_name.empty() ? "traceql_project" : std::string(project_name);
        report.total_tus = total_tus;
        report.total_calls = total_calls;
        report.total_structs = structs.size();
        report.total_functions = funcs.size();

        // Deduplicate findings across AST, IR, shader, and codegen passes by canonical identity.
        {
            std::vector<PerfFinding> deduped;
            deduped.reserve(perf_findings.size());
            std::unordered_set<std::string> seen_keys;
            seen_keys.reserve(perf_findings.size() * 2 + 1);
            for (auto &f : perf_findings) {
                std::string key;
                key.reserve(f.rule_id.size() + f.file.size() + f.function_or_type.size() + 24);
                key.append(f.rule_id);
                key.push_back('|');
                key.append(f.file);
                key.push_back('|');
                key.append(std::to_string(f.line));
                key.push_back('|');
                key.append(f.function_or_type);
                if (seen_keys.insert(std::move(key)).second) {
                    deduped.push_back(std::move(f));
                }
            }
            perf_findings = std::move(deduped);
        }

        uint32_t cache_penalty = 0;
        uint32_t branch_penalty = 0;
        uint32_t alloc_penalty = 0;
        uint32_t trace_penalty = 0;
        uint32_t lock_penalty = 0;

        for (const auto &f : perf_findings) {
            const uint32_t p = penaltyForSeverity(f.severity, f.impact_score);
            if (f.rule_id.rfind("concurrency/", 0) == 0 || f.rule_id.rfind("TQL-LOCK", 0) == 0) {
                lock_penalty += p;
                continue;
            }
            switch (f.category) {
            case PerfCategory::CacheLineSplit:
            case PerfCategory::L1L3Locality:
                cache_penalty += p;
                break;
            case PerfCategory::BranchMispredict:
                branch_penalty += p;
                break;
            case PerfCategory::HotPathAlloc:
                alloc_penalty += p;
                break;
            case PerfCategory::TraceCoverage:
                trace_penalty += p;
                break;
            }
        }

        uint32_t sec_penalty = 0;
        for (const auto &b : behavior_findings) {
            const uint32_t p = std::max<uint32_t>(2U, b.risk_score / 8U);
            bool is_lock = (b.rule_id.find("LOCK") != std::string::npos ||
                            b.title.find("lock") != std::string::npos ||
                            b.title.find("Lock") != std::string::npos);
            if (!is_lock) {
                for (const auto &ind : b.indicators) {
                    if (ind.find("lock") != std::string::npos) {
                        is_lock = true;
                        break;
                    }
                }
            }
            if (is_lock) {
                lock_penalty += p;
            } else {
                sec_penalty += p;
            }
        }

        size_t non_trivial_funcs = 0;
        size_t traced_funcs = 0;
        for (const auto &fn : funcs) {
            if (fn.has_trace_zone) {
                ++traced_funcs;
            }
            if (fn.loop_depth > 0 || fn.loop_branches > 0 || fn.is_hot_named || fn.hot_alloc_sites > 0) {
                ++non_trivial_funcs;
            }
        }
        report.traced_functions = traced_funcs;
        if (non_trivial_funcs > 0) {
            const size_t traced_hot = std::count_if(funcs.begin(), funcs.end(), [](const FunctionPerfMetric &fn) {
                return fn.has_trace_zone &&
                       (fn.loop_depth > 0 || fn.loop_branches > 0 || fn.is_hot_named || fn.hot_alloc_sites > 0);
            });
            report.trace_coverage_pct =
                (100.0 * static_cast<double>(traced_hot)) / static_cast<double>(non_trivial_funcs);
        } else {
            report.trace_coverage_pct = 100.0;
        }

        const double func_scale = std::max<double>(1.0, static_cast<double>(funcs.size()) / 18.0);
        report.sub_scores.cache_locality = applyDiminishingPenalty(cache_penalty, func_scale);
        report.sub_scores.branch_predictability = applyDiminishingPenalty(branch_penalty, func_scale);
        report.sub_scores.hot_path_alloc_safety = applyDiminishingPenalty(alloc_penalty, func_scale);
        report.sub_scores.behavioral_security = applyDiminishingPenalty(sec_penalty, func_scale);
        report.sub_scores.concurrency_locks = applyDiminishingPenalty(lock_penalty, func_scale);

        if (non_trivial_funcs > 0) {
            const double cov_score = 40.0 + 0.60 * report.trace_coverage_pct;
            const uint32_t pen_score = applyDiminishingPenalty(trace_penalty, func_scale);
            report.sub_scores.trace_coverage = clampScore(0.5 * cov_score + 0.5 * static_cast<double>(pen_score));
        } else {
            report.sub_scores.trace_coverage = applyDiminishingPenalty(trace_penalty, func_scale);
        }

        const double weighted = 0.22 * report.sub_scores.cache_locality +
                                0.20 * report.sub_scores.branch_predictability +
                                0.20 * report.sub_scores.hot_path_alloc_safety +
                                0.16 * report.sub_scores.behavioral_security +
                                0.12 * report.sub_scores.concurrency_locks +
                                0.10 * report.sub_scores.trace_coverage;
        report.overall_score = clampScore(weighted);
        report.grade = computeGrade(report.overall_score);

        std::sort(perf_findings.begin(), perf_findings.end(), [](const PerfFinding &a, const PerfFinding &b) {
            if (a.impact_score != b.impact_score)
                return a.impact_score > b.impact_score;
            return static_cast<uint8_t>(a.severity) > static_cast<uint8_t>(b.severity);
        });
        report.perf_findings = std::move(perf_findings);

        std::sort(structs.begin(), structs.end(), [](const StructLayoutMetric &a, const StructLayoutMetric &b) {
            if (a.padding_bytes != b.padding_bytes)
                return a.padding_bytes > b.padding_bytes;
            return a.size_bytes > b.size_bytes;
        });
        if (structs.size() > 25) {
            structs.resize(25);
        }
        report.worst_structs = std::move(structs);

        std::sort(funcs.begin(), funcs.end(), [](const FunctionPerfMetric &a, const FunctionPerfMetric &b) {
            const uint32_t score_a = a.hot_alloc_sites * 10 + a.pointer_chasing_loads * 5 +
                                     a.unhinted_loop_branches * 3 + a.indirect_calls_in_loops * 6;
            const uint32_t score_b = b.hot_alloc_sites * 10 + b.pointer_chasing_loads * 5 +
                                     b.unhinted_loop_branches * 3 + b.indirect_calls_in_loops * 6;
            return score_a > score_b;
        });
        if (funcs.size() > 25) {
            funcs.resize(25);
        }
        report.hot_functions = std::move(funcs);

        std::sort(behavior_findings.begin(), behavior_findings.end(),
                  [](const ReportBehaviorSummary &a, const ReportBehaviorSummary &b) {
                      return a.risk_score > b.risk_score;
                  });
        report.behavior_findings = std::move(behavior_findings);

        return report;
    }

} // namespace traceql
