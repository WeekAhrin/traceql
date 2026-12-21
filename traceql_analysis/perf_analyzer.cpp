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

    std::vector<RuntimeHotspot> PerfAnalyzer::loadRuntimeProfileJson(const std::string &path) {
        std::vector<RuntimeHotspot> out;
        std::ifstream in(path, std::ios::binary);
        if (!in.is_open()) {
            return out;
        }
        std::ostringstream ss;
        ss << in.rdbuf();
        const nlohmann::json doc = nlohmann::json::parse(ss.str(), nullptr, false);
        if (doc.is_discarded() || !doc.is_object() || !doc.contains("zones") || !doc["zones"].is_array()) {
            return out;
        }
        for (const auto &z : doc["zones"]) {
            if (!z.is_object()) {
                continue;
            }
            RuntimeHotspot h;
            h.function_name = z.value("name", "");
            if (h.function_name.empty()) {
                continue;
            }
            h.calls = z.value("calls", uint64_t{0});
            h.total_ns = z.value("total_ns", uint64_t{0});
            h.max_ns = z.value("max_ns", uint64_t{0});
            out.push_back(std::move(h));
        }
        std::sort(out.begin(), out.end(), [](const RuntimeHotspot &a, const RuntimeHotspot &b) {
            return a.total_ns > b.total_ns;
        });
        return out;
    }

    std::vector<RuntimeHotspot> PerfAnalyzer::loadPerfReportText(std::string_view text) {
        std::vector<RuntimeHotspot> out;
        std::string_view rem = text;
        while (!rem.empty()) {
            const size_t nl = rem.find('\n');
            std::string_view line = (nl == std::string_view::npos) ? rem : rem.substr(0, nl);
            rem = (nl == std::string_view::npos) ? std::string_view{} : rem.substr(nl + 1);
            // Skip leading whitespace and comment lines
            while (!line.empty() && (line.front() == ' ' || line.front() == '\t' || line.front() == '\r')) {
                line.remove_prefix(1);
            }
            if (line.empty() || line.front() == '#') {
                continue;
            }
            // Match `perf report --stdio`: e.g. `18.42%    1234  app  app  [.] myHotFunc`
            const size_t pct = line.find('%');
            if (pct == std::string_view::npos || pct == 0 || pct > 10) {
                continue;
            }
            double percent = 0.0;
            try {
                percent = std::stod(std::string(line.substr(0, pct)));
            } catch (...) {
                continue;
            }
            if (percent <= 0.0 || percent > 100.0) {
                continue;
            }
            // Extract symbol after `[.]`, `[k]`, `[g]`, etc.
            size_t sym_pos = line.find("] ");
            if (sym_pos == std::string_view::npos) {
                continue;
            }
            std::string_view sym = line.substr(sym_pos + 2);
            while (!sym.empty() && (sym.front() == ' ' || sym.front() == '\t')) {
                sym.remove_prefix(1);
            }
            while (!sym.empty() && (sym.back() == ' ' || sym.back() == '\t' || sym.back() == '\r')) {
                sym.remove_suffix(1);
            }
            if (sym.empty() || sym == "0x0") {
                continue;
            }
            RuntimeHotspot h;
            h.function_name.assign(sym);
            // Encode percentage in total_ns scaled so boostHotspotFindings triggers for >= 0.5% share.
            h.calls = std::max<uint64_t>(1, static_cast<uint64_t>(std::llround(percent * 100.0)));
            h.total_ns = static_cast<uint64_t>(std::llround(percent * 1'000'000.0));
            h.max_ns = h.total_ns;
            out.push_back(std::move(h));
        }
        std::sort(out.begin(), out.end(), [](const RuntimeHotspot &a, const RuntimeHotspot &b) {
            return a.total_ns > b.total_ns;
        });
        return out;
    }

    std::vector<RuntimeHotspot> PerfAnalyzer::loadProfDataText(std::string_view text) {
        std::vector<RuntimeHotspot> out;
        // Parse `llvm-profdata show --text` style entries:
        //   func_name
        //   # Func Hash:
        //   ...
        //   # Num Counters:
        //   ...
        //   # Counter Values:
        //   123456
        std::string current_fn;
        bool expect_counter = false;
        std::string_view rem = text;
        while (!rem.empty()) {
            const size_t nl = rem.find('\n');
            std::string_view line = (nl == std::string_view::npos) ? rem : rem.substr(0, nl);
            rem = (nl == std::string_view::npos) ? std::string_view{} : rem.substr(nl + 1);
            while (!line.empty() && (line.back() == '\r' || line.back() == ' ' || line.back() == '\t')) {
                line.remove_suffix(1);
            }
            if (line.empty()) {
                current_fn.clear();
                expect_counter = false;
                continue;
            }
            if (line.front() == '#') {
                if (line.find("Counter Values") != std::string_view::npos) {
                    expect_counter = true;
                }
                continue;
            }
            if (expect_counter && !current_fn.empty()) {
                try {
                    const uint64_t count = std::stoull(std::string(line));
                    if (count > 0) {
                        RuntimeHotspot h;
                        h.function_name = current_fn;
                        h.calls = count;
                        h.total_ns = count * 1000ULL;
                        h.max_ns = h.total_ns;
                        out.push_back(std::move(h));
                    }
                } catch (...) {
                }
                expect_counter = false;
                current_fn.clear();
                continue;
            }
            if (current_fn.empty() && line.front() != ' ' && line.front() != '\t' && line.front() != ':') {
                current_fn.assign(line);
            }
        }
        std::sort(out.begin(), out.end(), [](const RuntimeHotspot &a, const RuntimeHotspot &b) {
            return a.total_ns > b.total_ns;
        });
        return out;
    }

    std::vector<RuntimeHotspot> PerfAnalyzer::loadAnyProfile(const std::string &path) {
        if (path.ends_with(".json")) {
            return loadRuntimeProfileJson(path);
        }
        if (path.ends_with(".data")) {
            std::string cmd = "perf report --stdio -n --no-children -i '";
            for (char c : path) {
                if (c == '\'') {
                    cmd += "'\\''";
                } else {
                    cmd.push_back(c);
                }
            }
            cmd += "' 2>/dev/null";
            std::string buf_str;
            if (FILE *pipe = popen(cmd.c_str(), "r")) {
                char buf[4096];
                while (const size_t n = std::fread(buf, 1, sizeof(buf), pipe)) {
                    buf_str.append(buf, n);
                }
                (void)pclose(pipe);
            }
            return loadPerfReportText(buf_str);
        }
        std::ifstream in(path, std::ios::binary);
        if (!in.is_open()) {
            return {};
        }
        std::ostringstream ss;
        ss << in.rdbuf();
        const std::string content = ss.str();
        if (content.find("\"zones\"") != std::string::npos) {
            return loadRuntimeProfileJson(path);
        }
        if (content.find("# Func Hash:") != std::string::npos ||
            content.find("# Counter Values:") != std::string::npos) {
            return loadProfDataText(content);
        }
        return loadPerfReportText(content);
    }

    void PerfAnalyzer::applyRuntimeHotspots(ProgramReport &report, const std::vector<RuntimeHotspot> &hotspots) {
        if (hotspots.empty()) {
            return;
        }
        boostHotspotFindings(report.perf_findings, hotspots);
        std::sort(report.perf_findings.begin(), report.perf_findings.end(),
                  [](const PerfFinding &a, const PerfFinding &b) {
                      if (a.impact_score != b.impact_score)
                          return a.impact_score > b.impact_score;
                      return static_cast<uint8_t>(a.severity) > static_cast<uint8_t>(b.severity);
                  });
    }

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

} // namespace traceql
