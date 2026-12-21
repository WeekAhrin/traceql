#pragma once

#include <cstddef>
#include <cstdint>
#include <nlohmann/json.hpp>
#include <string>
#include <string_view>
#include <vector>

namespace traceql {

    /// @brief Hardware & performance telemetry category.
    enum class PerfCategory : uint8_t {
        CacheLineSplit = 0, ///< Struct padding holes & 64B cache-line splits
        L1L3Locality,       ///< Pointer-chasing in loops, stack frame pressure, large memcpy/memset in loops
        BranchMispredict,   ///< Unhinted data-dependent branches or indirect calls inside loops
        HotPathAlloc,       ///< Heap allocations inside loops or hot frame/event functions
        TraceCoverage       ///< Non-trivial hot functions lacking automatic/manual trace zones
    };

    /// @brief Severity level for hardware/perf findings.
    enum class PerfSeverity : uint8_t { Info = 0, Low, Medium, High, Critical };

    [[nodiscard]] std::string_view perfCategoryName(PerfCategory cat) noexcept;
    [[nodiscard]] PerfCategory parsePerfCategory(std::string_view name) noexcept;
    [[nodiscard]] std::string_view perfSeverityName(PerfSeverity sev) noexcept;
    [[nodiscard]] PerfSeverity parsePerfSeverity(std::string_view name) noexcept;

    /// @brief Returns true if a function name looks like a per-frame/event hot-path entrypoint.
    [[nodiscard]] bool isHotFunctionName(std::string_view name) noexcept;

    /// @brief Automated source-level fix-it replacement for a performance finding.
    struct FixItEdit {
        std::string file;
        uint32_t line{0};
        std::string find_text;
        std::string replace_text;
        std::string rule_id;
    };

    /// @brief Single hardware-oriented performance, cache, branch, or trace-coverage finding.
    struct PerfFinding {
        PerfCategory category{PerfCategory::L1L3Locality};
        PerfSeverity severity{PerfSeverity::Medium};
        std::string rule_id;
        std::string title;
        std::string function_or_type;
        std::string file;
        uint32_t line{0};
        uint32_t column{0};
        uint32_t impact_score{0}; ///< 0..100
        std::string detail;
        std::string recommendation;
        std::vector<FixItEdit> fixits;

        [[nodiscard]] nlohmann::json toJson() const;
        [[nodiscard]] static PerfFinding fromJson(const nlohmann::json &j);
    };

    /// @brief AST-derived record/struct layout metrics for L1/L3 cache-line & padding auditing.
    struct StructLayoutMetric {
        std::string name;
        uint64_t size_bytes{0};
        uint64_t align_bytes{0};
        uint64_t padding_bytes{0};
        uint32_t cache_lines{0};
        uint32_t field_count{0};
        std::string file;
        uint32_t line{0};
        bool abi_stable{false};

        [[nodiscard]] double paddingRatio() const noexcept {
            return size_bytes > 0 ? static_cast<double>(padding_bytes) / static_cast<double>(size_bytes) : 0.0;
        }

        [[nodiscard]] nlohmann::json toJson() const;
        [[nodiscard]] static StructLayoutMetric fromJson(const nlohmann::json &j);
    };

    /// @brief Per-function loop, branch, locality, allocation, and trace-zone telemetry.
    struct FunctionPerfMetric {
        std::string name;
        std::string file;
        uint32_t line{0};
        uint32_t loop_depth{0};
        uint32_t loop_branches{0};
        uint32_t unhinted_loop_branches{0};
        uint32_t indirect_calls_in_loops{0};
        uint32_t pointer_chasing_loads{0};
        uint32_t hot_alloc_sites{0};
        uint64_t max_stack_alloca_bytes{0};
        bool has_trace_zone{false};
        bool is_hot_named{false};

        [[nodiscard]] nlohmann::json toJson() const;
        [[nodiscard]] static FunctionPerfMetric fromJson(const nlohmann::json &j);
    };

    /// @brief Minimal behavioral finding summary used for scoring & executive reporting.
    struct ReportBehaviorSummary {
        std::string rule_id;
        std::string title;
        std::string severity;
        std::string caller;
        std::string file;
        uint32_t line{0};
        uint32_t risk_score{0};
        std::vector<std::string> indicators;
    };

    /// @brief Six-axis program health sub-scores (0..100, higher is better).
    struct ProgramSubScores {
        uint32_t cache_locality{100};
        uint32_t branch_predictability{100};
        uint32_t hot_path_alloc_safety{100};
        uint32_t behavioral_security{100};
        uint32_t concurrency_locks{100};
        uint32_t trace_coverage{100};
    };

    /// @brief Complete cross-TU program analysis report with score (0..100) and grade (A+..F).
    struct ProgramReport {
        std::string project_name;
        size_t total_tus{0};
        size_t total_functions{0};
        size_t total_structs{0};
        size_t traced_functions{0};
        size_t total_calls{0};
        double trace_coverage_pct{100.0};
        uint32_t overall_score{100};
        std::string grade{"A+"};
        ProgramSubScores sub_scores;
        std::vector<PerfFinding> perf_findings;
        std::vector<StructLayoutMetric> worst_structs;
        std::vector<FunctionPerfMetric> hot_functions;
        std::vector<ReportBehaviorSummary> behavior_findings;
    };

    /// @brief Runtime zone profiling entry loaded from `TRACEQL_DUMP_JSON`.
    struct RuntimeHotspot {
        std::string function_name;
        uint64_t calls{0};
        uint64_t total_ns{0};
        uint64_t max_ns{0};
    };

    /// @brief Computes scores, grades, and formatted terminal/JSON/Markdown/SARIF reports.
    class PerfAnalyzer {
      public:
        [[nodiscard]] static std::vector<RuntimeHotspot> loadRuntimeProfileJson(const std::string &path);
        [[nodiscard]] static std::vector<RuntimeHotspot> loadPerfReportText(std::string_view text);
        [[nodiscard]] static std::vector<RuntimeHotspot> loadProfDataText(std::string_view text);
        [[nodiscard]] static std::vector<RuntimeHotspot> loadAnyProfile(const std::string &path);

        static void applyRuntimeHotspots(ProgramReport &report, const std::vector<RuntimeHotspot> &hotspots);

        [[nodiscard]] static ProgramReport buildReport(
            std::string_view project_name, size_t total_tus, size_t total_calls,
            std::vector<StructLayoutMetric> structs, std::vector<FunctionPerfMetric> funcs,
            std::vector<PerfFinding> perf_findings, std::vector<ReportBehaviorSummary> behavior_findings,
            const std::vector<RuntimeHotspot> *runtime_hotspots = nullptr);

        [[nodiscard]] static std::string computeGrade(uint32_t score) noexcept;

        [[nodiscard]] static std::string toTerminalReport(const ProgramReport &report, size_t top_n = 15);
        [[nodiscard]] static std::string toCompareReport(const ProgramReport &curr,
                                                         const std::string &prev_report_json_path);
        [[nodiscard]] static std::string toJsonReport(const ProgramReport &report);
        [[nodiscard]] static std::string toMarkdownReport(const ProgramReport &report);
        [[nodiscard]] static std::string toSarifReport(const ProgramReport &report);
        [[nodiscard]] static std::string generateUnifiedPatch(const ProgramReport &report);
        static size_t applyFixIts(const ProgramReport &report);
    };

} // namespace traceql
