#pragma once

#include "traceql_analysis/dataset_loader.h"
#include "traceql_analysis/perf_analyzer.h"
#include "traceql_analysis/taint_tracker.h"
#include "traceql_base/flat_hash_map.h"
#include "traceql_patterns/behavior_rule_emitter.h"
#include "traceql_patterns/call_pattern.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace traceql {

    /// @brief Aggregates per-TU pattern JSON reports and performs cross-TU call-chain analysis.
    class ProjectAggregator {
      public:
        /// @brief Parses a `--emit-patterns=<tu.json>` file and appends its call records.
        bool loadPatternJsonFile(const std::string &path);

        /// @brief Parses a `--emit-patterns=<tu.json>` JSON payload directly from memory.
        bool loadPatternJsonContent(std::string_view json_content);

        /// @brief Recursively loads all `.json` pattern files in `dir_path`.
        /// @return Number of files successfully loaded.
        size_t loadPatternJsonDirectory(const std::string &dir_path);

        /// @brief Clears all loaded call records.
        void clear() noexcept;

        /// @brief Returns the raw loaded call records before cross-TU merging.
        [[nodiscard]] const std::vector<CallPatternRecord> &rawRecords() const noexcept {
            return records_;
        }

        /// @brief Returns the aggregated cross-TU function taint summary table.
        [[nodiscard]] const FunctionSummaryTable &summaryTable() const noexcept {
            return summary_table_;
        }

        /// @brief Returns the number of translation units / JSON payloads loaded.
        [[nodiscard]] size_t loadedTuCount() const noexcept {
            return loaded_tu_count_;
        }

        /// @brief Returns deduplicated AST struct layout metrics across loaded TUs.
        [[nodiscard]] const std::vector<StructLayoutMetric> &structLayouts() const noexcept {
            return struct_layouts_;
        }

        /// @brief Returns merged per-function performance metrics across loaded TUs.
        [[nodiscard]] const std::vector<FunctionPerfMetric> &functionMetrics() const noexcept {
            return function_metrics_;
        }

        /// @brief Returns deduplicated hardware/performance findings across loaded TUs.
        [[nodiscard]] const std::vector<PerfFinding> &perfFindings() const noexcept {
            return perf_findings_;
        }

        /// @brief Returns all loaded call-pattern records across translation units.
        [[nodiscard]] const std::vector<CallPatternRecord> &records() const noexcept {
            return records_;
        }

        /// @brief Builds a merged CallPatternCollector with cross-TU calls marked as
        ///        `is_intra_tu_call = true` whenever a call's `symbol` matches any
        ///        `caller_function` defined in any loaded TU.
        [[nodiscard]] CallPatternCollector buildMergedCollector() const;

        /// @brief Serializes the merged collector (including cross-TU sequences) to JSON.
        [[nodiscard]] std::string toMergedPatternsJson() const;

        /// @brief Serializes the merged call graph, tainted flows, and lock-order edges
        ///        to a Mermaid flowchart (`flowchart LR`).
        [[nodiscard]] std::string toMermaidFlowchart() const;

        /// @brief Serializes the merged call graph, tainted flows, and lock-order edges
        ///        to a Graphviz DOT digraph.
        [[nodiscard]] std::string toGraphvizDot() const;

        /// @brief Runs BehaviorRuleEmitter::analyzeFindings on the merged cross-TU calls and sequences.
        [[nodiscard]] std::vector<BehaviorFinding> analyzeProjectFindings(std::string_view target_os = "auto",
                                                                          uint32_t risk_threshold = 40,
                                                                          double entropy_threshold = 6.8,
                                                                          const DatasetLoader *dataset = nullptr) const;

        /// @brief Builds a complete cross-TU ProgramReport combining hardware/perf and behavioral findings.
        [[nodiscard]] ProgramReport buildProgramReport(std::string_view project_name,
                                                       std::string_view target_os = "auto",
                                                       uint32_t risk_threshold = 40, double entropy_threshold = 6.8,
                                                       const DatasetLoader *dataset = nullptr) const;

      private:
        [[nodiscard]] CallPatternCollector buildMergedCollectorImpl(const DatasetLoader *dataset) const;
        void appendCrossTuAuditFindings(std::vector<PerfFinding> &out) const;

        struct GlobalCtorRecord {
            std::string tu;
            std::string ctor;
            uint32_t priority{65535};
            std::string file;
            uint32_t line{0};
            std::vector<std::string> defined_globals;
            std::vector<std::string> used_globals;
        };

        std::vector<CallPatternRecord> records_;
        FunctionSummaryTable summary_table_;
        std::vector<std::string> summary_names_;
        std::vector<StructLayoutMetric> struct_layouts_;
        h2::FlatHashMap<std::string, size_t> struct_layout_index_;
        std::vector<FunctionPerfMetric> function_metrics_;
        h2::FlatHashMap<std::string, size_t> function_metric_index_;
        std::vector<PerfFinding> perf_findings_;
        h2::FlatHashMap<std::string, size_t> perf_finding_index_;
        struct ClassHierarchyRecord {
            std::string name;
            std::vector<std::string> bases;
            bool is_final{false};
            bool is_abstract{false};
            std::string file;
            uint32_t line{0};
        };
        std::vector<ClassHierarchyRecord> class_hierarchy_;
        h2::FlatHashMap<std::string, size_t> class_hierarchy_index_;
        h2::FlatHashMap<std::string, uint8_t> base_classes_seen_;
        std::vector<GlobalCtorRecord> global_ctors_;
        h2::FlatHashMap<std::string, uint8_t> exported_symbols_;
        h2::FlatHashMap<std::string, uint8_t> referenced_symbols_;
        size_t loaded_tu_count_{0};
    };

} // namespace traceql
