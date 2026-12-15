#pragma once

#include "traceql_analysis/perf_analyzer.h"
#include "traceql_patterns/behavior_rule_emitter.h"

#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace traceql {

    /// @brief Half-open or line-count range `[start, start + max(1, count))` in a modified file.
    struct DiffLineRange {
        uint32_t start{0};
        uint32_t count{0};
    };

    /// @brief Parses `git diff --unified=0 <base>` and filters findings to changed files/lines.
    class GitDiffFilter {
      public:
        /// @brief Runs `git diff --unified=0 <diff_base>` via `popen` and populates changed ranges.
        bool loadFromBase(std::string_view diff_base, std::string &error_out);

        /// @brief Parses unified-0 diff text directly (useful for testing without git).
        void parseUnifiedDiff(std::string_view diff_text, std::filesystem::path repo_root = {});

        /// @brief Returns true if `(file_path, line)` falls within any changed diff hunk.
        [[nodiscard]] bool containsLocation(std::string_view file_path, uint32_t line) const;

        /// @brief Filters `BehaviorFinding` list to those touching changed lines or callers with changed findings.
        [[nodiscard]] std::vector<BehaviorFinding>
        filterBehaviorFindings(const std::vector<BehaviorFinding> &findings) const;

        /// @brief Filters both `behavior_findings` and `perf_findings` inside a `ProgramReport`.
        void filterProgramReport(ProgramReport &report) const;

        [[nodiscard]] size_t changedFileCount() const noexcept {
            return changed_ranges_.size();
        }

      private:
        [[nodiscard]] const std::vector<DiffLineRange> *lookupRanges(std::string_view file_path) const;

        std::filesystem::path repo_root_;
        std::unordered_map<std::string, std::vector<DiffLineRange>> changed_ranges_;
    };

} // namespace traceql
