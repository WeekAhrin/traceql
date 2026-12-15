#pragma once

#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace traceql {

    /// @brief Declarative custom rule entry parsed from `.traceql.json` (`rules` array).
    struct CustomRuleConfig {
        std::string id;
        std::string kind;
        std::string severity;
        std::string category;
        std::string summary;
        std::string message_template;
        bool require_loop{false};
        bool require_hot_or_loop{false};
        std::vector<std::string> raw_exact;
        std::vector<std::string> demangled_substrings;
        std::vector<std::string> exclude_substrings;
    };

    /// @brief Project-level configuration loaded from `.traceql.json` (or `.traceql`).
    struct TraceqlConfig {
        std::vector<std::string> exclude_paths;
        std::vector<std::string> exclude_symbols;
        std::vector<std::string> hot_functions;
        std::vector<std::string> trace_zone_markers;
        std::vector<std::string> frame_present_apis;
        std::vector<std::string> gpu_backends;
        std::vector<std::string> gpu_state_churn_apis;
        std::vector<std::string> gpu_sync_stall_apis;
        std::vector<std::string> gpu_shader_submit_apis;
        std::vector<std::string> hot_alloc_apis;
        std::unordered_map<std::string, std::string> rule_severities;
        std::vector<CustomRuleConfig> custom_rules;
        std::string rules_dir;
        bool auto_trace{false};
        bool auto_gpu{false};
        uint32_t risk_threshold{40};
        double entropy_threshold{6.8};
        uint32_t min_score{0};

        /// @brief Loads configuration from a JSON file. Returns false if unreadable or invalid JSON.
        [[nodiscard]] bool loadFromFile(const std::filesystem::path &path);

        /// @brief Walks up parent directories from `start_dir` looking for `.traceql.json` or `.traceql`.
        [[nodiscard]] static TraceqlConfig discoverAndLoad(const std::filesystem::path &start_dir,
                                                           std::filesystem::path *found_path = nullptr);

        /// @brief Returns true if `path` is a system header path or matches `exclude_paths`.
        [[nodiscard]] bool isPathExcluded(std::string_view path) const noexcept;

        /// @brief Returns true if `sym` matches any pattern in `exclude_symbols`.
        [[nodiscard]] bool isSymbolExcluded(std::string_view sym) const noexcept;

        /// @brief Returns true if `fn_name` matches any pattern in `hot_functions`.
        [[nodiscard]] bool isHotFunction(std::string_view fn_name) const noexcept;

        /// @brief Returns true if `path` is a standard OS/toolchain system path (`/usr/`, `/lib/`, `/include/c++/`).
        [[nodiscard]] static bool isSystemPath(std::string_view path) noexcept;
    };

} // namespace traceql
