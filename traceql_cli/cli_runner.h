#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace traceql {

    /// @brief Parsed command-line options for the unified `traceql` C++20 CLI.
    struct CliOptions {
        std::string compile_commands;
        std::string build_dir;
        std::string cache_dir = ".traceql/cache";
        bool no_cache = false;
        bool with_ir = false;
        bool auto_trace = false;
        bool auto_trace_explicit = false;
        bool merge_mode = false;
        std::string config_path;
        std::string patterns_dir;
        std::vector<std::string> input_paths;
        std::string filter_regex;
        std::string exclude_regex;
        std::vector<std::string> dataset_paths;
        std::string emit_patterns;
        std::string emit_behavior_rules;
        std::string emit_mermaid;
        std::string emit_dot;
        std::string emit_report;
        std::string emit_patch_path;
        std::string behavior_format;
        bool behavior_format_explicit = false;
        std::string target_os = "auto";
        uint32_t risk_threshold = 40;
        bool risk_threshold_explicit = false;
        double entropy_threshold = 6.8;
        bool entropy_threshold_explicit = false;
        std::string diff_base;
        std::string compare_report_path;
        std::string runtime_profile_path;
        uint32_t jobs = 0;
        int32_t min_score = -1;
        bool min_score_explicit = false;
        std::string project_name;
        std::string bolt_binary;
        std::string bolt_out;
        std::string bolt_args;
        bool werror = false;
        bool werror_explicit = false;
        std::vector<std::string> error_rules;
        std::vector<std::string> disabled_rules;
        std::vector<std::string> target_abis;
        bool target_abis_explicit = false;
        std::string fail_on;
        bool fail_on_explicit = false;
        std::string baseline_path;
        std::string write_baseline_path;
        std::string check_abi_path;
        std::string write_abi_path;
        bool build_time = false;
        bool apply_fixes = false;
        std::string analyze_shaders_path;
        std::string analyze_binary_path;
        std::string run_artifact_pipeline_path;
        std::string project_build_dir;
        bool freestanding_check = false;
        bool cpu_only = false;
        bool gpu_only = false;
        bool init_mode = false;
        std::string init_dir = ".";
        bool force = false;
        std::string run_and_profile_binary;
        std::string profile_args;
        std::string profile_mode = "auto";
        uint32_t profile_timeout_sec = 0;
        bool compact = false;
        std::string build_profile;
    };

    /// @brief Prints CLI usage information to `stderr`.
    void printCliUsage(const char *argv0);

    /// @brief Parses CLI arguments into `CliOptions`. Returns false on invalid arguments.
    [[nodiscard]] bool parseCliArgs(int argc, char **argv, CliOptions &opts, bool &show_help,
                                    std::string &error_out);

    /// @brief Splits a shell-quoted compiler command line into individual arguments.
    [[nodiscard]] std::vector<std::string> splitShellCommand(std::string_view cmd);

    /// @brief Strips output/depfile/GCC-only flags and prepares base `clang++` arguments.
    [[nodiscard]] std::vector<std::string> buildBaseClangArgs(const std::vector<std::string> &tokens,
                                                                std::string_view src_file);

    /// @brief Executes the full TraceQL analysis or `--merge` pipeline. Returns process exit code.
    [[nodiscard]] int runCli(const CliOptions &opts);

} // namespace traceql
