#pragma once

#include "traceql_base/traceql_config.h"
#include "traceql_cli/cli_runner.h"

#include <chrono>
#include <cstddef>
#include <filesystem>
#include <vector>

namespace traceql {

    /// @brief Runs the `--bolt` perf/perf2bolt/llvm-bolt post-link optimization workflow.
    [[nodiscard]] int runBoltWorkflow(const CliOptions &opts);

    /// @brief Runs parallel cached AST/IR analysis over `opts.compile_commands`, populating `pattern_files`.
    /// @return `0` on success, or non-zero exit code on configuration/I/O error.
    [[nodiscard]] int runCompileCommandsBatch(const CliOptions &opts, const TraceqlConfig &config,
                                              const std::filesystem::path &resolved_config_path,
                                              std::chrono::steady_clock::time_point t_start,
                                              std::vector<std::filesystem::path> &pattern_files);

} // namespace traceql
