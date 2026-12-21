#pragma once

#include "traceql_analysis/perf_analyzer.h"
#include "traceql_cli/cli_runner.h"

#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace traceql {

    /// @brief Returns the first line of `text`, stripping trailing CR/spaces.
    [[nodiscard]] std::string firstLineOf(std::string_view text);

    /// @brief Returns true if executable `cmd` exists on `PATH`.
    [[nodiscard]] bool isCommandOnPath(std::string_view cmd);

    /// @brief Runs a subprocess capturing merged stdout/stderr, with optional extra env and timeout.
    [[nodiscard]] int runSubprocess(const std::vector<std::string> &args, const std::string &cwd,
                                    std::string &stderr_out,
                                    const std::vector<std::pair<std::string, std::string>> &extra_env = {},
                                    uint32_t timeout_sec = 0, bool *timed_out = nullptr);

    /// @brief Executes `--run-and-profile` workflow according to `opts.profile_mode` and returns hotspots.
    [[nodiscard]] std::vector<RuntimeHotspot> runAndCollectProfile(const CliOptions &opts, std::string &source_out);

} // namespace traceql
