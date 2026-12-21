#pragma once

#include <string_view>

namespace traceql {

    /// @brief Scans `dir` and writes a project-agnostic `.traceql.json` configuration.
    /// @return Process exit code (`0` on success, `1` on error or if file exists without `force`).
    [[nodiscard]] int runInitConfig(std::string_view dir, bool force);

} // namespace traceql
