#pragma once

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace traceql {

    /// @brief Cached index of inline source suppression comments (`traceql-ignore*`).
    ///
    /// Supported directives in `//` line comments or `/* ... */` block comments:
    /// - `traceql-ignore: <rule-id>[, <prefix/*>, ...]` — suppresses on the same line.
    /// - `traceql-ignore-next-line: <rule-id>[, ...]` — suppresses on the next line.
    /// - `traceql-ignore-file: <rule-id>[, ...]` — suppresses the entire file.
    class SuppressionIndex {
      public:
        /// @brief Loads and parses suppression comments from `path`. Returns false if unreadable.
        bool loadFile(const std::filesystem::path &path);

        /// @brief Parses suppression comments from in-memory source `content` under `file_key`.
        void parseContent(std::string_view file_key, std::string_view content);

        /// @brief Returns true if `rule_id` is suppressed at `(file, line)`.
        [[nodiscard]] bool isSuppressed(std::string_view file, uint32_t line,
                                        std::string_view rule_id) const noexcept;

        /// @brief Returns the number of indexed files that contain at least one suppression rule.
        [[nodiscard]] size_t suppressedFileCount() const noexcept;

      private:
        struct FileSuppressions {
            std::vector<std::string> file_rules;
            std::unordered_map<uint32_t, std::vector<std::string>> line_rules;
        };

        std::unordered_map<std::string, FileSuppressions> files_;
    };

} // namespace traceql
