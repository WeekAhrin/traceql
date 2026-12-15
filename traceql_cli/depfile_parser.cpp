#include "traceql_cli/depfile_parser.h"

#include <cctype>
#include <fstream>
#include <sstream>
#include <unordered_set>

namespace traceql {

    std::vector<std::string> parseDepfile(const std::filesystem::path &dep_path) {
        std::ifstream in(dep_path, std::ios::binary);
        if (!in.is_open()) {
            return {};
        }
        std::ostringstream ss;
        ss << in.rdbuf();
        return parseDepfileContent(ss.str());
    }

    std::vector<std::string> parseDepfileContent(std::string_view content) {
        // Normalize `\\\r\n` and `\\\n` line continuations to a single space.
        std::string unfolded;
        unfolded.reserve(content.size());
        for (size_t i = 0; i < content.size(); ++i) {
            if (content[i] == '\\' && i + 1 < content.size()) {
                if (content[i + 1] == '\n') {
                    unfolded.push_back(' ');
                    ++i;
                    continue;
                }
                if (content[i + 1] == '\r' && i + 2 < content.size() && content[i + 2] == '\n') {
                    unfolded.push_back(' ');
                    i += 2;
                    continue;
                }
            }
            unfolded.push_back(content[i]);
        }

        // Find the target separator `:` (skipping any `:` that is part of a drive letter like `C:\`).
        size_t colon_pos = std::string::npos;
        for (size_t i = 0; i < unfolded.size(); ++i) {
            if (unfolded[i] == '\\' && i + 1 < unfolded.size()) {
                ++i;
                continue;
            }
            if (unfolded[i] == ':') {
                const bool is_drive_letter =
                    (i == 1 && std::isalpha(static_cast<unsigned char>(unfolded[0])) &&
                     i + 1 < unfolded.size() && (unfolded[i + 1] == '\\' || unfolded[i + 1] == '/'));
                if (!is_drive_letter) {
                    colon_pos = i;
                    break;
                }
            }
        }
        if (colon_pos == std::string::npos) {
            return {};
        }

        std::vector<std::string> deps;
        std::unordered_set<std::string> seen;
        std::string current;
        const std::string_view rest = std::string_view(unfolded).substr(colon_pos + 1);

        auto flush = [&]() {
            if (!current.empty()) {
                if (seen.insert(current).second) {
                    deps.push_back(current);
                }
                current.clear();
            }
        };

        for (size_t i = 0; i < rest.size(); ++i) {
            const char c = rest[i];
            if (c == '\\' && i + 1 < rest.size()) {
                const char next = rest[i + 1];
                if (next == ' ' || next == '#' || next == '\\' || next == ':') {
                    current.push_back(next);
                    ++i;
                    continue;
                }
            }
            if (std::isspace(static_cast<unsigned char>(c))) {
                flush();
            } else {
                current.push_back(c);
            }
        }
        flush();

        return deps;
    }

} // namespace traceql
