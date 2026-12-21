#include "traceql_base/suppression.h"

#include <cctype>
#include <fstream>
#include <sstream>

namespace traceql {

    namespace {

        char toLowerAsciiChar(char c) noexcept {
            return static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        }

        bool equalsIgnoreCasePrefix(std::string_view text, std::string_view prefix) noexcept {
            if (text.size() < prefix.size()) {
                return false;
            }
            for (size_t i = 0; i < prefix.size(); ++i) {
                if (toLowerAsciiChar(text[i]) != toLowerAsciiChar(prefix[i])) {
                    return false;
                }
            }
            return true;
        }

        bool equalsIgnoreCase(std::string_view a, std::string_view b) noexcept {
            return a.size() == b.size() && equalsIgnoreCasePrefix(a, b);
        }

        std::string normalizePathKey(std::string_view path) {
            std::string out;
            out.reserve(path.size());
            for (char c : path) {
                out.push_back(c == '\\' ? '/' : c);
            }
            while (out.starts_with("./")) {
                out.erase(0, 2);
            }
            return out;
        }

        bool pathKeysMatch(std::string_view stored, std::string_view query) noexcept {
            auto normEq = [](std::string_view a, std::string_view b) noexcept -> bool {
                if (a.size() != b.size()) {
                    return false;
                }
                for (size_t i = 0; i < a.size(); ++i) {
                    const char ca = (a[i] == '\\') ? '/' : a[i];
                    const char cb = (b[i] == '\\') ? '/' : b[i];
                    if (ca != cb) {
                        return false;
                    }
                }
                return true;
            };
            while (query.starts_with("./")) {
                query.remove_prefix(2);
            }
            if (normEq(stored, query)) {
                return true;
            }
            if (stored.size() > query.size()) {
                const size_t diff = stored.size() - query.size();
                if (stored[diff - 1] == '/' && normEq(stored.substr(diff), query)) {
                    return true;
                }
            } else if (query.size() > stored.size()) {
                const size_t diff = query.size() - stored.size();
                const char sep = query[diff - 1];
                if ((sep == '/' || sep == '\\') && normEq(stored, query.substr(diff))) {
                    return true;
                }
            }
            return false;
        }

        bool matchesRulePattern(std::string_view pattern, std::string_view rule_id) noexcept {
            if (pattern.empty()) {
                return false;
            }
            if (pattern == "*") {
                return true;
            }
            if (pattern.back() == '*') {
                return equalsIgnoreCasePrefix(rule_id, pattern.substr(0, pattern.size() - 1));
            }
            return equalsIgnoreCase(pattern, rule_id);
        }

        std::string_view trimView(std::string_view sv) noexcept {
            while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.front()))) {
                sv.remove_prefix(1);
            }
            while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.back()))) {
                sv.remove_suffix(1);
            }
            return sv;
        }

        void parseRuleList(std::string_view raw, std::vector<std::string> &out) {
            // Stop before optional trailing rationale markers like "-- reason" or "(reason)".
            size_t cut = raw.size();
            const size_t dash_pos = raw.find("--");
            if (dash_pos != std::string_view::npos && dash_pos < cut) {
                cut = dash_pos;
            }
            const size_t paren_pos = raw.find('(');
            if (paren_pos != std::string_view::npos && paren_pos < cut) {
                cut = paren_pos;
            }
            raw = raw.substr(0, cut);

            size_t start = 0;
            while (start <= raw.size()) {
                const size_t comma = raw.find(',', start);
                std::string_view tok =
                    (comma == std::string_view::npos) ? raw.substr(start) : raw.substr(start, comma - start);
                tok = trimView(tok);
                if (!tok.empty()) {
                    // Only take the first whitespace-delimited token in case of trailing prose.
                    size_t ws = 0;
                    while (ws < tok.size() && !std::isspace(static_cast<unsigned char>(tok[ws]))) {
                        ++ws;
                    }
                    tok = tok.substr(0, ws);
                    if (!tok.empty()) {
                        out.emplace_back(tok);
                    }
                }
                if (comma == std::string_view::npos) {
                    break;
                }
                start = comma + 1;
            }
        }

        enum class DirectiveKind { None = 0, SameLine, NextLine, File };

        struct ParsedDirective {
            DirectiveKind kind{DirectiveKind::None};
            std::vector<std::string> rules;
        };

        void parseCommentText(std::string_view comment, std::vector<ParsedDirective> &out) {
            static constexpr std::string_view kNextLine = "traceql-ignore-next-line";
            static constexpr std::string_view kFile = "traceql-ignore-file";
            static constexpr std::string_view kSameLine = "traceql-ignore";

            size_t line_start = 0;
            while (line_start <= comment.size()) {
                const size_t nl = comment.find('\n', line_start);
                std::string_view line =
                    (nl == std::string_view::npos) ? comment.substr(line_start) : comment.substr(line_start, nl - line_start);

                // Search case-insensitively for `traceql-ignore*`.
                size_t search_pos = 0;
                while (search_pos < line.size()) {
                    size_t found = std::string_view::npos;
                    for (size_t i = search_pos; i + kSameLine.size() <= line.size(); ++i) {
                        if (equalsIgnoreCasePrefix(line.substr(i), kSameLine)) {
                            found = i;
                            break;
                        }
                    }
                    if (found == std::string_view::npos) {
                        break;
                    }

                    std::string_view tail = line.substr(found);
                    DirectiveKind kind = DirectiveKind::None;
                    size_t prefix_len = 0;

                    if (equalsIgnoreCasePrefix(tail, kNextLine)) {
                        kind = DirectiveKind::NextLine;
                        prefix_len = kNextLine.size();
                    } else if (equalsIgnoreCasePrefix(tail, kFile)) {
                        kind = DirectiveKind::File;
                        prefix_len = kFile.size();
                    } else if (equalsIgnoreCasePrefix(tail, kSameLine)) {
                        kind = DirectiveKind::SameLine;
                        prefix_len = kSameLine.size();
                    }

                    if (kind != DirectiveKind::None) {
                        std::string_view rest = tail.substr(prefix_len);
                        if (!rest.empty() && rest.front() == ':') {
                            rest.remove_prefix(1);
                            ParsedDirective dir;
                            dir.kind = kind;
                            parseRuleList(rest, dir.rules);
                            if (!dir.rules.empty()) {
                                out.push_back(std::move(dir));
                            }
                        } else if (trimView(rest).empty()) {
                            // Bare directive without ':' suppresses nothing unless rules are specified.
                        }
                    }

                    search_pos = found + (prefix_len > 0 ? prefix_len : kSameLine.size());
                }

                if (nl == std::string_view::npos) {
                    break;
                }
                line_start = nl + 1;
            }
        }

    } // namespace

    bool SuppressionIndex::loadFile(const std::filesystem::path &path) {
        std::ifstream in(path, std::ios::binary);
        if (!in.is_open()) {
            return false;
        }
        std::ostringstream ss;
        ss << in.rdbuf();
        parseContent(path.string(), ss.str());
        return true;
    }

    void SuppressionIndex::parseContent(std::string_view file_key, std::string_view content) {
        FileSuppressions entry;
        uint32_t line_num = 1;
        bool in_string = false;
        bool in_char = false;

        auto recordDirectives = [&](uint32_t directive_line, const std::vector<ParsedDirective> &dirs) {
            for (const auto &d : dirs) {
                if (d.kind == DirectiveKind::File) {
                    entry.file_rules.insert(entry.file_rules.end(), d.rules.begin(), d.rules.end());
                } else if (d.kind == DirectiveKind::NextLine) {
                    auto &vec = entry.line_rules[directive_line + 1];
                    vec.insert(vec.end(), d.rules.begin(), d.rules.end());
                } else if (d.kind == DirectiveKind::SameLine) {
                    auto &vec = entry.line_rules[directive_line];
                    vec.insert(vec.end(), d.rules.begin(), d.rules.end());
                }
            }
        };

        std::vector<ParsedDirective> dirs;
        for (size_t i = 0; i < content.size(); ++i) {
            const char c = content[i];
            if (c == '\n') {
                ++line_num;
                in_string = false;
                in_char = false;
                continue;
            }
            if (in_string) {
                if (c == '\\' && i + 1 < content.size() && content[i + 1] != '\n') {
                    ++i;
                } else if (c == '"') {
                    in_string = false;
                }
                continue;
            }
            if (in_char) {
                if (c == '\\' && i + 1 < content.size() && content[i + 1] != '\n') {
                    ++i;
                } else if (c == '\'') {
                    in_char = false;
                }
                continue;
            }
            if (c == '"') {
                in_string = true;
                continue;
            }
            if (c == '\'') {
                in_char = true;
                continue;
            }
            if (c == '/' && i + 1 < content.size() && content[i + 1] == '/') {
                const size_t start = i + 2;
                size_t end = content.find('\n', start);
                if (end == std::string_view::npos) {
                    end = content.size();
                }
                dirs.clear();
                parseCommentText(content.substr(start, end - start), dirs);
                if (!dirs.empty()) {
                    recordDirectives(line_num, dirs);
                }
                i = (end == content.size()) ? content.size() : (end - 1);
                continue;
            }
            if (c == '/' && i + 1 < content.size() && content[i + 1] == '*') {
                const size_t start = i + 2;
                const uint32_t start_line = line_num;
                size_t end = content.find("*/", start);
                const size_t block_end = (end == std::string_view::npos) ? content.size() : end;
                uint32_t cur_line = start_line;
                size_t seg_start = start;
                while (seg_start <= block_end) {
                    size_t nl = content.find('\n', seg_start);
                    if (nl == std::string_view::npos || nl > block_end) {
                        nl = block_end;
                    }
                    dirs.clear();
                    parseCommentText(content.substr(seg_start, nl - seg_start), dirs);
                    if (!dirs.empty()) {
                        recordDirectives(cur_line, dirs);
                    }
                    if (nl == block_end) {
                        break;
                    }
                    ++cur_line;
                    seg_start = nl + 1;
                }
                line_num = cur_line;
                i = (end == std::string_view::npos) ? content.size() : (end + 1);
                continue;
            }
        }

        if (!entry.file_rules.empty() || !entry.line_rules.empty()) {
            files_[normalizePathKey(file_key)] = std::move(entry);
        }
    }

    bool SuppressionIndex::isSuppressed(std::string_view file, uint32_t line,
                                        std::string_view rule_id) const noexcept {
        if (files_.empty() || file.empty() || rule_id.empty()) {
            return false;
        }

        auto checkEntry = [&](const FileSuppressions &entry) noexcept -> bool {
            for (const std::string &pat : entry.file_rules) {
                if (matchesRulePattern(pat, rule_id)) {
                    return true;
                }
            }
            const auto it = entry.line_rules.find(line);
            if (it != entry.line_rules.end()) {
                for (const std::string &pat : it->second) {
                    if (matchesRulePattern(pat, rule_id)) {
                        return true;
                    }
                }
            }
            return false;
        };

        for (const auto &[stored_key, entry] : files_) {
            if (pathKeysMatch(stored_key, file)) {
                if (checkEntry(entry)) {
                    return true;
                }
            }
        }
        return false;
    }

    size_t SuppressionIndex::suppressedFileCount() const noexcept { return files_.size(); }

} // namespace traceql
