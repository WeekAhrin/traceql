#include "traceql_analysis/dataset_loader_internal.h"

#include <algorithm>
#include <cctype>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

namespace traceql::dataset_detail {


        std::string trim(std::string_view sv) {
            size_t start = 0;
            while (start < sv.size() && std::isspace(static_cast<unsigned char>(sv[start]))) {
                ++start;
            }
            size_t end = sv.size();
            while (end > start && std::isspace(static_cast<unsigned char>(sv[end - 1]))) {
                --end;
            }
            return std::string(sv.substr(start, end - start));
        }

        std::string toLower(std::string_view sv) {
            std::string out(sv);
            for (char &ch : out) {
                ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
            }
            return out;
        }

        std::string stripQuotes(std::string_view sv) {
            std::string s = trim(sv);
            if (s.size() >= 2 && ((s.front() == '"' && s.back() == '"') || (s.front() == '\'' && s.back() == '\''))) {
                return s.substr(1, s.size() - 2);
            }
            return s;
        }

        uint32_t severityToRisk(std::string_view sev) {
            const std::string low = toLower(sev);
            if (low == "critical")
                return 90;
            if (low == "high")
                return 75;
            if (low == "medium")
                return 55;
            if (low == "low")
                return 35;
            if (low == "informational" || low == "info")
                return 15;
            return 55;
        }

        uint32_t categoryToDefaultRisk(std::string_view cat) {
            const std::string low = toLower(cat);
            if (low.find("inject") != std::string::npos || low.find("syscall") != std::string::npos ||
                low.find("evasion") != std::string::npos || low.find("hook") != std::string::npos) {
                return 80;
            }
            if (low.find("memory") != std::string::npos || low.find("dynamic") != std::string::npos ||
                low.find("anti") != std::string::npos || low.find("spy") != std::string::npos) {
                return 68;
            }
            if (low.find("enum") != std::string::npos || low.find("internet") != std::string::npos ||
                low.find("helper") != std::string::npos) {
                return 50;
            }
            return 60;
        }

        std::string normalizeSymbolKey(std::string_view sym) {
            if (sym.size() > 2 && sym[0] == ':' && sym[1] == ':' && sym.find("::", 2) == std::string_view::npos) {
                return std::string(sym.substr(2));
            }
            return std::string(sym);
        }

        void appendUnique(std::vector<std::string> &out, std::string value) {
            if (value.empty())
                return;
            if (std::find(out.begin(), out.end(), value) == out.end()) {
                out.push_back(std::move(value));
            }
        }

        std::vector<std::string> parseTomlStringList(std::string_view text) {
            std::vector<std::string> items;
            size_t i = 0;
            while (i < text.size()) {
                const char q = text[i];
                if (q == '"' || q == '\'') {
                    const size_t start = ++i;
                    while (i < text.size()) {
                        if (q == '"' && text[i] == '\\' && i + 1 < text.size()) {
                            i += 2;
                            continue;
                        }
                        if (text[i] == q)
                            break;
                        ++i;
                    }
                    if (i > start) {
                        items.emplace_back(text.substr(start, i - start));
                    }
                    if (i < text.size())
                        ++i;
                } else {
                    ++i;
                }
            }
            return items;
        }

        bool isIdentifierChar(char ch) {
            const unsigned char uch = static_cast<unsigned char>(ch);
            return std::isalnum(uch) != 0 || ch == '_';
        }

        bool containsWholeWord(std::string_view haystack, std::string_view word) {
            if (word.empty() || haystack.size() < word.size())
                return false;
            size_t pos = 0;
            while ((pos = haystack.find(word, pos)) != std::string_view::npos) {
                const bool left_ok = (pos == 0) || !isIdentifierChar(haystack[pos - 1]);
                const size_t end = pos + word.size();
                const bool right_ok = (end == haystack.size()) || !isIdentifierChar(haystack[end]);
                if (left_ok && right_ok) {
                    return true;
                }
                pos += word.size();
            }
            return false;
        }

        std::string stripEqlNegationsAndComments(std::string_view query) {
            std::string out;
            out.reserve(query.size());
            size_t i = 0;
            while (i < query.size()) {
                // Skip /* ... */ comments
                if (i + 1 < query.size() && query[i] == '/' && query[i + 1] == '*') {
                    i += 2;
                    while (i + 1 < query.size() && !(query[i] == '*' && query[i + 1] == '/')) {
                        ++i;
                    }
                    i = (i + 1 < query.size()) ? (i + 2) : query.size();
                    out.push_back(' ');
                    continue;
                }
                // Preserve triple-quoted strings intact
                if ((query.substr(i, 3) == "\"\"\"" || query.substr(i, 3) == "'''")) {
                    const std::string_view delim = query.substr(i, 3);
                    const size_t start = i;
                    i += 3;
                    while (i + 3 <= query.size() && query.substr(i, 3) != delim) {
                        ++i;
                    }
                    i = (i + 3 <= query.size()) ? (i + 3) : query.size();
                    out.append(query.substr(start, i - start));
                    continue;
                }
                // Preserve single/double-quoted strings intact
                if (query[i] == '"' || query[i] == '\'') {
                    const char q = query[i];
                    const size_t start = i++;
                    while (i < query.size() && query[i] != q) {
                        if (q == '"' && query[i] == '\\' && i + 1 < query.size()) {
                            i += 2;
                        } else {
                            ++i;
                        }
                    }
                    if (i < query.size())
                        ++i;
                    out.append(query.substr(start, i - start));
                    continue;
                }
                // Skip `not (...)` exclusion blocks
                if (i + 3 <= query.size() && (query[i] == 'n' || query[i] == 'N') &&
                    (query[i + 1] == 'o' || query[i + 1] == 'O') && (query[i + 2] == 't' || query[i + 2] == 'T') &&
                    (i == 0 || !isIdentifierChar(query[i - 1])) &&
                    (i + 3 == query.size() || !isIdentifierChar(query[i + 3]))) {
                    size_t j = i + 3;
                    while (j < query.size() && std::isspace(static_cast<unsigned char>(query[j]))) {
                        ++j;
                    }
                    if (j < query.size() && query[j] == '(') {
                        int depth = 0;
                        while (j < query.size()) {
                            if (query[j] == '"' || query[j] == '\'') {
                                const char q = query[j++];
                                while (j < query.size() && query[j] != q) {
                                    if (q == '"' && query[j] == '\\' && j + 1 < query.size()) {
                                        j += 2;
                                    } else {
                                        ++j;
                                    }
                                }
                                if (j < query.size())
                                    ++j;
                                continue;
                            }
                            if (query[j] == '(') {
                                ++depth;
                            } else if (query[j] == ')') {
                                --depth;
                                if (depth == 0) {
                                    ++j;
                                    break;
                                }
                            }
                            ++j;
                        }
                        out.push_back(' ');
                        i = j;
                        continue;
                    }
                }
                out.push_back(query[i++]);
            }
            return out;
        }

        // kRegexPrefix is defined in dataset_loader_internal.h

        std::string cleanElasticPattern(std::string val, bool allow_paths_and_wildcards) {
            val = trim(val);
            if (val.empty())
                return {};
            if (!allow_paths_and_wildcards) {
                if (val.find('*') != std::string::npos || val.find('?') != std::string::npos ||
                    val.find('/') != std::string::npos || val.find('\\') != std::string::npos) {
                    return {};
                }
                return val;
            }
            if (val.rfind("?:\\", 0) == 0 || val.rfind("?:/", 0) == 0) {
                val.replace(0, 2, "*");
            }
            return val;
        }

        size_t coreTokenLength(std::string_view sv) {
            size_t start = 0;
            size_t end = sv.size();
            while (start < end &&
                   (sv[start] == '*' || sv[start] == '?' || std::isspace(static_cast<unsigned char>(sv[start])))) {
                ++start;
            }
            while (end > start && (sv[end - 1] == '*' || sv[end - 1] == '?' ||
                                   std::isspace(static_cast<unsigned char>(sv[end - 1])))) {
                --end;
            }
            return end - start;
        }

        void extractFieldQuotedValues(std::string_view query, std::string_view field_name,
                                      std::vector<std::string> &out, const std::vector<std::string_view> &ignore_list,
                                      bool allow_paths_and_wildcards, size_t min_core_len) {
            size_t pos = 0;
            while ((pos = query.find(field_name, pos)) != std::string_view::npos) {
                const size_t after_field = pos + field_name.size();
                if (pos > 0 && isIdentifierChar(query[pos - 1])) {
                    pos = after_field;
                    continue;
                }
                if (after_field < query.size() && isIdentifierChar(query[after_field])) {
                    pos = after_field;
                    continue;
                }
                size_t cur = after_field;
                while (cur < query.size() && std::isspace(static_cast<unsigned char>(query[cur]))) {
                    ++cur;
                }
                // Match operators: ==, :, in, like~, like, regex~, regex
                bool is_regex_op = false;
                if (cur + 1 < query.size() && query[cur] == '=' && query[cur + 1] == '=') {
                    cur += 2;
                } else if (cur < query.size() && query[cur] == ':') {
                    cur += 1;
                } else if (cur + 2 <= query.size() && query.substr(cur, 2) == "in" &&
                           (cur + 2 == query.size() || !isIdentifierChar(query[cur + 2]))) {
                    cur += 2;
                } else if (allow_paths_and_wildcards && cur + 5 <= query.size() && query.substr(cur, 5) == "like~" &&
                           (cur + 5 == query.size() || !isIdentifierChar(query[cur + 5]))) {
                    cur += 5;
                } else if (allow_paths_and_wildcards && cur + 4 <= query.size() && query.substr(cur, 4) == "like" &&
                           (cur + 4 == query.size() || !isIdentifierChar(query[cur + 4]))) {
                    cur += 4;
                } else if (allow_paths_and_wildcards && cur + 6 <= query.size() && query.substr(cur, 6) == "regex~" &&
                           (cur + 6 == query.size() || !isIdentifierChar(query[cur + 6]))) {
                    cur += 6;
                    is_regex_op = true;
                } else if (allow_paths_and_wildcards && cur + 5 <= query.size() && query.substr(cur, 5) == "regex" &&
                           (cur + 5 == query.size() || !isIdentifierChar(query[cur + 5]))) {
                    cur += 5;
                    is_regex_op = true;
                } else {
                    pos = after_field;
                    continue;
                }

                while (cur < query.size() && std::isspace(static_cast<unsigned char>(query[cur]))) {
                    ++cur;
                }

                auto acceptCandidate = [&](std::string val) {
                    if (is_regex_op) {
                        if (val.size() >= min_core_len) {
                            appendUnique(out, std::string(kRegexPrefix) + val);
                        }
                        return;
                    }
                    val = cleanElasticPattern(std::move(val), allow_paths_and_wildcards);
                    if (val.empty() || coreTokenLength(val) < min_core_len) {
                        return;
                    }
                    const std::string low = toLower(val);
                    for (std::string_view ign : ignore_list) {
                        if (low == ign)
                            return;
                    }
                    appendUnique(out, std::move(val));
                };

                if (cur < query.size() && query[cur] == '(') {
                    const size_t close = query.find(')', cur + 1);
                    if (close != std::string_view::npos) {
                        for (auto &item : parseTomlStringList(query.substr(cur + 1, close - cur - 1))) {
                            acceptCandidate(std::move(item));
                        }
                        cur = close + 1;
                    }
                } else if (cur + 3 <= query.size() &&
                           (query.substr(cur, 3) == "\"\"\"" || query.substr(cur, 3) == "'''")) {
                    const std::string_view delim = query.substr(cur, 3);
                    cur += 3;
                    const size_t close = query.find(delim, cur);
                    if (close != std::string_view::npos) {
                        acceptCandidate(std::string(query.substr(cur, close - cur)));
                        cur = close + 3;
                    }
                } else if (cur < query.size() && (query[cur] == '"' || query[cur] == '\'')) {
                    const char q = query[cur];
                    const size_t start = ++cur;
                    while (cur < query.size() && query[cur] != q) {
                        if (q == '"' && query[cur] == '\\' && cur + 1 < query.size()) {
                            cur += 2;
                        } else {
                            ++cur;
                        }
                    }
                    if (cur > start) {
                        acceptCandidate(std::string(query.substr(start, cur - start)));
                    }
                }
                pos = std::max(cur, after_field);
            }
        }

        std::vector<std::string_view> splitEqlTopLevelAnd(std::string_view query) {
            std::vector<std::string_view> chunks;
            int paren_depth = 0;
            int bracket_depth = 0;
            char quote = 0;
            size_t chunk_start = 0;

            for (size_t i = 0; i < query.size(); ++i) {
                const char ch = query[i];
                if (quote != 0) {
                    if (quote == '"' && ch == '\\' && i + 1 < query.size()) {
                        ++i;
                        continue;
                    }
                    if (ch == quote) {
                        quote = 0;
                    }
                    continue;
                }
                if (ch == '"' || ch == '\'') {
                    quote = ch;
                    continue;
                }
                if (ch == '(') {
                    ++paren_depth;
                    continue;
                }
                if (ch == ')' && paren_depth > 0) {
                    --paren_depth;
                    continue;
                }
                if (ch == '[') {
                    ++bracket_depth;
                    continue;
                }
                if (ch == ']' && bracket_depth > 0) {
                    --bracket_depth;
                    continue;
                }
                if (paren_depth == 0 && bracket_depth == 0 && i + 3 <= query.size()) {
                    const bool left_ok = (i == 0) || !isIdentifierChar(query[i - 1]);
                    const bool right_ok = (i + 3 == query.size()) || !isIdentifierChar(query[i + 3]);
                    if (left_ok && right_ok && (query[i] == 'a' || query[i] == 'A') &&
                        (query[i + 1] == 'n' || query[i + 1] == 'N') && (query[i + 2] == 'd' || query[i + 2] == 'D')) {
                        const std::string_view part = query.substr(chunk_start, i - chunk_start);
                        if (!part.empty())
                            chunks.push_back(part);
                        i += 2;
                        chunk_start = i + 1;
                    }
                }
            }
            if (chunk_start < query.size()) {
                const std::string_view part = query.substr(chunk_start);
                if (!part.empty())
                    chunks.push_back(part);
            }
            return chunks;
        }

        std::vector<std::string> extractElasticIndicatorsFromChunk(std::string_view pos_query) {
            std::vector<std::string> out;
            // 1. Direct API names from EQL `api.name` clauses
            extractFieldQuotedValues(pos_query, "api.name", out, {});

            // 2. Syscall / event action names (excluding generic lifecycle actions)
            static const std::vector<std::string_view> kGenericActions = {
                "start",        "exec",         "end",      "fork",     "exit",   "connection_attempted",
                "file_created", "modification", "creation", "deletion", "rename", "open"};
            extractFieldQuotedValues(pos_query, "event.action", out, kGenericActions);

            // 3. Process, executable, command-line, and file indicators from positive EQL clauses
            static const std::vector<std::string_view> kGenericProcessTokens = {
                "find",    "touch",    "link",      "echo",      "open",     "read",    "write",  "close",  "start",
                "exec",    "exit",     "fork",      "http",      "https",    "auto",    "test",   "true",   "false",
                "null",    "data",     "args",      "file",      "path",     "name",    "type",   "user",   "home",
                "none",    "sudo",     "coreutils", "busybox",   "bash",     "tcsh",    "mksh",   "gzip",   "bzip2",
                "install", "xargs",    "strings",   "command",   "stop",     "service", "node",   "nodejs", "dash",
                "fish",    "truncate", "logger",    "tty",       "user_tty", "base64",  "system", "python", "perl",
                "ruby",    "curl",     "wget",      "vim.basic", "env",      "grep",    "azure",  "kube",   "database"};
            static constexpr std::string_view kEqlIndicatorFields[] = {"process.name",
                                                                       "Target.process.name",
                                                                       "process.parent.name",
                                                                       "process.executable",
                                                                       "process.parent.executable",
                                                                       "process.command_line",
                                                                       "process.parent.command_line",
                                                                       "process.args",
                                                                       "file.name",
                                                                       "file.path",
                                                                       "memfd.name"};
            for (std::string_view field : kEqlIndicatorFields) {
                extractFieldQuotedValues(pos_query, field, out, kGenericProcessTokens, true, 4);
            }
            return out;
        }

        void extractElasticRuleIndicators(std::string_view query, std::string_view title, std::string_view description,
                                          DatasetRule &rule) {
            const std::string pos_query = stripEqlNegationsAndComments(query);

            // Extract known high-signal APIs & syscalls referenced in query, title, or description
            static constexpr std::string_view kKnownApis[] = {"VirtualAlloc",
                                                              "VirtualAllocEx",
                                                              "VirtualProtect",
                                                              "VirtualProtectEx",
                                                              "WriteProcessMemory",
                                                              "ReadProcessMemory",
                                                              "CreateRemoteThread",
                                                              "CreateRemoteThreadEx",
                                                              "NtCreateThreadEx",
                                                              "NtAllocateVirtualMemory",
                                                              "NtWriteVirtualMemory",
                                                              "NtProtectVirtualMemory",
                                                              "OpenProcess",
                                                              "OpenThread",
                                                              "QueueUserAPC",
                                                              "SetThreadContext",
                                                              "ResumeThread",
                                                              "SetWindowsHookEx",
                                                              "SetWindowsHookExA",
                                                              "SetWindowsHookExW",
                                                              "RegisterRawInputDevices",
                                                              "GetAsyncKeyState",
                                                              "GetKeyState",
                                                              "MiniDumpWriteDump",
                                                              "LoadLibrary",
                                                              "LoadLibraryA",
                                                              "LoadLibraryW",
                                                              "GetProcAddress",
                                                              "CreateProcess",
                                                              "CreateProcessA",
                                                              "CreateProcessW",
                                                              "WinExec",
                                                              "ShellExecute",
                                                              "ShellExecuteA",
                                                              "ShellExecuteW",
                                                              "URLDownloadToFile",
                                                              "InternetOpen",
                                                              "InternetConnect",
                                                              "HttpSendRequest",
                                                              "ptrace",
                                                              "memfd_create",
                                                              "process_vm_writev",
                                                              "process_vm_readv",
                                                              "dlopen",
                                                              "dlsym",
                                                              "mprotect",
                                                              "execve",
                                                              "execveat",
                                                              "personality",
                                                              "setsid",
                                                              "bpf"};
            for (std::string_view api : kKnownApis) {
                if (containsWholeWord(pos_query, api) || containsWholeWord(title, api) ||
                    containsWholeWord(description, api)) {
                    appendUnique(rule.apis, std::string(api));
                }
            }

            const std::vector<std::string_view> chunks = splitEqlTopLevelAnd(pos_query);
            size_t group_idx = 0;
            for (std::string_view chunk : chunks) {
                std::vector<std::string> chunk_inds = extractElasticIndicatorsFromChunk(chunk);
                if (!chunk_inds.empty()) {
                    const std::string sel_name = "eql_" + std::to_string(group_idx++);
                    for (auto &ind : chunk_inds) {
                        appendUnique(rule.apis, ind);
                    }
                    rule.selections[sel_name] = std::move(chunk_inds);
                }
            }

            const bool has_and_or_seq = containsWholeWord(pos_query, "and") || containsWholeWord(pos_query, "sequence");
            if (has_and_or_seq && group_idx >= 2) {
                rule.condition_expr = "all of them";
            } else {
                rule.selections.clear();
            }
        }

} // namespace traceql::dataset_detail
