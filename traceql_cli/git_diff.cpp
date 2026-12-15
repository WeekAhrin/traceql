#include "traceql_cli/git_diff.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <sstream>
#include <sys/wait.h>
#include <unordered_set>

namespace traceql {

    namespace {

        std::string shellSingleQuote(std::string_view sv) {
            std::string out;
            out.reserve(sv.size() + 4);
            out.push_back('\'');
            for (const char c : sv) {
                if (c == '\'') {
                    out += "'\\''";
                } else {
                    out.push_back(c);
                }
            }
            out.push_back('\'');
            return out;
        }

        std::string normalizeSlashes(std::string_view sv) {
            std::string out(sv);
            std::replace(out.begin(), out.end(), '\\', '/');
            return out;
        }

        bool runPopenCommand(const std::string &cmd, std::string &stdout_out, int &exit_code) {
            stdout_out.clear();
            FILE *pipe = popen(cmd.c_str(), "r");
            if (pipe == nullptr) {
                exit_code = -1;
                return false;
            }
            std::array<char, 4096> buf{};
            while (std::fgets(buf.data(), static_cast<int>(buf.size()), pipe) != nullptr) {
                stdout_out += buf.data();
            }
            const int status = pclose(pipe);
            if (status == -1) {
                exit_code = -1;
                return false;
            }
            if (WIFEXITED(status)) {
                exit_code = WEXITSTATUS(status);
            } else {
                exit_code = -1;
            }
            return exit_code == 0;
        }

        bool parseHunkHeader(std::string_view line, uint32_t &out_start, uint32_t &out_count) {
            // Format: @@ -old_start[,old_count] +new_start[,new_count] @@...
            if (!line.starts_with("@@ ")) {
                return false;
            }
            const size_t plus_pos = line.find(" +", 3);
            if (plus_pos == std::string_view::npos) {
                return false;
            }
            size_t pos = plus_pos + 2;
            if (pos >= line.size() || !std::isdigit(static_cast<unsigned char>(line[pos]))) {
                return false;
            }
            uint64_t start_val = 0;
            while (pos < line.size() && std::isdigit(static_cast<unsigned char>(line[pos]))) {
                start_val = start_val * 10 + static_cast<uint64_t>(line[pos] - '0');
                ++pos;
            }
            uint64_t count_val = 1;
            if (pos < line.size() && line[pos] == ',') {
                ++pos;
                count_val = 0;
                while (pos < line.size() && std::isdigit(static_cast<unsigned char>(line[pos]))) {
                    count_val = count_val * 10 + static_cast<uint64_t>(line[pos] - '0');
                    ++pos;
                }
            }
            out_start = static_cast<uint32_t>(start_val);
            out_count = static_cast<uint32_t>(count_val);
            return true;
        }

    } // namespace

    bool GitDiffFilter::loadFromBase(std::string_view diff_base, std::string &error_out) {
        error_out.clear();
        if (diff_base.empty()) {
            error_out = "empty diff_base";
            return false;
        }

        std::string top_out;
        int top_code = 0;
        std::filesystem::path root;
        if (runPopenCommand("git rev-parse --show-toplevel 2>/dev/null", top_out, top_code)) {
            while (!top_out.empty() && (top_out.back() == '\n' || top_out.back() == '\r')) {
                top_out.pop_back();
            }
            if (!top_out.empty()) {
                std::error_code ec;
                const auto canon = std::filesystem::weakly_canonical(top_out, ec);
                root = ec ? std::filesystem::path(top_out) : canon;
            }
        }

        std::string diff_cmd = "git ";
        if (!root.empty()) {
            diff_cmd += "-C " + shellSingleQuote(root.string()) + " ";
        }
        diff_cmd += "diff --unified=0 " + shellSingleQuote(diff_base) + " 2>&1";

        std::string diff_out;
        int diff_code = 0;
        if (!runPopenCommand(diff_cmd, diff_out, diff_code)) {
            error_out = diff_out.empty() ? ("git diff exited with code " + std::to_string(diff_code)) : diff_out;
            return false;
        }

        parseUnifiedDiff(diff_out, std::move(root));
        return true;
    }

    void GitDiffFilter::parseUnifiedDiff(std::string_view diff_text, std::filesystem::path repo_root) {
        repo_root_ = std::move(repo_root);
        changed_ranges_.clear();

        std::string current_file;
        bool has_current = false;

        size_t pos = 0;
        while (pos < diff_text.size()) {
            size_t eol = diff_text.find('\n', pos);
            if (eol == std::string_view::npos) {
                eol = diff_text.size();
            }
            std::string_view line = diff_text.substr(pos, eol - pos);
            if (!line.empty() && line.back() == '\r') {
                line.remove_suffix(1);
            }
            pos = eol + 1;

            if (line.starts_with("+++ ")) {
                std::string_view target = line.substr(4);
                while (!target.empty() && std::isspace(static_cast<unsigned char>(target.front()))) {
                    target.remove_prefix(1);
                }
                while (!target.empty() && std::isspace(static_cast<unsigned char>(target.back()))) {
                    target.remove_suffix(1);
                }
                if (target == "/dev/null") {
                    current_file.clear();
                    has_current = false;
                    continue;
                }
                if (target.starts_with("b/")) {
                    target.remove_prefix(2);
                }
                current_file = normalizeSlashes(target);
                has_current = true;
                changed_ranges_.try_emplace(current_file);
            } else if (has_current && line.starts_with("@@ ")) {
                uint32_t start = 0;
                uint32_t count = 0;
                if (parseHunkHeader(line, start, count)) {
                    changed_ranges_[current_file].push_back({start, count});
                }
            }
        }
    }

    const std::vector<DiffLineRange> *GitDiffFilter::lookupRanges(std::string_view file_path) const {
        if (file_path.empty()) {
            return nullptr;
        }
        const std::string norm = normalizeSlashes(file_path);
        if (const auto it = changed_ranges_.find(norm); it != changed_ranges_.end()) {
            return &it->second;
        }

        if (!repo_root_.empty()) {
            std::error_code ec;
            const auto canon = std::filesystem::weakly_canonical(file_path, ec);
            if (!ec) {
                const auto rel = canon.lexically_relative(repo_root_);
                if (!rel.empty() && rel.native().rfind("..", 0) != 0) {
                    const std::string rel_str = normalizeSlashes(rel.generic_string());
                    if (const auto it = changed_ranges_.find(rel_str); it != changed_ranges_.end()) {
                        return &it->second;
                    }
                }
            }
        }

        for (const auto &[rel_path, ranges] : changed_ranges_) {
            if (norm.size() > rel_path.size() &&
                norm[norm.size() - rel_path.size() - 1] == '/' &&
                norm.compare(norm.size() - rel_path.size(), rel_path.size(), rel_path) == 0) {
                return &ranges;
            }
        }
        return nullptr;
    }

    bool GitDiffFilter::containsLocation(std::string_view file_path, uint32_t line) const {
        const auto *ranges = lookupRanges(file_path);
        if (ranges == nullptr) {
            return false;
        }
        if (line == 0) {
            return true;
        }
        for (const auto &r : *ranges) {
            const uint32_t span = std::max<uint32_t>(1U, r.count);
            if (line >= r.start && line < r.start + span) {
                return true;
            }
        }
        return false;
    }

    std::vector<BehaviorFinding>
    GitDiffFilter::filterBehaviorFindings(const std::vector<BehaviorFinding> &findings) const {
        std::unordered_set<std::string> changed_callers;
        for (const auto &f : findings) {
            if (!f.caller.empty() && containsLocation(f.file, f.line)) {
                changed_callers.insert(f.caller);
            }
        }

        std::vector<BehaviorFinding> kept;
        kept.reserve(findings.size());
        for (const auto &f : findings) {
            if (containsLocation(f.file, f.line) || (!f.caller.empty() && changed_callers.contains(f.caller))) {
                kept.push_back(f);
            }
        }
        return kept;
    }

    void GitDiffFilter::filterProgramReport(ProgramReport &report) const {
        std::unordered_set<std::string> changed_callers;
        for (const auto &b : report.behavior_findings) {
            if (!b.caller.empty() && containsLocation(b.file, b.line)) {
                changed_callers.insert(b.caller);
            }
        }

        std::vector<ReportBehaviorSummary> kept_beh;
        kept_beh.reserve(report.behavior_findings.size());
        for (auto &b : report.behavior_findings) {
            if (containsLocation(b.file, b.line) || (!b.caller.empty() && changed_callers.contains(b.caller))) {
                kept_beh.push_back(std::move(b));
            }
        }
        report.behavior_findings = std::move(kept_beh);

        std::vector<PerfFinding> kept_perf;
        kept_perf.reserve(report.perf_findings.size());
        for (auto &pf : report.perf_findings) {
            if (containsLocation(pf.file, pf.line)) {
                kept_perf.push_back(std::move(pf));
            }
        }
        report.perf_findings = std::move(kept_perf);
    }

} // namespace traceql
