#include "traceql_analysis/perf_analyzer.h"

#include <algorithm>
#include <cctype>
#include <fstream>
#include <nlohmann/json.hpp>
#include <sstream>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace traceql {

    namespace {
        bool matchesHotspotName(std::string_view finding_sym, std::string_view hotspot_name) noexcept {
            if (finding_sym.empty() || hotspot_name.empty()) {
                return false;
            }
            if (finding_sym == hotspot_name) {
                return true;
            }
            if (finding_sym.size() > hotspot_name.size() + 2 &&
                finding_sym.ends_with(hotspot_name) &&
                finding_sym.substr(finding_sym.size() - hotspot_name.size() - 2, 2) == "::") {
                return true;
            }
            if (hotspot_name.size() > finding_sym.size() + 2 &&
                hotspot_name.ends_with(finding_sym) &&
                hotspot_name.substr(hotspot_name.size() - finding_sym.size() - 2, 2) == "::") {
                return true;
            }
            return false;
        }

        void boostHotspotFindings(std::vector<PerfFinding> &findings,
                                  const std::vector<RuntimeHotspot> &hotspots) noexcept {
            if (hotspots.empty()) {
                return;
            }
            for (auto &f : findings) {
                for (const auto &h : hotspots) {
                    if (h.calls > 0 && h.total_ns >= 100000ULL &&
                        matchesHotspotName(f.function_or_type, h.function_name)) {
                        f.impact_score = std::min(100U, f.impact_score + 15U);
                        break;
                    }
                }
            }
        }
    } // namespace

    std::vector<RuntimeHotspot> PerfAnalyzer::loadRuntimeProfileJson(const std::string &path) {
        std::vector<RuntimeHotspot> out;
        std::ifstream in(path, std::ios::binary);
        if (!in.is_open()) {
            return out;
        }
        std::ostringstream ss;
        ss << in.rdbuf();
        const nlohmann::json doc = nlohmann::json::parse(ss.str(), nullptr, false);
        if (doc.is_discarded() || !doc.is_object() || !doc.contains("zones") || !doc["zones"].is_array()) {
            return out;
        }
        for (const auto &z : doc["zones"]) {
            if (!z.is_object()) {
                continue;
            }
            RuntimeHotspot h;
            h.function_name = z.value("name", "");
            if (h.function_name.empty()) {
                continue;
            }
            h.calls = z.value("calls", uint64_t{0});
            h.total_ns = z.value("total_ns", uint64_t{0});
            h.max_ns = z.value("max_ns", uint64_t{0});
            out.push_back(std::move(h));
        }
        std::sort(out.begin(), out.end(), [](const RuntimeHotspot &a, const RuntimeHotspot &b) {
            return a.total_ns > b.total_ns;
        });
        return out;
    }

    std::vector<RuntimeHotspot> PerfAnalyzer::loadPerfReportText(std::string_view text) {
        std::vector<RuntimeHotspot> out;
        std::string_view rem = text;
        while (!rem.empty()) {
            const size_t nl = rem.find('\n');
            std::string_view line = (nl == std::string_view::npos) ? rem : rem.substr(0, nl);
            rem = (nl == std::string_view::npos) ? std::string_view{} : rem.substr(nl + 1);
            // Skip leading whitespace and comment lines
            while (!line.empty() && (line.front() == ' ' || line.front() == '\t' || line.front() == '\r')) {
                line.remove_prefix(1);
            }
            if (line.empty() || line.front() == '#') {
                continue;
            }
            // Match `perf report --stdio`: e.g. `18.42%    1234  app  app  [.] myHotFunc`
            const size_t pct = line.find('%');
            if (pct == std::string_view::npos || pct == 0 || pct > 10) {
                continue;
            }
            double percent = 0.0;
            try {
                percent = std::stod(std::string(line.substr(0, pct)));
            } catch (...) {
                continue;
            }
            if (percent <= 0.0 || percent > 100.0) {
                continue;
            }
            // Extract symbol after `[.]`, `[k]`, `[g]`, etc.
            size_t sym_pos = line.find("] ");
            if (sym_pos == std::string_view::npos) {
                continue;
            }
            std::string_view sym = line.substr(sym_pos + 2);
            while (!sym.empty() && (sym.front() == ' ' || sym.front() == '\t')) {
                sym.remove_prefix(1);
            }
            while (!sym.empty() && (sym.back() == ' ' || sym.back() == '\t' || sym.back() == '\r')) {
                sym.remove_suffix(1);
            }
            if (sym.empty() || sym == "0x0") {
                continue;
            }
            RuntimeHotspot h;
            h.function_name.assign(sym);
            // Encode percentage in total_ns scaled so boostHotspotFindings triggers for >= 0.5% share.
            h.calls = std::max<uint64_t>(1, static_cast<uint64_t>(std::llround(percent * 100.0)));
            h.total_ns = static_cast<uint64_t>(std::llround(percent * 1'000'000.0));
            h.max_ns = h.total_ns;
            out.push_back(std::move(h));
        }
        std::sort(out.begin(), out.end(), [](const RuntimeHotspot &a, const RuntimeHotspot &b) {
            return a.total_ns > b.total_ns;
        });
        return out;
    }

    std::vector<RuntimeHotspot> PerfAnalyzer::loadProfDataText(std::string_view text) {
        std::vector<RuntimeHotspot> out;
        // Parse `llvm-profdata show --text` style entries:
        //   func_name
        //   # Func Hash:
        //   ...
        //   # Num Counters:
        //   ...
        //   # Counter Values:
        //   123456
        std::string current_fn;
        bool expect_counter = false;
        std::string_view rem = text;
        while (!rem.empty()) {
            const size_t nl = rem.find('\n');
            std::string_view line = (nl == std::string_view::npos) ? rem : rem.substr(0, nl);
            rem = (nl == std::string_view::npos) ? std::string_view{} : rem.substr(nl + 1);
            while (!line.empty() && (line.back() == '\r' || line.back() == ' ' || line.back() == '\t')) {
                line.remove_suffix(1);
            }
            if (line.empty()) {
                current_fn.clear();
                expect_counter = false;
                continue;
            }
            if (line.front() == '#') {
                if (line.find("Counter Values") != std::string_view::npos) {
                    expect_counter = true;
                }
                continue;
            }
            if (expect_counter && !current_fn.empty()) {
                try {
                    const uint64_t count = std::stoull(std::string(line));
                    if (count > 0) {
                        RuntimeHotspot h;
                        h.function_name = current_fn;
                        h.calls = count;
                        h.total_ns = count * 1000ULL;
                        h.max_ns = h.total_ns;
                        out.push_back(std::move(h));
                    }
                } catch (...) {
                }
                expect_counter = false;
                current_fn.clear();
                continue;
            }
            if (current_fn.empty() && line.front() != ' ' && line.front() != '\t' && line.front() != ':') {
                current_fn.assign(line);
            }
        }
        std::sort(out.begin(), out.end(), [](const RuntimeHotspot &a, const RuntimeHotspot &b) {
            return a.total_ns > b.total_ns;
        });
        return out;
    }

    std::vector<RuntimeHotspot> PerfAnalyzer::loadAnyProfile(const std::string &path) {
        if (path.ends_with(".json")) {
            return loadRuntimeProfileJson(path);
        }
        if (path.ends_with(".data")) {
            std::string cmd = "perf report --stdio -n --no-children -i '";
            for (char c : path) {
                if (c == '\'') {
                    cmd += "'\\''";
                } else {
                    cmd.push_back(c);
                }
            }
            cmd += "' 2>/dev/null";
            std::string buf_str;
            if (FILE *pipe = popen(cmd.c_str(), "r")) {
                char buf[4096];
                while (const size_t n = std::fread(buf, 1, sizeof(buf), pipe)) {
                    buf_str.append(buf, n);
                }
                (void)pclose(pipe);
            }
            return loadPerfReportText(buf_str);
        }
        std::ifstream in(path, std::ios::binary);
        if (!in.is_open()) {
            return {};
        }
        std::ostringstream ss;
        ss << in.rdbuf();
        const std::string content = ss.str();
        if (content.find("\"zones\"") != std::string::npos) {
            return loadRuntimeProfileJson(path);
        }
        if (content.find("# Func Hash:") != std::string::npos ||
            content.find("# Counter Values:") != std::string::npos) {
            return loadProfDataText(content);
        }
        return loadPerfReportText(content);
    }

    void PerfAnalyzer::applyRuntimeHotspots(ProgramReport &report, const std::vector<RuntimeHotspot> &hotspots) {
        if (hotspots.empty()) {
            return;
        }
        boostHotspotFindings(report.perf_findings, hotspots);
        std::sort(report.perf_findings.begin(), report.perf_findings.end(),
                  [](const PerfFinding &a, const PerfFinding &b) {
                      if (a.impact_score != b.impact_score)
                          return a.impact_score > b.impact_score;
                      return static_cast<uint8_t>(a.severity) > static_cast<uint8_t>(b.severity);
                  });
    }

} // namespace traceql
