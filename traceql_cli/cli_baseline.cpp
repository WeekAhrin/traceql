#include "traceql_cli/cli_baseline.h"

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <nlohmann/json.hpp>
#include <sstream>
#include <vector>

namespace traceql {

    namespace {

        std::string normalizeFingerprintPath(std::string_view path) {
            std::string out;
            out.reserve(path.size());
            for (const char c : path) {
                out.push_back(c == '\\' ? '/' : c);
            }
            while (out.starts_with("./")) {
                out.erase(0, 2);
            }
            return out;
        }

    } // namespace

    bool writeTextFile(const std::string &path, std::string_view content, std::string_view label) {
        std::error_code ec;
        const std::filesystem::path p(path);
        if (p.has_parent_path()) {
            std::filesystem::create_directories(p.parent_path(), ec);
        }
        std::ofstream out(path, std::ios::binary | std::ios::trunc);
        if (!out.is_open()) {
            std::cerr << "[traceql] error: unable to open " << label << " output: " << path << "\n";
            return false;
        }
        out.write(content.data(), static_cast<std::streamsize>(content.size()));
        if (!out.good()) {
            std::cerr << "[traceql] error: failed writing " << label << " output: " << path << "\n";
            return false;
        }
        return true;
    }

    std::string findingFingerprint(std::string_view rule_id, std::string_view file,
                                   std::string_view function_or_type) {
        std::string fp;
        fp.reserve(rule_id.size() + file.size() + function_or_type.size() + 2);
        fp.append(rule_id);
        fp.push_back('|');
        fp.append(normalizeFingerprintPath(file));
        fp.push_back('|');
        fp.append(function_or_type);
        return fp;
    }

    bool loadBaselineFingerprints(const std::string &path, std::unordered_set<std::string> &out,
                                  std::string &error_out) {
        std::ifstream in(path, std::ios::binary);
        if (!in.is_open()) {
            error_out = "unable to open baseline file: " + path;
            return false;
        }
        std::ostringstream ss;
        ss << in.rdbuf();
        nlohmann::json doc = nlohmann::json::parse(ss.str(), nullptr, false);
        if (doc.is_discarded() || !doc.is_object()) {
            error_out = "invalid JSON in baseline file: " + path;
            return false;
        }
        if (doc.contains("fingerprints") && doc["fingerprints"].is_array()) {
            for (const auto &item : doc["fingerprints"]) {
                if (item.is_string()) {
                    out.insert(item.get<std::string>());
                }
            }
            return true;
        }
        if (doc.contains("perf_findings") && doc["perf_findings"].is_array()) {
            for (const auto &item : doc["perf_findings"]) {
                if (item.is_object()) {
                    out.insert(findingFingerprint(item.value("rule_id", ""), item.value("file", ""),
                                                  item.value("function_or_type", "")));
                }
            }
        }
        if (doc.contains("behavior_findings") && doc["behavior_findings"].is_array()) {
            for (const auto &item : doc["behavior_findings"]) {
                if (item.is_object()) {
                    out.insert(findingFingerprint(item.value("rule_id", ""), item.value("file", ""),
                                                  item.value("caller", "")));
                }
            }
        }
        return true;
    }

    bool writeBaselineFile(const std::string &path, const ProgramReport &report) {
        std::vector<std::string> fps;
        fps.reserve(report.perf_findings.size() + report.behavior_findings.size());
        for (const auto &f : report.perf_findings) {
            fps.push_back(findingFingerprint(f.rule_id, f.file, f.function_or_type));
        }
        for (const auto &b : report.behavior_findings) {
            fps.push_back(findingFingerprint(b.rule_id, b.file, b.caller));
        }
        std::sort(fps.begin(), fps.end());
        fps.erase(std::unique(fps.begin(), fps.end()), fps.end());

        nlohmann::json doc = {
            {"version", 1},
            {"fingerprints", std::move(fps)},
        };
        return writeTextFile(path, doc.dump(2) + "\n", "baseline");
    }

} // namespace traceql
