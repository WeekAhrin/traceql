#include "traceql_cli/cli_runner.h"

#include "traceql_analysis/dataset_loader.h"
#include "traceql_analysis/perf_analyzer.h"
#include "traceql_base/rule_registry.h"
#include "traceql_base/suppression.h"
#include "traceql_base/traceql_config.h"
#include "traceql_cli/depfile_parser.h"
#include "traceql_cli/git_diff.h"
#include "traceql_cli/tu_cache.h"
#if !defined(TRACEQL_HAS_CODEGEN_ANALYZER) || TRACEQL_HAS_CODEGEN_ANALYZER
#include "traceql_codegen/codegen_analyzer.h"
#endif
#include "traceql_patterns/behavior_rule_emitter.h"
#include "traceql_patterns/project_aggregator.h"
#if !defined(TRACEQL_HAS_GPU_ANALYZER) || TRACEQL_HAS_GPU_ANALYZER
#include "traceql_shader/shader_analyzer.h"
#endif

#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cmath>
#include <cstdlib>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <nlohmann/json.hpp>
#include <regex>
#include <set>
#include <signal.h>
#include <sstream>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>
#include <unordered_set>

namespace traceql {

    namespace {

        bool endsWithInsensitive(std::string_view text, std::string_view suffix) {
            if (text.size() < suffix.size()) {
                return false;
            }
            const size_t offset = text.size() - suffix.size();
            for (size_t i = 0; i < suffix.size(); ++i) {
                if (std::tolower(static_cast<unsigned char>(text[offset + i])) !=
                    std::tolower(static_cast<unsigned char>(suffix[i]))) {
                    return false;
                }
            }
            return true;
        }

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

        int runSubprocess(const std::vector<std::string> &args, const std::string &cwd, std::string &stderr_out,
                          const std::vector<std::pair<std::string, std::string>> &extra_env = {},
                          uint32_t timeout_sec = 0, bool *timed_out = nullptr) {
            stderr_out.clear();
            if (timed_out != nullptr) {
                *timed_out = false;
            }
            if (args.empty()) {
                stderr_out = "empty command";
                return -1;
            }

            int pipe_fds[2]{-1, -1};
            if (pipe(pipe_fds) != 0) {
                stderr_out = "pipe() failed";
                return -1;
            }

            const pid_t pid = fork();
            if (pid < 0) {
                close(pipe_fds[0]);
                close(pipe_fds[1]);
                stderr_out = "fork() failed";
                return -1;
            }

            if (pid == 0) {
                close(pipe_fds[0]);
                dup2(pipe_fds[1], STDOUT_FILENO);
                dup2(pipe_fds[1], STDERR_FILENO);
                close(pipe_fds[1]);

                if (!cwd.empty()) {
                    if (chdir(cwd.c_str()) != 0) {
                        _exit(126);
                    }
                }

                for (const auto &[k, v] : extra_env) {
                    setenv(k.c_str(), v.c_str(), 1);
                }

                std::vector<char *> c_args;
                c_args.reserve(args.size() + 1);
                for (const auto &a : args) {
                    c_args.push_back(const_cast<char *>(a.c_str()));
                }
                c_args.push_back(nullptr);

                execvp(c_args[0], c_args.data());
                _exit(127);
            }

            close(pipe_fds[1]);
            std::array<char, 4096> buf{};
            int status = 0;
            bool reaped = false;

            if (timeout_sec == 0) {
                for (;;) {
                    const ssize_t n = read(pipe_fds[0], buf.data(), buf.size());
                    if (n > 0) {
                        stderr_out.append(buf.data(), static_cast<size_t>(n));
                    } else {
                        break;
                    }
                }
                close(pipe_fds[0]);
                if (waitpid(pid, &status, 0) < 0) {
                    return -1;
                }
                reaped = true;
            } else {
                const int flags = fcntl(pipe_fds[0], F_GETFL, 0);
                if (flags >= 0) {
                    fcntl(pipe_fds[0], F_SETFL, flags | O_NONBLOCK);
                }
                const auto deadline =
                    std::chrono::steady_clock::now() + std::chrono::seconds(timeout_sec);
                auto drainPipe = [&]() {
                    for (;;) {
                        const ssize_t n = read(pipe_fds[0], buf.data(), buf.size());
                        if (n > 0) {
                            stderr_out.append(buf.data(), static_cast<size_t>(n));
                        } else {
                            break;
                        }
                    }
                };
                for (;;) {
                    drainPipe();
                    const pid_t w = waitpid(pid, &status, WNOHANG);
                    if (w == pid) {
                        reaped = true;
                        break;
                    }
                    if (w < 0) {
                        break;
                    }
                    if (std::chrono::steady_clock::now() >= deadline) {
                        if (timed_out != nullptr) {
                            *timed_out = true;
                        }
                        kill(pid, SIGTERM);
                        for (int grace = 0; grace < 25; ++grace) {
                            usleep(20000);
                            drainPipe();
                            const pid_t gw = waitpid(pid, &status, WNOHANG);
                            if (gw == pid) {
                                reaped = true;
                                break;
                            }
                            if (gw < 0) {
                                break;
                            }
                        }
                        if (!reaped) {
                            kill(pid, SIGKILL);
                            if (waitpid(pid, &status, 0) == pid) {
                                reaped = true;
                            }
                        }
                        break;
                    }
                    usleep(20000);
                }
                drainPipe();
                close(pipe_fds[0]);
            }

            if (!reaped) {
                return -1;
            }
            if (WIFEXITED(status)) {
                return WEXITSTATUS(status);
            }
            if (timed_out != nullptr && *timed_out) {
                return 124;
            }
            return -1;
        }

        std::filesystem::path getSelfExeDir() {
            std::error_code ec;
            const auto exe_path = std::filesystem::read_symlink("/proc/self/exe", ec);
            if (!ec && exe_path.has_parent_path()) {
                return exe_path.parent_path();
            }
            return {};
        }

        bool locatePlugins(const CliOptions &opts, std::filesystem::path &ast_plugin, std::filesystem::path &ir_plugin) {
            std::vector<std::filesystem::path> candidates;
            std::error_code ec;

            if (!opts.build_dir.empty()) {
                candidates.push_back(std::filesystem::weakly_canonical(opts.build_dir, ec));
            }
            const auto exe_dir = getSelfExeDir();
            if (!exe_dir.empty()) {
                candidates.push_back(exe_dir);
                if (exe_dir.has_parent_path()) {
                    candidates.push_back(exe_dir.parent_path());
                }
            }
            if (const char *env_build = std::getenv("TRACEQL_BUILD_DIR"); env_build != nullptr && *env_build != '\0') {
                candidates.emplace_back(env_build);
            }
#ifdef TRACEQL_BINARY_DIR
            candidates.emplace_back(TRACEQL_BINARY_DIR);
#endif
            candidates.push_back(std::filesystem::current_path(ec) / "build");

            for (const auto &dir : candidates) {
                if (dir.empty()) {
                    continue;
                }
                const auto ast_cand = dir / "TraceQL.so";
                if (std::filesystem::is_regular_file(ast_cand, ec)) {
                    ast_plugin = ast_cand;
                    const auto ir_cand = dir / "TraceQLIR.so";
                    if (std::filesystem::is_regular_file(ir_cand, ec)) {
                        ir_plugin = ir_cand;
                    }
                    break;
                }
            }

            if (ast_plugin.empty()) {
                return false;
            }
            if (opts.with_ir && ir_plugin.empty()) {
                return false;
            }
            return true;
        }

        std::string inferProjectName(const CliOptions &opts) {
            if (!opts.project_name.empty()) {
                return opts.project_name;
            }
            std::error_code ec;
            if (!opts.compile_commands.empty()) {
                const auto cc_abs = std::filesystem::weakly_canonical(opts.compile_commands, ec);
                auto dir = cc_abs.has_parent_path() ? cc_abs.parent_path() : std::filesystem::current_path(ec);
                if (dir.filename() == "build" && dir.has_parent_path()) {
                    dir = dir.parent_path();
                }
                if (!dir.filename().empty()) {
                    return dir.filename().string();
                }
            }
            const auto cwd = std::filesystem::current_path(ec);
            return cwd.filename().empty() ? std::string("traceql_project") : cwd.filename().string();
        }

        struct TuJob {
            std::string file;
            std::string directory;
            std::string raw_command;
            std::vector<std::string> tokens;
        };

        std::string firstLineOf(std::string_view text) {
            const size_t nl = text.find('\n');
            std::string_view first = (nl == std::string_view::npos) ? text : text.substr(0, nl);
            while (!first.empty() && (first.back() == '\r' || first.back() == ' ')) {
                first.remove_suffix(1);
            }
            return std::string(first);
        }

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

        bool isCommandOnPath(std::string_view cmd) {
            const char *path_env = std::getenv("PATH");
            if (path_env == nullptr || *path_env == '\0') {
                return false;
            }
            std::string_view paths(path_env);
            size_t start = 0;
            while (start <= paths.size()) {
                const size_t colon = paths.find(':', start);
                const std::string_view dir =
                    (colon == std::string_view::npos) ? paths.substr(start) : paths.substr(start, colon - start);
                if (!dir.empty()) {
                    const std::filesystem::path candidate = std::filesystem::path(dir) / cmd;
                    if (access(candidate.c_str(), X_OK) == 0) {
                        return true;
                    }
                }
                if (colon == std::string_view::npos) {
                    break;
                }
                start = colon + 1;
            }
            return false;
        }

        bool useCompactAnsiColors() noexcept {
            if (const char *no_color = std::getenv("NO_COLOR"); no_color != nullptr && no_color[0] != '\0') {
                return false;
            }
            return isatty(STDOUT_FILENO) != 0;
        }

        std::string renderRailBar(uint32_t score, bool ansi, size_t width = 10) {
            const uint32_t clamped = std::min<uint32_t>(100U, score);
            const size_t filled =
                static_cast<size_t>(std::lround((static_cast<double>(clamped) / 100.0) * static_cast<double>(width)));
            std::string bar;
            bar.reserve(width + 16);
            bar.push_back('[');
            if (ansi) {
                bar += (clamped >= 85U) ? "\033[32m" : (clamped >= 60U ? "\033[33m" : "\033[31m");
            }
            for (size_t i = 0; i < width; ++i) {
                bar.push_back((i < filled) ? '#' : '.');
            }
            if (ansi) {
                bar += "\033[0m";
            }
            bar.push_back(']');
            return bar;
        }

        uint32_t computeWeightedDensityScore(const std::vector<PerfFinding> &findings, size_t scope_units,
                                             const ScoringConfig &sc) {
            if (findings.empty()) {
                return 100U;
            }
            double weighted_sum = 0.0;
            for (const auto &f : findings) {
                switch (f.severity) {
                case PerfSeverity::Critical:
                    weighted_sum += sc.weight_critical;
                    break;
                case PerfSeverity::High:
                    weighted_sum += sc.weight_high;
                    break;
                case PerfSeverity::Medium:
                    weighted_sum += sc.weight_medium;
                    break;
                case PerfSeverity::Low:
                    weighted_sum += sc.weight_low;
                    break;
                case PerfSeverity::Info:
                    weighted_sum += sc.weight_info;
                    break;
                }
            }
            const double weighted_density = weighted_sum / std::max(1.0, static_cast<double>(scope_units));
            return static_cast<uint32_t>(
                std::clamp<int>(static_cast<int>(std::lround(100.0 * std::exp(-sc.decay_factor * weighted_density))),
                                0, 100));
        }

        struct RailStep {
            std::string label;
            uint32_t score{100};
            std::string status;
            std::string detail;
        };

        std::string formatRailRow(std::string_view label, uint32_t score, std::string_view status,
                                  std::string_view detail, bool ansi, bool is_done = false) {
            std::ostringstream out;
            out << (is_done ? "\xe2\x94\x94\xe2\x94\x80 " : "\xe2\x94\x9c\xe2\x94\x80 ") << std::left << std::setw(8) << label
                << " " << std::right << std::setw(3) << score << "% " << renderRailBar(score, ansi, 10) << "  "
                << std::left << std::setw(7) << status;
            if (!detail.empty()) {
                out << "  " << detail;
            }
            out << "\n";
            return out.str();
        }

        RailStep makeFindingsRailStep(std::string label, const std::vector<PerfFinding> &findings, size_t scope_units,
                                      const ScoringConfig &sc, std::string_view clean_detail,
                                      std::string_view extra_suffix = {}) {
            RailStep step;
            step.label = std::move(label);
            step.score = computeWeightedDensityScore(findings, scope_units, sc);
            if (findings.empty()) {
                step.status = "ok";
                step.detail = std::string(clean_detail) + std::string(extra_suffix);
                return step;
            }

            size_t err_count = 0;
            size_t warn_count = 0;
            size_t info_count = 0;
            const PerfFinding *top = nullptr;
            for (const auto &f : findings) {
                if (f.severity == PerfSeverity::Critical || f.severity == PerfSeverity::High) {
                    ++err_count;
                } else if (f.severity == PerfSeverity::Medium) {
                    ++warn_count;
                } else {
                    ++info_count;
                }
                if (top == nullptr || static_cast<int>(f.severity) > static_cast<int>(top->severity) ||
                    (f.severity == top->severity && f.impact_score > top->impact_score)) {
                    top = &f;
                }
            }
            if (err_count > 0) {
                step.status = std::to_string(err_count) + " err";
            } else if (warn_count > 0) {
                step.status = std::to_string(warn_count) + " warn";
            } else {
                step.status = std::to_string(info_count) + " info";
            }

            std::ostringstream det;
            if (top != nullptr) {
                if (!top->file.empty()) {
                    det << std::filesystem::path(top->file).filename().string();
                    if (top->line > 0) {
                        det << ":" << top->line;
                    }
                    det << "  ";
                }
                det << top->rule_id;
            }
            det << extra_suffix;
            step.detail = det.str();
            return step;
        }

        std::vector<RuntimeHotspot> runAndCollectProfile(const CliOptions &opts, std::string &source_out) {
            source_out.clear();
            std::vector<RuntimeHotspot> hotspots;
            if (opts.profile_mode == "none") {
                if (!opts.compact) {
                    std::cout << "  profile      mode=none (static-only)\n";
                }
                return hotspots;
            }

            std::error_code ec;
            std::filesystem::path tmp_dir = std::filesystem::temp_directory_path(ec);
            if (ec || tmp_dir.empty()) {
                tmp_dir = "/tmp";
            }
            const std::string pid_str = std::to_string(static_cast<long>(getpid()));
            const std::filesystem::path tmp_trace_json = tmp_dir / ("traceql_prof_" + pid_str + ".json");
            const std::filesystem::path tmp_perf_data = tmp_dir / ("traceql_prof_" + pid_str + ".perf.data");

            struct ProfileTempCleanup {
                std::filesystem::path json_path;
                std::filesystem::path perf_path;
                ~ProfileTempCleanup() {
                    std::error_code rm_ec;
                    std::filesystem::remove(json_path, rm_ec);
                    std::filesystem::remove(perf_path, rm_ec);
                }
            } cleanup{tmp_trace_json, tmp_perf_data};

            const std::vector<std::string> target_args =
                opts.profile_args.empty() ? std::vector<std::string>{} : splitShellCommand(opts.profile_args);

            const bool try_trace = (opts.profile_mode == "auto" || opts.profile_mode == "trace");
            const bool try_perf = (opts.profile_mode == "auto" || opts.profile_mode == "perf");

            if (try_trace) {
                std::vector<std::string> run_cmd = {opts.run_and_profile_binary};
                run_cmd.insert(run_cmd.end(), target_args.begin(), target_args.end());
                std::vector<std::pair<std::string, std::string>> env = {
                    {"TRACEQL_DUMP_JSON", tmp_trace_json.string()},
                    {"TRACEQL_AUTO_TRACE_REPORT", "1"},
                    {"TRACEQL_GPU_REPORT", "1"},
                };
                std::string run_out;
                bool timed_out = false;
                const int rc = runSubprocess(run_cmd, "", run_out, env, opts.profile_timeout_sec, &timed_out);
                const uintmax_t json_size = std::filesystem::is_regular_file(tmp_trace_json, ec)
                                                ? std::filesystem::file_size(tmp_trace_json, ec)
                                                : 0;
                if (timed_out && !opts.compact) {
                    std::cout << "  profile      timeout after " << opts.profile_timeout_sec
                              << "s (collecting partial profile)\n";
                }
                if (json_size > 0) {
                    hotspots = PerfAnalyzer::loadAnyProfile(tmp_trace_json.string());
                    if (!hotspots.empty()) {
                        source_out = "trace";
                        if (!opts.compact) {
                            std::cout << "  profile      trace (" << hotspots.size() << " hotspots)\n";
                        }
                        return hotspots;
                    }
                }
                if (opts.profile_mode == "trace") {
                    if (!opts.compact) {
                        std::cout << "  profile      trace unavailable (exit=" << rc << ", static-only)\n";
                    }
                    return hotspots;
                }
            }

            if (try_perf) {
                if (!isCommandOnPath("perf")) {
                    if (!opts.compact) {
                        std::cout << "  profile      perf not found on PATH (static-only)\n";
                    }
                    return hotspots;
                }
                std::vector<std::string> perf_cmd = {"perf", "record", "-o", tmp_perf_data.string(), "--",
                                                     opts.run_and_profile_binary};
                perf_cmd.insert(perf_cmd.end(), target_args.begin(), target_args.end());
                std::string perf_out;
                bool timed_out = false;
                const int rc = runSubprocess(perf_cmd, "", perf_out, {}, opts.profile_timeout_sec, &timed_out);
                const uintmax_t data_size = std::filesystem::is_regular_file(tmp_perf_data, ec)
                                                ? std::filesystem::file_size(tmp_perf_data, ec)
                                                : 0;
                if (timed_out && !opts.compact) {
                    std::cout << "  profile      timeout after " << opts.profile_timeout_sec
                              << "s (collecting partial profile)\n";
                }
                if ((rc == 0 || timed_out) && data_size > 0) {
                    hotspots = PerfAnalyzer::loadAnyProfile(tmp_perf_data.string());
                    if (!hotspots.empty()) {
                        source_out = "perf";
                        if (!opts.compact) {
                            std::cout << "  profile      perf (" << hotspots.size() << " hotspots)\n";
                        }
                        return hotspots;
                    }
                }
                if (!opts.compact) {
                    std::cout << "  profile      perf yielded no hotspots (exit=" << rc
                              << (perf_out.empty() ? "" : (", " + firstLineOf(perf_out))) << ", static-only)\n";
                }
            }

            return hotspots;
        }

        int runBoltWorkflow(const CliOptions &opts) {
            std::error_code ec;
            if (!std::filesystem::is_regular_file(opts.bolt_binary, ec)) {
                std::cerr << "[traceql] error: --bolt binary not found: " << opts.bolt_binary << "\n";
                return 1;
            }

            const std::string out_path = opts.bolt_out.empty() ? (opts.bolt_binary + ".bolt") : opts.bolt_out;
            const std::filesystem::path out_fs(out_path);
            if (out_fs.has_parent_path()) {
                std::filesystem::create_directories(out_fs.parent_path(), ec);
            }

            std::filesystem::path tmp_dir = std::filesystem::temp_directory_path(ec);
            if (ec || tmp_dir.empty()) {
                tmp_dir = "/tmp";
            }
            const std::string pid_str = std::to_string(static_cast<long>(getpid()));
            const std::filesystem::path tmp_perf_data = tmp_dir / ("traceql_bolt_" + pid_str + ".perf.data");
            const std::filesystem::path tmp_perf_fdata = tmp_dir / ("traceql_bolt_" + pid_str + ".perf.fdata");

            struct TempFileCleanup {
                std::filesystem::path data;
                std::filesystem::path fdata;
                ~TempFileCleanup() {
                    std::error_code rm_ec;
                    std::filesystem::remove(data, rm_ec);
                    std::filesystem::remove(fdata, rm_ec);
                }
            } cleanup{tmp_perf_data, tmp_perf_fdata};

            const std::vector<std::string> target_args =
                opts.bolt_args.empty() ? std::vector<std::string>{} : splitShellCommand(opts.bolt_args);

            auto buildPerfCmd = [&](bool with_lbr) {
                std::vector<std::string> cmd = {"perf", "record", "-e", "cycles:u"};
                if (with_lbr) {
                    cmd.emplace_back("-j");
                    cmd.emplace_back("any,u");
                } else {
                    cmd.emplace_back("-F");
                    cmd.emplace_back("2000");
                }
                cmd.emplace_back("-o");
                cmd.push_back(tmp_perf_data.string());
                cmd.emplace_back("--");
                cmd.push_back(opts.bolt_binary);
                cmd.insert(cmd.end(), target_args.begin(), target_args.end());
                return cmd;
            };

            bool use_nl = false;
            std::string tool_out;
            int rc = runSubprocess(buildPerfCmd(true), "", tool_out);
            if (rc != 0 || !std::filesystem::is_regular_file(tmp_perf_data, ec)) {
                std::filesystem::remove(tmp_perf_data, ec);
                std::cerr << "[traceql] warn: perf LBR record failed ("
                          << (tool_out.empty() ? ("exit " + std::to_string(rc)) : firstLineOf(tool_out))
                          << "), falling back to -F 2000 (-nl)\n";
                use_nl = true;
                rc = runSubprocess(buildPerfCmd(false), "", tool_out);
                if (rc != 0 || !std::filesystem::is_regular_file(tmp_perf_data, ec)) {
                    std::cerr << "[traceql] error: perf record failed: "
                              << (tool_out.empty() ? ("exit " + std::to_string(rc)) : firstLineOf(tool_out)) << "\n";
                    return 1;
                }
            }

            std::vector<std::string> p2b_cmd = {"perf2bolt", opts.bolt_binary};
            if (use_nl) {
                p2b_cmd.emplace_back("-nl");
            }
            p2b_cmd.emplace_back("-p");
            p2b_cmd.push_back(tmp_perf_data.string());
            p2b_cmd.emplace_back("-o");
            p2b_cmd.push_back(tmp_perf_fdata.string());

            rc = runSubprocess(p2b_cmd, "", tool_out);
            if (rc != 0 || !std::filesystem::is_regular_file(tmp_perf_fdata, ec)) {
                std::cerr << "[traceql] error: perf2bolt failed: "
                          << (tool_out.empty() ? ("exit " + std::to_string(rc)) : firstLineOf(tool_out)) << "\n";
                return 1;
            }

            std::vector<std::string> bolt_cmd = {
                "llvm-bolt",
                opts.bolt_binary,
                "-data=" + tmp_perf_fdata.string(),
                "-o",
                out_path,
                "-reorder-blocks=ext-tsp",
                "-reorder-functions=cdsort",
                "-split-functions",
                "-icf=all",
            };

            rc = runSubprocess(bolt_cmd, "", tool_out);
            if (rc != 0 || !std::filesystem::is_regular_file(out_path, ec)) {
                std::cerr << "[traceql] error: llvm-bolt failed: "
                          << (tool_out.empty() ? ("exit " + std::to_string(rc)) : firstLineOf(tool_out)) << "\n";
                return 1;
            }

            std::filesystem::remove(tmp_perf_data, ec);
            std::filesystem::remove(tmp_perf_fdata, ec);

            const uintmax_t in_size = std::filesystem::file_size(opts.bolt_binary, ec);
            const uintmax_t out_size = std::filesystem::file_size(out_path, ec);
            std::cout << "  bolt         " << out_path << " (" << in_size << " B -> " << out_size
                      << " B, " << (use_nl ? "no-lbr" : "lbr") << ")\n";
            return 0;
        }

        std::string toLowerCopy(std::string_view text) {
            std::string out;
            out.reserve(text.size());
            for (const unsigned char c : text) {
                out.push_back(static_cast<char>(std::tolower(c)));
            }
            return out;
        }

        bool isShaderSourceOrBinaryExt(std::string_view ext_lower, std::string_view filename_lower) {
            if (filename_lower.ends_with(".def.sc")) {
                return false;
            }
            static constexpr std::array<std::string_view, 10> kShaderExts = {
                ".sc", ".spv", ".glsl", ".vert", ".frag", ".comp", ".hlsl", ".metal", ".msl", ".wgsl"};
            for (const std::string_view e : kShaderExts) {
                if (ext_lower == e) {
                    return true;
                }
            }
            return false;
        }

        bool containsWordAscii(std::string_view haystack, std::string_view needle) {
            size_t pos = 0;
            while ((pos = haystack.find(needle, pos)) != std::string_view::npos) {
                const bool left_ok =
                    (pos == 0) || (!std::isalnum(static_cast<unsigned char>(haystack[pos - 1])) &&
                                   haystack[pos - 1] != '_');
                const size_t end = pos + needle.size();
                const bool right_ok =
                    (end >= haystack.size()) ||
                    (!std::isalnum(static_cast<unsigned char>(haystack[end])) && haystack[end] != '_');
                if (left_ok && right_ok) {
                    return true;
                }
                pos += needle.size();
            }
            return false;
        }

        std::string joinCsv(const std::vector<std::string> &items) {
            if (items.empty()) {
                return "none";
            }
            std::string out;
            for (size_t i = 0; i < items.size(); ++i) {
                if (i > 0) {
                    out += ", ";
                }
                out += items[i];
            }
            return out;
        }

        int runInitWorkflow(const CliOptions &opts) {
            std::error_code ec;
            const std::filesystem::path root = opts.init_dir.empty() ? std::filesystem::path(".")
                                                                     : std::filesystem::path(opts.init_dir);
            if (!std::filesystem::is_directory(root, ec)) {
                std::cerr << "[traceql] error: --init directory not found: " << root.string() << "\n";
                return 1;
            }

            const std::filesystem::path out_path = root / ".traceql.json";
            if (std::filesystem::exists(out_path, ec) && !opts.force) {
                std::cerr << "[traceql] error: " << out_path.string()
                          << " already exists (pass --force to overwrite)\n";
                return 1;
            }

            std::vector<std::string> ignore_paths;
            for (const std::string_view candidate : {"third_party", "build", "_deps", "CMake"}) {
                if (std::filesystem::is_directory(root / candidate, ec)) {
                    ignore_paths.push_back(std::string(candidate) + "/");
                }
            }

            std::set<std::string> shader_dirs_set;
            std::set<std::string> gpu_backends_set;
            bool hint_win = false;
            bool hint_arm = false;
            bool hint_linux = false;

            auto scanTextForHints = [&](const std::filesystem::path &file_path, bool is_build_file) {
                const uintmax_t fsize = std::filesystem::file_size(file_path, ec);
                if (ec || fsize == 0 || fsize > 262144) {
                    return;
                }
                std::ifstream in(file_path, std::ios::binary);
                if (!in.is_open()) {
                    return;
                }
                std::string buf(static_cast<size_t>(std::min<uintmax_t>(fsize, 65536)), '\0');
                in.read(buf.data(), static_cast<std::streamsize>(buf.size()));
                buf.resize(static_cast<size_t>(in.gcount()));
                const std::string lower = toLowerCopy(buf);

                if (containsWordAscii(lower, "vulkan") || lower.find("vkcreateinstance") != std::string::npos ||
                    lower.find("vkcmd") != std::string::npos) {
                    gpu_backends_set.insert("vulkan");
                }
                if (containsWordAscii(lower, "d3d12") || lower.find("id3d12") != std::string::npos) {
                    gpu_backends_set.insert("d3d12");
                }
                if (containsWordAscii(lower, "d3d11") || lower.find("id3d11") != std::string::npos) {
                    gpu_backends_set.insert("d3d11");
                }
                if (is_build_file ? (containsWordAscii(lower, "metal") || lower.find("metal.framework") != std::string::npos)
                                  : (lower.find("metal/metal.h") != std::string::npos ||
                                     lower.find("mtlcommand") != std::string::npos)) {
                    gpu_backends_set.insert("metal");
                }
                if (containsWordAscii(lower, "opengl") || containsWordAscii(lower, "gles") ||
                    containsWordAscii(lower, "glad") || containsWordAscii(lower, "glew") ||
                    lower.find("glcreateshader") != std::string::npos) {
                    gpu_backends_set.insert("opengl");
                }
                if (containsWordAscii(lower, "bgfx")) {
                    gpu_backends_set.insert("bgfx");
                }
                if (containsWordAscii(lower, "webgpu") || containsWordAscii(lower, "wgpu")) {
                    gpu_backends_set.insert("webgpu");
                }

                if (containsWordAscii(lower, "win32") || containsWordAscii(lower, "win64") ||
                    containsWordAscii(lower, "msvc") || containsWordAscii(lower, "mingw")) {
                    hint_win = true;
                }
                if (containsWordAscii(lower, "android") || containsWordAscii(lower, "aarch64") ||
                    containsWordAscii(lower, "arm64") || containsWordAscii(lower, "apple") ||
                    containsWordAscii(lower, "darwin")) {
                    hint_arm = true;
                }
                if (containsWordAscii(lower, "linux") || containsWordAscii(lower, "unix")) {
                    hint_linux = true;
                }
            };

            size_t visited_entries = 0;
            size_t scanned_files = 0;
            static constexpr size_t kMaxEntries = 8000;
            static constexpr size_t kMaxScannedFiles = 120;
            static constexpr int kMaxDepth = 6;

            std::filesystem::recursive_directory_iterator it(
                root, std::filesystem::directory_options::skip_permission_denied, ec);
            const std::filesystem::recursive_directory_iterator end_it;
            while (!ec && it != end_it && visited_entries < kMaxEntries) {
                ++visited_entries;
                const auto &entry = *it;
                const std::filesystem::path &p = entry.path();
                const std::string name = p.filename().string();
                const std::string name_lower = toLowerCopy(name);

                if (entry.is_directory(ec)) {
                    const bool skip = (name == ".git" || name == "build" || name == "_deps" ||
                                       name == "node_modules" || name == "third_party" || name == ".traceql" ||
                                       name_lower.starts_with("cmake-build-"));
                    const std::filesystem::path rel = std::filesystem::relative(p, root, ec);
                    std::string rel_str = rel.generic_string();
                    if (skip || rel_str == "CMake/build" || rel_str.starts_with("CMake/build/") ||
                        it.depth() >= kMaxDepth) {
                        it.disable_recursion_pending();
                    }
                    it.increment(ec);
                    continue;
                }

                if (entry.is_regular_file(ec)) {
                    const std::string ext_lower = toLowerCopy(p.extension().string());
                    if (isShaderSourceOrBinaryExt(ext_lower, name_lower)) {
                        const std::filesystem::path rel_parent = std::filesystem::relative(p.parent_path(), root, ec);
                        const std::string rel_dir = ec ? std::string(".") : rel_parent.generic_string();
                        shader_dirs_set.insert(rel_dir.empty() ? std::string(".") : rel_dir);
                    } else if (scanned_files < kMaxScannedFiles) {
                        const bool is_build_file = (name == "CMakeLists.txt" || name == "meson.build" ||
                                                    ext_lower == ".cmake" ||
                                                    (ext_lower == ".json" && name != ".traceql.json" &&
                                                     name != "compile_commands.json"));
                        const bool is_header = (ext_lower == ".h" || ext_lower == ".hpp");
                        if (is_build_file || is_header) {
                            scanTextForHints(p, is_build_file);
                            ++scanned_files;
                        }
                    }
                }
                it.increment(ec);
            }

            const bool cross_platform = (static_cast<int>(hint_win) + static_cast<int>(hint_arm) +
                                         static_cast<int>(hint_linux)) >= 2;
            std::vector<std::string> cpu_targets =
                cross_platform ? std::vector<std::string>{"sysv-amd64", "win64", "aapcs64"}
                               : std::vector<std::string>{"auto"};
            std::vector<std::string> gpu_targets(gpu_backends_set.begin(), gpu_backends_set.end());
            std::vector<std::string> shader_dirs(shader_dirs_set.begin(), shader_dirs_set.end());

            nlohmann::json pairs_json = nlohmann::json::array();
            if (!gpu_targets.empty()) {
                auto hasGpu = [&](std::string_view g) { return gpu_backends_set.contains(std::string(g)); };
                const std::string linux_gpu = hasGpu("vulkan")   ? "vulkan"
                                              : hasGpu("opengl") ? "opengl"
                                              : hasGpu("bgfx")   ? "bgfx"
                                                                 : gpu_targets.front();
                if (cross_platform) {
                    pairs_json.push_back({{"name", "desktop-linux"},
                                          {"cpu", "sysv-amd64"},
                                          {"gpu", linux_gpu},
                                          {"memory", "discrete"}});
                    const std::string win_gpu = hasGpu("d3d12")    ? "d3d12"
                                                : hasGpu("d3d11")  ? "d3d11"
                                                : hasGpu("vulkan") ? "vulkan"
                                                : hasGpu("bgfx")   ? "bgfx"
                                                                   : gpu_targets.front();
                    pairs_json.push_back({{"name", "desktop-win64"},
                                          {"cpu", "win64"},
                                          {"gpu", win_gpu},
                                          {"memory", "discrete"}});
                    if (hasGpu("metal")) {
                        pairs_json.push_back({{"name", "apple-silicon"},
                                              {"cpu", "aapcs64"},
                                              {"gpu", "apple-tbdr"},
                                              {"memory", "uma"}});
                    }
                    if (hasGpu("vulkan") || hasGpu("bgfx") || hasGpu("opengl")) {
                        pairs_json.push_back({{"name", "snapdragon-adreno"},
                                              {"cpu", "aapcs64"},
                                              {"gpu", "adreno"},
                                              {"memory", "uma"}});
                        pairs_json.push_back({{"name", "dimensity-mali"},
                                              {"cpu", "aapcs64"},
                                              {"gpu", "mali"},
                                              {"memory", "uma"}});
                    }
                } else {
                    pairs_json.push_back({{"name", "default"},
                                          {"cpu", "auto"},
                                          {"gpu", linux_gpu},
                                          {"memory", "discrete"}});
                }
            }

            const ThresholdsConfig default_thresholds;
            const ScoringConfig default_scoring;
            nlohmann::json doc = {
                {"version", 1},
                {"targets",
                 {
                     {"cpu", cpu_targets},
                     {"gpu", gpu_targets},
                     {"pairs", std::move(pairs_json)},
                 }},
                {"ignore", ignore_paths},
                {"thresholds",
                 {
                     {"maxByvalBytes", default_thresholds.max_byval_bytes},
                     {"maxStackAllocaBytes", default_thresholds.max_stack_alloca_bytes},
                     {"maxHotStackAllocaBytes", default_thresholds.max_hot_stack_alloca_bytes},
                     {"maxSretBytes", default_thresholds.max_sret_bytes},
                     {"minPrefetchTripCount", default_thresholds.min_prefetch_trip_count},
                     {"maxSwitchCases", default_thresholds.max_switch_cases},
                     {"maxMemcpyInLoopBytes", default_thresholds.max_memcpy_in_loop_bytes},
                     {"cacheLineBytes", default_thresholds.cache_line_bytes},
                     {"checkColdAbi", default_thresholds.check_cold_abi},
                 }},
                {"scoring",
                 {
                     {"decayFactor", default_scoring.decay_factor},
                     {"weightCritical", default_scoring.weight_critical},
                     {"weightHigh", default_scoring.weight_high},
                     {"weightMedium", default_scoring.weight_medium},
                     {"weightLow", default_scoring.weight_low},
                     {"weightInfo", default_scoring.weight_info},
                 }},
                {"warningsAsErrors", false},
                {"failOn", "error"},
            };
            if (!shader_dirs.empty()) {
                doc["shader"] = {{"dirs", shader_dirs}};
            }

            if (!writeTextFile(out_path.string(), doc.dump(2) + "\n", ".traceql.json")) {
                return 1;
            }

            std::cout << "  init         " << out_path.string() << "\n"
                      << "  cpu          " << joinCsv(cpu_targets) << "\n"
                      << "  gpu          " << joinCsv(gpu_targets) << "\n"
                      << "  shaders      " << joinCsv(shader_dirs) << "\n"
                      << "  ignore       " << joinCsv(ignore_paths) << "\n";
            return 0;
        }

    } // namespace

    void printCliUsage(const char *argv0) {
        std::cerr << "Usage: " << argv0 << " [options] [<pattern.json | dir>...]\n\n"
                  << "Modes:\n"
                  << "  --init [dir]                           Auto-detect project targets/shaders and write .traceql.json\n"
                  << "  --force                                Overwrite existing .traceql.json with --init\n"
                  << "  --compile-commands <path>              Path to compile_commands.json\n"
                  << "  --merge                                Merge existing pattern JSONs/dirs without running clang++\n"
                  << "  --patterns-dir <dir>                   Load pattern JSON files from directory\n\n"
                  << "Post-Link Optimization:\n"
                  << "  --bolt <binary>                        Profile and optimize binary using perf + llvm-bolt\n"
                  << "  --bolt-out <path>                      Output path for BOLT binary (default: <binary>.bolt)\n"
                  << "  --bolt-args <quoted_args>              Arguments passed to <binary> during perf profiling\n\n"
                  << "Runtime Profiling:\n"
                  << "  --run-and-profile <binary>             Execute binary, collect hotspots, and analyze disassembly\n"
                  << "  --profile-args <quoted_args>           Arguments passed to <binary> for --run-and-profile\n"
                  << "  --profile-mode <auto|perf|trace|none>  Profiling mode (default: auto)\n"
                  << "  --profile-timeout <seconds>            Timeout for --run-and-profile (0 = no limit)\n\n"
                  << "Analysis & Cache Options:\n"
                  << "  --build-dir <dir>                      TraceQL build directory containing TraceQL.so\n"
                  << "  --config <path>                        Path to .traceql.json configuration file\n"
                  << "  --build-profile <name>                 Apply named profile from .traceql.json profiles block\n"
                  << "  --cache-dir <dir>                      Incremental TU cache directory (default: .traceql/cache)\n"
                  << "  --no-cache                             Ignore existing cache and re-analyze all TUs\n"
                  << "  --with-ir                              Also run TraceQLIR.so pass (preserves -O*, default -O2)\n"
                  << "  --auto-trace                           Enable -mllvm -traceql-auto-trace (with --with-ir)\n"
                  << "  --analyze-shaders <file|dir>           Analyze SPIR-V, GLSL/HLSL/Metal/WGSL, or bgfx shaders\n"
                  << "  --analyze-binary <file>                Analyze machine-code disassembly via llvm-objdump/objdump\n"
                  << "  --filter <regex>                       Regex to include only matching TU file paths\n"
                  << "  --exclude <regex>                      Regex to exclude matching TU file paths\n"
                  << "  --jobs <N>                             Parallel worker threads (default: hardware concurrency)\n\n"
                  << "Reporting & Filtering Options:\n"
                  << "  --project-name <name>                  Project name for ProgramReport\n"
                  << "  --dataset <path>                       Dataset file or directory (also --load-dataset)\n"
                  << "  --target-os <auto|windows|linux|android>\n"
                  << "  --target-abi <csv>                     Target ABI/microarch: auto,sysv-amd64,win64,aapcs64,x86-microarch,arm64-microarch,arm64-sve\n"
                  << "  --cpu-only                             Enable only CPU domain rules (disable gpu/* and cpu-gpu/*)\n"
                  << "  --gpu-only                             Enable only GPU and CPU-GPU domain rules (disable cpu/*)\n"
                  << "  --risk-threshold <N>                   Minimum risk score threshold (default: 40)\n"
                  << "  --entropy-threshold <F>                Entropy threshold (default: 6.8)\n"
                  << "  --diff-base <ref>                      Git ref for PR/diff mode; filter findings to changed lines\n"
                  << "  --compare <prev.json>                  Compare current report against a previous --emit-report JSON\n"
                  << "  --runtime-profile, --perf-profile <p>  Load TRACEQL_DUMP_JSON, perf.data, perf report, or llvm-profdata text to boost hotspots\n"
                  << "  --min-score <N>                        Exit with code 2 if overall_score < N\n\n"
                  << "Policy & Error Control Options:\n"
                  << "  -Werror, --werror                      Treat all warnings as errors\n"
                  << "  -Werror=<rule|prefix>                  Treat matching rule/prefix as error (also --werror-rule=<id>)\n"
                  << "  -Wno-<rule|prefix>                     Disable matching rule/prefix (also --disable-rule=<id>)\n"
                  << "  --fail-on <off|error|warn|info>        Exit with code 2 when any finding meets threshold\n"
                  << "  --baseline <path.json>                 Only count new findings vs baseline/report toward failure\n"
                  << "  --write-baseline <path.json>           Write current finding fingerprints as a JSON baseline\n"
                  << "  --compact                              Print a single-line Telemetry HUD summary\n\n"
                  << "Output Options:\n"
                  << "  --emit-report <out.{json,md,sarif}>    Write ProgramReport (auto-detected by extension)\n"
                  << "  --emit-patch <out.patch>               Write unified diff auto-fix patch\n"
                  << "  --emit-patterns <out.json>             Write merged cross-TU patterns JSON\n"
                  << "  --emit-behavior-rules <out.{json,yml,sarif}>\n"
                  << "  --behavior-format <json|sigma|sarif>   Override behavior rules output format\n"
                  << "  --emit-mermaid <out.mmd>               Write Mermaid call/taint/lock flowchart\n"
                  << "  --emit-dot <out.dot>                   Write Graphviz DOT call/taint/lock graph\n"
                  << "  -h, --help                             Show this help message\n";
    }

    bool parseCliArgs(int argc, char **argv, CliOptions &opts, bool &show_help, std::string &error_out) {
        show_help = false;
        error_out.clear();

        auto parseUint = [&](std::string_view val, std::string_view flag, uint32_t &out) -> bool {
            if (val.empty()) {
                error_out = "missing value for " + std::string(flag);
                return false;
            }
            std::string s(val);
            char *end_ptr = nullptr;
            const unsigned long parsed = std::strtoul(s.c_str(), &end_ptr, 10);
            if (end_ptr == s.c_str() || *end_ptr != '\0') {
                error_out = "invalid integer for " + std::string(flag) + ": " + s;
                return false;
            }
            out = static_cast<uint32_t>(parsed);
            return true;
        };

        auto parseDouble = [&](std::string_view val, std::string_view flag, double &out) -> bool {
            if (val.empty()) {
                error_out = "missing value for " + std::string(flag);
                return false;
            }
            std::string s(val);
            char *end_ptr = nullptr;
            const double parsed = std::strtod(s.c_str(), &end_ptr);
            if (end_ptr == s.c_str() || *end_ptr != '\0') {
                error_out = "invalid float for " + std::string(flag) + ": " + s;
                return false;
            }
            out = parsed;
            return true;
        };

        for (int i = 1; i < argc; ++i) {
            const std::string_view arg(argv[i]);
            if (arg == "-h" || arg == "--help") {
                show_help = true;
                return true;
            }
            if (arg == "--no-cache") {
                opts.no_cache = true;
                continue;
            }
            if (arg == "--with-ir") {
                opts.with_ir = true;
                continue;
            }
            if (arg == "--auto-trace") {
                opts.auto_trace = true;
                opts.auto_trace_explicit = true;
                continue;
            }
            if (arg == "--merge") {
                opts.merge_mode = true;
                continue;
            }
            if (arg == "-Werror" || arg == "--werror") {
                opts.werror = true;
                opts.werror_explicit = true;
                continue;
            }
            if (arg == "--cpu-only") {
                opts.cpu_only = true;
                continue;
            }
            if (arg == "--gpu-only") {
                opts.gpu_only = true;
                continue;
            }
            if (arg == "--force") {
                opts.force = true;
                continue;
            }
            if (arg == "--compact") {
                opts.compact = true;
                continue;
            }
            if (arg == "--init") {
                opts.init_mode = true;
                if (i + 1 < argc && !std::string_view(argv[i + 1]).starts_with("-")) {
                    opts.init_dir = argv[++i];
                }
                continue;
            }
            if (arg.starts_with("--init=")) {
                opts.init_mode = true;
                const std::string_view dir = arg.substr(7);
                opts.init_dir = dir.empty() ? std::string(".") : std::string(dir);
                continue;
            }
            if (arg.starts_with("-Werror=")) {
                const std::string_view rule = arg.substr(8);
                if (rule.empty()) {
                    error_out = "missing rule or prefix for -Werror=";
                    return false;
                }
                opts.error_rules.emplace_back(rule);
                continue;
            }
            if (arg.starts_with("-Wno-")) {
                const std::string_view rule = arg.substr(5);
                if (rule.empty()) {
                    error_out = "missing rule or prefix for -Wno-";
                    return false;
                }
                opts.disabled_rules.emplace_back(rule);
                continue;
            }

            std::string_view flag = arg;
            std::string_view value;
            bool has_eq = false;
            if (arg.starts_with("--")) {
                const size_t eq = arg.find('=');
                if (eq != std::string_view::npos) {
                    flag = arg.substr(0, eq);
                    value = arg.substr(eq + 1);
                    has_eq = true;
                }
            }

            auto needValue = [&]() -> bool {
                if (has_eq) {
                    return true;
                }
                if (i + 1 >= argc) {
                    error_out = "missing value for " + std::string(flag);
                    return false;
                }
                value = argv[++i];
                return true;
            };

            if (flag == "--compile-commands") {
                if (!needValue())
                    return false;
                opts.compile_commands = std::string(value);
            } else if (flag == "--build-dir") {
                if (!needValue())
                    return false;
                opts.build_dir = std::string(value);
            } else if (flag == "--config") {
                if (!needValue())
                    return false;
                opts.config_path = std::string(value);
            } else if (flag == "--build-profile") {
                if (!needValue())
                    return false;
                opts.build_profile = std::string(value);
            } else if (flag == "--cache-dir") {
                if (!needValue())
                    return false;
                opts.cache_dir = std::string(value);
            } else if (flag == "--patterns-dir") {
                if (!needValue())
                    return false;
                opts.patterns_dir = std::string(value);
            } else if (flag == "--filter") {
                if (!needValue())
                    return false;
                opts.filter_regex = std::string(value);
            } else if (flag == "--exclude") {
                if (!needValue())
                    return false;
                opts.exclude_regex = std::string(value);
            } else if (flag == "--dataset" || flag == "--load-dataset") {
                if (!needValue())
                    return false;
                opts.dataset_paths.emplace_back(value);
            } else if (flag == "--emit-patterns") {
                if (!needValue())
                    return false;
                opts.emit_patterns = std::string(value);
            } else if (flag == "--emit-behavior-rules") {
                if (!needValue())
                    return false;
                opts.emit_behavior_rules = std::string(value);
            } else if (flag == "--emit-mermaid") {
                if (!needValue())
                    return false;
                opts.emit_mermaid = std::string(value);
            } else if (flag == "--emit-dot") {
                if (!needValue())
                    return false;
                opts.emit_dot = std::string(value);
            } else if (flag == "--emit-report") {
                if (!needValue())
                    return false;
                opts.emit_report = std::string(value);
            } else if (flag == "--emit-patch") {
                if (!needValue())
                    return false;
                opts.emit_patch_path = std::string(value);
            } else if (flag == "--behavior-format") {
                if (!needValue())
                    return false;
                opts.behavior_format = std::string(value);
                opts.behavior_format_explicit = true;
                if (opts.behavior_format != "json" && opts.behavior_format != "sigma" &&
                    opts.behavior_format != "sarif") {
                    error_out = "invalid --behavior-format: " + opts.behavior_format;
                    return false;
                }
            } else if (flag == "--target-os") {
                if (!needValue())
                    return false;
                opts.target_os = std::string(value);
                if (opts.target_os != "auto" && opts.target_os != "windows" && opts.target_os != "linux" &&
                    opts.target_os != "android") {
                    error_out = "invalid --target-os: " + opts.target_os;
                    return false;
                }
            } else if (flag == "--risk-threshold") {
                if (!needValue() || !parseUint(value, flag, opts.risk_threshold))
                    return false;
                opts.risk_threshold_explicit = true;
            } else if (flag == "--entropy-threshold") {
                if (!needValue() || !parseDouble(value, flag, opts.entropy_threshold))
                    return false;
                opts.entropy_threshold_explicit = true;
            } else if (flag == "--diff-base") {
                if (!needValue())
                    return false;
                opts.diff_base = std::string(value);
            } else if (flag == "--compare") {
                if (!needValue())
                    return false;
                opts.compare_report_path = std::string(value);
            } else if (flag == "--runtime-profile" || flag == "--perf-profile") {
                if (!needValue())
                    return false;
                opts.runtime_profile_path = std::string(value);
            } else if (flag == "--jobs") {
                if (!needValue() || !parseUint(value, flag, opts.jobs))
                    return false;
            } else if (flag == "--min-score") {
                uint32_t tmp = 0;
                if (!needValue() || !parseUint(value, flag, tmp))
                    return false;
                opts.min_score = static_cast<int32_t>(tmp);
                opts.min_score_explicit = true;
            } else if (flag == "--project-name") {
                if (!needValue())
                    return false;
                opts.project_name = std::string(value);
            } else if (flag == "--bolt") {
                if (!needValue())
                    return false;
                opts.bolt_binary = std::string(value);
            } else if (flag == "--bolt-out") {
                if (!needValue())
                    return false;
                opts.bolt_out = std::string(value);
            } else if (flag == "--bolt-args") {
                if (!needValue())
                    return false;
                opts.bolt_args = std::string(value);
            } else if (flag == "--run-and-profile") {
                if (!needValue())
                    return false;
                if (value.empty()) {
                    error_out = "missing value for --run-and-profile";
                    return false;
                }
                opts.run_and_profile_binary = std::string(value);
            } else if (flag == "--profile-args") {
                if (!needValue())
                    return false;
                opts.profile_args = std::string(value);
            } else if (flag == "--profile-mode") {
                if (!needValue())
                    return false;
                const std::string lower = toLowerCopy(value);
                if (lower != "auto" && lower != "perf" && lower != "trace" && lower != "none") {
                    error_out = "invalid --profile-mode: " + lower + " (expected auto, perf, trace, or none)";
                    return false;
                }
                opts.profile_mode = lower;
            } else if (flag == "--profile-timeout") {
                if (!needValue() || !parseUint(value, flag, opts.profile_timeout_sec))
                    return false;
            } else if (flag == "--werror-rule") {
                if (!needValue())
                    return false;
                if (value.empty()) {
                    error_out = "missing value for --werror-rule";
                    return false;
                }
                opts.error_rules.emplace_back(value);
            } else if (flag == "--disable-rule") {
                if (!needValue())
                    return false;
                if (value.empty()) {
                    error_out = "missing value for --disable-rule";
                    return false;
                }
                opts.disabled_rules.emplace_back(value);
            } else if (flag == "--target-abi") {
                if (!needValue())
                    return false;
                std::vector<std::string> parsed_abis;
                size_t start = 0;
                while (start <= value.size()) {
                    const size_t comma = value.find(',', start);
                    std::string_view tok = (comma == std::string_view::npos) ? value.substr(start)
                                                                             : value.substr(start, comma - start);
                    while (!tok.empty() && std::isspace(static_cast<unsigned char>(tok.front()))) {
                        tok.remove_prefix(1);
                    }
                    while (!tok.empty() && std::isspace(static_cast<unsigned char>(tok.back()))) {
                        tok.remove_suffix(1);
                    }
                    std::string lower;
                    lower.reserve(tok.size());
                    for (const unsigned char c : tok) {
                        lower.push_back(static_cast<char>(std::tolower(c)));
                    }
                    if (!lower.empty()) {
                        if (!TraceqlConfig::isKnownCpuTarget(lower)) {
                            error_out = "invalid ABI/microarch in --target-abi: " + lower +
                                        " (expected auto, sysv-amd64, win64, aapcs64, x86-microarch, arm64-microarch, "
                                        "or arm64-sve)";
                            return false;
                        }
                        parsed_abis.push_back(std::move(lower));
                    }
                    if (comma == std::string_view::npos) {
                        break;
                    }
                    start = comma + 1;
                }
                if (parsed_abis.empty()) {
                    error_out = "missing ABI value for --target-abi";
                    return false;
                }
                opts.target_abis = std::move(parsed_abis);
                opts.target_abis_explicit = true;
            } else if (flag == "--fail-on") {
                if (!needValue())
                    return false;
                std::string lower;
                lower.reserve(value.size());
                for (const unsigned char c : value) {
                    lower.push_back(static_cast<char>(std::tolower(c)));
                }
                if (lower != "off" && lower != "error" && lower != "warn" && lower != "info") {
                    error_out = "invalid --fail-on: " + lower + " (expected off, error, warn, or info)";
                    return false;
                }
                opts.fail_on = std::move(lower);
                opts.fail_on_explicit = true;
            } else if (flag == "--baseline") {
                if (!needValue())
                    return false;
                if (value.empty()) {
                    error_out = "missing value for --baseline";
                    return false;
                }
                opts.baseline_path = std::string(value);
            } else if (flag == "--write-baseline") {
                if (!needValue())
                    return false;
                if (value.empty()) {
                    error_out = "missing value for --write-baseline";
                    return false;
                }
                opts.write_baseline_path = std::string(value);
            } else if (flag == "--analyze-shaders") {
                if (!needValue())
                    return false;
                if (value.empty()) {
                    error_out = "missing value for --analyze-shaders";
                    return false;
                }
                opts.analyze_shaders_path = std::string(value);
            } else if (flag == "--analyze-binary") {
                if (!needValue())
                    return false;
                if (value.empty()) {
                    error_out = "missing value for --analyze-binary";
                    return false;
                }
                opts.analyze_binary_path = std::string(value);
            } else if (arg.starts_with("-")) {
                error_out = "unknown option: " + std::string(arg);
                return false;
            } else {
                opts.input_paths.emplace_back(arg);
            }
        }

        if (opts.cpu_only && opts.gpu_only) {
            error_out = "--cpu-only and --gpu-only are mutually exclusive";
            return false;
        }
        if (!opts.init_mode && opts.bolt_binary.empty() && opts.run_and_profile_binary.empty() && !opts.merge_mode &&
            opts.compile_commands.empty() && opts.patterns_dir.empty() && opts.input_paths.empty() &&
            opts.analyze_shaders_path.empty() && opts.analyze_binary_path.empty()) {
            error_out =
                "either --init, --compile-commands, --bolt, --run-and-profile, --analyze-shaders, --analyze-binary, "
                "or --merge / --patterns-dir is required";
            return false;
        }
        return true;
    }

    std::vector<std::string> splitShellCommand(std::string_view cmd) {
        std::vector<std::string> tokens;
        std::string current;
        bool in_token = false;
        bool in_single = false;
        bool in_double = false;

        for (size_t i = 0; i < cmd.size(); ++i) {
            const char c = cmd[i];
            if (in_single) {
                if (c == '\'') {
                    in_single = false;
                } else {
                    current.push_back(c);
                }
                in_token = true;
            } else if (in_double) {
                if (c == '"') {
                    in_double = false;
                } else if (c == '\\' && i + 1 < cmd.size()) {
                    const char nxt = cmd[i + 1];
                    if (nxt == '"' || nxt == '\\' || nxt == '$' || nxt == '`') {
                        current.push_back(nxt);
                        ++i;
                    } else {
                        current.push_back(c);
                    }
                } else {
                    current.push_back(c);
                }
                in_token = true;
            } else {
                if (std::isspace(static_cast<unsigned char>(c))) {
                    if (in_token) {
                        tokens.push_back(std::move(current));
                        current.clear();
                        in_token = false;
                    }
                } else if (c == '\'') {
                    in_single = true;
                    in_token = true;
                } else if (c == '"') {
                    in_double = true;
                    in_token = true;
                } else if (c == '\\' && i + 1 < cmd.size()) {
                    current.push_back(cmd[++i]);
                    in_token = true;
                } else {
                    current.push_back(c);
                    in_token = true;
                }
            }
        }
        if (in_token) {
            tokens.push_back(std::move(current));
        }
        return tokens;
    }

    std::vector<std::string> buildBaseClangArgs(const std::vector<std::string> &tokens, std::string_view src_file) {
        std::vector<std::string> args;
        args.reserve(tokens.size() + 2);
        args.emplace_back("clang++");

        std::error_code ec;
        const std::filesystem::path src_path(src_file);
        const std::string src_canon = std::filesystem::weakly_canonical(src_path, ec).string();

        bool skip_next = false;
        for (size_t i = 1; i < tokens.size(); ++i) {
            const std::string &tok = tokens[i];
            if (skip_next) {
                skip_next = false;
                continue;
            }
            if (tok == "-o" || tok == "-MF" || tok == "-MT" || tok == "-MQ" || tok == "-MJ" || tok == "-MV" ||
                tok == "-mllvm") {
                skip_next = true;
                continue;
            }
            if (tok == "-c" || tok == "-MD" || tok == "-MMD" || tok == "-Werror" ||
                tok.starts_with("-Werror=") || tok.starts_with("-fmodules") ||
                tok.starts_with("-fpass-plugin=") || tok.starts_with("-fplugin=") ||
                tok.starts_with("-fmodule-mapper=") || tok.starts_with("-fdeps-format=") ||
                tok == "-fcoroutines" || tok == "-fno-enforce-eh-specs" ||
                tok == "-freflection" || tok == "-fexpansion-statements" ||
                tok == "-fcontracts" || tok.starts_with("-fcontract-") ||
                tok.starts_with("-fconcepts-diagnostics-depth=") ||
                tok == "-Wno-maybe-uninitialized" || tok == "-Wmaybe-uninitialized" ||
                tok.starts_with("-flto") || tok.starts_with("-save-temps")) {
                continue;
            }
            if (tok == src_file || (!src_canon.empty() && tok == src_canon)) {
                continue;
            }
            args.push_back(tok);
        }

        args.emplace_back("-Wno-unknown-warning-option");
        return args;
    }

    int runCli(const CliOptions &opts_in) {
        if (opts_in.init_mode) {
            return runInitWorkflow(opts_in);
        }
        if (!opts_in.bolt_binary.empty()) {
            return runBoltWorkflow(opts_in);
        }

        const auto t_start = std::chrono::steady_clock::now();

        CliOptions opts = opts_in;
        TraceqlConfig config;
        std::filesystem::path resolved_config_path;
        {
            std::error_code ec;
            if (!opts.config_path.empty()) {
                if (!config.loadFromFile(opts.config_path)) {
                    std::cerr << "[traceql] error: unable to load config: " << opts.config_path << "\n";
                    return 1;
                }
                resolved_config_path = std::filesystem::weakly_canonical(opts.config_path, ec);
                if (ec || resolved_config_path.empty()) {
                    resolved_config_path = std::filesystem::absolute(opts.config_path, ec);
                }
            } else {
                std::filesystem::path start_dir;
                if (!opts.compile_commands.empty()) {
                    start_dir = std::filesystem::path(opts.compile_commands).parent_path();
                }
                if (start_dir.empty()) {
                    start_dir = std::filesystem::current_path(ec);
                }
                config = TraceqlConfig::discoverAndLoad(start_dir, &resolved_config_path);
                if (resolved_config_path.empty() && !opts.compile_commands.empty()) {
                    config = TraceqlConfig::discoverAndLoad(std::filesystem::current_path(ec), &resolved_config_path);
                }
            }
            if (!resolved_config_path.empty()) {
                setenv("TRACEQL_CONFIG", resolved_config_path.c_str(), 1);
            }
        }

        if (!opts.auto_trace_explicit && config.auto_trace) {
            opts.auto_trace = true;
        }
        if (!opts.risk_threshold_explicit) {
            opts.risk_threshold = config.risk_threshold;
        }
        if (!opts.entropy_threshold_explicit) {
            opts.entropy_threshold = config.entropy_threshold;
        }
        if (!opts.min_score_explicit && config.min_score > 0) {
            opts.min_score = static_cast<int32_t>(config.min_score);
        }

        RuleRegistry registry = RuleRegistry::createDefault();
        registry.mergeFromConfig(config);
        if (!opts.build_profile.empty()) {
            (void)registry.applyProfile(opts.build_profile);
            if (!opts.auto_trace_explicit && registry.config().auto_trace) {
                opts.auto_trace = true;
            }
        }
        if (opts.cpu_only) {
            registry.setRuleSeverity("gpu/*", "off");
            registry.setRuleSeverity("cpu-gpu/*", "off");
        } else if (opts.gpu_only) {
            registry.setRuleSeverity("cpu/*", "off");
        }
        if (opts.werror_explicit) {
            registry.setWarningsAsErrors(opts.werror);
        }
        if (opts.fail_on_explicit) {
            registry.setFailOn(opts.fail_on);
        }
        if (opts.target_abis_explicit) {
            registry.setTargetAbis(opts.target_abis);
        }
        for (const auto &pattern : opts.error_rules) {
            registry.addErrorRule(pattern);
        }
        for (const auto &rule_id : opts.disabled_rules) {
            registry.setRuleSeverity(rule_id, "off");
        }
        config = registry.config();

        ProjectAggregator aggregator;
        size_t loaded_files = 0;
        std::vector<std::filesystem::path> pattern_files;

        std::vector<RuntimeHotspot> collected_hotspots;
        std::string profile_source;
        if (!opts.run_and_profile_binary.empty()) {
            std::error_code ec;
            if (!std::filesystem::is_regular_file(opts.run_and_profile_binary, ec)) {
                std::cerr << "[traceql] error: --run-and-profile binary not found: " << opts.run_and_profile_binary
                          << "\n";
                return 1;
            }
            if (opts.analyze_binary_path.empty()) {
                opts.analyze_binary_path = opts.run_and_profile_binary;
            }
            collected_hotspots = runAndCollectProfile(opts, profile_source);
        }

        const bool is_merge_only = opts.merge_mode || opts.compile_commands.empty();
        const bool has_standalone_analyzer = !opts.analyze_shaders_path.empty() ||
                                             !opts.analyze_binary_path.empty() ||
                                             !opts.run_and_profile_binary.empty();

        if (!is_merge_only) {
            std::filesystem::path ast_plugin;
            std::filesystem::path ir_plugin;
            if (!locatePlugins(opts, ast_plugin, ir_plugin)) {
                std::cerr << "[traceql] error: missing TraceQL.so"
                          << (opts.with_ir ? " or TraceQLIR.so" : "") << " (use --build-dir)\n";
                return 2;
            }

            std::ifstream cc_in(opts.compile_commands, std::ios::binary);
            if (!cc_in.is_open()) {
                std::cerr << "[traceql] error: unable to open compile_commands.json: " << opts.compile_commands << "\n";
                return 1;
            }
            std::ostringstream cc_ss;
            cc_ss << cc_in.rdbuf();
            nlohmann::json cc_json = nlohmann::json::parse(cc_ss.str(), nullptr, false);
            if (cc_json.is_discarded() || !cc_json.is_array()) {
                std::cerr << "[traceql] error: invalid JSON in compile_commands.json: " << opts.compile_commands
                          << "\n";
                return 1;
            }

            std::optional<std::regex> inc_re;
            std::optional<std::regex> exc_re;
            try {
                if (!opts.filter_regex.empty()) {
                    inc_re.emplace(opts.filter_regex);
                }
                if (!opts.exclude_regex.empty()) {
                    exc_re.emplace(opts.exclude_regex);
                }
            } catch (const std::regex_error &e) {
                std::cerr << "[traceql] error: invalid regex: " << e.what() << "\n";
                return 1;
            }

            std::vector<TuJob> tu_jobs;
            std::unordered_set<std::string> seen_files;
            for (const auto &entry : cc_json) {
                if (!entry.is_object()) {
                    continue;
                }
                const std::string file = entry.value("file", "");
                if (file.empty() || !seen_files.insert(file).second) {
                    continue;
                }
                if (config.isPathExcluded(file)) {
                    continue;
                }
                if (inc_re.has_value() && !std::regex_search(file, *inc_re)) {
                    continue;
                }
                if (exc_re.has_value() && std::regex_search(file, *exc_re)) {
                    continue;
                }

                TuJob job;
                job.file = file;
                job.directory = entry.value("directory", "");
                if (entry.contains("arguments") && entry["arguments"].is_array()) {
                    for (const auto &a : entry["arguments"]) {
                        if (a.is_string()) {
                            job.tokens.push_back(a.get<std::string>());
                            if (!job.raw_command.empty()) {
                                job.raw_command.push_back(' ');
                            }
                            job.raw_command += job.tokens.back();
                        }
                    }
                } else if (entry.contains("command") && entry["command"].is_string()) {
                    job.raw_command = entry["command"].get<std::string>();
                    job.tokens = splitShellCommand(job.raw_command);
                }
                if (job.tokens.empty()) {
                    continue;
                }
                tu_jobs.push_back(std::move(job));
            }

            std::error_code ec;
            const std::filesystem::path cache_dir = std::filesystem::weakly_canonical(opts.cache_dir, ec);
            std::filesystem::path resolved_cache_dir =
                cache_dir.empty() ? std::filesystem::path(opts.cache_dir) : cache_dir;
            if (resolved_cache_dir.is_relative()) {
                resolved_cache_dir = std::filesystem::absolute(resolved_cache_dir, ec);
            }
            TuCache cache(resolved_cache_dir);
            if (!opts.no_cache) {
                cache.load();
            }
            std::filesystem::create_directories(cache.tuDir(), ec);

            const uint32_t hw = std::thread::hardware_concurrency();
            const size_t num_workers = std::max<size_t>(
                1, std::min<size_t>(opts.jobs > 0 ? opts.jobs : (hw > 0 ? hw : 4), std::max<size_t>(1, tu_jobs.size())));

            std::atomic<size_t> next_idx{0};
            std::atomic<size_t> hits{0};
            std::atomic<size_t> misses{0};
            std::atomic<size_t> failed{0};
            std::mutex results_mutex;

            auto worker = [&]() {
                for (;;) {
                    const size_t idx = next_idx.fetch_add(1, std::memory_order_relaxed);
                    if (idx >= tu_jobs.size()) {
                        break;
                    }
                    const TuJob &job = tu_jobs[idx];
                    const std::string cmd_hash =
                        TuCache::computeCommandHash(job.raw_command, ast_plugin, ir_plugin, opts.with_ir, opts.auto_trace);
                    const std::string key = TuCache::computeTuKey(job.file, job.directory, cmd_hash, ast_plugin,
                                                                  ir_plugin, opts.with_ir, opts.auto_trace);

                    std::vector<std::filesystem::path> tu_outputs;
                    if (!opts.no_cache && cache.lookupHit(key, cmd_hash, opts.with_ir, tu_outputs)) {
                        hits.fetch_add(1, std::memory_order_relaxed);
                        std::lock_guard lock(results_mutex);
                        pattern_files.insert(pattern_files.end(), tu_outputs.begin(), tu_outputs.end());
                        continue;
                    }

                    const std::filesystem::path ast_out = cache.tuDir() / (key + ".ast.json");
                    const std::filesystem::path ir_out =
                        opts.with_ir ? (cache.tuDir() / (key + ".ir.json")) : std::filesystem::path{};
                    const std::filesystem::path dep_path = cache.tuDir() / (key + ".d");

                    const std::vector<std::string> base_args = buildBaseClangArgs(job.tokens, job.file);
                    std::vector<std::string> ast_cmd = base_args;
                    ast_cmd.insert(ast_cmd.end(),
                                   {
                                       "-fsyntax-only",
                                       "-w",
                                       "-MD",
                                       "-MF",
                                       dep_path.string(),
                                       "-Xclang",
                                       "-load",
                                       "-Xclang",
                                       ast_plugin.string(),
                                       "-Xclang",
                                       "-add-plugin",
                                       "-Xclang",
                                       "traceql",
                                       "-Xclang",
                                       "-plugin-arg-traceql",
                                       "-Xclang",
                                       "--no-auto-scan",
                                       "-Xclang",
                                       "-plugin-arg-traceql",
                                       "-Xclang",
                                       "--emit-patterns=" + ast_out.string(),
                                   });
                    if (!resolved_config_path.empty()) {
                        ast_cmd.emplace_back("-Xclang");
                        ast_cmd.emplace_back("-plugin-arg-traceql");
                        ast_cmd.emplace_back("-Xclang");
                        ast_cmd.emplace_back("--config=" + resolved_config_path.string());
                    }
                    ast_cmd.push_back(job.file);

                    std::string stderr_buf;
                    const int ast_rc = runSubprocess(ast_cmd, job.directory, stderr_buf);
                    if (ast_rc != 0 || !std::filesystem::is_regular_file(ast_out, ec)) {
                        failed.fetch_add(1, std::memory_order_relaxed);
                        std::lock_guard lock(results_mutex);
                        std::cerr << "[traceql] warn: failed " << job.file << ": "
                                  << (stderr_buf.empty() ? ("clang++ exited with " + std::to_string(ast_rc))
                                                         : firstLineOf(stderr_buf))
                                  << "\n";
                        continue;
                    }

                    tu_outputs.push_back(ast_out);

                    if (opts.with_ir) {
                        const std::filesystem::path obj_tmp = cache.tuDir() / (key + ".o");
                        std::vector<std::string> ir_cmd = base_args;
                        bool has_opt_flag = false;
                        for (const auto &arg : base_args) {
                            if (arg == "-O" || arg == "-O0" || arg == "-O1" || arg == "-O2" || arg == "-O3" ||
                                arg == "-Os" || arg == "-Oz" || arg == "-Og" || arg == "-Ofast") {
                                has_opt_flag = true;
                                break;
                            }
                        }
                        if (!has_opt_flag) {
                            ir_cmd.emplace_back("-O2");
                        }
                        ir_cmd.insert(ir_cmd.end(),
                                      {
                                          "-g",
                                          "-w",
                                          "-c",
                                          "-o",
                                          obj_tmp.string(),
                                          "-fpass-plugin=" + ir_plugin.string(),
                                          "-mllvm",
                                          "-traceql-ir-out=" + ir_out.string(),
                                      });
                        if (opts.auto_trace) {
                            ir_cmd.emplace_back("-mllvm");
                            ir_cmd.emplace_back("-traceql-auto-trace");
                        }
                        if (!resolved_config_path.empty()) {
                            ir_cmd.emplace_back("-mllvm");
                            ir_cmd.emplace_back("-traceql-config=" + resolved_config_path.string());
                        }
                        ir_cmd.push_back(job.file);

                        std::string ir_err;
                        const int ir_rc = runSubprocess(ir_cmd, job.directory, ir_err);
                        std::filesystem::remove(obj_tmp, ec);
                        if (ir_rc == 0 && std::filesystem::is_regular_file(ir_out, ec)) {
                            tu_outputs.push_back(ir_out);
                        }
                    }

                    const std::vector<std::string> deps = parseDepfile(dep_path);
                    cache.updateEntry(key, job.file, cmd_hash, ast_out, ir_out, dep_path, deps);
                    misses.fetch_add(1, std::memory_order_relaxed);

                    std::lock_guard lock(results_mutex);
                    pattern_files.insert(pattern_files.end(), tu_outputs.begin(), tu_outputs.end());
                }
            };

            {
                std::vector<std::jthread> pool;
                pool.reserve(num_workers);
                for (size_t w = 0; w < num_workers; ++w) {
                    pool.emplace_back(worker);
                }
            }

            cache.save();

            const double elapsed_s =
                std::chrono::duration<double>(std::chrono::steady_clock::now() - t_start).count();
            if (!opts.compact) {
                std::cout << "  compile      " << tu_jobs.size() << " TUs, " << hits.load() << " hits, "
                          << misses.load() << " misses, " << failed.load() << " failed (" << std::fixed
                          << std::setprecision(2) << elapsed_s << "s)\n";
            }

            for (const auto &pf : pattern_files) {
                if (aggregator.loadPatternJsonFile(pf.string())) {
                    ++loaded_files;
                }
            }
        }

        if (!opts.patterns_dir.empty()) {
            loaded_files += aggregator.loadPatternJsonDirectory(opts.patterns_dir);
        }
        for (const auto &path : opts.input_paths) {
            std::error_code ec;
            if (std::filesystem::is_directory(path, ec)) {
                loaded_files += aggregator.loadPatternJsonDirectory(path);
            } else if (aggregator.loadPatternJsonFile(path)) {
                ++loaded_files;
            } else {
                std::cerr << "[traceql] warn: failed to load pattern JSON: " << path << "\n";
            }
        }

        if (loaded_files == 0 && !has_standalone_analyzer) {
            std::cerr << "[traceql] error: no valid TU pattern files loaded\n";
            return 1;
        }

        DatasetLoader dataset_loader;
        bool has_dataset = false;
        if (!opts.dataset_paths.empty()) {
            for (const auto &ds_path : opts.dataset_paths) {
                std::error_code ec;
                if (std::filesystem::is_directory(ds_path, ec)) {
                    dataset_loader.loadDirectory(ds_path);
                    has_dataset = true;
                } else if (std::filesystem::is_regular_file(ds_path, ec)) {
                    dataset_loader.loadFile(ds_path);
                    has_dataset = true;
                }
            }
        } else {
            std::error_code ec;
            const auto exe_dir = getSelfExeDir();
            const std::filesystem::path default_ds =
                std::filesystem::is_directory("datasets", ec)
                    ? std::filesystem::path("datasets")
                    : ((!exe_dir.empty() && std::filesystem::is_directory(exe_dir.parent_path() / "datasets", ec))
                           ? (exe_dir.parent_path() / "datasets")
                           : std::filesystem::path{});
            if (!default_ds.empty()) {
                dataset_loader.loadDirectory(default_ds.string());
                has_dataset = true;
            }
        }

        const DatasetLoader *dataset_ptr = has_dataset ? &dataset_loader : nullptr;
        const std::string project_name = inferProjectName(opts);

        ProgramReport report;
        if (loaded_files > 0) {
            report = aggregator.buildProgramReport(project_name, opts.target_os, opts.risk_threshold,
                                                   opts.entropy_threshold, dataset_ptr);
        } else {
            report.project_name = project_name;
        }

        std::vector<RailStep> rail_steps;
        size_t standalone_scope_units = 0;
        std::string profile_step_suffix;

        if (!opts.analyze_shaders_path.empty()) {
#if !defined(TRACEQL_HAS_GPU_ANALYZER) || TRACEQL_HAS_GPU_ANALYZER
            std::error_code ec;
            const std::filesystem::path sp(opts.analyze_shaders_path);
            if (!std::filesystem::exists(sp, ec)) {
                std::cerr << "[traceql] error: --analyze-shaders path not found: " << opts.analyze_shaders_path
                          << "\n";
                return 1;
            }
            ShaderAnalysisResult sres = std::filesystem::is_directory(sp, ec)
                                            ? ShaderAnalyzer::analyzeDirectory(sp, registry)
                                            : ShaderAnalyzer::analyzeFile(sp, registry);
            const size_t shader_units = std::max<size_t>(1, sres.stats.files_analyzed);
            standalone_scope_units += shader_units;
            std::string clean_det =
                std::to_string(shader_units) + " files, " + std::to_string(sres.stats.instruction_count) + " insns";
            rail_steps.push_back(
                makeFindingsRailStep("shaders", sres.findings, shader_units, registry.config().scoring, clean_det));
            for (auto &pf : sres.findings) {
                report.perf_findings.push_back(std::move(pf));
            }
#endif
        }

        if (!opts.analyze_binary_path.empty()) {
#if !defined(TRACEQL_HAS_CODEGEN_ANALYZER) || TRACEQL_HAS_CODEGEN_ANALYZER
            std::error_code ec;
            const std::filesystem::path bp(opts.analyze_binary_path);
            if (!std::filesystem::is_regular_file(bp, ec)) {
                std::cerr << "[traceql] error: --analyze-binary file not found: " << opts.analyze_binary_path
                          << "\n";
                return 1;
            }
            CodegenAnalysisResult cres = CodegenAnalyzer::analyzeBinary(bp, registry);
            if (cres.tool_available) {
                const size_t bin_units = std::max<size_t>(1, cres.functions.size());
                standalone_scope_units += bin_units;
                std::string suffix;
                if (!collected_hotspots.empty()) {
                    const std::string src_label = profile_source.empty() ? "profile" : profile_source;
                    suffix = ", " + src_label + " " + std::to_string(collected_hotspots.size()) + " hotspot" +
                             (collected_hotspots.size() == 1 ? "" : "s");
                }
                std::string clean_det = std::to_string(cres.functions.size()) + " funcs";
                rail_steps.push_back(makeFindingsRailStep("binary", cres.findings, bin_units,
                                                          registry.config().scoring, clean_det, suffix));
            }
            for (auto &pf : cres.findings) {
                report.perf_findings.push_back(std::move(pf));
            }
#endif
        }

        if (!opts.runtime_profile_path.empty()) {
            const auto hotspots = PerfAnalyzer::loadAnyProfile(opts.runtime_profile_path);
            PerfAnalyzer::applyRuntimeHotspots(report, hotspots);
            if (!hotspots.empty()) {
                profile_step_suffix = ", profile " + std::to_string(hotspots.size()) + " hotspot" +
                                      (hotspots.size() == 1 ? "" : "s");
                if (!rail_steps.empty() && rail_steps.back().label == "binary") {
                    rail_steps.back().detail += profile_step_suffix;
                }
            }
        }
        if (!collected_hotspots.empty()) {
            PerfAnalyzer::applyRuntimeHotspots(report, collected_hotspots);
        }

        std::optional<GitDiffFilter> diff_filter;
        if (!opts.diff_base.empty()) {
            GitDiffFilter filter;
            std::string diff_err;
            if (!filter.loadFromBase(opts.diff_base, diff_err)) {
                std::cerr << "[traceql] error: git diff failed: " << diff_err << "\n";
                return 1;
            }
            const size_t total_perf = report.perf_findings.size();
            const size_t total_beh = report.behavior_findings.size();
            filter.filterProgramReport(report);
            if (!opts.compact) {
                std::cout << "  diff         " << opts.diff_base << " (perf " << report.perf_findings.size() << "/"
                          << total_perf << ", behavior " << report.behavior_findings.size() << "/" << total_beh
                          << ")\n";
            }
            diff_filter.emplace(std::move(filter));
        }

        size_t failing_findings = 0;
        size_t baselined_findings = 0;
        size_t new_findings = 0;
        size_t suppressed_findings = 0;
        const bool has_baseline = !opts.baseline_path.empty();
        std::unordered_set<std::string> baseline_fps;
        if (has_baseline) {
            std::string bl_err;
            if (!loadBaselineFingerprints(opts.baseline_path, baseline_fps, bl_err)) {
                std::cerr << "[traceql] error: " << bl_err << "\n";
                return 1;
            }
        }

        SuppressionIndex suppressions;
        {
            std::unordered_set<std::string> loaded_supp_files;
            auto ensureLoaded = [&](const std::string &file_path) {
                if (file_path.empty() || !loaded_supp_files.insert(file_path).second) {
                    return;
                }
                std::error_code ec;
                const std::filesystem::path p(file_path);
                if (std::filesystem::is_regular_file(p, ec)) {
                    suppressions.loadFile(p);
                }
            };
            for (const auto &f : report.perf_findings) {
                ensureLoaded(f.file);
            }
            for (const auto &b : report.behavior_findings) {
                ensureLoaded(b.file);
            }

            std::erase_if(report.perf_findings, [&](const PerfFinding &f) {
                if (registry.effectiveSeverity(f.rule_id, perfSeverityName(f.severity)) == "off") {
                    return true;
                }
                if (suppressions.isSuppressed(f.file, f.line, f.rule_id)) {
                    ++suppressed_findings;
                    return true;
                }
                return false;
            });
            std::erase_if(report.behavior_findings, [&](const ReportBehaviorSummary &b) {
                if (registry.effectiveSeverity(b.rule_id, b.severity) == "off") {
                    return true;
                }
                if (suppressions.isSuppressed(b.file, b.line, b.rule_id)) {
                    ++suppressed_findings;
                    return true;
                }
                return false;
            });

            if (!opts.compact && suppressed_findings > 0) {
                std::cout << "  suppressed   " << suppressed_findings << " via traceql-ignore\n";
            }

            for (const auto &f : report.perf_findings) {
                const bool in_baseline =
                    has_baseline &&
                    baseline_fps.contains(findingFingerprint(f.rule_id, f.file, f.function_or_type));
                if (in_baseline) {
                    ++baselined_findings;
                    continue;
                }
                ++new_findings;
                const std::string_view eff = registry.effectiveSeverity(f.rule_id, perfSeverityName(f.severity));
                if (registry.shouldFailBuild(eff)) {
                    ++failing_findings;
                }
            }
            for (const auto &b : report.behavior_findings) {
                const bool in_baseline =
                    has_baseline && baseline_fps.contains(findingFingerprint(b.rule_id, b.file, b.caller));
                if (in_baseline) {
                    ++baselined_findings;
                    continue;
                }
                ++new_findings;
                const std::string_view eff = registry.effectiveSeverity(b.rule_id, b.severity);
                if (registry.shouldFailBuild(eff)) {
                    ++failing_findings;
                }
            }
        }

        if (report.total_tus == 0 && !report.perf_findings.empty()) {
            report.overall_score = computeWeightedDensityScore(
                report.perf_findings, std::max<size_t>(1, standalone_scope_units), registry.config().scoring);
            report.grade = PerfAnalyzer::computeGrade(report.overall_score);
        }

        if (!opts.compact && has_baseline) {
            std::cout << "  baseline     " << baselined_findings << " baselined, " << new_findings << " new, "
                      << failing_findings << " failing\n";
        }

        if (!opts.write_baseline_path.empty()) {
            if (!writeBaselineFile(opts.write_baseline_path, report)) {
                return 1;
            }
        }

        const bool rail_ansi = useCompactAnsiColors();
        std::cout << "\n\xe2\x94\x8c traceql " << report.project_name << "\n";
        for (const auto &step : rail_steps) {
            std::cout << formatRailRow(step.label, step.score, step.status, step.detail, rail_ansi, false);
        }
        if (!opts.compact && !collected_hotspots.empty()) {
            uint64_t total_ns_all = 0;
            for (const auto &h : collected_hotspots) {
                total_ns_all += h.total_ns;
            }
            const size_t limit = std::min<size_t>(8, collected_hotspots.size());
            const std::string src_label = profile_source.empty() ? "profile" : profile_source;
            std::ostringstream hdr;
            hdr << "\xe2\x94\x9c\xe2\x94\x80 " << std::left << std::setw(8) << "hotspots"
                << " top " << limit << " of " << collected_hotspots.size() << " (" << src_label;
            if (src_label == "trace" && total_ns_all > 0) {
                hdr << ", total " << std::fixed << std::setprecision(2)
                    << (static_cast<double>(total_ns_all) / 1e6) << " ms";
            }
            hdr << ")\n";
            std::cout << hdr.str();
            for (size_t i = 0; i < limit; ++i) {
                const auto &h = collected_hotspots[i];
                const double pct =
                    (total_ns_all > 0) ? (100.0 * static_cast<double>(h.total_ns) / static_cast<double>(total_ns_all))
                                       : 0.0;
                std::cout << "\xe2\x94\x82   " << std::right << std::setw(5) << std::fixed << std::setprecision(1)
                          << pct << "%";
                if (src_label == "trace") {
                    const double total_ms = static_cast<double>(h.total_ns) / 1e6;
                    const double avg_us =
                        (h.calls > 0) ? (static_cast<double>(h.total_ns) / (1e3 * static_cast<double>(h.calls))) : 0.0;
                    const double max_us = static_cast<double>(h.max_ns) / 1e3;
                    std::cout << "  " << std::setw(7) << std::setprecision(2) << total_ms << " ms"
                              << "  " << std::setw(6) << h.calls << " call" << (h.calls == 1 ? " " : "s")
                              << "  avg " << std::setw(7) << std::setprecision(1) << avg_us << " us"
                              << "  max " << std::setw(7) << std::setprecision(1) << max_us << " us";
                } else {
                    std::cout << "  " << std::setw(6) << h.calls << " samples";
                }
                std::cout << "  " << h.function_name << "\n";
            }
        }
        if (!opts.compact) {
            std::string term = PerfAnalyzer::toTerminalReport(report);
            // Strip duplicate header & footer when rail_steps already printed `┌ traceql <name>`.
            if (!rail_steps.empty()) {
                const size_t nl = term.find('\n', 1);
                if (nl != std::string::npos) {
                    term.erase(0, nl + 1);
                }
                const size_t done_pos = term.rfind("\n\xe2\x94\x94\xe2\x94\x80 ");
                if (done_pos != std::string::npos) {
                    term.erase(done_pos + 1);
                }
            }
            std::cout << term;
            if (!opts.compare_report_path.empty()) {
                std::cout << PerfAnalyzer::toCompareReport(report, opts.compare_report_path);
            }
        }

        if (!opts.emit_patterns.empty()) {
            if (!writeTextFile(opts.emit_patterns, aggregator.toMergedPatternsJson(), "merged patterns")) {
                return 1;
            }
        }
        if (!opts.emit_mermaid.empty()) {
            if (!writeTextFile(opts.emit_mermaid, aggregator.toMermaidFlowchart(), "Mermaid")) {
                return 1;
            }
        }
        if (!opts.emit_dot.empty()) {
            if (!writeTextFile(opts.emit_dot, aggregator.toGraphvizDot(), "Graphviz DOT")) {
                return 1;
            }
        }
        if (!opts.emit_behavior_rules.empty()) {
            std::vector<BehaviorFinding> findings = aggregator.analyzeProjectFindings(
                opts.target_os, opts.risk_threshold, opts.entropy_threshold, dataset_ptr);
            if (diff_filter.has_value()) {
                findings = diff_filter->filterBehaviorFindings(findings);
            }
            std::erase_if(findings, [&](const BehaviorFinding &bf) {
                return registry.effectiveSeverity(bf.rule_id, bf.severity) == "off" ||
                       suppressions.isSuppressed(bf.file, bf.line, bf.rule_id);
            });

            BehaviorRuleFormat format = BehaviorRuleFormat::Json;
            if (opts.behavior_format == "sigma") {
                format = BehaviorRuleFormat::SigmaYaml;
            } else if (opts.behavior_format == "sarif") {
                format = BehaviorRuleFormat::Sarif;
            } else if (!opts.behavior_format_explicit) {
                if (endsWithInsensitive(opts.emit_behavior_rules, ".yml") ||
                    endsWithInsensitive(opts.emit_behavior_rules, ".yaml")) {
                    format = BehaviorRuleFormat::SigmaYaml;
                } else if (endsWithInsensitive(opts.emit_behavior_rules, ".sarif") ||
                           endsWithInsensitive(opts.emit_behavior_rules, ".sarif.json")) {
                    format = BehaviorRuleFormat::Sarif;
                }
            }
            if (!BehaviorRuleEmitter::writeRulesFile(opts.emit_behavior_rules, findings, opts.target_os, format)) {
                std::cerr << "[traceql] error: failed writing behavior rules to: " << opts.emit_behavior_rules << "\n";
                return 1;
            }
        }
        if (!opts.emit_report.empty()) {
            std::string report_content;
            if (endsWithInsensitive(opts.emit_report, ".md") || endsWithInsensitive(opts.emit_report, ".markdown")) {
                report_content = PerfAnalyzer::toMarkdownReport(report);
            } else if (endsWithInsensitive(opts.emit_report, ".sarif") ||
                       endsWithInsensitive(opts.emit_report, ".sarif.json")) {
                report_content = PerfAnalyzer::toSarifReport(report);
            } else {
                report_content = PerfAnalyzer::toJsonReport(report) + "\n";
            }
            if (!writeTextFile(opts.emit_report, report_content, "program report")) {
                return 1;
            }
        }
        if (!opts.emit_patch_path.empty()) {
            const std::string patch_content = PerfAnalyzer::generateUnifiedPatch(report);
            if (!writeTextFile(opts.emit_patch_path, patch_content, "unified patch")) {
                return 1;
            }
            size_t emitted_fixits = 0;
            std::istringstream pss(patch_content);
            std::string pline;
            while (std::getline(pss, pline)) {
                if (!pline.empty() && pline[0] == '+' && pline.rfind("+++ ", 0) != 0) {
                    ++emitted_fixits;
                }
            }
            if (!opts.compact) {
                std::cout << "  patch        " << opts.emit_patch_path << " (" << emitted_fixits << " fixits)\n";
            }
        }

        if (opts.min_score >= 0 && static_cast<int32_t>(report.overall_score) < opts.min_score) {
            std::cerr << formatRailRow("done", report.overall_score, "fail",
                                       "score " + std::to_string(report.overall_score) + " < --min-score=" +
                                           std::to_string(opts.min_score),
                                       rail_ansi, true)
                      << "\n";
            return 2;
        }
        if (failing_findings > 0) {
            std::cerr << formatRailRow("done", report.overall_score, "fail",
                                       std::to_string(failing_findings) + " findings, fail-on=" +
                                           registry.config().fail_on + ", werror=" +
                                           (registry.config().warnings_as_errors ? "on" : "off"),
                                       rail_ansi, true)
                      << "\n";
            return 2;
        }

        std::cout << formatRailRow("done", report.overall_score, "ok",
                                   "(fail-on=" + registry.config().fail_on + ")", rail_ansi, true)
                  << "\n";
        return 0;
    }

} // namespace traceql
