#include "traceql_cli/cli_profile.h"

#include <array>
#include <chrono>
#include <cstdlib>
#include <fcntl.h>
#include <filesystem>
#include <iostream>
#include <signal.h>
#include <sys/wait.h>
#include <unistd.h>

namespace traceql {

    std::string firstLineOf(std::string_view text) {
        const size_t nl = text.find('\n');
        std::string_view first = (nl == std::string_view::npos) ? text : text.substr(0, nl);
        while (!first.empty() && (first.back() == '\r' || first.back() == ' ')) {
            first.remove_suffix(1);
        }
        return std::string(first);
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

    int runSubprocess(const std::vector<std::string> &args, const std::string &cwd, std::string &stderr_out,
                      const std::vector<std::pair<std::string, std::string>> &extra_env, uint32_t timeout_sec,
                      bool *timed_out) {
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
            const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(timeout_sec);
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

} // namespace traceql
