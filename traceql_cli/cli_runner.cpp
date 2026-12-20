#include "traceql_cli/cli_runner.h"

#include "traceql_analysis/dataset_loader.h"
#include "traceql_analysis/perf_analyzer.h"
#include "traceql_base/traceql_config.h"
#include "traceql_cli/depfile_parser.h"
#include "traceql_cli/git_diff.h"
#include "traceql_cli/tu_cache.h"
#include "traceql_patterns/behavior_rule_emitter.h"
#include "traceql_patterns/project_aggregator.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <nlohmann/json.hpp>
#include <regex>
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

        int runSubprocess(const std::vector<std::string> &args, const std::string &cwd, std::string &stderr_out) {
            stderr_out.clear();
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
            for (;;) {
                const ssize_t n = read(pipe_fds[0], buf.data(), buf.size());
                if (n > 0) {
                    stderr_out.append(buf.data(), static_cast<size_t>(n));
                } else {
                    break;
                }
            }
            close(pipe_fds[0]);

            int status = 0;
            if (waitpid(pid, &status, 0) < 0) {
                return -1;
            }
            if (WIFEXITED(status)) {
                return WEXITSTATUS(status);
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
            std::cout << "[traceql] bolt: " << out_path << " (input=" << in_size << " bytes, output=" << out_size
                      << " bytes, mode=" << (use_nl ? "no-lbr" : "lbr") << ")\n";
            return 0;
        }

    } // namespace

    void printCliUsage(const char *argv0) {
        std::cerr << "Usage: " << argv0 << " [options] [<pattern.json | dir>...]\n\n"
                  << "Modes:\n"
                  << "  --compile-commands <path>              Path to compile_commands.json\n"
                  << "  --merge                                Merge existing pattern JSONs/dirs without running clang++\n"
                  << "  --patterns-dir <dir>                   Load pattern JSON files from directory\n\n"
                  << "Post-Link Optimization:\n"
                  << "  --bolt <binary>                        Profile and optimize binary using perf + llvm-bolt\n"
                  << "  --bolt-out <path>                      Output path for BOLT binary (default: <binary>.bolt)\n"
                  << "  --bolt-args <quoted_args>              Arguments passed to <binary> during perf profiling\n\n"
                  << "Analysis & Cache Options:\n"
                  << "  --build-dir <dir>                      TraceQL build directory containing TraceQL.so\n"
                  << "  --config <path>                        Path to .traceql.json configuration file\n"
                  << "  --cache-dir <dir>                      Incremental TU cache directory (default: .traceql/cache)\n"
                  << "  --no-cache                             Ignore existing cache and re-analyze all TUs\n"
                  << "  --with-ir                              Also run TraceQLIR.so pass (preserves -O*, default -O2)\n"
                  << "  --auto-trace                           Enable -mllvm -traceql-auto-trace (with --with-ir)\n"
                  << "  --filter <regex>                       Regex to include only matching TU file paths\n"
                  << "  --exclude <regex>                      Regex to exclude matching TU file paths\n"
                  << "  --jobs <N>                             Parallel worker threads (default: hardware concurrency)\n\n"
                  << "Reporting & Filtering Options:\n"
                  << "  --project-name <name>                  Project name for ProgramReport\n"
                  << "  --dataset <path>                       Dataset file or directory (also --load-dataset)\n"
                  << "  --target-os <auto|windows|linux|android>\n"
                  << "  --risk-threshold <N>                   Minimum risk score threshold (default: 40)\n"
                  << "  --entropy-threshold <F>                Entropy threshold (default: 6.8)\n"
                  << "  --diff-base <ref>                      Git ref for PR/diff mode; filter findings to changed lines\n"
                  << "  --compare <prev.json>                  Compare current report against a previous --emit-report JSON\n"
                  << "  --runtime-profile <runtime.json>       Load TRACEQL_DUMP_JSON profile to boost hotspot impact scores\n"
                  << "  --min-score <N>                        Exit with code 2 if overall_score < N\n\n"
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
            } else if (flag == "--runtime-profile") {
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
            } else if (arg.starts_with("-")) {
                error_out = "unknown option: " + std::string(arg);
                return false;
            } else {
                opts.input_paths.emplace_back(arg);
            }
        }

        if (opts.bolt_binary.empty() && !opts.merge_mode && opts.compile_commands.empty() &&
            opts.patterns_dir.empty() && opts.input_paths.empty()) {
            error_out = "either --compile-commands, --bolt, or --merge / --patterns-dir is required";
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

        ProjectAggregator aggregator;
        size_t loaded_files = 0;
        std::vector<std::filesystem::path> pattern_files;

        const bool is_merge_only = opts.merge_mode || opts.compile_commands.empty();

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
            TuCache cache(cache_dir.empty() ? std::filesystem::path(opts.cache_dir) : cache_dir);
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
            std::cout << "[traceql] TUs=" << tu_jobs.size() << " hits=" << hits.load() << " misses=" << misses.load()
                      << " failed=" << failed.load() << " patterns=" << pattern_files.size()
                      << " elapsed=" << std::fixed << std::setprecision(2) << elapsed_s << "s\n";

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

        if (loaded_files == 0) {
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

        ProgramReport report = aggregator.buildProgramReport(
            project_name, opts.target_os, opts.risk_threshold, opts.entropy_threshold, dataset_ptr);

        if (!opts.runtime_profile_path.empty()) {
            const auto hotspots = PerfAnalyzer::loadRuntimeProfileJson(opts.runtime_profile_path);
            PerfAnalyzer::applyRuntimeHotspots(report, hotspots);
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
            std::cout << "[traceql] diff-filter base=" << opts.diff_base
                      << ": kept perf=" << report.perf_findings.size() << "/" << total_perf
                      << ", behavior=" << report.behavior_findings.size() << "/" << total_beh << "\n";
            diff_filter.emplace(std::move(filter));
        }

        std::cout << PerfAnalyzer::toTerminalReport(report);
        if (!opts.compare_report_path.empty()) {
            std::cout << PerfAnalyzer::toCompareReport(report, opts.compare_report_path);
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
            std::cout << "[traceql] wrote unified patch to " << opts.emit_patch_path << " (" << emitted_fixits
                      << " fixit(s) emitted)\n";
        }

        if (opts.min_score >= 0 && static_cast<int32_t>(report.overall_score) < opts.min_score) {
            std::cerr << "[traceql] score " << report.overall_score << " is below --min-score=" << opts.min_score
                      << "\n";
            return 2;
        }

        return 0;
    }

} // namespace traceql
