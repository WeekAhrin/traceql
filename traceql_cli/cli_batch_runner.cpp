#include "traceql_cli/cli_batch_runner.h"

#include "traceql_cli/cli_profile.h"
#include "traceql_cli/depfile_parser.h"
#include "traceql_cli/tu_cache.h"

#include <algorithm>
#include <atomic>
#include <cstdlib>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <mutex>
#include <nlohmann/json.hpp>
#include <optional>
#include <regex>
#include <sstream>
#include <string>
#include <thread>
#include <unistd.h>
#include <unordered_set>

namespace traceql {

    namespace {

        struct TuJob {
            std::string file;
            std::string directory;
            std::string raw_command;
            std::vector<std::string> tokens;
        };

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

    } // namespace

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

    int runCompileCommandsBatch(const CliOptions &opts, const TraceqlConfig &config,
                                const std::filesystem::path &resolved_config_path,
                                std::chrono::steady_clock::time_point t_start,
                                std::vector<std::filesystem::path> &pattern_files) {
        std::filesystem::path ast_plugin;
        std::filesystem::path ir_plugin;
        if (!locatePlugins(opts, ast_plugin, ir_plugin)) {
            std::cerr << "[traceql] error: missing TraceQL.so" << (opts.with_ir ? " or TraceQLIR.so" : "")
                      << " (use --build-dir)\n";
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
            std::cerr << "[traceql] error: invalid JSON in compile_commands.json: " << opts.compile_commands << "\n";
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

        std::string effective_build_dir = opts.project_build_dir;
        if (effective_build_dir.empty()) {
            std::error_code cc_ec;
            const std::filesystem::path cc_parent =
                std::filesystem::weakly_canonical(opts.compile_commands, cc_ec).parent_path();
            if (!cc_parent.empty() && cc_parent.filename() != "src") {
                effective_build_dir = cc_parent.string();
            }
        }

        std::vector<TuJob> tu_jobs;
        std::unordered_set<std::string> seen_files;
        size_t skipped_generated = 0;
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
            if (!inc_re.has_value() && TraceqlConfig::isGeneratedPath(file, effective_build_dir)) {
                ++skipped_generated;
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
        std::vector<std::pair<double, std::string>> tu_timings;

        auto worker = [&]() {
            for (;;) {
                const size_t idx = next_idx.fetch_add(1, std::memory_order_relaxed);
                if (idx >= tu_jobs.size()) {
                    break;
                }
                const TuJob &job = tu_jobs[idx];
                const std::string cmd_hash =
                    TuCache::computeCommandHash(job.raw_command, ast_plugin, ir_plugin, opts.with_ir, opts.auto_trace);
                const std::string key = TuCache::computeTuKey(job.file, job.directory, cmd_hash, ast_plugin, ir_plugin,
                                                              opts.with_ir, opts.auto_trace);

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
                                   "-MMD",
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

                const auto tu_t0 = std::chrono::steady_clock::now();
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

                const double tu_ms =
                    std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - tu_t0).count();
                std::lock_guard lock(results_mutex);
                if (opts.build_time) {
                    tu_timings.emplace_back(tu_ms, job.file);
                }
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

        const double elapsed_s = std::chrono::duration<double>(std::chrono::steady_clock::now() - t_start).count();
        if (!opts.compact) {
            std::cout << "  compile      " << tu_jobs.size() << " TUs, " << hits.load() << " hits, " << misses.load()
                      << " misses, " << failed.load() << " failed (" << std::fixed << std::setprecision(2) << elapsed_s
                      << "s)\n";
        }
        if (opts.build_time && !tu_timings.empty()) {
            std::sort(tu_timings.begin(), tu_timings.end(),
                      [](const auto &a, const auto &b) { return a.first > b.first; });
            const size_t limit = std::min<size_t>(10, tu_timings.size());
            std::cout << "  build-time   top " << limit << " slowest TU(s):\n";
            for (size_t i = 0; i < limit; ++i) {
                std::cout << "    " << std::right << std::setw(7) << std::fixed << std::setprecision(1)
                          << tu_timings[i].first << " ms  " << tu_timings[i].second << "\n";
            }
        }
        return 0;
    }

} // namespace traceql
