#include "traceql_cli/cli_runner.h"

#include "traceql_base/traceql_config.h"

#include <cctype>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <string>
#include <string_view>
#include <vector>

namespace traceql {

    namespace {

        std::string toLowerCopy(std::string_view text) {
            std::string out;
            out.reserve(text.size());
            for (const unsigned char c : text) {
                out.push_back(static_cast<char>(std::tolower(c)));
            }
            return out;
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
                 << "  --project-build-dir <dir>              Classify shared libs inside <dir> as [project] vs [external]\n"
                 << "  --freestanding-check                   Emit deps/external-runtime-dep for any external shared lib\n"
                 << "  --check-abi <baseline.json>            Detect breaking struct size/align/padding drift\n"
                 << "  --write-abi <file.json>                Write current struct layout snapshot as ABI baseline\n"
                 << "  --build-time                           Report slowest TUs during --compile-commands\n"
                 << "  --fix                                  Apply safe FixItEdit suggestions directly to source files\n"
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
            } else if (flag == "--check-abi") {
                if (!needValue())
                    return false;
                if (value.empty()) {
                    error_out = "missing value for --check-abi";
                    return false;
                }
                opts.check_abi_path = std::string(value);
            } else if (flag == "--write-abi") {
                if (!needValue())
                    return false;
                if (value.empty()) {
                    error_out = "missing value for --write-abi";
                    return false;
                }
                opts.write_abi_path = std::string(value);
            } else if (flag == "--build-time") {
                opts.build_time = true;
            } else if (flag == "--fix") {
                opts.apply_fixes = true;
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
            } else if (flag == "--run-artifact-pipeline") {
                if (!needValue())
                    return false;
                if (value.empty()) {
                    error_out = "missing value for --run-artifact-pipeline";
                    return false;
                }
                opts.run_artifact_pipeline_path = std::string(value);
            } else if (flag == "--project-build-dir") {
                if (!needValue())
                    return false;
                if (value.empty()) {
                    error_out = "missing value for --project-build-dir";
                    return false;
                }
                opts.project_build_dir = std::string(value);
            } else if (flag == "--freestanding-check") {
                opts.freestanding_check = true;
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
        if (!opts.init_mode && opts.bolt_binary.empty() && opts.run_and_profile_binary.empty() &&
            opts.run_artifact_pipeline_path.empty() && !opts.merge_mode &&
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

} // namespace traceql
