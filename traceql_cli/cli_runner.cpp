#include "traceql_artifact/artifact_pipeline.h"
#include "traceql_cli/cli_runner.h"

#include "traceql_analysis/dataset_loader.h"
#include "traceql_analysis/abi_diff.h"
#include "traceql_analysis/perf_analyzer.h"
#include "traceql_base/rule_registry.h"
#include "traceql_base/suppression.h"
#include "traceql_base/traceql_config.h"
#include "traceql_cli/cli_baseline.h"
#include "traceql_cli/cli_batch_runner.h"
#include "traceql_cli/cli_init.h"
#include "traceql_cli/cli_profile.h"
#include "traceql_cli/cli_rail.h"
#include "traceql_cli/git_diff.h"
#if !defined(TRACEQL_HAS_CODEGEN_ANALYZER) || TRACEQL_HAS_CODEGEN_ANALYZER
#include "traceql_codegen/codegen_analyzer.h"
#include "traceql_codegen/codegen_deps.h"
#endif
#include "traceql_patterns/behavior_rule_emitter.h"
#include "traceql_patterns/project_aggregator.h"
#if !defined(TRACEQL_HAS_GPU_ANALYZER) || TRACEQL_HAS_GPU_ANALYZER
#include "traceql_shader/shader_analyzer.h"
#endif

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <optional>
#include <sstream>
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

        std::filesystem::path getSelfExeDir() {
            std::error_code ec;
            const auto exe_path = std::filesystem::read_symlink("/proc/self/exe", ec);
            if (!ec && exe_path.has_parent_path()) {
                return exe_path.parent_path();
            }
            return {};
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

    } // namespace

    int runCli(const CliOptions &opts_in) {
        if (opts_in.init_mode) {
            return runInitConfig(opts_in.init_dir, opts_in.force);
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
            const int batch_rc =
                runCompileCommandsBatch(opts, config, resolved_config_path, t_start, pattern_files);
            if (batch_rc != 0) {
                return batch_rc;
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

        if (loaded_files == 0 && !has_standalone_analyzer && opts.run_artifact_pipeline_path.empty()) {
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

        size_t shader_step_idx = std::string::npos;
        size_t shader_step_units = 0;
        std::string shader_clean_det;
        std::unordered_set<std::string> shader_file_set;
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
            shader_step_units = std::max<size_t>(1, sres.stats.files_analyzed);
            standalone_scope_units += shader_step_units;
            shader_clean_det =
                std::to_string(shader_step_units) + " files, " + std::to_string(sres.stats.instruction_count) + " insns";
            shader_step_idx = rail_steps.size();
            rail_steps.push_back(
                makeFindingsRailStep("shaders", sres.findings, shader_step_units, registry.config().scoring,
                                     shader_clean_det));
            for (auto &pf : sres.findings) {
                if (!pf.file.empty()) {
                    shader_file_set.insert(pf.file);
                }
                report.perf_findings.push_back(std::move(pf));
            }
#endif
        }

#if !defined(TRACEQL_HAS_CODEGEN_ANALYZER) || TRACEQL_HAS_CODEGEN_ANALYZER
        BinaryDependencyInfo bin_deps_summary;
        ReconciledDepsResult reconciled_deps_summary;
#endif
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
            bin_deps_summary = extractBinaryDependencies(bp, opts.project_build_dir);
            if (bin_deps_summary.tool_available &&
                (!bin_deps_summary.needed_libs.empty() || !bin_deps_summary.imported_symbols.empty())) {
                reconciled_deps_summary = reconcileExternalDeps(aggregator.records(), bin_deps_summary);
                std::string dep_det;
                if (!opts.project_build_dir.empty()) {
                    dep_det = std::to_string(bin_deps_summary.project_lib_count) + " project, " +
                              std::to_string(bin_deps_summary.external_lib_count) + " external libs, " +
                              std::to_string(bin_deps_summary.imported_symbols.size()) + " imports";
                } else {
                    dep_det = std::to_string(bin_deps_summary.needed_libs.size()) + " libs, " +
                              std::to_string(bin_deps_summary.imported_symbols.size()) + " imports";
                }
                if (!bin_deps_summary.unused_libs.empty()) {
                    dep_det += " (" + std::to_string(bin_deps_summary.unused_libs.size()) + " unused)";
                }
                if (!aggregator.records().empty()) {
                    dep_det += " (" + std::to_string(reconciled_deps_summary.confirmed.size()) + " ast-confirmed, " +
                               std::to_string(reconciled_deps_summary.eliminated_in_link.size()) + " dropped)";
                }
                RailStep dep_step;
                dep_step.label = "deps";
                dep_step.score = 100;
                dep_step.status = "ok";
                if (opts.freestanding_check && bin_deps_summary.external_lib_count > 0) {
                    PerfFinding fs_pf;
                    fs_pf.category = PerfCategory::L1L3Locality;
                    fs_pf.severity = PerfSeverity::High;
                    fs_pf.rule_id = "deps/external-runtime-dep";
                    fs_pf.title = "External shared library dependency in freestanding mode";
                    fs_pf.file = opts.analyze_binary_path;
                    fs_pf.function_or_type = bp.filename().string();
                    fs_pf.impact_score = 50;
                    fs_pf.detail = std::to_string(bin_deps_summary.external_lib_count) +
                                   " external shared lib(s) linked (" +
                                   std::to_string(bin_deps_summary.external_import_count) + " direct imports).";
                    fs_pf.recommendation =
                        "Remove external library calls or link statically / -Wl,--as-needed to stay freestanding.";
                    report.perf_findings.push_back(std::move(fs_pf));
                    dep_step.status = "warn";
                }
                if (runInterposeVerification(opts.config_path, bin_deps_summary, bp, report) > 0) {
                    dep_step.status = "fail";
                }
                dep_step.detail = std::move(dep_det);
                rail_steps.push_back(std::move(dep_step));
            }
#endif
        }

        if (!opts.run_artifact_pipeline_path.empty()) {
            const ArtifactPipelineConfig ap_cfg =
                ArtifactPipelineConfig::loadFromConfigFile(opts.config_path);
            const ArtifactPipelineResult ap_res = runArtifactPipeline(
                opts.run_artifact_pipeline_path, ap_cfg, opts.project_build_dir, opts.build_profile);
            for (const ArtifactPassResult &pr : ap_res.pass_results) {
                RailStep step;
                step.label = pr.name;
                step.score = pr.skipped ? 100u : (pr.passed ? 100u : 0u);
                step.status = pr.skipped ? "skip" : (pr.passed ? "ok" : "fail");
                step.detail = std::string(artifactStageName(pr.stage)) + " (" + pr.kind + "): " + pr.summary;
                if (pr.artifact_modified) {
                    step.detail += " [updated]";
                }
                rail_steps.push_back(std::move(step));
            }
            for (const PerfFinding &pf : ap_res.all_findings) {
                report.perf_findings.push_back(pf);
            }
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

        if (!opts.write_abi_path.empty()) {
            if (!writeAbiBaseline(opts.write_abi_path, aggregator.structLayouts())) {
                std::cerr << "[traceql] error: failed to write ABI baseline: " << opts.write_abi_path << "\n";
                return 1;
            }
        }
        if (!opts.check_abi_path.empty()) {
            std::vector<StructLayoutMetric> abi_base;
            if (!loadAbiBaseline(opts.check_abi_path, abi_base)) {
                std::cerr << "[traceql] error: failed to load ABI baseline: " << opts.check_abi_path << "\n";
                return 1;
            }
            const auto drift = checkAbiLayoutDrift(abi_base, aggregator.structLayouts(), opts.check_abi_path);
            for (const auto &pf : drift) {
                report.perf_findings.push_back(pf);
            }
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

            if (shader_step_idx != std::string::npos) {
                std::vector<PerfFinding> active_shader_findings;
                for (const auto &f : report.perf_findings) {
                    if (shader_file_set.count(f.file) > 0) {
                        active_shader_findings.push_back(f);
                    }
                }
                rail_steps[shader_step_idx] = makeFindingsRailStep("shaders", active_shader_findings,
                                                                   shader_step_units, registry.config().scoring,
                                                                   shader_clean_det);
            }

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
#if !defined(TRACEQL_HAS_CODEGEN_ANALYZER) || TRACEQL_HAS_CODEGEN_ANALYZER
        if (!opts.compact) {
            printBinaryDepsDetail(bin_deps_summary, reconciled_deps_summary);
        }
#endif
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
            // Always strip toTerminalReport's header & footer because cli_runner prints its own frame.
            const size_t nl = term.find('\n', 1);
            if (nl != std::string::npos) {
                term.erase(0, nl + 1);
            }
            const size_t done_pos = term.rfind("\xe2\x94\x94\xe2\x94\x80 ");
            if (done_pos != std::string::npos && (done_pos == 0 || term[done_pos - 1] == '\n')) {
                term.erase(done_pos);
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
                std::string json_out = PerfAnalyzer::toJsonReport(report);
#if !defined(TRACEQL_HAS_CODEGEN_ANALYZER) || TRACEQL_HAS_CODEGEN_ANALYZER
                appendDepsJsonField(json_out, bin_deps_summary, reconciled_deps_summary);
#endif
                report_content = json_out + "\n";
            }
            if (!writeTextFile(opts.emit_report, report_content, "program report")) {
                return 1;
            }
        }
        if (opts.apply_fixes) {
            const size_t fixed = PerfAnalyzer::applyFixIts(report);
            if (!opts.compact) {
                std::cout << "  fix          applied " << fixed << " edit(s)\n";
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
