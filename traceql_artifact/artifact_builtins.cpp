#include "traceql_artifact/artifact_builtins.h"

namespace traceql {

    namespace {

        PerfFinding makeArtifactFinding(PerfSeverity sev, std::string rule_id, std::string title,
                                        std::string target, std::string detail, std::string rec,
                                        uint32_t impact = 50u) {
            PerfFinding pf;
            pf.category = PerfCategory::L1L3Locality;
            pf.severity = sev;
            pf.rule_id = std::move(rule_id);
            pf.title = std::move(title);
            pf.function_or_type = std::move(target);
            pf.detail = std::move(detail);
            pf.recommendation = std::move(rec);
            pf.impact_score = impact;
            return pf;
        }

        BuiltinPassResult runDepsPass(const ArtifactContext &ctx, const nlohmann::json &options) {
            BuiltinPassResult res;
            const bool forbid_unused = options.value("forbidUnused", false);
            const bool freestanding = options.value("freestanding", false);

            if (!ctx.deps.unresolved_imports.empty()) {
                res.ok = false;
                res.findings.push_back(makeArtifactFinding(
                    PerfSeverity::High, "artifact/unresolved-imports", "Artifact has unresolved dynamic imports",
                    ctx.artifact_path,
                    std::to_string(ctx.deps.unresolved_imports.size()) + " unresolved import symbol(s).",
                    "Link the missing library or remove dead undefined references.", 80u));
            }
            if (forbid_unused && !ctx.deps.unused_libs.empty()) {
                res.ok = false;
                res.findings.push_back(makeArtifactFinding(
                    PerfSeverity::Medium, "artifact/unused-needed-lib", "Artifact links unused shared libraries",
                    ctx.artifact_path,
                    std::to_string(ctx.deps.unused_libs.size()) + " unused DT_NEEDED library(ies).",
                    "Pass -Wl,--as-needed to the linker.", 40u));
            }
            if (freestanding && ctx.deps.external_lib_count > 0) {
                res.ok = false;
                res.findings.push_back(makeArtifactFinding(
                    PerfSeverity::High, "artifact/freestanding-violation",
                    "External shared library linked in freestanding mode", ctx.artifact_path,
                    std::to_string(ctx.deps.external_lib_count) + " external library(ies) in DT_NEEDED.",
                    "Statically link or interpose external dependencies.", 85u));
            }
            res.summary = std::to_string(ctx.deps.needed_libs.size()) + " libs, " +
                          std::to_string(ctx.deps.unused_libs.size()) + " unused";
            return res;
        }

        BuiltinPassResult runSizeBudgetPass(const ArtifactContext &ctx, const nlohmann::json &options) {
            BuiltinPassResult res;
            const uint64_t max_total = options.value("maxTotalBytes", uint64_t{0});
            const uint64_t max_text = options.value("maxTextBytes", uint64_t{0});
            const uint64_t max_rodata = options.value("maxRodataBytes", uint64_t{0});
            const uint64_t text_sz = ctx.sectionSize(".text");
            const uint64_t rodata_sz = ctx.sectionSize(".rodata");

            if (max_total > 0 && ctx.size_bytes > max_total) {
                res.ok = false;
                res.findings.push_back(makeArtifactFinding(
                    PerfSeverity::High, "artifact/size-budget-exceeded", "Artifact total size exceeds budget",
                    ctx.artifact_path,
                    "Total size " + std::to_string(ctx.size_bytes) + "B exceeds maxTotalBytes=" +
                        std::to_string(max_total) + "B.",
                    "Enable -Os/-O2, LTO, --gc-sections, or strip debug symbols.", 70u));
            }
            if (max_text > 0 && text_sz > max_text) {
                res.ok = false;
                res.findings.push_back(makeArtifactFinding(
                    PerfSeverity::High, "artifact/text-budget-exceeded", "Artifact .text size exceeds budget",
                    ctx.artifact_path,
                    ".text size " + std::to_string(text_sz) + "B exceeds maxTextBytes=" + std::to_string(max_text) +
                        "B.",
                    "Outline cold paths, reduce template bloat, or enable LTO.", 70u));
            }
            if (max_rodata > 0 && rodata_sz > max_rodata) {
                res.ok = false;
                res.findings.push_back(makeArtifactFinding(
                    PerfSeverity::Medium, "artifact/rodata-budget-exceeded", "Artifact .rodata size exceeds budget",
                    ctx.artifact_path,
                    ".rodata size " + std::to_string(rodata_sz) + "B exceeds maxRodataBytes=" +
                        std::to_string(max_rodata) + "B.",
                    "Compress embedded tables or drop unused string literals.", 50u));
            }
            res.summary = "total=" + std::to_string(ctx.size_bytes) + "B, .text=" + std::to_string(text_sz) + "B";
            return res;
        }

        BuiltinPassResult runHardeningPass(const ArtifactContext &ctx, const nlohmann::json &options) {
            BuiltinPassResult res;
            if (!ctx.security.probed) {
                res.summary = "security probe unavailable for format=" + ctx.format;
                return res;
            }
            std::vector<std::string> reqs;
            if (options.contains("require") && options["require"].is_array()) {
                for (const auto &r : options["require"]) {
                    if (r.is_string()) {
                        reqs.push_back(r.get<std::string>());
                    }
                }
            }
            auto checkFlag = [&](const std::string &name, bool present, const char *rec) {
                if (!present) {
                    res.ok = false;
                    res.findings.push_back(makeArtifactFinding(
                        PerfSeverity::High, "artifact/hardening-missing-" + name,
                        "Binary hardening flag missing: " + name, ctx.artifact_path,
                        "Required security mitigation '" + name + "' is not enabled in the linked artifact.", rec, 75u));
                }
            };
            for (const std::string &r : reqs) {
                if (r == "pie") {
                    checkFlag("pie", ctx.security.pie, "Compile with -fPIE and link with -pie.");
                } else if (r == "nx") {
                    checkFlag("nx", ctx.security.nx, "Link with -Wl,-z,noexecstack.");
                } else if (r == "full_relro") {
                    checkFlag("full_relro", ctx.security.full_relro, "Link with -Wl,-z,relro,-z,now.");
                } else if (r == "partial_relro") {
                    checkFlag("partial_relro", ctx.security.partial_relro, "Link with -Wl,-z,relro.");
                } else if (r == "canary") {
                    checkFlag("canary", ctx.security.stack_canary, "Compile with -fstack-protector-strong.");
                } else if (r == "stripped") {
                    checkFlag("stripped", ctx.security.stripped, "Strip symbol table in release builds.");
                } else if (r == "no_rpath") {
                    checkFlag("no_rpath", !ctx.security.has_rpath, "Remove RPATH/RUNPATH from release artifacts.");
                }
            }
            res.summary = std::string("pie=") + (ctx.security.pie ? "1" : "0") + " nx=" +
                          (ctx.security.nx ? "1" : "0") + " relro=" +
                          (ctx.security.full_relro ? "full" : (ctx.security.partial_relro ? "partial" : "none")) +
                          " canary=" + (ctx.security.stack_canary ? "1" : "0");
            return res;
        }

    } // namespace

    BuiltinPassResult runBuiltinArtifactPass(const std::string &use_name, const ArtifactContext &ctx,
                                             const nlohmann::json &options) {
        if (use_name == "deps") {
            return runDepsPass(ctx, options);
        }
        if (use_name == "size-budget") {
            return runSizeBudgetPass(ctx, options);
        }
        if (use_name == "hardening") {
            return runHardeningPass(ctx, options);
        }
        BuiltinPassResult res;
        res.ok = false;
        res.summary = "unknown builtin artifact pass: " + use_name;
        return res;
    }

} // namespace traceql
