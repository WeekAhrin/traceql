#include "traceql_artifact/artifact_pipeline.h"
#include "traceql_artifact/artifact_builtins.h"
#include "traceql_artifact/artifact_pass_api.h"
#include "traceql_base/sha256.h"
#include "traceql_cli/cli_profile.h"

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <sstream>

#if defined(_WIN32)
#include <windows.h>
#else
#include <dlfcn.h>
#include <unistd.h>
#endif

namespace traceql {

    namespace {

        ArtifactStage parseStage(std::string_view s) noexcept {
            if (s == "inspect") {
                return ArtifactStage::Inspect;
            }
            if (s == "transform") {
                return ArtifactStage::Transform;
            }
            if (s == "test") {
                return ArtifactStage::Test;
            }
            return ArtifactStage::Verify;
        }

        std::string resolvePathRelativeTo(const std::string &raw, const std::string &base_dir) {
            if (raw.empty() || base_dir.empty()) {
                return raw;
            }
            const std::filesystem::path p(raw);
            if (p.is_absolute()) {
                return raw;
            }
            return (std::filesystem::path(base_dir) / p).string();
        }

        std::string substituteTokens(std::string text, const std::string &artifact_path,
                                     const std::string &context_path) {
            auto replaceAll = [&](std::string_view token, std::string_view val) {
                size_t pos = 0;
                while ((pos = text.find(token, pos)) != std::string::npos) {
                    text.replace(pos, token.size(), val);
                    pos += val.size();
                }
            };
            replaceAll("{artifact}", artifact_path);
            replaceAll("{context}", context_path);
            return text;
        }

        bool profileMatches(const ArtifactPassSpec &spec, const std::string &active_profile) {
            if (spec.profiles.empty() || active_profile.empty()) {
                return true;
            }
            return std::find(spec.profiles.begin(), spec.profiles.end(), active_profile) != spec.profiles.end();
        }

        void parseFindingsFromJsonText(const std::string &text, std::vector<PerfFinding> &out,
                                       const std::string &fallback_target) {
            const size_t start = text.find('{');
            if (start == std::string::npos) {
                return;
            }
            const nlohmann::json j = nlohmann::json::parse(text.substr(start), nullptr, false);
            if (j.is_discarded() || !j.is_object() || !j.contains("findings") || !j["findings"].is_array()) {
                return;
            }
            for (const auto &item : j["findings"]) {
                if (!item.is_object()) {
                    continue;
                }
                PerfFinding pf;
                pf.category = parsePerfCategory(item.value("category", "L1L3Locality"));
                pf.severity = parsePerfSeverity(item.value("severity", "medium"));
                pf.rule_id = item.value("rule_id", std::string{"artifact/custom"});
                pf.title = item.value("title", pf.rule_id);
                pf.function_or_type = item.value("target", fallback_target);
                pf.detail = item.value("detail", std::string{});
                pf.recommendation = item.value("recommendation", std::string{});
                pf.impact_score = item.value("impact_score", 50u);
                out.push_back(std::move(pf));
            }
        }

        ArtifactPassResult runPluginPass(const ArtifactPassSpec &spec, const ArtifactContext &ctx,
                                         const std::string &context_json_str) {
            ArtifactPassResult res;
            res.name = spec.name;
            res.kind = spec.kind;
            res.stage = spec.stage;

            TraceqlArtifactPassFn fn = nullptr;
#if defined(_WIN32)
            HMODULE handle = LoadLibraryA(spec.plugin_path.c_str());
            if (handle == nullptr) {
                res.passed = false;
                res.exit_code = 1;
                res.summary = "failed to load plugin: " + spec.plugin_path;
                return res;
            }
            fn = reinterpret_cast<TraceqlArtifactPassFn>(GetProcAddress(handle, "traceql_artifact_pass_run"));
#else
            void *handle = dlopen(spec.plugin_path.c_str(), RTLD_LAZY);
            if (handle == nullptr) {
                const char *err = dlerror();
                res.passed = false;
                res.exit_code = 1;
                res.summary = std::string("dlopen failed: ") + (err ? err : spec.plugin_path);
                return res;
            }
            fn = reinterpret_cast<TraceqlArtifactPassFn>(dlsym(handle, "traceql_artifact_pass_run"));
#endif
            if (fn == nullptr) {
                res.passed = false;
                res.exit_code = 1;
                res.summary = "missing symbol 'traceql_artifact_pass_run' in " + spec.plugin_path;
#if defined(_WIN32)
                FreeLibrary(handle);
#else
                dlclose(handle);
#endif
                return res;
            }

            std::string opts_str = spec.options.dump();
            std::string findings_buf(65536, '\0');
            std::string err_buf(4096, '\0');

            TraceqlArtifactPassRequest req{};
            req.api_version = TRACEQL_ARTIFACT_PASS_API_VERSION;
            req.pass_name = spec.name.c_str();
            req.artifact_path = ctx.artifact_path.c_str();
            req.context_json = context_json_str.c_str();
            req.options_json = opts_str.c_str();
            req.findings_buf = findings_buf.data();
            req.findings_buf_size = findings_buf.size();
            req.error_buf = err_buf.data();
            req.error_buf_size = err_buf.size();

            const int rc = fn(&req);
            res.exit_code = rc;
            res.passed = (rc == 0);
            findings_buf.resize(std::strlen(findings_buf.c_str()));
            err_buf.resize(std::strlen(err_buf.c_str()));
            if (!findings_buf.empty()) {
                parseFindingsFromJsonText(findings_buf, res.findings, ctx.artifact_path);
            }
            res.summary = !err_buf.empty() ? err_buf : (res.passed ? "ok" : "plugin returned non-zero");

#if defined(_WIN32)
            FreeLibrary(handle);
#else
            dlclose(handle);
#endif
            return res;
        }

        std::string writeTempContextJson(const ArtifactContext &ctx, int seq) {
            std::error_code ec;
            std::filesystem::path tmp = std::filesystem::temp_directory_path(ec);
            if (ec || tmp.empty()) {
                tmp = "/tmp";
            }
#if defined(_WIN32)
            const long pid = 0;
#else
            const long pid = static_cast<long>(getpid());
#endif
            const std::filesystem::path out =
                tmp / ("traceql_artifact_ctx_" + std::to_string(pid) + "_" + std::to_string(seq) + ".json");
            std::ofstream ofs(out, std::ios::binary | std::ios::trunc);
            ofs << ctx.toJson().dump(2) << '\n';
            return out.string();
        }

        std::filesystem::path artifactCachePath(const std::string &project_build_dir, const ArtifactContext &ctx,
                                                const ArtifactPassSpec &spec) {
            std::filesystem::path root =
                project_build_dir.empty() ? std::filesystem::path(".traceql") : std::filesystem::path(project_build_dir) / ".traceql";
            root /= "artifact_cache";
            std::string material = ctx.sha256 + "|" + spec.name + "|" + spec.kind + "|" + spec.use + "|" +
                                   spec.options.dump() + "|" + spec.script + "|" + spec.plugin_path;
            if (!spec.script.empty()) {
                material += "|" + sha256File(spec.script);
            }
            if (!spec.plugin_path.empty()) {
                material += "|" + sha256File(spec.plugin_path);
            }
            return root / (sha256Hex(material) + ".json");
        }

        bool loadCachedPassResult(const std::filesystem::path &cache_file, ArtifactPassResult &out) {
            std::ifstream ifs(cache_file, std::ios::binary);
            if (!ifs.is_open()) {
                return false;
            }
            std::ostringstream ss;
            ss << ifs.rdbuf();
            const nlohmann::json j = nlohmann::json::parse(ss.str(), nullptr, false);
            if (j.is_discarded() || !j.is_object()) {
                return false;
            }
            out.passed = j.value("passed", true);
            out.exit_code = j.value("exit_code", 0);
            out.summary = j.value("summary", std::string{"ok"}) + " [cached]";
            if (j.contains("findings") && j["findings"].is_array()) {
                for (const auto &item : j["findings"]) {
                    if (item.is_object()) {
                        out.findings.push_back(PerfFinding::fromJson(item));
                    }
                }
            }
            return true;
        }

        void saveCachedPassResult(const std::filesystem::path &cache_file, const ArtifactPassResult &res) {
            std::error_code ec;
            std::filesystem::create_directories(cache_file.parent_path(), ec);
            nlohmann::json findings_arr = nlohmann::json::array();
            for (const PerfFinding &pf : res.findings) {
                findings_arr.push_back(pf.toJson());
            }
            const nlohmann::json j = {
                {"passed", res.passed},
                {"exit_code", res.exit_code},
                {"summary", res.summary},
                {"findings", std::move(findings_arr)},
            };
            std::ofstream ofs(cache_file, std::ios::binary | std::ios::trunc);
            if (ofs.is_open()) {
                ofs << j.dump() << '\n';
            }
        }

    } // namespace

    std::string_view artifactStageName(ArtifactStage stage) noexcept {
        switch (stage) {
        case ArtifactStage::Inspect:
            return "inspect";
        case ArtifactStage::Transform:
            return "transform";
        case ArtifactStage::Verify:
            return "verify";
        case ArtifactStage::Test:
            return "test";
        }
        return "verify";
    }

    ArtifactPipelineConfig ArtifactPipelineConfig::parseFromJson(const nlohmann::json &artifact_obj,
                                                                   const std::string &base_dir) {
        ArtifactPipelineConfig cfg;
        if (!artifact_obj.is_object()) {
            return cfg;
        }
        cfg.enabled = artifact_obj.value("enabled", true);
        cfg.context_cache = artifact_obj.value("contextCache", true);
        if (!artifact_obj.contains("passes") || !artifact_obj["passes"].is_array()) {
            return cfg;
        }
        for (const auto &item : artifact_obj["passes"]) {
            if (!item.is_object()) {
                continue;
            }
            ArtifactPassSpec spec;
            spec.use = item.value("use", std::string{});
            spec.kind = item.value("kind", spec.use.empty() ? std::string{"command"} : std::string{"builtin"});
            spec.name = item.value("name", !spec.use.empty() ? spec.use : spec.kind);
            spec.script = resolvePathRelativeTo(item.value("script", std::string{}), base_dir);
            spec.plugin_path = resolvePathRelativeTo(item.value("path", std::string{}), base_dir);
            spec.stage = parseStage(item.value("stage", std::string{"verify"}));
            spec.fail_on = item.value("failOn", std::string{"error"});
            spec.timeout_sec = item.value("timeoutSec", 60u);
            if (item.contains("cmd") && item["cmd"].is_array()) {
                for (const auto &a : item["cmd"]) {
                    if (a.is_string()) {
                        spec.cmd.push_back(a.get<std::string>());
                    }
                }
            }
            if (item.contains("profiles") && item["profiles"].is_array()) {
                for (const auto &p : item["profiles"]) {
                    if (p.is_string()) {
                        spec.profiles.push_back(p.get<std::string>());
                    }
                }
            }
            if (item.contains("options") && item["options"].is_object()) {
                spec.options = item["options"];
            } else {
                // Allow top-level pass options such as `require` / `maxTextBytes` / `forbidUnused`.
                spec.options = item;
            }
            cfg.passes.push_back(std::move(spec));
        }
        return cfg;
    }

    ArtifactPipelineConfig ArtifactPipelineConfig::loadFromConfigFile(const std::string &config_path) {
        if (config_path.empty()) {
            return {};
        }
        std::ifstream ifs(config_path, std::ios::binary);
        if (!ifs.is_open()) {
            return {};
        }
        std::ostringstream ss;
        ss << ifs.rdbuf();
        const nlohmann::json doc = nlohmann::json::parse(ss.str(), nullptr, false);
        if (doc.is_discarded() || !doc.is_object() || !doc.contains("artifact")) {
            return {};
        }
        const std::string base_dir = std::filesystem::path(config_path).parent_path().string();
        return parseFromJson(doc["artifact"], base_dir);
    }

    ArtifactPipelineResult runArtifactPipeline(const std::string &artifact_path, const ArtifactPipelineConfig &cfg,
                                               const std::string &project_build_dir,
                                               const std::string &active_profile) {
        ArtifactPipelineResult out;
        out.final_context = buildArtifactContext(artifact_path, project_build_dir);
        if (cfg.passes.empty()) {
            return out;
        }

        // Preserve relative order within each stage: inspect -> transform -> verify -> test.
        std::vector<const ArtifactPassSpec *> ordered;
        ordered.reserve(cfg.passes.size());
        for (const ArtifactPassSpec &p : cfg.passes) {
            ordered.push_back(&p);
        }
        std::stable_sort(ordered.begin(), ordered.end(), [](const ArtifactPassSpec *a, const ArtifactPassSpec *b) {
            return static_cast<uint8_t>(a->stage) < static_cast<uint8_t>(b->stage);
        });

        int ctx_seq = 0;
        std::string ctx_file = writeTempContextJson(out.final_context, ctx_seq);
        std::string ctx_json_str = out.final_context.toJson().dump();

        for (const ArtifactPassSpec *spec : ordered) {
            if (!profileMatches(*spec, active_profile)) {
                ArtifactPassResult sr;
                sr.name = spec->name;
                sr.kind = spec->kind;
                sr.stage = spec->stage;
                sr.skipped = true;
                sr.summary = "skipped for profile=" + active_profile;
                out.pass_results.push_back(std::move(sr));
                continue;
            }

            const std::string prev_sha = out.final_context.sha256;
            ArtifactPassResult pres;
            pres.name = spec->name;
            pres.kind = spec->kind;
            pres.stage = spec->stage;

            const bool cacheable = cfg.context_cache && !out.final_context.sha256.empty() &&
                                   (spec->stage == ArtifactStage::Inspect || spec->stage == ArtifactStage::Verify);
            const std::filesystem::path cache_file =
                cacheable ? artifactCachePath(project_build_dir, out.final_context, *spec) : std::filesystem::path{};
            bool cache_hit = false;
            if (cacheable && loadCachedPassResult(cache_file, pres)) {
                cache_hit = true;
            } else if (spec->kind == "builtin") {
                BuiltinPassResult bres = runBuiltinArtifactPass(spec->use, out.final_context, spec->options);
                pres.passed = bres.ok;
                pres.exit_code = bres.ok ? 0 : 1;
                pres.summary = std::move(bres.summary);
                pres.findings = std::move(bres.findings);
            } else if (spec->kind == "plugin") {
                pres = runPluginPass(*spec, out.final_context, ctx_json_str);
            } else if (spec->kind == "python" || spec->kind == "command") {
                std::vector<std::string> argv;
                if (spec->kind == "python") {
#if defined(_WIN32)
                    argv.push_back("python");
#else
                    argv.push_back("python3");
#endif
                    argv.push_back(spec->script);
                    argv.push_back(artifact_path);
                    argv.push_back(ctx_file);
                } else {
                    for (const std::string &tok : spec->cmd) {
                        argv.push_back(substituteTokens(tok, artifact_path, ctx_file));
                    }
                }
                if (argv.empty()) {
                    pres.passed = false;
                    pres.exit_code = 1;
                    pres.summary = "empty command";
                } else {
                    std::string proc_out;
                    bool timed_out = false;
                    const std::vector<std::pair<std::string, std::string>> env = {
                        {"TRACEQL_ARTIFACT_CONTEXT", ctx_file},
                        {"TRACEQL_ARTIFACT_PATH", artifact_path},
                    };
                    const int rc = runSubprocess(argv, "", proc_out, env, spec->timeout_sec, &timed_out);
                    pres.exit_code = rc;
                    pres.passed = (!timed_out && rc == 0);
                    parseFindingsFromJsonText(proc_out, pres.findings, artifact_path);
                    if (timed_out) {
                        pres.summary = "timed out after " + std::to_string(spec->timeout_sec) + "s";
                    } else if (!pres.findings.empty()) {
                        pres.summary = std::to_string(pres.findings.size()) + " finding(s)";
                    } else if (!pres.passed) {
                        pres.summary = "exit=" + std::to_string(rc);
                    } else {
                        pres.summary = "ok";
                    }
                }
            } else {
                pres.passed = false;
                pres.exit_code = 1;
                pres.summary = "unknown pass kind: " + spec->kind;
            }

            if (cacheable && !cache_hit) {
                saveCachedPassResult(cache_file, pres);
            }

            if (spec->stage == ArtifactStage::Transform) {
                const std::string new_sha = computeFileSha256(artifact_path);
                if (!new_sha.empty() && new_sha != prev_sha) {
                    pres.artifact_modified = true;
                    out.final_context = buildArtifactContext(artifact_path, project_build_dir);
                    std::error_code rm_ec;
                    std::filesystem::remove(ctx_file, rm_ec);
                    ctx_file = writeTempContextJson(out.final_context, ++ctx_seq);
                    ctx_json_str = out.final_context.toJson().dump();
                }
            }

            if (!pres.passed && spec->fail_on != "off") {
                out.ok = false;
            }
            for (const PerfFinding &pf : pres.findings) {
                out.all_findings.push_back(pf);
            }
            out.pass_results.push_back(std::move(pres));
        }

        std::error_code rm_ec;
        std::filesystem::remove(ctx_file, rm_ec);
        return out;
    }

} // namespace traceql
