#include "traceql_analysis/crypto_constants.h"
#include "traceql_analysis/crypto_dataset.h"
#include "traceql_analysis/crypto_heuristics.h"
#include "traceql_analysis/entropy_analyzer.h"
#include "traceql_artifact/artifact_builtins.h"
#include "traceql_artifact/sdk/BinaryImage.h"

#include <cmath>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <sstream>
#include <unordered_map>
#include <unordered_set>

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

        BuiltinPassResult runSbomPass(const ArtifactContext &ctx, const nlohmann::json &options) {
            BuiltinPassResult res;
            const std::string out_path = options.value("output", ctx.artifact_path + ".cdx.json");
            const std::string app_name = std::filesystem::path(ctx.artifact_path).filename().string();

            nlohmann::json components = nlohmann::json::array();
            for (const ResolvedLibDeps &lib : ctx.deps.libs_by_name) {
                nlohmann::json comp = {
                    {"type", "library"},
                    {"name", lib.soname},
                    {"scope", "required"},
                    {"properties",
                     nlohmann::json::array({
                         {{"name", "traceql:origin"},
                          {"value", lib.origin == DepOrigin::ProjectShared ? "project" : "external"}},
                         {{"name", "traceql:imported_symbols"}, {"value", std::to_string(lib.symbols.size())}},
                     })},
                };
                if (!lib.resolved_path.empty()) {
                    comp["properties"].push_back({{"name", "traceql:resolved_path"}, {"value", lib.resolved_path}});
                    std::error_code ec;
                    if (std::filesystem::is_regular_file(lib.resolved_path, ec)) {
                        const std::string lib_sha = computeFileSha256(lib.resolved_path);
                        if (!lib_sha.empty()) {
                            comp["hashes"] = nlohmann::json::array({{{"alg", "SHA-256"}, {"content", lib_sha}}});
                        }
                    }
                }
                components.push_back(std::move(comp));
            }

            nlohmann::json bom = {
                {"bomFormat", "CycloneDX"},
                {"specVersion", "1.5"},
                {"version", 1},
                {"metadata",
                 {
                     {"tools", nlohmann::json::array({{{"vendor", "TraceQL"}, {"name", "traceql"}}})},
                     {"component",
                      {
                          {"type", "application"},
                          {"name", app_name},
                          {"hashes", nlohmann::json::array({{{"alg", "SHA-256"}, {"content", ctx.sha256}}})},
                          {"properties",
                           nlohmann::json::array({
                               {{"name", "traceql:format"}, {"value", ctx.format}},
                               {{"name", "traceql:arch"}, {"value", ctx.arch}},
                               {{"name", "traceql:size_bytes"}, {"value", std::to_string(ctx.size_bytes)}},
                           })},
                      }},
                 }},
                {"components", std::move(components)},
            };

            const std::filesystem::path out_fs(out_path);
            if (out_fs.has_parent_path()) {
                std::error_code ec;
                std::filesystem::create_directories(out_fs.parent_path(), ec);
            }
            std::ofstream ofs(out_path, std::ios::binary | std::ios::trunc);
            if (!ofs.is_open()) {
                res.ok = false;
                res.summary = "failed to write SBOM: " + out_path;
                return res;
            }
            ofs << bom.dump(2) << '\n';
            res.summary = "CycloneDX 1.5 (" + std::to_string(ctx.deps.libs_by_name.size()) + " components) -> " +
                          out_fs.filename().string();
            return res;
        }

        BuiltinPassResult runSizeDiffPass(const ArtifactContext &ctx, const nlohmann::json &options) {
            BuiltinPassResult res;
            const std::string baseline_path = options.value("baseline", std::string{});
            const bool write_baseline = options.value("writeBaseline", false);
            if (baseline_path.empty()) {
                res.ok = false;
                res.summary = "size-diff requires 'baseline' path";
                return res;
            }

            nlohmann::json current_sections = nlohmann::json::object();
            for (const ArtifactSectionInfo &sec : ctx.sections) {
                current_sections[sec.name] = sec.size_bytes;
            }
            const nlohmann::json snapshot = {
                {"size_bytes", ctx.size_bytes},
                {"sections", current_sections},
            };

            std::error_code ec;
            if (write_baseline || !std::filesystem::is_regular_file(baseline_path, ec)) {
                const std::filesystem::path bp(baseline_path);
                if (bp.has_parent_path()) {
                    std::filesystem::create_directories(bp.parent_path(), ec);
                }
                std::ofstream ofs(baseline_path, std::ios::binary | std::ios::trunc);
                if (!ofs.is_open()) {
                    res.ok = false;
                    res.summary = "failed to write size baseline: " + baseline_path;
                    return res;
                }
                ofs << snapshot.dump(2) << '\n';
                res.summary = "baseline written (" + std::to_string(ctx.size_bytes) + "B)";
                return res;
            }

            std::ifstream ifs(baseline_path, std::ios::binary);
            std::ostringstream ss;
            ss << ifs.rdbuf();
            const nlohmann::json base = nlohmann::json::parse(ss.str(), nullptr, false);
            if (base.is_discarded() || !base.is_object()) {
                res.ok = false;
                res.summary = "invalid size baseline JSON: " + baseline_path;
                return res;
            }

            const int64_t base_total = static_cast<int64_t>(base.value("size_bytes", uint64_t{0}));
            const int64_t cur_total = static_cast<int64_t>(ctx.size_bytes);
            const int64_t total_delta = cur_total - base_total;
            const double total_pct =
                base_total > 0 ? (static_cast<double>(total_delta) * 100.0 / static_cast<double>(base_total)) : 0.0;

            const uint64_t max_delta_bytes = options.value("maxDeltaBytes", uint64_t{0});
            const double max_delta_pct = options.value("maxDeltaPct", 0.0);
            const uint64_t max_text_delta_bytes = options.value("maxTextDeltaBytes", uint64_t{0});
            const double max_text_delta_pct = options.value("maxTextDeltaPct", 0.0);

            auto checkGrowth = [&](const std::string &label, int64_t delta, double pct, uint64_t limit_b,
                                   double limit_pct) {
                if (delta <= 0) {
                    return;
                }
                const bool over_bytes = (limit_b > 0 && static_cast<uint64_t>(delta) > limit_b);
                const bool over_pct = (limit_pct > 0.0 && pct > limit_pct);
                if (over_bytes || over_pct) {
                    res.ok = false;
                    res.findings.push_back(makeArtifactFinding(
                        PerfSeverity::High, "artifact/size-regression",
                        "Binary size regression in " + label, ctx.artifact_path,
                        label + " grew by +" + std::to_string(delta) + "B (+" +
                            std::to_string(static_cast<int>(std::lround(pct * 10.0)) / 10.0) + "%) vs baseline.",
                        "Inspect template instantiations, new dependencies, or compile flags.", 75u));
                }
            };

            checkGrowth("total", total_delta, total_pct, max_delta_bytes, max_delta_pct);

            int64_t text_delta = 0;
            if (base.contains("sections") && base["sections"].is_object()) {
                const uint64_t base_text = base["sections"].value(".text", uint64_t{0});
                const uint64_t cur_text = ctx.sectionSize(".text");
                text_delta = static_cast<int64_t>(cur_text) - static_cast<int64_t>(base_text);
                const double text_pct =
                    base_text > 0 ? (static_cast<double>(text_delta) * 100.0 / static_cast<double>(base_text)) : 0.0;
                checkGrowth(".text", text_delta, text_pct, max_text_delta_bytes, max_text_delta_pct);
            }

            auto fmtDelta = [](int64_t d) {
                return (d >= 0 ? "+" : "") + std::to_string(d) + "B";
            };
            res.summary = "total " + fmtDelta(total_delta) + ", .text " + fmtDelta(text_delta);
            return res;
        }

        BuiltinPassResult runAlignmentPass(const ArtifactContext &ctx, const nlohmann::json &options) {
            BuiltinPassResult res;
            uint64_t required_align = options.value("minAlign", uint64_t{0});
            const std::string profile = options.value("profile", std::string{});
            if (required_align == 0) {
                if (profile == "android-16k" || profile == "ios-16k" || profile == "apple-silicon-16k") {
                    required_align = 16384u;
                } else if (profile == "arm64-64k" || profile == "page-64k") {
                    required_align = 65536u;
                } else {
                    required_align = 4096u;
                }
            }

            if (ctx.alignment.probed) {
                if (ctx.alignment.min_load_align < required_align) {
                    res.ok = false;
                    res.findings.push_back(makeArtifactFinding(
                        PerfSeverity::High, "artifact/load-align-too-small",
                        "Binary segment alignment is below required page size", ctx.artifact_path,
                        ctx.alignment.source + " alignment " + std::to_string(ctx.alignment.min_load_align) +
                            "B < required " + std::to_string(required_align) + "B.",
                        ctx.format == "elf"
                            ? "Link with -Wl,-z,max-page-size=" + std::to_string(required_align) +
                                  " (Android 15+ requires 16384)."
                            : (ctx.format == "pe"
                                   ? "Adjust PE /ALIGN linker flag to match required SectionAlignment."
                                   : "Adjust segment alignment linker flags for target page size."),
                        80u));
                }
                if (ctx.format == "pe" && ctx.alignment.file_align > 0 &&
                    (ctx.alignment.file_align & (ctx.alignment.file_align - 1)) != 0) {
                    res.ok = false;
                    res.findings.push_back(makeArtifactFinding(
                        PerfSeverity::High, "artifact/pe-invalid-file-align",
                        "PE FileAlignment is not a power of two", ctx.artifact_path,
                        "FileAlignment=" + std::to_string(ctx.alignment.file_align) + "B.",
                        "Use a power-of-two FileAlignment (typically 512 or 4096).", 75u));
                }
            }

            const bool check_stl = options.value("checkMixedStl", true);
            if (check_stl) {
                bool has_libcxx = false;
                bool has_libstdcxx = false;
                for (const std::string &lib : ctx.deps.needed_libs) {
                    if (lib.find("libc++_shared") != std::string::npos || lib.find("libc++.so") != std::string::npos) {
                        has_libcxx = true;
                    }
                    if (lib.find("libstdc++") != std::string::npos) {
                        has_libstdcxx = true;
                    }
                }
                if (has_libcxx && has_libstdcxx) {
                    res.ok = false;
                    res.findings.push_back(makeArtifactFinding(
                        PerfSeverity::Critical, "artifact/mixed-stl",
                        "Mixed C++ standard libraries in DT_NEEDED", ctx.artifact_path,
                        "Artifact links both libc++ and libstdc++, risking ODR/ABI crashes and bloat.",
                        "Standardize on a single STL across all targets and dependencies (e.g. ANDROID_STL=c++_shared).",
                        95u));
                }
            }

            res.summary = ctx.alignment.probed
                              ? ("align=" + std::to_string(ctx.alignment.min_load_align) + "B (req " +
                                 std::to_string(required_align) + "B)")
                              : "alignment probe unavailable";
            return res;
        }

        BuiltinPassResult runEntropyPass(const ArtifactContext &ctx, const nlohmann::json &options) {
            BuiltinPassResult res;
            std::ifstream ifs(ctx.artifact_path, std::ios::binary);
            if (!ifs.is_open()) {
                res.ok = false;
                res.summary = "failed to open artifact for entropy scan";
                return res;
            }
            std::vector<uint8_t> bytes((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
            if (bytes.empty()) {
                res.summary = "empty artifact";
                return res;
            }

            const double file_ent = EntropyAnalyzer::computeByteEntropy(bytes.data(), bytes.size());
            const double warn_thresh = options.value("warnThreshold", EntropyAnalyzer::kDefaultBinaryEntropyThreshold);
            const double max_ent = options.value("maxEntropy", 0.0);
            const double min_ent = options.value("minEntropy", 0.0);

            size_t high_segments = 0;
            double max_seg_ent = 0.0;
            if (const auto img = traceql::artifact::BinaryImage::open(ctx.artifact_path)) {
                for (const auto &seg : img->segments()) {
                    if (seg.file_size < 64 || seg.file_offset + seg.file_size > bytes.size()) {
                        continue;
                    }
                    const double e = EntropyAnalyzer::computeByteEntropy(bytes.data() + seg.file_offset,
                                                                         static_cast<size_t>(seg.file_size));
                    if (e > max_seg_ent) {
                        max_seg_ent = e;
                    }
                    if (e >= warn_thresh) {
                        ++high_segments;
                    }
                }
            }

            auto fmt2 = [](double v) {
                std::ostringstream oss;
                oss << std::fixed << std::setprecision(2) << v;
                return oss.str();
            };

            const char *verdict = (file_ent >= 7.2 || max_seg_ent >= 7.4)
                                      ? "packed/encrypted"
                                      : (file_ent >= 5.8 || max_seg_ent >= 6.4) ? "obfuscated/dense" : "normal";

            if (max_ent > 0.0 && (file_ent > max_ent || max_seg_ent > max_ent)) {
                res.ok = false;
                res.findings.push_back(makeArtifactFinding(
                    PerfSeverity::High, "artifact/entropy-too-high", "Artifact entropy exceeds maxEntropy budget",
                    ctx.artifact_path,
                    "file=" + fmt2(file_ent) + " max_seg=" + fmt2(max_seg_ent) + " > limit=" + fmt2(max_ent) +
                        " (" + verdict + ").",
                    "Review encrypted/packed blobs or raise maxEntropy for intentionally obfuscated builds.", 65u));
            } else if (min_ent > 0.0 && file_ent < min_ent) {
                res.ok = false;
                res.findings.push_back(makeArtifactFinding(
                    PerfSeverity::Medium, "artifact/entropy-too-low", "Artifact entropy below minEntropy target",
                    ctx.artifact_path,
                    "file=" + fmt2(file_ent) + " < minEntropy=" + fmt2(min_ent) + " (" + verdict + ").",
                    "Verify release obfuscation/packing passes ran before linking.", 45u));
            } else if (high_segments > 0) {
                res.findings.push_back(makeArtifactFinding(
                    PerfSeverity::Info, "artifact/high-entropy-segment",
                    "High-entropy segment(s) detected in artifact", ctx.artifact_path,
                    std::to_string(high_segments) + " segment(s) >= " + fmt2(warn_thresh) +
                        " bits/byte (max=" + fmt2(max_seg_ent) + ", " + verdict + ").",
                    "Expected for encrypted strings/VM bytecode; otherwise inspect for accidental packed data.", 10u));
            }

            res.summary = "file=" + fmt2(file_ent) + " max_seg=" + fmt2(max_seg_ent) + " stripped=" +
                          (ctx.security.stripped ? "1" : "0") + " (" + verdict + ")";
            return res;
        }

        BuiltinPassResult runCryptoFinderPass(const ArtifactContext &ctx, const nlohmann::json &options) {
            BuiltinPassResult res;
            std::ifstream ifs(ctx.artifact_path, std::ios::binary | std::ios::ate);
            if (!ifs.is_open()) {
                res.ok = false;
                res.summary = "failed to open artifact for crypto-finder scan";
                return res;
            }
            const std::streamsize fsz = ifs.tellg();
            std::vector<uint8_t> bytes(fsz > 0 ? static_cast<size_t>(fsz) : 0u);
            if (fsz > 0) {
                ifs.seekg(0, std::ios::beg);
                ifs.read(reinterpret_cast<char *>(bytes.data()), fsz);
            }
            const bool check_all_orders = options.value("checkAllOrders", true);
            const bool check_xor_masked = options.value("checkXorMasked", true);
            const bool check_heuristics = options.value("checkHeuristics", true);
            const bool fail_on_hit = options.value("failOnHit", false);

            const std::vector<CryptoHit> hits =
                scanCryptoConstants(bytes, 8u, check_all_orders, check_xor_masked);
            const std::vector<DatasetHit> ds_hits =
                options.value("useDataset", true) ? CryptoDataset::instance().scan(bytes, 2u)
                                                  : std::vector<DatasetHit>{};
            std::vector<CryptoHeuristicHit> heu_hits =
                check_heuristics ? scanSBoxHeuristics(bytes, 8u) : std::vector<CryptoHeuristicHit>{};
            if (check_heuristics) {
                for (const CryptoHeuristicHit &wh : scanWideStridedSBox(bytes, 4u)) {
                    heu_hits.push_back(wh);
                }
            }

            // Deduplicate dataset hits against core signature offsets.
            std::unordered_set<size_t> core_offsets;
            for (const CryptoHit &h : hits) {
                core_offsets.insert(h.file_offset);
                std::ostringstream hex_off;
                hex_off << "0x" << std::hex << h.file_offset;
                std::string tag = std::string(endianOrderLabel(h.order));
                if (h.xor_masked) {
                    tag += ", xor-diff";
                }
                res.findings.push_back(makeArtifactFinding(
                    fail_on_hit ? PerfSeverity::Medium : PerfSeverity::Info,
                    "artifact/crypto-constant",
                    std::string("Known ") + std::string(h.category) + " constant: " + std::string(h.name) +
                        " [" + tag + "]",
                    ctx.artifact_path,
                    "Matched '" + std::string(h.name) + "' (" + std::string(h.category) + ", " + tag +
                        ") at offset " + hex_off.str() + ".",
                    "If unintentional in protected code, replace with a keyed/derived constant.",
                    fail_on_hit ? 45u : 10u));
            }
            size_t added_ds = 0;
            for (const DatasetHit &h : ds_hits) {
                if (core_offsets.count(h.file_offset)) {
                    continue;
                }
                core_offsets.insert(h.file_offset);
                ++added_ds;
                std::ostringstream hex_off;
                hex_off << "0x" << std::hex << h.file_offset;
                res.findings.push_back(makeArtifactFinding(
                    fail_on_hit ? PerfSeverity::Medium : PerfSeverity::Info,
                    "artifact/crypto-dataset",
                    std::string("Dataset match (") + std::string(h.category) + "): " + std::string(h.name),
                    ctx.artifact_path,
                    "Matched dataset signature '" + std::string(h.name) + "' (" + std::string(h.category) +
                        ") at offset " + hex_off.str() + ".",
                    "Review matched signature from datasets/crypto/signatures.tqsig.",
                    fail_on_hit ? 40u : 10u));
            }
            for (const CryptoHeuristicHit &h : heu_hits) {
                std::ostringstream hex_off;
                hex_off << "0x" << std::hex << h.offset;
                res.findings.push_back(makeArtifactFinding(
                    fail_on_hit ? PerfSeverity::Medium : PerfSeverity::Info,
                    "artifact/crypto-heuristic",
                    std::string("Crypto heuristic: ") + std::string(h.name),
                    ctx.artifact_path,
                    std::string(h.detail) + " at offset " + hex_off.str() + ".",
                    "Inspect for custom/masked/reversed S-Box or lookup table.",
                    fail_on_hit ? 40u : 10u));
            }
            const size_t total = hits.size() + added_ds + heu_hits.size();
            if (fail_on_hit && total > 0) {
                res.ok = false;
            }
            res.summary = std::to_string(hits.size()) + " core, " +
                          std::to_string(added_ds) + " dataset (" +
                          std::to_string(CryptoDataset::instance().size()) + " loaded), " +
                          std::to_string(heu_hits.size()) + " heuristic(s)";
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
        if (use_name == "sbom") {
            return runSbomPass(ctx, options);
        }
        if (use_name == "size-diff") {
            return runSizeDiffPass(ctx, options);
        }
        if (use_name == "alignment") {
            return runAlignmentPass(ctx, options);
        }
        if (use_name == "entropy") {
            return runEntropyPass(ctx, options);
        }
        if (use_name == "crypto-finder") {
            return runCryptoFinderPass(ctx, options);
        }
        BuiltinPassResult res;
        res.ok = false;
        res.summary = "unknown builtin artifact pass: " + use_name;
        return res;
    }

} // namespace traceql
