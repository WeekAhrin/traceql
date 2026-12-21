#include "traceql_interpose/interpose_verifier.h"

#include <algorithm>
#include <string>
#include <unordered_set>

namespace traceql {

    namespace {

        [[nodiscard]] PerfSeverity parseSeverity(std::string_view sev) noexcept {
            if (sev == "critical" || sev == "error") {
                return PerfSeverity::Critical;
            }
            if (sev == "high") {
                return PerfSeverity::High;
            }
            if (sev == "low") {
                return PerfSeverity::Low;
            }
            if (sev == "info") {
                return PerfSeverity::Info;
            }
            return PerfSeverity::Medium;
        }

        [[nodiscard]] std::string_view stripVersionSuffix(std::string_view sym) noexcept {
            const size_t at = sym.find('@');
            return (at == std::string_view::npos) ? sym : sym.substr(0, at);
        }

    } // namespace

    std::vector<PerfFinding> verifyBinaryInterposition(const InterposeVerifyConfig &verify,
                                                       const BinaryDependencyInfo &bin_deps,
                                                       std::string_view binary_name,
                                                       const std::vector<std::string> &present_symbols) {
        std::vector<PerfFinding> findings;
        if (verify.severity == "off" || !bin_deps.tool_available) {
            return findings;
        }
        const PerfSeverity sev = parseSeverity(verify.severity);

        // 1. Forbidden DT_NEEDED shared libraries.
        for (const std::string &pat : verify.forbid_libs) {
            for (const std::string &lib : bin_deps.needed_libs) {
                if (InterposeConfig::matchesGlob(pat, lib)) {
                    PerfFinding pf;
                    pf.category = PerfCategory::L1L3Locality;
                    pf.severity = sev;
                    pf.rule_id = "interpose/forbidden-lib";
                    pf.title = "Forbidden shared library remained in DT_NEEDED";
                    pf.file = std::string(binary_name);
                    pf.function_or_type = lib;
                    pf.impact_score = 75;
                    pf.detail = "Library '" + lib + "' matched forbidLibs pattern '" + pat + "'.";
                    pf.recommendation =
                        "Redirect all calls referencing '" + lib + "' via interposition.rewrites or link with -Wl,--as-needed.";
                    findings.push_back(std::move(pf));
                }
            }
        }

        // 2. Forbidden UND imported symbols.
        for (const std::string &pat : verify.forbid_symbols) {
            for (const std::string &sym : bin_deps.imported_symbols) {
                const std::string_view base = stripVersionSuffix(sym);
                const std::string dem = demangleSymbolIfPossible(base);
                if (InterposeConfig::matchesGlob(pat, base) || InterposeConfig::matchesGlob(pat, dem)) {
                    PerfFinding pf;
                    pf.category = PerfCategory::L1L3Locality;
                    pf.severity = sev;
                    pf.rule_id = "interpose/forbidden-symbol";
                    pf.title = "Forbidden external symbol remained in imports";
                    pf.file = std::string(binary_name);
                    pf.function_or_type = dem;
                    pf.impact_score = 70;
                    pf.detail = "Imported symbol '" + dem + "' matched forbidSymbols pattern '" + pat + "'.";
                    pf.recommendation = "Add or refine an interposition rewrite rule covering '" + dem + "'.";
                    findings.push_back(std::move(pf));
                }
            }
        }

        // 3. Required provider symbols (checked across present_symbols + imported_symbols).
        if (!verify.require_symbols.empty()) {
            std::unordered_set<std::string> available;
            for (const std::string &s : present_symbols) {
                available.insert(s);
                available.insert(demangleSymbolIfPossible(s));
            }
            for (const std::string &s : bin_deps.imported_symbols) {
                const std::string base(stripVersionSuffix(s));
                available.insert(base);
                available.insert(demangleSymbolIfPossible(base));
            }
            for (const std::string &req : verify.require_symbols) {
                bool found = false;
                for (const std::string &cand : available) {
                    if (InterposeConfig::matchesGlob(req, cand)) {
                        found = true;
                        break;
                    }
                }
                if (!found) {
                    PerfFinding pf;
                    pf.category = PerfCategory::L1L3Locality;
                    pf.severity = sev;
                    pf.rule_id = "interpose/missing-symbol";
                    pf.title = "Required interposition provider symbol missing";
                    pf.file = std::string(binary_name);
                    pf.function_or_type = req;
                    pf.impact_score = 65;
                    pf.detail = "Required symbol pattern '" + req + "' was not found in binary symbol table.";
                    pf.recommendation =
                        "Ensure the provider .cpp defining '" + req + "' is linked into '" + std::string(binary_name) + "'.";
                    findings.push_back(std::move(pf));
                }
            }
        }

        return findings;
    }

} // namespace traceql
