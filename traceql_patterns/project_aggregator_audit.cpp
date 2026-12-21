#include "traceql_patterns/project_aggregator.h"

#include <algorithm>
#include <unordered_map>
#include <unordered_set>

namespace traceql {

    namespace {

        bool isAnonymousOrGenericStruct(const std::string &name) noexcept {
            return name.empty() || name.find("(anonymous") != std::string::npos ||
                   name.find("(unnamed") != std::string::npos || name.find('<') != std::string::npos;
        }

    } // namespace

    void ProjectAggregator::appendCrossTuAuditFindings(std::vector<PerfFinding> &out) const {
        // 1. Cross-TU ODR struct layout mismatch detection.
        std::unordered_map<std::string, const StructLayoutMetric *> first_layout;
        std::unordered_set<std::string> reported_odr;
        for (const StructLayoutMetric &st : struct_layouts_) {
            if (isAnonymousOrGenericStruct(st.name) || st.size_bytes == 0) {
                continue;
            }
            auto [it, inserted] = first_layout.emplace(st.name, &st);
            if (inserted) {
                continue;
            }
            const StructLayoutMetric &base = *it->second;
            if (base.size_bytes != st.size_bytes || base.align_bytes != st.align_bytes ||
                base.field_count != st.field_count) {
                const std::string key = st.name + '\x1f' + st.file + '\x1f' + std::to_string(st.size_bytes) + '\x1f' +
                                        std::to_string(st.align_bytes);
                if (!reported_odr.insert(key).second) {
                    continue;
                }
                PerfFinding pf;
                pf.category = PerfCategory::CacheLineSplit;
                pf.severity = PerfSeverity::Critical;
                pf.rule_id = "odr/struct-layout-mismatch";
                pf.title = "Cross-TU ODR struct layout mismatch";
                pf.function_or_type = st.name;
                pf.file = st.file;
                pf.line = st.line;
                pf.impact_score = 95u;
                pf.detail = "Struct '" + st.name + "' has size=" + std::to_string(base.size_bytes) +
                            "B align=" + std::to_string(base.align_bytes) +
                            "B fields=" + std::to_string(base.field_count) + " in " + base.file + ":" +
                            std::to_string(base.line) + ", but size=" + std::to_string(st.size_bytes) +
                            "B align=" + std::to_string(st.align_bytes) +
                            "B fields=" + std::to_string(st.field_count) + " in " + st.file + ":" +
                            std::to_string(st.line) + ".";
                pf.recommendation =
                    "Ensure identical preprocessor flags (-D), #pragma pack, and header versions across all TUs.";
                out.push_back(std::move(pf));
            }
        }

        // 2. Cross-TU Static Initialization Order Fiasco (SIOF) detection.
        std::unordered_map<std::string, std::vector<const GlobalCtorRecord *>> global_def_ctors;
        for (const GlobalCtorRecord &cr : global_ctors_) {
            for (const std::string &dg : cr.defined_globals) {
                global_def_ctors[dg].push_back(&cr);
            }
        }
        std::unordered_set<std::string> reported_siof;
        for (const GlobalCtorRecord &reader : global_ctors_) {
            for (const std::string &ug : reader.used_globals) {
                const auto def_it = global_def_ctors.find(ug);
                if (def_it == global_def_ctors.end()) {
                    continue;
                }
                for (const GlobalCtorRecord *writer : def_it->second) {
                    if (writer->tu == reader.tu) {
                        continue;
                    }
                    // Lower priority number runs earlier in LLVM global_ctors.
                    if (writer->priority < reader.priority) {
                        continue;
                    }
                    const std::string key = reader.tu + '\x1f' + reader.ctor + '\x1f' + ug + '\x1f' + writer->tu;
                    if (!reported_siof.insert(key).second) {
                        continue;
                    }
                    PerfFinding pf;
                    pf.category = PerfCategory::L1L3Locality;
                    pf.severity = PerfSeverity::High;
                    pf.rule_id = "linker/static-init-order-fiasco";
                    pf.title = "Potential cross-TU static initialization order fiasco";
                    pf.function_or_type = ug;
                    pf.file = reader.file;
                    pf.line = reader.line;
                    pf.impact_score = 75u;
                    pf.detail = "Global constructor '" + reader.ctor + "' (prio " + std::to_string(reader.priority) +
                                ") in " + reader.tu + " accesses global '" + ug + "' initialized by '" +
                                writer->ctor + "' (prio " + std::to_string(writer->priority) + ") in " + writer->tu +
                                ".";
                    pf.recommendation =
                        "Use Construct-On-First-Use (function-local static), constinit, or explicit init_priority.";
                    out.push_back(std::move(pf));
                }
            }
        }

        // 3. Cross-TU unused exported symbol audit (only when multiple TUs are loaded).
        if (loaded_tu_count_ >= 2 && !exported_symbols_.empty()) {
            std::vector<std::string> unused;
            for (const auto &kv : exported_symbols_) {
                if (referenced_symbols_.find(kv.first) == referenced_symbols_.end()) {
                    unused.push_back(kv.first);
                }
            }
            std::sort(unused.begin(), unused.end());
            for (const std::string &sym : unused) {
                PerfFinding pf;
                pf.category = PerfCategory::TraceCoverage;
                pf.severity = PerfSeverity::Low;
                pf.rule_id = "cross-tu/unused-symbol";
                pf.title = "Exported symbol is unreferenced across analyzed TUs";
                pf.function_or_type = sym;
                pf.impact_score = 15u;
                pf.detail = "External-linkage function '" + sym +
                            "' is defined in the project but never called or referenced inside the " +
                            std::to_string(loaded_tu_count_) + " analyzed translation units.";
                pf.recommendation =
                    "Mark internal helpers 'static' / anonymous namespace, remove dead code, or verify if this is a "
                    "public library API.";
                out.push_back(std::move(pf));
            }
        }
    }

} // namespace traceql
