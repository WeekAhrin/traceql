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

        // 4. Cross-TU call-graph recursion cycle & worst-case stack depth audit.
        std::unordered_map<std::string, uint64_t> fn_stack_bytes;
        std::unordered_map<std::string, std::string> fn_file;
        std::unordered_map<std::string, uint32_t> fn_line;
        for (const FunctionPerfMetric &fm : function_metrics_) {
            if (fm.name.empty()) {
                continue;
            }
            auto &sb = fn_stack_bytes[fm.name];
            if (fm.max_stack_alloca_bytes > sb) {
                sb = fm.max_stack_alloca_bytes;
                fn_file[fm.name] = fm.file;
                fn_line[fm.name] = fm.line;
            }
        }

        std::unordered_map<std::string, std::vector<std::string>> call_adj;
        std::unordered_set<std::string> seen_edges;
        for (const CallPatternRecord &rec : records_) {
            if (rec.caller_function.empty() || rec.symbol.empty() || rec.caller_function == "<global>" ||
                rec.caller_function == "<unknown>") {
                continue;
            }
            if (fn_stack_bytes.find(rec.symbol) == fn_stack_bytes.end() && !rec.is_intra_tu_call) {
                continue;
            }
            const std::string ekey = rec.caller_function + '\x1f' + rec.symbol;
            if (seen_edges.insert(ekey).second) {
                call_adj[rec.caller_function].push_back(rec.symbol);
            }
        }

        if (!call_adj.empty()) {
            constexpr uint64_t kWorstCaseStackLimitBytes = 65536u;
            std::unordered_set<std::string> reported_cycles;
            std::unordered_set<std::string> reported_stacks;
            std::unordered_set<std::string> on_stack;
            std::vector<std::string> path;
            path.reserve(32);

            auto dfs = [&](auto &&self, const std::string &node, uint64_t accum_stack, int depth) -> void {
                if (depth > 32) {
                    return;
                }
                const uint64_t self_bytes = fn_stack_bytes.contains(node) ? fn_stack_bytes.at(node) : 0u;
                const uint64_t next_stack = accum_stack + self_bytes;
                path.push_back(node);
                on_stack.insert(node);

                if (next_stack > kWorstCaseStackLimitBytes && reported_stacks.insert(path.front()).second) {
                    std::string chain;
                    for (size_t i = 0; i < path.size(); ++i) {
                        if (i > 0) {
                            chain += " -> ";
                        }
                        chain += path[i];
                    }
                    PerfFinding pf;
                    pf.category = PerfCategory::L1L3Locality;
                    pf.severity = PerfSeverity::High;
                    pf.rule_id = "perf/worst-case-stack-depth";
                    pf.title = "Cross-TU call chain exceeds stack depth budget";
                    pf.function_or_type = path.front();
                    pf.file = fn_file.contains(node) ? fn_file.at(node) : std::string{};
                    pf.line = fn_line.contains(node) ? fn_line.at(node) : 0u;
                    pf.impact_score = 75u;
                    pf.detail = "Estimated cumulative stack " + std::to_string(next_stack) + "B (limit " +
                                std::to_string(kWorstCaseStackLimitBytes) + "B) along: " + chain;
                    pf.recommendation =
                        "Move large local buffers to heap/arena or break up deep synchronous call chains.";
                    out.push_back(std::move(pf));
                }

                if (const auto it = call_adj.find(node); it != call_adj.end()) {
                    for (const std::string &callee : it->second) {
                        if (on_stack.contains(callee)) {
                            const std::string ckey = node + '\x1f' + callee;
                            if (reported_cycles.insert(ckey).second) {
                                PerfFinding pf;
                                pf.category = PerfCategory::L1L3Locality;
                                pf.severity = PerfSeverity::Medium;
                                pf.rule_id = "call-graph/recursion-cycle";
                                pf.title = "Recursion cycle detected in cross-TU call graph";
                                pf.function_or_type = callee;
                                pf.file = fn_file.contains(callee) ? fn_file.at(callee) : std::string{};
                                pf.line = fn_line.contains(callee) ? fn_line.at(callee) : 0u;
                                pf.impact_score = 45u;
                                pf.detail = "Call cycle involves '" + node + "' -> '" + callee +
                                            "' (worst-case stack depth is unbounded without an explicit bound).";
                                pf.recommendation =
                                    "Convert recursion to an explicit iterative stack/loop or enforce a depth cap.";
                                out.push_back(std::move(pf));
                            }
                            continue;
                        }
                        self(self, callee, next_stack, depth + 1);
                    }
                }

                on_stack.erase(node);
                path.pop_back();
            };

            for (const auto &kv : call_adj) {
                dfs(dfs, kv.first, 0u, 0);
            }
        }
    }

} // namespace traceql
