#include "traceql_patterns/project_aggregator.h"
#include "traceql_patterns/project_aggregator_internal.h"
#include "traceql_analysis/lock_analyzer.h"

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <nlohmann/json.hpp>
#include <sstream>
#include <unordered_map>
#include <unordered_set>

namespace traceql {

    using namespace aggregator_detail;


    bool ProjectAggregator::loadPatternJsonFile(const std::string &path) {
        std::ifstream in(path);
        if (!in.is_open()) {
            return false;
        }
        std::ostringstream ss;
        ss << in.rdbuf();
        return loadPatternJsonContent(ss.str());
    }

    bool ProjectAggregator::loadPatternJsonContent(std::string_view json_content) {
        nlohmann::json doc = nlohmann::json::parse(json_content, nullptr, false);
        if (doc.is_discarded() || !doc.is_object()) {
            return false;
        }

        const bool found_calls = doc.contains("calls") && doc["calls"].is_array();
        const bool found_summaries = doc.contains("taint_summaries") && doc["taint_summaries"].is_array();
        const bool found_structs = doc.contains("struct_layouts") && doc["struct_layouts"].is_array();
        const bool found_funcs = doc.contains("function_metrics") && doc["function_metrics"].is_array();
        const bool found_perf = doc.contains("perf_findings") && doc["perf_findings"].is_array();
        const bool found_ir_findings = doc.contains("ir_findings") && doc["ir_findings"].is_array();
        const bool found_class_hierarchy = doc.contains("class_hierarchy") && doc["class_hierarchy"].is_array();
        const bool found_ctors = doc.contains("global_ctors") && doc["global_ctors"].is_array();
        const bool found_exported = doc.contains("exported_symbols") && doc["exported_symbols"].is_array();
        const bool found_referenced = doc.contains("referenced_symbols") && doc["referenced_symbols"].is_array();
        if (!found_calls && !found_summaries && !found_structs && !found_funcs && !found_perf &&
            !found_ir_findings && !found_class_hierarchy && !found_ctors && !found_exported && !found_referenced) {
            return false;
        }

        std::vector<CallPatternRecord> parsed_records;
        if (found_calls) {
            for (const auto &item : doc["calls"]) {
                CallPatternRecord rec;
                if (!parseCallRecordFromJson(item, rec)) {
                    return false;
                }
                parsed_records.push_back(std::move(rec));
            }
        }

        std::vector<std::pair<std::string, FunctionTaintSummary>> parsed_summaries;
        if (found_summaries) {
            for (const auto &item : doc["taint_summaries"]) {
                std::string func_name;
                FunctionTaintSummary summary;
                if (!parseTaintSummaryFromJson(item, func_name, summary)) {
                    return false;
                }
                if (!func_name.empty()) {
                    parsed_summaries.emplace_back(std::move(func_name), std::move(summary));
                }
            }
        }

        std::vector<StructLayoutMetric> parsed_structs;
        if (found_structs) {
            for (const auto &item : doc["struct_layouts"]) {
                if (item.is_object()) {
                    parsed_structs.push_back(StructLayoutMetric::fromJson(item));
                }
            }
        }

        std::vector<FunctionPerfMetric> parsed_funcs;
        if (found_funcs) {
            for (const auto &item : doc["function_metrics"]) {
                if (item.is_object()) {
                    parsed_funcs.push_back(FunctionPerfMetric::fromJson(item));
                }
            }
        }

        std::vector<PerfFinding> parsed_perf;
        if (found_perf) {
            for (const auto &item : doc["perf_findings"]) {
                if (item.is_object()) {
                    parsed_perf.push_back(PerfFinding::fromJson(item));
                }
            }
        }
        if (found_ir_findings) {
            for (const auto &item : doc["ir_findings"]) {
                if (item.is_object()) {
                    parsed_perf.push_back(PerfFinding::fromJson(item));
                }
            }
        }

        std::vector<ClassHierarchyRecord> parsed_hierarchy;
        if (found_class_hierarchy) {
            for (const auto &item : doc["class_hierarchy"]) {
                if (!item.is_object()) {
                    continue;
                }
                ClassHierarchyRecord rec;
                rec.name = item.value("name", std::string{});
                if (rec.name.empty()) {
                    continue;
                }
                if (item.contains("bases") && item["bases"].is_array()) {
                    for (const auto &b : item["bases"]) {
                        if (b.is_string()) {
                            std::string bname = b.get<std::string>();
                            if (!bname.empty()) {
                                rec.bases.push_back(std::move(bname));
                            }
                        }
                    }
                }
                rec.is_final = item.value("is_final", false);
                rec.is_abstract = item.value("is_abstract", false);
                rec.file = item.value("file", std::string{});
                rec.line = item.value("line", 0u);
                parsed_hierarchy.push_back(std::move(rec));
            }
        }

        records_.insert(records_.end(), std::make_move_iterator(parsed_records.begin()),
                        std::make_move_iterator(parsed_records.end()));
        for (auto &[func_name, summary] : parsed_summaries) {
            if (summary_table_.findSummary(func_name) == nullptr) {
                summary_names_.push_back(func_name);
            }
            summary_table_.recordSummary(std::move(func_name), std::move(summary));
        }

        for (auto &st : parsed_structs) {
            const std::string key = st.name + '\x1f' + st.file + '\x1f' + std::to_string(st.line) + '\x1f' +
                                    std::to_string(st.size_bytes) + '\x1f' + std::to_string(st.align_bytes) + '\x1f' +
                                    std::to_string(st.field_count);
            auto [it, inserted] = struct_layout_index_.emplace(key, struct_layouts_.size());
            if (inserted) {
                struct_layouts_.push_back(std::move(st));
            }
        }

        for (auto &fn : parsed_funcs) {
            const std::string key = fn.name + '\x1f' + fn.file + '\x1f' + std::to_string(fn.line);
            auto [it, inserted] = function_metric_index_.emplace(key, function_metrics_.size());
            if (inserted) {
                function_metrics_.push_back(std::move(fn));
            } else {
                FunctionPerfMetric &existing = function_metrics_[it->second];
                existing.loop_depth = std::max(existing.loop_depth, fn.loop_depth);
                existing.loop_branches = std::max(existing.loop_branches, fn.loop_branches);
                existing.unhinted_loop_branches = std::max(existing.unhinted_loop_branches, fn.unhinted_loop_branches);
                existing.indirect_calls_in_loops =
                    std::max(existing.indirect_calls_in_loops, fn.indirect_calls_in_loops);
                existing.pointer_chasing_loads = std::max(existing.pointer_chasing_loads, fn.pointer_chasing_loads);
                existing.hot_alloc_sites = std::max(existing.hot_alloc_sites, fn.hot_alloc_sites);
                existing.max_stack_alloca_bytes = std::max(existing.max_stack_alloca_bytes, fn.max_stack_alloca_bytes);
                existing.has_trace_zone = existing.has_trace_zone || fn.has_trace_zone;
                existing.is_hot_named = existing.is_hot_named || fn.is_hot_named;
            }
        }

        for (auto &pf : parsed_perf) {
            const std::string key =
                pf.rule_id + '\x1f' + pf.function_or_type + '\x1f' + pf.file + '\x1f' + std::to_string(pf.line);
            auto [it, inserted] = perf_finding_index_.emplace(key, perf_findings_.size());
            if (inserted) {
                perf_findings_.push_back(std::move(pf));
            } else if (pf.impact_score > perf_findings_[it->second].impact_score) {
                perf_findings_[it->second] = std::move(pf);
            }
        }

        for (auto &ch : parsed_hierarchy) {
            for (const auto &b : ch.bases) {
                base_classes_seen_.emplace(b, uint8_t{1});
            }
            const std::string key = ch.name + '\x1f' + ch.file + '\x1f' + std::to_string(ch.line);
            auto [it, inserted] = class_hierarchy_index_.emplace(key, class_hierarchy_.size());
            if (inserted) {
                class_hierarchy_.push_back(std::move(ch));
            } else {
                ClassHierarchyRecord &existing = class_hierarchy_[it->second];
                existing.is_final = existing.is_final || ch.is_final;
                existing.is_abstract = existing.is_abstract || ch.is_abstract;
                if (existing.bases.empty() && !ch.bases.empty()) {
                    existing.bases = std::move(ch.bases);
                }
            }
        }

        if (found_ctors) {
            for (const auto &item : doc["global_ctors"]) {
                if (!item.is_object()) {
                    continue;
                }
                GlobalCtorRecord cr;
                cr.tu = item.value("tu", std::string{});
                cr.ctor = item.value("ctor", std::string{});
                cr.priority = item.value("priority", 65535u);
                cr.file = item.value("file", std::string{});
                cr.line = item.value("line", 0u);
                if (item.contains("defined_globals") && item["defined_globals"].is_array()) {
                    for (const auto &g : item["defined_globals"]) {
                        if (g.is_string()) {
                            cr.defined_globals.push_back(g.get<std::string>());
                        }
                    }
                }
                if (item.contains("used_globals") && item["used_globals"].is_array()) {
                    for (const auto &g : item["used_globals"]) {
                        if (g.is_string()) {
                            cr.used_globals.push_back(g.get<std::string>());
                        }
                    }
                }
                global_ctors_.push_back(std::move(cr));
            }
        }
        if (found_exported) {
            for (const auto &sym : doc["exported_symbols"]) {
                if (sym.is_string()) {
                    exported_symbols_.emplace(sym.get<std::string>(), uint8_t{1});
                }
            }
        }
        if (found_referenced) {
            for (const auto &sym : doc["referenced_symbols"]) {
                if (sym.is_string()) {
                    referenced_symbols_.emplace(sym.get<std::string>(), uint8_t{1});
                }
            }
        }

        ++loaded_tu_count_;
        return true;
    }

    size_t ProjectAggregator::loadPatternJsonDirectory(const std::string &dir_path) {
        std::error_code ec;
        if (!std::filesystem::exists(dir_path, ec) || !std::filesystem::is_directory(dir_path, ec)) {
            return 0;
        }

        std::vector<std::string> json_files;
        for (const auto &entry : std::filesystem::recursive_directory_iterator(dir_path, ec)) {
            if (ec) {
                break;
            }
            if (!entry.is_regular_file(ec)) {
                continue;
            }
            const std::string path_str = entry.path().string();
            if (endsWithInsensitive(path_str, ".json")) {
                json_files.push_back(path_str);
            }
        }

        std::sort(json_files.begin(), json_files.end());

        size_t loaded_count = 0;
        for (const auto &file_path : json_files) {
            if (loadPatternJsonFile(file_path)) {
                ++loaded_count;
            }
        }
        return loaded_count;
    }

    void ProjectAggregator::clear() noexcept {
        records_.clear();
        summary_table_.clear();
        summary_names_.clear();
        struct_layouts_.clear();
        struct_layout_index_.clear();
        function_metrics_.clear();
        function_metric_index_.clear();
        perf_findings_.clear();
        perf_finding_index_.clear();
        class_hierarchy_.clear();
        class_hierarchy_index_.clear();
        base_classes_seen_.clear();
        global_ctors_.clear();
        exported_symbols_.clear();
        referenced_symbols_.clear();
        loaded_tu_count_ = 0;
    }

    CallPatternCollector ProjectAggregator::buildMergedCollector() const {
        return buildMergedCollectorImpl(nullptr);
    }

    CallPatternCollector ProjectAggregator::buildMergedCollectorImpl(const DatasetLoader *dataset) const {
        std::unordered_set<std::string> defined_callers;
        defined_callers.reserve(records_.size());

        std::unordered_set<std::string> ast_arg_literals;
        std::unordered_map<std::string, std::unordered_set<std::string>> ast_calls_by_caller;
        LockAnalyzer lock_analyzer;

        for (const auto &rec : records_) {
            if (!isPseudoCaller(rec.caller_function)) {
                defined_callers.insert(rec.caller_function);
            }

            if (!rec.kind.starts_with("ir_")) {
                for (const auto &lit : rec.arg_literals) {
                    ast_arg_literals.insert(lit);
                }
            }
            if ((rec.kind == "call" || rec.kind == "pointer_ref" || rec.kind == "intra_tu_call") &&
                !rec.caller_function.empty() && !rec.symbol.empty()) {
                ast_calls_by_caller[rec.caller_function].insert(rec.symbol);
            }

            if (!rec.lock_held_prev.empty() && !rec.lock_name.empty()) {
                LockOrderEdge edge;
                edge.first_lock = rec.lock_held_prev;
                edge.second_lock = rec.lock_name;
                edge.caller = rec.caller_function;
                edge.file = rec.source_file;
                edge.line = rec.line;
                lock_analyzer.recordEdge(std::move(edge));
            }
        }

        std::unordered_map<std::string, uint32_t> caller_taint_masks;
        constexpr uint32_t kExecSourceMask =
            static_cast<uint32_t>(TaintKind::MemoryAlloc) | static_cast<uint32_t>(TaintKind::DynamicResolve) |
            static_cast<uint32_t>(TaintKind::HighEntropyBlob) | static_cast<uint32_t>(TaintKind::StackString);

        CallPatternCollector collector;
        for (const auto &rec : records_) {
            CallPatternRecord merged_rec = rec;
            if (!merged_rec.symbol.empty() && defined_callers.find(merged_rec.symbol) != defined_callers.end()) {
                merged_rec.is_intra_tu_call = true;
            }

            // Differential AST vs -O2 IR analysis:
            // 1) ir_folded_string with literal absent from AST and matching DatasetLoader
            if (merged_rec.kind == "ir_folded_string" && dataset != nullptr && !merged_rec.arg_literals.empty()) {
                std::vector<std::string> delta_literals;
                for (const auto &lit : merged_rec.arg_literals) {
                    if (ast_arg_literals.find(lit) == ast_arg_literals.end()) {
                        delta_literals.push_back(lit);
                    }
                }
                if (!delta_literals.empty() && !dataset->matchIndicators(delta_literals).empty()) {
                    appendUniqueTag(merged_rec.behavior_tags, "ast_vs_ir_delta");
                    merged_rec.risk_score = std::max<uint32_t>(merged_rec.risk_score, 80u);
                }
            }

            // 2) ir_resolved_indirect_call not seen as a direct AST call in same caller
            if (merged_rec.kind == "ir_resolved_indirect_call" && merged_rec.risk_score >= 55 &&
                !merged_rec.symbol.empty()) {
                const auto caller_it = ast_calls_by_caller.find(merged_rec.caller_function);
                const bool seen_in_ast = caller_it != ast_calls_by_caller.end() &&
                                         caller_it->second.find(merged_rec.symbol) != caller_it->second.end();
                if (!seen_in_ast) {
                    appendUniqueTag(merged_rec.behavior_tags, "ast_vs_ir_delta");
                    merged_rec.risk_score = std::max<uint32_t>(merged_rec.risk_score, 80u);
                }
            }

            const FunctionTaintSummary *callee_summary =
                merged_rec.symbol.empty() ? nullptr : summary_table_.findSummary(merged_rec.symbol);
            const std::string &caller = merged_rec.caller_function;

            if (!isPseudoCaller(caller)) {
                uint32_t &caller_mask = caller_taint_masks[caller];

                const bool is_sink_callee = (callee_summary != nullptr && !callee_summary->param_sinks.empty()) ||
                                            isDangerousSinkRecord(merged_rec);

                if (caller_mask != 0 && is_sink_callee) {
                    if ((caller_mask & kExecSourceMask) != 0) {
                        merged_rec.tainted_exec_flow = true;
                    }
                    appendUniqueTag(merged_rec.behavior_tags, "cross_tu_taint_summary");
                    if (merged_rec.behavior_category.empty() || merged_rec.behavior_category == "Benign") {
                        merged_rec.behavior_category = "MemoryProtection";
                    }
                    merged_rec.risk_score = std::max<uint32_t>(merged_rec.risk_score, 65);
                }

                if (callee_summary != nullptr && callee_summary->return_taint_mask != 0) {
                    caller_mask |= callee_summary->return_taint_mask;
                } else if (merged_rec.behavior_category == "MemoryAllocation") {
                    caller_mask |= static_cast<uint32_t>(TaintKind::MemoryAlloc);
                } else if (merged_rec.behavior_category == "DynamicResolution") {
                    caller_mask |= static_cast<uint32_t>(TaintKind::DynamicResolve);
                }
            }

            collector.add(std::move(merged_rec));
        }

        // Cross-TU Lock-Order Inversion synthesis
        for (const auto &inv : lock_analyzer.detectInversions()) {
            CallPatternRecord inv_rec;
            inv_rec.kind = "lock_order_inversion";
            inv_rec.symbol = inv.lock_a + " <-> " + inv.lock_b;
            inv_rec.caller_function = inv.caller_ab + " / " + inv.caller_ba;
            inv_rec.source_file = inv.file_ab;
            inv_rec.lock_held_prev = inv.lock_a;
            inv_rec.lock_name = inv.lock_b;
            inv_rec.behavior_category = "ThreadSafety";
            inv_rec.behavior_tags.push_back("lock_order_inversion");
            inv_rec.risk_score = 75;
            collector.add(std::move(inv_rec));
        }

        return collector;
    }

    std::vector<BehaviorFinding> ProjectAggregator::analyzeProjectFindings(std::string_view target_os,
                                                                           uint32_t risk_threshold,
                                                                           double entropy_threshold,
                                                                           const DatasetLoader *dataset) const {
        const CallPatternCollector collector = buildMergedCollectorImpl(dataset);

        std::vector<BehaviorCallObservation> behavior_calls;
        behavior_calls.reserve(collector.records().size());
        for (const auto &rec : collector.records()) {
            BehaviorCallObservation obs;
            obs.caller = rec.caller_function;
            obs.symbol = rec.symbol;
            obs.library = rec.library;
            obs.kind = rec.kind;
            obs.pattern = rec.formatCanonicalPattern();
            obs.behavior_category = rec.behavior_category;
            obs.behavior_tags = rec.behavior_tags;
            obs.arg_literals = rec.arg_literals;
            obs.risk_score = rec.risk_score;
            obs.arg_entropy = rec.arg_entropy;
            obs.has_high_entropy_literal = rec.has_high_entropy_literal;
            obs.is_indirect_call = rec.is_indirect_call;
            obs.is_inline_asm = rec.is_inline_asm;
            obs.resolved_from_symbol = rec.resolved_from_symbol;
            obs.file = rec.source_file;
            obs.line = rec.line;
            obs.column = rec.column;
            obs.is_auto_init_entrypoint = rec.is_auto_init_entrypoint;
            obs.entrypoint_kind = rec.entrypoint_kind;
            obs.tainted_exec_flow = rec.tainted_exec_flow;
            obs.lock_name = rec.lock_name;
            obs.lock_held_prev = rec.lock_held_prev;
            obs.lifetime_kind = rec.lifetime_kind;
            behavior_calls.push_back(std::move(obs));
        }

        const auto sequences = collector.buildSequences();
        std::vector<BehaviorSequenceObservation> behavior_sequences;
        behavior_sequences.reserve(sequences.size());
        for (const auto &seq : sequences) {
            BehaviorSequenceObservation sobs;
            sobs.caller = seq.caller_function;
            sobs.chain = seq.call_patterns;
            sobs.behavior_chain_tags = seq.detected_chains;
            sobs.sequence_entropy = seq.sequence_entropy;
            sobs.max_arg_entropy = seq.max_arg_entropy;
            sobs.caller_risk_score = seq.caller_risk_score;
            sobs.is_auto_init_entrypoint = seq.is_auto_init_entrypoint;
            sobs.entrypoint_kind = seq.entrypoint_kind;
            behavior_sequences.push_back(std::move(sobs));
        }

        return BehaviorRuleEmitter::analyzeFindings(behavior_calls, behavior_sequences, target_os, risk_threshold,
                                                    entropy_threshold, dataset);
    }

    ProgramReport ProjectAggregator::buildProgramReport(std::string_view project_name, std::string_view target_os,
                                                          uint32_t risk_threshold, double entropy_threshold,
                                                          const DatasetLoader *dataset) const {
        const std::vector<BehaviorFinding> findings =
            analyzeProjectFindings(target_os, risk_threshold, entropy_threshold, dataset);

        std::vector<ReportBehaviorSummary> summaries;
        summaries.reserve(findings.size());
        for (const auto &bf : findings) {
            ReportBehaviorSummary s;
            s.rule_id = bf.rule_id;
            s.title = bf.title;
            s.severity = bf.severity;
            s.caller = bf.caller;
            s.file = bf.file;
            s.line = bf.line;
            s.risk_score = bf.risk_score;
            s.indicators = bf.indicators;
            summaries.push_back(std::move(s));
        }

        std::vector<PerfFinding> all_perf_findings = perf_findings_;
        for (const ClassHierarchyRecord &ch : class_hierarchy_) {
            if (!ch.is_abstract && !ch.is_final && !ch.bases.empty() &&
                base_classes_seen_.find(ch.name) == base_classes_seen_.end()) {
                PerfFinding pf;
                pf.category = PerfCategory::BranchMispredict;
                pf.severity = PerfSeverity::Low;
                pf.rule_id = "devirt/missing-final";
                pf.title = "Leaf polymorphic class missing 'final' specifier";
                pf.function_or_type = ch.name;
                pf.file = ch.file;
                pf.line = ch.line;
                pf.column = 0;
                pf.impact_score = 25u;
                pf.detail = "Concrete class '" + ch.name + "' inherits from " + std::to_string(ch.bases.size()) +
                            " base(s) and has 0 subclasses across the project, but is not marked 'final'.";
                pf.recommendation =
                    "Mark '" + ch.name + "' as 'final' to enable compiler whole-program devirtualization (WPD) and "
                    "eliminate indirect vtable calls.";
                if (!ch.file.empty() && ch.line > 0 && !ch.name.empty()) {
                    const size_t sep = ch.name.rfind("::");
                    const std::string short_name = (sep == std::string::npos) ? ch.name : ch.name.substr(sep + 2);
                    if (!short_name.empty()) {
                        FixItEdit fx;
                        fx.file = ch.file;
                        fx.line = ch.line;
                        fx.find_text = short_name + " :";
                        fx.replace_text = short_name + " final :";
                        fx.rule_id = pf.rule_id;
                        pf.fixits.push_back(std::move(fx));
                    }
                }
                all_perf_findings.push_back(std::move(pf));
            }
        }

        appendCrossTuAuditFindings(all_perf_findings);

        return PerfAnalyzer::buildReport(project_name, loaded_tu_count_, records_.size(), struct_layouts_,
                                         function_metrics_, std::move(all_perf_findings), std::move(summaries));
    }

} // namespace traceql
