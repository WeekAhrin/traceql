#include "traceql_patterns/behavior_rule_internal.h"
#include "traceql_analysis/dataset_loader.h"

#include <algorithm>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

namespace traceql::emitter_detail {

    void analyzeCallObservations(FindingAggregator &aggregator,
                                 const std::vector<BehaviorCallObservation> &calls,
                                 const std::vector<BehaviorSequenceObservation> &sequences,
                                 const std::string &resolved_os,
                                 uint32_t risk_threshold,
                                 double entropy_threshold,
                                 const DatasetLoader *dataset) {
        (void)sequences;
        // 2. Evaluate individual call-site observations.
        for (const auto &call : calls) {
            const std::string caller = call.caller.empty() ? "<unknown>" : call.caller;
            const bool high_entropy =
                (call.has_high_entropy_literal || call.arg_entropy >= entropy_threshold) &&
                (call.risk_score >= risk_threshold || hasAnyToken(call.behavior_tags, {"xor_decoding_loop"}));
            const bool is_syscall = hasToken(call.behavior_category, {"directsyscall", "direct_syscall"}) ||
                                    hasAnyToken(call.behavior_tags, {"direct_syscall", "indirect_syscall"});
            const bool is_dyn_resolve =
                !call.resolved_from_symbol.empty() ||
                hasToken(call.behavior_category, {"dynamicresolution", "dynamic_resolution", "dynamic_api"}) ||
                hasAnyToken(call.behavior_tags,
                            {"dynamic_resolution", "dynamic_resolve", "peb_teb_access", "fn_ptr_cast"});
            const bool is_rwx = hasToken(call.behavior_category, {"memory_protection", "memory_allocation"}) &&
                                hasAnyToken(call.behavior_tags, {"rwx", "wx_transition", "exec_mem", "executable"});
            const bool is_rwx_tag = hasAnyToken(call.behavior_tags, {"rwx", "wx_transition"});
            const bool is_injection =
                hasToken(call.behavior_category, {"process_injection", "injection"}) ||
                hasAnyToken(call.behavior_tags, {"process_injection", "cross_process", "remote_thread"});
            const bool is_antidebug = hasToken(call.behavior_category, {"anti_debug", "evasion", "anti_analysis"}) ||
                                      hasAnyToken(call.behavior_tags, {"anti_debug", "anti_analysis", "sandbox_evasion",
                                                                       "debugger_check", "root_detection"});
            const bool is_api_hashing =
                hasAnyToken(call.behavior_tags, {"api_hashing"}) && call.risk_score >= risk_threshold;
            const bool is_tainted_exec =
                call.tainted_exec_flow ||
                hasAnyToken(call.behavior_tags, {"tainted_buffer_exec_flow", "cross_tu_taint_summary"});
            const bool is_dangling_lifetime =
                call.lifetime_kind == "dangling_view" || call.lifetime_kind == "stack_escape";
            const bool is_uaf_lifetime = call.lifetime_kind == "use_after_free" || call.lifetime_kind == "double_free";
            const bool is_ast_vs_ir_delta = hasAnyToken(call.behavior_tags, {"ast_vs_ir_delta"});
            const bool is_lock_inversion = hasAnyToken(call.behavior_tags, {"lock_order_inversion"});
            const bool is_lock_unclosed =
                call.lifetime_kind == "lock_unclosed" || hasAnyToken(call.behavior_tags, {"lock_unclosed"});

            const std::string indicator = buildCallIndicator(call);
            auto emitCallFinding = [&](BehaviorFinding f) {
                f.file = call.file;
                f.line = call.line;
                f.column = call.column;
                escalateForAutoInit(f, call.is_auto_init_entrypoint, call.entrypoint_kind, risk_threshold);
                aggregator.merge(std::move(f));
            };

            // External dataset API matching runs regardless of built-in risk_score.
            // Skip C++ namespaced/member symbols (e.g. std::basic_string::find, bgfx::touch)
            // unless it is a global-namespace qualifier (::foo).
            const bool is_cpp_namespaced_symbol =
                call.symbol.find("::") != std::string::npos &&
                !(call.symbol.rfind("::", 0) == 0 && call.symbol.find("::", 2) == std::string::npos);
            if (dataset != nullptr && !call.symbol.empty() && !is_cpp_namespaced_symbol) {
                for (const auto &entry : dataset->matchSymbol(call.symbol)) {
                    if (entry.risk_score < risk_threshold)
                        continue;
                    BehaviorFinding f;
                    f.rule_id = entry.rule_id;
                    f.title = entry.title;
                    f.severity =
                        entry.severity.empty() ? severityFromScore(entry.risk_score, risk_threshold) : entry.severity;
                    f.target_os = resolved_os;
                    f.caller = caller;
                    appendUnique(f.indicators, indicator);
                    for (const auto &m : entry.mitre_techniques) {
                        appendUnique(f.mitre_techniques, m);
                    }
                    f.risk_score = std::max(entry.risk_score, call.risk_score);
                    f.entropy = call.arg_entropy;
                    f.description = entry.description.empty() ? ("Matched external dataset category: " + entry.category)
                                                              : entry.description;
                    emitCallFinding(std::move(f));
                }
            }

            if (dataset != nullptr && !call.arg_literals.empty()) {
                for (const auto &lit : call.arg_literals) {
                    if (!isSuspiciousArgLiteral(lit)) {
                        continue;
                    }
                    for (const auto &candidate : extractLiteralSymbolCandidates(lit)) {
                        for (const auto &entry : dataset->matchSymbol(candidate)) {
                            if (entry.risk_score < risk_threshold)
                                continue;
                            BehaviorFinding f;
                            f.rule_id = entry.rule_id;
                            f.title = entry.title;
                            f.severity = entry.severity.empty() ? severityFromScore(entry.risk_score, risk_threshold)
                                                                : entry.severity;
                            f.target_os = resolved_os;
                            f.caller = caller;
                            appendUnique(f.indicators, indicator);
                            appendUnique(f.indicators, "arg_literal:" + lit);
                            for (const auto &m : entry.mitre_techniques) {
                                appendUnique(f.mitre_techniques, m);
                            }
                            f.risk_score = std::max(entry.risk_score, call.risk_score);
                            f.entropy = call.arg_entropy;
                            f.description = entry.description.empty()
                                                ? ("Matched external dataset category: " + entry.category)
                                                : entry.description;
                            emitCallFinding(std::move(f));
                        }
                    }
                }
            }

            const bool exceeds_risk = call.risk_score >= risk_threshold;
            if (!exceeds_risk && !high_entropy && !is_syscall && !is_dyn_resolve && !is_rwx && !is_rwx_tag &&
                !is_injection && !is_antidebug && !is_api_hashing && !is_tainted_exec && !is_dangling_lifetime &&
                !is_uaf_lifetime && !is_ast_vs_ir_delta && !is_lock_inversion && !is_lock_unclosed) {
                continue;
            }

            bool matched_call_rule = false;

            if (is_syscall) {
                matched_call_rule = true;
                BehaviorFinding f;
                f.rule_id = "security/direct-syscall";
                f.title = "Direct Syscall or Inline Assembly Invocation";
                f.severity = (call.risk_score >= 75 || high_entropy) ? "critical" : "high";
                f.target_os = resolved_os;
                f.caller = caller;
                appendUnique(f.indicators, indicator);
                appendUnique(f.mitre_techniques, "T1106");
                appendUnique(f.mitre_techniques, "T1562");
                f.risk_score = std::max<uint32_t>(call.risk_score, 70);
                f.entropy = call.arg_entropy;
                f.description = "Call site uses inline assembly or direct syscall semantics that may "
                                "bypass user-mode runtime instrumentation.";
                emitCallFinding(std::move(f));
            }

            if (is_injection) {
                matched_call_rule = true;
                BehaviorFinding f;
                f.rule_id = "security/command-injection";
                f.title = "Process Injection Behavioral Call Site";
                f.severity = call.risk_score >= 80 ? "critical" : "high";
                f.target_os = resolved_os;
                f.caller = caller;
                appendUnique(f.indicators, indicator);
                appendOsSpecificInjectionTechniques(f.mitre_techniques, resolved_os, call.behavior_tags);
                f.risk_score = std::max<uint32_t>(call.risk_score, 75);
                f.entropy = call.arg_entropy;
                f.description = "Call site exhibits cross-process memory or thread manipulation behavior.";
                emitCallFinding(std::move(f));
            }

            if (is_rwx || is_rwx_tag) {
                matched_call_rule = true;
                BehaviorFinding f;
                f.rule_id = "security/rwx-memory";
                f.title = "Executable Memory Allocation or Protection Change (RWX / W^X)";
                f.severity = (call.risk_score >= 75 || high_entropy) ? "critical" : "high";
                f.target_os = resolved_os;
                f.caller = caller;
                appendUnique(f.indicators, indicator);
                appendUnique(f.mitre_techniques, "T1055");
                appendUnique(f.mitre_techniques, "T1620");
                f.risk_score = std::max<uint32_t>(call.risk_score, 65);
                f.entropy = call.arg_entropy;
                f.description = "Call site requests or transitions executable memory permissions.";
                emitCallFinding(std::move(f));
            }

            if (is_dyn_resolve) {
                matched_call_rule = true;
                BehaviorFinding f;
                f.rule_id = "security/dynamic-symbol-resolution";
                f.title = "Dynamic Symbol Resolution or Indirect Call Dispatch";
                f.severity = (call.is_indirect_call && !call.resolved_from_symbol.empty())
                                 ? "high"
                                 : severityFromScore(std::max<uint32_t>(call.risk_score, 45), risk_threshold);
                f.target_os = resolved_os;
                f.caller = caller;
                appendUnique(f.indicators, indicator);
                appendUnique(f.mitre_techniques, "T1027");
                appendUnique(f.mitre_techniques, "T1106");
                f.risk_score = std::max<uint32_t>(call.risk_score, 50);
                f.entropy = call.arg_entropy;
                f.description = "Call site performs dynamic API resolution or invokes a function pointer "
                                "resolved at runtime.";
                emitCallFinding(std::move(f));
            }

            if (is_antidebug) {
                matched_call_rule = true;
                BehaviorFinding f;
                f.rule_id = "security/anti-analysis-evasion";
                f.title = "Anti-Debugging or Analysis Evasion Call Site";
                f.severity = severityFromScore(std::max<uint32_t>(call.risk_score, 45), risk_threshold);
                f.target_os = resolved_os;
                f.caller = caller;
                appendUnique(f.indicators, indicator);
                appendUnique(f.mitre_techniques, "T1622");
                appendUnique(f.mitre_techniques, "T1497");
                f.risk_score = std::max<uint32_t>(call.risk_score, 45);
                f.entropy = call.arg_entropy;
                f.description = "Call site performs debugger, tracer, root, or sandbox detection.";
                emitCallFinding(std::move(f));
            }

            if (high_entropy) {
                matched_call_rule = true;
                BehaviorFinding f;
                f.rule_id = "security/high-entropy-payload";
                f.title = "High-Entropy Argument or Obfuscated Literal";
                f.severity = (call.arg_entropy >= entropy_threshold + 1.5 || call.risk_score >= 75) ? "high" : "medium";
                f.target_os = resolved_os;
                f.caller = caller;
                appendUnique(f.indicators, indicator);
                appendUnique(f.mitre_techniques, "T1027");
                appendUnique(f.mitre_techniques, "T1140");
                f.risk_score = std::max<uint32_t>(call.risk_score, 50);
                f.entropy = call.arg_entropy;
                f.description = "Call site passes a high-entropy or obfuscated literal argument.";
                emitCallFinding(std::move(f));
            }

            if (is_api_hashing) {
                matched_call_rule = true;
                BehaviorFinding f;
                f.rule_id = "security/api-hash-obfuscation";
                f.title = "API Hashing or Cryptographic Constant in Dynamic Context";
                f.severity = call.risk_score >= 75 ? "critical" : "high";
                f.target_os = resolved_os;
                f.caller = caller;
                appendUnique(f.indicators, indicator);
                appendUnique(f.mitre_techniques, "T1027");
                appendUnique(f.mitre_techniques, "T1027.007");
                appendUnique(f.mitre_techniques, "T1106");
                f.risk_score = std::max<uint32_t>(call.risk_score, 65);
                f.entropy = call.arg_entropy;
                f.description = "Call site uses API-hashing or cryptographic constants in a dynamic "
                                "or loop context to obscure resolved symbols or payloads.";
                emitCallFinding(std::move(f));
            }

            const bool is_allocator_bridge =
                caller.find("Allocator") != std::string::npos || caller.find("::realloc(") != std::string::npos;
            const bool is_inttoptr_or_memprot_call =
                hasToken(call.kind, {"inttoptr"}) || hasToken(call.symbol, {"inttoptr"}) ||
                hasAnyToken(call.behavior_tags, {"inttoptr"}) ||
                hasToken(call.behavior_category, {"MemoryProtection", "memory_protection"});
            const bool has_real_exec_call =
                is_rwx || hasAnyToken(call.behavior_tags, {"tainted_buffer_exec_flow", "cross_tu_taint_summary",
                                                           "shellcode", "thread_exec", "remote_thread", "execution",
                                                           "code_staging"});
            const bool suppress_allocator_taint =
                is_allocator_bridge && is_inttoptr_or_memprot_call && !has_real_exec_call && !is_syscall &&
                !high_entropy && !call.has_high_entropy_literal && call.arg_entropy < entropy_threshold;

            if (is_tainted_exec && !suppress_allocator_taint) {
                matched_call_rule = true;
                BehaviorFinding f;
                f.rule_id = "security/tainted-sink-flow";
                f.title = "Tainted Buffer-to-Execution Flow (Intra/Cross-TU)";
                f.severity = call.risk_score >= 75 ? "critical" : "high";
                f.target_os = resolved_os;
                f.caller = caller;
                appendUnique(f.indicators, indicator);
                appendUnique(f.mitre_techniques, "T1055");
                appendUnique(f.mitre_techniques, "T1620");
                f.risk_score = std::max<uint32_t>(call.risk_score, 65);
                f.entropy = call.arg_entropy;
                f.description = "Tainted allocation or dynamic resolution data flows into an "
                                "executable memory or sink invocation.";
                emitCallFinding(std::move(f));
            }

            if (is_dangling_lifetime) {
                matched_call_rule = true;
                BehaviorFinding f;
                f.rule_id = "security/dangling-lifetime";
                f.title = "Dangling View or Escaping Stack Reference";
                f.severity = "high";
                f.target_os = resolved_os;
                f.caller = caller;
                appendUnique(f.indicators, indicator);
                appendUnique(f.indicators, "lifetime:" + call.lifetime_kind);
                f.risk_score = std::max<uint32_t>(call.risk_score, 75);
                f.entropy = call.arg_entropy;
                f.description = "Non-owning view or pointer escapes the lifetime of its temporary or stack-allocated "
                                "backing storage.";
                emitCallFinding(std::move(f));
            }

            if (is_uaf_lifetime) {
                matched_call_rule = true;
                BehaviorFinding f;
                f.rule_id = "security/use-after-free";
                f.title = "Use-After-Free or Double-Free Lifetime Violation";
                f.severity = "critical";
                f.target_os = resolved_os;
                f.caller = caller;
                appendUnique(f.indicators, indicator);
                appendUnique(f.indicators, "lifetime:" + call.lifetime_kind);
                f.risk_score = std::max<uint32_t>(call.risk_score, 85);
                f.entropy = call.arg_entropy;
                f.description = "Detected memory access or deallocation on a previously freed pointer.";
                emitCallFinding(std::move(f));
            }

            const bool suppress_folded_delta =
                (call.symbol == "<ir_folded_string>" || call.kind == "ir_folded_string") &&
                call.risk_score == 0 && !call.has_high_entropy_literal;
            const bool suppress_cpp_dtor =
                (call.symbol.find("D0Ev") != std::string::npos ||
                 call.symbol.find("D1Ev") != std::string::npos ||
                 call.symbol.find("D2Ev") != std::string::npos) &&
                call.risk_score < 60;
            if (is_ast_vs_ir_delta && !suppress_folded_delta && !suppress_cpp_dtor) {
                matched_call_rule = true;
                BehaviorFinding f;
                f.rule_id = "security/diff-obfuscation";
                f.title = "AST vs IR Differential Obfuscation";
                f.severity = "high";
                f.target_os = resolved_os;
                f.caller = caller;
                appendUnique(f.indicators, indicator);
                appendUnique(f.indicators, "tag:ast_vs_ir_delta");
                appendUnique(f.mitre_techniques, "T1027");
                f.risk_score = std::max<uint32_t>(call.risk_score, 80);
                f.entropy = call.arg_entropy;
                f.description =
                    "Optimized LLVM IR introduces or reveals call targets absent from source-level AST observations.";
                emitCallFinding(std::move(f));
            }

            if (is_lock_inversion) {
                matched_call_rule = true;
                BehaviorFinding f;
                f.rule_id = "concurrency/lock-order-deadlock";
                f.title = "Potential Deadlock via Lock-Order Inversion";
                f.severity = "high";
                f.target_os = resolved_os;
                f.caller = caller;
                appendUnique(f.indicators, indicator);
                appendUnique(f.indicators, "tag:lock_order_inversion");
                if (!call.lock_name.empty()) {
                    appendUnique(f.indicators, "lock:" + call.lock_name);
                }
                if (!call.lock_held_prev.empty()) {
                    appendUnique(f.indicators, "lock_prev:" + call.lock_held_prev);
                }
                f.risk_score = std::max<uint32_t>(call.risk_score, 75);
                f.entropy = call.arg_entropy;
                f.description =
                    "Detected conflicting lock acquisition ordering (AB/BA) across functions or translation units.";
                emitCallFinding(std::move(f));
            }

            if (is_lock_unclosed) {
                matched_call_rule = true;
                BehaviorFinding f;
                f.rule_id = "concurrency/missing-unlock";
                f.title = "Unclosed Lock Acquisition";
                f.severity = "medium";
                f.target_os = resolved_os;
                f.caller = caller;
                appendUnique(f.indicators, indicator);
                appendUnique(f.indicators, "tag:lock_unclosed");
                if (!call.lock_name.empty()) {
                    appendUnique(f.indicators, "lock:" + call.lock_name);
                }
                f.risk_score = std::max<uint32_t>(call.risk_score, 60);
                f.entropy = call.arg_entropy;
                f.description = "Lock acquired in function without a matching unlock on all exit paths.";
                emitCallFinding(std::move(f));
            }

            if (!matched_call_rule && exceeds_risk) {
                BehaviorFinding f;
                f.rule_id = "security/elevated-risk-sequence";
                f.title = "High-Risk Behavioral Call Site";
                f.severity = severityFromScore(call.risk_score, risk_threshold);
                f.target_os = resolved_os;
                f.caller = caller;
                appendUnique(f.indicators, indicator);
                appendUnique(f.mitre_techniques, "TA0002");
                f.risk_score = call.risk_score;
                f.entropy = call.arg_entropy;
                f.description = "Call site behavioral risk score exceeded threshold.";
                emitCallFinding(std::move(f));
            }
        }

        // 4. External dataset multi-step sequence and Sigma indicator matching.
        if (dataset != nullptr) {
            std::unordered_map<std::string, std::vector<std::string>> caller_symbols;
            std::unordered_map<std::string, std::vector<std::string>> caller_indicators;
            for (const auto &call : calls) {
                if (call.caller.empty() || call.caller == "<global>" || call.caller == "<unknown>") {
                    continue;
                }
                const std::string &caller = call.caller;
                if (!call.symbol.empty()) {
                    caller_symbols[caller].push_back(call.symbol);
                    appendUnique(caller_indicators[caller], call.symbol);
                }
                if (!call.resolved_from_symbol.empty()) {
                    appendUnique(caller_indicators[caller], call.resolved_from_symbol);
                }
                for (const auto &tag : call.behavior_tags) {
                    appendUnique(caller_indicators[caller], tag);
                }
                for (const auto &lit : call.arg_literals) {
                    appendUnique(caller_indicators[caller], lit);
                }
            }
            for (const auto &[caller, syms] : caller_symbols) {
                for (const auto &rule : dataset->matchSequence(syms)) {
                    if (rule.risk_score < risk_threshold)
                        continue;
                    BehaviorFinding f;
                    f.rule_id = rule.rule_id;
                    f.title = rule.title;
                    f.severity =
                        rule.severity.empty() ? severityFromScore(rule.risk_score, risk_threshold) : rule.severity;
                    f.target_os = (rule.target_os.empty() || rule.target_os == "auto") ? resolved_os : rule.target_os;
                    f.caller = caller;
                    for (const auto &api : rule.sequence) {
                        appendUnique(f.indicators, api);
                    }
                    for (const auto &m : rule.mitre_techniques) {
                        appendUnique(f.mitre_techniques, m);
                    }
                    f.risk_score = rule.risk_score;
                    f.entropy = 0.0;
                    f.description = rule.description.empty() ? "Matched external dataset behavioral call sequence."
                                                             : rule.description;
                    aggregator.merge(std::move(f));
                }
            }
            for (const auto &[caller, indicators] : caller_indicators) {
                for (const auto &rule : dataset->matchIndicators(indicators)) {
                    if (rule.risk_score < risk_threshold)
                        continue;
                    BehaviorFinding f;
                    f.rule_id = rule.rule_id;
                    f.title = rule.title;
                    f.severity =
                        rule.severity.empty() ? severityFromScore(rule.risk_score, risk_threshold) : rule.severity;
                    f.target_os = (rule.target_os.empty() || rule.target_os == "auto") ? resolved_os : rule.target_os;
                    f.caller = caller;
                    for (const auto &[sel_name, sel_vals] : rule.selections) {
                        (void)sel_name;
                        for (const auto &val : sel_vals) {
                            appendUnique(f.indicators, val);
                        }
                    }
                    for (const auto &api : rule.apis) {
                        appendUnique(f.indicators, api);
                    }
                    if (f.indicators.empty()) {
                        for (const auto &ind : indicators) {
                            appendUnique(f.indicators, ind);
                        }
                    }
                    for (const auto &m : rule.mitre_techniques) {
                        appendUnique(f.mitre_techniques, m);
                    }
                    f.risk_score = rule.risk_score;
                    f.entropy = 0.0;
                    f.description =
                        rule.description.empty() ? "Matched external dataset Sigma/indicator rule." : rule.description;
                    aggregator.merge(std::move(f));
                }
            }
        }

        // Deterministic ordering: severity desc, risk_score desc, rule_id asc, caller asc.
    }

} // namespace traceql::emitter_detail
