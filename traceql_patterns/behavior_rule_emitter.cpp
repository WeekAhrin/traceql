#include "traceql_patterns/behavior_rule_internal.h"

#include <algorithm>
#include <string>
#include <string_view>
#include <vector>

namespace traceql {

    using namespace emitter_detail;


    std::vector<BehaviorFinding> BehaviorRuleEmitter::analyzeFindings(
        const std::vector<BehaviorCallObservation> &calls, const std::vector<BehaviorSequenceObservation> &sequences,
        std::string_view target_os, uint32_t risk_threshold, double entropy_threshold, const DatasetLoader *dataset) {
        const std::string resolved_os = inferOsFromObservations(calls, sequences, target_os);
        FindingAggregator aggregator;

        // 1. Evaluate multi-step behavioral sequences.
        for (const auto &seq : sequences) {
            const std::string caller = seq.caller.empty() ? "<unknown>" : seq.caller;
            const double seq_entropy = seq.max_arg_entropy;
            const auto &tags = seq.behavior_chain_tags;

            const bool has_injection_chain = hasAnyToken(tags, {"process_injection", "injection", "cross_process",
                                                                "remote_thread", "process_hollowing", "proc_mem"}) ||
                                             (hasAnyToken(tags, {"memory_alloc", "memory_allocation"}) &&
                                              hasAnyToken(tags, {"memory_write", "cross_process"}) &&
                                              hasAnyToken(tags, {"thread_exec", "remote_thread", "execution"}));

            const bool has_rwx_chain = hasAnyToken(tags, {"rwx", "wx_transition", "exec_mem"}) ||
                                       (hasAnyToken(tags, {"memory_alloc", "memory_allocation", "memory_protection"}) &&
                                        hasAnyToken(tags, {"exec", "shellcode", "code_staging"}));

            const bool has_dynamic_resolve_chain =
                hasAnyToken(tags, {"dynamic_resolution", "dynamic_api", "symbol_resolve", "peb_walk"}) &&
                hasAnyToken(tags, {"indirect_call", "indirect_dispatch", "api_hashing", "obfuscation"});

            const bool has_syscall_chain =
                hasAnyToken(tags, {"direct_syscall", "indirect_syscall", "syscall", "inline_asm"});

            const bool has_antidebug_chain =
                hasAnyToken(tags, {"anti_debug", "anti_analysis", "debugger_check", "sandbox_evasion", "root_detection",
                                   "instrumentation_check"});

            const bool has_high_entropy_chain =
                (seq.max_arg_entropy >= entropy_threshold && seq.caller_risk_score >= risk_threshold) ||
                hasAnyToken(tags, {"high_entropy_payload_staging", "obfuscated_payload", "encrypted_payload"});

            auto makeSeqIndicators = [&]() {
                std::vector<std::string> indicators;
                if (!seq.chain.empty()) {
                    std::string chain_str = "chain: ";
                    for (size_t i = 0; i < seq.chain.size(); ++i) {
                        if (i > 0) {
                            chain_str += " -> ";
                        }
                        chain_str += seq.chain[i];
                    }
                    indicators.push_back(std::move(chain_str));
                }
                for (const auto &tag : tags) {
                    appendUnique(indicators, "tag:" + tag);
                }
                return indicators;
            };

            auto emitSeqFinding = [&](BehaviorFinding f) {
                escalateForAutoInit(f, seq.is_auto_init_entrypoint, seq.entrypoint_kind, risk_threshold);
                aggregator.merge(std::move(f));
            };

            bool matched_specific = false;

            if (has_injection_chain) {
                matched_specific = true;
                BehaviorFinding f;
                f.rule_id = "security/command-injection";
                f.title = "Cross-Process Memory Staging and Injection Sequence";
                f.severity = (seq.caller_risk_score >= 80 || has_syscall_chain) ? "critical" : "high";
                f.target_os = resolved_os;
                f.caller = caller;
                f.indicators = makeSeqIndicators();
                appendOsSpecificInjectionTechniques(f.mitre_techniques, resolved_os, tags);
                appendUnique(f.mitre_techniques, "TA0005");
                f.risk_score = std::max<uint32_t>(seq.caller_risk_score, 75);
                f.entropy = seq_entropy;
                f.description = "Detected multi-step behavioral chain consistent with cross-process "
                                "memory allocation, payload staging, and remote execution.";
                emitSeqFinding(std::move(f));
            }

            if (has_rwx_chain) {
                matched_specific = true;
                BehaviorFinding f;
                f.rule_id = "security/rwx-memory";
                f.title = "Executable Memory (RWX / W^X) Staging Sequence";
                f.severity = (seq.caller_risk_score >= 80 || seq_entropy >= entropy_threshold) ? "critical" : "high";
                f.target_os = resolved_os;
                f.caller = caller;
                f.indicators = makeSeqIndicators();
                appendUnique(f.mitre_techniques, "T1055");
                appendUnique(f.mitre_techniques, "T1620");
                appendUnique(f.mitre_techniques, "T1027");
                f.risk_score = std::max<uint32_t>(seq.caller_risk_score, 70);
                f.entropy = seq_entropy;
                f.description = "Detected behavioral sequence allocating or transitioning memory to "
                                "writable-executable (RWX) or W^X permissions for in-memory code staging.";
                emitSeqFinding(std::move(f));
            }

            if (has_dynamic_resolve_chain) {
                matched_specific = true;
                BehaviorFinding f;
                f.rule_id = "security/dynamic-symbol-resolution";
                f.title = "Dynamic API Resolution Coupled with Indirect Invocation";
                f.severity = (seq.caller_risk_score >= 75 || has_high_entropy_chain) ? "critical" : "high";
                f.target_os = resolved_os;
                f.caller = caller;
                f.indicators = makeSeqIndicators();
                appendUnique(f.mitre_techniques, "T1027");
                appendUnique(f.mitre_techniques, "T1106");
                appendUnique(f.mitre_techniques, "T1574");
                f.risk_score = std::max<uint32_t>(seq.caller_risk_score, 65);
                f.entropy = seq_entropy;
                f.description = "Detected runtime symbol resolution followed by indirect dispatch, "
                                "characteristic of import-table hiding and API-hashing loaders.";
                emitSeqFinding(std::move(f));
            }

            if (has_syscall_chain) {
                matched_specific = true;
                BehaviorFinding f;
                f.rule_id = "security/direct-syscall";
                f.title = "Direct or Indirect Syscall Hook-Evasion Sequence";
                f.severity =
                    (has_rwx_chain || has_injection_chain || seq.caller_risk_score >= 75) ? "critical" : "high";
                f.target_os = resolved_os;
                f.caller = caller;
                f.indicators = makeSeqIndicators();
                appendUnique(f.mitre_techniques, "T1106");
                appendUnique(f.mitre_techniques, "T1562");
                appendUnique(f.mitre_techniques, "TA0005");
                f.risk_score = std::max<uint32_t>(seq.caller_risk_score, 75);
                f.entropy = seq_entropy;
                f.description = "Detected direct/indirect syscall or inline assembly transition "
                                "bypassing standard user-mode API hooking boundaries.";
                emitSeqFinding(std::move(f));
            }

            if (has_antidebug_chain) {
                matched_specific = true;
                BehaviorFinding f;
                f.rule_id = "security/anti-analysis-evasion";
                f.title = "Anti-Debug and Environmental Evasion Sequence";
                f.severity = seq.caller_risk_score >= std::max<uint32_t>(70, risk_threshold * 2) ? "high" : "medium";
                f.target_os = resolved_os;
                f.caller = caller;
                f.indicators = makeSeqIndicators();
                appendUnique(f.mitre_techniques, "T1622");
                appendUnique(f.mitre_techniques, "T1497");
                appendUnique(f.mitre_techniques, "T1562");
                f.risk_score = std::max<uint32_t>(seq.caller_risk_score, 50);
                f.entropy = seq_entropy;
                f.description = "Detected anti-debugging, instrumentation-check, or sandbox-evasion "
                                "behavioral sequence.";
                emitSeqFinding(std::move(f));
            }

            if (has_high_entropy_chain && seq.caller_risk_score >= risk_threshold) {
                matched_specific = true;
                BehaviorFinding f;
                f.rule_id = "security/high-entropy-payload";
                f.title = "High-Entropy Obfuscated Payload Sequence";
                f.severity =
                    (seq_entropy >= entropy_threshold + 1.5 || seq.caller_risk_score >= 75) ? "high" : "medium";
                f.target_os = resolved_os;
                f.caller = caller;
                f.indicators = makeSeqIndicators();
                appendUnique(f.mitre_techniques, "T1027");
                appendUnique(f.mitre_techniques, "T1140");
                f.risk_score = std::max<uint32_t>(seq.caller_risk_score, 55);
                f.entropy = seq_entropy;
                f.description = "Detected call sequence operating on high-entropy or obfuscated "
                                "literals/payloads exceeding threshold (" +
                                formatDouble(entropy_threshold) + ").";
                emitSeqFinding(std::move(f));
            }

            const bool is_allocator_bridge =
                caller.find("Allocator") != std::string::npos || caller.find("::realloc(") != std::string::npos;
            const bool has_inttoptr_or_memprot_seq =
                hasAnyToken(tags, {"inttoptr", "memory_protection", "memoryprotection"}) ||
                hasAnyToken(seq.chain, {"inttoptr", "memory_protection", "memoryprotection"});
            const bool has_real_exec_seq =
                has_rwx_chain || has_injection_chain ||
                hasAnyToken(tags, {"rwx", "wx_transition", "exec_mem", "executable", "thread_exec", "remote_thread",
                                   "execution", "shellcode", "code_staging", "tainted_buffer_exec_flow",
                                   "cross_tu_taint_summary"});
            const bool suppress_allocator_seq_risk =
                is_allocator_bridge && has_inttoptr_or_memprot_seq && !has_real_exec_seq && !has_syscall_chain &&
                !has_high_entropy_chain && seq_entropy < entropy_threshold;

            const bool is_delegate_invoke = caller.find("DelegateBase::invokeFunction") != std::string::npos;
            const bool has_delegate_dispatch_indicators =
                hasAnyToken(tags, {"reinterpret_cast", "indirect-call", "indirect_call", "dynamic_resolve_and_invoke",
                                   "fn_ptr_cast", "ir-indirect-call", "ir-resolved-indirect-call"}) ||
                hasAnyToken(seq.chain,
                            {"reinterpret_cast", "indirect-call", "indirect_call", "dynamic_resolve_and_invoke"});
            const bool has_disallowed_delegate_risk =
                has_syscall_chain || has_high_entropy_chain || seq_entropy >= entropy_threshold ||
                hasAnyToken(tags, {"taint", "tainted", "inttoptr", "rwx", "wx_transition", "exec_mem", "executable",
                                   "shellcode", "injection", "entropy", "obfuscat", "xor_decoding", "network",
                                   "socket", "http", "dns", "exfil", "file_write", "filewrite", "filesystem_write",
                                   "write_file", "persistence"}) ||
                hasAnyToken(seq.chain,
                            {"taint", "inttoptr", "socket", "connect", "send", "recv", "http", "fwrite", "CreateFile"});
            const bool suppress_delegate_seq_risk =
                is_delegate_invoke && has_delegate_dispatch_indicators && !has_disallowed_delegate_risk;

            const bool uses_allocator_view =
                hasAnyToken(seq.chain, {"AllocatorView", "SystemMallocAllocator"});
            const bool has_benign_allocator_seq_tags =
                hasAnyToken(tags, {"indirect-call", "indirect_call", "ir-indirect-call", "ir-resolved-indirect-call",
                                   "fn_ptr_cast", "memory_alloc", "memory_allocation", "memset"}) ||
                hasAnyToken(seq.chain, {"indirect-call", "indirect_call", "memset", "FT_New_Library",
                                        "FT_Add_Default_Modules"});
            const bool suppress_allocator_view_seq_risk =
                uses_allocator_view && has_benign_allocator_seq_tags && !has_real_exec_seq &&
                !has_disallowed_delegate_risk && !has_antidebug_chain && !has_dynamic_resolve_chain;

            if (!matched_specific && seq.caller_risk_score >= risk_threshold && !suppress_allocator_seq_risk &&
                !suppress_delegate_seq_risk && !suppress_allocator_view_seq_risk) {
                BehaviorFinding f;
                f.rule_id = "security/elevated-risk-sequence";
                f.title = "Elevated-Risk Behavioral Call Sequence";
                f.severity = severityFromScore(seq.caller_risk_score, risk_threshold);
                f.target_os = resolved_os;
                f.caller = caller;
                f.indicators = makeSeqIndicators();
                appendUnique(f.mitre_techniques, "TA0002");
                f.risk_score = seq.caller_risk_score;
                f.entropy = seq_entropy;
                f.description = "Detected behavioral call sequence exceeding configured risk threshold.";
                emitSeqFinding(std::move(f));
            }
        }


        analyzeCallObservations(aggregator, calls, sequences, resolved_os, risk_threshold, entropy_threshold, dataset);

        std::sort(aggregator.findings.begin(), aggregator.findings.end(),
                  [](const BehaviorFinding &a, const BehaviorFinding &b) {
                      const uint32_t ra = severityRank(a.severity);
                      const uint32_t rb = severityRank(b.severity);
                      if (ra != rb) {
                          return ra > rb;
                      }
                      if (a.risk_score != b.risk_score) {
                          return a.risk_score > b.risk_score;
                      }
                      if (a.rule_id != b.rule_id) {
                          return a.rule_id < b.rule_id;
                      }
                      return a.caller < b.caller;
                  });

        return aggregator.findings;
    }

} // namespace traceql
