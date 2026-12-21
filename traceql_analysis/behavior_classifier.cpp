#include "traceql_analysis/behavior_classifier_internal.h"

#include <algorithm>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

namespace traceql {

    using namespace classifier_detail;


    const char *getBehaviorCategoryName(BehaviorCategory cat) noexcept {
        switch (cat) {
        case BehaviorCategory::Benign:
            return "Benign";
        case BehaviorCategory::MemoryAllocation:
            return "MemoryAllocation";
        case BehaviorCategory::MemoryProtection:
            return "MemoryProtection";
        case BehaviorCategory::DynamicResolution:
            return "DynamicResolution";
        case BehaviorCategory::DirectSyscall:
            return "DirectSyscall";
        case BehaviorCategory::IndirectCall:
            return "IndirectCall";
        case BehaviorCategory::ProcessThreadOp:
            return "ProcessThreadOp";
        case BehaviorCategory::ObfuscatedPayload:
            return "ObfuscatedPayload";
        case BehaviorCategory::AntiDebugOrTiming:
            return "AntiDebugOrTiming";
        case BehaviorCategory::NetworkOrIPC:
            return "NetworkOrIPC";
        case BehaviorCategory::FileOrRegistryIO:
            return "FileOrRegistryIO";
        }
        return "Unknown";
    }

    BehaviorAssessment BehaviorClassifier::classify(const BehaviorFeatures &features) {
        BehaviorAssessment assessment;
        std::vector<std::string> reasons;

        PatternMatch primary;

        if (features.call_kind == "inline_asm") {
            primary = classifyInlineAsm(features, assessment.tags);
        }

        if (!primary.matched) {
            primary = classifyMemoryProtection(features, assessment.tags);
        }
        if (!primary.matched) {
            primary = classifyDynamicResolution(features, assessment.tags);
        }
        if (!primary.matched) {
            primary = classifyProcessThreadOrDebug(features, assessment.tags);
        }
        if (!primary.matched) {
            primary = classifyMemoryAllocation(features, assessment.tags);
        }
        if (!primary.matched) {
            primary = classifyNetworkOrIPC(features, assessment.tags);
        }
        if (!primary.matched) {
            primary = classifyFileOrRegistryIO(features, assessment.tags);
        }
        if (!primary.matched) {
            primary = classifyObfuscatedPayload(features, assessment.tags);
        }

        if (!primary.matched && (features.call_kind == "indirect" || features.resolved_from_symbol)) {
            primary.matched = true;
            primary.category = BehaviorCategory::IndirectCall;
            primary.base_risk = features.resolved_from_symbol ? 70 : 28;
            addTag(assessment.tags, "indirect_call");
            primary.reason = features.resolved_from_symbol
                                 ? "Invokes function pointer obtained from dynamic symbol resolution"
                                 : "Indirect call through function pointer";
        }

        if (primary.matched) {
            assessment.primary_category = primary.category;
            assessment.risk_score = primary.base_risk;
            reasons.push_back(primary.reason);
        } else {
            assessment.primary_category = BehaviorCategory::Benign;
            assessment.risk_score = 0;
            reasons.emplace_back("No anomalous behavioral or structural indicators detected");
        }

        // Secondary risk modifiers & compositional tags.
        if (features.resolved_from_symbol) {
            addTag(assessment.tags, "resolved_symbol_invocation");
            addTag(assessment.tags, "iat_evasion");
            if (assessment.primary_category != BehaviorCategory::IndirectCall) {
                assessment.risk_score += 18;
                reasons.emplace_back("Invoked via dynamically resolved function pointer");
            }
        }

        const double max_ent = computeEffectiveMaxEntropy(features);
        if ((features.has_high_entropy_literal || max_ent >= 6.8) &&
            assessment.primary_category != BehaviorCategory::ObfuscatedPayload &&
            assessment.primary_category != BehaviorCategory::Benign) {
            addTag(assessment.tags, "high_entropy_literal");
            assessment.risk_score += (max_ent >= 7.2 ? 18 : 12);
            reasons.emplace_back("Paired with high-entropy (>= 6.8) literal argument");
        }

        if (features.has_bitwise_xor_loop && assessment.primary_category != BehaviorCategory::ObfuscatedPayload) {
            addTag(assessment.tags, "xor_decoding_loop");
            assessment.risk_score += 15;
            reasons.emplace_back("Paired with bitwise XOR decoding loop");
        }

        if (features.inside_loop && (assessment.primary_category == BehaviorCategory::DirectSyscall ||
                                     assessment.primary_category == BehaviorCategory::AntiDebugOrTiming ||
                                     assessment.primary_category == BehaviorCategory::ObfuscatedPayload)) {
            addTag(assessment.tags, "inside_loop");
            assessment.risk_score += 8;
        }

        if (features.pointer_indirection_depth >= 3) {
            addTag(assessment.tags, "deep_pointer_indirection");
            assessment.risk_score += 10;
        }

        if (features.has_crypto_or_hash_constant) {
            addTag(assessment.tags, "api_hashing");
            addTag(assessment.tags, "crypto_constant");
            for (const auto &tag : features.crypto_hash_tags) {
                if (!tag.empty()) {
                    addTag(assessment.tags, tag);
                }
            }

            if (assessment.primary_category == BehaviorCategory::Benign) {
                if (features.inside_loop || features.pointer_indirection_depth >= 1) {
                    assessment.primary_category = BehaviorCategory::DynamicResolution;
                    assessment.risk_score = 68;
                    reasons.clear();
                    reasons.emplace_back(
                        "Combines cryptographic or API-hashing constant with loop or pointer indirection");
                    if (features.inside_loop) {
                        addTag(assessment.tags, "inside_loop");
                    }
                } else {
                    // Standalone crypto/hash constants without loop or dynamic context stay informational.
                    assessment.risk_score = std::max<uint32_t>(assessment.risk_score, 20);
                    reasons.clear();
                    reasons.emplace_back("Contains standalone cryptographic or hash constant (informational)");
                }
            } else {
                const bool dynamic_or_loop_context =
                    features.inside_loop || assessment.primary_category == BehaviorCategory::DynamicResolution ||
                    assessment.primary_category == BehaviorCategory::IndirectCall ||
                    assessment.primary_category == BehaviorCategory::ObfuscatedPayload;
                if (dynamic_or_loop_context) {
                    assessment.risk_score += 20;
                    reasons.emplace_back("Paired with API-hashing or cryptographic constant");
                    if (features.inside_loop) {
                        addTag(assessment.tags, "inside_loop");
                    }
                }
            }
        }

        if (features.is_auto_init_entrypoint && assessment.primary_category != BehaviorCategory::Benign &&
            assessment.risk_score > 0) {
            addTag(assessment.tags, "auto_init_entrypoint");
            if (!features.entrypoint_kind.empty()) {
                addTag(assessment.tags, features.entrypoint_kind);
            }
            assessment.risk_score += 12;
            reasons.emplace_back("Executed from auto-initialized entrypoint");
        }

        auto clearBenignPlaceholderReason = [&]() {
            if (reasons.size() == 1 && reasons[0] == "No anomalous behavioral or structural indicators detected") {
                reasons.clear();
            }
        };

        if (features.has_stack_string) {
            addTag(assessment.tags, "stack_string_obfuscation");
            const bool paired_with_context = assessment.primary_category == BehaviorCategory::MemoryAllocation ||
                                             assessment.primary_category == BehaviorCategory::MemoryProtection ||
                                             assessment.primary_category == BehaviorCategory::DynamicResolution ||
                                             assessment.primary_category == BehaviorCategory::IndirectCall ||
                                             features.inside_loop || features.has_bitwise_xor_loop ||
                                             features.resolved_from_symbol || features.has_tainted_exec_flow ||
                                             features.pointer_indirection_depth >= 1;
            if (paired_with_context && (assessment.primary_category == BehaviorCategory::Benign ||
                                        assessment.primary_category == BehaviorCategory::ObfuscatedPayload)) {
                assessment.primary_category = BehaviorCategory::ObfuscatedPayload;
                assessment.risk_score = std::max<uint32_t>(
                    assessment.primary_category == BehaviorCategory::Benign ? 0 : assessment.risk_score + 18, 55);
                clearBenignPlaceholderReason();
                reasons.emplace_back("Reconstructed stack-built string paired with loop or dynamic/memory context");
            } else {
                assessment.risk_score += 18;
                clearBenignPlaceholderReason();
                reasons.emplace_back("Constructs or consumes stack-obfuscated string");
            }
        }

        if (features.has_cff_dispatcher) {
            addTag(assessment.tags, "control_flow_flattening");
            const bool paired_with_non_benign_or_entropy =
                assessment.primary_category != BehaviorCategory::Benign || features.has_high_entropy_literal ||
                max_ent >= 6.8 || features.has_bitwise_xor_loop || features.has_stack_string ||
                features.resolved_from_symbol || features.has_tainted_exec_flow;
            if (paired_with_non_benign_or_entropy &&
                (assessment.primary_category == BehaviorCategory::Benign ||
                 assessment.primary_category == BehaviorCategory::ObfuscatedPayload)) {
                assessment.primary_category = BehaviorCategory::ObfuscatedPayload;
                assessment.risk_score = std::max<uint32_t>(assessment.risk_score + 20, 62);
                clearBenignPlaceholderReason();
                reasons.emplace_back(
                    "Control-flow flattening dispatcher paired with obfuscation or entropy indicators");
            } else {
                assessment.risk_score += 20;
                clearBenignPlaceholderReason();
                reasons.emplace_back("Exhibits switch-inside-loop control-flow flattening dispatcher");
            }
        }

        if (features.has_tainted_exec_flow) {
            addTag(assessment.tags, "tainted_buffer_exec_flow");
            assessment.risk_score += 22;
            clearBenignPlaceholderReason();
            reasons.emplace_back("Flows tainted buffer into executable memory or indirect execution sink");
        }

        if (!features.is_system_header && assessment.primary_category != BehaviorCategory::Benign &&
            assessment.primary_category != BehaviorCategory::MemoryAllocation) {
            addTag(assessment.tags, "non_system_header_origin");
        }

        assessment.risk_score = std::min<uint32_t>(100, assessment.risk_score);

        std::ostringstream oss;
        if (!features.caller_function.empty()) {
            oss << "[" << features.caller_function << "] ";
        }
        oss << getBehaviorCategoryName(assessment.primary_category) << ": ";
        for (size_t i = 0; i < reasons.size(); ++i) {
            if (i > 0) {
                oss << "; ";
            }
            oss << reasons[i];
        }
        assessment.rationale = oss.str();

        return assessment;
    }

} // namespace traceql
