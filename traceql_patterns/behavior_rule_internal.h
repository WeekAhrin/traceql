#pragma once

#include "traceql_patterns/behavior_rule_emitter.h"

#include <cstdint>
#include <initializer_list>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace traceql::emitter_detail {

    std::string toLowerAscii(std::string_view input);
    bool containsInsensitive(std::string_view haystack, std::string_view needle);
    bool hasAnyToken(const std::vector<std::string> &items, std::initializer_list<std::string_view> tokens);
    bool hasToken(std::string_view value, std::initializer_list<std::string_view> tokens);
    void appendUnique(std::vector<std::string> &dst, std::string value);
    void appendUniqueAll(std::vector<std::string> &dst, const std::vector<std::string> &src);
    std::string normalizeOs(std::string_view target_os);
    std::string inferOsFromObservations(const std::vector<BehaviorCallObservation> &calls,
                                        const std::vector<BehaviorSequenceObservation> &sequences,
                                        std::string_view target_os);
    uint32_t severityRank(std::string_view severity);
    std::string severityFromScore(uint32_t score, uint32_t threshold);
    std::string maxSeverity(std::string_view a, std::string_view b);
    std::string escalateSeverityOneTier(std::string_view severity);
    void escalateForAutoInit(BehaviorFinding &f, bool is_auto_init, std::string_view entrypoint_kind,
                             uint32_t risk_threshold);
    std::string sarifLevelFromSeverity(std::string_view severity);
    std::string formatDouble(double val);
    std::string buildCallIndicator(const BehaviorCallObservation &call);
    std::string deterministicRuleUuid(std::string_view rule_id, std::string_view caller,
                                      std::string_view target_os);
    std::string formatMitreSigmaTag(std::string_view technique);
    void appendOsSpecificInjectionTechniques(std::vector<std::string> &techniques, std::string_view os,
                                             const std::vector<std::string> &tags);
    bool isSuspiciousArgLiteral(std::string_view lit);
    std::vector<std::string> extractLiteralSymbolCandidates(std::string_view lit);

        struct FindingAggregator {
            std::unordered_map<std::string, size_t> index_by_key;
            std::vector<BehaviorFinding> findings;

            void merge(BehaviorFinding candidate) {
                const std::string key = candidate.rule_id + "\n" + candidate.caller;
                auto it = index_by_key.find(key);
                if (it == index_by_key.end()) {
                    index_by_key.emplace(key, findings.size());
                    findings.push_back(std::move(candidate));
                    return;
                }
                BehaviorFinding &existing = findings[it->second];
                existing.severity = maxSeverity(existing.severity, candidate.severity);
                existing.risk_score = std::max(existing.risk_score, candidate.risk_score);
                existing.entropy = std::max(existing.entropy, candidate.entropy);
                if (existing.file.empty() && !candidate.file.empty()) {
                    existing.file = candidate.file;
                    existing.line = candidate.line;
                    existing.column = candidate.column;
                } else if (existing.line == 0 && candidate.line > 0) {
                    existing.line = candidate.line;
                    existing.column = candidate.column;
                }
                appendUniqueAll(existing.indicators, candidate.indicators);
                appendUniqueAll(existing.mitre_techniques, candidate.mitre_techniques);
            }
        };


    void analyzeCallObservations(FindingAggregator &aggregator,
                                 const std::vector<BehaviorCallObservation> &calls,
                                 const std::vector<BehaviorSequenceObservation> &sequences,
                                 const std::string &resolved_os,
                                 uint32_t risk_threshold,
                                 double entropy_threshold,
                                 const DatasetLoader *dataset);

} // namespace traceql::emitter_detail
