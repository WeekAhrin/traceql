#include "traceql_patterns/behavior_rule_internal.h"
#include "traceql_analysis/dataset_loader.h"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <fstream>
#include <iomanip>
#include <nlohmann/json.hpp>
#include <sstream>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>
#include <yaml-cpp/yaml.h>

namespace traceql {
    namespace emitter_detail {

        std::string toLowerAscii(std::string_view input) {
            std::string out;
            out.reserve(input.size());
            for (unsigned char ch : input) {
                out.push_back(static_cast<char>(std::tolower(ch)));
            }
            return out;
        }

        bool containsInsensitive(std::string_view haystack, std::string_view needle) {
            if (needle.empty() || haystack.size() < needle.size()) {
                return false;
            }
            const std::string h = toLowerAscii(haystack);
            const std::string n = toLowerAscii(needle);
            return h.find(n) != std::string::npos;
        }

        bool hasAnyToken(const std::vector<std::string> &items, std::initializer_list<std::string_view> tokens) {
            for (const auto &item : items) {
                for (const auto token : tokens) {
                    if (containsInsensitive(item, token)) {
                        return true;
                    }
                }
            }
            return false;
        }

        bool hasToken(std::string_view value, std::initializer_list<std::string_view> tokens) {
            for (const auto token : tokens) {
                if (containsInsensitive(value, token)) {
                    return true;
                }
            }
            return false;
        }

        void appendUnique(std::vector<std::string> &dst, std::string value) {
            if (value.empty()) {
                return;
            }
            if (std::find(dst.begin(), dst.end(), value) == dst.end()) {
                dst.push_back(std::move(value));
            }
        }

        void appendUniqueAll(std::vector<std::string> &dst, const std::vector<std::string> &src) {
            for (const auto &item : src) {
                appendUnique(dst, item);
            }
        }

        std::string normalizeOs(std::string_view target_os) {
            const std::string lower = toLowerAscii(target_os);
            if (lower == "windows" || lower == "win32" || lower == "win64") {
                return "windows";
            }
            if (lower == "linux" || lower == "posix" || lower == "unix") {
                return "linux";
            }
            if (lower == "android" || lower == "bionic" || lower == "ndk") {
                return "android";
            }
            if (lower.empty() || lower == "auto") {
                return "auto";
            }
            return lower;
        }

        std::string inferOsFromObservations(const std::vector<BehaviorCallObservation> &calls,
                                            const std::vector<BehaviorSequenceObservation> &sequences,
                                            std::string_view requested_os) {
            const std::string norm = normalizeOs(requested_os);
            if (norm != "auto") {
                return norm;
            }

            bool seen_windows = false;
            bool seen_linux = false;
            bool seen_android = false;

            auto checkTag = [&](std::string_view text) {
                if (hasToken(text, {"windows", "win32", "peb", "seh", "veh"})) {
                    seen_windows = true;
                }
                if (hasToken(text, {"android", "bionic", "ndk", "jni", "dalvik", "art"})) {
                    seen_android = true;
                }
                if (hasToken(text, {"linux", "elf", "procfs", "glibc", "musl"})) {
                    seen_linux = true;
                }
            };

            for (const auto &call : calls) {
                checkTag(call.behavior_category);
                for (const auto &tag : call.behavior_tags) {
                    checkTag(tag);
                }
                if (containsInsensitive(call.library, ".dll")) {
                    seen_windows = true;
                } else if (containsInsensitive(call.library, ".so")) {
                    if (!seen_android) {
                        seen_linux = true;
                    }
                }
            }

            for (const auto &seq : sequences) {
                for (const auto &tag : seq.behavior_chain_tags) {
                    checkTag(tag);
                }
            }

            const int count = (seen_windows ? 1 : 0) + (seen_linux ? 1 : 0) + (seen_android ? 1 : 0);
            if (count == 1) {
                if (seen_windows) {
                    return "windows";
                }
                if (seen_android) {
                    return "android";
                }
                if (seen_linux) {
                    return "linux";
                }
            }
            if (seen_android && seen_linux && !seen_windows) {
                return "android";
            }
            return "cross-platform";
        }

        uint32_t severityRank(std::string_view severity) {
            if (severity == "critical") {
                return 4;
            }
            if (severity == "high") {
                return 3;
            }
            if (severity == "medium") {
                return 2;
            }
            return 1;
        }

        std::string severityFromScore(uint32_t score, uint32_t threshold) {
            if (score >= std::max<uint32_t>(85, threshold * 2)) {
                return "critical";
            }
            if (score >= std::max<uint32_t>(65, threshold + 20)) {
                return "high";
            }
            if (score >= threshold) {
                return "medium";
            }
            return "low";
        }

        std::string maxSeverity(std::string_view a, std::string_view b) {
            return severityRank(a) >= severityRank(b) ? std::string(a) : std::string(b);
        }

        std::string escalateSeverityOneTier(std::string_view severity) {
            if (severity == "critical" || severity == "high") {
                return "critical";
            }
            if (severity == "medium") {
                return "high";
            }
            return "medium";
        }

        void escalateForAutoInit(BehaviorFinding &f, bool is_auto_init, std::string_view entrypoint_kind,
                                 uint32_t risk_threshold) {
            if (!is_auto_init || f.risk_score < risk_threshold) {
                return;
            }
            f.risk_score = std::min<uint32_t>(100, f.risk_score + 10);
            f.severity = escalateSeverityOneTier(f.severity);
            appendUnique(f.indicators, entrypoint_kind.empty()
                                           ? std::string("auto_init_entrypoint")
                                           : ("auto_init_entrypoint:" + std::string(entrypoint_kind)));
            appendUnique(f.mitre_techniques, "T1547");
        }

        std::string sarifLevelFromSeverity(std::string_view severity) {
            if (severity == "critical" || severity == "high") {
                return "error";
            }
            if (severity == "medium") {
                return "warning";
            }
            return "note";
        }

        std::string formatDouble(double val) {
            std::ostringstream oss;
            oss << std::fixed << std::setprecision(2) << val;
            return oss.str();
        }

        std::string buildCallIndicator(const BehaviorCallObservation &call) {
            std::ostringstream oss;
            if (!call.file.empty()) {
                oss << call.file << ":" << call.line << " ";
            }
            if (!call.behavior_category.empty()) {
                oss << "[" << call.behavior_category << "] ";
            }
            if (!call.pattern.empty()) {
                oss << call.pattern;
            } else if (!call.symbol.empty()) {
                oss << call.symbol;
            } else if (!call.kind.empty()) {
                oss << call.kind;
            }
            if (call.is_inline_asm) {
                oss << " (inline_asm)";
            }
            if (call.is_indirect_call) {
                oss << " (indirect_call)";
            }
            if (!call.resolved_from_symbol.empty()) {
                oss << " (resolved_from=" << call.resolved_from_symbol << ")";
            }
            return oss.str();
        }

        /// @brief Deterministic FNV-1a-based UUIDv4-formatted identifier for Sigma rules.
        std::string deterministicRuleUuid(std::string_view rule_id, std::string_view caller,
                                          std::string_view target_os) {
            auto fnv1a = [](std::string_view s, uint64_t seed) -> uint64_t {
                uint64_t h = seed;
                for (unsigned char c : s) {
                    h ^= c;
                    h *= 1099511628211ULL;
                }
                return h;
            };

            uint64_t hi = fnv1a(rule_id, 14695981039346656037ULL);
            hi = fnv1a("|", hi);
            hi = fnv1a(caller, hi);

            uint64_t lo = fnv1a(target_os, 14695981039346656037ULL ^ 0x9e3779b97f4a7c15ULL);
            lo = fnv1a("|", lo);
            lo = fnv1a(rule_id, lo);
            lo = fnv1a(caller, lo);

            // Set UUID version 4 and RFC 4122 variant bits.
            hi = (hi & 0xFFFFFFFFFFFF0FFFULL) | 0x0000000000004000ULL;
            lo = (lo & 0x3FFFFFFFFFFFFFFFULL) | 0x8000000000000000ULL;

            char buf[40];
            std::snprintf(buf, sizeof(buf), "%08x-%04x-%04x-%04x-%04x%08x",
                          static_cast<uint32_t>((hi >> 32) & 0xFFFFFFFFU), static_cast<uint32_t>((hi >> 16) & 0xFFFFU),
                          static_cast<uint32_t>(hi & 0xFFFFU), static_cast<uint32_t>((lo >> 48) & 0xFFFFU),
                          static_cast<uint32_t>((lo >> 32) & 0xFFFFU), static_cast<uint32_t>(lo & 0xFFFFFFFFU));
            return std::string(buf);
        }

        std::string formatMitreSigmaTag(std::string_view technique) {
            std::string tag = "attack.";
            for (unsigned char ch : technique) {
                if (ch == ' ') {
                    tag.push_back('_');
                } else {
                    tag.push_back(static_cast<char>(std::tolower(ch)));
                }
            }
            return tag;
        }


        void appendOsSpecificInjectionTechniques(std::vector<std::string> &techniques, std::string_view os,
                                                 const std::vector<std::string> &tags) {
            appendUnique(techniques, "T1055");
            if (os == "windows") {
                if (hasAnyToken(tags, {"hollow"})) {
                    appendUnique(techniques, "T1055.012");
                }
                if (hasAnyToken(tags, {"thread", "hijack"})) {
                    appendUnique(techniques, "T1055.003");
                }
                if (hasAnyToken(tags, {"dll", "module"})) {
                    appendUnique(techniques, "T1055.001");
                }
            } else if (os == "linux" || os == "android") {
                if (hasAnyToken(tags, {"proc_mem", "ptrace"})) {
                    appendUnique(techniques, "T1055.009");
                }
            }
        }

        bool isSuspiciousArgLiteral(std::string_view lit) {
            if (lit.empty()) {
                return false;
            }
            return hasToken(lit, {"/etc/", "/proc/", "/dev/", "hklm", "hkey_", ".exe", "sh ", "bash", "curl", "wget",
                                  "nc ", "python", "base64", "certutil"});
        }

        std::vector<std::string> extractLiteralSymbolCandidates(std::string_view lit) {
            std::vector<std::string> candidates;
            appendUnique(candidates, std::string(lit));

            auto isDelim = [](char c) {
                return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == ';' || c == '|' || c == '&' ||
                       c == '\'' || c == '"' || c == '(' || c == ')';
            };

            size_t pos = 0;
            while (pos < lit.size()) {
                while (pos < lit.size() && isDelim(lit[pos])) {
                    ++pos;
                }
                if (pos >= lit.size()) {
                    break;
                }
                size_t end = pos;
                while (end < lit.size() && !isDelim(lit[end])) {
                    ++end;
                }
                const std::string_view tok = lit.substr(pos, end - pos);
                if (!tok.empty()) {
                    appendUnique(candidates, std::string(tok));
                    const size_t slash = tok.find_last_of("/\\");
                    if (slash != std::string_view::npos && slash + 1 < tok.size()) {
                        appendUnique(candidates, std::string(tok.substr(slash + 1)));
                    }
                }
                pos = end;
            }

            return candidates;
        }

    } // namespace emitter_detail
} // namespace traceql
