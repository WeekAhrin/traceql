#pragma once

#include "traceql_base/traceql_config.h"

#include <cstdint>
#include <filesystem>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace traceql {

    /// @brief Classification of declarative IR call-pattern rules.
    enum class IrRuleKind {
        HotAlloc = 0,
        GpuStateChurn,
        GpuSyncStall,
        GpuShaderSubmit,
        LockInLoop,
        AssociativeLookup,
        CustomCallPattern
    };

    /// @brief Declarative IR call-pattern rule used by TraceQLIR without hardcoded project logic.
    struct IrPatternRule {
        std::string id;
        std::string severity;
        std::string category;
        std::string summary;
        std::string message_template;
        IrRuleKind kind{IrRuleKind::CustomCallPattern};
        bool require_loop{false};
        bool require_hot_or_loop{false};
        std::vector<std::string> raw_exact;
        std::vector<std::string> demangled_substrings;
        std::vector<std::string> exclude_substrings;
        std::string backend{"*"};
        TargetDomain domain{TargetDomain::Any};
        std::string target{"*"};
    };

    /// @brief Project-agnostic registry of IR pattern rules, trace zone markers, and hot-function heuristics.
    class RuleRegistry {
    public:
        /// @brief Discovers the external rules directory from override, env var, binary location, cwd, or compile-time default.
        [[nodiscard]] static std::filesystem::path discoverRulesDirectory(std::string_view override_dir = {});

        /// @brief Creates a registry populated from external JSON rule databases in the discovered rules directory.
        [[nodiscard]] static RuleRegistry createDefault();

        /// @brief Loads rules, markers, and heuristics from all `*.json` files in `dir` (alphabetically sorted).
        [[nodiscard]] bool loadFromDirectory(const std::filesystem::path &dir);

        /// @brief Merges declarative overrides and project extensions from `.traceql.json`.
        void mergeFromConfig(const TraceqlConfig &cfg);

        /// @brief Returns the first matching rule of `kind` for the given call site, or nullptr.
        [[nodiscard]] const IrPatternRule *matchCall(IrRuleKind kind, std::string_view raw_name,
                                                     std::string_view demangled_name, uint32_t loop_depth,
                                                     bool is_hot_fn) const noexcept;

        /// @brief Returns true if the callee matches any configured or built-in trace zone marker.
        [[nodiscard]] bool isTraceZoneMarker(std::string_view raw_name,
                                             std::string_view demangled_name) const noexcept;

        /// @brief Returns true if the callee is a known frame-present / swap-buffers API.
        [[nodiscard]] bool isFramePresentCall(std::string_view raw_name,
                                              std::string_view demangled_name) const noexcept;

        /// @brief Returns true if `fn_name` matches generic hot-path names or `cfg.hot_functions`.
        [[nodiscard]] bool isHotFunction(std::string_view fn_name) const noexcept;

        /// @brief Returns true if `raw_name` or `demangled_name` matches configured system prefixes.
        [[nodiscard]] bool isSystemFunction(std::string_view raw_name,
                                            std::string_view demangled_name) const noexcept;

        /// @brief Returns all registered IR pattern rules.
        [[nodiscard]] const std::vector<IrPatternRule> &rules() const noexcept { return rules_; }

        /// @brief Returns declarative SDF/MSDF shader token hints loaded from datasets and config.
        [[nodiscard]] const std::vector<std::string> &shaderSdfTokens() const noexcept { return shader_sdf_tokens_; }

        /// @brief Parses a domain string (`"cpu"`, `"gpu"`, `"cpu-gpu"`, `"any"`).
        [[nodiscard]] static TargetDomain parseDomain(std::string_view s) noexcept;

        /// @brief Returns true if `rule_id` is enabled and active for `(domain, target)` under current config.
        [[nodiscard]] bool isRuleActiveForTargets(std::string_view rule_id, TargetDomain domain,
                                                  std::string_view target = "*") const noexcept;

        /// @brief Returns false if `rule_id` is explicitly set to `"off"` in configuration (exact or wildcard).
        [[nodiscard]] bool isRuleEnabled(std::string_view rule_id) const noexcept;

        /// @brief Returns configured severity override (`"warn"`, `"error"`, `"info"`, etc.), or empty if none.
        [[nodiscard]] std::string_view ruleSeverityOverride(std::string_view rule_id) const noexcept;

        /// @brief Returns true if warnings for `rule_id` should be promoted to errors.
        [[nodiscard]] bool isRuleWarningAsError(std::string_view rule_id) const noexcept;

        /// @brief Computes effective severity for `rule_id` after overrides and `-Werror`/`errorRules` promotion.
        [[nodiscard]] std::string_view effectiveSeverity(std::string_view rule_id,
                                                         std::string_view default_severity) const noexcept;

        /// @brief Returns true if `effective_severity` meets or exceeds the configured `failOn` threshold.
        [[nodiscard]] bool shouldFailBuild(std::string_view effective_severity) const noexcept;

        /// @brief Overrides the severity (or `"off"`) for an exact rule ID or wildcard prefix (e.g. `"abi/*"`).
        void setRuleSeverity(std::string rule_id, std::string severity);

        /// @brief Enables or disables treating all warnings as errors.
        void setWarningsAsErrors(bool enabled);

        /// @brief Sets the minimum severity threshold that fails the build (`"off"`, `"error"`, `"warn"`, `"info"`).
        void setFailOn(std::string level);

        /// @brief Adds a rule ID or wildcard prefix (e.g. `"abi/*"`) to promote warnings to errors.
        void addErrorRule(std::string pattern);

        /// @brief Overrides the target ABI profile list stored in the registry config.
        void setTargetAbis(std::vector<std::string> abis);

        /// @brief Applies named profile overrides from the merged config (case-insensitive). Returns false if not found.
        bool applyProfile(std::string_view profile_name);

        /// @brief Returns the merged project configuration snapshot held by this registry.
        [[nodiscard]] const TraceqlConfig &config() const noexcept { return config_; }

    private:
        TraceqlConfig config_;
        std::vector<IrPatternRule> rules_;
        std::vector<std::string> trace_zone_markers_;
        std::vector<std::string> frame_present_apis_;
        std::vector<std::string> hot_scope_tokens_;
        std::vector<std::string> hot_function_names_;
        std::vector<std::string> system_raw_prefixes_;
        std::vector<std::string> system_demangled_prefixes_;
        std::vector<std::string> shader_sdf_tokens_;
        std::vector<std::string> config_hot_functions_;
        std::unordered_map<std::string, std::string> rule_severities_;
        bool warnings_as_errors_{false};
        std::string fail_on_{"error"};
        std::vector<std::string> error_rules_;

        void appendApisToRule(std::string_view rule_id, const std::vector<std::string> &apis);
    };

} // namespace traceql
