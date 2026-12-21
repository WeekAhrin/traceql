#pragma once

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace traceql {

    /// @brief High-level target domain for separating CPU, GPU, and CPU-GPU SoC rules.
    enum class TargetDomain {
        Any = 0,
        Cpu,
        Gpu,
        CpuGpu
    };

    /// @brief Hardware or backend profile for GPU-specific performance rules.
    struct GpuProfile {
        std::string name;
        std::string vendor;
        bool tbdr{false};
        uint32_t subgroup_size{32};
        uint32_t cbuffer_align_bytes{256};
        bool prefers_fp16{false};
        std::string compression{"none"}; ///< "ubwc", "afbc", "dcc", or "none"
    };

    /// @brief Binding between a CPU ABI, GPU profile, and memory model for SoC / platform-pair rules.
    struct PlatformPair {
        std::string name;
        std::string cpu;
        std::string gpu;
        std::string memory_model{"discrete"}; ///< "uma" or "discrete"
    };

    /// @brief Declarative custom rule entry parsed from `.traceql.json` (`rules` array).
    struct CustomRuleConfig {
        std::string id;
        std::string kind;
        std::string severity;
        std::string category;
        std::string summary;
        std::string message_template;
        TargetDomain domain{TargetDomain::Any};
        std::string target{"*"};
        bool require_loop{false};
        bool require_hot_or_loop{false};
        std::vector<std::string> raw_exact;
        std::vector<std::string> demangled_substrings;
        std::vector<std::string> exclude_substrings;
    };

    /// @brief Calling-convention register and sret budget profile for ABI checks.
    struct AbiProfile {
        std::string name;
        uint32_t int_regs{6};
        uint32_t fp_regs{8};
        bool shared_slots{false};
        uint32_t max_sret_bytes{16};
        bool counts_this{true};
        bool counts_sret{true};
    };

    /// @brief Configurable numeric thresholds for IR/AST performance and ABI checks.
    struct ThresholdsConfig {
        uint32_t max_byval_bytes{64};
        uint32_t max_stack_alloca_bytes{4096};
        uint32_t max_hot_stack_alloca_bytes{256};
        uint32_t max_sret_bytes{16};
        uint32_t min_prefetch_trip_count{16};
        uint32_t max_switch_cases{32};
        uint32_t max_memcpy_in_loop_bytes{64};
        uint32_t cache_line_bytes{64};
        uint32_t auto_trace_min_blocks{3};
        uint32_t pointer_chasing_high_loads{3};
        uint32_t unhinted_loop_branches_warn{4};
        uint32_t unhinted_loop_branches_high{6};
        uint32_t abi_overflow_high_args{3};
        uint32_t struct_padding_warn_bytes{16};
        uint32_t struct_padding_high_bytes{32};
        uint32_t security_warn_risk_score{60};
        bool check_cold_abi{false};
    };

    /// @brief Configurable exponential-decay scoring parameters for standalone and aggregate reports.
    struct ScoringConfig {
        double decay_factor{0.35};
        double weight_critical{8.0};
        double weight_high{4.0};
        double weight_medium{1.5};
        double weight_low{0.25};
        double weight_info{0.0};
    };

    /// @brief Per-profile overrides (e.g. `debug`, `release`, `relwithdebinfo`, `ci`).
    struct ProfileOverride {
        std::optional<bool> auto_trace;
        std::optional<bool> auto_gpu;
        std::optional<bool> warnings_as_errors;
        std::optional<std::string> fail_on;
        std::vector<std::string> error_rules;
        std::unordered_map<std::string, std::string> rule_severities;
        std::vector<std::string> enabled_domains;
    };

    /// @brief Project-level configuration loaded from `.traceql.json` (or `.traceql`).
    struct TraceqlConfig {
        std::vector<std::string> exclude_paths;
        std::vector<std::string> exclude_symbols;
        std::vector<std::string> hot_functions;
        std::vector<std::string> target_abis{"auto"};
        std::vector<std::string> target_gpus;
        std::vector<PlatformPair> target_pairs;
        std::vector<std::string> enabled_domains;
        std::vector<std::string> trace_zone_markers;
        std::vector<std::string> frame_present_apis;
        std::vector<std::string> gpu_backends;
        std::vector<std::string> gpu_state_churn_apis;
        std::vector<std::string> gpu_sync_stall_apis;
        std::vector<std::string> gpu_shader_submit_apis;
        std::vector<std::string> hot_alloc_apis;
        std::vector<std::string> shader_sdf_tokens;
        std::unordered_map<std::string, std::string> rule_severities;
        std::vector<CustomRuleConfig> custom_rules;
        ThresholdsConfig thresholds;
        ScoringConfig scoring;
        std::string rules_dir;
        bool auto_trace{false};
        bool auto_gpu{false};
        bool warnings_as_errors{false};
        std::string fail_on{"error"};
        std::vector<std::string> error_rules;
        std::unordered_map<std::string, ProfileOverride> profiles;
        static constexpr int kMaxSupportedConfigVersion = 1;

        int config_version{1};
        std::vector<std::string> config_warnings;
        uint32_t risk_threshold{40};
        double entropy_threshold{6.8};
        uint32_t min_score{0};

        /// @brief Parses a domain string (`"cpu"`, `"gpu"`, `"cpu-gpu"`, `"any"`).
        [[nodiscard]] static TargetDomain parseDomain(std::string_view s) noexcept;

        /// @brief Returns the canonical lowercase name for `domain`.
        [[nodiscard]] static std::string_view domainName(TargetDomain domain) noexcept;

        /// @brief Returns true if `name` is a recognized CPU target ABI or microarchitecture token.
        [[nodiscard]] static bool isKnownCpuTarget(std::string_view name) noexcept;

        /// @brief Returns the built-in ABI profile for `name` (`"sysv-amd64"`, `"win64"`, `"aapcs64"`).
        [[nodiscard]] static AbiProfile getAbiProfile(std::string_view name);

        /// @brief Returns the built-in GPU profile for `name`.
        [[nodiscard]] static GpuProfile getGpuProfile(std::string_view name);

        /// @brief Returns the built-in SoC / platform pair profile for `name`.
        [[nodiscard]] static PlatformPair getPlatformPair(std::string_view name);

        /// @brief Resolves `target_abis` (expanding `"auto"` from an LLVM target triple) into deduplicated profiles.
        [[nodiscard]] std::vector<AbiProfile> resolveTargetAbis(std::string_view triple) const;

        /// @brief Returns true if `(domain, target)` matches `enabled_domains` and `targets.{cpu,gpu,pairs}`.
        [[nodiscard]] bool isTargetMatch(TargetDomain domain, std::string_view target,
                                         std::string_view triple = {}) const noexcept;

        /// @brief Applies named profile overrides from `profiles` (case-insensitive). Returns false if not found.
        bool applyProfile(std::string_view profile_name);

        /// @brief Loads configuration from a JSON file. Returns false if unreadable or invalid JSON.
        [[nodiscard]] bool loadFromFile(const std::filesystem::path &path);

        /// @brief Walks up parent directories from `start_dir` looking for `.traceql.json` or `.traceql`.
        [[nodiscard]] static TraceqlConfig discoverAndLoad(const std::filesystem::path &start_dir,
                                                           std::filesystem::path *found_path = nullptr);

        /// @brief Returns true if `path` is a system header path or matches `exclude_paths`.
        [[nodiscard]] bool isPathExcluded(std::string_view path) const noexcept;
        [[nodiscard]] static bool isGeneratedPath(std::string_view path,
                                                  std::string_view project_build_dir = {}) noexcept;

        /// @brief Returns true if `sym` matches any pattern in `exclude_symbols`.
        [[nodiscard]] bool isSymbolExcluded(std::string_view sym) const noexcept;

        /// @brief Returns true if `fn_name` matches any pattern in `hot_functions`.
        [[nodiscard]] bool isHotFunction(std::string_view fn_name) const noexcept;

        /// @brief Returns true if `path` is a standard OS/toolchain system path (`/usr/`, `/lib/`, `/include/c++/`).
        [[nodiscard]] static bool isSystemPath(std::string_view path) noexcept;
    };

} // namespace traceql
