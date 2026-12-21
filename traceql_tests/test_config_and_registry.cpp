#include "traceql_base/rule_registry.h"
#include "traceql_base/traceql_config.h"

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <gtest/gtest.h>
#include <string>
#include <vector>

TEST(TraceqlConfigTest, LoadsHierarchicalV1SchemaAndRuleOverrides) {
    using namespace traceql;
    const std::filesystem::path tmp_dir = std::filesystem::temp_directory_path();
    const std::filesystem::path cfg_path = tmp_dir / "traceql_v1_schema_test.json";

    {
        std::ofstream out(cfg_path, std::ios::binary | std::ios::trunc);
        ASSERT_TRUE(out.is_open());
        out << R"({
            "version": 1,
            "ignore": {
                "paths": ["third_party/", "generated/"],
                "symbols": ["detail::internal_", "mock_"]
            },
            "analysis": {
                "riskThreshold": 55,
                "entropyThreshold": 7.25,
                "minScore": 70,
                "hotFunctions": ["Renderer::drawFrame", "Physics::step"]
            },
            "instrumentation": {
                "autoTrace": true,
                "autoGpu": true,
                "zoneMarkers": ["CustomZoneScoped"]
            },
            "gpu": {
                "backends": ["vulkan", "bgfx"],
                "stateChurnApis": ["customBindPipeline"],
                "syncStallApis": ["customWaitIdle"],
                "shaderSubmitApis": ["customDispatch"]
            },
            "rules": {
                "perf/hot-path-alloc": "off",
                "gpu/state-churn": "error"
            }
        })";
    }

    TraceqlConfig cfg;
    EXPECT_TRUE(cfg.loadFromFile(cfg_path));
    std::error_code ec;
    std::filesystem::remove(cfg_path, ec);

    EXPECT_TRUE(cfg.isPathExcluded("src/third_party/foo.cpp"));
    EXPECT_TRUE(cfg.isPathExcluded("build/generated/types.h"));
    EXPECT_FALSE(cfg.isPathExcluded("src/engine/renderer.cpp"));

    EXPECT_TRUE(cfg.isSymbolExcluded("reflet::detail::internal_helper"));
    EXPECT_TRUE(cfg.isSymbolExcluded("mock_submit"));
    EXPECT_FALSE(cfg.isSymbolExcluded("reflet::Canvas::draw"));

    EXPECT_EQ(cfg.risk_threshold, 55u);
    EXPECT_DOUBLE_EQ(cfg.entropy_threshold, 7.25);
    EXPECT_EQ(cfg.min_score, 70u);
    EXPECT_TRUE(cfg.isHotFunction("Renderer::drawFrame"));
    EXPECT_TRUE(cfg.isHotFunction("Physics::step"));

    EXPECT_TRUE(cfg.auto_trace);
    EXPECT_TRUE(cfg.auto_gpu);
    EXPECT_NE(std::find(cfg.trace_zone_markers.begin(), cfg.trace_zone_markers.end(), "CustomZoneScoped"),
              cfg.trace_zone_markers.end());
    EXPECT_NE(std::find(cfg.gpu_state_churn_apis.begin(), cfg.gpu_state_churn_apis.end(), "customBindPipeline"),
              cfg.gpu_state_churn_apis.end());
    EXPECT_NE(std::find(cfg.gpu_sync_stall_apis.begin(), cfg.gpu_sync_stall_apis.end(), "customWaitIdle"),
              cfg.gpu_sync_stall_apis.end());
    EXPECT_NE(std::find(cfg.gpu_shader_submit_apis.begin(), cfg.gpu_shader_submit_apis.end(), "customDispatch"),
              cfg.gpu_shader_submit_apis.end());

    RuleRegistry registry = RuleRegistry::createDefault();
    registry.mergeFromConfig(cfg);
    EXPECT_TRUE(registry.isTraceZoneMarker("CustomZoneScoped", "CustomZoneScoped"));
    EXPECT_TRUE(registry.isHotFunction("Renderer::drawFrame"));

    // "off" override disables hot-path allocation rule
    EXPECT_EQ(registry.matchCall(IrRuleKind::HotAlloc, "_Znwm", "operator new(unsigned long)", 1, true), nullptr);

    // "error" override updates severity on matched GPU state churn rule
    const IrPatternRule *gpu_rule =
        registry.matchCall(IrRuleKind::GpuStateChurn, "vkCmdBindPipeline", "vkCmdBindPipeline", 1, false);
    ASSERT_NE(gpu_rule, nullptr);
    EXPECT_EQ(gpu_rule->severity, "error");
}

TEST(TraceqlConfigTest, AbiProfilesAndTripleResolution) {
    using namespace traceql;
    const AbiProfile sysv = TraceqlConfig::getAbiProfile("sysv-amd64");
    EXPECT_EQ(sysv.name, "sysv-amd64");
    EXPECT_EQ(sysv.int_regs, 6u);
    EXPECT_EQ(sysv.fp_regs, 8u);
    EXPECT_FALSE(sysv.shared_slots);
    EXPECT_EQ(sysv.max_sret_bytes, 16u);
    EXPECT_TRUE(sysv.counts_this);
    EXPECT_TRUE(sysv.counts_sret);

    const AbiProfile win64 = TraceqlConfig::getAbiProfile("win64");
    EXPECT_EQ(win64.name, "win64");
    EXPECT_EQ(win64.int_regs, 4u);
    EXPECT_EQ(win64.fp_regs, 4u);
    EXPECT_TRUE(win64.shared_slots);
    EXPECT_EQ(win64.max_sret_bytes, 8u);

    const AbiProfile aapcs64 = TraceqlConfig::getAbiProfile("aapcs64");
    EXPECT_EQ(aapcs64.name, "aapcs64");
    EXPECT_EQ(aapcs64.int_regs, 8u);
    EXPECT_EQ(aapcs64.fp_regs, 8u);
    EXPECT_FALSE(aapcs64.shared_slots);
    EXPECT_EQ(aapcs64.max_sret_bytes, 16u);

    TraceqlConfig auto_cfg;
    ASSERT_EQ(auto_cfg.target_abis.size(), 1u);
    EXPECT_EQ(auto_cfg.target_abis[0], "auto");

    const auto linux_abis = auto_cfg.resolveTargetAbis("x86_64-unknown-linux-gnu");
    ASSERT_EQ(linux_abis.size(), 1u);
    EXPECT_EQ(linux_abis[0].name, "sysv-amd64");

    const auto win_abis = auto_cfg.resolveTargetAbis("x86_64-pc-windows-msvc");
    ASSERT_EQ(win_abis.size(), 1u);
    EXPECT_EQ(win_abis[0].name, "win64");

    const auto arm_abis = auto_cfg.resolveTargetAbis("aarch64-apple-darwin");
    ASSERT_EQ(arm_abis.size(), 1u);
    EXPECT_EQ(arm_abis[0].name, "aapcs64");

    // Deduplication preserves first-seen order when "auto" matches an explicit entry.
    auto_cfg.target_abis = {"auto", "sysv-amd64", "win64", "aapcs64", "win64"};
    const auto dedup = auto_cfg.resolveTargetAbis("x86_64-unknown-linux-gnu");
    ASSERT_EQ(dedup.size(), 3u);
    EXPECT_EQ(dedup[0].name, "sysv-amd64");
    EXPECT_EQ(dedup[1].name, "win64");
    EXPECT_EQ(dedup[2].name, "aapcs64");
}

TEST(TraceqlConfigTest, GpuProfilesAndPlatformPairs) {
    using namespace traceql;
    const GpuProfile adreno = TraceqlConfig::getGpuProfile("adreno");
    EXPECT_EQ(adreno.name, "adreno");
    EXPECT_EQ(adreno.vendor, "qualcomm");
    EXPECT_TRUE(adreno.tbdr);
    EXPECT_EQ(adreno.subgroup_size, 64u);
    EXPECT_EQ(adreno.cbuffer_align_bytes, 256u);
    EXPECT_TRUE(adreno.prefers_fp16);
    EXPECT_EQ(adreno.compression, "ubwc");

    const GpuProfile mali = TraceqlConfig::getGpuProfile("mali");
    EXPECT_EQ(mali.name, "mali");
    EXPECT_EQ(mali.vendor, "arm");
    EXPECT_TRUE(mali.tbdr);
    EXPECT_EQ(mali.subgroup_size, 16u);
    EXPECT_EQ(mali.compression, "afbc");

    const GpuProfile immortalis = TraceqlConfig::getGpuProfile("immortalis");
    EXPECT_TRUE(immortalis.tbdr);
    EXPECT_EQ(immortalis.compression, "afbc");

    const GpuProfile apple = TraceqlConfig::getGpuProfile("apple-tbdr");
    EXPECT_TRUE(apple.tbdr);
    EXPECT_EQ(apple.vendor, "apple");

    const GpuProfile rdna = TraceqlConfig::getGpuProfile("amd-rdna");
    EXPECT_FALSE(rdna.tbdr);
    EXPECT_EQ(rdna.compression, "dcc");

    EXPECT_EQ(TraceqlConfig::getGpuProfile("intel-xe").vendor, "intel");
    EXPECT_EQ(TraceqlConfig::getGpuProfile("nvidia").vendor, "nvidia");
    EXPECT_EQ(TraceqlConfig::getGpuProfile("vulkan").name, "vulkan");
    EXPECT_EQ(TraceqlConfig::getGpuProfile("metal").name, "metal");
    EXPECT_EQ(TraceqlConfig::getGpuProfile("d3d12").name, "d3d12");
    EXPECT_EQ(TraceqlConfig::getGpuProfile("bgfx").name, "bgfx");
    EXPECT_EQ(TraceqlConfig::getGpuProfile("opengl").name, "opengl");

    const PlatformPair sd = TraceqlConfig::getPlatformPair("snapdragon-adreno");
    EXPECT_EQ(sd.cpu, "aapcs64");
    EXPECT_EQ(sd.gpu, "adreno");
    EXPECT_EQ(sd.memory_model, "uma");

    const PlatformPair dm = TraceqlConfig::getPlatformPair("dimensity-mali");
    EXPECT_EQ(dm.cpu, "aapcs64");
    EXPECT_EQ(dm.gpu, "mali");
    EXPECT_EQ(dm.memory_model, "uma");

    const PlatformPair as = TraceqlConfig::getPlatformPair("apple-silicon");
    EXPECT_EQ(as.cpu, "aapcs64");
    EXPECT_EQ(as.gpu, "apple-tbdr");
    EXPECT_EQ(as.memory_model, "uma");

    const PlatformPair dw = TraceqlConfig::getPlatformPair("desktop-win64");
    EXPECT_EQ(dw.cpu, "win64");
    EXPECT_EQ(dw.memory_model, "discrete");

    const PlatformPair dl = TraceqlConfig::getPlatformPair("desktop-linux-amd64");
    EXPECT_EQ(dl.cpu, "sysv-amd64");
    EXPECT_EQ(dl.memory_model, "discrete");
}

TEST(TraceqlConfigTest, LoadsTargetsThresholdsAndWerror) {
    using namespace traceql;
    const auto cfg_path = std::filesystem::temp_directory_path() / "traceql_targets_test.json";
    {
        std::ofstream out(cfg_path);
        out << R"({
            "version": 1,
            "targets": {
                "cpu": ["sysv-amd64", "win64", "aapcs64"],
                "gpu": ["vulkan", "adreno", "mali"],
                "domains": ["cpu", "gpu", "cpu-gpu"],
                "pairs": [
                    "snapdragon-adreno",
                    { "name": "desktop-linux", "cpu": "sysv-amd64", "gpu": "vulkan", "memory": "discrete" }
                ]
            },
            "warningsAsErrors": true,
            "failOn": "WARN",
            "errorRules": ["abi/*", "perf/hot-path-alloc"],
            "thresholds": {
                "maxByvalBytes": 32,
                "max_stack_alloca_bytes": 2048,
                "maxHotStackAllocaBytes": 128,
                "maxSretBytes": 8,
                "minPrefetchTripCount": 24,
                "maxSwitchCases": 16,
                "maxMemcpyInLoopBytes": 48,
                "cacheLineBytes": 128,
                "checkColdAbi": true
            }
        })";
    }

    TraceqlConfig cfg;
    EXPECT_TRUE(cfg.loadFromFile(cfg_path));
    std::error_code ec;
    std::filesystem::remove(cfg_path, ec);

    ASSERT_EQ(cfg.target_abis.size(), 3u);
    ASSERT_EQ(cfg.target_gpus.size(), 3u);
    EXPECT_EQ(cfg.gpu_backends.size(), 3u); // synced with legacy gpu_backends
    ASSERT_EQ(cfg.enabled_domains.size(), 3u);
    ASSERT_EQ(cfg.target_pairs.size(), 2u);
    EXPECT_EQ(cfg.target_pairs[0].name, "snapdragon-adreno");
    EXPECT_EQ(cfg.target_pairs[0].memory_model, "uma");
    EXPECT_EQ(cfg.target_pairs[1].name, "desktop-linux");
    EXPECT_EQ(cfg.target_pairs[1].memory_model, "discrete");

    EXPECT_TRUE(cfg.warnings_as_errors);
    EXPECT_EQ(cfg.fail_on, "warn");
    ASSERT_EQ(cfg.error_rules.size(), 2u);

    EXPECT_EQ(cfg.thresholds.max_byval_bytes, 32u);
    EXPECT_EQ(cfg.thresholds.max_stack_alloca_bytes, 2048u);
    EXPECT_EQ(cfg.thresholds.max_hot_stack_alloca_bytes, 128u);
    EXPECT_EQ(cfg.thresholds.max_sret_bytes, 8u);
    EXPECT_EQ(cfg.thresholds.min_prefetch_trip_count, 24u);
    EXPECT_EQ(cfg.thresholds.max_switch_cases, 16u);
    EXPECT_EQ(cfg.thresholds.max_memcpy_in_loop_bytes, 48u);
    EXPECT_EQ(cfg.thresholds.cache_line_bytes, 128u);
    EXPECT_TRUE(cfg.thresholds.check_cold_abi);
}

TEST(TraceqlConfigTest, IsTargetMatchAcrossDomains) {
    using namespace traceql;
    TraceqlConfig cfg;
    cfg.target_abis = {"auto", "win64"};
    cfg.target_gpus = {"vulkan", "adreno"};
    cfg.target_pairs = {TraceqlConfig::getPlatformPair("snapdragon-adreno")};

    EXPECT_TRUE(cfg.isTargetMatch(TargetDomain::Cpu, "sysv-amd64", "x86_64-unknown-linux-gnu"));
    EXPECT_TRUE(cfg.isTargetMatch(TargetDomain::Cpu, "win64", "x86_64-unknown-linux-gnu"));
    EXPECT_FALSE(cfg.isTargetMatch(TargetDomain::Cpu, "aapcs64", "x86_64-unknown-linux-gnu"));
    EXPECT_TRUE(cfg.isTargetMatch(TargetDomain::Cpu, "aapcs64,win64", "x86_64-unknown-linux-gnu"));

    EXPECT_TRUE(cfg.isTargetMatch(TargetDomain::Gpu, "adreno"));
    EXPECT_TRUE(cfg.isTargetMatch(TargetDomain::Gpu, "mali,vulkan"));
    EXPECT_FALSE(cfg.isTargetMatch(TargetDomain::Gpu, "mali,immortalis"));

    EXPECT_TRUE(cfg.isTargetMatch(TargetDomain::CpuGpu, "snapdragon-adreno"));
    EXPECT_TRUE(cfg.isTargetMatch(TargetDomain::CpuGpu, "uma"));
    EXPECT_FALSE(cfg.isTargetMatch(TargetDomain::CpuGpu, "discrete"));

    cfg.enabled_domains = {"cpu"};
    EXPECT_TRUE(cfg.isTargetMatch(TargetDomain::Cpu, "win64"));
    EXPECT_FALSE(cfg.isTargetMatch(TargetDomain::Gpu, "vulkan"));
    EXPECT_FALSE(cfg.isTargetMatch(TargetDomain::CpuGpu, "uma"));
    EXPECT_TRUE(cfg.isTargetMatch(TargetDomain::Any, "*"));
}

TEST(RuleRegistryTest, WildcardAndExactPrecedence) {
    using namespace traceql;
    TraceqlConfig cfg;
    cfg.rule_severities = {
        {"*", "info"},
        {"abi/*", "off"},
        {"abi/win64-sret-over-8b", "error"},
        {"perf/*", "warn"}
    };

    RuleRegistry reg;
    reg.mergeFromConfig(cfg);

    EXPECT_FALSE(reg.isRuleEnabled("abi/sysv-int-arg-spill"));
    EXPECT_EQ(reg.ruleSeverityOverride("abi/sysv-int-arg-spill"), "");

    EXPECT_TRUE(reg.isRuleEnabled("abi/win64-sret-over-8b"));
    EXPECT_EQ(reg.ruleSeverityOverride("abi/win64-sret-over-8b"), "error");

    EXPECT_TRUE(reg.isRuleEnabled("perf/int-div-mod-in-loop"));
    EXPECT_EQ(reg.ruleSeverityOverride("perf/int-div-mod-in-loop"), "warn");

    EXPECT_EQ(reg.ruleSeverityOverride("cache/other"), "info");

    reg.setRuleSeverity("perf/int-div-mod-in-loop", "off");
    EXPECT_FALSE(reg.isRuleEnabled("perf/int-div-mod-in-loop"));
    EXPECT_TRUE(reg.isRuleEnabled("perf/indirect-call-in-loop"));
}

TEST(RuleRegistryTest, DomainQualifiedOverrides) {
    using namespace traceql;
    TraceqlConfig cfg;
    cfg.target_abis = {"sysv-amd64", "win64", "aapcs64"};
    cfg.target_gpus = {"vulkan", "adreno", "mali"};
    cfg.target_pairs = {TraceqlConfig::getPlatformPair("snapdragon-adreno")};
    cfg.rule_severities = {
        {"gpu/*", "off"},
        {"gpu/adreno/*", "warn"},
        {"cpu/abi/*", "off"},
        {"cpu/win64/abi/win64-sret-over-8b", "error"}
    };

    RuleRegistry reg;
    reg.mergeFromConfig(cfg);

    EXPECT_FALSE(reg.isRuleActiveForTargets("mali/afbc-compression-break", TargetDomain::Gpu, "mali"));
    EXPECT_TRUE(reg.isRuleActiveForTargets("adreno/ubwc-compression-break", TargetDomain::Gpu, "adreno"));
    EXPECT_FALSE(reg.isRuleActiveForTargets("abi/sysv-int-arg-spill", TargetDomain::Cpu, "sysv-amd64"));
    EXPECT_TRUE(reg.isRuleActiveForTargets("abi/win64-sret-over-8b", TargetDomain::Cpu, "win64"));
    EXPECT_TRUE(reg.isRuleActiveForTargets("uma/redundant-staging-copy", TargetDomain::CpuGpu, "snapdragon-adreno"));
    EXPECT_FALSE(reg.isRuleActiveForTargets("gpu/per-draw-staging-upload", TargetDomain::CpuGpu, "discrete-pcie"));
}

TEST(RuleRegistryTest, WerrorAndFailOnBehavior) {
    using namespace traceql;
    RuleRegistry reg;
    reg.setFailOn("error");

    EXPECT_EQ(reg.effectiveSeverity("perf/foo", "warn"), "warn");
    EXPECT_FALSE(reg.shouldFailBuild("warn"));
    EXPECT_TRUE(reg.shouldFailBuild("error"));

    reg.addErrorRule("abi/*");
    EXPECT_TRUE(reg.isRuleWarningAsError("abi/win64-shared-slot-spill"));
    EXPECT_FALSE(reg.isRuleWarningAsError("perf/foo"));
    EXPECT_EQ(reg.effectiveSeverity("abi/win64-shared-slot-spill", "warn"), "error");
    EXPECT_EQ(reg.effectiveSeverity("abi/win64-shared-slot-spill", "Medium"), "error");
    EXPECT_EQ(reg.effectiveSeverity("abi/win64-shared-slot-spill", "info"), "info");
    EXPECT_TRUE(reg.shouldFailBuild(reg.effectiveSeverity("abi/win64-shared-slot-spill", "warn")));

    reg.setWarningsAsErrors(true);
    EXPECT_EQ(reg.effectiveSeverity("perf/foo", "warning"), "error");
    EXPECT_EQ(reg.effectiveSeverity("perf/foo", "info"), "info");

    reg.setRuleSeverity("perf/foo", "off");
    EXPECT_EQ(reg.effectiveSeverity("perf/foo", "warn"), "off");
    EXPECT_FALSE(reg.shouldFailBuild("off"));

    reg.setFailOn("warn");
    EXPECT_TRUE(reg.shouldFailBuild("warn"));
    EXPECT_FALSE(reg.shouldFailBuild("info"));

    reg.setFailOn("off");
    EXPECT_FALSE(reg.shouldFailBuild("error"));

    reg.setTargetAbis({"win64"});
    ASSERT_EQ(reg.config().target_abis.size(), 1u);
    EXPECT_EQ(reg.config().target_abis[0], "win64");
}

TEST(TraceqlConfigTest, CustomRuleDomainAndTargetParsing) {
    using namespace traceql;
    const auto cfg_path = std::filesystem::temp_directory_path() / "traceql_custom_domain_test.json";
    {
        std::ofstream out(cfg_path);
        out << R"({
            "customRules": [
                {
                    "id": "adreno/custom-ubwc",
                    "domain": "gpu",
                    "target": ["adreno", "mali"],
                    "match": ["vkCreateImage"]
                },
                {
                    "id": "soc/custom-uma",
                    "domain": "cpu-gpu",
                    "target": "uma",
                    "match": ["vkMapMemory"]
                }
            ]
        })";
    }

    TraceqlConfig cfg;
    EXPECT_TRUE(cfg.loadFromFile(cfg_path));
    std::error_code ec;
    std::filesystem::remove(cfg_path, ec);

    ASSERT_EQ(cfg.custom_rules.size(), 2u);
    EXPECT_EQ(cfg.custom_rules[0].domain, TargetDomain::Gpu);
    EXPECT_EQ(cfg.custom_rules[0].target, "adreno,mali");
    EXPECT_EQ(cfg.custom_rules[1].domain, TargetDomain::CpuGpu);
    EXPECT_EQ(cfg.custom_rules[1].target, "uma");

    RuleRegistry reg;
    reg.mergeFromConfig(cfg);
    bool saw_adreno = false;
    bool saw_uma = false;
    for (const IrPatternRule &r : reg.rules()) {
        if (r.id == "adreno/custom-ubwc") {
            saw_adreno = (r.domain == TargetDomain::Gpu && r.target == "adreno,mali");
        } else if (r.id == "soc/custom-uma") {
            saw_uma = (r.domain == TargetDomain::CpuGpu && r.target == "uma");
        }
    }
    EXPECT_TRUE(saw_adreno);
    EXPECT_TRUE(saw_uma);
}

TEST(TraceqlConfigTest, ValidatesSchemaVersionAndUnknownKeys) {
    using namespace traceql;

    const std::filesystem::path cfg_path =
        std::filesystem::temp_directory_path() / "traceql_schema_warn_test.json";
    {
        std::ofstream out(cfg_path);
        out << R"({
            "$schema": "./schemas/traceql.schema.json",
            "version": 99,
            "warnings_as_errors": true,
            "warrningsAsErrors": true
        })";
    }

    TraceqlConfig cfg;
    EXPECT_TRUE(cfg.loadFromFile(cfg_path));
    std::error_code ec;
    std::filesystem::remove(cfg_path, ec);

    EXPECT_EQ(cfg.config_version, 99);
    EXPECT_TRUE(cfg.warnings_as_errors);
    ASSERT_EQ(cfg.config_warnings.size(), 3u);
    EXPECT_NE(cfg.config_warnings[0].find("newer than supported"), std::string::npos);
    bool saw_deprecated = false;
    bool saw_unknown = false;
    for (const std::string &w : cfg.config_warnings) {
        if (w.find("deprecated") != std::string::npos && w.find("warningsAsErrors") != std::string::npos) {
            saw_deprecated = true;
        }
        if (w.find("warrningsAsErrors") != std::string::npos) {
            saw_unknown = true;
        }
    }
    EXPECT_TRUE(saw_deprecated);
    EXPECT_TRUE(saw_unknown);
}
