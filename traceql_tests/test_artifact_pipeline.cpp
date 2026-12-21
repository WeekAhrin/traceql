#include "traceql_artifact/artifact_builtins.h"
#include "traceql_artifact/artifact_pipeline.h"

#include <gtest/gtest.h>
#include <nlohmann/json.hpp>

namespace traceql::test {

    TEST(ArtifactPipelineTest, BuiltinSizeBudgetAndHardening) {
        ArtifactContext ctx;
        ctx.artifact_path = "demo_app";
        ctx.format = "elf";
        ctx.size_bytes = 2048;
        ctx.sections.push_back({".text", 1024});
        ctx.sections.push_back({".rodata", 256});
        ctx.security.probed = true;
        ctx.security.pie = true;
        ctx.security.nx = true;
        ctx.security.partial_relro = true;
        ctx.security.full_relro = false;
        ctx.security.stack_canary = true;

        const BuiltinPassResult sz_fail =
            runBuiltinArtifactPass("size-budget", ctx, nlohmann::json{{"maxTextBytes", 512}});
        EXPECT_FALSE(sz_fail.ok);
        ASSERT_EQ(sz_fail.findings.size(), 1u);
        EXPECT_EQ(sz_fail.findings[0].rule_id, "artifact/text-budget-exceeded");

        const BuiltinPassResult sz_ok =
            runBuiltinArtifactPass("size-budget", ctx, nlohmann::json{{"maxTextBytes", 2048}});
        EXPECT_TRUE(sz_ok.ok);

        const BuiltinPassResult hard_fail =
            runBuiltinArtifactPass("hardening", ctx, nlohmann::json{{"require", {"pie", "nx", "full_relro"}}});
        EXPECT_FALSE(hard_fail.ok);
        ASSERT_EQ(hard_fail.findings.size(), 1u);
        EXPECT_EQ(hard_fail.findings[0].rule_id, "artifact/hardening-missing-full_relro");
    }

    TEST(ArtifactPipelineTest, ParsesStagesAndProfilesFromJson) {
        const nlohmann::json cfg_json = nlohmann::json::parse(R"({
          "enabled": true,
          "passes": [
            {"use": "hardening", "stage": "verify", "require": ["pie"]},
            {"name": "sign", "kind": "command", "cmd": ["true", "{artifact}"], "stage": "transform", "profiles": ["release"]},
            {"name": "smoke", "kind": "command", "cmd": ["true"], "stage": "test"}
          ]
        })");
        const ArtifactPipelineConfig cfg = ArtifactPipelineConfig::parseFromJson(cfg_json);
        EXPECT_TRUE(cfg.enabled);
        ASSERT_EQ(cfg.passes.size(), 3u);
        EXPECT_EQ(cfg.passes[0].stage, ArtifactStage::Verify);
        EXPECT_EQ(cfg.passes[1].stage, ArtifactStage::Transform);
        EXPECT_EQ(cfg.passes[2].stage, ArtifactStage::Test);
        EXPECT_EQ(cfg.passes[1].profiles.size(), 1u);
        EXPECT_EQ(cfg.passes[1].profiles[0], "release");
    }

} // namespace traceql::test
