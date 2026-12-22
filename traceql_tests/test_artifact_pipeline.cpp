#include "traceql_analysis/crypto_constants.h"
#include "traceql_artifact/artifact_builtins.h"
#include "traceql_artifact/artifact_pipeline.h"

#include <filesystem>
#include <fstream>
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

    TEST(ArtifactPipelineTest, GeneratesCycloneDxSbomAndDetectsSizeRegression) {
        const std::filesystem::path dir = std::filesystem::temp_directory_path() / "traceql_sbom_sizediff_test";
        std::filesystem::create_directories(dir);
        const std::filesystem::path sbom_path = dir / "app.cdx.json";
        const std::filesystem::path base_path = dir / "size.json";

        ArtifactContext ctx;
        ctx.artifact_path = (dir / "demo_app").string();
        ctx.format = "elf";
        ctx.arch = "x86-64";
        ctx.size_bytes = 10000;
        ctx.sha256 = "deadbeef";
        ctx.sections.push_back({".text", 2000});
        ResolvedLibDeps lib;
        lib.soname = "libc.so.6";
        lib.origin = DepOrigin::External;
        lib.symbols = {"printf", "malloc"};
        ctx.deps.libs_by_name.push_back(std::move(lib));

        const BuiltinPassResult sbom_res = runBuiltinArtifactPass("sbom", ctx, nlohmann::json{{"output", sbom_path.string()}});
        EXPECT_TRUE(sbom_res.ok);
        std::ifstream sifs(sbom_path);
        const nlohmann::json bom = nlohmann::json::parse(sifs);
        EXPECT_EQ(bom["bomFormat"], "CycloneDX");
        EXPECT_EQ(bom["specVersion"], "1.5");
        ASSERT_EQ(bom["components"].size(), 1u);
        EXPECT_EQ(bom["components"][0]["name"], "libc.so.6");

        const BuiltinPassResult w_res =
            runBuiltinArtifactPass("size-diff", ctx, nlohmann::json{{"baseline", base_path.string()}, {"writeBaseline", true}});
        EXPECT_TRUE(w_res.ok);

        ctx.size_bytes = 14000;
        ctx.sections[0].size_bytes = 3500;
        const BuiltinPassResult d_res = runBuiltinArtifactPass(
            "size-diff", ctx,
            nlohmann::json{{"baseline", base_path.string()}, {"maxDeltaBytes", 1024}, {"maxTextDeltaBytes", 512}});
        EXPECT_FALSE(d_res.ok);
        EXPECT_EQ(d_res.findings.size(), 2u);
        EXPECT_EQ(d_res.findings[0].rule_id, "artifact/size-regression");

        std::filesystem::remove_all(dir);
    }

    TEST(ArtifactPipelineTest, ChecksCrossPlatformAlignmentAndMixedStl) {
        ArtifactContext ctx;
        ctx.artifact_path = "libapp.so";
        ctx.format = "elf";
        ctx.alignment.probed = true;
        ctx.alignment.min_load_align = 4096;
        ctx.alignment.source = "elf-pt-load";
        ctx.deps.needed_libs = {"libc++_shared.so", "libstdc++.so.6"};

        const BuiltinPassResult fail_res =
            runBuiltinArtifactPass("alignment", ctx, nlohmann::json{{"profile", "android-16k"}});
        EXPECT_FALSE(fail_res.ok);
        ASSERT_EQ(fail_res.findings.size(), 2u);
        EXPECT_EQ(fail_res.findings[0].rule_id, "artifact/load-align-too-small");
        EXPECT_EQ(fail_res.findings[1].rule_id, "artifact/mixed-stl");

        ctx.alignment.min_load_align = 16384;
        ctx.deps.needed_libs = {"libc++_shared.so"};
        const BuiltinPassResult ok_res =
            runBuiltinArtifactPass("alignment", ctx, nlohmann::json{{"profile", "android-16k"}});
        EXPECT_TRUE(ok_res.ok);
        EXPECT_TRUE(ok_res.findings.empty());

        ctx.format = "pe";
        ctx.alignment.source = "pe-section";
        ctx.alignment.min_load_align = 4096;
        ctx.alignment.file_align = 300; // not power of two
        const BuiltinPassResult pe_res =
            runBuiltinArtifactPass("alignment", ctx, nlohmann::json{{"minAlign", 4096}});
        EXPECT_FALSE(pe_res.ok);
        ASSERT_EQ(pe_res.findings.size(), 1u);
        EXPECT_EQ(pe_res.findings[0].rule_id, "artifact/pe-invalid-file-align");
    }

    TEST(ArtifactPipelineTest, CryptoFinderDetectsKnownConstants) {
        EXPECT_EQ(identifyKnownCryptoConstant(0x100000001b3ULL), "FNV1a-64-Prime");
        EXPECT_EQ(identifyKnownCryptoConstant(0xedb88320ULL), "CRC32-IEEE");
        EXPECT_TRUE(identifyKnownCryptoConstant(0x12345678ULL).empty());

        const std::vector<uint8_t> blob = {0x00, 0x00, 0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5,
                                           0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76, 0x00, 0x00,
                                           0xb3, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00};
        const auto hits = scanCryptoConstants(blob);
        ASSERT_GE(hits.size(), 2u);
        bool saw_aes = false;
        bool saw_fnv = false;
        for (const auto &h : hits) {
            if (h.name == "AES-SBox") saw_aes = true;
            if (h.name == "FNV1a-64-Prime") saw_fnv = true;
        }
        EXPECT_TRUE(saw_aes);
        EXPECT_TRUE(saw_fnv);
    }

} // namespace traceql::test
