#include "traceql_analysis/abi_diff.h"
#include "traceql_interpose/interpose_config.h"
#if !defined(TRACEQL_HAS_CODEGEN_ANALYZER) || TRACEQL_HAS_CODEGEN_ANALYZER
#include "traceql_interpose/interpose_verifier.h"
#endif

#include <gtest/gtest.h>

TEST(InterposeTest, ParsesDirectProxyAndTableRulesAndMatchesOverloads) {
    using namespace traceql;

    const std::string_view json = R"({
        "interposition": {
            "enabled": true,
            "rewrites": [
                {
                    "id": "math-sin",
                    "from": "sin",
                    "to": "my_sin_proxy",
                    "provider": "runtime/math.cpp",
                    "mode": "proxy",
                    "prependArgs": [ { "type": "i32", "value": 7 } ],
                    "argMap": [0],
                    "appendArgs": [ null ]
                },
                {
                    "id": "overload-int",
                    "from": "_Z7computei",
                    "to": "my_compute_i",
                    "mode": "direct"
                },
                {
                    "id": "vk-dispatch",
                    "from": "vk*",
                    "to": "g_vk_table_slot",
                    "mode": "table"
                }
            ],
            "verify": {
                "forbidLibs": ["libm.so.*"],
                "forbidSymbols": ["sin", "cos*"],
                "requireSymbols": ["my_sin_proxy"],
                "severity": "error"
            }
        }
    })";

    InterposeConfig cfg;
    ASSERT_TRUE(cfg.loadFromJsonText(json));
    ASSERT_EQ(cfg.rewrites.size(), 3u);

    const auto *r_sin = cfg.matchCall("sin", "sin");
    ASSERT_NE(r_sin, nullptr);
    EXPECT_EQ(r_sin->mode, InterposeMode::Proxy);
    EXPECT_EQ(r_sin->to, "my_sin_proxy");
    ASSERT_EQ(r_sin->prepend_args.size(), 1u);
    EXPECT_EQ(r_sin->prepend_args[0].value, 7);
    ASSERT_EQ(r_sin->append_args.size(), 1u);
    EXPECT_EQ(r_sin->append_args[0].kind, InterposeArgSpec::Kind::NullPtr);

    // Exact mangled C++ overload matches only int overload, not double overload.
    EXPECT_NE(cfg.matchCall("_Z7computei", "compute(int)"), nullptr);
    EXPECT_EQ(cfg.matchCall("_Z7computed", "compute(double)"), nullptr);

    // Wildcard dispatch table match.
    const auto *r_vk = cfg.matchCall("vkCreateInstance", "vkCreateInstance");
    ASSERT_NE(r_vk, nullptr);
    EXPECT_EQ(r_vk->mode, InterposeMode::Table);
}

#if !defined(TRACEQL_HAS_CODEGEN_ANALYZER) || TRACEQL_HAS_CODEGEN_ANALYZER
TEST(InterposeTest, VerifiesForbiddenLibsSymbolsAndRequiredProvider) {
    using namespace traceql;

    InterposeVerifyConfig verify;
    verify.forbid_libs = {"libm.so.*"};
    verify.forbid_symbols = {"sin"};
    verify.require_symbols = {"my_sin_proxy"};
    verify.severity = "error";

    // Failing binary: still links libm.so.6, imports sin, missing my_sin_proxy.
    BinaryDependencyInfo bad_deps;
    bad_deps.tool_available = true;
    bad_deps.needed_libs = {"libc.so.6", "libm.so.6"};
    bad_deps.imported_symbols = {"printf", "sin@GLIBC_2.2.5"};
    const auto bad_findings = verifyBinaryInterposition(verify, bad_deps, "app", {"main"});
    ASSERT_EQ(bad_findings.size(), 3u);
    EXPECT_EQ(bad_findings[0].rule_id, "interpose/forbidden-lib");
    EXPECT_EQ(bad_findings[1].rule_id, "interpose/forbidden-symbol");
    EXPECT_EQ(bad_findings[2].rule_id, "interpose/missing-symbol");

    // Passing binary: libm.so.6 & sin removed, my_sin_proxy linked.
    BinaryDependencyInfo good_deps;
    good_deps.tool_available = true;
    good_deps.needed_libs = {"libc.so.6"};
    good_deps.imported_symbols = {"printf"};
    const auto good_findings = verifyBinaryInterposition(verify, good_deps, "app", {"main", "my_sin_proxy"});
    EXPECT_TRUE(good_findings.empty());
}
#endif

TEST(AbiDiffTest, DetectsBreakingSizeAndPaddingDrift) {
    using namespace traceql;

    StructLayoutMetric base_s;
    base_s.name = "Vertex";
    base_s.size_bytes = 32;
    base_s.align_bytes = 8;
    base_s.padding_bytes = 4;
    base_s.field_count = 3;

    StructLayoutMetric cur_s = base_s;
    cur_s.size_bytes = 40;
    cur_s.padding_bytes = 8;

    const auto drift = checkAbiLayoutDrift({base_s}, {cur_s}, "abi_base.json");
    ASSERT_EQ(drift.size(), 1u);
    EXPECT_EQ(drift[0].rule_id, "abi/layout-drift");
    EXPECT_EQ(drift[0].severity, PerfSeverity::Critical);
    EXPECT_NE(drift[0].detail.find("32B->40B"), std::string::npos);

    // Clean comparison yields zero findings.
    EXPECT_TRUE(checkAbiLayoutDrift({base_s}, {base_s}, "abi_base.json").empty());
}
