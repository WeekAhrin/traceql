#include "test_helpers.h"
#include "traceql_analysis/perf_analyzer.h"
#include "traceql_base/rule_registry.h"
#include "traceql_base/suppression.h"
#if !defined(TRACEQL_HAS_CODEGEN_ANALYZER) || TRACEQL_HAS_CODEGEN_ANALYZER
#include "traceql_codegen/codegen_analyzer.h"
#include "traceql_codegen/codegen_deps.h"
#include "traceql_patterns/call_pattern.h"
#endif
#if !defined(TRACEQL_HAS_GPU_ANALYZER) || TRACEQL_HAS_GPU_ANALYZER
#include "traceql_shader/shader_analyzer.h"
#endif

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <gtest/gtest.h>
#include <string>
#include <vector>

using traceql::test::buildSyntheticFragmentSpirv;
using traceql::test::hasPerfRule;

TEST(SuppressionIndexTest, InlineDirectivesWildcardsAndStringSafety) {
    using namespace traceql;
    SuppressionIndex idx;
    const std::string_view src =
        "// traceql-ignore-file: perf/file-wide\n"
        "int a = 0; // traceql-ignore: abi/*, perf/same-line -- intentional\n"
        "// traceql-ignore-next-line: cache/false-sharing-risk\n"
        "int b = 0;\n"
        "const char *s = \"// traceql-ignore: perf/not-suppressed\";\n"
        "int c = 0; /* traceql-ignore: gpu/state-churn */\n";

    idx.parseContent("engine/demo.cpp", src);
    EXPECT_EQ(idx.suppressedFileCount(), 1u);

    // File-wide suppression
    EXPECT_TRUE(idx.isSuppressed("engine/demo.cpp", 1, "perf/file-wide"));
    EXPECT_TRUE(idx.isSuppressed("engine/demo.cpp", 99, "perf/file-wide"));
    EXPECT_TRUE(idx.isSuppressed("./engine/demo.cpp", 5, "perf/file-wide"));

    // Same-line + wildcard
    EXPECT_TRUE(idx.isSuppressed("engine/demo.cpp", 2, "abi/win64-sret-over-8b"));
    EXPECT_TRUE(idx.isSuppressed("engine/demo.cpp", 2, "perf/same-line"));
    EXPECT_FALSE(idx.isSuppressed("engine/demo.cpp", 3, "perf/same-line"));

    // Next-line
    EXPECT_TRUE(idx.isSuppressed("engine/demo.cpp", 4, "cache/false-sharing-risk"));
    EXPECT_FALSE(idx.isSuppressed("engine/demo.cpp", 3, "cache/false-sharing-risk"));

    // Comment inside string literal must be ignored
    EXPECT_FALSE(idx.isSuppressed("engine/demo.cpp", 5, "perf/not-suppressed"));

    // Block comment
    EXPECT_TRUE(idx.isSuppressed("engine/demo.cpp", 6, "gpu/state-churn"));
    EXPECT_FALSE(idx.isSuppressed("engine/demo.cpp", 6, "gpu/sync-stall"));
}

#if !defined(TRACEQL_HAS_GPU_ANALYZER) || TRACEQL_HAS_GPU_ANALYZER
TEST(ShaderAnalyzerTest, SpirvFragmentDiscardFp32AndLocalArray) {
    using namespace traceql;
    RuleRegistry rules;
    const std::vector<uint8_t> spv = buildSyntheticFragmentSpirv();

    EXPECT_EQ(ShaderAnalyzer::detectFormat("test.spv", spv), ShaderFormat::Spirv);
    const ShaderAnalysisResult res = ShaderAnalyzer::analyzeBuffer(spv, ShaderFormat::Spirv, "frag.spv", rules);

    EXPECT_EQ(res.stats.format, ShaderFormat::Spirv);
    EXPECT_TRUE(res.stats.uses_discard);
    EXPECT_GE(res.stats.fp32_ops, 8u);
    EXPECT_TRUE(hasPerfRule(res.findings, "mali/early-zs-discard-break"));
    EXPECT_TRUE(hasPerfRule(res.findings, "adreno/fp32-alu-pressure"));
    EXPECT_TRUE(hasPerfRule(res.findings, "adreno/shader-wave-occupancy-risk"));
}

TEST(ShaderAnalyzerTest, GlslCommentsIgnoredAndDiscardDetected) {
    using namespace traceql;
    RuleRegistry rules;

    const std::string comment_only =
        "#version 450\n"
        "// discard; inside line comment\n"
        "/* discard; inside block comment */\n"
        "void main() { gl_FragColor = vec4(1.0); }\n";
    const std::vector<uint8_t> comment_bytes(comment_only.begin(), comment_only.end());
    const ShaderAnalysisResult clean =
        ShaderAnalyzer::analyzeBuffer(comment_bytes, ShaderFormat::Glsl, "clean.frag", rules);
    EXPECT_FALSE(clean.stats.uses_discard);
    EXPECT_FALSE(hasPerfRule(clean.findings, "mali/early-zs-discard-break"));

    const std::string with_discard =
        "#version 450\n"
        "void main() {\n"
        "    if (gl_FragCoord.x < 0.0) discard;\n"
        "    gl_FragColor = vec4(1.0);\n"
        "}\n";
    const std::vector<uint8_t> discard_bytes(with_discard.begin(), with_discard.end());
    const ShaderAnalysisResult flagged =
        ShaderAnalyzer::analyzeBuffer(discard_bytes, ShaderFormat::Glsl, "cutout.frag", rules);
    EXPECT_TRUE(flagged.stats.uses_discard);
    EXPECT_TRUE(hasPerfRule(flagged.findings, "mali/early-zs-discard-break"));
}

TEST(ShaderAnalyzerTest, MetalSimdgroupAndBgfxWrappedSpirv) {
    using namespace traceql;
    RuleRegistry rules;

    const std::string msl =
        "#include <metal_stdlib>\n"
        "using namespace metal;\n"
        "kernel void reduce(device float* buf [[buffer(0)]], uint tid [[thread_position_in_grid]]) {\n"
        "    float v = simd_sum(buf[tid]);\n"
        "    if ((tid % 32) == 0) buf[tid] = v;\n"
        "}\n";
    const std::vector<uint8_t> msl_bytes(msl.begin(), msl.end());
    const ShaderAnalysisResult msl_res =
        ShaderAnalyzer::analyzeBuffer(msl_bytes, ShaderFormat::Metal, "reduce.metal", rules);
    EXPECT_TRUE(hasPerfRule(msl_res.findings, "metal/simdgroup-assumption"));

    // Minimal bgfx compiled fragment shader container ("FSH\x0B") wrapping SPIR-V payload.
    const std::vector<uint8_t> spv = buildSyntheticFragmentSpirv();
    std::vector<uint8_t> bgfx = {'F', 'S', 'H', 0x0B, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
    bgfx.insert(bgfx.end(), spv.begin(), spv.end());
    EXPECT_EQ(ShaderAnalyzer::detectFormat("fs_test.bin", bgfx), ShaderFormat::BgfxBinary);
    const ShaderAnalysisResult bgfx_res =
        ShaderAnalyzer::analyzeBuffer(bgfx, ShaderFormat::BgfxBinary, "fs_test.bin", rules);
    EXPECT_TRUE(bgfx_res.stats.uses_discard);
    EXPECT_TRUE(hasPerfRule(bgfx_res.findings, "mali/early-zs-discard-break"));
}
#endif

#if !defined(TRACEQL_HAS_CODEGEN_ANALYZER) || TRACEQL_HAS_CODEGEN_ANALYZER
TEST(CodegenAnalyzerTest, X86JccBoundaryWin64SpillAndVzeroupper) {
    using namespace traceql;
    RuleRegistry rules;
    rules.setTargetAbis({"sysv-amd64", "win64", "x86-microarch"});

    const std::string disasm =
        "0000000000001000 <hotAvxFunc>:\n"
        "    1000: c5 f8 29 74 24 20            vmovaps %xmm6, 0x20(%rsp)\n"
        "    1006: c5 fc 58 c1                  vaddps %ymm1, %ymm0, %ymm0\n"
        "    101e: 74 04                        je 0x1024\n"
        "    1024: c3                           retq\n";

    const CodegenAnalysisResult res =
        CodegenAnalyzer::analyzeDisassembly(disasm, "libreflet.so", rules, {}, 4096);
    ASSERT_EQ(res.functions.size(), 1u);
    EXPECT_EQ(res.functions[0].name, "hotAvxFunc");
    EXPECT_GE(res.functions[0].jcc_boundary_hits, 1u);
    EXPECT_GE(res.functions[0].xmm_callee_spills, 1u);
    EXPECT_TRUE(res.functions[0].uses_ymm_zmm);
    EXPECT_FALSE(res.functions[0].has_vzeroupper);

    EXPECT_TRUE(hasPerfRule(res.findings, "x86/jcc-32b-boundary"));
    EXPECT_TRUE(hasPerfRule(res.findings, "abi/win64-xmm-callee-save-spill-asm"));
    EXPECT_TRUE(hasPerfRule(res.findings, "x86/vzeroupper-missing-asm"));
}

TEST(CodegenAnalyzerTest, Arm64LlscAndIcacheBloatThreshold) {
    using namespace traceql;
    RuleRegistry rules;
    rules.setTargetAbis({"aapcs64", "arm64-microarch"});

    const std::string arm_disasm =
        "0000000000002000 <atomicInc>:\n"
        "    2000: 885ffc08    ldaxr w8, [x0]\n"
        "    2004: 11000508    add   w8, w8, #1\n"
        "    2008: 8809fc08    stlxr w9, w8, [x0]\n"
        "    200c: 35ffffa9    cbnz  w9, 0x2000\n"
        "    2010: d65f03c0    ret\n";

    // Use a tiny max_icache_bytes threshold (8) so cache/icache-bloat-asm fires too.
    const CodegenAnalysisResult res =
        CodegenAnalyzer::analyzeDisassembly(arm_disasm, "libreflet_arm64.so", rules, {}, 8);
    ASSERT_EQ(res.functions.size(), 1u);
    EXPECT_GE(res.functions[0].llsc_ops, 2u);
    EXPECT_TRUE(hasPerfRule(res.findings, "arm64/llsc-atomic-asm"));
    EXPECT_TRUE(hasPerfRule(res.findings, "cache/icache-bloat-asm"));
}

TEST(CodegenAnalyzerTest, ParsesReadelfDepsAndReconcilesAstCalls) {
    using namespace traceql;

    const std::string_view readelf_txt =
        "Dynamic section at offset 0x2000 contains 2 entries:\n"
        " 0x0000000000000001 (NEEDED)             Shared library: [libc.so.6]\n"
        " 0x0000000000000001 (NEEDED)             Shared library: [libm.so.6]\n"
        "Symbol table '.dynsym' contains 4 entries:\n"
        "   Num:    Value          Size Type    Bind   Vis      Ndx Name\n"
        "     1: 0000000000000000     0 FUNC    GLOBAL DEFAULT  UND malloc@GLIBC_2.2.5 (2)\n"
        "     2: 0000000000000000     0 FUNC    GLOBAL DEFAULT  UND sin@GLIBC_2.2.5 (3)\n"
        "     3: 0000000000001234    42 FUNC    GLOBAL DEFAULT   14 localFn\n";

    const BinaryDependencyInfo deps = parseReadelfDeps(readelf_txt);
    ASSERT_EQ(deps.needed_libs.size(), 2u);
    EXPECT_EQ(deps.needed_libs[0], "libc.so.6");
    EXPECT_EQ(deps.needed_libs[1], "libm.so.6");
    ASSERT_EQ(deps.imported_symbols.size(), 2u);
    EXPECT_EQ(deps.imported_symbols[0], "malloc");
    EXPECT_EQ(deps.imported_symbols[1], "sin");

    CallPatternRecord rec_malloc;
    rec_malloc.symbol = "malloc";
    rec_malloc.library = "libc.so.6";
    rec_malloc.source_file = "app.cpp";
    rec_malloc.line = 12;

    CallPatternRecord rec_inline;
    rec_inline.symbol = "size";
    rec_inline.library = "header-inline (c++)";

    CallPatternRecord rec_static;
    rec_static.symbol = "helperFromStaticLib";
    rec_static.library = "libhelper.a";

    const ReconciledDepsResult reconciled =
        reconcileExternalDeps({rec_malloc, rec_inline, rec_static}, deps);
    ASSERT_EQ(reconciled.confirmed.size(), 1u);
    EXPECT_EQ(reconciled.confirmed[0].symbol, "malloc");
    ASSERT_EQ(reconciled.eliminated_in_link.size(), 1u);
    EXPECT_EQ(reconciled.eliminated_in_link[0].symbol, "helperFromStaticLib");
    ASSERT_EQ(reconciled.binary_only.size(), 1u);
    EXPECT_EQ(reconciled.binary_only[0], "sin");

    // Verify ldd parsing and per-library grouping (including unused lib detection).
    const std::string_view ldd_txt =
        "\tlinux-vdso.so.1 (0x00007fff12340000)\n"
        "\tlibc.so.6 => /lib64/libc.so.6 (0x00007f0000000000)\n"
        "\tlibm.so.6 => /lib64/libm.so.6 (0x00007f0000200000)\n";
    const auto ldd_paths = parseLddPaths(ldd_txt);
    ASSERT_EQ(ldd_paths.size(), 2u);
    EXPECT_EQ(ldd_paths.at("libc.so.6"), "/lib64/libc.so.6");

    BinaryDependencyInfo grouped = deps;
    grouped.needed_libs.push_back("libunused.so.1");
    grouped.imported_symbols.push_back("__gmon_start__");
    const std::unordered_map<std::string, std::string> sym_to_lib = {
        {"malloc", "libc.so.6"},
        {"sin", "libm.so.6"},
    };
    groupImportsByLibrary(grouped, ldd_paths, sym_to_lib);
    ASSERT_EQ(grouped.libs_by_name.size(), 3u);
    EXPECT_EQ(grouped.libs_by_name[0].soname, "libc.so.6");
    EXPECT_EQ(grouped.libs_by_name[0].resolved_path, "/lib64/libc.so.6");
    ASSERT_EQ(grouped.libs_by_name[0].symbols.size(), 1u);
    EXPECT_EQ(grouped.libs_by_name[0].symbols[0], "malloc");
    ASSERT_EQ(grouped.unused_libs.size(), 1u);
    EXPECT_EQ(grouped.unused_libs[0], "libunused.so.1");
    ASSERT_EQ(grouped.unresolved_imports.size(), 1u);
    EXPECT_EQ(grouped.unresolved_imports[0], "__gmon_start__");

    // Verify project vs external classification using a build directory prefix.
    grouped.libs_by_name[0].resolved_path = "/tmp/myproj/build/libproj.so";
    grouped.libs_by_name[1].resolved_path = "/lib64/libm.so.6";
    classifyLibOrigins(grouped, "/tmp/myproj/build");
    EXPECT_EQ(grouped.libs_by_name[0].origin, DepOrigin::ProjectShared);
    EXPECT_EQ(grouped.libs_by_name[1].origin, DepOrigin::External);
    EXPECT_EQ(grouped.project_lib_count, 1u);
    EXPECT_EQ(grouped.external_lib_count, 2u);

    // Verify Windows PE import table parser (llvm-objdump -p format).
    const std::string_view pe_txt =
        "The Import Tables:\n"
        "    DLL Name: KERNEL32.dll\n"
        "    vma:  Hint/Ord Member-Name Bound-To\n"
        "    1234  0123  VirtualAlloc\n"
        "    1238  0456  GetProcAddress\n"
        "    DLL Name: msvcrt.dll\n"
        "    2000  0012  malloc\n";
    const BinaryDependencyInfo pe_deps = parsePeDeps(pe_txt);
    ASSERT_EQ(pe_deps.needed_libs.size(), 2u);
    EXPECT_EQ(pe_deps.needed_libs[0], "KERNEL32.dll");
    EXPECT_EQ(pe_deps.needed_libs[1], "msvcrt.dll");
    ASSERT_EQ(pe_deps.imported_symbols.size(), 3u);
    EXPECT_EQ(pe_deps.libs_by_name[0].symbols.size(), 2u);
    EXPECT_EQ(pe_deps.libs_by_name[1].symbols[0], "malloc");

    // Verify structured JSON serialization for CI --emit-report.
    const std::string deps_json = formatBinaryDepsJson(grouped, reconciled);
    EXPECT_NE(deps_json.find("\"project_lib_count\": 1"), std::string::npos);
    EXPECT_NE(deps_json.find("\"external_lib_count\": 2"), std::string::npos);
    EXPECT_NE(deps_json.find("\"unused_libs\""), std::string::npos);
    EXPECT_NE(deps_json.find("\"libunused.so.1\""), std::string::npos);
}
#endif

TEST(PerfAnalyzerProfileTest, LoadsPerfReportAndProfDataAndRanksFindings) {
    using namespace traceql;

    const std::string_view perf_txt =
        "# Samples: 10K of event 'cycles'\n"
        "  24.50%   2450  app  app  [.] Frame::draw\n"
        "   3.10%    310  app  app  [.] coldHelper\n";
    const auto perf_hotspots = PerfAnalyzer::loadPerfReportText(perf_txt);
    ASSERT_EQ(perf_hotspots.size(), 2u);
    EXPECT_EQ(perf_hotspots[0].function_name, "Frame::draw");
    EXPECT_GT(perf_hotspots[0].total_ns, perf_hotspots[1].total_ns);

    const std::string_view prof_txt =
        "computeHot\n"
        "# Func Hash:\n"
        "12345\n"
        "# Num Counters:\n"
        "2\n"
        "# Counter Values:\n"
        "50000\n"
        "1200\n";
    const auto prof_hotspots = PerfAnalyzer::loadProfDataText(prof_txt);
    ASSERT_EQ(prof_hotspots.size(), 1u);
    EXPECT_EQ(prof_hotspots[0].function_name, "computeHot");
    EXPECT_EQ(prof_hotspots[0].calls, 50000u);

    ProgramReport report;
    PerfFinding f_cold;
    f_cold.rule_id = "perf/test-cold";
    f_cold.function_or_type = "unusedFn";
    f_cold.impact_score = 40;
    PerfFinding f_hot;
    f_hot.rule_id = "perf/test-hot";
    f_hot.function_or_type = "Frame::draw";
    f_hot.impact_score = 35;
    report.perf_findings = {f_cold, f_hot};

    PerfAnalyzer::applyRuntimeHotspots(report, perf_hotspots);
    ASSERT_EQ(report.perf_findings.size(), 2u);
    EXPECT_EQ(report.perf_findings[0].function_or_type, "Frame::draw");
    EXPECT_EQ(report.perf_findings[0].impact_score, 50u);
}
