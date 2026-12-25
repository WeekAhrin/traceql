#include "traceql_analysis/abi_diff.h"
#include "traceql_interpose/interpose_config.h"
#if !defined(TRACEQL_HAS_CODEGEN_ANALYZER) || TRACEQL_HAS_CODEGEN_ANALYZER
#include "traceql_interpose/interpose_verifier.h"
#endif

#include <filesystem>
#include <fstream>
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

TEST(FixItApplyTest, AppliesNonOverlappingFixItsInPlace) {
    using namespace traceql;

    const std::filesystem::path tmp_cpp =
        std::filesystem::temp_directory_path() / "traceql_fixit_apply_test.cpp";
    {
        std::ofstream out(tmp_cpp);
        out << "for (const auto item : items) {\n"
            << "    use(item);\n"
            << "}\n";
    }

    ProgramReport report;
    PerfFinding pf;
    pf.rule_id = "perf/copy-in-range-for";
    FixItEdit fx;
    fx.file = tmp_cpp.string();
    fx.line = 1;
    fx.find_text = "const auto item";
    fx.replace_text = "const auto &item";
    pf.fixits.push_back(std::move(fx));
    report.perf_findings.push_back(std::move(pf));

    EXPECT_EQ(PerfAnalyzer::applyFixIts(report), 1u);
    std::ifstream in(tmp_cpp);
    std::string first_line;
    std::getline(in, first_line);
    std::error_code ec;
    std::filesystem::remove(tmp_cpp, ec);
    EXPECT_EQ(first_line, "for (const auto &item : items) {");
}

#include <cmath>
#include <cstring>

extern "C" {
void *tq_prov_memset(void *dst, int c, size_t n);
void *tq_prov_memcpy(void *dst, const void *src, size_t n);
void *tq_prov_memmove(void *dst, const void *src, size_t n);
int tq_prov_memcmp(const void *a, const void *b, size_t n);
size_t tq_prov_strlen(const char *s);
size_t tq_prov_strnlen(const char *s, size_t max_len);
int tq_prov_strcmp(const char *a, const char *b);
int tq_prov_strncmp(const char *a, const char *b, size_t n);
double tq_prov_fmod(double x, double y);
double tq_prov_floor(double x);
double tq_prov_ceil(double x);
double tq_prov_round(double x);
long tq_prov_lround(double x);
long long tq_prov_llround(double x);
double tq_prov_trunc(double x);
double tq_prov_rint(double x);
double tq_prov_nearbyint(double x);
double tq_prov_copysign(double x, double y);
double tq_prov_fma(double x, double y, double z);
double tq_prov_sqrt(double x);
double tq_prov_sin(double x);
double tq_prov_cos(double x);
double tq_prov_tan(double x);
double tq_prov_asin(double x);
double tq_prov_acos(double x);
double tq_prov_atan(double x);
double tq_prov_atan2(double y, double x);
double tq_prov_exp(double x);
double tq_prov_exp2(double x);
double tq_prov_log(double x);
double tq_prov_log2(double x);
double tq_prov_log10(double x);
double tq_prov_ldexp(double x, int exp);
double tq_prov_pow(double x, double y);
double tq_prov_sinh(double x);
double tq_prov_cosh(double x);
double tq_prov_tanh(double x);
float tq_prov_fmodf(float x, float y);
float tq_prov_floorf(float x);
float tq_prov_ceilf(float x);
float tq_prov_roundf(float x);
long tq_prov_lroundf(float x);
long long tq_prov_llroundf(float x);
float tq_prov_truncf(float x);
float tq_prov_rintf(float x);
float tq_prov_nearbyintf(float x);
float tq_prov_copysignf(float x, float y);
float tq_prov_fmaf(float x, float y, float z);
float tq_prov_sqrtf(float x);
float tq_prov_sinf(float x);
float tq_prov_cosf(float x);
float tq_prov_tanf(float x);
float tq_prov_asinf(float x);
float tq_prov_acosf(float x);
float tq_prov_atanf(float x);
float tq_prov_atan2f(float y, float x);
float tq_prov_expf(float x);
float tq_prov_exp2f(float x);
float tq_prov_logf(float x);
float tq_prov_log2f(float x);
float tq_prov_log10f(float x);
float tq_prov_ldexpf(float x, int exp);
float tq_prov_powf(float x, float y);
float tq_prov_sinhf(float x);
float tq_prov_coshf(float x);
float tq_prov_tanhf(float x);
void *tq_prov_dl_resolve_slot(void **slot, const char *lib_list, const char *sym_name);
}

TEST(InterposeTest, ParsesLazyDlRulesAndDefaultsResolver) {
    using namespace traceql;

    const std::string_view json = R"({
        "interposition": {
            "enabled": true,
            "rewrites": [
                {
                    "id": "gfx-glx",
                    "from": "glX*",
                    "lib": "libGLX.so.0",
                    "fallbackLibs": ["libGL.so.1"],
                    "mode": "lazy_dl"
                }
            ]
        }
    })";

    InterposeConfig cfg;
    ASSERT_TRUE(cfg.loadFromJsonText(json));
    ASSERT_EQ(cfg.rewrites.size(), 1u);
    const auto *r = cfg.matchCall("glXQueryExtension", "glXQueryExtension");
    ASSERT_NE(r, nullptr);
    EXPECT_EQ(r->mode, InterposeMode::LazyDl);
    EXPECT_EQ(r->to, "tq_prov_dl_resolve_slot");
    EXPECT_EQ(r->library, "libGLX.so.0");
    ASSERT_EQ(r->fallback_libs.size(), 1u);
    EXPECT_EQ(r->fallback_libs[0], "libGL.so.1");
}

TEST(ProvidersTest, VerifiesOptimizedMemAndStrAcrossSizesAndAlignments) {
    // Test memcpy, memset, memcmp across sizes 0..130, 255..260, 1024, 4096, 16384 and offsets 0..15.
    std::vector<unsigned char> src(20000), dst(20000), ref(20000);
    for (size_t i = 0; i < src.size(); ++i) {
        src[i] = static_cast<unsigned char>((i * 73u + 19u) & 0xffu);
    }

    std::vector<size_t> sizes;
    for (size_t n = 0; n <= 130; ++n) sizes.push_back(n);
    for (size_t n = 254; n <= 262; ++n) sizes.push_back(n);
    sizes.push_back(513);
    sizes.push_back(1024);
    sizes.push_back(4095);
    sizes.push_back(4096);
    sizes.push_back(4097);
    sizes.push_back(16384);

    for (size_t n : sizes) {
        const size_t off = n & 15u;
        tq_prov_memset(dst.data() + off, 0xA5, n);
        std::memset(ref.data() + off, 0xA5, n);
        ASSERT_EQ(std::memcmp(dst.data() + off, ref.data() + off, n), 0) << "memset n=" << n;

        tq_prov_memcpy(dst.data() + off, src.data() + ((n * 3u) & 15u), n);
        std::memcpy(ref.data() + off, src.data() + ((n * 3u) & 15u), n);
        ASSERT_EQ(std::memcmp(dst.data() + off, ref.data() + off, n), 0) << "memcpy n=" << n;
        ASSERT_EQ(tq_prov_memcmp(dst.data() + off, ref.data() + off, n), 0) << "memcmp eq n=" << n;

        if (n > 0) {
            const size_t mut = n / 2;
            dst[off + mut] ^= 0x01;
            const int got = tq_prov_memcmp(dst.data() + off, ref.data() + off, n);
            const int exp = std::memcmp(dst.data() + off, ref.data() + off, n);
            ASSERT_EQ((got > 0) - (got < 0), (exp > 0) - (exp < 0)) << "memcmp diff n=" << n;
        }
    }

    // Overlapping forward and backward memmove for sizes 1..512.
    for (size_t n = 1; n <= 512; ++n) {
        if (n > 80 && (n & 7u) != 0) continue;
        std::vector<unsigned char> a(n + 64), b(n + 64);
        for (size_t i = 0; i < a.size(); ++i) a[i] = b[i] = static_cast<unsigned char>((i * 29u + 7u) & 0xffu);
        const size_t shift = (n % 17u) + 1u;
        tq_prov_memmove(a.data() + shift, a.data(), n);
        std::memmove(b.data() + shift, b.data(), n);
        ASSERT_EQ(a, b) << "memmove fwd n=" << n;

        for (size_t i = 0; i < a.size(); ++i) a[i] = b[i] = static_cast<unsigned char>((i * 31u + 3u) & 0xffu);
        tq_prov_memmove(a.data(), a.data() + shift, n);
        std::memmove(b.data(), b.data() + shift, n);
        ASSERT_EQ(a, b) << "memmove bwd n=" << n;
    }

    // strlen, strnlen, strcmp, strncmp across alignments 0..31 and lengths 0..300.
    std::vector<char> sbuf(400, 'x');
    for (size_t off = 0; off < 32; ++off) {
        for (size_t len : {0u, 1u, 3u, 7u, 8u, 15u, 16u, 17u, 31u, 64u, 255u}) {
            sbuf[off + len] = '\0';
            ASSERT_EQ(tq_prov_strlen(sbuf.data() + off), len);
            ASSERT_EQ(tq_prov_strnlen(sbuf.data() + off, len + 10), len);
            if (len > 0) {
                ASSERT_EQ(tq_prov_strnlen(sbuf.data() + off, len - 1), len - 1);
            }
            sbuf[off + len] = 'x';
        }
    }
    EXPECT_EQ(tq_prov_strcmp("traceql_modular", "traceql_modular"), 0);
    EXPECT_LT(tq_prov_strcmp("traceql_a", "traceql_b"), 0);
    EXPECT_GT(tq_prov_strcmp("traceql_z", "traceql_b"), 0);
    EXPECT_EQ(tq_prov_strncmp("traceql_a", "traceql_b", 8), 0);
    EXPECT_LT(tq_prov_strncmp("traceql_a", "traceql_b", 9), 0);
}

TEST(ProvidersTest, VerifiesModularMathFloatAndDoubleAccuracy) {
    // Rounding (double & float).
    for (double x : {-100.7, -3.9, -3.5, -3.2, -0.5, -0.0, 0.0, 0.5, 2.5, 2.6, 3.2, 3.7, 100.1}) {
        EXPECT_DOUBLE_EQ(tq_prov_floor(x), std::floor(x));
        EXPECT_DOUBLE_EQ(tq_prov_ceil(x), std::ceil(x));
        EXPECT_DOUBLE_EQ(tq_prov_round(x), std::round(x));
        EXPECT_DOUBLE_EQ(tq_prov_trunc(x), std::trunc(x));
        EXPECT_DOUBLE_EQ(tq_prov_rint(x), std::rint(x));
        EXPECT_DOUBLE_EQ(tq_prov_nearbyint(x), std::nearbyint(x));
        const float fx = static_cast<float>(x);
        EXPECT_FLOAT_EQ(tq_prov_floorf(fx), std::floor(fx));
        EXPECT_FLOAT_EQ(tq_prov_ceilf(fx), std::ceil(fx));
        EXPECT_FLOAT_EQ(tq_prov_roundf(fx), std::round(fx));
        EXPECT_FLOAT_EQ(tq_prov_truncf(fx), std::trunc(fx));
        EXPECT_FLOAT_EQ(tq_prov_rintf(fx), std::rint(fx));
        EXPECT_FLOAT_EQ(tq_prov_nearbyintf(fx), std::nearbyint(fx));
    }
    EXPECT_DOUBLE_EQ(tq_prov_copysign(3.5, -1.0), -3.5);
    EXPECT_FLOAT_EQ(tq_prov_copysignf(-3.5f, 1.0f), 3.5f);
    EXPECT_DOUBLE_EQ(tq_prov_fma(2.5, 3.0, -1.25), std::fma(2.5, 3.0, -1.25));
    EXPECT_FLOAT_EQ(tq_prov_fmaf(2.5f, 3.0f, -1.25f), std::fma(2.5f, 3.0f, -1.25f));
    EXPECT_EQ(tq_prov_lround(2.6), std::lround(2.6));
    EXPECT_EQ(tq_prov_lround(-3.5), std::lround(-3.5));
    EXPECT_EQ(tq_prov_lroundf(2.6f), std::lround(2.6f));
    EXPECT_EQ(tq_prov_lroundf(-3.5f), std::lround(-3.5f));
    EXPECT_EQ(tq_prov_llround(12345.7), std::llround(12345.7));
    EXPECT_EQ(tq_prov_llroundf(-12345.7f), std::llround(-12345.7f));

    // Exact fmod/fmodf & sqrt/sqrtf.
    EXPECT_NEAR(tq_prov_fmod(7.5, 2.25), std::fmod(7.5, 2.25), 1e-12);
    EXPECT_FLOAT_EQ(tq_prov_fmodf(7.5f, 2.25f), std::fmod(7.5f, 2.25f));
    EXPECT_FLOAT_EQ(tq_prov_fmodf(-1000.75f, 3.125f), std::fmod(-1000.75f, 3.125f));
    EXPECT_NEAR(tq_prov_fmod(123456.75, 0.3), std::fmod(123456.75, 0.3), 1e-11);
    EXPECT_NEAR(tq_prov_sqrt(2.0), std::sqrt(2.0), 1e-13);
    EXPECT_FLOAT_EQ(tq_prov_sqrtf(2.0f), std::sqrt(2.0f));

    // Trig (double & float).
    for (double x : {-25.3, -3.5, -1.2, -0.3, 0.0, 0.4, 1.1, 2.5, 10.7, 50.2}) {
        EXPECT_NEAR(tq_prov_sin(x), std::sin(x), 1e-11);
        EXPECT_NEAR(tq_prov_cos(x), std::cos(x), 1e-11);
        EXPECT_NEAR(tq_prov_atan(x), std::atan(x), 1e-11);
        const float fx = static_cast<float>(x);
        EXPECT_NEAR(tq_prov_sinf(fx), std::sin(fx), 1e-5f);
        EXPECT_NEAR(tq_prov_cosf(fx), std::cos(fx), 1e-5f);
        EXPECT_NEAR(tq_prov_atanf(fx), std::atan(fx), 1e-5f);
    }
    EXPECT_NEAR(tq_prov_tan(0.7), std::tan(0.7), 1e-11);
    EXPECT_NEAR(tq_prov_tanf(0.7f), std::tan(0.7f), 1e-5f);
    EXPECT_NEAR(tq_prov_asin(0.35), std::asin(0.35), 1e-11);
    EXPECT_NEAR(tq_prov_asinf(-0.6f), std::asin(-0.6f), 1e-5f);
    EXPECT_NEAR(tq_prov_acos(0.35), std::acos(0.35), 1e-11);
    EXPECT_NEAR(tq_prov_acos(-0.8), std::acos(-0.8), 1e-11);
    EXPECT_NEAR(tq_prov_acosf(0.35f), std::acos(0.35f), 1e-5f);
    EXPECT_NEAR(tq_prov_atan2(1.5, -2.0), std::atan2(1.5, -2.0), 1e-11);
    EXPECT_NEAR(tq_prov_atan2f(1.5f, -2.0f), std::atan2(1.5f, -2.0f), 1e-5f);

    // exp/exp2/log/log2/log10/pow/ldexp/sinh/cosh/tanh (double & float).
    EXPECT_NEAR(tq_prov_exp(2.3), std::exp(2.3), 1e-10);
    EXPECT_NEAR(tq_prov_exp(-1.7), std::exp(-1.7), 1e-11);
    EXPECT_NEAR(tq_prov_exp2(3.25), std::exp2(3.25), 1e-10);
    EXPECT_NEAR(tq_prov_log(3.14159), std::log(3.14159), 1e-11);
    EXPECT_NEAR(tq_prov_log2(10.5), std::log2(10.5), 1e-11);
    EXPECT_NEAR(tq_prov_log10(1000.0), std::log10(1000.0), 1e-11);
    EXPECT_NEAR(tq_prov_pow(2.5, 3.2), std::pow(2.5, 3.2), 1e-10);
    EXPECT_DOUBLE_EQ(tq_prov_ldexp(1.5, 5), std::ldexp(1.5, 5));
    EXPECT_NEAR(tq_prov_sinh(1.1), std::sinh(1.1), 1e-11);
    EXPECT_NEAR(tq_prov_cosh(1.1), std::cosh(1.1), 1e-11);
    EXPECT_NEAR(tq_prov_tanh(0.75), std::tanh(0.75), 1e-11);

    EXPECT_NEAR(tq_prov_expf(2.3f), std::exp(2.3f), 1e-5f);
    EXPECT_NEAR(tq_prov_expf(-1.7f), std::exp(-1.7f), 1e-6f);
    EXPECT_NEAR(tq_prov_exp2f(3.25f), std::exp2(3.25f), 1e-5f);
    EXPECT_NEAR(tq_prov_logf(3.14159f), std::log(3.14159f), 1e-5f);
    EXPECT_NEAR(tq_prov_log2f(10.5f), std::log2(10.5f), 1e-5f);
    EXPECT_NEAR(tq_prov_log10f(1000.0f), std::log10(1000.0f), 1e-5f);
    EXPECT_NEAR(tq_prov_powf(2.5f, 3.2f), std::pow(2.5f, 3.2f), 1e-4f);
    EXPECT_FLOAT_EQ(tq_prov_ldexpf(1.5f, 5), std::ldexp(1.5f, 5));
    EXPECT_NEAR(tq_prov_sinhf(1.1f), std::sinh(1.1f), 1e-5f);
    EXPECT_NEAR(tq_prov_coshf(1.1f), std::cosh(1.1f), 1e-5f);
    EXPECT_NEAR(tq_prov_tanhf(0.75f), std::tanh(0.75f), 1e-5f);
}

#if !defined(_WIN32)
TEST(ProvidersTest, LazyDlResolvesAndCachesRealLibrarySymbols) {
    void *slot = nullptr;
    using XInitThreadsFn = int (*)();
    void *fn1 = tq_prov_dl_resolve_slot(&slot, "libX11.so.6", "XInitThreads");
    ASSERT_NE(fn1, nullptr);
    EXPECT_EQ(slot, fn1);
    void *fn2 = tq_prov_dl_resolve_slot(&slot, "libX11.so.6", "XInitThreads");
    EXPECT_EQ(fn1, fn2);
    EXPECT_NE(reinterpret_cast<XInitThreadsFn>(fn1)(), 0);
}
#endif
