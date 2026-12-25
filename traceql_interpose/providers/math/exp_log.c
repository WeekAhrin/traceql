// Modular exp, exp2, log, log2, log10, pow, ldexp, sinh, cosh, tanh provider
// (double + dedicated float32 Estrin kernels, zero libm).

#include "traceql_interpose/provider_kit.h"
#include "traceql_interpose/providers/base/provider_macros.h"
#include "traceql_interpose/providers/math/math_bits.h"

extern double tq_prov_round(double x);
extern double tq_prov_floor(double x);
extern float tq_prov_roundf(float x);
extern float tq_prov_floorf(float x);

static inline double tq_ldexp_int(double x, int k) {
    if (k > 1023) return (x < 0.0) ? -TQ_MATH_INF : TQ_MATH_INF;
    if (k < -1022) return 0.0;
    const uint64_t scale = (uint64_t)(k + 1023) << 52;
    return x * tq_u2d(scale);
}

static inline float tq_ldexpf_int(float x, int k) {
    if (k > 127) return (x < 0.0f) ? -TQ_MATH_INF_F : TQ_MATH_INF_F;
    if (k < -126) return 0.0f;
    const uint32_t scale = (uint32_t)(k + 127) << 23;
    return x * tq_u2f(scale);
}

TQ_NO_BUILTIN TRACEQL_PROVIDER_FN(double, tq_prov_ldexp, double x, int exp) {
    if (TQ_UNLIKELY(x == 0.0 || tq_isnan(x) || tq_isinf(x))) return x;
    return tq_ldexp_int(x, exp);
}

TQ_NO_BUILTIN TRACEQL_PROVIDER_FN(float, tq_prov_ldexpf, float x, int exp) {
    if (TQ_UNLIKELY(x == 0.0f || tq_isnanf(x) || tq_isinff(x))) return x;
    return tq_ldexpf_int(x, exp);
}

// ==================== Double-precision kernels (Estrin) ====================

static double tq_kernel_exp(double r) {
    const double r2 = r * r;
    const double r4 = r2 * r2;
    const double r8 = r4 * r4;
    const double p0 = 1.0 + r;
    const double p1 = 0.5 + r * (1.0 / 6.0);
    const double p2 = (1.0 / 24.0) + r * (1.0 / 120.0);
    const double p3 = (1.0 / 720.0) + r * (1.0 / 5040.0);
    const double p4 = (1.0 / 40320.0) + r * (1.0 / 362880.0);
    const double p5 = (1.0 / 3628800.0) + r * (1.0 / 39916800.0);
    const double p6 = (1.0 / 479001600.0);
    const double lo = (p0 + r2 * p1) + r4 * (p2 + r2 * p3);
    const double hi = (p4 + r2 * p5) + r4 * p6;
    return lo + r8 * hi;
}

TQ_NO_BUILTIN TRACEQL_PROVIDER_FN(double, tq_prov_exp, double x) {
    if (TQ_UNLIKELY(tq_isnan(x))) return TQ_MATH_NAN;
    if (TQ_UNLIKELY(x > 709.78)) return TQ_MATH_INF;
    if (TQ_UNLIKELY(x < -745.13)) return 0.0;
    const double kf = tq_fast_rint(x * TQ_MATH_INV_LN2);
    const int k = (int)kf;
    const double r = (x - kf * TQ_MATH_LN2_HI) - kf * TQ_MATH_LN2_LO;
    return tq_ldexp_int(tq_kernel_exp(r), k);
}

TQ_NO_BUILTIN TRACEQL_PROVIDER_FN(double, tq_prov_exp2, double x) {
    if (TQ_UNLIKELY(tq_isnan(x))) return TQ_MATH_NAN;
    if (TQ_UNLIKELY(x > 1024.0)) return TQ_MATH_INF;
    if (TQ_UNLIKELY(x < -1075.0)) return 0.0;
    const double kf = tq_fast_rint(x);
    const int k = (int)kf;
    const double r = (x - kf) * TQ_MATH_LN2;
    return tq_ldexp_int(tq_kernel_exp(r), k);
}

TQ_NO_BUILTIN TRACEQL_PROVIDER_FN(double, tq_prov_log, double x) {
    if (TQ_UNLIKELY(tq_isnan(x) || x < 0.0)) return TQ_MATH_NAN;
    if (TQ_UNLIKELY(x == 0.0)) return -TQ_MATH_INF;
    if (TQ_UNLIKELY(tq_isinf(x))) return TQ_MATH_INF;
    uint64_t u = tq_d2u(x);
    int e = (int)((u >> 52) & 0x7ffU) - 1023;
    if (TQ_UNLIKELY(e == -1023)) {
        x *= tq_u2d((uint64_t)(54 + 1023) << 52);
        u = tq_d2u(x);
        e = (int)((u >> 52) & 0x7ffU) - 1023 - 54;
    }
    double m = tq_u2d((u & 0x000fffffffffffffULL) | 0x3ff0000000000000ULL);
    if (m > TQ_MATH_SQRT2) {
        m *= 0.5;
        ++e;
    }
    const double t = (m - 1.0) / (m + 1.0);
    const double t2 = t * t;
    const double t4 = t2 * t2;
    const double t8 = t4 * t4;
    const double p0 = (1.0 / 3.0) + t2 * (1.0 / 5.0);
    const double p1 = (1.0 / 7.0) + t2 * (1.0 / 9.0);
    const double p2 = (1.0 / 11.0) + t2 * (1.0 / 13.0);
    const double p3 = (1.0 / 15.0) + t2 * (1.0 / 17.0);
    const double p4 = (1.0 / 19.0) + t2 * (1.0 / 21.0);
    const double s = (p0 + t4 * p1) + t8 * ((p2 + t4 * p3) + t8 * p4);
    return 2.0 * t * (1.0 + t2 * s) + (double)e * TQ_MATH_LN2;
}

TQ_NO_BUILTIN TRACEQL_PROVIDER_FN(double, tq_prov_log2, double x) {
    return tq_prov_log(x) * TQ_MATH_INV_LN2;
}

TQ_NO_BUILTIN TRACEQL_PROVIDER_FN(double, tq_prov_log10, double x) {
    return tq_prov_log(x) * TQ_MATH_INV_LN10;
}

TQ_NO_BUILTIN TRACEQL_PROVIDER_FN(double, tq_prov_pow, double x, double y) {
    if (y == 0.0) return 1.0;
    if (x == 1.0) return 1.0;
    if (TQ_UNLIKELY(tq_isnan(x) || tq_isnan(y))) return TQ_MATH_NAN;
    const int is_int = (y == tq_prov_floor(y)) && (tq_fabs(y) < 1.0e15);
    if (x == 0.0) {
        return (y > 0.0) ? 0.0 : TQ_MATH_INF;
    }
    if (x < 0.0) {
        if (!is_int) return TQ_MATH_NAN;
        const long long iy = (long long)y;
        const double mag = tq_prov_exp(y * tq_prov_log(-x));
        return (iy & 1LL) ? -mag : mag;
    }
    return tq_prov_exp(y * tq_prov_log(x));
}

TQ_NO_BUILTIN TRACEQL_PROVIDER_FN(double, tq_prov_sinh, double x) {
    const double e = tq_prov_exp(x);
    return 0.5 * (e - 1.0 / e);
}

TQ_NO_BUILTIN TRACEQL_PROVIDER_FN(double, tq_prov_cosh, double x) {
    const double e = tq_prov_exp(x);
    return 0.5 * (e + 1.0 / e);
}

TQ_NO_BUILTIN TRACEQL_PROVIDER_FN(double, tq_prov_tanh, double x) {
    if (x > 20.0) return 1.0;
    if (x < -20.0) return -1.0;
    const double e2 = tq_prov_exp(2.0 * x);
    return (e2 - 1.0) / (e2 + 1.0);
}

// ==================== Dedicated float32 kernels (Estrin, no double promotion) ====================

static float tq_kernel_expf(float r) {
    const float r2 = r * r;
    const float r4 = r2 * r2;
    const float p0 = 1.0f + r;
    const float p1 = 0.5f + r * 0.16666667f;
    const float p2 = 0.041666668f + r * 0.008333334f;
    const float p3 = 0.0013888889f + r * 0.0001984127f;
    return (p0 + r2 * p1) + r4 * (p2 + r2 * p3);
}

TQ_NO_BUILTIN TRACEQL_PROVIDER_FN(float, tq_prov_expf, float x) {
    if (TQ_UNLIKELY(tq_isnanf(x))) return TQ_MATH_NAN_F;
    if (TQ_UNLIKELY(x > 88.72f)) return TQ_MATH_INF_F;
    if (TQ_UNLIKELY(x < -103.97f)) return 0.0f;
    const float kf = tq_fast_rintf(x * TQ_MATH_INV_LN2_F);
    const int k = (int)kf;
    const float r = (x - kf * TQ_MATH_LN2_F_HI) - kf * TQ_MATH_LN2_F_LO;
    return tq_ldexpf_int(tq_kernel_expf(r), k);
}

TQ_NO_BUILTIN TRACEQL_PROVIDER_FN(float, tq_prov_exp2f, float x) {
    if (TQ_UNLIKELY(tq_isnanf(x))) return TQ_MATH_NAN_F;
    if (TQ_UNLIKELY(x > 128.0f)) return TQ_MATH_INF_F;
    if (TQ_UNLIKELY(x < -150.0f)) return 0.0f;
    const float kf = tq_fast_rintf(x);
    const int k = (int)kf;
    const float r = (x - kf) * TQ_MATH_LN2_F;
    return tq_ldexpf_int(tq_kernel_expf(r), k);
}

TQ_NO_BUILTIN TRACEQL_PROVIDER_FN(float, tq_prov_logf, float x) {
    if (TQ_UNLIKELY(tq_isnanf(x) || x < 0.0f)) return TQ_MATH_NAN_F;
    if (TQ_UNLIKELY(x == 0.0f)) return -TQ_MATH_INF_F;
    if (TQ_UNLIKELY(tq_isinff(x))) return TQ_MATH_INF_F;
    uint32_t u = tq_f2u(x);
    int e = (int)((u >> 23) & 0xffU) - 127;
    if (TQ_UNLIKELY(e == -127)) {
        x *= tq_u2f((uint32_t)(25 + 127) << 23);
        u = tq_f2u(x);
        e = (int)((u >> 23) & 0xffU) - 127 - 25;
    }
    float m = tq_u2f((u & 0x007fffffU) | 0x3f800000U);
    if (m > TQ_MATH_SQRT2_F) {
        m *= 0.5f;
        ++e;
    }
    const float t = (m - 1.0f) / (m + 1.0f);
    const float t2 = t * t;
    const float t4 = t2 * t2;
    const float p0 = 0.33333334f + t2 * 0.2f;
    const float p1 = 0.14285715f + t2 * 0.11111111f;
    const float s = p0 + t4 * p1;
    return 2.0f * t * (1.0f + t2 * s) + (float)e * TQ_MATH_LN2_F;
}

TQ_NO_BUILTIN TRACEQL_PROVIDER_FN(float, tq_prov_log2f, float x) {
    return tq_prov_logf(x) * TQ_MATH_INV_LN2_F;
}

TQ_NO_BUILTIN TRACEQL_PROVIDER_FN(float, tq_prov_log10f, float x) {
    return tq_prov_logf(x) * TQ_MATH_INV_LN10_F;
}

TQ_NO_BUILTIN TRACEQL_PROVIDER_FN(float, tq_prov_powf, float x, float y) {
    if (y == 0.0f) return 1.0f;
    if (x == 1.0f) return 1.0f;
    if (TQ_UNLIKELY(tq_isnanf(x) || tq_isnanf(y))) return TQ_MATH_NAN_F;
    const int is_int = (y == tq_prov_floorf(y)) && (tq_fabsf(y) < 1.0e7f);
    if (x == 0.0f) {
        return (y > 0.0f) ? 0.0f : TQ_MATH_INF_F;
    }
    if (x < 0.0f) {
        if (!is_int) return TQ_MATH_NAN_F;
        const int iy = (int)y;
        const float mag = tq_prov_expf(y * tq_prov_logf(-x));
        return (iy & 1) ? -mag : mag;
    }
    return tq_prov_expf(y * tq_prov_logf(x));
}

TQ_NO_BUILTIN TRACEQL_PROVIDER_FN(float, tq_prov_sinhf, float x) {
    const float e = tq_prov_expf(x);
    return 0.5f * (e - 1.0f / e);
}

TQ_NO_BUILTIN TRACEQL_PROVIDER_FN(float, tq_prov_coshf, float x) {
    const float e = tq_prov_expf(x);
    return 0.5f * (e + 1.0f / e);
}

TQ_NO_BUILTIN TRACEQL_PROVIDER_FN(float, tq_prov_tanhf, float x) {
    if (x > 10.0f) return 1.0f;
    if (x < -10.0f) return -1.0f;
    const float e2 = tq_prov_expf(2.0f * x);
    return (e2 - 1.0f) / (e2 + 1.0f);
}

#ifdef TRACEQL_PROVIDE_LIBC_SYMBOLS
TQ_NO_BUILTIN double exp(double x)            { return tq_prov_exp(x); }
TQ_NO_BUILTIN double exp2(double x)           { return tq_prov_exp2(x); }
TQ_NO_BUILTIN double log(double x)            { return tq_prov_log(x); }
TQ_NO_BUILTIN double log2(double x)           { return tq_prov_log2(x); }
TQ_NO_BUILTIN double log10(double x)          { return tq_prov_log10(x); }
TQ_NO_BUILTIN double pow(double x, double y)  { return tq_prov_pow(x, y); }
TQ_NO_BUILTIN double ldexp(double x, int e)   { return tq_prov_ldexp(x, e); }
TQ_NO_BUILTIN double sinh(double x)           { return tq_prov_sinh(x); }
TQ_NO_BUILTIN double cosh(double x)           { return tq_prov_cosh(x); }
TQ_NO_BUILTIN double tanh(double x)           { return tq_prov_tanh(x); }
TQ_NO_BUILTIN float expf(float x)             { return tq_prov_expf(x); }
TQ_NO_BUILTIN float exp2f(float x)            { return tq_prov_exp2f(x); }
TQ_NO_BUILTIN float logf(float x)             { return tq_prov_logf(x); }
TQ_NO_BUILTIN float log2f(float x)            { return tq_prov_log2f(x); }
TQ_NO_BUILTIN float log10f(float x)           { return tq_prov_log10f(x); }
TQ_NO_BUILTIN float powf(float x, float y)    { return tq_prov_powf(x, y); }
TQ_NO_BUILTIN float ldexpf(float x, int e)    { return tq_prov_ldexpf(x, e); }
TQ_NO_BUILTIN float sinhf(float x)            { return tq_prov_sinhf(x); }
TQ_NO_BUILTIN float coshf(float x)            { return tq_prov_coshf(x); }
TQ_NO_BUILTIN float tanhf(float x)            { return tq_prov_tanhf(x); }
#endif
