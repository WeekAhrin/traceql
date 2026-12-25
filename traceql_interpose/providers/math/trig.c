// Modular trig provider: sin, cos, tan, asin, acos, atan, atan2 (double + dedicated float32).
// Uses Cody-Waite range reduction by pi/2 and Estrin polynomials for ILP — zero libm.

#include "traceql_interpose/provider_kit.h"
#include "traceql_interpose/providers/base/provider_macros.h"
#include "traceql_interpose/providers/math/math_bits.h"

extern double tq_prov_round(double x);
extern double tq_prov_sqrt(double x);
extern float tq_prov_roundf(float x);
extern float tq_prov_sqrtf(float x);

// ==================== Double-precision kernels (Estrin) ====================

static double tq_kernel_sin(double r) {
    const double r2 = r * r;
    const double r4 = r2 * r2;
    const double r8 = r4 * r4;
    const double p0 = (-1.0 / 6.0) + r2 * (1.0 / 120.0);
    const double p1 = (-1.0 / 5040.0) + r2 * (1.0 / 362880.0);
    const double p2 = (-1.0 / 39916800.0) + r2 * (1.0 / 6227020800.0);
    const double p3 = (-1.0 / 1307674368000.0);
    const double p = (p0 + r4 * p1) + r8 * (p2 + r4 * p3);
    return r + (r * r2) * p;
}

static double tq_kernel_cos(double r) {
    const double r2 = r * r;
    const double r4 = r2 * r2;
    const double r8 = r4 * r4;
    const double p0 = (-0.5) + r2 * (1.0 / 24.0);
    const double p1 = (-1.0 / 720.0) + r2 * (1.0 / 40320.0);
    const double p2 = (-1.0 / 3628800.0) + r2 * (1.0 / 479001600.0);
    const double p3 = (1.0 / 87178291200.0);
    const double p = (p0 + r4 * p1) + r8 * (p2 + r4 * p3);
    return 1.0 + r2 * p;
}

static inline double tq_reduce_hpi(double x, int *quad) {
    const double n = tq_fast_rint(x * TQ_MATH_INV_HPI);
    *quad = (int)((long long)n & 3LL);
    return (x - n * TQ_MATH_HALF_PI_1) - n * TQ_MATH_HALF_PI_2;
}

TQ_NO_BUILTIN TRACEQL_PROVIDER_FN(double, tq_prov_sin, double x) {
    if (TQ_UNLIKELY(tq_isnan(x) || tq_isinf(x))) return TQ_MATH_NAN;
    int q = 0;
    const double r = tq_reduce_hpi(x, &q);
    switch (q) {
        case 0:  return  tq_kernel_sin(r);
        case 1:  return  tq_kernel_cos(r);
        case 2:  return -tq_kernel_sin(r);
        default: return -tq_kernel_cos(r);
    }
}

TQ_NO_BUILTIN TRACEQL_PROVIDER_FN(double, tq_prov_cos, double x) {
    if (TQ_UNLIKELY(tq_isnan(x) || tq_isinf(x))) return TQ_MATH_NAN;
    int q = 0;
    const double r = tq_reduce_hpi(x, &q);
    switch (q) {
        case 0:  return  tq_kernel_cos(r);
        case 1:  return -tq_kernel_sin(r);
        case 2:  return -tq_kernel_cos(r);
        default: return  tq_kernel_sin(r);
    }
}

TQ_NO_BUILTIN TRACEQL_PROVIDER_FN(double, tq_prov_tan, double x) {
    if (TQ_UNLIKELY(tq_isnan(x) || tq_isinf(x))) return TQ_MATH_NAN;
    int q = 0;
    const double r = tq_reduce_hpi(x, &q);
    const double s = tq_kernel_sin(r);
    const double c = tq_kernel_cos(r);
    return (q & 1) ? (-c / s) : (s / c);
}

static double tq_kernel_atan_small(double x) {
    const double x2 = x * x;
    const double x4 = x2 * x2;
    const double x8 = x4 * x4;
    const double p0 = (-1.0 / 3.0) + x2 * (1.0 / 5.0);
    const double p1 = (-1.0 / 7.0) + x2 * (1.0 / 9.0);
    const double p2 = (-1.0 / 11.0) + x2 * (1.0 / 13.0);
    const double p3 = (-1.0 / 15.0) + x2 * (1.0 / 17.0);
    const double p4 = (-1.0 / 19.0) + x2 * (1.0 / 21.0);
    const double p5 = (-1.0 / 23.0) + x2 * (1.0 / 25.0);
    const double p6 = (-1.0 / 27.0);
    const double lo = (p0 + x4 * p1) + x8 * (p2 + x4 * p3);
    const double hi = (p4 + x4 * p5) + x8 * p6;
    return x + (x * x2) * (lo + (x8 * x8) * hi);
}

TQ_NO_BUILTIN TRACEQL_PROVIDER_FN(double, tq_prov_atan, double x) {
    if (TQ_UNLIKELY(tq_isnan(x))) return TQ_MATH_NAN;
    const int neg = (x < 0.0);
    double ax = neg ? -x : x;
    int inv = 0;
    if (ax > 1.0) {
        ax = 1.0 / ax;
        inv = 1;
    }
    int shift = 0;
    if (ax > 0.2679491924311227) { // tan(pi/12)
        const double s3 = 1.7320508075688772935;
        ax = (s3 * ax - 1.0) / (s3 + ax);
        shift = 1;
    }
    double res = tq_kernel_atan_small(ax);
    if (shift) res += 0.52359877559829887308; // pi/6
    if (inv) res = TQ_MATH_HALF_PI - res;
    return neg ? -res : res;
}

TQ_NO_BUILTIN TRACEQL_PROVIDER_FN(double, tq_prov_atan2, double y, double x) {
    if (TQ_UNLIKELY(tq_isnan(x) || tq_isnan(y))) return TQ_MATH_NAN;
    if (x > 0.0) return tq_prov_atan(y / x);
    if (x < 0.0) {
        return (y >= 0.0) ? (tq_prov_atan(y / x) + TQ_MATH_PI)
                          : (tq_prov_atan(y / x) - TQ_MATH_PI);
    }
    if (y > 0.0) return  TQ_MATH_HALF_PI;
    if (y < 0.0) return -TQ_MATH_HALF_PI;
    return 0.0;
}

TQ_NO_BUILTIN TRACEQL_PROVIDER_FN(double, tq_prov_asin, double x) {
    if (TQ_UNLIKELY(tq_isnan(x) || x < -1.0 || x > 1.0)) return TQ_MATH_NAN;
    if (x == 1.0) return TQ_MATH_HALF_PI;
    if (x == -1.0) return -TQ_MATH_HALF_PI;
    return tq_prov_atan2(x, tq_fast_sqrt((1.0 - x) * (1.0 + x)));
}

TQ_NO_BUILTIN TRACEQL_PROVIDER_FN(double, tq_prov_acos, double x) {
    if (TQ_UNLIKELY(tq_isnan(x) || x < -1.0 || x > 1.0)) return TQ_MATH_NAN;
    if (x == 1.0) return 0.0;
    if (x == -1.0) return TQ_MATH_PI;
    return 2.0 * tq_prov_atan2(tq_fast_sqrt(1.0 - x), tq_fast_sqrt(1.0 + x));
}

// ==================== Dedicated float32 kernels (Estrin, no double promotion) ====================

static float tq_kernel_sinf(float r) {
    const float r2 = r * r;
    const float r4 = r2 * r2;
    const float p0 = (-1.66666667e-1f) + r2 * (8.33333333e-3f);
    const float p1 = (-1.98412698e-4f) + r2 * (2.75573192e-6f);
    return r + (r * r2) * (p0 + r4 * p1);
}

static float tq_kernel_cosf(float r) {
    const float r2 = r * r;
    const float r4 = r2 * r2;
    const float p0 = (-0.5f) + r2 * (4.16666667e-2f);
    const float p1 = (-1.38888889e-3f) + r2 * (2.48015873e-5f);
    return 1.0f + r2 * (p0 + r4 * p1);
}

static inline float tq_reduce_hpif(float x, int *quad) {
    const float n = tq_fast_rintf(x * TQ_MATH_INV_HPI_F);
    *quad = (int)((int)n & 3);
    return ((x - n * TQ_MATH_HPI_F1) - n * TQ_MATH_HPI_F2) - n * TQ_MATH_HPI_F3;
}

TQ_NO_BUILTIN TRACEQL_PROVIDER_FN(float, tq_prov_sinf, float x) {
    if (TQ_UNLIKELY(tq_isnanf(x) || tq_isinff(x))) return TQ_MATH_NAN_F;
    if (TQ_UNLIKELY(tq_fabsf(x) > 10000.0f)) return (float)tq_prov_sin((double)x);
    int q = 0;
    const float r = tq_reduce_hpif(x, &q);
    switch (q) {
        case 0:  return  tq_kernel_sinf(r);
        case 1:  return  tq_kernel_cosf(r);
        case 2:  return -tq_kernel_sinf(r);
        default: return -tq_kernel_cosf(r);
    }
}

TQ_NO_BUILTIN TRACEQL_PROVIDER_FN(float, tq_prov_cosf, float x) {
    if (TQ_UNLIKELY(tq_isnanf(x) || tq_isinff(x))) return TQ_MATH_NAN_F;
    if (TQ_UNLIKELY(tq_fabsf(x) > 10000.0f)) return (float)tq_prov_cos((double)x);
    int q = 0;
    const float r = tq_reduce_hpif(x, &q);
    switch (q) {
        case 0:  return  tq_kernel_cosf(r);
        case 1:  return -tq_kernel_sinf(r);
        case 2:  return -tq_kernel_cosf(r);
        default: return  tq_kernel_sinf(r);
    }
}

TQ_NO_BUILTIN TRACEQL_PROVIDER_FN(float, tq_prov_tanf, float x) {
    if (TQ_UNLIKELY(tq_isnanf(x) || tq_isinff(x))) return TQ_MATH_NAN_F;
    if (TQ_UNLIKELY(tq_fabsf(x) > 10000.0f)) return (float)tq_prov_tan((double)x);
    int q = 0;
    const float r = tq_reduce_hpif(x, &q);
    const float s = tq_kernel_sinf(r);
    const float c = tq_kernel_cosf(r);
    return (q & 1) ? (-c / s) : (s / c);
}

static float tq_kernel_atanf_small(float x) {
    const float x2 = x * x;
    const float x4 = x2 * x2;
    const float p0 = (-3.33333333e-1f) + x2 * (2.0e-1f);
    const float p1 = (-1.42857143e-1f) + x2 * (1.11111111e-1f + x2 * (-9.09090909e-2f + x2 * (7.69230769e-2f)));
    return x + (x * x2) * (p0 + x4 * p1);
}

TQ_NO_BUILTIN TRACEQL_PROVIDER_FN(float, tq_prov_atanf, float x) {
    if (TQ_UNLIKELY(tq_isnanf(x))) return TQ_MATH_NAN_F;
    const int neg = (x < 0.0f);
    float ax = neg ? -x : x;
    int inv = 0;
    if (ax > 1.0f) {
        ax = 1.0f / ax;
        inv = 1;
    }
    int shift = 0;
    if (ax > 0.26794919f) {
        const float s3 = 1.73205081f;
        ax = (s3 * ax - 1.0f) / (s3 + ax);
        shift = 1;
    }
    float res = tq_kernel_atanf_small(ax);
    if (shift) res += 0.52359878f;
    if (inv) res = TQ_MATH_HALF_PI_F - res;
    return neg ? -res : res;
}

TQ_NO_BUILTIN TRACEQL_PROVIDER_FN(float, tq_prov_atan2f, float y, float x) {
    if (TQ_UNLIKELY(tq_isnanf(x) || tq_isnanf(y))) return TQ_MATH_NAN_F;
    if (x > 0.0f) return tq_prov_atanf(y / x);
    if (x < 0.0f) {
        return (y >= 0.0f) ? (tq_prov_atanf(y / x) + TQ_MATH_PI_F)
                           : (tq_prov_atanf(y / x) - TQ_MATH_PI_F);
    }
    if (y > 0.0f) return  TQ_MATH_HALF_PI_F;
    if (y < 0.0f) return -TQ_MATH_HALF_PI_F;
    return 0.0f;
}

TQ_NO_BUILTIN TRACEQL_PROVIDER_FN(float, tq_prov_asinf, float x) {
    if (TQ_UNLIKELY(tq_isnanf(x) || x < -1.0f || x > 1.0f)) return TQ_MATH_NAN_F;
    if (x == 1.0f) return TQ_MATH_HALF_PI_F;
    if (x == -1.0f) return -TQ_MATH_HALF_PI_F;
    return tq_prov_atan2f(x, tq_fast_sqrtf((1.0f - x) * (1.0f + x)));
}

TQ_NO_BUILTIN TRACEQL_PROVIDER_FN(float, tq_prov_acosf, float x) {
    if (TQ_UNLIKELY(tq_isnanf(x) || x < -1.0f || x > 1.0f)) return TQ_MATH_NAN_F;
    if (x == 1.0f) return 0.0f;
    if (x == -1.0f) return TQ_MATH_PI_F;
    return 2.0f * tq_prov_atan2f(tq_fast_sqrtf(1.0f - x), tq_fast_sqrtf(1.0f + x));
}

#ifdef TRACEQL_PROVIDE_LIBC_SYMBOLS
TQ_NO_BUILTIN double sin(double x)            { return tq_prov_sin(x); }
TQ_NO_BUILTIN double cos(double x)            { return tq_prov_cos(x); }
TQ_NO_BUILTIN double tan(double x)            { return tq_prov_tan(x); }
TQ_NO_BUILTIN double asin(double x)           { return tq_prov_asin(x); }
TQ_NO_BUILTIN double acos(double x)           { return tq_prov_acos(x); }
TQ_NO_BUILTIN double atan(double x)           { return tq_prov_atan(x); }
TQ_NO_BUILTIN double atan2(double y, double x){ return tq_prov_atan2(y, x); }
TQ_NO_BUILTIN float sinf(float x)             { return tq_prov_sinf(x); }
TQ_NO_BUILTIN float cosf(float x)             { return tq_prov_cosf(x); }
TQ_NO_BUILTIN float tanf(float x)             { return tq_prov_tanf(x); }
TQ_NO_BUILTIN float asinf(float x)            { return tq_prov_asinf(x); }
TQ_NO_BUILTIN float acosf(float x)            { return tq_prov_acosf(x); }
TQ_NO_BUILTIN float atanf(float x)            { return tq_prov_atanf(x); }
TQ_NO_BUILTIN float atan2f(float y, float x)  { return tq_prov_atan2f(y, x); }
#endif
