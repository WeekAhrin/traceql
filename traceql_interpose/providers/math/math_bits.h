#pragma once
// Shared IEEE-754 bit helpers and constants for TraceQL math providers.

#include <stdint.h>

static inline uint64_t tq_d2u(double x) {
    union {
        double d;
        uint64_t u;
    } v;
    v.d = x;
    return v.u;
}

static inline double tq_u2d(uint64_t u) {
    union {
        uint64_t u;
        double d;
    } v;
    v.u = u;
    return v.d;
}

static inline uint32_t tq_f2u(float x) {
    union {
        float f;
        uint32_t u;
    } v;
    v.f = x;
    return v.u;
}

static inline float tq_u2f(uint32_t u) {
    union {
        uint32_t u;
        float f;
    } v;
    v.u = u;
    return v.f;
}

#define TQ_MATH_PI          3.14159265358979323846
#define TQ_MATH_HALF_PI     1.57079632679489661923
#define TQ_MATH_HALF_PI_1   1.57079632673412561417
#define TQ_MATH_HALF_PI_2   6.07710050650619224932e-11
#define TQ_MATH_INV_HPI     0.63661977236758134308
#define TQ_MATH_LN2         0.69314718055994530942
#define TQ_MATH_LN2_HI      0.69314718036912381649
#define TQ_MATH_LN2_LO      1.90821492927058770002e-10
#define TQ_MATH_INV_LN2     1.44269504088896340736
#define TQ_MATH_INV_LN10    0.43429448190325182765
#define TQ_MATH_NAN         (tq_u2d(0x7ff8000000000000ULL))
#define TQ_MATH_INF         (tq_u2d(0x7ff0000000000000ULL))
#define TQ_MATH_SQRT2       1.41421356237309504880

// 3-part float32 Cody-Waite constants for pi/2 reduction (exact to ~60+ bits).
#define TQ_MATH_PI_F        3.14159265358979323846f
#define TQ_MATH_HALF_PI_F   1.57079632679489661923f
#define TQ_MATH_HPI_F1      1.5703125f
#define TQ_MATH_HPI_F2      4.837512969970703125e-4f
#define TQ_MATH_HPI_F3      7.549789948768648e-8f
#define TQ_MATH_INV_HPI_F   0.63661977236758134308f
#define TQ_MATH_LN2_F       0.69314718055994530942f
#define TQ_MATH_LN2_F_HI    0.693145751953125f
#define TQ_MATH_LN2_F_LO    1.428606765330187e-6f
#define TQ_MATH_INV_LN2_F   1.44269504088896340736f
#define TQ_MATH_INV_LN10_F  0.43429448190325182765f
#define TQ_MATH_NAN_F       (tq_u2f(0x7fc00000U))
#define TQ_MATH_INF_F       (tq_u2f(0x7f800000U))
#define TQ_MATH_SQRT2_F     1.41421356237309504880f

static inline double tq_fabs(double x) {
    return tq_u2d(tq_d2u(x) & 0x7fffffffffffffffULL);
}

static inline float tq_fabsf(float x) {
    return tq_u2f(tq_f2u(x) & 0x7fffffffU);
}

static inline int tq_isnan(double x) {
    const uint64_t u = tq_d2u(x) & 0x7fffffffffffffffULL;
    return u > 0x7ff0000000000000ULL;
}

static inline int tq_isinf(double x) {
    const uint64_t u = tq_d2u(x) & 0x7fffffffffffffffULL;
    return u == 0x7ff0000000000000ULL;
}

static inline int tq_isnanf(float x) {
    const uint32_t u = tq_f2u(x) & 0x7fffffffU;
    return u > 0x7f800000U;
}

static inline int tq_isinff(float x) {
    const uint32_t u = tq_f2u(x) & 0x7fffffffU;
    return u == 0x7f800000U;
}

// Fast inline round-to-nearest-integer & sqrt helpers to avoid noinline call overhead
// inside trig/exp_log kernels. Works cleanly on baseline SSE2, SSE4.1, and AArch64.
static inline double tq_fast_rint(double x) {
#if defined(__SSE4_1__) && (defined(__clang__) || defined(__GNUC__))
    double out;
    __asm__("roundsd $0x08, %1, %0" : "=x"(out) : "x"(x));
    return out;
#elif defined(__aarch64__) && (defined(__clang__) || defined(__GNUC__))
    double out;
    __asm__("frintn %d0, %d1" : "=w"(out) : "w"(x));
    return out;
#else
    const double magic = 6755399441055744.0; // 1.5 * 2^52 (handles +/-)
    return (x + magic) - magic;
#endif
}

static inline float tq_fast_rintf(float x) {
#if defined(__SSE4_1__) && (defined(__clang__) || defined(__GNUC__))
    float out;
    __asm__("roundss $0x08, %1, %0" : "=x"(out) : "x"(x));
    return out;
#elif defined(__aarch64__) && (defined(__clang__) || defined(__GNUC__))
    float out;
    __asm__("frintn %s0, %s1" : "=w"(out) : "w"(x));
    return out;
#else
    const float magic = 12582912.0f; // 1.5 * 2^23 (handles +/-)
    return (x + magic) - magic;
#endif
}

static inline double tq_fast_sqrt(double x) {
#if defined(__x86_64__) && (defined(__clang__) || defined(__GNUC__))
    double out;
    __asm__("sqrtsd %1, %0" : "=x"(out) : "x"(x));
    return out;
#elif defined(__aarch64__) && (defined(__clang__) || defined(__GNUC__))
    double out;
    __asm__("fsqrt %d0, %d1" : "=w"(out) : "w"(x));
    return out;
#else
    if (x < 0.0 || tq_isnan(x)) return TQ_MATH_NAN;
    if (x == 0.0 || tq_isinf(x)) return x;
    double g = tq_u2d((tq_d2u(x) >> 1) + 0x1ff8000000000000ULL);
    for (int i = 0; i < 6; ++i) g = 0.5 * (g + x / g);
    return g;
#endif
}

static inline float tq_fast_sqrtf(float x) {
#if defined(__x86_64__) && (defined(__clang__) || defined(__GNUC__))
    float out;
    __asm__("sqrtss %1, %0" : "=x"(out) : "x"(x));
    return out;
#elif defined(__aarch64__) && (defined(__clang__) || defined(__GNUC__))
    float out;
    __asm__("fsqrt %s0, %s1" : "=w"(out) : "w"(x));
    return out;
#else
    return (float)tq_fast_sqrt((double)x);
#endif
}
