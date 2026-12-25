// Modular IEEE-754 sqrt / sqrtf provider (hardware instruction, zero libm).

#include "traceql_interpose/provider_kit.h"
#include "traceql_interpose/providers/base/provider_macros.h"
#include "traceql_interpose/providers/math/math_bits.h"

TQ_NO_BUILTIN TRACEQL_PROVIDER_FN(double, tq_prov_sqrt, double x) {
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
    for (int i = 0; i < 6; ++i) {
        g = 0.5 * (g + x / g);
    }
    return g;
#endif
}

TQ_NO_BUILTIN TRACEQL_PROVIDER_FN(float, tq_prov_sqrtf, float x) {
#if defined(__x86_64__) && (defined(__clang__) || defined(__GNUC__))
    float out;
    __asm__("sqrtss %1, %0" : "=x"(out) : "x"(x));
    return out;
#elif defined(__aarch64__) && (defined(__clang__) || defined(__GNUC__))
    float out;
    __asm__("fsqrt %s0, %s1" : "=w"(out) : "w"(x));
    return out;
#else
    return (float)tq_prov_sqrt((double)x);
#endif
}

#ifdef TRACEQL_PROVIDE_LIBC_SYMBOLS
TQ_NO_BUILTIN double sqrt(double x) { return tq_prov_sqrt(x); }
TQ_NO_BUILTIN float sqrtf(float x)  { return tq_prov_sqrtf(x); }
#endif
