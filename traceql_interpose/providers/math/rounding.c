// Modular IEEE-754 rounding, copysign, and FMA provider (double + float).
// Uses SSE4.1 roundsd/roundss, AArch64 frint*, and FMA hardware instructions when available,
// with zero-promotion float32 bit-manipulation fallbacks.

#include "traceql_interpose/provider_kit.h"
#include "traceql_interpose/providers/base/provider_macros.h"
#include "traceql_interpose/providers/math/math_bits.h"

TQ_NO_BUILTIN TRACEQL_PROVIDER_FN(double, tq_prov_trunc, double x) {
#if defined(__SSE4_1__) && (defined(__clang__) || defined(__GNUC__))
    double out;
    __asm__("roundsd $0x0b, %1, %0" : "=x"(out) : "x"(x));
    return out;
#elif defined(__aarch64__) && (defined(__clang__) || defined(__GNUC__))
    double out;
    __asm__("frintz %d0, %d1" : "=w"(out) : "w"(x));
    return out;
#else
    const uint64_t u = tq_d2u(x);
    const uint64_t sign = u & (1ULL << 63);
    const int exp = (int)((u >> 52) & 0x7ffU) - 1023;
    if (exp >= 52) {
        return x;
    }
    if (exp < 0) {
        return tq_u2d(sign);
    }
    const uint64_t mask = ~((1ULL << (52 - exp)) - 1ULL);
    return tq_u2d(u & mask);
#endif
}

TQ_NO_BUILTIN TRACEQL_PROVIDER_FN(double, tq_prov_floor, double x) {
#if defined(__SSE4_1__) && (defined(__clang__) || defined(__GNUC__))
    double out;
    __asm__("roundsd $0x09, %1, %0" : "=x"(out) : "x"(x));
    return out;
#elif defined(__aarch64__) && (defined(__clang__) || defined(__GNUC__))
    double out;
    __asm__("frintm %d0, %d1" : "=w"(out) : "w"(x));
    return out;
#else
    const double t = tq_prov_trunc(x);
    return (x < t) ? (t - 1.0) : t;
#endif
}

TQ_NO_BUILTIN TRACEQL_PROVIDER_FN(double, tq_prov_ceil, double x) {
#if defined(__SSE4_1__) && (defined(__clang__) || defined(__GNUC__))
    double out;
    __asm__("roundsd $0x0a, %1, %0" : "=x"(out) : "x"(x));
    return out;
#elif defined(__aarch64__) && (defined(__clang__) || defined(__GNUC__))
    double out;
    __asm__("frintp %d0, %d1" : "=w"(out) : "w"(x));
    return out;
#else
    const double t = tq_prov_trunc(x);
    return (x > t) ? (t + 1.0) : t;
#endif
}

TQ_NO_BUILTIN TRACEQL_PROVIDER_FN(double, tq_prov_round, double x) {
#if defined(__aarch64__) && (defined(__clang__) || defined(__GNUC__))
    double out;
    __asm__("frinta %d0, %d1" : "=w"(out) : "w"(x));
    return out;
#else
    // IEEE-754 half-away-from-zero without double rounding.
    const uint64_t ux = tq_d2u(x);
    const uint64_t sign = ux & (1ULL << 63);
    const double ax = tq_u2d(ux & 0x7fffffffffffffffULL);
    if (ax >= 4503599627370496.0 || tq_isnan(x)) {
        return x;
    }
    const double r = tq_prov_trunc(ax + 0.5);
    return tq_u2d(tq_d2u(r) | sign);
#endif
}

TQ_NO_BUILTIN TRACEQL_PROVIDER_FN(double, tq_prov_rint, double x) {
#if defined(__SSE4_1__) && (defined(__clang__) || defined(__GNUC__))
    double out;
    __asm__("roundsd $0x04, %1, %0" : "=x"(out) : "x"(x));
    return out;
#elif defined(__aarch64__) && (defined(__clang__) || defined(__GNUC__))
    double out;
    __asm__("frintx %d0, %d1" : "=w"(out) : "w"(x));
    return out;
#else
    const double two52 = 4503599627370496.0;
    const uint64_t ux = tq_d2u(x);
    const uint64_t sign = ux & (1ULL << 63);
    const double ax = tq_u2d(ux & 0x7fffffffffffffffULL);
    if (ax >= two52 || tq_isnan(x)) {
        return x;
    }
    const double r = (ax + two52) - two52;
    return tq_u2d((tq_d2u(r) & 0x7fffffffffffffffULL) | sign);
#endif
}

TQ_NO_BUILTIN TRACEQL_PROVIDER_FN(double, tq_prov_nearbyint, double x) {
#if defined(__SSE4_1__) && (defined(__clang__) || defined(__GNUC__))
    double out;
    __asm__("roundsd $0x0c, %1, %0" : "=x"(out) : "x"(x));
    return out;
#elif defined(__aarch64__) && (defined(__clang__) || defined(__GNUC__))
    double out;
    __asm__("frinti %d0, %d1" : "=w"(out) : "w"(x));
    return out;
#else
    return tq_prov_rint(x);
#endif
}

TQ_NO_BUILTIN TRACEQL_PROVIDER_FN(double, tq_prov_copysign, double x, double y) {
    return tq_u2d((tq_d2u(x) & 0x7fffffffffffffffULL) | (tq_d2u(y) & (1ULL << 63)));
}

TQ_NO_BUILTIN TRACEQL_PROVIDER_FN(double, tq_prov_fma, double x, double y, double z) {
#if defined(__FMA__) && (defined(__clang__) || defined(__GNUC__))
    double out;
    __asm__("vfmadd213sd %2, %1, %0" : "=x"(out) : "x"(y), "x"(z), "0"(x));
    return out;
#else
    return x * y + z;
#endif
}

TQ_NO_BUILTIN TRACEQL_PROVIDER_FN(long, tq_prov_lround, double x) {
    return (long)tq_prov_round(x);
}

TQ_NO_BUILTIN TRACEQL_PROVIDER_FN(long long, tq_prov_llround, double x) {
    return (long long)tq_prov_round(x);
}

TQ_NO_BUILTIN TRACEQL_PROVIDER_FN(float, tq_prov_truncf, float x) {
#if defined(__SSE4_1__) && (defined(__clang__) || defined(__GNUC__))
    float out;
    __asm__("roundss $0x0b, %1, %0" : "=x"(out) : "x"(x));
    return out;
#elif defined(__aarch64__) && (defined(__clang__) || defined(__GNUC__))
    float out;
    __asm__("frintz %s0, %s1" : "=w"(out) : "w"(x));
    return out;
#else
    const uint32_t u = tq_f2u(x);
    const uint32_t sign = u & (1U << 31);
    const int exp = (int)((u >> 23) & 0xffU) - 127;
    if (exp >= 23) {
        return x;
    }
    if (exp < 0) {
        return tq_u2f(sign);
    }
    const uint32_t mask = ~((1U << (23 - exp)) - 1U);
    return tq_u2f(u & mask);
#endif
}

TQ_NO_BUILTIN TRACEQL_PROVIDER_FN(float, tq_prov_floorf, float x) {
#if defined(__SSE4_1__) && (defined(__clang__) || defined(__GNUC__))
    float out;
    __asm__("roundss $0x09, %1, %0" : "=x"(out) : "x"(x));
    return out;
#elif defined(__aarch64__) && (defined(__clang__) || defined(__GNUC__))
    float out;
    __asm__("frintm %s0, %s1" : "=w"(out) : "w"(x));
    return out;
#else
    const float t = tq_prov_truncf(x);
    return (x < t) ? (t - 1.0f) : t;
#endif
}

TQ_NO_BUILTIN TRACEQL_PROVIDER_FN(float, tq_prov_ceilf, float x) {
#if defined(__SSE4_1__) && (defined(__clang__) || defined(__GNUC__))
    float out;
    __asm__("roundss $0x0a, %1, %0" : "=x"(out) : "x"(x));
    return out;
#elif defined(__aarch64__) && (defined(__clang__) || defined(__GNUC__))
    float out;
    __asm__("frintp %s0, %s1" : "=w"(out) : "w"(x));
    return out;
#else
    const float t = tq_prov_truncf(x);
    return (x > t) ? (t + 1.0f) : t;
#endif
}

TQ_NO_BUILTIN TRACEQL_PROVIDER_FN(float, tq_prov_roundf, float x) {
#if defined(__aarch64__) && (defined(__clang__) || defined(__GNUC__))
    float out;
    __asm__("frinta %s0, %s1" : "=w"(out) : "w"(x));
    return out;
#else
    const uint32_t ux = tq_f2u(x);
    const uint32_t sign = ux & (1U << 31);
    const float ax = tq_u2f(ux & 0x7fffffffU);
    if (ax >= 8388608.0f || tq_isnanf(x)) {
        return x;
    }
    const float r = tq_prov_truncf(ax + 0.5f);
    return tq_u2f(tq_f2u(r) | sign);
#endif
}

TQ_NO_BUILTIN TRACEQL_PROVIDER_FN(float, tq_prov_rintf, float x) {
#if defined(__SSE4_1__) && (defined(__clang__) || defined(__GNUC__))
    float out;
    __asm__("roundss $0x04, %1, %0" : "=x"(out) : "x"(x));
    return out;
#elif defined(__aarch64__) && (defined(__clang__) || defined(__GNUC__))
    float out;
    __asm__("frintx %s0, %s1" : "=w"(out) : "w"(x));
    return out;
#else
    const float two23 = 8388608.0f;
    const uint32_t ux = tq_f2u(x);
    const uint32_t sign = ux & (1U << 31);
    const float ax = tq_u2f(ux & 0x7fffffffU);
    if (ax >= two23 || tq_isnanf(x)) {
        return x;
    }
    const float r = (ax + two23) - two23;
    return tq_u2f((tq_f2u(r) & 0x7fffffffU) | sign);
#endif
}

TQ_NO_BUILTIN TRACEQL_PROVIDER_FN(float, tq_prov_nearbyintf, float x) {
#if defined(__SSE4_1__) && (defined(__clang__) || defined(__GNUC__))
    float out;
    __asm__("roundss $0x0c, %1, %0" : "=x"(out) : "x"(x));
    return out;
#elif defined(__aarch64__) && (defined(__clang__) || defined(__GNUC__))
    float out;
    __asm__("frinti %s0, %s1" : "=w"(out) : "w"(x));
    return out;
#else
    return tq_prov_rintf(x);
#endif
}

TQ_NO_BUILTIN TRACEQL_PROVIDER_FN(float, tq_prov_copysignf, float x, float y) {
    return tq_u2f((tq_f2u(x) & 0x7fffffffU) | (tq_f2u(y) & (1U << 31)));
}

TQ_NO_BUILTIN TRACEQL_PROVIDER_FN(float, tq_prov_fmaf, float x, float y, float z) {
#if defined(__FMA__) && (defined(__clang__) || defined(__GNUC__))
    float out;
    __asm__("vfmadd213ss %2, %1, %0" : "=x"(out) : "x"(y), "x"(z), "0"(x));
    return out;
#else
    return x * y + z;
#endif
}

TQ_NO_BUILTIN TRACEQL_PROVIDER_FN(long, tq_prov_lroundf, float x) {
    return (long)tq_prov_roundf(x);
}

TQ_NO_BUILTIN TRACEQL_PROVIDER_FN(long long, tq_prov_llroundf, float x) {
    return (long long)tq_prov_roundf(x);
}

#ifdef TRACEQL_PROVIDE_LIBC_SYMBOLS
TQ_NO_BUILTIN double trunc(double x)                  { return tq_prov_trunc(x); }
TQ_NO_BUILTIN double floor(double x)                  { return tq_prov_floor(x); }
TQ_NO_BUILTIN double ceil(double x)                   { return tq_prov_ceil(x); }
TQ_NO_BUILTIN double round(double x)                  { return tq_prov_round(x); }
TQ_NO_BUILTIN double rint(double x)                   { return tq_prov_rint(x); }
TQ_NO_BUILTIN double nearbyint(double x)              { return tq_prov_nearbyint(x); }
TQ_NO_BUILTIN double copysign(double x, double y)     { return tq_prov_copysign(x, y); }
TQ_NO_BUILTIN double fma(double x, double y, double z){ return tq_prov_fma(x, y, z); }
TQ_NO_BUILTIN long lround(double x)                   { return tq_prov_lround(x); }
TQ_NO_BUILTIN long long llround(double x)             { return tq_prov_llround(x); }
TQ_NO_BUILTIN float truncf(float x)                   { return tq_prov_truncf(x); }
TQ_NO_BUILTIN float floorf(float x)                   { return tq_prov_floorf(x); }
TQ_NO_BUILTIN float ceilf(float x)                    { return tq_prov_ceilf(x); }
TQ_NO_BUILTIN float roundf(float x)                   { return tq_prov_roundf(x); }
TQ_NO_BUILTIN float rintf(float x)                    { return tq_prov_rintf(x); }
TQ_NO_BUILTIN float nearbyintf(float x)               { return tq_prov_nearbyintf(x); }
TQ_NO_BUILTIN float copysignf(float x, float y)       { return tq_prov_copysignf(x, y); }
TQ_NO_BUILTIN float fmaf(float x, float y, float z)   { return tq_prov_fmaf(x, y, z); }
TQ_NO_BUILTIN long lroundf(float x)                   { return tq_prov_lroundf(x); }
TQ_NO_BUILTIN long long llroundf(float x)             { return tq_prov_llroundf(x); }
#endif
