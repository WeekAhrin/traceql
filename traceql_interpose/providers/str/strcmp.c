// High-performance page-safe string comparison provider (SSE2).

#include "traceql_interpose/provider_kit.h"
#include "traceql_interpose/providers/base/provider_macros.h"

#include <stddef.h>
#include <stdint.h>

#if defined(__SSE2__)
#include <emmintrin.h>
#endif

TQ_NO_BUILTIN TRACEQL_PROVIDER_FN(int, tq_prov_strcmp, const char *a, const char *b) {
    const unsigned char *pa = (const unsigned char *)a;
    const unsigned char *pb = (const unsigned char *)b;
#if defined(__SSE2__)
    const __m128i zero = _mm_setzero_si128();
    for (;;) {
        if (TQ_LIKELY((((uintptr_t)pa | (uintptr_t)pb) & 0xfffU) <= (4096U - 16U))) {
            const __m128i va = _mm_loadu_si128((const __m128i *)pa);
            const __m128i vb = _mm_loadu_si128((const __m128i *)pb);
            const uint32_t eq = (uint32_t)_mm_movemask_epi8(_mm_cmpeq_epi8(va, vb));
            const uint32_t z = (uint32_t)_mm_movemask_epi8(_mm_cmpeq_epi8(va, zero));
            const uint32_t stop = (~eq | z) & 0xffffU;
            if (stop != 0U) {
                const int idx = tq_ctz32(stop);
                return (int)pa[idx] - (int)pb[idx];
            }
            pa += 16U;
            pb += 16U;
        } else {
            if (*pa != *pb || *pa == '\0') {
                return (int)*pa - (int)*pb;
            }
            ++pa;
            ++pb;
        }
    }
#else
    while (*pa != '\0' && *pa == *pb) {
        ++pa;
        ++pb;
    }
    return (int)*pa - (int)*pb;
#endif
}

TQ_NO_BUILTIN TRACEQL_PROVIDER_FN(int, tq_prov_strncmp, const char *a, const char *b, size_t n) {
    const unsigned char *pa = (const unsigned char *)a;
    const unsigned char *pb = (const unsigned char *)b;
#if defined(__SSE2__)
    const __m128i zero = _mm_setzero_si128();
    while (n >= 16U) {
        if (TQ_LIKELY((((uintptr_t)pa | (uintptr_t)pb) & 0xfffU) <= (4096U - 16U))) {
            const __m128i va = _mm_loadu_si128((const __m128i *)pa);
            const __m128i vb = _mm_loadu_si128((const __m128i *)pb);
            const uint32_t eq = (uint32_t)_mm_movemask_epi8(_mm_cmpeq_epi8(va, vb));
            const uint32_t z = (uint32_t)_mm_movemask_epi8(_mm_cmpeq_epi8(va, zero));
            const uint32_t stop = (~eq | z) & 0xffffU;
            if (stop != 0U) {
                const int idx = tq_ctz32(stop);
                return (int)pa[idx] - (int)pb[idx];
            }
            pa += 16U;
            pb += 16U;
            n -= 16U;
        } else {
            if (*pa != *pb || *pa == '\0') {
                return (int)*pa - (int)*pb;
            }
            ++pa;
            ++pb;
            --n;
        }
    }
#endif
    while (n != 0U) {
        if (*pa != *pb || *pa == '\0') {
            return (int)*pa - (int)*pb;
        }
        ++pa;
        ++pb;
        --n;
    }
    return 0;
}

#ifdef TRACEQL_PROVIDE_LIBC_SYMBOLS
TQ_NO_BUILTIN int strcmp(const char *a, const char *b) {
    return tq_prov_strcmp(a, b);
}
TQ_NO_BUILTIN int strncmp(const char *a, const char *b, size_t n) {
    return tq_prov_strncmp(a, b, n);
}
#endif
