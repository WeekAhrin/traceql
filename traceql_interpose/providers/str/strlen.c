// High-performance page-safe string length provider (aligned SSE2 / SWAR).

#include "traceql_interpose/provider_kit.h"
#include "traceql_interpose/providers/base/provider_macros.h"

#include <stddef.h>
#include <stdint.h>

#if defined(__SSE2__)
#include <emmintrin.h>
#endif

TQ_NO_BUILTIN TRACEQL_PROVIDER_FN(size_t, tq_prov_strlen, const char *s) {
    if (TQ_UNLIKELY(!s)) {
        return 0;
    }
#if defined(__SSE2__)
    const uintptr_t addr = (uintptr_t)s;
    const uintptr_t misalign = addr & 15U;
    const __m128i *ptr = (const __m128i *)(addr & ~(uintptr_t)15U);
    const __m128i zero = _mm_setzero_si128();

    uint32_t mask = (uint32_t)_mm_movemask_epi8(_mm_cmpeq_epi8(_mm_load_si128(ptr), zero)) >> misalign;
    if (mask != 0U) {
        return (size_t)tq_ctz32(mask);
    }
    for (;;) {
        ++ptr;
        mask = (uint32_t)_mm_movemask_epi8(_mm_cmpeq_epi8(_mm_load_si128(ptr), zero));
        if (mask != 0U) {
            return (size_t)((const char *)ptr - s) + (size_t)tq_ctz32(mask);
        }
    }
#else
    const uintptr_t addr = (uintptr_t)s;
    const uintptr_t misalign = addr & 7U;
    const uint64_t *ptr = (const uint64_t *)(addr & ~(uintptr_t)7U);
    const uint64_t lo_ones = 0x0101010101010101ULL;
    const uint64_t hi_bits = 0x8080808080808080ULL;

    uint64_t w = *ptr;
    uint64_t z = ((w - lo_ones) & ~w & hi_bits) >> (misalign * 8U);
    if (z != 0ULL) {
        return (size_t)(tq_ctz64(z) >> 3);
    }
    for (;;) {
        ++ptr;
        w = *ptr;
        z = (w - lo_ones) & ~w & hi_bits;
        if (z != 0ULL) {
            return (size_t)((const char *)ptr - s) + (size_t)(tq_ctz64(z) >> 3);
        }
    }
#endif
}

TQ_NO_BUILTIN TRACEQL_PROVIDER_FN(size_t, tq_prov_strnlen, const char *s, size_t max_len) {
    if (TQ_UNLIKELY(!s || max_len == 0)) {
        return 0;
    }
#if defined(__SSE2__)
    const uintptr_t addr = (uintptr_t)s;
    const uintptr_t misalign = addr & 15U;
    const __m128i *ptr = (const __m128i *)(addr & ~(uintptr_t)15U);
    const __m128i zero = _mm_setzero_si128();

    uint32_t mask = (uint32_t)_mm_movemask_epi8(_mm_cmpeq_epi8(_mm_load_si128(ptr), zero)) >> misalign;
    if (mask != 0U) {
        const size_t pos = (size_t)tq_ctz32(mask);
        return (pos < max_len) ? pos : max_len;
    }
    size_t checked = 16U - misalign;
    while (checked < max_len) {
        ++ptr;
        mask = (uint32_t)_mm_movemask_epi8(_mm_cmpeq_epi8(_mm_load_si128(ptr), zero));
        if (mask != 0U) {
            const size_t pos = checked + (size_t)tq_ctz32(mask);
            return (pos < max_len) ? pos : max_len;
        }
        checked += 16U;
    }
    return max_len;
#else
    const char *p = s;
    size_t rem = max_len;
    while (rem != 0U && (((uintptr_t)p & 7U) != 0U)) {
        if (*p == '\0') {
            return (size_t)(p - s);
        }
        ++p;
        --rem;
    }
    const uint64_t lo_ones = 0x0101010101010101ULL;
    const uint64_t hi_bits = 0x8080808080808080ULL;
    while (rem >= 8U) {
        const uint64_t w = *(const uint64_t *)p;
        const uint64_t z = (w - lo_ones) & ~w & hi_bits;
        if (z != 0ULL) {
            return (size_t)(p - s) + (size_t)(tq_ctz64(z) >> 3);
        }
        p += 8U;
        rem -= 8U;
    }
    while (rem != 0U) {
        if (*p == '\0') {
            return (size_t)(p - s);
        }
        ++p;
        --rem;
    }
    return max_len;
#endif
}

#ifdef TRACEQL_PROVIDE_LIBC_SYMBOLS
TQ_NO_BUILTIN size_t strlen(const char *s) {
    return tq_prov_strlen(s);
}
TQ_NO_BUILTIN size_t strnlen(const char *s, size_t max_len) {
    return tq_prov_strnlen(s, max_len);
}
#endif
