// High-performance memory comparison provider (SSE2/AVX2 + branchless small-size fast path).

#include "traceql_interpose/provider_kit.h"
#include "traceql_interpose/providers/base/provider_macros.h"

#include <stddef.h>
#include <stdint.h>

#if defined(__AVX2__) || defined(__SSE2__)
#include <emmintrin.h>
#if defined(__AVX2__)
#include <immintrin.h>
#endif
#endif

static inline int tq_diff_u64(const unsigned char *pa, const unsigned char *pb,
                              uint64_t va, uint64_t vb) {
    const int byte_idx = tq_ctz64(va ^ vb) >> 3;
    return (int)pa[byte_idx] - (int)pb[byte_idx];
}

TQ_NO_BUILTIN TRACEQL_PROVIDER_FN(int, tq_prov_memcmp, const void *a, const void *b, size_t n) {
    const unsigned char *pa = (const unsigned char *)a;
    const unsigned char *pb = (const unsigned char *)b;

    if (TQ_LIKELY(n < 16)) {
        if (n >= 8) {
            uint64_t va = tq_load_u64(pa);
            uint64_t vb = tq_load_u64(pb);
            if (va != vb) {
                return tq_diff_u64(pa, pb, va, vb);
            }
            const size_t off = n - 8;
            va = tq_load_u64(pa + off);
            vb = tq_load_u64(pb + off);
            if (va != vb) {
                return tq_diff_u64(pa + off, pb + off, va, vb);
            }
            return 0;
        }
        if (n >= 4) {
            uint32_t va = tq_load_u32(pa);
            uint32_t vb = tq_load_u32(pb);
            if (va != vb) {
                const int idx = tq_ctz32(va ^ vb) >> 3;
                return (int)pa[idx] - (int)pb[idx];
            }
            const size_t off = n - 4;
            va = tq_load_u32(pa + off);
            vb = tq_load_u32(pb + off);
            if (va != vb) {
                const int idx = tq_ctz32(va ^ vb) >> 3;
                return (int)pa[off + (size_t)idx] - (int)pb[off + (size_t)idx];
            }
            return 0;
        }
        for (size_t i = 0; i < n; ++i) {
            if (pa[i] != pb[i]) {
                return (int)pa[i] - (int)pb[i];
            }
        }
        return 0;
    }

#if defined(__AVX2__)
    while (n >= 32U) {
        const __m256i va = _mm256_loadu_si256((const __m256i *)pa);
        const __m256i vb = _mm256_loadu_si256((const __m256i *)pb);
        const uint32_t eq = (uint32_t)_mm256_movemask_epi8(_mm256_cmpeq_epi8(va, vb));
        if (eq != 0xffffffffU) {
            const int idx = tq_ctz32(~eq);
            return (int)pa[idx] - (int)pb[idx];
        }
        pa += 32U;
        pb += 32U;
        n -= 32U;
    }
    if (n >= 16U) {
        const __m128i va = _mm_loadu_si128((const __m128i *)pa);
        const __m128i vb = _mm_loadu_si128((const __m128i *)pb);
        const uint32_t eq = (uint32_t)_mm_movemask_epi8(_mm_cmpeq_epi8(va, vb));
        if (eq != 0xffffU) {
            const int idx = tq_ctz32(~eq & 0xffffU);
            return (int)pa[idx] - (int)pb[idx];
        }
        pa += 16U;
        pb += 16U;
        n -= 16U;
    }
    if (n != 0U) {
        const unsigned char *ea = pa + n - 16U;
        const unsigned char *eb = pb + n - 16U;
        const __m128i va = _mm_loadu_si128((const __m128i *)ea);
        const __m128i vb = _mm_loadu_si128((const __m128i *)eb);
        const uint32_t eq = (uint32_t)_mm_movemask_epi8(_mm_cmpeq_epi8(va, vb));
        if (eq != 0xffffU) {
            const int idx = tq_ctz32(~eq & 0xffffU);
            return (int)ea[idx] - (int)eb[idx];
        }
    }
    return 0;
#elif defined(__SSE2__)
    while (n >= 32U) {
        const __m128i a0 = _mm_loadu_si128((const __m128i *)pa);
        const __m128i b0 = _mm_loadu_si128((const __m128i *)pb);
        const uint32_t eq0 = (uint32_t)_mm_movemask_epi8(_mm_cmpeq_epi8(a0, b0));
        if (eq0 != 0xffffU) {
            const int idx = tq_ctz32(~eq0 & 0xffffU);
            return (int)pa[idx] - (int)pb[idx];
        }
        const __m128i a1 = _mm_loadu_si128((const __m128i *)(pa + 16));
        const __m128i b1 = _mm_loadu_si128((const __m128i *)(pb + 16));
        const uint32_t eq1 = (uint32_t)_mm_movemask_epi8(_mm_cmpeq_epi8(a1, b1));
        if (eq1 != 0xffffU) {
            const int idx = 16 + tq_ctz32(~eq1 & 0xffffU);
            return (int)pa[idx] - (int)pb[idx];
        }
        pa += 32U;
        pb += 32U;
        n -= 32U;
    }
    if (n >= 16U) {
        const __m128i va = _mm_loadu_si128((const __m128i *)pa);
        const __m128i vb = _mm_loadu_si128((const __m128i *)pb);
        const uint32_t eq = (uint32_t)_mm_movemask_epi8(_mm_cmpeq_epi8(va, vb));
        if (eq != 0xffffU) {
            const int idx = tq_ctz32(~eq & 0xffffU);
            return (int)pa[idx] - (int)pb[idx];
        }
        pa += 16U;
        pb += 16U;
        n -= 16U;
    }
    if (n != 0U) {
        const unsigned char *ea = pa + n - 16U;
        const unsigned char *eb = pb + n - 16U;
        const __m128i va = _mm_loadu_si128((const __m128i *)ea);
        const __m128i vb = _mm_loadu_si128((const __m128i *)eb);
        const uint32_t eq = (uint32_t)_mm_movemask_epi8(_mm_cmpeq_epi8(va, vb));
        if (eq != 0xffffU) {
            const int idx = tq_ctz32(~eq & 0xffffU);
            return (int)ea[idx] - (int)eb[idx];
        }
    }
    return 0;
#else
    while (n >= 8U) {
        const uint64_t va = tq_load_u64(pa);
        const uint64_t vb = tq_load_u64(pb);
        if (va != vb) {
            return tq_diff_u64(pa, pb, va, vb);
        }
        pa += 8U;
        pb += 8U;
        n -= 8U;
    }
    if (n != 0U) {
        const unsigned char *ea = pa + n - 8U;
        const unsigned char *eb = pb + n - 8U;
        const uint64_t va = tq_load_u64(ea);
        const uint64_t vb = tq_load_u64(eb);
        if (va != vb) {
            return tq_diff_u64(ea, eb, va, vb);
        }
    }
    return 0;
#endif
}

#ifdef TRACEQL_PROVIDE_LIBC_SYMBOLS
TQ_NO_BUILTIN int memcmp(const void *a, const void *b, size_t n) {
    return tq_prov_memcmp(a, b, n);
}
#endif
