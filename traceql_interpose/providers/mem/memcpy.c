// High-performance memory copy / move provider (LLVM-libc style).
// Uses branchless overlapping head-tail for small sizes, SSE2/AVX2/NEON SIMD
// loops with aligned stores for medium sizes, and ERMS `rep movsb` for huge buffers.

#include "traceql_interpose/provider_kit.h"
#include "traceql_interpose/providers/base/provider_macros.h"

#include <stddef.h>
#include <stdint.h>

#if defined(__AVX2__) || defined(__SSE2__)
#include <emmintrin.h>
#if defined(__AVX2__)
#include <immintrin.h>
#endif
#elif defined(__ARM_NEON) || defined(__aarch64__)
#include <arm_neon.h>
#endif

// Threshold where x86_64 ERMS `rep movsb` beats 4x unrolled SSE2 on typical desktop CPUs.
// Validated by provider microbenchmark.
#ifndef TQ_MEMCPY_ERMS_THRESHOLD
#define TQ_MEMCPY_ERMS_THRESHOLD 4096U
#endif

static inline void tq_copy_16(unsigned char *d, const unsigned char *s) {
#if defined(__SSE2__)
    _mm_storeu_si128((__m128i *)d, _mm_loadu_si128((const __m128i *)s));
#elif defined(__ARM_NEON) || defined(__aarch64__)
    vst1q_u8(d, vld1q_u8(s));
#else
    const uint64_t lo = tq_load_u64(s);
    const uint64_t hi = tq_load_u64(s + 8);
    tq_store_u64(d, lo);
    tq_store_u64(d + 8, hi);
#endif
}

static inline void tq_copy_32(unsigned char *d, const unsigned char *s) {
#if defined(__AVX2__)
    _mm256_storeu_si256((__m256i *)d, _mm256_loadu_si256((const __m256i *)s));
#elif defined(__SSE2__)
    const __m128i a = _mm_loadu_si128((const __m128i *)s);
    const __m128i b = _mm_loadu_si128((const __m128i *)(s + 16));
    _mm_storeu_si128((__m128i *)d, a);
    _mm_storeu_si128((__m128i *)(d + 16), b);
#elif defined(__ARM_NEON) || defined(__aarch64__)
    const uint8x16_t a = vld1q_u8(s);
    const uint8x16_t b = vld1q_u8(s + 16);
    vst1q_u8(d, a);
    vst1q_u8(d + 16, b);
#else
    tq_copy_16(d, s);
    tq_copy_16(d + 16, s + 16);
#endif
}

static inline void tq_copy_64(unsigned char *d, const unsigned char *s) {
#if defined(__AVX2__)
    const __m256i a = _mm256_loadu_si256((const __m256i *)s);
    const __m256i b = _mm256_loadu_si256((const __m256i *)(s + 32));
    _mm256_storeu_si256((__m256i *)d, a);
    _mm256_storeu_si256((__m256i *)(d + 32), b);
#elif defined(__SSE2__)
    const __m128i a = _mm_loadu_si128((const __m128i *)s);
    const __m128i b = _mm_loadu_si128((const __m128i *)(s + 16));
    const __m128i c = _mm_loadu_si128((const __m128i *)(s + 32));
    const __m128i e = _mm_loadu_si128((const __m128i *)(s + 48));
    _mm_storeu_si128((__m128i *)d, a);
    _mm_storeu_si128((__m128i *)(d + 16), b);
    _mm_storeu_si128((__m128i *)(d + 32), c);
    _mm_storeu_si128((__m128i *)(d + 48), e);
#else
    tq_copy_32(d, s);
    tq_copy_32(d + 32, s + 32);
#endif
}

TQ_NO_BUILTIN TRACEQL_PROVIDER_FN(void *, tq_prov_memcpy, void *dst, const void *src, size_t n) {
    unsigned char *d = (unsigned char *)dst;
    const unsigned char *s = (const unsigned char *)src;

    if (TQ_LIKELY(n <= 32)) {
        if (n <= 16) {
            if (n <= 8) {
                if (n <= 4) {
                    if (n == 0) {
                        return dst;
                    }
                    if (n == 1) {
                        d[0] = s[0];
                        return dst;
                    }
                    if (n == 4) {
                        tq_store_u32(d, tq_load_u32(s));
                        return dst;
                    }
                    // n is 2 or 3: overlapping u16 + tail byte.
                    const uint16_t h = tq_load_u16(s);
                    const unsigned char t = s[n - 1];
                    tq_store_u16(d, h);
                    d[n - 1] = t;
                    return dst;
                }
                const uint32_t h = tq_load_u32(s);
                const uint32_t t = tq_load_u32(s + n - 4);
                tq_store_u32(d, h);
                tq_store_u32(d + n - 4, t);
                return dst;
            }
            const uint64_t h = tq_load_u64(s);
            const uint64_t t = tq_load_u64(s + n - 8);
            tq_store_u64(d, h);
            tq_store_u64(d + n - 8, t);
            return dst;
        }
#if defined(__SSE2__)
        const __m128i h = _mm_loadu_si128((const __m128i *)s);
        const __m128i t = _mm_loadu_si128((const __m128i *)(s + n - 16));
        _mm_storeu_si128((__m128i *)d, h);
        _mm_storeu_si128((__m128i *)(d + n - 16), t);
#elif defined(__ARM_NEON) || defined(__aarch64__)
        const uint8x16_t h = vld1q_u8(s);
        const uint8x16_t t = vld1q_u8(s + n - 16);
        vst1q_u8(d, h);
        vst1q_u8(d + n - 16, t);
#else
        const uint64_t h0 = tq_load_u64(s);
        const uint64_t h1 = tq_load_u64(s + 8);
        const uint64_t t0 = tq_load_u64(s + n - 16);
        const uint64_t t1 = tq_load_u64(s + n - 8);
        tq_store_u64(d, h0);
        tq_store_u64(d + 8, h1);
        tq_store_u64(d + n - 16, t0);
        tq_store_u64(d + n - 8, t1);
#endif
        return dst;
    }

    if (n <= 64) {
        tq_copy_32(d, s);
        tq_copy_32(d + n - 32, s + n - 32);
        return dst;
    }

    if (n <= 256) {
        unsigned char *end = d + n;
        while ((size_t)(end - d) > 64) {
            tq_copy_64(d, s);
            d += 64;
            s += 64;
        }
        tq_copy_64(end - 64, s + (end - d) - 64);
        return dst;
    }

#if defined(__x86_64__) && (defined(__clang__) || defined(__GNUC__))
    if (n >= TQ_MEMCPY_ERMS_THRESHOLD) {
        unsigned char *td = d;
        const unsigned char *ts = s;
        size_t tc = n;
        __asm__ __volatile__("rep movsb" : "+D"(td), "+S"(ts), "+c"(tc) :: "memory");
        return dst;
    }
#endif

    // Align destination to 32B (AVX2) or 16B (SSE2/NEON) with overlapping head copy,
    // then run a 4x unrolled aligned-store SIMD loop + overlapping tail copy.
    unsigned char *end = d + n;
    const unsigned char *s_end = s + n;
#if defined(__AVX2__)
    _mm256_storeu_si256((__m256i *)d, _mm256_loadu_si256((const __m256i *)s));
    const size_t adv = 32U - ((uintptr_t)d & 31U);
    d += adv;
    s += adv;
    while ((size_t)(end - d) >= 128U) {
        const __m256i a = _mm256_loadu_si256((const __m256i *)s);
        const __m256i b = _mm256_loadu_si256((const __m256i *)(s + 32));
        const __m256i c = _mm256_loadu_si256((const __m256i *)(s + 64));
        const __m256i e = _mm256_loadu_si256((const __m256i *)(s + 96));
        _mm256_store_si256((__m256i *)d, a);
        _mm256_store_si256((__m256i *)(d + 32), b);
        _mm256_store_si256((__m256i *)(d + 64), c);
        _mm256_store_si256((__m256i *)(d + 96), e);
        d += 128U;
        s += 128U;
    }
    if ((size_t)(end - d) >= 64U) {
        tq_copy_64(d, s);
        d += 64U;
        s += 64U;
    }
    if ((size_t)(end - d) >= 32U) {
        tq_copy_32(d, s);
    }
    tq_copy_32(end - 32, s_end - 32);
#elif defined(__SSE2__)
    _mm_storeu_si128((__m128i *)d, _mm_loadu_si128((const __m128i *)s));
    const size_t adv = 16U - ((uintptr_t)d & 15U);
    d += adv;
    s += adv;
    while ((size_t)(end - d) >= 64U) {
        const __m128i a = _mm_loadu_si128((const __m128i *)s);
        const __m128i b = _mm_loadu_si128((const __m128i *)(s + 16));
        const __m128i c = _mm_loadu_si128((const __m128i *)(s + 32));
        const __m128i e = _mm_loadu_si128((const __m128i *)(s + 48));
        _mm_store_si128((__m128i *)d, a);
        _mm_store_si128((__m128i *)(d + 16), b);
        _mm_store_si128((__m128i *)(d + 32), c);
        _mm_store_si128((__m128i *)(d + 48), e);
        d += 64U;
        s += 64U;
    }
    if ((size_t)(end - d) >= 32U) {
        tq_copy_32(d, s);
        d += 32U;
        s += 32U;
    }
    if ((size_t)(end - d) >= 16U) {
        tq_copy_16(d, s);
    }
    tq_copy_16(end - 16, s_end - 16);
#else
    tq_copy_16(d, s);
    const size_t adv = 16U - ((uintptr_t)d & 15U);
    d += adv;
    s += adv;
    while ((size_t)(end - d) >= 64U) {
        tq_copy_64(d, s);
        d += 64U;
        s += 64U;
    }
    while ((size_t)(end - d) >= 16U) {
        tq_copy_16(d, s);
        d += 16U;
        s += 16U;
    }
    tq_copy_16(end - 16, s_end - 16);
#endif
    return dst;
}

TQ_NO_BUILTIN TRACEQL_PROVIDER_FN(void *, tq_prov_memmove, void *dst, const void *src, size_t n) {
    unsigned char *d = (unsigned char *)dst;
    const unsigned char *s = (const unsigned char *)src;
    if (d == s || n == 0) {
        return dst;
    }
    // Load-both-before-store-both guarantees overlap safety for all sizes <= 32B.
    if (n <= 32) {
        return tq_prov_memcpy(dst, src, n);
    }
    const uintptr_t diff = (d > s) ? (uintptr_t)(d - s) : (uintptr_t)(s - d);
    if (diff >= n) {
        return tq_prov_memcpy(dst, src, n);
    }
    if (d < s) {
        unsigned char *end = d + n;
        while ((size_t)(end - d) >= 32U) {
            tq_copy_32(d, s);
            d += 32U;
            s += 32U;
        }
        if ((size_t)(end - d) >= 16U) {
            tq_copy_16(d, s);
            d += 16U;
            s += 16U;
        }
        while (d < end) {
            *d++ = *s++;
        }
    } else {
        unsigned char *de = d + n;
        const unsigned char *se = s + n;
        while ((size_t)(de - d) >= 32U) {
            de -= 32U;
            se -= 32U;
            tq_copy_32(de, se);
        }
        if ((size_t)(de - d) >= 16U) {
            de -= 16U;
            se -= 16U;
            tq_copy_16(de, se);
        }
        while (de > d) {
            *--de = *--se;
        }
    }
    return dst;
}

#ifdef TRACEQL_PROVIDE_LIBC_SYMBOLS
TQ_NO_BUILTIN void *memcpy(void *dst, const void *src, size_t n) {
    return tq_prov_memcpy(dst, src, n);
}
TQ_NO_BUILTIN void *memmove(void *dst, const void *src, size_t n) {
    return tq_prov_memmove(dst, src, n);
}
#endif
