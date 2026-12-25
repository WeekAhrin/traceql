// High-performance memory fill provider (LLVM-libc style).
// Branchless overlapping head-tail for small sizes, SSE2/AVX2 aligned 4x unrolled
// loops for medium sizes, and ERMS `rep stosb` for large buffers.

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

#ifndef TQ_MEMSET_ERMS_THRESHOLD
#define TQ_MEMSET_ERMS_THRESHOLD 4096U
#endif

TQ_NO_BUILTIN TRACEQL_PROVIDER_FN(void *, tq_prov_memset, void *dst, int c, size_t n) {
    unsigned char *d = (unsigned char *)dst;
    const unsigned char v = (unsigned char)(c & 0xff);
    const uint64_t pat64 = (uint64_t)v * 0x0101010101010101ULL;

    if (TQ_LIKELY(n <= 32)) {
        if (n <= 16) {
            if (n <= 8) {
                if (n <= 4) {
                    if (n == 0) {
                        return dst;
                    }
                    if (n == 1) {
                        d[0] = v;
                        return dst;
                    }
                    if (n == 4) {
                        tq_store_u32(d, (uint32_t)pat64);
                        return dst;
                    }
                    tq_store_u16(d, (uint16_t)pat64);
                    d[n - 1] = v;
                    return dst;
                }
                const uint32_t p32 = (uint32_t)pat64;
                tq_store_u32(d, p32);
                tq_store_u32(d + n - 4, p32);
                return dst;
            }
            tq_store_u64(d, pat64);
            tq_store_u64(d + n - 8, pat64);
            return dst;
        }
#if defined(__SSE2__)
        const __m128i v16 = _mm_set1_epi8((char)v);
        _mm_storeu_si128((__m128i *)d, v16);
        _mm_storeu_si128((__m128i *)(d + n - 16), v16);
#elif defined(__ARM_NEON) || defined(__aarch64__)
        const uint8x16_t v16 = vdupq_n_u8(v);
        vst1q_u8(d, v16);
        vst1q_u8(d + n - 16, v16);
#else
        tq_store_u64(d, pat64);
        tq_store_u64(d + 8, pat64);
        tq_store_u64(d + n - 16, pat64);
        tq_store_u64(d + n - 8, pat64);
#endif
        return dst;
    }

#if defined(__x86_64__) && (defined(__clang__) || defined(__GNUC__))
    if (n >= TQ_MEMSET_ERMS_THRESHOLD) {
        unsigned char *td = d;
        size_t tc = n;
        __asm__ __volatile__("rep stosb" : "+D"(td), "+c"(tc) : "a"(v) : "memory");
        return dst;
    }
#endif

    unsigned char *end = d + n;
#if defined(__AVX2__)
    const __m256i v32 = _mm256_set1_epi8((char)v);
    if (n <= 64) {
        _mm256_storeu_si256((__m256i *)d, v32);
        _mm256_storeu_si256((__m256i *)(end - 32), v32);
        return dst;
    }
    _mm256_storeu_si256((__m256i *)d, v32);
    d += 32U - ((uintptr_t)d & 31U);
    while ((size_t)(end - d) >= 128U) {
        _mm256_store_si256((__m256i *)d, v32);
        _mm256_store_si256((__m256i *)(d + 32), v32);
        _mm256_store_si256((__m256i *)(d + 64), v32);
        _mm256_store_si256((__m256i *)(d + 96), v32);
        d += 128U;
    }
    while ((size_t)(end - d) >= 32U) {
        _mm256_store_si256((__m256i *)d, v32);
        d += 32U;
    }
    _mm256_storeu_si256((__m256i *)(end - 32), v32);
#elif defined(__SSE2__)
    const __m128i v16 = _mm_set1_epi8((char)v);
    if (n <= 64) {
        _mm_storeu_si128((__m128i *)d, v16);
        _mm_storeu_si128((__m128i *)(d + 16), v16);
        _mm_storeu_si128((__m128i *)(end - 32), v16);
        _mm_storeu_si128((__m128i *)(end - 16), v16);
        return dst;
    }
    _mm_storeu_si128((__m128i *)d, v16);
    d += 16U - ((uintptr_t)d & 15U);
    while ((size_t)(end - d) >= 64U) {
        _mm_store_si128((__m128i *)d, v16);
        _mm_store_si128((__m128i *)(d + 16), v16);
        _mm_store_si128((__m128i *)(d + 32), v16);
        _mm_store_si128((__m128i *)(d + 48), v16);
        d += 64U;
    }
    if ((size_t)(end - d) >= 32U) {
        _mm_store_si128((__m128i *)d, v16);
        _mm_store_si128((__m128i *)(d + 16), v16);
        d += 32U;
    }
    if ((size_t)(end - d) >= 16U) {
        _mm_store_si128((__m128i *)d, v16);
    }
    _mm_storeu_si128((__m128i *)(end - 16), v16);
#elif defined(__ARM_NEON) || defined(__aarch64__)
    const uint8x16_t v16 = vdupq_n_u8(v);
    while ((size_t)(end - d) >= 64U) {
        vst1q_u8(d, v16);
        vst1q_u8(d + 16, v16);
        vst1q_u8(d + 32, v16);
        vst1q_u8(d + 48, v16);
        d += 64U;
    }
    while ((size_t)(end - d) >= 16U) {
        vst1q_u8(d, v16);
        d += 16U;
    }
    vst1q_u8(end - 16, v16);
#else
    while ((size_t)(end - d) >= 32U) {
        tq_store_u64(d, pat64);
        tq_store_u64(d + 8, pat64);
        tq_store_u64(d + 16, pat64);
        tq_store_u64(d + 24, pat64);
        d += 32U;
    }
    while ((size_t)(end - d) >= 8U) {
        tq_store_u64(d, pat64);
        d += 8U;
    }
    tq_store_u64(end - 8, pat64);
#endif
    return dst;
}

#ifdef TRACEQL_PROVIDE_LIBC_SYMBOLS
TQ_NO_BUILTIN void *memset(void *dst, int c, size_t n) {
    return tq_prov_memset(dst, c, n);
}
#endif
