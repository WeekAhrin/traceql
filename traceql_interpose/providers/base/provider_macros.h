#pragma once
// Shared attributes, unaligned load/store primitives, and bit ops for modular
// TraceQL interposition providers. Works cleanly on Clang, GCC (C and C++), and MSVC.

#include <stdint.h>

#if defined(__clang__)
#define TQ_NO_BUILTIN __attribute__((no_builtin, noinline))
#define TQ_OPT_NONE   __attribute__((noinline))
#define TQ_LIKELY(x)   __builtin_expect(!!(x), 1)
#define TQ_UNLIKELY(x) __builtin_expect(!!(x), 0)
#elif defined(__GNUC__)
#define TQ_NO_BUILTIN __attribute__((noinline))
#define TQ_OPT_NONE   __attribute__((noinline))
#define TQ_LIKELY(x)   __builtin_expect(!!(x), 1)
#define TQ_UNLIKELY(x) __builtin_expect(!!(x), 0)
#else
#define TQ_NO_BUILTIN
#define TQ_OPT_NONE
#define TQ_LIKELY(x)   (x)
#define TQ_UNLIKELY(x) (x)
#endif

#if defined(__clang__) || defined(__GNUC__)
typedef uint16_t tq_u16_u __attribute__((aligned(1), may_alias));
typedef uint32_t tq_u32_u __attribute__((aligned(1), may_alias));
typedef uint64_t tq_u64_u __attribute__((aligned(1), may_alias));

static inline uint16_t tq_load_u16(const void *p) { return *(const tq_u16_u *)p; }
static inline void tq_store_u16(void *p, uint16_t v) { *(tq_u16_u *)p = v; }
static inline uint32_t tq_load_u32(const void *p) { return *(const tq_u32_u *)p; }
static inline void tq_store_u32(void *p, uint32_t v) { *(tq_u32_u *)p = v; }
static inline uint64_t tq_load_u64(const void *p) { return *(const tq_u64_u *)p; }
static inline void tq_store_u64(void *p, uint64_t v) { *(tq_u64_u *)p = v; }

static inline int tq_ctz32(uint32_t x) { return __builtin_ctz(x); }
static inline int tq_ctz64(uint64_t x) { return __builtin_ctzll(x); }
static inline int tq_clz32(uint32_t x) { return __builtin_clz(x); }
static inline int tq_clz64(uint64_t x) { return __builtin_clzll(x); }
#else
static inline uint16_t tq_load_u16(const void *p) {
    const unsigned char *b = (const unsigned char *)p;
    return (uint16_t)b[0] | ((uint16_t)b[1] << 8);
}
static inline void tq_store_u16(void *p, uint16_t v) {
    unsigned char *b = (unsigned char *)p;
    b[0] = (unsigned char)(v & 0xffu);
    b[1] = (unsigned char)(v >> 8);
}
static inline uint32_t tq_load_u32(const void *p) {
    const unsigned char *b = (const unsigned char *)p;
    return (uint32_t)b[0] | ((uint32_t)b[1] << 8) | ((uint32_t)b[2] << 16) | ((uint32_t)b[3] << 24);
}
static inline void tq_store_u32(void *p, uint32_t v) {
    unsigned char *b = (unsigned char *)p;
    b[0] = (unsigned char)(v & 0xffu);
    b[1] = (unsigned char)((v >> 8) & 0xffu);
    b[2] = (unsigned char)((v >> 16) & 0xffu);
    b[3] = (unsigned char)(v >> 24);
}
static inline uint64_t tq_load_u64(const void *p) {
    return (uint64_t)tq_load_u32(p) | ((uint64_t)tq_load_u32((const unsigned char *)p + 4) << 32);
}
static inline void tq_store_u64(void *p, uint64_t v) {
    tq_store_u32(p, (uint32_t)(v & 0xffffffffu));
    tq_store_u32((unsigned char *)p + 4, (uint32_t)(v >> 32));
}
static inline int tq_ctz32(uint32_t x) {
    int n = 0;
    while ((x & 1u) == 0u) { x >>= 1; ++n; }
    return n;
}
static inline int tq_ctz64(uint64_t x) {
    int n = 0;
    while ((x & 1ULL) == 0ULL) { x >>= 1; ++n; }
    return n;
}
static inline int tq_clz32(uint32_t x) {
    int n = 0;
    uint32_t m = 0x80000000u;
    while ((x & m) == 0u) { m >>= 1; ++n; }
    return n;
}
static inline int tq_clz64(uint64_t x) {
    int n = 0;
    uint64_t m = 0x8000000000000000ULL;
    while ((x & m) == 0ULL) { m >>= 1; ++n; }
    return n;
}
#endif
