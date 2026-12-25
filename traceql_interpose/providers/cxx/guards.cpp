// Freestanding thread-safe atomic static-local init guards (__cxa_guard_*).

#include "traceql_interpose/provider_kit.h"

#include <stdint.h>

TRACEQL_PROVIDER_FN(int, tq_prov_guard_acquire, uint64_t *guard) {
    uint64_t expected = 0;
    while (!__atomic_compare_exchange_n(guard, &expected, 2ULL, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) {
        if (expected == 1ULL) {
            return 0; // Already initialized.
        }
        expected = 0;
#if defined(__x86_64__)
        __asm__ __volatile__("pause" ::: "memory");
#elif defined(__aarch64__)
        __asm__ __volatile__("yield" ::: "memory");
#endif
    }
    return 1; // Caller must initialize.
}

TRACEQL_PROVIDER_FN(void, tq_prov_guard_release, uint64_t *guard) {
    __atomic_store_n(guard, 1ULL, __ATOMIC_RELEASE);
}

TRACEQL_PROVIDER_FN(void, tq_prov_guard_abort, uint64_t *guard) {
    __atomic_store_n(guard, 0ULL, __ATOMIC_RELEASE);
}

TRACEQL_PROVIDER_FN(int, tq_prov_cxa_atexit, void (*)(void *), void *, void *) {
    return 0;
}

#ifdef TRACEQL_PROVIDE_CXX_SYMBOLS
extern "C" {
int __cxa_guard_acquire(uint64_t *g) { return tq_prov_guard_acquire(g); }
void __cxa_guard_release(uint64_t *g) { tq_prov_guard_release(g); }
void __cxa_guard_abort(uint64_t *g) { tq_prov_guard_abort(g); }
int __cxa_atexit(void (*fn)(void *), void *arg, void *dso) { return tq_prov_cxa_atexit(fn, arg, dso); }
}
#endif
