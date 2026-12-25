// Volatile stack scrubber used across syscall/provider boundaries.

#include "traceql_interpose/provider_kit.h"
#include "traceql_interpose/providers/base/provider_macros.h"

#include <stddef.h>

TQ_OPT_NONE TRACEQL_PROVIDER_FN(void, tq_prov_wipe_stack, size_t bytes) {
    if (bytes > 1024U) {
        bytes = 1024U;
    }
    volatile unsigned char scrub[1024];
    for (size_t i = 0; i < bytes; ++i) {
        scrub[i] = 0;
    }
#if defined(__clang__) || defined(__GNUC__)
    __asm__ __volatile__("" : : "r"(scrub) : "memory");
#endif
}
