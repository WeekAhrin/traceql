// Linux direct-syscall clock provider (clock_gettime).

#include "traceql_interpose/provider_kit.h"
#include "traceql_interpose/providers/os/linux/syscall_raw.h"

#if defined(__linux__) && (defined(__x86_64__) || defined(__aarch64__))

TRACEQL_PROVIDER_FN(int, tq_prov_clock_gettime, int clk_id, void *ts) {
    return (int)tq_sys2(TQ_SYS_clock_gettime, (long)clk_id, (long)ts);
}

#endif
