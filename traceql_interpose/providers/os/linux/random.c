// Linux direct-syscall CSPRNG provider (getrandom).

#include "traceql_interpose/provider_kit.h"
#include "traceql_interpose/providers/os/linux/syscall_raw.h"

extern void tq_prov_wipe_stack(size_t bytes);

#if defined(__linux__) && (defined(__x86_64__) || defined(__aarch64__))

TRACEQL_PROVIDER_FN(long, tq_prov_getrandom, void *buf, size_t len, unsigned flags) {
    long r = tq_sys3(TQ_SYS_getrandom, (long)buf, (long)len, (long)flags);
    tq_prov_wipe_stack(64U);
    return r;
}

#endif
