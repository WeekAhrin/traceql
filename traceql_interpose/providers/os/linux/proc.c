// Linux direct-syscall process & anti-debug providers (getpid/ptrace/exit_group).

#include "traceql_interpose/provider_kit.h"
#include "traceql_interpose/providers/os/linux/syscall_raw.h"

extern void tq_prov_wipe_stack(size_t bytes);

#if defined(__linux__) && (defined(__x86_64__) || defined(__aarch64__))

TRACEQL_PROVIDER_FN(int, tq_prov_getpid, void) {
    return (int)tq_sys0(TQ_SYS_getpid);
}

TRACEQL_PROVIDER_FN(long, tq_prov_ptrace, long req, long pid, void *addr, void *data) {
    long r = tq_sys4(TQ_SYS_ptrace, req, pid, (long)addr, (long)data);
    tq_prov_wipe_stack(64U);
    return r;
}

TRACEQL_PROVIDER_FN(void, tq_prov_exit_group, int code) {
    (void)tq_sys1(TQ_SYS_exit_group, (long)code);
    for (;;) {
        __asm__ __volatile__("");
    }
}

#endif
