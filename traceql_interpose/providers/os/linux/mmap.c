// Linux direct-syscall anonymous memory provider (mmap/munmap).

#include "traceql_interpose/provider_kit.h"
#include "traceql_interpose/providers/os/linux/syscall_raw.h"

#if defined(__linux__) && (defined(__x86_64__) || defined(__aarch64__))

TRACEQL_PROVIDER_FN(void *, tq_prov_mmap, void *addr, size_t len, int prot, int flags, int fd, long off) {
    long r = tq_sys6(TQ_SYS_mmap, (long)addr, (long)len, (long)prot, (long)flags, (long)fd, off);
    if (r < 0 && r > -4096) {
        return (void *)0;
    }
    return (void *)r;
}

TRACEQL_PROVIDER_FN(int, tq_prov_munmap, void *addr, size_t len) {
    return (int)tq_sys2(TQ_SYS_munmap, (long)addr, (long)len);
}

#endif
