// Linux direct-syscall file I/O providers (open/read/write/close).

#include "traceql_interpose/provider_kit.h"
#include "traceql_interpose/providers/os/linux/syscall_raw.h"

extern void tq_prov_wipe_stack(size_t bytes);

#if defined(__linux__) && (defined(__x86_64__) || defined(__aarch64__))

TRACEQL_PROVIDER_FN(int, tq_prov_open, const char *path, int flags, int mode) {
    long r = tq_sys4(TQ_SYS_openat, TQ_AT_FDCWD, (long)path, (long)flags, (long)mode);
    tq_prov_wipe_stack(64U);
    return (int)r;
}

TRACEQL_PROVIDER_FN(long, tq_prov_read, int fd, void *buf, size_t len) {
    long r = tq_sys3(TQ_SYS_read, (long)fd, (long)buf, (long)len);
    tq_prov_wipe_stack(64U);
    return r;
}

TRACEQL_PROVIDER_FN(long, tq_prov_write, int fd, const void *buf, size_t len) {
    return tq_sys3(TQ_SYS_write, (long)fd, (long)buf, (long)len);
}

TRACEQL_PROVIDER_FN(int, tq_prov_close, int fd) {
    return (int)tq_sys1(TQ_SYS_close, (long)fd);
}

#endif
