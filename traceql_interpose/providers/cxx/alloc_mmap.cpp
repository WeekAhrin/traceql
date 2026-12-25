// Freestanding mmap-backed heap provider for operator new / delete.
// Uses anonymous private SYS_mmap arenas (PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS).

#include "traceql_interpose/provider_kit.h"

#include <stddef.h>
#include <stdint.h>

extern "C" void *tq_prov_mmap(void *addr, size_t len, int prot, int flags, int fd, long off);
extern "C" int tq_prov_munmap(void *addr, size_t len);

namespace {
constexpr int kProtRw = 0x3;
constexpr int kMapPrivAnon = 0x22;
constexpr size_t kHeaderSize = 16U;
constexpr size_t kPageSize = 4096U;

size_t alignUp(size_t n, size_t a) {
    return (n + a - 1U) & ~(a - 1U);
}
} // namespace

TRACEQL_PROVIDER_FN(void *, tq_prov_alloc, size_t size) {
    if (size == 0U) {
        size = 1U;
    }
#if defined(__linux__) && (defined(__x86_64__) || defined(__aarch64__))
    const size_t total = alignUp(size + kHeaderSize, kPageSize);
    void *base = tq_prov_mmap(nullptr, total, kProtRw, kMapPrivAnon, -1, 0);
    if (!base) {
        return nullptr;
    }
    *reinterpret_cast<size_t *>(base) = total;
    return reinterpret_cast<unsigned char *>(base) + kHeaderSize;
#else
    (void)size;
    return nullptr;
#endif
}

TRACEQL_PROVIDER_FN(void, tq_prov_free, void *ptr) {
    if (!ptr) {
        return;
    }
#if defined(__linux__) && (defined(__x86_64__) || defined(__aarch64__))
    void *base = reinterpret_cast<unsigned char *>(ptr) - kHeaderSize;
    const size_t total = *reinterpret_cast<size_t *>(base);
    if (total >= kPageSize) {
        (void)tq_prov_munmap(base, total);
    }
#endif
}

#ifdef TRACEQL_PROVIDE_CXX_SYMBOLS
extern "C" {
void *_Znwm(size_t n) { return tq_prov_alloc(n); }
void *_Znam(size_t n) { return tq_prov_alloc(n); }
void _ZdlPv(void *p) { tq_prov_free(p); }
void _ZdlPvm(void *p, size_t) { tq_prov_free(p); }
void _ZdaPv(void *p) { tq_prov_free(p); }
void *_ZnwmSt11align_val_t(size_t n, size_t) { return tq_prov_alloc(n); }
void _ZdlPvmSt11align_val_t(void *p, size_t, size_t) { tq_prov_free(p); }
}
#endif
