// Thread-safe fixed-capacity lazy dlopen/dlsym resolver for TraceQL `mode: "lazy_dl"`.
// Supports `|`-separated fallback library lists and an optional GL proc-address hook.

#include "traceql_interpose/providers/gfx/gfx_loader.h"

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#else
#include <dlfcn.h>
#endif

#define TQ_DL_CACHE_CAP 32
#define TQ_DL_NAME_CAP  128

typedef struct {
    char name[TQ_DL_NAME_CAP];
    void *handle;
} TqDlCacheEntry;

static TqDlCacheEntry g_dl_cache[TQ_DL_CACHE_CAP];
static int g_dl_lock = 0;
static tq_gfx_proc_loader_fn g_gfx_proc_loader = NULL;

static void tq_dl_lock_acquire(void) {
    while (__atomic_exchange_n(&g_dl_lock, 1, __ATOMIC_ACQUIRE) != 0) {
#if defined(__x86_64__)
        __asm__ __volatile__("pause" ::: "memory");
#elif defined(__aarch64__)
        __asm__ __volatile__("yield" ::: "memory");
#endif
    }
}

static void tq_dl_lock_release(void) {
    __atomic_store_n(&g_dl_lock, 0, __ATOMIC_RELEASE);
}

static void *tq_os_dlopen(const char *lib_name) {
#if defined(_WIN32)
    return (void *)LoadLibraryA(lib_name);
#else
    return dlopen(lib_name, RTLD_LAZY | RTLD_LOCAL);
#endif
}

static void *tq_os_dlsym(void *handle, const char *sym_name) {
#if defined(_WIN32)
    return (void *)GetProcAddress((HMODULE)handle, sym_name);
#else
    return dlsym(handle, sym_name);
#endif
}

TRACEQL_PROVIDER_EXPORT TRACEQL_PROVIDER_ANNOTATE void tq_prov_gfx_set_proc_loader(tq_gfx_proc_loader_fn loader) {
    __atomic_store_n(&g_gfx_proc_loader, loader, __ATOMIC_RELEASE);
}

TRACEQL_PROVIDER_EXPORT TRACEQL_PROVIDER_ANNOTATE void *tq_prov_dlopen_cached(const char *lib_name) {
    if (!lib_name || lib_name[0] == '\0') {
        return NULL;
    }
    const size_t len = strlen(lib_name);
    if (len >= TQ_DL_NAME_CAP) {
        return NULL;
    }

    tq_dl_lock_acquire();
    for (int i = 0; i < TQ_DL_CACHE_CAP; ++i) {
        if (g_dl_cache[i].name[0] != '\0' && strcmp(g_dl_cache[i].name, lib_name) == 0) {
            void *h = g_dl_cache[i].handle;
            tq_dl_lock_release();
            return h;
        }
    }
    void *handle = tq_os_dlopen(lib_name);
    if (handle != NULL) {
        for (int i = 0; i < TQ_DL_CACHE_CAP; ++i) {
            if (g_dl_cache[i].name[0] == '\0') {
                memcpy(g_dl_cache[i].name, lib_name, len + 1);
                g_dl_cache[i].handle = handle;
                break;
            }
        }
    }
    tq_dl_lock_release();
    return handle;
}

TRACEQL_PROVIDER_EXPORT TRACEQL_PROVIDER_ANNOTATE void *tq_prov_dlsym_cached(const char *lib_list, const char *sym_name) {
    if (!sym_name || sym_name[0] == '\0') {
        return NULL;
    }

    // Consult optional GL proc-address hook (e.g. glXGetProcAddressARB / eglGetProcAddress) for `gl*` (not `glX*`).
    if (sym_name[0] == 'g' && sym_name[1] == 'l' && sym_name[2] != 'X') {
        tq_gfx_proc_loader_fn loader = __atomic_load_n(&g_gfx_proc_loader, __ATOMIC_ACQUIRE);
        if (loader != NULL) {
            void *p = loader(sym_name);
            if (p != NULL) {
                return p;
            }
        }
    }

    if (!lib_list || lib_list[0] == '\0') {
        return NULL;
    }

    const char *cur = lib_list;
    char candidate[TQ_DL_NAME_CAP];
    while (*cur != '\0') {
        const char *sep = strchr(cur, '|');
        const size_t part_len = sep ? (size_t)(sep - cur) : strlen(cur);
        if (part_len > 0 && part_len < TQ_DL_NAME_CAP) {
            memcpy(candidate, cur, part_len);
            candidate[part_len] = '\0';
            void *h = tq_prov_dlopen_cached(candidate);
            if (h != NULL) {
                void *sym = tq_os_dlsym(h, sym_name);
                if (sym != NULL) {
                    return sym;
                }
            }
        }
        if (!sep) {
            break;
        }
        cur = sep + 1;
    }
    return NULL;
}

TRACEQL_PROVIDER_EXPORT TRACEQL_PROVIDER_ANNOTATE void *tq_prov_dl_resolve_slot(
    void **slot, const char *lib_list, const char *sym_name) {
    if (slot != NULL) {
        void *cached = __atomic_load_n(slot, __ATOMIC_ACQUIRE);
        if (cached != NULL) {
            return cached;
        }
    }
    void *fn = tq_prov_dlsym_cached(lib_list, sym_name);
    if (fn == NULL) {
        fprintf(stderr, "[traceql/lazy_dl] unresolved symbol '%s' in '%s'\n",
                sym_name ? sym_name : "(null)",
                lib_list ? lib_list : "(null)");
        abort();
    }
    if (slot != NULL) {
        __atomic_store_n(slot, fn, __ATOMIC_RELEASE);
    }
    return fn;
}
