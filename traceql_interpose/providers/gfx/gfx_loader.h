#pragma once
// Lazy dynamic-library slot resolver for OpenGL / GLX / EGL / X11 / Wayland / xkbcommon.

#include "traceql_interpose/provider_kit.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef void *(*tq_gfx_proc_loader_fn)(const char *sym_name);

/// Registers an optional graphics proc loader (e.g. glXGetProcAddressARB / eglGetProcAddress)
/// consulted first for `gl*` symbols before falling back to dlsym/GetProcAddress.
TRACEQL_PROVIDER_EXPORT void tq_prov_gfx_set_proc_loader(tq_gfx_proc_loader_fn loader);

/// Opens `lib_name` (or returns cached handle). Thread-safe, fixed 32-entry cache.
TRACEQL_PROVIDER_EXPORT void *tq_prov_dlopen_cached(const char *lib_name);

/// Looks up `sym_name` across a `|`-separated list of candidate library names.
TRACEQL_PROVIDER_EXPORT void *tq_prov_dlsym_cached(const char *lib_list, const char *sym_name);

/// Cold resolver invoked by TraceQL `mode: "lazy_dl"` slots.
/// Populates `*slot` with release semantics and returns the resolved function pointer.
TRACEQL_PROVIDER_EXPORT void *tq_prov_dl_resolve_slot(void **slot, const char *lib_list, const char *sym_name);

#ifdef __cplusplus
}
#endif
