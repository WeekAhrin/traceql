#pragma once

/// @file provider_kit.h
/// @brief Lightweight markers and helpers for user-supplied TraceQL interposition providers.
///        Place provider source files in a dedicated `traceql_providers/` directory and
///        link them with `traceql_attach_providers(<target> DIRS ...)`.

#if defined(_WIN32)
#define TRACEQL_PROVIDER_EXPORT __declspec(dllexport)
#else
#define TRACEQL_PROVIDER_EXPORT __attribute__((visibility("default")))
#endif

#if defined(__cplusplus)
#define TRACEQL_PROVIDER_EXTERN_C extern "C"
#else
#define TRACEQL_PROVIDER_EXTERN_C
#endif

/// @brief Declares/defines a TraceQL interposition provider function with C linkage
///        (keeps symbols cleanly separated from ordinary project code).
#if defined(__clang__)
#define TRACEQL_PROVIDER_ANNOTATE \
    __attribute__((annotate("traceql::provider"), annotate("traceql::no_interpose")))
#else
#define TRACEQL_PROVIDER_ANNOTATE
#endif

#define TRACEQL_PROVIDER_FN(ret_type, name, ...) \
    TRACEQL_PROVIDER_EXTERN_C TRACEQL_PROVIDER_EXPORT TRACEQL_PROVIDER_ANNOTATE ret_type name(__VA_ARGS__)

/// @brief Defines a global function-pointer dispatch slot for `mode: "table"` rewrites
///        (e.g. populated at startup via `dlopen` / `dlsym` or custom loader).
#define TRACEQL_DISPATCH_SLOT(slot_name) \
    TRACEQL_PROVIDER_EXTERN_C TRACEQL_PROVIDER_EXPORT void *slot_name = nullptr

/// @brief Declares an external dispatch slot defined in another provider translation unit.
#define TRACEQL_DECLARE_DISPATCH_SLOT(slot_name) \
    TRACEQL_PROVIDER_EXTERN_C extern void *slot_name

/// @brief Binds a loaded function pointer into a `TRACEQL_DISPATCH_SLOT`.
#define TRACEQL_BIND_DISPATCH_SLOT(slot_name, fn_ptr) \
    do {                                              \
        (slot_name) = reinterpret_cast<void *>(fn_ptr); \
    } while (0)
