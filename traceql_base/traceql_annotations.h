#pragma once

/// @file traceql_annotations.h
/// @brief Unified C/C++ annotations recognized across TraceQL AST, LLVM IR, and Interposition passes.
///        Uses standard `[[clang::annotate("...")]]` when compiled with Clang and degrades cleanly
///        to no-ops on other compilers so annotated code stays portable across C89-23 and C++98-29.

#if defined(__clang__) && defined(__cplusplus) && __cplusplus >= 201103L
#define TRACEQL_ANNOTATE(tag) [[clang::annotate(tag)]]
#elif defined(__clang__)
#define TRACEQL_ANNOTATE(tag) __attribute__((annotate(tag)))
#else
#define TRACEQL_ANNOTATE(tag)
#endif

// --- Interposition & Provider ---
#define TRACEQL_NO_INTERPOSE       TRACEQL_ANNOTATE("traceql::no_interpose")
#define TRACEQL_PROVIDER           TRACEQL_ANNOTATE("traceql::provider")

// --- Performance & Auto-Tracing ---
#define TRACEQL_HOT                TRACEQL_ANNOTATE("traceql::hot")
#define TRACEQL_COLD               TRACEQL_ANNOTATE("traceql::cold")
#define TRACEQL_NO_ALLOC           TRACEQL_ANNOTATE("traceql::no_alloc")
#define TRACEQL_NO_AUTO_TRACE      TRACEQL_ANNOTATE("traceql::no_auto_trace")
#define TRACEQL_FORCE_TRACE        TRACEQL_ANNOTATE("traceql::force_trace")

// --- Rules & Suppression ---
#define TRACEQL_SUPPRESS(rule_id)  TRACEQL_ANNOTATE("traceql::suppress:" rule_id)
