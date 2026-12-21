#pragma once

#include <stddef.h>
#include <stdint.h>

#if defined(_WIN32)
#define TRACEQL_ARTIFACT_EXPORT __declspec(dllexport)
#else
#define TRACEQL_ARTIFACT_EXPORT __attribute__((visibility("default")))
#endif

#ifdef __cplusplus
extern "C" {
#endif

/// @brief ABI version for external post-link artifact pass plugins (no LLVM dependency).
#define TRACEQL_ARTIFACT_PASS_API_VERSION 1u

/// @brief Request passed to a dynamically loaded artifact pass plugin.
typedef struct TraceqlArtifactPassRequest {
    uint32_t api_version;       ///< Always TRACEQL_ARTIFACT_PASS_API_VERSION.
    const char *pass_name;      ///< Configured pass name from .traceql.json.
    const char *artifact_path;  ///< Path to the linked binary/library.
    const char *context_json;   ///< Full JSON string of ArtifactContext.
    const char *options_json;   ///< Optional JSON string of pass-specific options.
    char *findings_buf;         ///< Caller-allocated UTF-8 buffer for output JSON `{"findings":[...]}`.
    size_t findings_buf_size;   ///< Size of `findings_buf` in bytes.
    char *error_buf;            ///< Caller-allocated buffer for error/summary text.
    size_t error_buf_size;      ///< Size of `error_buf` in bytes.
} TraceqlArtifactPassRequest;

/// @brief Entrypoint symbol name exported by C/C++ artifact pass plugins.
/// @return 0 on success (pass ok), non-zero on failure.
typedef int (*TraceqlArtifactPassFn)(const TraceqlArtifactPassRequest *req);

#ifdef __cplusplus
}
#endif
