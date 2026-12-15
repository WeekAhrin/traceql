#pragma once

#include <cstdint>

#ifdef __cplusplus
extern "C" {
#endif

/// @brief Enters an automatic TraceQL instrumentation zone (called by TraceQLIR -traceql-auto-trace).
void __traceql_zone_enter(const char *name) noexcept;

/// @brief Exits the most recently entered TraceQL zone on the current thread.
void __traceql_zone_exit() noexcept;

/// @brief Marks a main frame boundary (bridges to Tracy FrameMark when enabled).
void __traceql_frame_mark() noexcept;

/// @brief Marks a named secondary frame boundary.
void __traceql_frame_mark_named(const char *name) noexcept;

/// @brief Emits an integer telemetry plot sample.
void __traceql_plot_i64(const char *name, int64_t value) noexcept;

/// @brief Emits a floating-point telemetry plot sample.
void __traceql_plot_f64(const char *name, double value) noexcept;

/// @brief Records per-frame GPU timing, wait times, draw/compute/blit counts, and memory usage.
void __traceql_gpu_frame(uint64_t gpu_ns, uint64_t wait_render_ns, uint64_t wait_submit_ns, uint32_t draws,
                         uint32_t computes, uint32_t blits, uint64_t gpu_mem_bytes) noexcept;

/// @brief Records per-pass GPU and CPU submit timing and dispatch counts.
void __traceql_gpu_pass(const char *pass_name, uint16_t view_id, uint64_t gpu_ns, uint64_t cpu_submit_ns,
                        uint32_t draws, uint32_t computes) noexcept;

/// @brief Enters a GPU shader or draw submission timing scope on the current thread.
void __traceql_gpu_shader_enter(const char *shader_or_pass_name) noexcept;

/// @brief Exits the most recently entered GPU shader or draw submission timing scope on the current thread.
void __traceql_gpu_shader_exit() noexcept;

/// @brief Sets the active GPU backend ID (0=Unknown, 1=Vulkan, 2=D3D11, 3=D3D12, 4=Metal, 5=OpenGL, 6=OpenGLES, 7=BGFX)
/// and device name for GPU execution reporting.
void __traceql_gpu_set_backend(uint32_t backend_id, const char *device_name) noexcept;

#ifdef __cplusplus
} // extern "C"
#endif
