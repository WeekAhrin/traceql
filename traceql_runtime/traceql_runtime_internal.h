#pragma once

#include "traceql_runtime/traceql_runtime.h"

#include <array>
#include <atomic>
#include <cstdint>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

#if defined(TRACY_ENABLE) && __has_include(<tracy/TracyC.h>)
#include <tracy/TracyC.h>
#define TRACEQL_HAS_TRACY_C 1
#else
#define TRACEQL_HAS_TRACY_C 0
#endif

namespace traceql_rt {

    struct ActiveZoneSlot {
#if TRACEQL_HAS_TRACY_C
        TracyCZoneCtx tracy_ctx{};
#endif
        const char *name{nullptr};
        uint64_t start_ns{0};
        bool active{false};
    };

    struct ZoneStatEntry {
        const char *name{nullptr};
        uint64_t call_count{0};
        uint64_t total_ns{0};
        uint64_t max_ns{0};
    };

    struct GlobalZoneEntry {
        uint64_t call_count{0};
        uint64_t total_ns{0};
        uint64_t max_ns{0};
    };

    struct GlobalZoneStats {
        std::mutex mtx;
        std::unordered_map<std::string, GlobalZoneEntry> zones;
    };


    constexpr size_t kMaxZoneDepth = 256;
    constexpr size_t kMaxZoneStatsSlots = 256;
    constexpr size_t kMaxGpuPassSlots = 128;
    constexpr size_t kMaxGpuShaderStack = 64;
    constexpr size_t kMaxGpuShaderSlots = 256;

    struct ActiveGpuShaderSlot {
#if TRACEQL_HAS_TRACY_C
        TracyCZoneCtx tracy_ctx{};
#endif
        const char *name{nullptr};
        uint64_t start_ns{0};
        bool active{false};
    };


    struct GpuPassStatEntry {
        const char *pass_name{nullptr};
        uint16_t view_id{0};
        uint64_t samples{0};
        uint64_t total_gpu_ns{0};
        uint64_t max_gpu_ns{0};
        uint64_t total_cpu_submit_ns{0};
        uint64_t total_draws{0};
        uint64_t total_computes{0};
    };

    struct GpuShaderStatEntry {
        const char *name{nullptr};
        uint64_t calls{0};
        uint64_t total_submit_ns{0};
        uint64_t max_submit_ns{0};
    };

    struct GlobalGpuPassEntry {
        std::string pass_name;
        uint16_t view_id{0};
        uint64_t samples{0};
        uint64_t total_gpu_ns{0};
        uint64_t max_gpu_ns{0};
        uint64_t total_cpu_submit_ns{0};
        uint64_t total_draws{0};
        uint64_t total_computes{0};
    };

    struct GlobalGpuShaderEntry {
        uint64_t calls{0};
        uint64_t total_submit_ns{0};
        uint64_t max_submit_ns{0};
    };

    struct GlobalGpuFrameStats {
        std::atomic<uint64_t> frames{0};
        std::atomic<uint64_t> total_gpu_ns{0};
        std::atomic<uint64_t> max_gpu_ns{0};
        std::atomic<uint64_t> total_wait_render_ns{0};
        std::atomic<uint64_t> total_wait_submit_ns{0};
        std::atomic<uint64_t> total_draws{0};
        std::atomic<uint64_t> total_computes{0};
        std::atomic<uint64_t> total_blits{0};
        std::atomic<uint64_t> last_gpu_mem_bytes{0};
    };

    inline GlobalGpuFrameStats &globalGpuFrameStats() {
        static GlobalGpuFrameStats *instance = new GlobalGpuFrameStats();
        return *instance;
    }

    struct GlobalGpuStats {
        std::mutex mtx;
        uint32_t backend_id{0};
        std::string device_name;
        std::unordered_map<std::string, GlobalGpuPassEntry> passes;
        std::unordered_map<std::string, GlobalGpuShaderEntry> shaders;
    };

    struct PmuSnapshot {
        uint64_t instructions{0};
        uint64_t cycles{0};
        double cpi{0.0};
        uint64_t branch_misses{0};
        uint64_t l3_misses{0};
        bool available{false};
    };


    const char *gpuBackendName(uint32_t backend_id) noexcept;
    GlobalZoneStats &globalZoneStats();
    GlobalGpuStats &globalGpuStats();
    void updateMaxAtomic(std::atomic<uint64_t> &target, uint64_t value) noexcept;
    void ensureAtExitRegistered() noexcept;
    void dumpGlobalZoneStats();
    void mergeCurrentThreadStats() noexcept;
    PmuSnapshot stopAndReadPmu() noexcept;

} // namespace traceql_rt
