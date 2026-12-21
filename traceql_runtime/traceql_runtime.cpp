#include "traceql_runtime/traceql_runtime_internal.h"

#include <algorithm>
#include <chrono>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#ifdef __linux__
#include <linux/perf_event.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <unistd.h>
#endif

namespace traceql_rt {

    GlobalZoneStats &globalZoneStats() {
        static GlobalZoneStats *instance = new GlobalZoneStats();
        return *instance;
    }


    thread_local std::array<ActiveZoneSlot, kMaxZoneDepth> g_zone_stack{};
    thread_local size_t g_zone_depth = 0;
    thread_local bool g_in_traceql_runtime = false;

    thread_local std::array<ActiveGpuShaderSlot, kMaxGpuShaderStack> g_gpu_shader_stack{};
    thread_local size_t g_gpu_shader_depth = 0;
    thread_local bool g_in_traceql_gpu_runtime = false;


    const char *gpuBackendName(uint32_t backend_id) noexcept {
        switch (backend_id) {
            case 1:
                return "Vulkan";
            case 2:
                return "D3D11";
            case 3:
                return "D3D12";
            case 4:
                return "Metal";
            case 5:
                return "OpenGL";
            case 6:
                return "OpenGLES";
            case 7:
                return "BGFX";
            default:
                return "Unknown";
        }
    }

    GlobalGpuStats &globalGpuStats() {
        static GlobalGpuStats *instance = new GlobalGpuStats();
        return *instance;
    }

    inline void updateMaxAtomic(std::atomic<uint64_t> &target, uint64_t value) noexcept {
        uint64_t prev = target.load(std::memory_order_relaxed);
        while (value > prev && !target.compare_exchange_weak(prev, value, std::memory_order_relaxed)) {
        }
    }

    void dumpGlobalZoneStats();

    void ensureAtExitRegistered() noexcept {
        static std::atomic<bool> registered{false};
        if (!registered.exchange(true, std::memory_order_acq_rel)) {
            std::atexit(dumpGlobalZoneStats);
        }
    }

    struct PmuState {
        std::mutex mtx;
        int fd_instructions{-1};
        int fd_cycles{-1};
        int fd_branch_misses{-1};
        int fd_l3_misses{-1};
        bool stopped{false};
        PmuSnapshot snapshot{};

        PmuState() {
#ifdef __linux__
            const char *pmu_env = std::getenv("TRACEQL_PMU");
            if (pmu_env == nullptr || std::strcmp(pmu_env, "1") != 0) {
                return;
            }
            auto open_counter = [](uint32_t type, uint64_t config) noexcept -> int {
                struct perf_event_attr pe{};
                pe.size = sizeof(struct perf_event_attr);
                pe.type = type;
                pe.config = config;
                pe.disabled = 1;
                pe.exclude_kernel = 1;
                pe.exclude_hv = 1;
                pe.inherit = 1;
                const long fd = ::syscall(__NR_perf_event_open, &pe, 0, -1, -1, 0);
                if (fd < 0) {
                    return -1;
                }
                ::ioctl(static_cast<int>(fd), PERF_EVENT_IOC_RESET, 0);
                ::ioctl(static_cast<int>(fd), PERF_EVENT_IOC_ENABLE, 0);
                return static_cast<int>(fd);
            };
            fd_instructions = open_counter(PERF_TYPE_HARDWARE, PERF_COUNT_HW_INSTRUCTIONS);
            fd_cycles = open_counter(PERF_TYPE_HARDWARE, PERF_COUNT_HW_CPU_CYCLES);
            fd_branch_misses = open_counter(PERF_TYPE_HARDWARE, PERF_COUNT_HW_BRANCH_MISSES);
            constexpr uint64_t kLlcReadMissConfig = static_cast<uint64_t>(PERF_COUNT_HW_CACHE_LL) |
                                                    (static_cast<uint64_t>(PERF_COUNT_HW_CACHE_OP_READ) << 8) |
                                                    (static_cast<uint64_t>(PERF_COUNT_HW_CACHE_RESULT_MISS) << 16);
            fd_l3_misses = open_counter(PERF_TYPE_HW_CACHE, kLlcReadMissConfig);
#endif
        }

        PmuSnapshot stopAndRead() noexcept {
            std::lock_guard<std::mutex> lock(mtx);
            if (stopped) {
                return snapshot;
            }
            stopped = true;
#ifdef __linux__
            auto read_counter = [](int &fd, bool &ok) noexcept -> uint64_t {
                if (fd < 0) {
                    return 0;
                }
                ::ioctl(fd, PERF_EVENT_IOC_DISABLE, 0);
                uint64_t val = 0;
                const ssize_t n = ::read(fd, &val, sizeof(val));
                ::close(fd);
                fd = -1;
                if (n == static_cast<ssize_t>(sizeof(val))) {
                    ok = true;
                    return val;
                }
                return 0;
            };
            bool ok_inst = false;
            bool ok_cyc = false;
            bool ok_br = false;
            bool ok_l3 = false;
            snapshot.instructions = read_counter(fd_instructions, ok_inst);
            snapshot.cycles = read_counter(fd_cycles, ok_cyc);
            snapshot.branch_misses = read_counter(fd_branch_misses, ok_br);
            snapshot.l3_misses = read_counter(fd_l3_misses, ok_l3);
            snapshot.available = ok_inst || ok_cyc || ok_br || ok_l3;
            if (ok_inst && ok_cyc && snapshot.instructions > 0) {
                snapshot.cpi = static_cast<double>(snapshot.cycles) / static_cast<double>(snapshot.instructions);
            }
#endif
            return snapshot;
        }
    };

    PmuState &globalPmuState() {
        static PmuState *instance = new PmuState();
        return *instance;
    }

    struct PmuAutoInit {
        PmuAutoInit() {
            ensureAtExitRegistered();
            (void)globalPmuState();
        }
    };

    PmuAutoInit g_pmu_auto_init;

    struct ThreadZoneStats {
        std::array<ZoneStatEntry, kMaxZoneStatsSlots> slots{};

        ThreadZoneStats() {
            ensureAtExitRegistered();
        }

        ~ThreadZoneStats() {
            mergeToGlobal();
        }

        void record(const char *name, uint64_t elapsed_ns) noexcept {
            if (name == nullptr) {
                return;
            }
            const uintptr_t addr = reinterpret_cast<uintptr_t>(name);
            const size_t start_idx =
                static_cast<size_t>((addr ^ (addr >> 16)) * 0x9e3779b97f4a7c15ULL) & (kMaxZoneStatsSlots - 1);
            for (size_t probe = 0; probe < kMaxZoneStatsSlots; ++probe) {
                const size_t idx = (start_idx + probe) & (kMaxZoneStatsSlots - 1);
                ZoneStatEntry &entry = slots[idx];
                if (entry.name == name) {
                    ++entry.call_count;
                    entry.total_ns += elapsed_ns;
                    if (elapsed_ns > entry.max_ns) {
                        entry.max_ns = elapsed_ns;
                    }
                    return;
                }
                if (entry.name == nullptr) {
                    entry.name = name;
                    entry.call_count = 1;
                    entry.total_ns = elapsed_ns;
                    entry.max_ns = elapsed_ns;
                    return;
                }
            }
        }

        void mergeToGlobal() noexcept {
            try {
                GlobalZoneStats &global = globalZoneStats();
                std::lock_guard<std::mutex> lock(global.mtx);
                for (ZoneStatEntry &entry : slots) {
                    if (entry.name == nullptr || entry.call_count == 0) {
                        continue;
                    }
                    GlobalZoneEntry &dst = global.zones[entry.name];
                    dst.call_count += entry.call_count;
                    dst.total_ns += entry.total_ns;
                    if (entry.max_ns > dst.max_ns) {
                        dst.max_ns = entry.max_ns;
                    }
                    entry.name = nullptr;
                    entry.call_count = 0;
                    entry.total_ns = 0;
                    entry.max_ns = 0;
                }
            } catch (...) {
            }
        }
    };

    thread_local ThreadZoneStats g_thread_zone_stats;

    struct ThreadGpuPassStats {
        std::array<GpuPassStatEntry, kMaxGpuPassSlots> slots{};

        ThreadGpuPassStats() {
            ensureAtExitRegistered();
        }

        ~ThreadGpuPassStats() {
            mergeToGlobal();
        }

        void record(const char *pass_name, uint16_t view_id, uint64_t gpu_ns, uint64_t cpu_submit_ns, uint32_t draws,
                    uint32_t computes) noexcept {
            const char *resolved_name = (pass_name != nullptr) ? pass_name : "<anon>";
            const uintptr_t addr = reinterpret_cast<uintptr_t>(resolved_name);
            const size_t hash = ((addr ^ (addr >> 16)) * 0x9e3779b97f4a7c15ULL) ^
                                (static_cast<size_t>(view_id) * 0x517cc1b727220a95ULL);
            const size_t start_idx = hash & (kMaxGpuPassSlots - 1);
            for (size_t probe = 0; probe < kMaxGpuPassSlots; ++probe) {
                const size_t idx = (start_idx + probe) & (kMaxGpuPassSlots - 1);
                GpuPassStatEntry &entry = slots[idx];
                if (entry.pass_name == resolved_name && entry.view_id == view_id) {
                    ++entry.samples;
                    entry.total_gpu_ns += gpu_ns;
                    if (gpu_ns > entry.max_gpu_ns) {
                        entry.max_gpu_ns = gpu_ns;
                    }
                    entry.total_cpu_submit_ns += cpu_submit_ns;
                    entry.total_draws += draws;
                    entry.total_computes += computes;
                    return;
                }
                if (entry.pass_name == nullptr) {
                    entry.pass_name = resolved_name;
                    entry.view_id = view_id;
                    entry.samples = 1;
                    entry.total_gpu_ns = gpu_ns;
                    entry.max_gpu_ns = gpu_ns;
                    entry.total_cpu_submit_ns = cpu_submit_ns;
                    entry.total_draws = draws;
                    entry.total_computes = computes;
                    return;
                }
            }
        }

        void mergeToGlobal() noexcept {
            try {
                GlobalGpuStats &global = globalGpuStats();
                std::lock_guard<std::mutex> lock(global.mtx);
                for (GpuPassStatEntry &entry : slots) {
                    if (entry.pass_name == nullptr || entry.samples == 0) {
                        continue;
                    }
                    std::string key = std::string(entry.pass_name) + "#" + std::to_string(entry.view_id);
                    GlobalGpuPassEntry &dst = global.passes[key];
                    if (dst.pass_name.empty()) {
                        dst.pass_name = entry.pass_name;
                        dst.view_id = entry.view_id;
                    }
                    dst.samples += entry.samples;
                    dst.total_gpu_ns += entry.total_gpu_ns;
                    if (entry.max_gpu_ns > dst.max_gpu_ns) {
                        dst.max_gpu_ns = entry.max_gpu_ns;
                    }
                    dst.total_cpu_submit_ns += entry.total_cpu_submit_ns;
                    dst.total_draws += entry.total_draws;
                    dst.total_computes += entry.total_computes;
                    entry = GpuPassStatEntry{};
                }
            } catch (...) {
            }
        }
    };

    struct ThreadGpuShaderStats {
        std::array<GpuShaderStatEntry, kMaxGpuShaderSlots> slots{};

        ThreadGpuShaderStats() {
            ensureAtExitRegistered();
        }

        ~ThreadGpuShaderStats() {
            mergeToGlobal();
        }

        void record(const char *name, uint64_t submit_ns) noexcept {
            if (name == nullptr) {
                return;
            }
            const uintptr_t addr = reinterpret_cast<uintptr_t>(name);
            const size_t start_idx =
                static_cast<size_t>((addr ^ (addr >> 16)) * 0x9e3779b97f4a7c15ULL) & (kMaxGpuShaderSlots - 1);
            for (size_t probe = 0; probe < kMaxGpuShaderSlots; ++probe) {
                const size_t idx = (start_idx + probe) & (kMaxGpuShaderSlots - 1);
                GpuShaderStatEntry &entry = slots[idx];
                if (entry.name == name) {
                    ++entry.calls;
                    entry.total_submit_ns += submit_ns;
                    if (submit_ns > entry.max_submit_ns) {
                        entry.max_submit_ns = submit_ns;
                    }
                    return;
                }
                if (entry.name == nullptr) {
                    entry.name = name;
                    entry.calls = 1;
                    entry.total_submit_ns = submit_ns;
                    entry.max_submit_ns = submit_ns;
                    return;
                }
            }
        }

        void mergeToGlobal() noexcept {
            try {
                GlobalGpuStats &global = globalGpuStats();
                std::lock_guard<std::mutex> lock(global.mtx);
                for (GpuShaderStatEntry &entry : slots) {
                    if (entry.name == nullptr || entry.calls == 0) {
                        continue;
                    }
                    GlobalGpuShaderEntry &dst = global.shaders[entry.name];
                    dst.calls += entry.calls;
                    dst.total_submit_ns += entry.total_submit_ns;
                    if (entry.max_submit_ns > dst.max_submit_ns) {
                        dst.max_submit_ns = entry.max_submit_ns;
                    }
                    entry = GpuShaderStatEntry{};
                }
            } catch (...) {
            }
        }
    };

    thread_local ThreadGpuPassStats g_thread_gpu_pass_stats;
    thread_local ThreadGpuShaderStats g_thread_gpu_shader_stats;

    PmuSnapshot stopAndReadPmu() noexcept {
        return globalPmuState().stopAndRead();
    }

    void mergeCurrentThreadStats() noexcept {
        g_thread_zone_stats.mergeToGlobal();
        g_thread_gpu_pass_stats.mergeToGlobal();
        g_thread_gpu_shader_stats.mergeToGlobal();
    }

    inline uint64_t nowNs() noexcept {
        return static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::nanoseconds>(
                std::chrono::steady_clock::now().time_since_epoch())
                .count());
    }


} // namespace traceql_rt

using namespace traceql_rt;

extern "C" void __traceql_zone_enter(const char *name) noexcept {
    if (g_in_traceql_runtime) {
        return;
    }
    g_in_traceql_runtime = true;
    if (g_zone_depth >= kMaxZoneDepth) {
        ++g_zone_depth;
        g_in_traceql_runtime = false;
        return;
    }
    ActiveZoneSlot &slot = g_zone_stack[g_zone_depth++];
    slot.name = name != nullptr ? name : "<anon>";
    slot.start_ns = nowNs();
    slot.active = true;
#if TRACEQL_HAS_TRACY_C
    const size_t len = std::strlen(slot.name);
    const uint64_t srcloc = ___tracy_alloc_srcloc_name(0, "<traceql-ir>", 12, slot.name, len, slot.name, len, 0);
    slot.tracy_ctx = ___tracy_emit_zone_begin_alloc(srcloc, 1);
#endif
    g_in_traceql_runtime = false;
}

extern "C" void __traceql_zone_exit() noexcept {
    if (g_in_traceql_runtime || g_zone_depth == 0) {
        return;
    }
    g_in_traceql_runtime = true;
    --g_zone_depth;
    if (g_zone_depth >= kMaxZoneDepth) {
        g_in_traceql_runtime = false;
        return;
    }
    ActiveZoneSlot &slot = g_zone_stack[g_zone_depth];
    if (!slot.active) {
        g_in_traceql_runtime = false;
        return;
    }
    slot.active = false;
    const uint64_t end_ns = nowNs();
    const uint64_t elapsed_ns = (end_ns >= slot.start_ns) ? (end_ns - slot.start_ns) : 0;
    g_thread_zone_stats.record(slot.name, elapsed_ns);
#if TRACEQL_HAS_TRACY_C
    ___tracy_emit_zone_end(slot.tracy_ctx);
#endif
    g_in_traceql_runtime = false;
}

extern "C" void __traceql_frame_mark() noexcept {
#if TRACEQL_HAS_TRACY_C
    TracyCFrameMark;
#endif
}

extern "C" void __traceql_frame_mark_named(const char *name) noexcept {
#if TRACEQL_HAS_TRACY_C
    if (name != nullptr) {
        TracyCFrameMarkNamed(name);
    }
#else
    (void)name;
#endif
}

extern "C" void __traceql_plot_i64(const char *name, int64_t value) noexcept {
#if TRACEQL_HAS_TRACY_C
    if (name != nullptr) {
        TracyCPlotI(name, value);
    }
#else
    (void)name;
    (void)value;
#endif
}

extern "C" void __traceql_plot_f64(const char *name, double value) noexcept {
#if TRACEQL_HAS_TRACY_C
    if (name != nullptr) {
        TracyCPlot(name, value);
    }
#else
    (void)name;
    (void)value;
#endif
}

extern "C" void __traceql_gpu_frame(uint64_t gpu_ns, uint64_t wait_render_ns, uint64_t wait_submit_ns, uint32_t draws,
                                    uint32_t computes, uint32_t blits, uint64_t gpu_mem_bytes) noexcept {
    ensureAtExitRegistered();
    GlobalGpuFrameStats &stats = globalGpuFrameStats();
    stats.frames.fetch_add(1, std::memory_order_relaxed);
    stats.total_gpu_ns.fetch_add(gpu_ns, std::memory_order_relaxed);
    updateMaxAtomic(stats.max_gpu_ns, gpu_ns);
    stats.total_wait_render_ns.fetch_add(wait_render_ns, std::memory_order_relaxed);
    stats.total_wait_submit_ns.fetch_add(wait_submit_ns, std::memory_order_relaxed);
    stats.total_draws.fetch_add(draws, std::memory_order_relaxed);
    stats.total_computes.fetch_add(computes, std::memory_order_relaxed);
    stats.total_blits.fetch_add(blits, std::memory_order_relaxed);
    stats.last_gpu_mem_bytes.store(gpu_mem_bytes, std::memory_order_relaxed);

#if TRACEQL_HAS_TRACY_C
    TracyCPlot("GPU.FrameTimeNs", static_cast<double>(gpu_ns));
    TracyCPlot("GPU.WaitRenderNs", static_cast<double>(wait_render_ns));
    TracyCPlot("GPU.WaitSubmitNs", static_cast<double>(wait_submit_ns));
    TracyCPlot("GPU.DrawCalls", static_cast<double>(draws));
    TracyCPlot("GPU.ComputeCalls", static_cast<double>(computes));
    TracyCPlot("GPU.BlitCalls", static_cast<double>(blits));
    TracyCPlot("GPU.MemoryBytes", static_cast<double>(gpu_mem_bytes));
#endif
}

extern "C" void __traceql_gpu_pass(const char *pass_name, uint16_t view_id, uint64_t gpu_ns, uint64_t cpu_submit_ns,
                                   uint32_t draws, uint32_t computes) noexcept {
    g_thread_gpu_pass_stats.record(pass_name, view_id, gpu_ns, cpu_submit_ns, draws, computes);

#if TRACEQL_HAS_TRACY_C
    char plot_name[128];
    std::snprintf(plot_name, sizeof(plot_name), "GPU.Pass.%s.Ns", pass_name != nullptr ? pass_name : "<anon>");
    TracyCPlot(plot_name, static_cast<double>(gpu_ns));
#endif
}

extern "C" void __traceql_gpu_shader_enter(const char *shader_or_pass_name) noexcept {
    if (g_in_traceql_gpu_runtime) {
        return;
    }
    g_in_traceql_gpu_runtime = true;
    if (g_gpu_shader_depth >= kMaxGpuShaderStack) {
        ++g_gpu_shader_depth;
        g_in_traceql_gpu_runtime = false;
        return;
    }
    ActiveGpuShaderSlot &slot = g_gpu_shader_stack[g_gpu_shader_depth++];
    slot.name = shader_or_pass_name != nullptr ? shader_or_pass_name : "<anon>";
    slot.start_ns = nowNs();
    slot.active = true;
#if TRACEQL_HAS_TRACY_C
    const size_t len = std::strlen(slot.name);
    const uint64_t srcloc = ___tracy_alloc_srcloc_name(0, "<traceql-gpu>", 13, slot.name, len, slot.name, len, 0);
    slot.tracy_ctx = ___tracy_emit_zone_begin_alloc(srcloc, 1);
#endif
    g_in_traceql_gpu_runtime = false;
}

extern "C" void __traceql_gpu_shader_exit() noexcept {
    if (g_in_traceql_gpu_runtime || g_gpu_shader_depth == 0) {
        return;
    }
    g_in_traceql_gpu_runtime = true;
    --g_gpu_shader_depth;
    if (g_gpu_shader_depth >= kMaxGpuShaderStack) {
        g_in_traceql_gpu_runtime = false;
        return;
    }
    ActiveGpuShaderSlot &slot = g_gpu_shader_stack[g_gpu_shader_depth];
    if (!slot.active) {
        g_in_traceql_gpu_runtime = false;
        return;
    }
    slot.active = false;
    const uint64_t end_ns = nowNs();
    const uint64_t elapsed_ns = (end_ns >= slot.start_ns) ? (end_ns - slot.start_ns) : 0;
    g_thread_gpu_shader_stats.record(slot.name, elapsed_ns);
#if TRACEQL_HAS_TRACY_C
    ___tracy_emit_zone_end(slot.tracy_ctx);
#endif
    g_in_traceql_gpu_runtime = false;
}

extern "C" void __traceql_gpu_set_backend(uint32_t backend_id, const char *device_name) noexcept {
    ensureAtExitRegistered();
    try {
        GlobalGpuStats &global_gpu = globalGpuStats();
        std::lock_guard<std::mutex> lock(global_gpu.mtx);
        global_gpu.backend_id = backend_id;
        if (device_name != nullptr) {
            global_gpu.device_name = device_name;
        } else {
            global_gpu.device_name.clear();
        }
    } catch (...) {
    }
}
