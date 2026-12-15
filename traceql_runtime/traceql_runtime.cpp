#include "traceql_runtime/traceql_runtime.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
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

#ifdef __linux__
#include <linux/perf_event.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <unistd.h>
#endif

namespace {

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

    GlobalZoneStats &globalZoneStats() {
        static GlobalZoneStats *instance = new GlobalZoneStats();
        return *instance;
    }

    constexpr size_t kMaxZoneDepth = 256;
    constexpr size_t kMaxZoneStatsSlots = 256;
    constexpr size_t kMaxGpuPassSlots = 128;
    constexpr size_t kMaxGpuShaderStack = 64;
    constexpr size_t kMaxGpuShaderSlots = 256;
    thread_local std::array<ActiveZoneSlot, kMaxZoneDepth> g_zone_stack{};
    thread_local size_t g_zone_depth = 0;
    thread_local bool g_in_traceql_runtime = false;

    struct ActiveGpuShaderSlot {
#if TRACEQL_HAS_TRACY_C
        TracyCZoneCtx tracy_ctx{};
#endif
        const char *name{nullptr};
        uint64_t start_ns{0};
        bool active{false};
    };

    thread_local std::array<ActiveGpuShaderSlot, kMaxGpuShaderStack> g_gpu_shader_stack{};
    thread_local size_t g_gpu_shader_depth = 0;
    thread_local bool g_in_traceql_gpu_runtime = false;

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

    GlobalGpuFrameStats &globalGpuFrameStats() {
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

    struct PmuSnapshot {
        uint64_t instructions{0};
        uint64_t cycles{0};
        double cpi{0.0};
        uint64_t branch_misses{0};
        uint64_t l3_misses{0};
        bool available{false};
    };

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

    void writeJsonEscaped(std::FILE *fp, const std::string &s) {
        std::fputc('"', fp);
        for (const unsigned char c : s) {
            switch (c) {
            case '"':
                std::fputs("\\\"", fp);
                break;
            case '\\':
                std::fputs("\\\\", fp);
                break;
            case '\b':
                std::fputs("\\b", fp);
                break;
            case '\f':
                std::fputs("\\f", fp);
                break;
            case '\n':
                std::fputs("\\n", fp);
                break;
            case '\r':
                std::fputs("\\r", fp);
                break;
            case '\t':
                std::fputs("\\t", fp);
                break;
            default:
                if (c < 0x20) {
                    std::fprintf(fp, "\\u%04x", static_cast<unsigned int>(c));
                } else {
                    std::fputc(c, fp);
                }
                break;
            }
        }
        std::fputc('"', fp);
    }

    void dumpGlobalZoneStats() {
        g_thread_zone_stats.mergeToGlobal();
        g_thread_gpu_pass_stats.mergeToGlobal();
        g_thread_gpu_shader_stats.mergeToGlobal();
        const PmuSnapshot pmu = globalPmuState().stopAndRead();

        auto env_is_one = [](const char *name) noexcept -> bool {
            const char *v = std::getenv(name);
            return v != nullptr && std::strcmp(v, "1") == 0;
        };
        const bool dump_summary = env_is_one("TRACEQL_DUMP_SUMMARY") || env_is_one("TRACEQL_AUTO_TRACE_REPORT");
        const bool dump_gpu = dump_summary || env_is_one("TRACEQL_GPU_REPORT");
        const char *json_env = std::getenv("TRACEQL_DUMP_JSON");
        const bool dump_json = (json_env != nullptr && json_env[0] != '\0');
        if (!dump_summary && !dump_gpu && !dump_json) {
            return;
        }

        struct SummaryRow {
            std::string name;
            GlobalZoneEntry stats;
        };
        std::vector<SummaryRow> rows;
        {
            GlobalZoneStats &global = globalZoneStats();
            std::lock_guard<std::mutex> lock(global.mtx);
            rows.reserve(global.zones.size());
            for (const auto &[name, stats] : global.zones) {
                rows.push_back(SummaryRow{name, stats});
            }
        }

        std::sort(rows.begin(), rows.end(), [](const SummaryRow &a, const SummaryRow &b) {
            return a.stats.total_ns > b.stats.total_ns;
        });

        GlobalGpuFrameStats &frame_atomic = globalGpuFrameStats();
        const uint64_t gpu_frames = frame_atomic.frames.load(std::memory_order_relaxed);
        const uint64_t gpu_total_ns = frame_atomic.total_gpu_ns.load(std::memory_order_relaxed);
        const uint64_t gpu_max_ns = frame_atomic.max_gpu_ns.load(std::memory_order_relaxed);
        const uint64_t gpu_wait_render_ns = frame_atomic.total_wait_render_ns.load(std::memory_order_relaxed);
        const uint64_t gpu_wait_submit_ns = frame_atomic.total_wait_submit_ns.load(std::memory_order_relaxed);
        const uint64_t gpu_total_draws = frame_atomic.total_draws.load(std::memory_order_relaxed);
        const uint64_t gpu_total_computes = frame_atomic.total_computes.load(std::memory_order_relaxed);
        const uint64_t gpu_total_blits = frame_atomic.total_blits.load(std::memory_order_relaxed);
        const uint64_t gpu_last_mem_bytes = frame_atomic.last_gpu_mem_bytes.load(std::memory_order_relaxed);

        std::vector<GlobalGpuPassEntry> pass_rows;
        struct GpuShaderRow {
            std::string name;
            GlobalGpuShaderEntry stats;
        };
        std::vector<GpuShaderRow> shader_rows;
        uint32_t gpu_backend_id = 0;
        std::string gpu_device_name;
        {
            GlobalGpuStats &global_gpu = globalGpuStats();
            std::lock_guard<std::mutex> lock(global_gpu.mtx);
            gpu_backend_id = global_gpu.backend_id;
            gpu_device_name = global_gpu.device_name;
            pass_rows.reserve(global_gpu.passes.size());
            for (const auto &[key, entry] : global_gpu.passes) {
                (void)key;
                pass_rows.push_back(entry);
            }
            shader_rows.reserve(global_gpu.shaders.size());
            for (const auto &[name, entry] : global_gpu.shaders) {
                shader_rows.push_back(GpuShaderRow{name, entry});
            }
        }

        std::sort(pass_rows.begin(), pass_rows.end(), [](const GlobalGpuPassEntry &a, const GlobalGpuPassEntry &b) {
            return a.total_gpu_ns > b.total_gpu_ns;
        });
        std::sort(shader_rows.begin(), shader_rows.end(), [](const GpuShaderRow &a, const GpuShaderRow &b) {
            return a.stats.total_submit_ns > b.stats.total_submit_ns;
        });
        const bool has_gpu_data = (gpu_frames > 0 || !pass_rows.empty() || !shader_rows.empty() ||
                                   gpu_backend_id != 0 || !gpu_device_name.empty());

        if (dump_json) {
            std::FILE *fp = std::fopen(json_env, "wb");
            if (fp != nullptr) {
                std::fputs("{\n  \"zones\": [\n", fp);
                for (size_t i = 0; i < rows.size(); ++i) {
                    const SummaryRow &row = rows[i];
                    std::fputs("    {\"name\": ", fp);
                    writeJsonEscaped(fp, row.name);
                    std::fprintf(fp, ", \"calls\": %llu, \"total_ns\": %llu, \"max_ns\": %llu}%s\n",
                                 static_cast<unsigned long long>(row.stats.call_count),
                                 static_cast<unsigned long long>(row.stats.total_ns),
                                 static_cast<unsigned long long>(row.stats.max_ns),
                                 (i + 1 < rows.size()) ? "," : "");
                }
                std::fputs("  ]", fp);
                if (pmu.available) {
                    std::fprintf(fp,
                                 ",\n  \"pmu\": {\n"
                                 "    \"instructions\": %llu,\n"
                                 "    \"cycles\": %llu,\n"
                                 "    \"cpi\": %.4f,\n"
                                 "    \"branch_misses\": %llu,\n"
                                 "    \"l3_misses\": %llu\n"
                                 "  }",
                                 static_cast<unsigned long long>(pmu.instructions),
                                 static_cast<unsigned long long>(pmu.cycles), pmu.cpi,
                                 static_cast<unsigned long long>(pmu.branch_misses),
                                 static_cast<unsigned long long>(pmu.l3_misses));
                }
                if (has_gpu_data) {
                    std::fputs(",\n  \"gpu\": {\n    \"backend\": ", fp);
                    writeJsonEscaped(fp, gpuBackendName(gpu_backend_id));
                    std::fputs(",\n    \"device\": ", fp);
                    writeJsonEscaped(fp, gpu_device_name.empty() ? std::string("unknown") : gpu_device_name);
                    std::fprintf(fp,
                                 ",\n"
                                 "    \"frames\": %llu,\n"
                                 "    \"total_gpu_ns\": %llu,\n"
                                 "    \"max_gpu_ns\": %llu,\n"
                                 "    \"total_wait_render_ns\": %llu,\n"
                                 "    \"total_wait_submit_ns\": %llu,\n"
                                 "    \"total_draws\": %llu,\n"
                                 "    \"total_computes\": %llu,\n"
                                 "    \"total_blits\": %llu,\n"
                                 "    \"last_gpu_mem_bytes\": %llu,\n"
                                 "    \"passes\": [\n",
                                 static_cast<unsigned long long>(gpu_frames),
                                 static_cast<unsigned long long>(gpu_total_ns),
                                 static_cast<unsigned long long>(gpu_max_ns),
                                 static_cast<unsigned long long>(gpu_wait_render_ns),
                                 static_cast<unsigned long long>(gpu_wait_submit_ns),
                                 static_cast<unsigned long long>(gpu_total_draws),
                                 static_cast<unsigned long long>(gpu_total_computes),
                                 static_cast<unsigned long long>(gpu_total_blits),
                                 static_cast<unsigned long long>(gpu_last_mem_bytes));
                    for (size_t i = 0; i < pass_rows.size(); ++i) {
                        const GlobalGpuPassEntry &p = pass_rows[i];
                        std::fputs("      {\"pass\": ", fp);
                        writeJsonEscaped(fp, p.pass_name);
                        std::fprintf(fp,
                                     ", \"view_id\": %u, \"samples\": %llu, \"total_gpu_ns\": %llu, "
                                     "\"max_gpu_ns\": %llu, \"total_cpu_submit_ns\": %llu, \"draws\": %llu, "
                                     "\"computes\": %llu}%s\n",
                                     static_cast<unsigned int>(p.view_id),
                                     static_cast<unsigned long long>(p.samples),
                                     static_cast<unsigned long long>(p.total_gpu_ns),
                                     static_cast<unsigned long long>(p.max_gpu_ns),
                                     static_cast<unsigned long long>(p.total_cpu_submit_ns),
                                     static_cast<unsigned long long>(p.total_draws),
                                     static_cast<unsigned long long>(p.total_computes),
                                     (i + 1 < pass_rows.size()) ? "," : "");
                    }
                    std::fputs("    ],\n    \"shaders\": [\n", fp);
                    for (size_t i = 0; i < shader_rows.size(); ++i) {
                        const GpuShaderRow &s = shader_rows[i];
                        std::fputs("      {\"name\": ", fp);
                        writeJsonEscaped(fp, s.name);
                        std::fprintf(fp,
                                     ", \"calls\": %llu, \"total_submit_ns\": %llu, \"max_submit_ns\": %llu}%s\n",
                                     static_cast<unsigned long long>(s.stats.calls),
                                     static_cast<unsigned long long>(s.stats.total_submit_ns),
                                     static_cast<unsigned long long>(s.stats.max_submit_ns),
                                     (i + 1 < shader_rows.size()) ? "," : "");
                    }
                    std::fputs("    ]\n  }", fp);
                }
                std::fputs("\n}\n", fp);
                std::fclose(fp);
            } else {
                std::fprintf(stderr, "[traceql-runtime] error: unable to open TRACEQL_DUMP_JSON path: %s\n", json_env);
            }
        }

        if (dump_summary) {
            if (!rows.empty()) {
                const size_t limit = std::min<size_t>(rows.size(), 20);
                std::fprintf(stderr, "\n[traceql-runtime] Top %zu hottest zones:\n", limit);
                std::fprintf(stderr, "  %-48s %10s %12s %12s %12s\n", "zone", "calls", "total_ms", "avg_us", "max_us");
                for (size_t i = 0; i < limit; ++i) {
                    const SummaryRow &row = rows[i];
                    const double total_ms = static_cast<double>(row.stats.total_ns) / 1e6;
                    const double avg_us =
                        row.stats.call_count > 0
                            ? (static_cast<double>(row.stats.total_ns) / static_cast<double>(row.stats.call_count)) / 1e3
                            : 0.0;
                    const double max_us = static_cast<double>(row.stats.max_ns) / 1e3;
                    std::fprintf(stderr, "  %-48.48s %10llu %12.3f %12.3f %12.3f\n", row.name.c_str(),
                                 static_cast<unsigned long long>(row.stats.call_count), total_ms, avg_us, max_us);
                }
            }

            if (pmu.available) {
                std::fprintf(stderr,
                             "\n[traceql-runtime] PMU: instructions=%llu cycles=%llu cpi=%.3f branch_misses=%llu "
                             "l3_misses=%llu\n",
                             static_cast<unsigned long long>(pmu.instructions),
                             static_cast<unsigned long long>(pmu.cycles), pmu.cpi,
                             static_cast<unsigned long long>(pmu.branch_misses),
                             static_cast<unsigned long long>(pmu.l3_misses));
            }
        }

        if (dump_gpu && has_gpu_data) {
            std::fprintf(stderr, "\n[traceql-gpu] GPU Execution Summary (backend=%s device=%s):\n",
                         gpuBackendName(gpu_backend_id),
                         gpu_device_name.empty() ? "unknown" : gpu_device_name.c_str());
            if (gpu_frames > 0) {
                const double avg_gpu_ms =
                    (static_cast<double>(gpu_total_ns) / static_cast<double>(gpu_frames)) / 1e6;
                const double max_gpu_ms = static_cast<double>(gpu_max_ns) / 1e6;
                const double avg_wait_render_ms =
                    (static_cast<double>(gpu_wait_render_ns) / static_cast<double>(gpu_frames)) / 1e6;
                const double avg_wait_submit_ms =
                    (static_cast<double>(gpu_wait_submit_ns) / static_cast<double>(gpu_frames)) / 1e6;
                const double avg_draws = static_cast<double>(gpu_total_draws) / static_cast<double>(gpu_frames);
                const double mem_mb = static_cast<double>(gpu_last_mem_bytes) / (1024.0 * 1024.0);
                std::fprintf(stderr,
                             "  frames=%llu avg_gpu_ms=%.3f max_gpu_ms=%.3f wait_render_ms=%.3f "
                             "wait_submit_ms=%.3f draws=%llu (%.1f/f) computes=%llu blits=%llu gpu_mem=%.2f MiB\n",
                             static_cast<unsigned long long>(gpu_frames), avg_gpu_ms, max_gpu_ms,
                             avg_wait_render_ms, avg_wait_submit_ms,
                             static_cast<unsigned long long>(gpu_total_draws), avg_draws,
                             static_cast<unsigned long long>(gpu_total_computes),
                             static_cast<unsigned long long>(gpu_total_blits), mem_mb);
            }

            if (!pass_rows.empty()) {
                const size_t limit = std::min<size_t>(pass_rows.size(), 20);
                std::fprintf(stderr, "  Top %zu GPU passes:\n", limit);
                std::fprintf(stderr, "  %-32s %5s %8s %10s %10s %10s %10s %8s %8s\n", "pass", "view", "samples",
                             "total_ms", "avg_us", "max_us", "submit_us", "draws", "computes");
                for (size_t i = 0; i < limit; ++i) {
                    const GlobalGpuPassEntry &p = pass_rows[i];
                    const double total_ms = static_cast<double>(p.total_gpu_ns) / 1e6;
                    const double avg_us =
                        p.samples > 0
                            ? (static_cast<double>(p.total_gpu_ns) / static_cast<double>(p.samples)) / 1e3
                            : 0.0;
                    const double max_us = static_cast<double>(p.max_gpu_ns) / 1e3;
                    const double avg_submit_us =
                        p.samples > 0
                            ? (static_cast<double>(p.total_cpu_submit_ns) / static_cast<double>(p.samples)) / 1e3
                            : 0.0;
                    std::fprintf(stderr, "  %-32.32s %5u %8llu %10.3f %10.3f %10.3f %10.3f %8llu %8llu\n",
                                 p.pass_name.c_str(), static_cast<unsigned int>(p.view_id),
                                 static_cast<unsigned long long>(p.samples), total_ms, avg_us, max_us, avg_submit_us,
                                 static_cast<unsigned long long>(p.total_draws),
                                 static_cast<unsigned long long>(p.total_computes));
                }
            }

            if (!shader_rows.empty()) {
                const size_t limit = std::min<size_t>(shader_rows.size(), 20);
                std::fprintf(stderr, "  Top %zu GPU shader/draw submits:\n", limit);
                std::fprintf(stderr, "  %-48s %10s %12s %12s %12s\n", "shader_or_pass", "calls", "total_ms",
                             "avg_us", "max_us");
                for (size_t i = 0; i < limit; ++i) {
                    const GpuShaderRow &s = shader_rows[i];
                    const double total_ms = static_cast<double>(s.stats.total_submit_ns) / 1e6;
                    const double avg_us =
                        s.stats.calls > 0
                            ? (static_cast<double>(s.stats.total_submit_ns) / static_cast<double>(s.stats.calls)) / 1e3
                            : 0.0;
                    const double max_us = static_cast<double>(s.stats.max_submit_ns) / 1e3;
                    std::fprintf(stderr, "  %-48.48s %10llu %12.3f %12.3f %12.3f\n", s.name.c_str(),
                                 static_cast<unsigned long long>(s.stats.calls), total_ms, avg_us, max_us);
                }
            }
        }
    }

    inline uint64_t nowNs() noexcept {
        return static_cast<uint64_t>(
            std::chrono::duration_cast<std::chrono::nanoseconds>(
                std::chrono::steady_clock::now().time_since_epoch())
                .count());
    }

} // namespace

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
