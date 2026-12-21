#include "traceql_runtime/traceql_runtime_internal.h"

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

namespace traceql_rt {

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
        mergeCurrentThreadStats();
        const PmuSnapshot pmu = stopAndReadPmu();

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


} // namespace traceql_rt
