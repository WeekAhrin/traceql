# TraceQL

C++20/23/26 static, LLVM IR, and runtime profiler for performance, GPU telemetry, automatic instrumentation, and security analysis. TraceQL combines a Clang AST plugin (`TraceQL.so`), a post-optimization LLVM IR pass (`TraceQLIR.so`), a zero-alloc runtime (`TraceQLRuntime`), a cross-TU aggregator, and a native CLI (`traceql`) with incremental `.traceql/cache` caching.

## Capabilities

- **Performance & hardware profiling:** `-O0`–`-O3`/`-Os`/`-Oz` IR analysis for L1/L3 locality, struct padding/64B cache-line splits, pointer-chasing, branch predictability, hot-path allocations, and LBR `perf2bolt` / `llvm-bolt` optimization (`--bolt`).
- **Automatic CPU & GPU instrumentation:** `-traceql-auto-trace` and `-traceql-auto-gpu` LLVM pass hooks paired with zero-alloc `TraceQLRuntime`, hardware PMU counters, multi-backend GPU telemetry (`vulkan`, `d3d11`, `d3d12`, `metal`, `opengl`, `bgfx`), and optional Tracy client bridging.
- **Security & concurrency analysis:** points-to & 1-CFA taint tracking, entropy checks, lock-order analysis, inline-asm/`inttoptr` checks, and MITRE/Sigma/SARIF export.
- **Incremental & CI-ready:** SHA-256 + `.d` depfile caching in `.traceql/cache`, `--diff-base` PR filtering, `--min-score` gates, `--compare` regression diffs, and `--emit-patch` FixIt patches.

## Module Layout

- `traceql_base/` — Aho-Corasick matcher, Tarjan fixpoint solver, SHA-256 hasher, header classifier, ELF/PE symbol parsers, `.traceql.json` config loader, and `RuleRegistry`
- `traceql_analysis/` — Behavior classifier, dataset loader (Elastic/Sigma/MalAPI/LOLBAS), entropy analyzer, lock-order analyzer, points-to & 1-CFA taint tracker, and `PerfAnalyzer` scoring/reporting engine
- `traceql_patterns/` — AST call-pattern collector, MITRE/Sigma/SARIF rule emitter, and `ProjectAggregator`
- `traceql_ir/` — LLVM New Pass Manager pass (`-O2` L1/L3 locality, pointer-chasing, branch mispredicts, hot-path allocations, GPU/shader churn & stalls, trace coverage, optional `-traceql-auto-trace` / `-traceql-auto-gpu`, and inline-asm/inttoptr security checks)
- `traceql_plugin/` — Clang AST plugin (struct layout/padding/64B cache-line splits, loop/branch hints, taint/entropy/call-pattern extraction)
- `traceql_runtime/` — Zero-alloc `TraceQLRuntime` static library for CPU auto-trace zones, hardware PMU counters, GPU/shader telemetry (`__traceql_gpu_frame`, `__traceql_gpu_pass`, `__traceql_gpu_shader_enter`/`exit`), and optional Tracy bridge
- `traceql_cli/` — Native C++20 parallel runner with SHA-256 + `.d` depfile incremental caching, `--diff-base` PR filtering, `--merge` mode, `--emit-patch` FixIt diff generator, `--bolt` LBR post-link optimization, and executive report output
- `traceql_tests/` — GoogleTest/GoogleMock test suite (`test_traceql`)
- `traceql_docs/` — Usage and output format documentation
- `traceql_tools/tracy/` — Prebuilt Tracy utilities (`tracy-capture`, `tracy-csvexport`, `tracy-update`; plus `tracy-profiler.exe` and importers on Windows)
- `third_party/tracy/` — Optional Tracy client submodule (enabled with `-DTRACEQL_ENABLE_TRACY=ON`)

## Build & Test

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
# Optional: enable Tracy client backend in TraceQLRuntime
# cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DTRACEQL_ENABLE_TRACY=ON
cmake --build build -j 4
ctest --test-dir build --output-on-failure
```

## Quick Usage

```bash
# Analyze a project from compile_commands.json (AST + LLVM IR preserving -O*, Program Score Report + FixIt patch)
./build/traceql \
  --compile-commands /path/to/compile_commands.json \
  --with-ir \
  --jobs 4 \
  --emit-report report.json \
  --emit-patch fixes.patch

# Analyze and inject automatic CPU/GPU zone instrumentation
./build/traceql \
  --compile-commands /path/to/compile_commands.json \
  --with-ir \
  --auto-trace \
  --emit-report report.md

# Merge pre-generated per-TU pattern JSONs without invoking clang++
./build/traceql --merge --patterns-dir ./patterns --emit-report report.md

# Post-link optimize a binary using LBR perf2bolt + llvm-bolt
./build/traceql --bolt ./build/my_app --bolt-args "--bench"
```

## Runtime Profiling (Environment Variables)

For binaries linked against `TraceQLRuntime`:

```bash
TRACEQL_AUTO_TRACE_REPORT=1 TRACEQL_GPU_REPORT=1 TRACEQL_PMU=1 \
  TRACEQL_DUMP_JSON=profile.json ./build/my_app
./build/traceql --compile-commands build/compile_commands.json \
  --with-ir --runtime-profile profile.json --emit-report weighted.md
```

## Minimal `.traceql.json`

```json
{
  "version": 1,
  "ignore": { "paths": ["third_party/"], "symbols": [] },
  "analysis": { "minScore": 70, "riskThreshold": 40, "hotFunctions": ["draw", "tick"] },
  "instrumentation": { "autoTrace": true, "autoGpu": true },
  "gpu": { "backends": ["vulkan", "opengl", "bgfx"] }
}
```

See [traceql_docs/usage.md](traceql_docs/usage.md) and [traceql_docs/analysis-and-formats.md](traceql_docs/analysis-and-formats.md).
