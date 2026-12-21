# TraceQL

Static, LLVM IR, shader, post-codegen, and runtime profiler for performance, GPU telemetry, automatic instrumentation, and security analysis. Built with C++20; analyzes **C** and **C++11/14/17/20/23/26/29** codebases supported by Clang/LLVM. TraceQL combines a Clang AST plugin (`TraceQL.so`), a post-optimization LLVM IR pass (`TraceQLIR.so`), a shader analyzer (`traceql_shader`), a post-codegen analyzer (`traceql_codegen`), a zero-alloc runtime (`TraceQLRuntime`), and a native CLI (`traceql`) with incremental `.traceql/cache` caching.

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
- `traceql_shader/` — Shader analyzer for SPIR-V (built-in parser + optional `SPIRV-Reflect`/`SPIRV-Cross`), GLSL, HLSL, Metal/MSL, WGSL, bgfx `.sc`/`.bin`, plus optional `spirv-val`/`malioc`/`rga` CLI adapters
- `traceql_codegen/` — Post-codegen machine-code analyzer (`llvm-objdump`/`objdump`, optional `llvm-mca`, optional `Zydis` x86-64 and `Capstone` ARM64 byte decoders)
- `traceql_runtime/` — Zero-alloc `TraceQLRuntime` static library for CPU auto-trace zones, hardware PMU counters, GPU/shader telemetry (`__traceql_gpu_frame`, `__traceql_gpu_pass`, `__traceql_gpu_shader_enter`/`exit`), and optional Tracy bridge
- `cmake/` — `TraceQL.cmake` helper (`traceql_attach`) for incremental Ninja/CMake/CTest integration
- `traceql_docs/ci/` — Reusable `traceql-template.yml` GitHub Actions workflow (copy to your repo's `.github/workflows/traceql.yml`)
- `traceql_cli/` — Native C++20 parallel runner with SHA-256 + `.d` depfile incremental caching, `--diff-base` PR filtering, `--merge` mode, `--emit-patch` FixIt diff generator, `--bolt` LBR post-link optimization, and executive report output
- `traceql_tests/` — GoogleTest/GoogleMock test suite (`test_traceql`)
- `traceql_docs/` — Usage and output format documentation
- `traceql_tools/tracy/` — Prebuilt Tracy utilities (`tracy-capture`, `tracy-csvexport`, `tracy-update`; plus `tracy-profiler.exe` and importers on Windows)
- `third_party/tracy/` — Optional Tracy client submodule (enabled with `-DTRACEQL_ENABLE_TRACY=ON`)

## Build & Test

```bash
# Default build (CPU-only developers download zero GPU/codegen dependencies)
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build -j$(nproc)
ctest --test-dir build --output-on-failure

# Pure CPU-only build (excludes shader & post-codegen modules)
cmake -S . -B build-cpu -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DTRACEQL_ENABLE_GPU=OFF -DTRACEQL_ENABLE_CODEGEN=OFF

# Full build with optional fetched libs (SPIRV-Reflect, SPIRV-Cross, Zydis, Capstone)
cmake -S . -B build-full -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DTRACEQL_ENABLE_GPU=ON -DTRACEQL_FETCH_GPU_DEPS=ON \
  -DTRACEQL_ENABLE_CODEGEN=ON -DTRACEQL_FETCH_CODEGEN_DEPS=ON
# Optional: -DTRACEQL_FETCH_SPIRV_TOOLS=ON (heavy) -DTRACEQL_ENABLE_TRACY=ON
```

## Quick Integration (Like GoogleTest)

1. Auto-generate a project-agnostic `.traceql.json` (detects CPU targets, multi-backend GPUs, and shader dirs automatically):

```bash
./build/traceql --init
```

2. Attach in `CMakeLists.txt`:

```cmake
list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/third_party/traceql/cmake")
include(TraceQL)

traceql_attach(my_app
  SHADERS "${CMAKE_CURRENT_SOURCE_DIR}/shaders"
  CONFIG "${CMAKE_CURRENT_SOURCE_DIR}/.traceql.json"
  BASELINE "${CMAKE_CURRENT_SOURCE_DIR}/.traceql/baseline.json"
  ENABLE_IR          # Incremental TraceQLIR.so pass (Clang)
  ENABLE_AST         # Incremental TraceQL.so plugin (Clang)
  PROFILE_RUN        # Run & profile after linking
  PROFILE_MODE auto  # auto | trace | perf | none
  PROFILE_TIMEOUT 15 # Guard against hanging GUI/daemon binaries
  CTEST              # Register TraceQL.<target>.{Binary,Shaders} in CTest
)
```

During `cmake --build`, TraceQL prints compact **Rail / Timeline** summaries (use `VERBOSE` for full finding cards and the `├─ hotspots` timing table):

```text
┌ traceql app
├─ shaders   59% [######....]  1 warn   ui.frag:2  mali/early-zs-discard-break
├─ binary   100% [##########]  ok       89 funcs, trace 1 hotspot
└─ done      99% [##########]  ok       (fail-on=error)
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
  "ignore": { "paths": ["third_party/", "build/"], "symbols": [] },
  "targets": {
    "cpu": ["sysv-amd64", "win64", "aapcs64"],
    "gpu": ["vulkan", "metal", "d3d12", "adreno", "mali"],
    "pairs": [
      { "name": "desktop-linux", "cpu": "sysv-amd64", "gpu": "vulkan", "memory": "discrete" },
      { "name": "snapdragon-adreno", "cpu": "aapcs64", "gpu": "adreno", "memory": "uma" }
    ]
  },
  "scoring": { "decay_factor": 0.35, "weight_critical": 8.0, "weight_high": 4.0, "weight_medium": 1.5, "weight_low": 0.25, "weight_info": 0.0 },
  "warningsAsErrors": false,
  "failOn": "error",
  "rules": { "gpu/*": "warn", "cpu/abi/*": "warn" }
}
```

See [traceql_docs/usage.md](traceql_docs/usage.md) and [traceql_docs/analysis-and-formats.md](traceql_docs/analysis-and-formats.md).
