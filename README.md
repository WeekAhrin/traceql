# TraceQL

High-performance static + LLVM IR analyzer for C++20/23/26 codebases. TraceQL combines a Clang AST plugin (`TraceQL.so`), a post-optimization LLVM IR pass (`TraceQLIR.so`), a cross-TU aggregator, and a native C++20 CLI (`traceql`) to score programs across hardware locality, branch predictability, hot-path allocations, behavioral/taint security, concurrency locks, and automatic trace coverage.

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
# Analyze a project from compile_commands.json (AST + -O2 LLVM IR + Program Score Report + FixIt patch)
./build/traceql \
  --compile-commands /path/to/compile_commands.json \
  --with-ir \
  --jobs 4 \
  --emit-report report.json \
  --emit-patch fixes.patch

# Merge pre-generated per-TU pattern JSONs without invoking clang++
./build/traceql --merge --patterns-dir ./patterns --emit-report report.md

# Post-link optimize a binary using LBR perf2bolt + llvm-bolt
./build/traceql --bolt ./build/my_app --bolt-args "--bench"
```

See [traceql_docs/usage.md](traceql_docs/usage.md) and [traceql_docs/analysis-and-formats.md](traceql_docs/analysis-and-formats.md).
