# TraceQL Architecture & Module Layout

TraceQL separates parsing, rule registries, analysis backends, and reporting so CPU-only developers never download or build GPU/disassembler dependencies.

## Directory Layout

- `traceql_base/` — Aho-Corasick matcher, Tarjan fixpoint solver, SHA-256 hasher, header classifier, ELF/PE symbol parsers, inline suppression scanner (`suppression.{h,cpp}`), `.traceql.json` config loader (`traceql_config.{h,cpp}`), and `RuleRegistry` (`rule_registry.{h,cpp}`).
- `traceql_analysis/` — Behavior classifier, dataset loader (Elastic/Sigma/MalAPI/LOLBAS), entropy analyzer, lock-order analyzer, points-to & 1-CFA taint tracker, and `PerfAnalyzer` scoring/reporting engine (`perf_analyzer.{h,cpp}` + `perf.data`/`llvm-profdata` loaders).
- `traceql_patterns/` — AST call-pattern collector, MITRE/Sigma/SARIF rule emitter, and `ProjectAggregator`.
- `traceql_ir/` — LLVM New Pass Manager pass (`TraceQLIR.so`): L1/L3 locality, pointer-chasing, branch mispredicts, hot-path allocations, per-ABI (`sysv-amd64`, `win64`, `aapcs64`), x86/ARM64 microarch, concurrency, GPU/SoC API rules, optional `-traceql-auto-trace` / `-traceql-auto-gpu`, and inline-asm/`inttoptr` security checks.
- `traceql_plugin/` — Clang AST plugin (`TraceQL.so`): struct layout/padding, false sharing (64 B / 128 B Apple Silicon), ring-buffer false sharing, 256 B cbuffer alignment, `noexcept` move, range-for copies, embedded shader checks, and taint/entropy extraction.
- `traceql_shader/` — Shader analyzer (`TRACEQL_ENABLE_GPU`): built-in SPIR-V parser (optional `SPIRV-Reflect`/`SPIRV-Cross`), GLSL, HLSL, Metal/MSL, WGSL, bgfx `.sc`/`.bin`, plus optional `spirv-val`/`malioc`/`rga` CLI adapters.
- `traceql_codegen/` — Post-codegen machine-code analyzer (`TRACEQL_ENABLE_CODEGEN`): `llvm-objdump`/`objdump`, optional `llvm-mca`, optional `Zydis` (x86-64) and `Capstone` (ARM64) byte decoders.
- `traceql_runtime/` — Zero-alloc `TraceQLRuntime` static library (`traceql_runtime.{h,cpp}`), optional Tracy bridge, and header-only GoogleTest listener (`traceql_gtest.h`).
- `traceql_cli/` — Native C++20 parallel runner (`traceql`): SHA-256 + `.d` depfile caching, `--init`, `--compact` Rail/Timeline UI, `--baseline`/`--write-baseline`, `-Werror`/`-Wno-*`, `--run-and-profile`, `--bolt`, and `--merge`.
- `traceql_tests/` — GoogleTest/GoogleMock test suite (`test_traceql`).
- `cmake/` — `TraceQL.cmake` (`traceql_attach`, `traceql_attach_gtest`) for incremental CMake/Ninja/CTest integration.
- `traceql_docs/` — Usage, analysis formats, `ci/traceql-template.yml` GitHub Actions template, and this architecture doc.
- `datasets/rules/` — External JSON rule databases (`cpp_perf.json`, `gpu_backends.json`, `asm_patterns.json`).
- `traceql_tools/tracy/` — Prebuilt Tracy utilities (`tracy-capture`, `tracy-csvexport`, `tracy-update`; plus `tracy-profiler.exe` on Windows).
