# TraceQL

Static, LLVM IR, shader, post-codegen, and runtime profiler for performance, GPU telemetry, automatic instrumentation, and security analysis. Built with C++20; analyzes **C** (`C89/99/11/17/23`) and **C++** (`C++98/03/11/14/17/20/23/26/29`) supported by Clang/LLVM.

## Quick Integration

1. Generate a project-agnostic `.traceql.json` (auto-detects CPU targets, multi-backend GPUs, and shader directories):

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
  WERROR_DEPS        # Fail compilation on external deps (-Werror=deps/external)
  FREESTANDING_CHECK # Fail post-build if any [external] shared lib is linked
  PROFILE_RUN        # Run & profile executable after linking
  PROFILE_MODE auto  # auto | trace | perf | none
  PROFILE_TIMEOUT 15 # Guard against hanging GUI/daemon binaries
  CTEST              # Register TraceQL.<target>.{Binary,Shaders} in CTest
)

# Attach directly to existing GoogleTest suites (no artificial timeout needed)
traceql_attach_gtest(my_unit_tests
  CONFIG "${CMAKE_CURRENT_SOURCE_DIR}/.traceql.json"
  FILTER "*Hot*:*Bench*"
)
```

During `cmake --build`, TraceQL prints compact **Rail / Timeline** summaries (pass `VERBOSE` for full finding cards and the `├─ hotspots` timing table):

```text
┌ traceql app
├─ shaders   59% [######....]  1 warn   ui.frag:2  mali/early-zs-discard-break
├─ binary   100% [##########]  ok       89 funcs, trace 1 hotspot
└─ done      99% [##########]  ok       (fail-on=error)
```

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
  "profiles": {
    "debug":   { "autoTrace": true,  "warningsAsErrors": false, "failOn": "off" },
    "release": { "autoTrace": false, "warningsAsErrors": true,  "failOn": "error" }
  },
  "rules": { "gpu/*": "warn", "cpu/abi/*": "warn" }
}
```

## Dependency Auditing Flags

- CLI: `--project-build-dir <dir>` (classify shared libs inside `<dir>` as `[project]` vs `[external]`), `--freestanding-check` (emit `deps/external-runtime-dep` for any external shared lib), `--emit-report <file.json>` (includes structured `deps` section with `libraries`, `unused_libs`, `unresolved_imports`, `ast_confirmed`).
- `TraceQL.so` compile-time policy: `--Werror=deps/external`, `--Werror=deps/header-inline`, `--Werror=deps/cpp-abi`, `--Wno-deps/external`, `--Wno-deps/*`, `--Wnote-deps/external`, `--Wdeps/header-inline` (pass via `-Xclang -plugin-arg-traceql -Xclang <flag>` or use `WERROR_DEPS` in `traceql_attach`).

## Contract Annotations (`[[clang::annotate("traceql::...")]]`)

- Performance & RT: `no_alloc`, `no_lock`, `no_syscall`, `pure` / `no_global_write`, `max_stack:<bytes>`, `max_icache:<bytes>`, `hot`, `cold`, `force_trace`, `no_auto_trace`, `suppress:<rule>`
- ABI & dependencies: `abi_stable` (on `struct`/`class`, elevates layout drift to `Critical`), `no_external_lib`, `forbid_lib:<glob>`, `no_interpose`

## Cross-TU Checks & Post-Link Artifact Pipeline

- Cross-TU audits (in `ProjectAggregator`): `odr/struct-layout-mismatch`, `linker/static-init-order-fiasco` (via `llvm.global_ctors`), `cross-tu/unused-symbol`, automatic filtering of generated files (`build_dir`, `CMakeFiles/`, `*_autogen/`, `moc_`, `qrc_`, `ui_`, `.pb.*`), and deduplicated conflict-safe `--fix` edits.
- Post-link pipeline: `--run-artifact-pipeline <binary>` (auto-invoked from `traceql_attach` when `.traceql.json` defines `"artifact"`). Stages run strictly as `inspect` → `transform` → `verify` → `test` with per-pass `sha256` caching (`contextCache`) and ELF / Mach-O / PE probes.
- Extensible via built-in passes (`deps`, `size-budget`, `hardening`), Python scripts, arbitrary commands, and zero-LLVM C++20 plugins using per-header includes from `traceql_artifact/sdk/` (`Artifact.h`, `Diagnostics.h`, `Options.h`, `Analysis.h`, `Pass.h`).

## Documentation

- [Architecture & Module Layout](traceql_docs/architecture.md)
- [Post-Link Artifact Pipeline & C++20 SDK](traceql_docs/artifact-pipeline.md)
- [Config Versioning & Migration](traceql_docs/config-migration.md)
- [Usage, CMake/GTest & CLI Reference](traceql_docs/usage.md)
- [Analysis Stages & Output Formats](traceql_docs/analysis-and-formats.md)
- [CI Workflow Template](traceql_docs/ci/traceql-template.yml)
- [Low-Level Performance Rules Backlog](TODO.txt)
