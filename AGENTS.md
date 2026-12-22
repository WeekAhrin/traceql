# AI Development Guidelines for TraceQL

TraceQL is a static, LLVM IR, GPU shader, post-codegen, and runtime profiler for performance, GPU telemetry, automatic instrumentation, and security analysis. Built with **C++20**; analyzes **C** (`C89/99/11/17/23`) and **C++** (`C++98/03/11/14/17/20/23/26/29`) supported by Clang/LLVM.

## Key Concepts & Modules

- `traceql_base/` — core primitives, Aho-Corasick, fixpoint solver, ELF/PE symbol parsers, `.traceql.json` loader (`traceql_config.{h,cpp}` + `traceql_config_targets.cpp`), `RuleRegistry`, inline suppression scanner.
- `traceql_analysis/` — behavior classifier, Elastic/Sigma/MalAPI/LOLBAS dataset loaders, taint/points-to/lock/entropy analyzers, `PerfAnalyzer`, plus zero-dep `endian.h`, `crypto_constants.h`, `crypto_heuristics.h`, `crypto_dataset.h` (loads `datasets/crypto/signatures.tqsig` with L1 8 KB bitset + `std::jthread`), and parallel `crypto_scanner.h`.
- `traceql_patterns/` — AST call-pattern collector, MITRE/Sigma/SARIF emitters, `ProjectAggregator`.
- `traceql_ir/` — LLVM New Pass Manager pass (`TraceQLIR.so`): ABI, microarch, cache, GPU/SoC, security rules, `ir_crypto_rules.{h,cpp}` (endian-aware, `~NOT`, `InlineAsm`, folded/volatile-global exprs, ARX & GF(2⁸) heuristics), optional auto-trace/auto-gpu.
- `traceql_plugin/` — Clang AST plugin (`TraceQL.so`): struct layout, false sharing, shader literals, taint, and real-time compile-time diagnostic policy (`ast_diag_policy.{h,cpp}` supporting `[-Wdeps/*]`, `--Werror=deps/*`, `--Wno-deps/*`, `--Wdeps/header-inline`).
- `traceql_artifact/` — post-link Artifact Pipeline (`crypto-finder`, `entropy`, `deps`, `size-budget`, `hardening`, `sbom`, `size-diff`, `alignment`) and modular per-header C++20 SDK (`traceql_artifact/sdk/`: `Artifact.h`, `Diagnostics.h`, `Options.h`, `Analysis.h`, `Pass.h`, `Hash.h`, `BinaryImage.h`, `FileIO.h`, `Endian.h`, `Entropy.h`, `Crypto.h`, `Patcher.h` — NO umbrella header).
- `datasets/crypto/` — `findcrypt3.rules` + `signsrch.sig` compiled by `build_crypto_dataset.py` into compact deduplicated `signatures.tqsig` (795 unique signatures, ~50 KB).
- `traceql_shader/` — optional GPU shader analyzer (`TRACEQL_ENABLE_GPU`): SPIR-V (plus optional `SPIRV-Reflect`/`SPIRV-Cross`), GLSL, HLSL, Metal/MSL, WGSL, bgfx `.sc`/`.bin`.
- `traceql_codegen/` — optional post-codegen analyzer (`TRACEQL_ENABLE_CODEGEN`): `llvm-objdump`/`objdump`/`llvm-mca`, optional `Zydis`/`Capstone`, and real linker dependency auditor (`codegen_deps.{h,cpp}`: ELF `llvm-readelf`+`ldd`, Mach-O `otool`+`nm`, PE `llvm-objdump -p`, `[project]` vs `[external]`, `unused_libs`, JSON `deps` report).
- `traceql_interpose/` — compile-time call interposition kit (`interpose_config`, `ir_interpose_pass`, `interpose_verifier`, `provider_kit.h`); supports `Direct`, `Proxy` (with `sret`/`byval`/ABI attribute preservation), `Table`, and `[[clang::annotate("traceql::...")]]` tags (`hot`, `cold`, `no_auto_trace`, `force_trace`, `no_alloc`, `no_interpose`, `provider`, `suppress:<rule>`).
- `traceql_runtime/` — zero-alloc `TraceQLRuntime` static library, optional Tracy bridge, header-only GoogleTest listener (`traceql_gtest.h`).
- `traceql_cli/` — native C++20 parallel runner (`traceql`): SHA-256 + `.d` caching, `--init`, `--compact` Rail/Timeline UI, `--project-build-dir`, `--freestanding-check`, `--run-and-profile`.
- `traceql_tests/` — GoogleTest suite (`test_traceql`).
- `cmake/` — `TraceQL.cmake` (`traceql_attach`, `traceql_attach_gtest`).
- `schemas/` — `traceql.schema.json` (JSON Schema for `.traceql.json`).
- `traceql_docs/` — architecture, usage, analysis formats, config migration, and CI template.
- `TODO.txt` — backlog of planned performance rules.

## Core Invariants

1. **File-size limit:** Keep every `.cpp` and `.h` file **≤ 700 lines** (target **250–600 lines**). Split new rule groups, parsers, or CLI subcommands into dedicated files and register them in `CMakeLists.txt`. See `traceql_docs/architecture.md`.
2. **CPU-only builds stay lightweight:** With `-DTRACEQL_ENABLE_GPU=OFF -DTRACEQL_ENABLE_CODEGEN=OFF`, zero GPU/disassembler dependencies are downloaded or compiled.
3. **Zero-alloc runtime hot path:** Keep `TraceQLRuntime` allocation-free during steady-state tracing.
4. **No noisy defaults in `TraceQL.so`:** `deps/external` and `deps/cpp-abi` default to `Warning`; `deps/header-inline` defaults to `Off`; `WERROR_DEPS` and `FREESTANDING_CHECK` in `traceql_attach` default to `OFF`.
5. **Compatibility:** `TraceQLIR.so` must work across `-O0`, `-O1`, `-O2`, `-O3`, `-Os`, `-Oz`.
6. **Standalone product boundary:** **TraceQL is completely standalone** and must NEVER depend on `tqllvm`. Conversely, the companion fork **`tqllvm`** (Apache-2.0 WITH LLVM-exception fork of `und3ath/xollvm`) integrates tightly with TraceQL via `traceql_artifact/sdk/` and post-link verification passes (`crypto-finder`, `entropy`, `deps`, `alignment`).

## Config Versioning, Deprecation & Migration Rules

When changing `.traceql.json`:

1. **`"version"` in `.traceql.json` is the config schema version**, independent from TraceQL's engine version (`1.1.0`, etc.).
2. **Additive changes** (new optional keys/sections/rules) keep `kMaxSupportedConfigVersion` unchanged and must stay backward compatible with older configs.
3. **Renaming or retiring a key:**
   - Keep parsing the old key during the deprecation window.
   - Add `{"old_key", "newKey"}` to `kDeprecatedTopLevelKeys` in `traceql_base/traceql_config.cpp` so users see a clear warning with the replacement name.
   - Add the new key to `kKnownTopLevelKeys` in `traceql_base/traceql_config.cpp` **and** update `schemas/traceql.schema.json`.
   - Document the change in `traceql_docs/config-migration.md`.
4. **Breaking changes** (removing a field or changing its semantics) require bumping `kMaxSupportedConfigVersion` in `traceql_base/traceql_config.h` and keeping a migration path for the previous schema version.

## Build & Test

```bash
# Full build
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build -j$(nproc)
ctest --test-dir build --output-on-failure

# CPU-only build
cmake -S . -B build-cpu -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DTRACEQL_ENABLE_GPU=OFF -DTRACEQL_ENABLE_CODEGEN=OFF
```
