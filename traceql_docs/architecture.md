# TraceQL Architecture & Module Layout

TraceQL enforces a strict modular layout so CPU-only developers never download or build GPU/disassembler dependencies, and contributors can navigate any subsystem in seconds.

## File-Size & Modularization Policy

- **Hard limit:** **≤ 700 lines** per `.cpp` or `.h` source file (target **250–600 lines**).
- **One responsibility per file pair:** split large analyzers into an internal header (`*_internal.h`) plus focused implementation units (helpers, rules, parsers, exporters, orchestrator).
- **Thin facades/orchestrators:** top-level entry files (`cli_runner.cpp`, `ir_pass.cpp`, `ast_visitor.cpp`, `dataset_loader.cpp`, `perf_analyzer.cpp`, `codegen_analyzer.cpp`) coordinate sub-units rather than accumulating rule logic.
- **No silent monolith growth:** when adding a new rule category, format parser, or CLI subcommand, add a dedicated file and register it in `CMakeLists.txt`.

## Directory Layout

- `traceql_base/` — Core primitives and configuration:
  - `aho_corasick.{h,cpp}`, `fixpoint_solver.{h,cpp}`, `sha256.h`, `flat_hash_map.h`, `fast_containers.h`, `header_classifier.{h,cpp}`, `suppression.{h,cpp}`
  - `traceql_config.{h,cpp}` + `traceql_config_targets.cpp` (`traceql_config_internal.h`) — `.traceql.json` parsing, profiles, CPU/GPU/pair target matching
  - `rule_registry.{h,cpp}` + `rule_registry_matching.cpp` (`rule_registry_internal.h`) — external JSON rule database loader, severity/Werror policy, and pattern matching
  - `binary_symbol_parser.{h,cpp}` + `binary_format_parsers.cpp`, `remote_symbol_resolver.{h,cpp}` — ELF/PE/COFF export parsers and dynamic symbol registry
- `traceql_analysis/` — Static & runtime analysis engines:
  - `dataset_loader.{h,cpp}` + `dataset_parsers.cpp`, `dataset_eql_helpers.cpp`, `dataset_matching_helpers.cpp` (`dataset_loader_internal.h`) — Elastic/Sigma/MalAPI/LOLBAS loaders & evaluators
  - `behavior_classifier.{h,cpp}` + `behavior_classifier_helpers.cpp`, `behavior_classifier_patterns.cpp` (`behavior_classifier_internal.h`)
  - `perf_analyzer.{h,cpp}` + `perf_profiles.cpp`, `perf_reporters.cpp` — scoring, `perf.data`/`llvm-profdata`/runtime JSON loaders, terminal/JSON/Markdown/SARIF/patch reporters
  - `entropy_analyzer.{h,cpp}`, `lock_analyzer.{h,cpp}`, `points_to.{h,cpp}`, `taint_tracker.{h,cpp}`
- `traceql_patterns/` — Pattern collection, rule emission, and aggregation:
  - `call_pattern.{h,cpp}`
  - `behavior_rule_emitter.{h,cpp}` + `behavior_rule_helpers.cpp`, `behavior_rule_calls.cpp`, `behavior_rule_formats.cpp` (`behavior_rule_internal.h`)
  - `project_aggregator.{h,cpp}` + `project_aggregator_export.cpp` (`project_aggregator_internal.h`) — cross-TU merging, Mermaid & Graphviz exports
- `traceql_ir/` — LLVM New Pass Manager pass (`TraceQLIR.so`):
  - `ir_asm_classifier.{h,cpp}` — inline-asm pattern classifier
  - `ir_pass.{h,cpp}` + modular rule units (`ir_internal.h`, `ir_helpers.cpp`, `ir_abi_rules.cpp`, `ir_microarch_rules.cpp`, `ir_perf_cache_rules.cpp`, `ir_gpu_soc_rules.cpp`, `ir_security_rules.cpp`, `ir_instrument.cpp`)
- `traceql_plugin/` — Clang AST plugin (`TraceQL.so`):
  - `clang_plugin.cpp` — plugin registration
  - `ast_visitor.{h,cpp}` + modular rule units (`ast_internal.h`, `ast_helpers.cpp`, `ast_perf_rules.cpp`, `ast_shader_rules.cpp`, `ast_security_rules.cpp`, `ast_taint_locks.cpp`, etc.)
- `traceql_shader/` — GPU shader analyzer (`TRACEQL_ENABLE_GPU`):
  - `shader_analyzer.{h,cpp}` — dispatcher & CLI adapters (`spirv-val`, `malioc`, `rga`)
  - `spirv_analyzer.{h,cpp}` + `spirv_opcodes.h` — built-in SPIR-V parser (optional `SPIRV-Reflect`/`SPIRV-Cross`)
  - `shader_source_analyzer.{h,cpp}` — GLSL, HLSL, Metal/MSL, WGSL, bgfx `.sc`/`.bin`
- `traceql_codegen/` — Post-codegen machine-code analyzer (`TRACEQL_ENABLE_CODEGEN`):
  - `codegen_analyzer.{h,cpp}` + `codegen_helpers.cpp`, `codegen_decoders.cpp` (`codegen_internal.h`) — `llvm-objdump`/`objdump`, `llvm-mca`, optional `Zydis` & `Capstone`
- `traceql_runtime/` — Zero-alloc `TraceQLRuntime` static library:
  - `traceql_runtime.{h,cpp}` + `traceql_runtime_dump.cpp` (`traceql_runtime_internal.h`), optional Tracy bridge, and header-only GoogleTest listener (`traceql_gtest.h`)
- `traceql_cli/` — Native C++20 parallel runner (`traceql`):
  - `main.cpp`, `cli_runner.{h,cpp}` (orchestrator), `cli_args.{h,cpp}`, `cli_baseline.{h,cpp}`, `cli_batch_runner.{h,cpp}`, `cli_init.{h,cpp}`, `cli_profile.{h,cpp}`, `cli_rail.{h,cpp}`, `depfile_parser.{h,cpp}`, `tu_cache.{h,cpp}`, `git_diff.{h,cpp}`
- `traceql_tests/` — Focused GoogleTest suites (`test_helpers.h` + `test_*.cpp`)
- `cmake/` — `TraceQL.cmake` (`traceql_attach`, `traceql_attach_gtest`) for incremental CMake/Ninja/CTest integration
- `traceql_docs/` — Usage, analysis formats, `ci/traceql-template.yml`, and this architecture doc
- `datasets/rules/` — External JSON rule databases (`cpp_perf.json`, `gpu_backends.json`, `asm_patterns.json`)
- `traceql_tools/tracy/` — Prebuilt Tracy utilities
