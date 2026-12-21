# Usage and CLI

TraceQL can scan an entire project from `compile_commands.json`, run inside individual Clang compilation commands, or merge pre-generated per-TU pattern JSON files.

## Incremental project scan

Use [`traceql`](../traceql_cli) against any C or C++ project that generates `compile_commands.json`:

```bash
./traceql \
  --compile-commands /path/to/build/compile_commands.json \
  --emit-patterns build/patterns.json \
  --emit-behavior-rules build/findings.sarif \
  --behavior-format sarif
```

Add `--with-ir` to run [`TraceQLIR.so`](../traceql_ir/ir_pass.cpp) alongside the AST pass (supports `-O0`, `-O1`, `-O2`, `-O3`, `-Os`, `-Oz`; preserves the TU's `-O*` flag or defaults to `-O2`):

```bash
./traceql \
  --compile-commands /path/to/build/compile_commands.json \
  --with-ir \
  --emit-behavior-rules build/findings.json \
  --emit-mermaid build/graph.mmd \
  --emit-dot build/graph.dot
```

### Incremental runner options

| Option | Default | Description |
| :--- | :--- | :--- |
| `--compile-commands PATH` | — | Path to `compile_commands.json` |
| `--merge` | Off | Merge existing pattern JSONs/dirs without running `clang++` |
| `--patterns-dir DIR` | Empty | Load pattern JSON files from directory |
| `--bolt BINARY` | Empty | Profile and optimize binary using LBR `perf` (`perf2bolt`) + `llvm-bolt` |
| `--bolt-out PATH` | `<binary>.bolt` | Output path for BOLT-optimized binary |
| `--bolt-args ARGS` | Empty | Quoted arguments passed to `<binary>` during `perf` profiling |
| `--build-dir DIR` | `build` | TraceQL build directory containing `TraceQL.so` and `TraceQLIR.so` |
| `--config PATH` | Auto-discover | Path to `.traceql.json` configuration file |
| `--cache-dir DIR` | `.traceql/cache` | Incremental TU cache directory |
| `--no-cache` | Off | Ignore existing cache and re-analyze all TUs |
| `--with-ir` | Off | Also run `TraceQLIR.so` pass (preserves `-O*`, default `-O2`) |
| `--auto-trace` | Off | Enable `-mllvm -traceql-auto-trace` (with `--with-ir`) |
| `--filter REGEX` | Empty | Regex to include only matching TU file paths |
| `--exclude REGEX` | Empty | Regex to exclude matching TU file paths |
| `--jobs N` | CPU count | Parallel worker threads |
| `--project-name NAME` | Empty | Project name for `ProgramReport` |
| `--dataset PATH` | `datasets` | Dataset file or directory (also `--load-dataset`) |
| `--target-os OS` | `auto` | Target platform classification: `auto`, `windows`, `linux`, or `android` |
| `--risk-threshold N` | `40` | Minimum risk score (`0`–`100`) to report |
| `--entropy-threshold F` | `6.8` | Shannon entropy threshold for packed or encrypted payload detection |
| `--diff-base REF` | Empty | Git ref for PR/diff mode; filter findings to changed lines |
| `--compare PREV.json` | Empty | Compare current report against a previous `--emit-report` JSON |
| `--runtime-profile JSON` | Empty | Load `TRACEQL_DUMP_JSON` profile to boost hotspot impact scores |
| `--min-score N` | `0` | Exit with code `2` if `overall_score < N` |
| `--emit-report PATH` | Empty | Write `ProgramReport` (`.json`, `.md`, or `.sarif`, auto-detected by extension) |
| `--emit-patch PATH` | Empty | Write unified diff auto-fix patch (`.patch`) |
| `--emit-patterns PATH` | Empty | Write merged cross-TU patterns JSON |
| `--emit-behavior-rules PATH` | Empty | Write behavior findings (`.json`, `.yml`, or `.sarif`) |
| `--behavior-format FMT` | Auto | Override behavior rules output format: `json`, `sigma`, or `sarif` |
| `--emit-mermaid PATH` | Empty | Write Mermaid call/taint/lock flowchart (`.mmd`) |
| `--emit-dot PATH` | Empty | Write Graphviz DOT call/taint/lock graph (`.dot`) |

## Declarative `.traceql.json` Configuration

`TraceQLIR.so` and `traceql` automatically walk up parent directories to discover `.traceql.json` (or `.traceql`), or you can pass `--config <path>` (CLI) / `-mllvm -traceql-config=<path>` (IR pass).

Supported v1 schema fields:

- `version` (`uint`): configuration schema version (`1`).
- `ignore` (`object`):
  - `paths` (`string[]`): path substrings/patterns to exclude from analysis.
  - `symbols` (`string[]`): symbol patterns to exclude from analysis.
- `analysis` (`object`):
  - `minScore` (`uint`): minimum overall program score gate (default `0`).
  - `riskThreshold` (`uint`): minimum risk score threshold (default `40`).
  - `entropyThreshold` (`double`): Shannon entropy threshold (default `6.8`).
  - `hotFunctions` (`string[]`): function name patterns treated as hot paths.
- `instrumentation` (`object`):
  - `autoTrace` (`bool`): enable automatic zone instrumentation for untraced hot/looping functions.
  - `autoGpu` (`bool`): enable automatic GPU shader/draw/dispatch zone instrumentation.
  - `zoneMarkers` (`string[]`): custom profiler/zone marker symbols recognized as existing trace coverage.
  - `hotAllocApis` (`string[]`): additional allocation APIs merged into `perf/hot-path-alloc`.
- `gpu` (`object`):
  - `backends` (`string[]`): enabled GPU backends (`vulkan`, `d3d11`, `d3d12`, `metal`, `opengl`, `bgfx`).
  - `stateChurnApis` (`string[]`): additional GPU state-churn APIs merged into `gpu/state-churn`.
  - `syncStallApis` (`string[]`): additional GPU sync/stall APIs merged into `gpu/sync-stall`.
  - `shaderSubmitApis` (`string[]`): additional shader/draw/dispatch submit APIs merged into `gpu/shader-submit`.
- `rules` (`object`): per-rule overrides keyed by SARIF kebab-case rule ID (e.g. `perf/hot-path-alloc`, `gpu/state-churn`, `security/*`).
- `customRules` (`object[]`): declarative custom rules merged into `RuleRegistry` (`id`, `kind`, `severity`, `category`, `summary`, `message_template`, `require_loop`, `require_hot_or_loop`, `raw_exact`, `demangled_substrings`, `exclude_substrings`).

## CMake / Ninja Build-Time & CTest Integration (`TraceQL.cmake`)

Generate a starter config with `./build/traceql --init` (scans your repo for CPU targets, multi-backend GPUs, and shader directories without assuming a `shaders/` folder; refuses to overwrite unless `--force` is passed), then attach TraceQL directly to any target:

```cmake
list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/third_party/traceql/cmake")
include(TraceQL)

traceql_attach(my_app
  SHADERS "${CMAKE_CURRENT_SOURCE_DIR}/shaders"
  CONFIG "${CMAKE_CURRENT_SOURCE_DIR}/.traceql.json"
  BASELINE "${CMAKE_CURRENT_SOURCE_DIR}/.traceql/baseline.json"
  REPORT "${CMAKE_BINARY_DIR}/traceql/my_app.json"
  ENABLE_IR           # Incremental per-TU TraceQLIR.so pass (Clang)
  ENABLE_AST          # Incremental per-TU TraceQL.so plugin (Clang)
  POST_BUILD          # Runs --analyze-binary immediately after linking
  PROFILE_RUN         # Runs & profiles executable after linking
  PROFILE_MODE auto   # auto | trace | perf | none
  PROFILE_ARGS "--bench"
  PROFILE_TIMEOUT 15  # SIGTERM -> SIGKILL guard for GUI/daemon targets
  CTEST               # Registers TraceQL.<target>.{Binary,Shaders} in CTest
  # VERBOSE           # Show expanded findings & hotspot timing table instead of --compact
)
```

Global toggles: `-DTRACEQL_AUTO_ANALYZE=ON/OFF`, `-DTRACEQL_WERROR=ON/OFF`, `-DTRACEQL_CPU_ONLY=ON/OFF`, `-DTRACEQL_GPU_ONLY=ON/OFF`, `-DTRACEQL_FAIL_ON=off|error|warn|info`, `-DTRACEQL_BUILD_DIR=<dir>`.

### GoogleTest Pipeline Integration (`traceql_gtest.h` + `traceql_attach_gtest`)

Profile existing GoogleTest suites automatically without running a separate app:

```cpp
#include "traceql_runtime/traceql_gtest.h"
TRACEQL_GTEST_AUTO_REGISTER(); // works with GTest::gtest_main (or call traceql::installGTestListener() in main)
```

```cmake
traceql_attach_gtest(my_unit_tests
  CONFIG "${CMAKE_CURRENT_SOURCE_DIR}/.traceql.json"
  FILTER "*Hot*:*Bench*"   # optional --gtest_filter
  # VERBOSE                # show full ├─ hotspots timing table
)
```

Every test is automatically bracketed as a `Suite.Test` zone (`__traceql_zone_enter`/`exit`), and `TraceQL.<target>.GTestProfile` runs in CTest with no artificial timeout (GoogleTest finishes naturally). Optional per-test latency guard: `TRACEQL_GTEST_BUDGET_MS(5.0);`.

### New CLI Policy, Shader, Binary & Profiling Flags

- `--build-profile <name>` — apply a named profile override from `.traceql.json` `"profiles"` (e.g. `debug`, `release`, `relwithdebinfo`, `ci`; auto-passed by `TraceQL.cmake` from `$<CONFIG>`).
- `--init [dir]` / `--force` — generate a project-agnostic `.traceql.json` (`targets.{cpu,gpu,pairs}`, `ignore`, `thresholds`, `scoring`).
- `--compact` — concise **Rail / Timeline** summary (`┌ traceql <name>`, `├─ <step>`, `└─ done`) with ASCII `[######....]` bars (default in `TraceQL.cmake`; omit for expanded finding cards and the `├─ hotspots` timing table).
- `--cpu-only` / `--gpu-only` — restrict analysis to CPU or GPU/CPU–GPU domains (suppresses irrelevant rows).
- `--target-abi <csv>` — `auto`, `sysv-amd64`, `win64`, `aapcs64`, `x86-microarch`, `arm64-microarch`, `arm64-sve`.
- `-Werror`, `-Werror=<rule|prefix>`, `-Wno-<rule|prefix>`, `--fail-on=<off|error|warn|info>` — compiler-style policy gates (exit code `2`).
- `--baseline=<path.json>` / `--write-baseline=<path.json>` — diff-only `-Werror` failing only on new findings.
- `--analyze-shaders <file|dir>` — SPIR-V, GLSL, HLSL, Metal/MSL, WGSL, bgfx `.sc`/`.bin` (skips `*.def.sc`; uses optional `SPIRV-Reflect`, `SPIRV-Cross`, `spirv-val`, `malioc`, `rga`).
- `--analyze-binary <file>` — post-codegen analysis via `llvm-objdump`/`objdump` (optional `llvm-mca`, `Zydis`, `Capstone`).
- `--run-and-profile <bin>` / `--profile-args "<args>"` / `--profile-mode <auto|trace|perf|none>` / `--profile-timeout <sec>` — execute and rank findings by real `TRACEQL_DUMP_JSON` or `perf record` hotspots.
- `--runtime-profile` / `--perf-profile <path>` — accepts `TRACEQL_DUMP_JSON`, `perf.data`, `perf report --stdio`, or `llvm-profdata show --text`.
- Inline suppressions in C++ and shader files: `// traceql-ignore: <rule|prefix>`, `// traceql-ignore-next-line: <rule|prefix>`, `// traceql-ignore-file: <rule|prefix>`.

## Post-Link Optimization (`--bolt`) & Auto-Fix Patches (`--emit-patch`)

```bash
# Generate a unified diff FixIt patch alongside a ProgramReport
./build/traceql --compile-commands build/compile_commands.json --with-ir \
  --emit-report report.json --emit-patch fixes.patch

# Profile a binary with LBR perf + perf2bolt and optimize layout via llvm-bolt
./build/traceql --bolt ./build/my_app --bolt-out ./build/my_app.bolt --bolt-args "--bench"
```

## Direct Clang plugin invocation

Run the AST plugin directly on a single translation unit:

```bash
clang++ -fsyntax-only \
  -fplugin=./build/TraceQL.so \
  -Xclang -add-plugin -Xclang traceql \
  -Xclang -plugin-arg-traceql -Xclang --emit-patterns=tu.ast.json \
  -Xclang -plugin-arg-traceql -Xclang --load-dataset=./datasets \
  -Xclang -plugin-arg-traceql -Xclang --emit-behavior-rules=tu.findings.json \
  path/to/file.cpp
```

### AST plugin arguments

Pass each argument with `-Xclang -plugin-arg-traceql -Xclang <arg>`:

- `--emit-patterns=<file>` — write per-TU call and function summary JSON
- `--emit-behavior-rules=<file>` — write single-TU behavior findings
- `--behavior-format=<json|sigma|sarif>` — select findings format
- `--load-dataset=<path>` / `--load-rules=<path>` — load rule datasets from a file or directory
- `--scan-lib=<path>` / `--scan-dir=<path>` — index symbols from extra shared libraries or directories
- `--no-auto-scan` — skip scanning default system library directories
- `--target-os=<auto|windows|linux|android>` — override target platform detection
- `--risk-threshold=<N>` — set risk score threshold (default `40`)
- `--entropy-threshold=<F>` — set Shannon entropy threshold (default `6.8`)
- `--strict-behavior-warn` — emit Clang compiler diagnostics for flagged behavior

## Direct LLVM IR pass invocation

Run the optimization-time pass (`TraceQLIR.so`) at `-O2`:

```bash
clang++ -O2 -g -c -o /dev/null \
  -fpass-plugin=./build/TraceQLIR.so \
  -mllvm -traceql-ir-out=tu.ir.json \
  -mllvm -traceql-ir-warn \
  -mllvm -traceql-auto-trace \
  -mllvm -traceql-auto-gpu \
  path/to/file.cpp
```

Key `-mllvm` flags for `TraceQLIR.so`:

- `-traceql-ir-out=<file>` — write per-TU IR patterns and performance findings JSON
- `-traceql-ir-warn` — emit stderr warnings for high-risk IR findings (`risk_score >= 60`)
- `-traceql-auto-trace` — automatically instrument untraced hot/looping functions with `TraceQLRuntime` zones
- `-traceql-auto-gpu` — automatically instrument GPU draw/dispatch/submit calls with `__traceql_gpu_shader_enter`/`__traceql_gpu_shader_exit`
- `-traceql-config=<path>` — explicit `.traceql.json` path (otherwise auto-discovered from parent directories)

## Runtime Telemetry (`TraceQLRuntime`) & Tracy Integration

Link binaries against `TraceQLRuntime` (`traceql_runtime/`) to capture zero-alloc CPU auto-trace zones, hardware PMU counters, and GPU/shader telemetry. Build with `-DTRACEQL_ENABLE_TRACY=ON` to forward zones to `third_party/tracy` (`TracyClient`).

Runtime instrumentation hooks (`traceql_runtime/traceql_runtime.h`):

- `__traceql_gpu_set_backend(uint32_t backend_id, const char *device_name)` — register the active GPU backend (`vulkan`, `d3d11`, `d3d12`, `metal`, `opengl`, `bgfx`) and device name
- `__traceql_gpu_frame(gpu_ns, wait_render_ns, wait_submit_ns, draws, ...)` — record per-frame GPU/wait/draw metrics
- `__traceql_gpu_pass(pass_name, view_id, gpu_ns, cpu_submit_ns, ...)` — record per-render-pass GPU and CPU submit timings
- `__traceql_gpu_shader_enter(shader_or_pass_name)` / `__traceql_gpu_shader_exit()` — bracket shader/draw/dispatch calls (emitted automatically by `-traceql-auto-gpu`)

Runtime environment variables:

- `TRACEQL_AUTO_TRACE_REPORT=1` — print CPU auto-trace and GPU summary on exit
- `TRACEQL_GPU_REPORT=1` — print GPU frame/pass/shader telemetry report on exit
- `TRACEQL_PMU=1` — sample hardware PMU counters alongside zone timings
- `TRACEQL_DUMP_JSON=<path>` — write runtime hotspot JSON (pass to `traceql --runtime-profile <path>` to weight static findings)

Bundled Tracy capture and export utilities live under `traceql_tools/tracy/` (`tracy-capture`, `tracy-csvexport`, `tracy-update`, plus `tracy-profiler.exe` on Windows).

## Merging translation units

Merge multiple AST and IR JSON files with `traceql_merge`:

```bash
./build/traceql_merge \
  --load-dataset=./datasets \
  --emit-patterns=merged.json \
  --emit-behavior-rules=findings.sarif \
  --behavior-format=sarif \
  --emit-mermaid=callgraph.mmd \
  --emit-dot=callgraph.dot \
  tu1.ast.json tu1.ir.json tu2.ast.json
```
