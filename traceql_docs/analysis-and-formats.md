# Analysis and output formats

TraceQL combines source-level Clang AST inspection, post-optimization LLVM IR analysis, cross-translation-unit call graph aggregation, and external threat-intel matching to provide deep behavioral profiling for EDR and anti-cheat developers.

## Detection stages

TraceQL provides granular analysis of code structure, entropy, and execution patterns to help profile and model EDR and anti-cheat behavior.

### 1. Clang AST inspection (`TraceQL.so`)

The AST consumer inspects call expressions, function pointers, string/byte literals, inline assembly, auto-init attributes, mutex operations, and intra-procedural data flows:

- **Runtime symbol resolution** — detects `dlopen`/`dlsym`, `LoadLibrary`/`GetProcAddress`, and indirect calls, optionally matching resolved library symbols via `BinarySymbolParser`.
- **Intra-procedural taint tracking** — propagates bitmask taint kinds (`MemoryAlloc`, `DynamicResolve`, `HighEntropyBlob`, `StackString`, `ExecProtect`) within functions to profile chained behavior.
- **Behavior classification** — classifies calls and literals into categories (`MemoryAllocation`, `MemoryProtection`, `DynamicResolution`, `DirectSyscall`, `IndirectCall`, `ProcessThreadOp`, `ObfuscatedPayload`, `AntiDebugOrTiming`, `NetworkOrIPC`, `FileOrRegistryIO`).
- **Obfuscation and crypto indicators** — computes Shannon entropy to profile packed payloads, detects XOR decoding loops, identifies auto-init entrypoints, tracks stack-constructed strings, and recognizes common constants (`fnv1a_hash`, `crc32_poly`, `chacha20_const`, `aes_sbox`, `ror13_hash`, `djb2_hash`).

### 2. LLVM IR inspection (`TraceQLIR.so`)

Running `TraceQLIR.so` at `-O2` inspects code after constant propagation, dead-code elimination, and target lowering, automatically discovering `.traceql.json` (or using `-mllvm -traceql-config=<path>`):

- **Security & obfuscation** (`security/*`): recovers constant-folded stack strings and printable global payloads, resolves indirect callees across casts/`select`/`phi`/aliases/global tables, and classifies inline assembly and high-entropy global initializers.
- **Performance, cache, ABI, branch, concurrency & GPU rules** (SARIF kebab-case IDs):
  - `perf/hot-path-alloc`, `perf/associative-lookup-in-loop`, `perf/missing-simd-vectorization`, `perf/aos-layout-in-loop`, `perf/int-div-mod-in-loop`, `perf/indirect-call-in-loop`, `perf/loop-invariant-load-alias`, `perf/fp-libcall-in-loop`, `perf/fp-denormal-hazard`, `perf/non-const-static-local`, `perf/eh-landingpad-in-hot`: hot-path allocations (extensible via `instrumentation.hotAllocApis`), associative lookups, missing SIMD vectorization, AoS layouts, integer div/mod, indirect calls, unhoisted loop-invariant loads, FP libcalls, denormal hazards, magic-static guards, and EH landingpads.
  - `abi/arg-register-spill`, `abi/large-sret-in-loop`, `abi/dynamic-alloca`, `abi/callee-stack-frame-large`, `abi/non-trivial-byval-pass` (AST): multi-ABI register-spill checks (`sysv-amd64`: 6 int / 8 FP, `win64`: 4 shared slots / `sret` > 8 B, `aapcs64`: 8 int / 8 FP, accounting for hidden `this` and `sret`), dynamic allocas, large stack frames, and non-trivial by-value parameters.
  - `cache/l1-strided-access`, `cache/pointer-chasing`, `cache/prefetch-opportunity`, `cache/missing-prefetch`, `cache/small-loop-prefetch-overhead`, `cache/memcpy-in-loop`, `cache/struct-padding`, `cache/false-sharing-risk` (AST), `cache/icache-bloat`: L1/L3 cache locality, pointer-chasing, prefetch opportunities (filtering delegate-only indirect-call tables and small loops below `thresholds.min_prefetch_trip_count`), `memcpy`/`memset` in loops, false sharing (using `thresholds.cache_line_bytes`), struct padding, and instruction-cache bloat.
  - `perf/loop-invariant-divide`: integer/float division by a loop-invariant non-constant divisor inside an innermost loop (hoist `1/x`, multiply or shift).
  - `perf/large-byval-param`: parameter larger than `thresholds.max_byval_bytes` (default 64 bytes) passed by value in a hot-named or looping function (pass by const reference/span).
  - `perf/missing-noexcept-move` (AST), `perf/copy-in-range-for` (AST): missing `noexcept` on user move operations and unintended copies in range-based `for` loops.
  - `branch/unpredictable-hot`, `branch/mispredict-loop`: unpredictable hot branches and loop branch-mispredict hotspots.
  - `concurrency/lock-in-hot-loop`, `concurrency/missing-unlock`, `concurrency/seq-cst-in-loop`, `concurrency/atomic-rmw-in-loop`: mutex/lock contention, missing unlocks, `seq_cst` ordering, and atomic RMW/`cmpxchg` in inner loops.
  - `gpu/state-churn`, `gpu/sync-stall`, `gpu/shader-submit`, `gpu/unbatched-draw-loop`: multi-backend GPU (`vulkan`, `d3d11`, `d3d12`, `metal`, `opengl`, `bgfx`) state churn, sync/stall points, shader/draw/dispatch submissions, and unbatched draw loops (extensible via `gpu.{backends,stateChurnApis,syncStallApis,shaderSubmitApis}`).
  - `trace/missing-hot-zone`: untraced hot/looping functions lacking profiler markers (`instrumentation.zoneMarkers`).
- **Automatic instrumentation**: `-traceql-auto-trace` instruments untraced hot/looping functions; `-traceql-auto-gpu` brackets GPU draw/dispatch/submit calls with `__traceql_gpu_shader_enter` / `__traceql_gpu_shader_exit`.

### 3. Cross-TU aggregation, devirtualization, and concurrency checks (`traceql_merge` / `traceql`)

`traceql_merge` and `traceql --merge` combine per-TU pattern files and function summaries across the project to calculate overall risk and behavioral profiles:

- Deduplicates call records and computes cross-TU reachability.
- Flags single-target virtual dispatch opportunities across TUs (`devirt/missing-final`).
- Detects AB/BA lock-order inversions across translation units with `LockAnalyzer` (`concurrency/lock-order-deadlock`).
- Matches observed symbols, entropy signatures, and behavior indicators against threat-intel datasets (`malapi`, `lolbas`, `sigma`, `elastic`) to benchmark project behavior against known patterns.

### 4. Declarative rules (`RuleRegistry` & `.traceql.json`)

`RuleRegistry` merges built-in rules with the hierarchical `.traceql.json` v1 configuration (`version: 1`):

- Filters analysis scope via `ignore.{paths,symbols}` and tunes thresholds/hotspots via `analysis.{minScore,riskThreshold,entropyThreshold,hotFunctions,targetAbis}`.
- Tunes numeric limits via `thresholds` (`max_byval_bytes`, `max_stack_alloca_bytes`, `max_hot_stack_alloca_bytes`, `max_sret_bytes`, `min_prefetch_trip_count`, `max_switch_cases`, `max_memcpy_in_loop_bytes`, `cache_line_bytes`, `check_cold_abi`).
- Controls build-failing policy via `warningsAsErrors`, `failOn` (`"off"`, `"error"`, `"warn"`, `"info"`), and `errorRules` (exact IDs or prefix wildcards like `"abi/*"`). CLI overrides: `-Werror`, `-Werror=<rule|prefix>`, `-Wno-<rule|prefix>`, `--target-abi=<csv>`, `--fail-on=<level>` (exit code `2` on policy failure).
- Controls instrumentation and extends built-in API lists via `instrumentation.{autoTrace,autoGpu,zoneMarkers,hotAllocApis}` and `gpu.{backends,stateChurnApis,syncStallApis,shaderSubmitApis}`.
- Configures per-rule overrides in `rules` (keyed by rule ID or wildcard like `"abi/*"`, `"cache/*"`, `"*"`) and registers declarative custom rules from `customRules` (`id`, `kind`, `severity`, `category`, `summary`, `message_template`, `require_loop`, `require_hot_or_loop`, `raw_exact`, `demangled_substrings`, `exclude_substrings`).

### 5. Runtime & GPU/shader telemetry (`TraceQLRuntime`)

`traceql_runtime/` provides a zero-allocation runtime for instrumented binaries (with optional Tracy forwarding via `-DTRACEQL_ENABLE_TRACY=ON` and `third_party/tracy`, plus capture/export tools in `traceql_tools/tracy/`):

- **Multi-backend GPU & shader hooks**: `__traceql_gpu_set_backend(uint32_t backend_id, const char *device_name)` (supporting `vulkan`, `d3d11`, `d3d12`, `metal`, `opengl`, and `bgfx`), `__traceql_gpu_frame`, `__traceql_gpu_pass`, `__traceql_gpu_shader_enter`, and `__traceql_gpu_shader_exit`.
- **Environment controls**: `TRACEQL_AUTO_TRACE_REPORT=1`, `TRACEQL_GPU_REPORT=1`, `TRACEQL_PMU=1` (hardware PMU counters), and `TRACEQL_DUMP_JSON=<path>` (consumed by `traceql --runtime-profile <path>`).

## Bundled datasets

Datasets live under `datasets/` and are loaded by `--load-dataset=datasets` (the default in [`traceql`](../traceql)):

| Directory | Format | Content |
| :--- | :--- | :--- |
| `datasets/malapi/` | JSON | Malicious API behavior mappings (`malapi.json`) |
| `datasets/lolbas/` | JSON | Living Off The Land Binaries and Scripts (`lolbas.json`) |
| `datasets/sigma/` | YAML | SigmaHQ Linux and Windows detection rules |
| `datasets/elastic/` | TOML | Elastic protections-artifacts detection rules |

To refresh all four sources from upstream repositories, run [`datasets/update_datasets.sh`](../datasets/update_datasets.sh).

## Output formats

| Output | Flag | Format details |
| :--- | :--- | :--- |
| Program report | `--emit-report=PATH` | Executive `ProgramReport` in `.json`, `.md`, or `.sarif` (auto-detected by extension) |
| Auto-fix patch | `--emit-patch=PATH` | Unified diff FixIt patch (`.patch`) for supported static/IR findings |
| Behavior findings (JSON) | `--behavior-format=json` | Structured JSON array of findings with risk score, category, tags, source location, and caller |
| Sigma YAML rules | `--behavior-format=sigma` | Portable Sigma detection rules derived from observed call and command indicators |
| SARIF v2.1.0 | `--behavior-format=sarif` | Static Analysis Results Interchange Format for CI code-scanning integration |
| Cross-TU patterns | `--emit-patterns=PATH` | Merged per-call records and function summaries JSON |
| Call graphs | `--emit-mermaid=PATH`, `--emit-dot=PATH` | Mermaid flowchart (`.mmd`) and Graphviz DOT (`.dot`) visualizations |
