# TraceQL Low-Level Performance Rules — Status & Backlog

Tracks implemented Stage 1–3 rules alongside deferred items for `TraceQL` (`TraceQLIR.so` and `TraceQL.so`).

Domain sections mirror `.traceql.json`'s `targets.{cpu,gpu,pairs}` schema (`domain`: `"cpu"`, `"gpu"`, `"cpu-gpu"`). Every Wave 3 rule is gated through `rules.isRuleActiveForTargets(rule_id, domain, target)`.

Priority scale:
- **P0** — High real-world perf impact, deterministic IR / AST / API signal, near-zero false positives.
- **P1** — Significant impact on hot paths or specific targets; needs light heuristic filtering to stay quiet.
- **P2** — Specialized microarchitectural, SoC, or post-codegen check; best as `info`/`warn` or opt-in.

> **Final status summary:** All **49** Wave 3 rules (41 IR + 8 AST, syntax-verified against LLVM/Clang 22.1.8) are **Implemented**; **1** rule (`x86/jcc-32b-boundary`) is **Deferred** because it requires post-codegen MC/objdump inspection not visible in LLVM IR. Full link/test build verification is handled at integration time.

---

## 1. Existing Rules (Stage 1–2 Baseline)

### Stage 1–2 Baseline Rules

| Rule ID | Domain | Target | Stage | Status | Summary |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `perf/hot-path-alloc` | `cpu` | `*` | IR / JSON | **Implemented** | Heap allocation (`operator new`, `malloc`, `calloc`, `realloc`, `aligned_alloc`, `posix_memalign`) in hot or looping functions |
| `perf/associative-lookup-in-loop` | `cpu` | `*` | IR / JSON | **Implemented** | `std::map`/`set`/`unordered_map`/`unordered_set` lookups inside loops |
| `perf/missing-simd-vectorization` | `cpu` | `*` | IR | **Implemented** | Unvectorized numeric/array loop opportunity |
| `perf/aos-layout-in-loop` | `cpu` | `*` | IR | **Implemented** | Array-of-Structures strided field access inside loop |
| `perf/loop-invariant-divide` | `cpu` | `*` | IR | **Implemented** | Non-constant loop-invariant int/float divide inside innermost loop |
| `perf/large-byval-param` | `cpu` | `*` | IR | **Implemented** | Parameter > `thresholds.max_byval_bytes` (default 64 B) passed by value in hot/looping function |
| `cache/l1-strided-access` | `cpu` | `*` | IR | **Implemented** | Large-stride memory access thrashing L1 cache |
| `cache/pointer-chasing` | `cpu` | `*` | IR | **Implemented** | Dependent load chains across pointer indirections |
| `cache/prefetch-opportunity` | `cpu` | `*` | IR | **Implemented** | Predictable streaming access candidate for prefetching |
| `cache/missing-prefetch` | `cpu` | `*` | IR | **Implemented** | Innermost loop loads & dereferences data pointers without `llvm.prefetch` (skips delegate tables, null checks, and loops `< min_prefetch_trip_count`) |
| `cache/struct-padding` | `cpu` | `*` | IR | **Implemented** | Wasted struct padding / sub-optimal field ordering |
| `cache/icache-bloat` | `cpu` | `*` | IR | **Implemented** | Oversized hot function harming instruction cache |
| `branch/unpredictable-hot` | `cpu` | `*` | IR | **Implemented** | Unpredictable branch in hot code |
| `branch/mispredict-loop` | `cpu` | `*` | IR | **Implemented** | Loop branch-misprediction hotspot |
| `concurrency/lock-in-hot-loop` | `cpu` | `*` | IR / JSON | **Implemented** | Mutex/RWLock/SRWLock/CriticalSection acquisition inside loop |
| `concurrency/missing-unlock` | `cpu` | `*` | IR | **Implemented** | Unmatched lock acquisition path |
| `concurrency/lock-order-deadlock` | `cpu` | `*` | Cross-TU | **Implemented** | AB/BA lock-order inversion via `LockAnalyzer` |
| `devirt/missing-final` | `cpu` | `*` | Cross-TU | **Implemented** | Single-target virtual dispatch across TUs |
| `gpu/state-churn` | `gpu` | `*` | IR / JSON | **Implemented** | Redundant GPU pipeline/state switches (`vulkan`, `d3d11`, `d3d12`, `metal`, `opengl`, `bgfx`) |
| `gpu/sync-stall` | `cpu-gpu` | `*` | IR / JSON | **Implemented** | CPU/GPU synchronization stalls |
| `gpu/shader-submit` | `gpu` | `*` | IR / JSON | **Implemented** | Shader/draw/dispatch submissions |
| `gpu/unbatched-draw-loop` | `gpu` | `*` | IR | **Implemented** | Draw/dispatch submission inside loop without batching |
| `trace/missing-hot-zone` | `cpu` | `*` | IR | **Implemented** | Untraced hot/looping function missing profiler zone marker |

### Stage 2 Infrastructure Rules (Landed in IR & AST)

| Rule ID | Domain | Target | Stage | Status | Summary |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `abi/arg-register-spill` | `cpu` | `sysv-amd64,win64,aapcs64` | IR | **Implemented** | Per-ABI int/FP/shared-slot spill check using `resolveTargetAbis(triple)` |
| `abi/large-sret-in-loop` | `cpu` | `sysv-amd64,win64,aapcs64` | IR | **Implemented** | `sret` call in loop exceeding `min(profile.max_sret_bytes, thresholds.max_sret_bytes)` |
| `abi/dynamic-alloca` | `cpu` | `*` | IR | **Implemented** | Non-static `AllocaInst` |
| `abi/callee-stack-frame-large` | `cpu` | `*` | IR | **Implemented** | Static allocas exceeding `max_stack_alloca_bytes` / `max_hot_stack_alloca_bytes` |
| `abi/non-trivial-byval-pass` | `cpu` | `*` | AST | **Implemented** | Non-trivially-copyable or > 16 B parameter passed by value in hot/looping function |
| `perf/int-div-mod-in-loop` | `cpu` | `*` | IR | **Implemented** | Non-constant `udiv`/`sdiv`/`urem`/`srem` inside innermost loop |
| `perf/indirect-call-in-loop` | `cpu` | `*` | IR | **Implemented** | `CallBase::isIndirectCall()` inside innermost loop |
| `perf/loop-invariant-load-alias` | `cpu` | `*` | IR | **Implemented** | Non-hoisted loop-invariant load in innermost loop (aliasing store) |
| `perf/fp-libcall-in-loop` | `cpu` | `*` | IR | **Implemented** | `sin`/`cos`/`tan`/`pow`/`exp`/`log`/`fmod` libcall/intrinsic in innermost loop |
| `perf/fp-denormal-hazard` | `cpu` | `*` | IR | **Implemented** | Recurrent FP `phi` loop lacking `denormal-fp-math=preserve-sign`/`positive-zero` |
| `perf/non-const-static-local` | `cpu` | `*` | IR | **Implemented** | `__cxa_guard_acquire` in hot/looping function |
| `perf/eh-landingpad-in-hot` | `cpu` | `*` | IR | **Implemented** | `InvokeInst`/`LandingPadInst` in hot/looping function |
| `perf/missing-noexcept-move` | `cpu` | `*` | AST | **Implemented** | User-provided move ctor/assign missing `noexcept` |
| `perf/copy-in-range-for` | `cpu` | `*` | AST | **Implemented** | Non-reference range-for loop variable copying non-trivial or > 16 B type |
| `cache/memcpy-in-loop` | `cpu` | `*` | IR | **Implemented** | `memcpy`/`memmove`/`memset` in innermost loop (dynamic or `> max_memcpy_in_loop_bytes`) |
| `cache/small-loop-prefetch-overhead` | `cpu` | `*` | IR | **Implemented** | `llvm.prefetch` in loop with trip count `< min_prefetch_trip_count` |
| `cache/false-sharing-risk` | `cpu` | `*` | AST | **Implemented** | Two `std::atomic` fields (or atomic + mutable) in same `cache_line_bytes` bucket |
| `concurrency/seq-cst-in-loop` | `cpu` | `*` | IR | **Implemented** | `SequentiallyConsistent` atomic op inside loop |
| `concurrency/atomic-rmw-in-loop` | `cpu` | `*` | IR | **Implemented** | `AtomicRMWInst`/`AtomicCmpXchgInst` inside innermost loop |

---

## CPU Rules (`domain: "cpu"`)

Maps to `targets.cpu` in `.traceql.json` (`sysv-amd64`, `win64`, `aapcs64`, `x86-microarch`, `arm64-microarch`, `arm64-sve`).

### `sysv-amd64`

| Priority | Rule ID | Domain | Target | Stage | Status | Signal & Recommended Fix |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **P0** | `abi/sysv-int-arg-spill` | `cpu` | `sysv-amd64` | IR | **Implemented** | > 6 int/ptr/enum args (+ hidden `this`/`sret`) forcing stack spill. Fix: group into `struct` passed by `const&`. |
| **P0** | `abi/sysv-xmm-arg-spill` | `cpu` | `sysv-amd64` | IR | **Implemented** | > 8 FP/vector args beyond `xmm0`–`xmm7`. Fix: pass `const&` transform/math struct. |
| **P1** | `abi/sysv-sret-over-16b` | `cpu` | `sysv-amd64` | IR | **Implemented** | Aggregate return > 16 B uses `sret`, hijacking `rdi`. Fix: reuse caller out-param or return <= 16 B. |
| **P2** | `abi/sysv-redzone-clobber-asm` | `cpu` | `sysv-amd64` | IR | **Implemented** | Inline asm in leaf function modifies `rsp` / red zone. Fix: add clobbers/stack adjust or `-mno-red-zone`. |

### `win64`

| Priority | Rule ID | Domain | Target | Stage | Status | Signal & Recommended Fix |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **P0** | `abi/win64-shared-slot-spill` | `cpu` | `win64` | IR | **Implemented** | > 4 combined int/FP args across shared `rcx/xmm0`–`r9/xmm3` slots (+ `this`/`sret`). Fix: pack into `const&` struct or `__vectorcall`. |
| **P0** | `abi/win64-sret-over-8b` | `cpu` | `win64` | IR | **Implemented** | Return > 8 B (or non-power-of-2) hijacks `rcx` as `sret`, leaving 3 reg slots. Fix: return <= 8 B, out-ref, or `__vectorcall`. |
| **P1** | `abi/win64-xmm-callee-save-spill` | `cpu` | `win64` | IR | **Implemented** | Hot/looping non-inlined fn with > 6 live FP/vector values (spills callee-saved `xmm6`–`xmm15`). Fix: outline cold code or shrink live temps. |
| **P1** | `abi/win64-vectorcall-opportunity` | `cpu` | `win64` | IR | **Implemented** | Internal/inline non-`extern "C"` non-virtual fn with >= 2 SIMD/float/HVA args or HVA return > 8 B. Fix: annotate `__vectorcall`. |
| **P2** | `abi/win64-shadow-space-call-churn` | `cpu` | `win64` | IR | **Implemented** | Tight inner loop making >= 2 non-inlined calls (32 B shadow space + caller-saved churn). Fix: inline leaf helpers or batch. |

### `aapcs64`

| Priority | Rule ID | Domain | Target | Stage | Status | Signal & Recommended Fix |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **P0** | `abi/aapcs64-int-arg-spill` | `cpu` | `aapcs64` | IR | **Implemented** | > 8 int/ptr args (+ hidden `this`). Fix: bundle into `const&` struct. |
| **P0** | `abi/aapcs64-fp-arg-spill` | `cpu` | `aapcs64` | IR | **Implemented** | > 8 FP/NEON args beyond `v0`–`v7`. Fix: pass large math aggregates by `const&`. |
| **P1** | `abi/aapcs64-sret-over-16b` | `cpu` | `aapcs64` | IR | **Implemented** | Non-HFA return > 16 B uses indirect result register `x8`. Fix: reused out-param or <= 16 B. |
| **P1** | `cache/apple-silicon-false-sharing` | `cpu` | `aapcs64` | AST | **Implemented** | 2+ `std::atomic` fields (or atomic + mutable) separated by < 128 B (even if `alignas(64)`). Fix: `alignas(128)` on Apple Silicon. |

### `x86-microarch`

| Priority | Rule ID | Domain | Target | Stage | Status | Signal & Recommended Fix |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **P0** | `x86/avx-sse-transition` | `cpu` | `x86-microarch` | IR | **Implemented** | 256/512-bit vector ops mixed with legacy SSE inline asm or external/indirect calls without `vzeroupper`. Fix: consistent `-mavx2` or `_mm256_zeroupper()`. |
| **P0** | `x86/denormal-fp-unflushed` | `cpu` | `x86-microarch` | IR | **Implemented** | Hot decaying FP loop lacking FTZ/DAZ attr/MXCSR call. Fix: enable `_MM_FLUSH_ZERO_ON | _MM_DENORMALS_ZERO_ON` with RAII restore. |
| **P1** | `x86/4k-aliasing-stride` | `cpu` | `x86-microarch` | IR | **Implemented** | Store + load in same innermost loop with provable GEP offset delta `% 4096 == 0`. Fix: skew buffer offset by 64–256 B or pad stride. |
| **P1** | `x86/split-cache-line-access` | `cpu` | `x86-microarch` | IR | **Implemented** | Unaligned load/store (`align < min(size, 8)`) of 8–64 B in hot loop straddling 64 B line. Fix: `alignas(64)` / `alignas(32)`. |
| **P1** | `x86/partial-register-stall` | `cpu` | `x86-microarch` | IR | **Implemented** | Narrow `i8`/`i16` load/arith directly into `i32`/`i64` use without `zext`, or asm touching `al`/`ax`/`ah`. Fix: use `uint32_t`/`size_t`. |
| **P1** | `x86/mfence-vs-lock-add` | `cpu` | `x86-microarch` | IR | **Implemented** | `llvm.x86.sse2.mfence` / inline asm `mfence` / `fence seq_cst` inside hot loop. Fix: prefer `acquire`/`release` on x86 TSO or `lock add`. |
| **P2** | `x86/rep-movsb-threshold` | `cpu` | `x86-microarch` | IR | **Implemented** | `MemIntrinsic` in hot loop with constant size in `[17, 255]` or dynamic size. Fix: typed struct/SIMD copies or coalesce buffers. |
| **P2** | `x86/jcc-32b-boundary` | `cpu` | `x86-microarch` | MC/Binary | **Deferred** | Post-codegen only (not visible in LLVM IR): hot conditional branch crossing/ending on a 32 B boundary (Intel JCC erratum / DSB miss). Fix: `-Wa,-mbranches-within-32B-boundaries` or `/QIntel-jcc-erratum`. |

### `arm64-microarch`

| Priority | Rule ID | Domain | Target | Stage | Status | Signal & Recommended Fix |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **P0** | `arm64/missing-lse-atomics` | `cpu` | `arm64-microarch` | IR | **Implemented** | `AtomicRMWInst`/`AtomicCmpXchgInst` on `aarch64`/`arm64` lacking `+lse`. Fix: `-march=armv8.1-a` / `+lse` or `-moutline-atomics`. |
| **P1** | `arm64/ldp-stp-unaligned` | `cpu` | `arm64-microarch` | IR | **Implemented** | Adjacent 8/16 B loads/stores in hot loop with `align < size`. Fix: align structs/arrays to 16 B. |
| **P1** | `arm64/neon-scalar-to-vector-stall` | `cpu` | `arm64-microarch` | IR | **Implemented** | `insertelement`/`extractelement` with GPR-computed scalar inside innermost loop. Fix: keep state in NEON regs; hoist splats. |
| **P2** | `arm64/ldp-store-load-forwarding` | `cpu` | `arm64-microarch` | IR | **Implemented** | Narrow scalar store followed by wider load from same base pointer in hot loop. Fix: match widths or keep in registers. |

### `arm64-sve`

| Priority | Rule ID | Domain | Target | Stage | Status | Signal & Recommended Fix |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **P1** | `arm64/dot-product-opportunity` | `cpu` | `arm64-sve` | IR | **Implemented** | `sext`/`zext i8->i32` + `mul` + `add` reduction in innermost loop lacking `+dotprod`. Fix: enable `+dotprod` for `sdot`/`udot`. |
| **P1** | `arm64/sve2-bf16-fp16-opportunity` | `cpu` | `arm64-sve` | IR | **Implemented** | Hot FP32 loop without `+fp16`/`+bf16`/`+sve2` on ARMv9 targets. Fix: `fp16`/`bf16` storage or SVE2-dispatched kernels. |

### `cross-cpu-concurrency`

| Priority | Rule ID | Domain | Target | Stage | Status | Signal & Recommended Fix |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **P0** | `concurrency/shared-ptr-refcount-in-loop` | `cpu` | `*` | IR | **Implemented** | Refcount inc/dec (`_M_add_ref_copy`/`_Sp_counted_base`/`__shared_weak_count` or atomic add/sub) inside loop. Fix: pass raw `T*`/`T&` or hoist `const auto&`. |
| **P0** | `concurrency/false-sharing-atomic-array` | `cpu` | `*` | AST | **Implemented** | Array (`len >= 2`) of `std::atomic` or structs containing `std::atomic` with element stride `< cache_line_bytes`. Fix: pad elements to `cache_line_bytes`. |
| **P1** | `perf/std-function-in-hot-loop` | `cpu` | `*` | IR | **Implemented** | Constructs/copies/invokes `std::function<` inside hot/looping function. Fix: template callable, `function_ref`, or fn pointer + `void*`. |
| **P1** | `devirt/virtual-call-in-hot-loop` | `cpu` | `*` | IR | **Implemented** | Indirect call loaded via vtable-like double indirection inside innermost loop. Fix: mark `final`, CRTP, or `std::variant`. |
| **P1** | `cpp/stack-frame-bloat` | `cpu` | `*` | IR | **Implemented** | Static/hot `alloca` exceeding `max_stack_alloca_bytes` / `max_hot_stack_alloca_bytes`. Fix: use scratch/frame arena. |
| **P2** | `concurrency/spin-without-pause` | `cpu` | `*` | IR | **Implemented** | Loop polling atomic `load` without `pause`, `yield`, `atomic::wait`, or sleep/futex. Fix: emit `pause`/`yield` or wait API. |

---

## GPU Rules (`domain: "gpu"`)

Maps to `targets.gpu` in `.traceql.json` (`adreno`, `mali`, `immortalis`, `apple-tbdr`, `vulkan`, `d3d12`, `metal`, `opengl`, `bgfx`).

### `adreno`

| Priority | Rule ID | Domain | Target | Stage | Status | Signal & Recommended Fix |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **P0** | `adreno/gmem-load-store-thrash` | `gpu` | `adreno` | IR | **Implemented** | Unnecessary `LOAD_OP_LOAD`/`STORE_OP_STORE` on transient attachments. Fix: `DONT_CARE` + `TRANSIENT_ATTACHMENT` + `LAZILY_ALLOCATED`. |
| **P0** | `adreno/ubwc-compression-break` | `gpu` | `adreno` | IR | **Implemented** | `COLOR_ATTACHMENT` combined with `STORAGE_BIT`/`LINEAR`/`MUTABLE_FORMAT_BIT` disabling UBWC. Fix: `OPTIMAL` tiling + clean flags / format list. |
| **P1** | `adreno/fp32-alu-pressure` | `gpu` | `adreno` | AST (shader literal) | **Implemented** | `highp` on color/UV/normal/blend/frag math in fragment shader literals. Fix: `mediump` / `float16_t` (2× ALU throughput). |
| **P1** | `adreno/shader-wave-occupancy-risk` | `gpu` | `adreno` | AST (shader literal) | **Implemented** | Local array declaration `[N]` (`N >= 16`) inside shader literal predicting GPR spills. Fix: shrink temporaries or split shader. |

### `mali` / `immortalis`

| Priority | Rule ID | Domain | Target | Stage | Status | Signal & Recommended Fix |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **P0** | `mali/early-zs-discard-break` | `gpu` | `mali,immortalis` | AST (shader literal) | **Implemented** | `discard;` or `gl_FragDepth` write in fragment shader literal breaking Early-ZS update / HSR. Fix: disable depth write or late cutout pass. |
| **P0** | `mali/afbc-compression-break` | `gpu` | `mali,immortalis` | IR | **Implemented** | Render target flags (`LINEAR`, unnecessary `STORAGE_BIT`, mutable formats) disabling AFBC. Fix: `OPTIMAL` tiling + clean flags. |
| **P1** | `mali/transaction-elimination-disabled` | `gpu` | `mali,immortalis` | IR | **Implemented** | Static/semi-static UI pass defeating 16×16 CRC Transaction Elimination. Fix: `LOAD_OP_CLEAR` / 16×16-aligned dirty rects. |
| **P1** | `mali/subgroup-size-assumption` | `gpu` | `mali,immortalis` | AST (shader literal) | **Implemented** | Hardcoded `gl_SubgroupSize == 32/64` or `local_size_x = 32/64` in shader literal (Mali uses 16). Fix: query `subgroupSize` dynamically. |

### `apple-tbdr` & `desktop-gpu` (`vulkan` / `d3d12` / `metal`)

| Priority | Rule ID | Domain | Target | Stage | Status | Signal & Recommended Fix |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **P0** | `gpu/tile-unfriendly-blur-pass` | `gpu` | `adreno,mali,immortalis,apple-tbdr` | IR | **Implemented** | > 4 blur/downsample/upsample submit calls inside frame/pass loop. Fix: Dual Kawase (2 down + 2 up) or single-pass tiled blur. |
| **P0** | `gpu/cbuffer-unaligned-256b` | `gpu` | `vulkan,d3d12,metal` | AST | **Implemented** | Struct named `CBuffer`/`ConstantBuffer`/`UniformBuffer`/`Uniforms`/`UBO` with `sizeof > 16` and `sizeof % 256 != 0`. Fix: `alignas(256)` / round stride to 256 B. |

---

## CPU–GPU & SoC Pair Rules (`domain: "cpu-gpu"`)

Maps to `targets.pairs` in `.traceql.json` (`snapdragon-adreno`, `dimensity-mali`, `apple-silicon`, `uma-igpu`, `desktop-linux`, `desktop-win64`).

### `snapdragon-adreno`

| Priority | Rule ID | Domain | Target | Stage | Status | Signal & Recommended Fix |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **P2** | `qualcomm/prime-core-migration-hint` | `cpu-gpu` | `snapdragon-adreno` | IR | **Implemented** | `std::thread`/pthread hot render loop lacking `sched_setaffinity`/`APerformanceHint`. Fix: ADPF / core affinity hints. |

### `dimensity-mali`

| Priority | Rule ID | Domain | Target | Stage | Status | Signal & Recommended Fix |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **P2** | `mediatek/big-little-thermal-burst` | `cpu-gpu` | `dimensity-mali` | IR | **Implemented** | Spin-yield busy loop in hot render function without sleep/wait. Fix: `atomic::wait`/futex + ADPF frame pacing. |

### `apple-silicon` & `uma-igpu`

| Priority | Rule ID | Domain | Target | Stage | Status | Signal & Recommended Fix |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **P0** | `uma/redundant-staging-copy` | `cpu-gpu` | `uma-igpu,apple-silicon,snapdragon-adreno,dimensity-mali` | IR | **Implemented** | `vkCmdCopyBuffer`/`CopyBufferRegion` inside render/update path. Fix: direct-map `DEVICE_LOCAL | HOST_VISIBLE` on UMA. |
| **P0** | `uma/missing-noncoherent-flush` | `cpu-gpu` | `uma-igpu,snapdragon-adreno,dimensity-mali` | IR | **Implemented** | `vkMapMemory` without matching `vkFlushMappedMemoryRanges`/`vkInvalidateMappedMemoryRanges`. Fix: gate flush/invalidate strictly on `!HOST_COHERENT`. |
| **P2** | `uma/mobile-dma-cacheline-align` | `cpu-gpu` | `uma-igpu,apple-silicon,snapdragon-adreno,dimensity-mali` | IR | **Implemented** | `vkCmdCopyBufferToImage`/DMA copy with under-aligned stack/alloca buffer. Fix: align to `max(cache_line_bytes, nonCoherentAtomSize)` (64 B / 128 B). |

### `discrete-pcie` (`desktop-linux`, `desktop-win64`) & Shared Boundary

| Priority | Rule ID | Domain | Target | Stage | Status | Signal & Recommended Fix |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **P0** | `gpu/ring-buffer-false-sharing` | `cpu-gpu` | `discrete-pcie,uma-igpu,apple-silicon` | AST | **Implemented** | `Ring`/`Queue`/`Circular`/`Channel`/`Fifo` struct with producer (`head`/`write`/`prod`) and consumer (`tail`/`read`/`cons`) in same `cache_line_bytes` bucket. Fix: `alignas(cache_line_bytes)`. |
| **P1** | `gpu/per-draw-staging-upload` | `cpu-gpu` | `discrete-pcie` | IR | **Implemented** | `vkMapMemory`/`ID3D12Resource::Map` inside loop. Fix: sub-allocate from a persistently mapped per-frame ring buffer. |

---

## Remaining Deferred Item

- **`x86/jcc-32b-boundary`** (`domain: "cpu"`, `target: "x86-microarch"`, `P2`): Requires post-codegen MC/binary/objdump offset analysis to detect conditional branches crossing/ending on a 32-byte boundary (not observable at LLVM IR level).
