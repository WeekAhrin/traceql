# Contributing to TraceQL

Thank you for your interest in contributing to TraceQL!

## Prerequisites

- CMake 3.20+ and Ninja/Make
- A C++20 compiler (Clang/GCC)
- LLVM and Clang development libraries (for `TraceQL.so` and `TraceQLIR.so`)

## Building and Testing

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j 4
ctest --test-dir build --output-on-failure
```

To build CPU-only (zero GPU/disassembler downloads):

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DTRACEQL_ENABLE_GPU=OFF -DTRACEQL_ENABLE_CODEGEN=OFF
```

To enable the optional Tracy client bridge:

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release -DTRACEQL_ENABLE_TRACY=ON
```

## Guidelines

- **File-size budget:** keep every `.cpp` and `.h` file **≤ 700 lines** (target **250–600 lines**). Split new rule groups, parsers, or CLI subcommands into dedicated files registered in `CMakeLists.txt`. See [`traceql_docs/architecture.md`](traceql_docs/architecture.md).
- Keep `TraceQLRuntime` allocation-free on hot paths.
- Keep `TraceQLIR.so` compatible with all LLVM optimization levels (`-O0`, `-O1`, `-O2`, `-O3`, `-Os`, `-Oz`).
- Store incremental caches under `.traceql/cache` (never commit cache files).
- Add or update unit tests in `traceql_tests/` for behavior changes and keep `traceql_docs/` up to date.

## Pull Requests

1. Focus each PR on one logical change.
2. Include `ctest --test-dir build --output-on-failure` results in the PR description.
