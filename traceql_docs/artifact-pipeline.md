# Post-Link Artifact Pipeline & C++20 SDK

TraceQL can run ordered post-link passes on the final linked binary or shared library (ELF, Mach-O, PE):

```text
inspect -> transform -> verify -> test
```

When a `transform` pass modifies the artifact (for example `strip`, `llvm-bolt`, `patchelf`, or code signing), TraceQL recomputes the file's `sha256` and refreshes `ArtifactContext` before `verify` runs.

Results for `inspect` and `verify` stages are cached by artifact `sha256`, pass script/plugin `sha256`, and pass options when `contextCache` is enabled (stored under `<project_build_dir>/.traceql/artifact_cache/`).

## Configuration (`.traceql.json`)

```json
{
  "version": 1,
  "artifact": {
    "enabled": true,
    "contextCache": true,
    "passes": [
      { "use": "deps", "stage": "inspect", "forbidUnused": false },
      { "use": "size-budget", "stage": "verify", "maxTotalBytes": 4194304, "maxTextBytes": 1048576 },
      { "use": "hardening", "stage": "verify", "require": ["pie", "nx", "full_relro", "canary"] },
      { "name": "cpp-audit", "kind": "plugin", "path": "build/libsample_cpp_pass.so", "stage": "verify" },
      { "name": "py-audit", "kind": "python", "script": "examples/artifact_passes/sample_python_pass.py", "stage": "verify" },
      { "name": "smoke", "kind": "command", "cmd": ["{artifact}"], "stage": "test" }
    ]
  }
}
```

## CLI & CMake

- CLI: `traceql --config .traceql.json --run-artifact-pipeline <path/to/binary>`
- CMake: `traceql_attach(...)` automatically appends `--run-artifact-pipeline $<TARGET_FILE:${TARGET_NAME}>` when `.traceql.json` contains an `"artifact"` section.

## Writing a C++20 Plugin Pass (Zero LLVM Dependency)

Include only the headers you need (LLVM-style):

- `traceql_artifact/sdk/Artifact.h` — `Artifact`, `Section`, `DepsInfo`, `SecurityInfo`, `Format`
- `traceql_artifact/sdk/Diagnostics.h` — `Severity`, `Finding`, `DiagnosticEngine`
- `traceql_artifact/sdk/Options.h` — `PassOptions`
- `traceql_artifact/sdk/Analysis.h` — `PassContext`, `PassResult`
- `traceql_artifact/sdk/Pass.h` — `ArtifactPass`, `PassInfo`, `TRACEQL_REGISTER_ARTIFACT_PASS`

See complete examples in `examples/artifact_passes/sample_cpp_pass.cpp` and `examples/artifact_passes/sample_python_pass.py`.
