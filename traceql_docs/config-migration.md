# Configuration Versioning & Migration Guide

## Schema Version vs Engine Version

- **`"version": 1`** inside `.traceql.json` is the **configuration schema version**, independent from the TraceQL engine release version (`1.0.0`, `1.1.0`, etc.).
- Additive features (new sections like `targets`, `profiles`, `scoring`, `thresholds`, or new rule IDs like `deps/*`) keep `"version": 1` and remain backward compatible. Older configs continue working with sensible defaults.
- `"version"` only increments (e.g. to `2`) when a breaking change removes or renames existing fields.

## IDE Autocomplete & Validation

Add `"$schema"` to the top of your `.traceql.json`:

```json
{
  "$schema": "./third_party/traceql/schemas/traceql.schema.json",
  "version": 1
}
```

TraceQL also validates `"version"` and warns about unknown top-level keys when loading `.traceql.json`, so typos (e.g. `"warrningsAsErrors"`) and configs newer than the running binary are caught immediately.

## Upgrading from `v1.0.0` to `v1.1.0`

No breaking changes are required. Optionally add:

1. **Per-build-type profiles (`--build-profile`):**
   ```json
   "profiles": {
     "debug":   { "autoTrace": true,  "warningsAsErrors": false, "failOn": "off" },
     "release": { "autoTrace": false, "warningsAsErrors": true,  "failOn": "error" }
   }
   ```
2. **Real-time dependency diagnostics (`TraceQL.so`):**
   - `deps/external` defaults to `warn`
   - `deps/cpp-abi` defaults to `warn`
   - `deps/header-inline` defaults to `off` (opt-in for strict freestanding audits)
   Override any of them under `"rules"`, e.g. `"deps/external": "error"` or `"deps/*": "off"`.
3. **CMake integration:**
   `traceql_attach` now accepts optional `WERROR_DEPS` and `FREESTANDING_CHECK` flags (both default `OFF`).
