#!/usr/bin/env python3
"""Sample external Python post-link artifact pass for TraceQL.

Contract:
  argv[1]: artifact path
  argv[2]: path to artifact_context.json (also in TRACEQL_ARTIFACT_CONTEXT)
  stdout:  optional JSON {"findings": [...]}
  exit:    0 = pass, non-zero = fail
"""
import json
import os
import sys


def main() -> int:
    if len(sys.argv) < 3:
        print("usage: sample_python_pass.py <artifact> <context.json>", file=sys.stderr)
        return 2

    artifact_path = sys.argv[1]
    ctx_path = os.environ.get("TRACEQL_ARTIFACT_CONTEXT") or sys.argv[2]
    with open(ctx_path, "r", encoding="utf-8") as f:
        ctx = json.load(f)

    size_bytes = ctx.get("size_bytes", 0)
    fmt = ctx.get("format", "unknown")
    sha = ctx.get("sha256", "")

    findings = [
        {
            "category": "L1L3Locality",
            "severity": "info",
            "rule_id": "python/sample-artifact-audit",
            "title": "External Python pass audited linked artifact",
            "target": artifact_path,
            "detail": f"format={fmt} size={size_bytes}B sha256={sha[:12]}...",
            "recommendation": "Replace with project-specific export, license, or signature checks.",
            "impact_score": 5,
        }
    ]
    print(json.dumps({"findings": findings}))
    return 0 if size_bytes > 0 and sha else 1


if __name__ == "__main__":
    raise SystemExit(main())
