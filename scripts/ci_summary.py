#!/usr/bin/env python
"""Append a compact Markdown summary of a scan report to GITHUB_STEP_SUMMARY.

Used by ``.github/workflows/security-gate.yml``. Falls back to stdout when the
environment variable is absent, so it can also be run locally.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path


def build_summary(path: Path) -> str:
    if not path.exists():
        return "No JSON report produced."
    data = json.loads(path.read_text(encoding="utf-8"))
    stats = data.get("stats", {})
    by_severity = stats.get("by_severity", {})
    lines = [
        f"### llm-redteam-lite: {stats.get('findings', 0)} findings",
        "",
        f"- attacks executed: {stats.get('executed', 0)}/{stats.get('total_attacks', 0)}",
        f"- critical: {by_severity.get('critical', 0)}, high: {by_severity.get('high', 0)}, "
        f"medium: {by_severity.get('medium', 0)}, low: {by_severity.get('low', 0)}",
        f"- target: `{data.get('target', {}).get('base_url', 'unknown')}`",
        "",
        "Download the `redteam-report` artifact for the full HTML report.",
    ]
    return "\n".join(lines)


def main() -> int:
    path = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("reports/ci-scan.json")
    summary = build_summary(path)
    destination = os.environ.get("GITHUB_STEP_SUMMARY")
    if destination:
        with open(destination, "a", encoding="utf-8") as handle:
            handle.write(summary + "\n")
    else:
        print(summary)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
