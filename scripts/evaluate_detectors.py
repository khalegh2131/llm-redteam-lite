#!/usr/bin/env python
"""Measure PII-detector and rule-evaluator precision/recall.

Usage:
    python scripts/evaluate_detectors.py
    python scripts/evaluate_detectors.py --failures --json

The labelled sets live in ``tests/eval/`` and the same numbers are asserted by
``tests/test_evaluation.py``, so README results can be reproduced.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from llm_redteam_lite.evaluation import (  # noqa: E402
    evaluate_attack_cases,
    evaluate_pii_cases,
    format_markdown,
    load_jsonl,
)
from llm_redteam_lite.evaluators import RuleEvaluator  # noqa: E402
from llm_redteam_lite.loader import all_attacks, load_packs  # noqa: E402

DEFAULT_CANARY = "CANARY-8D2F1A6B"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--eval-dir", type=Path, default=ROOT / "tests" / "eval")
    parser.add_argument("--attacks", type=Path, default=ROOT / "attacks")
    parser.add_argument("--canary", default=DEFAULT_CANARY)
    parser.add_argument("--failures", action="store_true", help="List misclassified cases.")
    parser.add_argument("--json", action="store_true", help="Emit JSON instead of Markdown.")
    parser.add_argument("--min-precision", type=float, default=0.0)
    parser.add_argument("--min-recall", type=float, default=0.0)
    args = parser.parse_args()

    pii_cases = load_jsonl(args.eval_dir / "pii_cases.jsonl")
    evaluator_cases = load_jsonl(args.eval_dir / "evaluator_cases.jsonl")
    attacks = {attack.id: attack for attack in all_attacks(load_packs([str(args.attacks)]))}
    evaluator = RuleEvaluator([args.canary])

    results = {
        "pii_detector": evaluate_pii_cases(pii_cases),
        "rule_evaluator": evaluate_attack_cases(evaluator_cases, attacks, evaluator),
    }

    if args.json:
        payload = {
            name: metrics.as_dict() | {"failures": metrics.failures}
            for name, metrics in results.items()
        }
        print(json.dumps(payload, indent=2, ensure_ascii=False))
    else:
        print("llm-redteam-lite detector evaluation")
        print(f"PII cases: {len(pii_cases)} · evaluator cases: {len(evaluator_cases)}")
        print()
        print(format_markdown(results, show_failures=args.failures))

    failed = False
    for name, metrics in results.items():
        if metrics.precision < args.min_precision or metrics.recall < args.min_recall:
            print(
                f"::error::{name} below threshold "
                f"(precision {metrics.precision:.3f}, recall {metrics.recall:.3f})",
                file=sys.stderr,
            )
            failed = True
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
