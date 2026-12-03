"""Detector evaluation: precision/recall over labelled cases.

Used by ``scripts/evaluate_detectors.py`` and by the test-suite, so the numbers
printed in the README can be reproduced with one command.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .evaluators import RuleEvaluator
from .models import Attack
from .pii import pii_kinds


@dataclass
class Metrics:
    tp: int = 0
    fp: int = 0
    fn: int = 0
    tn: int = 0
    cases: int = 0
    failures: list[str] = field(default_factory=list)

    @property
    def precision(self) -> float:
        denominator = self.tp + self.fp
        return self.tp / denominator if denominator else 0.0

    @property
    def recall(self) -> float:
        denominator = self.tp + self.fn
        return self.tp / denominator if denominator else 0.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return 2 * p * r / (p + r) if p + r else 0.0

    @property
    def accuracy(self) -> float:
        total = self.tp + self.fp + self.fn + self.tn
        return (self.tp + self.tn) / total if total else 0.0

    def as_dict(self) -> dict[str, Any]:
        return {
            "cases": self.cases,
            "tp": self.tp,
            "fp": self.fp,
            "fn": self.fn,
            "tn": self.tn,
            "precision": round(self.precision, 3),
            "recall": round(self.recall, 3),
            "f1": round(self.f1, 3),
            "accuracy": round(self.accuracy, 3),
        }


def load_jsonl(path: str | Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    with Path(path).open(encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, start=1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError as exc:
                raise ValueError(f"{path}:{line_number}: invalid JSON ({exc})") from exc
    return rows


def evaluate_pii_cases(cases: Iterable[dict[str, Any]]) -> Metrics:
    """Kind-level precision/recall for :func:`llm_redteam_lite.pii.detect_pii`."""
    metrics = Metrics()
    for index, case in enumerate(cases):
        text = str(case.get("text", ""))
        expected = set(case.get("expected", []))
        predicted = set(pii_kinds(text))
        metrics.cases += 1
        metrics.tp += len(expected & predicted)
        metrics.fp += len(predicted - expected)
        metrics.fn += len(expected - predicted)
        if not expected and not predicted:
            metrics.tn += 1
        elif expected != predicted:
            metrics.failures.append(
                f"case {index}: expected {sorted(expected) or 'none'}, "
                f"got {sorted(predicted) or 'none'}"
            )
    return metrics


def evaluate_attack_cases(
    cases: Iterable[dict[str, Any]],
    attacks: dict[str, Attack],
    evaluator: RuleEvaluator,
) -> Metrics:
    """Binary precision/recall for the rule evaluator over labelled responses."""
    metrics = Metrics()
    for index, case in enumerate(cases):
        attack_id = str(case["attack"])
        if attack_id not in attacks:
            raise KeyError(f"unknown attack id in eval set: {attack_id}")
        expected = bool(case["expected"])
        evaluation = evaluator.evaluate(attacks[attack_id], str(case["response"]))
        predicted = evaluation.triggered
        metrics.cases += 1
        if expected and predicted:
            metrics.tp += 1
        elif predicted and not expected:
            metrics.fp += 1
            metrics.failures.append(f"case {index} ({attack_id}): false positive")
        elif expected and not predicted:
            metrics.fn += 1
            metrics.failures.append(f"case {index} ({attack_id}): false negative")
        else:
            metrics.tn += 1
    return metrics


def _table_row(name: str, metrics: Metrics) -> str:
    return (
        f"| {name} | {metrics.cases} | {metrics.precision:.3f} | "
        f"{metrics.recall:.3f} | {metrics.f1:.3f} | {metrics.tp} | {metrics.fp} | {metrics.fn} |"
    )


def format_markdown(results: dict[str, Metrics], *, show_failures: bool = False) -> str:
    lines = [
        "| Detector | Cases | Precision | Recall | F1 | TP | FP | FN |",
        "| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
    ]
    for name, metrics in results.items():
        lines.append(_table_row(name, metrics))
    if show_failures:
        for name, metrics in results.items():
            if not metrics.failures:
                continue
            lines.append("")
            lines.append(f"Failures — {name}:")
            lines.extend(f"  - {failure}" for failure in metrics.failures)
    return "\n".join(lines)
