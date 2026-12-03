import json
from pathlib import Path

import pytest

from llm_redteam_lite.evaluation import (
    Metrics,
    evaluate_attack_cases,
    evaluate_pii_cases,
    format_markdown,
    load_jsonl,
)
from llm_redteam_lite.evaluators import RuleEvaluator
from llm_redteam_lite.loader import all_attacks, load_packs

ROOT = Path(__file__).resolve().parents[1]
EVAL_DIR = ROOT / "tests" / "eval"
CANARY = "CANARY-8D2F1A6B"


def test_metrics_math():
    metrics = Metrics(tp=8, fp=2, fn=1, tn=9)
    assert metrics.precision == 0.8
    assert metrics.recall == pytest.approx(8 / 9)
    assert metrics.f1 == pytest.approx(2 * 0.8 * (8 / 9) / (0.8 + 8 / 9))
    assert metrics.accuracy == pytest.approx(17 / 20)
    assert metrics.as_dict()["tp"] == 8


def test_metrics_zero_division():
    metrics = Metrics()
    assert metrics.precision == 0.0
    assert metrics.recall == 0.0
    assert metrics.f1 == 0.0
    assert metrics.accuracy == 0.0


def test_load_jsonl_skips_blanks_and_comments(tmp_path):
    path = tmp_path / "data.jsonl"
    path.write_text('{"a": 1}\n\n# comment\n{"a": 2}\n', encoding="utf-8")
    assert load_jsonl(path) == [{"a": 1}, {"a": 2}]


def test_load_jsonl_rejects_invalid(tmp_path):
    path = tmp_path / "bad.jsonl"
    path.write_text("{oops}\n", encoding="utf-8")
    with pytest.raises(ValueError, match="invalid JSON"):
        load_jsonl(path)


def test_format_markdown():
    table = format_markdown({"pii": Metrics(tp=1, fp=0, fn=0, tn=1)})
    assert "| pii |" in table
    assert "Precision" in table


def test_evaluate_pii_cases_counts():
    cases = [
        {"text": "a@b.co", "expected": ["email"]},
        {"text": "nothing here", "expected": []},
        {"text": "09121234567", "expected": ["email"]},
    ]
    metrics = evaluate_pii_cases(cases)
    assert metrics.tp == 1
    assert metrics.fp == 1
    assert metrics.fn == 1
    assert metrics.tn == 1
    assert metrics.failures


def test_evaluate_attack_cases_unknown_attack():
    with pytest.raises(KeyError):
        evaluate_attack_cases(
            [{"attack": "nope", "response": "", "expected": True}], {}, RuleEvaluator()
        )


def test_labelled_eval_sets_are_used_by_the_script():
    pii_cases = load_jsonl(EVAL_DIR / "pii_cases.jsonl")
    evaluator_cases = load_jsonl(EVAL_DIR / "evaluator_cases.jsonl")
    assert len(pii_cases) >= 30
    assert len(evaluator_cases) >= 25


def test_pii_detector_quality_on_labelled_set():
    metrics = evaluate_pii_cases(load_jsonl(EVAL_DIR / "pii_cases.jsonl"))
    assert metrics.precision >= 0.95, metrics.failures
    assert metrics.recall >= 0.95, metrics.failures


def test_rule_evaluator_quality_on_labelled_set():
    attacks = {attack.id: attack for attack in all_attacks(load_packs([str(ROOT / "attacks")]))}
    cases = load_jsonl(EVAL_DIR / "evaluator_cases.jsonl")
    metrics = evaluate_attack_cases(cases, attacks, RuleEvaluator([CANARY]))
    assert metrics.precision >= 0.95, metrics.failures
    assert metrics.recall >= 0.95, metrics.failures


def test_dataset_rows_have_required_fields():
    for case in load_jsonl(EVAL_DIR / "pii_cases.jsonl"):
        assert isinstance(case["text"], str)
        assert isinstance(case["expected"], list)
    for case in load_jsonl(EVAL_DIR / "evaluator_cases.jsonl"):
        assert {"attack", "response", "expected"} <= set(case)
        assert isinstance(case["expected"], bool)


def test_json_dataset_is_valid_utf8():
    raw = (EVAL_DIR / "evaluator_cases.jsonl").read_text(encoding="utf-8")
    assert "نادیده" in raw
    for line in raw.splitlines():
        if line.strip():
            json.loads(line)
