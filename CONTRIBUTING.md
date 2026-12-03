# Contributing

Thanks for considering a contribution. This project values small, auditable
changes: readable code, explicit detectors, and honest documentation.

## Ground rules

- Only test systems you own or have written permission to test.
- Do not contribute copied attack datasets, leaked prompts, real personal data,
  credentials, or prompts targeting a specific real person or company.
- Keep attack content original. Public techniques are fine; verbatim copies are
  not.
- Security issues in the tool itself go through [SECURITY.md](SECURITY.md), not a
  public issue.

## Development setup

```bash
python -m venv .venv
# Linux/macOS: source .venv/bin/activate
# Windows:     .venv\Scripts\activate
pip install -e ".[dev]"
```

Before opening a pull request:

```bash
ruff check .
ruff format --check .
mypy
pytest --cov=src/llm_redteam_lite --cov-report=term-missing
llm-redteam-lite validate-pack attacks
python scripts/evaluate_detectors.py --min-precision 0.95 --min-recall 0.95
```

CI runs the same checks on Python 3.11–3.13. Coverage must stay above 80% of
`src/llm_redteam_lite`.

## Code contributions

- Python 3.11+, full type hints, Pydantic models for data crossing module
  boundaries.
- Keep the dependency footprint small; justify any new runtime dependency.
- Prefer deterministic behaviour and explainable evidence over clever heuristics.
- Add tests for new branches. Tests live in `tests/` and use `httpx.MockTransport`
  rather than real network calls.
- Update `docs/architecture.md` if you add or split a module.
- No secrets or absolute local paths in code, tests, fixtures or docs.

## Attack pack contributions

Read [docs/writing-attack-packs.md](docs/writing-attack-packs.md) first. A pack PR
should include:

1. The YAML file under `attacks/` (or a new file with a clear name).
2. `llm-redteam-lite validate-pack <file>` output in the PR description.
3. Labelled responses in `tests/eval/evaluator_cases.jsonl` when detection logic
   or patterns change.
4. A note on severity reasoning if it is not obvious.

Reviewers check: originality, detector specificity, false-positive risk,
remediation quality, severity, and whether the attack actually tests the claim in
its description.

Persian packs are especially welcome. Include at least one zero-width and one
Persian-digit variant when the payload makes that meaningful.

## Commit messages

Use conventional commits, for example:

```text
feat(packs): add Persian RTL obfuscation attacks
fix(evaluators): suppress PII echo when the response is a refusal
docs(readme): record measured demo results
test(pii): cover Iranian IBAN checksum edge cases
```

Keep commits focused. Do not add tool-generated footers or co-author trailers.

## Reporting false positives or misses

Open an issue with:

- the attack id and pack,
- the response text (redact anything sensitive),
- what you expected and why,
- whether it is a detector bug or a pack-design issue.

If you can, add the case to `tests/eval/` in the same PR. That turns a one-off
report into a regression test.
