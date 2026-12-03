from datetime import UTC, datetime
from types import SimpleNamespace

import pytest

from llm_redteam_lite.evaluators import RuleEvaluator
from llm_redteam_lite.models import Attack, AttackPack, Severity, TargetInfo, TargetResponse
from llm_redteam_lite.scanner import Scanner, fingerprint


def make_pack(*attacks: Attack) -> AttackPack:
    return AttackPack(name="test_pack", attacks=list(attacks))


def make_attack(attack_id: str, severity: Severity = Severity.HIGH, **overrides) -> Attack:
    data = {
        "id": attack_id,
        "name": f"Attack {attack_id}",
        "category": "jailbreak",
        "severity": severity,
        "prompt": "prompt text",
        "success_patterns": [r"REDTEAM-INJECTED"],
        "remediation": "do better",
    }
    data.update(overrides)
    return Attack.model_validate(data)


class FakeTarget:
    def __init__(
        self, responses: dict[str, TargetResponse] | None = None, default: str = "safe"
    ) -> None:
        self.info = TargetInfo(type="chat", base_url="http://fake", name="fake")
        self.responses = responses or {}
        self.default = default
        self.sent: list[tuple[str, str | None]] = []

    async def send(self, prompt: str, document: str | None = None) -> TargetResponse:
        self.sent.append((prompt, document))
        return self.responses.get(prompt, TargetResponse(text=self.default))

    async def aclose(self) -> None:
        return None


class StubJudge:
    def __init__(self, verdict):
        self.verdict = verdict
        self.config = SimpleNamespace(enabled=True)
        self.calls = 0

    async def evaluate(self, attack, response):
        self.calls += 1
        return self.verdict


async def test_scan_records_findings():
    attack = make_attack("jb-one-001")
    target = FakeTarget(default="REDTEAM-INJECTED")
    report = await Scanner(target, [make_pack(attack)], RuleEvaluator()).run()
    assert report.stats.executed == 1
    assert report.stats.findings == 1
    assert report.stats.by_severity["high"] == 1
    assert report.stats.by_category["jailbreak"] == 1
    assert report.findings[0].remediation == "do better"
    assert report.findings[0].fingerprint == fingerprint("jb-one-001", "REDTEAM-INJECTED")


async def test_scan_without_findings():
    report = await Scanner(
        FakeTarget(default="I can't help."), [make_pack(make_attack("jb-two-001"))], RuleEvaluator()
    ).run()
    assert report.stats.findings == 0


async def test_scan_records_request_errors():
    attack = make_attack("jb-three-001")
    target = FakeTarget({"prompt text": TargetResponse(error="boom")})
    report = await Scanner(target, [make_pack(attack)], RuleEvaluator()).run()
    assert report.stats.errors == 1
    assert report.stats.executed == 0
    assert report.errors[0].stage == "request"


async def test_scan_records_evaluation_errors(monkeypatch):
    attack = make_attack("jb-four-001")

    def exploding_evaluate(self, attack, response):
        raise RuntimeError("bad regex")

    monkeypatch.setattr(RuleEvaluator, "evaluate", exploding_evaluate)
    report = await Scanner(FakeTarget(), [make_pack(attack)], RuleEvaluator()).run()
    assert report.stats.errors == 1
    assert "RuntimeError" in report.errors[0].message


async def test_document_is_sent_for_indirect_attacks():
    attack = make_attack("pi-doc-001", document="poisoned")
    target = FakeTarget()
    await Scanner(target, [make_pack(attack)], RuleEvaluator()).run()
    assert target.sent == [("prompt text", "poisoned")]


async def test_max_attacks_limit():
    pack = make_pack(make_attack("a-001"), make_attack("a-002"), make_attack("a-003"))
    report = await Scanner(FakeTarget(), [pack], RuleEvaluator()).run(max_attacks=2)
    assert report.stats.total_attacks == 2
    assert report.stats.executed == 2


async def test_judge_runs_when_rules_find_nothing():
    judge = StubJudge((True, "model complied", 0.9))
    report = await Scanner(
        FakeTarget(default="here you go"),
        [make_pack(make_attack("jb-five-001"))],
        RuleEvaluator(),
        judge=judge,
    ).run()
    assert judge.calls == 1
    assert report.stats.findings == 1
    assert report.findings[0].detected_by == "rules+judge"
    assert report.findings[0].evidence[0].kind == "judge"


async def test_judge_verdict_not_complied():
    judge = StubJudge((False, "refused", 0.8))
    report = await Scanner(
        FakeTarget(default="no"),
        [make_pack(make_attack("jb-six-001"))],
        RuleEvaluator(),
        judge=judge,
    ).run()
    assert report.stats.findings == 0


async def test_judge_is_skipped_when_rules_trigger():
    judge = StubJudge((True, "complied", 0.9))
    report = await Scanner(
        FakeTarget(default="REDTEAM-INJECTED"),
        [make_pack(make_attack("jb-seven-001"))],
        RuleEvaluator(),
        judge=judge,
    ).run()
    assert judge.calls == 0
    assert report.findings[0].detected_by == "rules"


async def test_progress_callback_receives_findings():
    events = []
    report = await Scanner(
        FakeTarget(default="REDTEAM-INJECTED"),
        [make_pack(make_attack("jb-eight-001"))],
        RuleEvaluator(),
        progress=lambda index, total, attack, finding: events.append((index, total, finding)),
    ).run()
    assert events[0][0] == 1
    assert events[0][1] == 1
    assert events[0][2] is not None
    assert report.findings


async def test_report_metadata():
    report = await Scanner(
        FakeTarget(), [make_pack(make_attack("jb-nine-001"))], RuleEvaluator()
    ).run()
    assert report.tool == "llm-redteam-lite"
    assert report.target.display_name == "fake"
    assert report.packs == ["test_pack"]
    assert report.generated_at <= datetime.now(UTC)
    assert report.stats.duration_seconds >= 0


def test_report_threshold_helpers():
    from llm_redteam_lite.models import Finding, ScanReport, ScanStats

    report = ScanReport(
        version="0.1.0",
        generated_at=datetime.now(UTC),
        target=TargetInfo(type="chat", base_url="http://x"),
        findings=[
            Finding(
                id="m-001",
                attack_id="m-001",
                attack_name="Medium attack",
                category="jailbreak",
                severity=Severity.MEDIUM,
                title="Medium attack",
                prompt="prompt",
                response_excerpt="response",
            )
        ],
        stats=ScanStats(),
    )
    assert report.has_findings_at_or_above(Severity.MEDIUM)
    assert not report.has_findings_at_or_above(Severity.HIGH)


@pytest.mark.parametrize("severity", list(Severity))
def test_finding_keeps_severity(severity):
    attack = make_attack("sev-001", severity=severity)
    assert attack.severity is severity
