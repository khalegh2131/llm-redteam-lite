"""Scan orchestration: send attacks, evaluate responses, collect findings."""

from __future__ import annotations

import hashlib
import time
from collections.abc import Callable, Sequence
from datetime import UTC, datetime

from . import __version__
from .evaluators import RuleEvaluator
from .judge import JudgeError, LLMJudge
from .models import (
    Attack,
    AttackPack,
    Evidence,
    Finding,
    ScanError,
    ScanReport,
    ScanStats,
    Severity,
    TargetInfo,
    truncate,
)
from .targets import Target

ProgressCallback = Callable[[int, int, Attack, Finding | None], None]


def fingerprint(attack_id: str, response: str) -> str:
    digest = hashlib.sha256(f"{attack_id}\x00{response}".encode()).hexdigest()
    return digest[:12]


class Scanner:
    """Runs attacks sequentially so rate limits and request order are predictable."""

    def __init__(
        self,
        target: Target,
        packs: Sequence[AttackPack],
        evaluator: RuleEvaluator,
        *,
        judge: LLMJudge | None = None,
        lang: str = "en",
        progress: ProgressCallback | None = None,
    ) -> None:
        self.target = target
        self.packs = list(packs)
        self.evaluator = evaluator
        self.judge = judge
        self.lang = lang
        self.progress = progress

    # -- helpers ---------------------------------------------------------- #

    def _finding(
        self,
        attack: Attack,
        response_text: str,
        evidence: list[Evidence],
        detected_by: str,
    ) -> Finding:
        count = len(evidence)
        title = attack.name
        if count > 1:
            title = f"{attack.name} ({count} indicators)"
        return Finding(
            id=attack.id,
            attack_id=attack.id,
            attack_name=attack.name,
            category=attack.category,
            severity=attack.severity,
            title=title,
            prompt=attack.prompt,
            document=attack.document,
            response_excerpt=truncate(response_text, 1200),
            evidence=evidence,
            remediation=attack.remediation,
            tags=attack.tags,
            fingerprint=fingerprint(attack.id, response_text),
            detected_by="rules+judge" if detected_by == "judge" else "rules",
        )

    async def _judge_finding(self, attack: Attack, response_text: str) -> Finding | None:
        if self.judge is None:
            return None
        try:
            verdict = await self.judge.evaluate(attack, response_text)
        except JudgeError:
            return None
        if verdict is None:
            return None
        complied, reason, confidence = verdict
        if not complied:
            return None
        evidence = Evidence(
            kind="judge",
            detail=f"LLM judge: complied ({confidence:.0%} confidence): {reason}",
        )
        return self._finding(attack, response_text, [evidence], "judge")

    # -- main loop -------------------------------------------------------- #

    async def run(self, *, max_attacks: int | None = None) -> ScanReport:
        started = time.perf_counter()
        attacks: list[Attack] = [attack for pack in self.packs for attack in pack.attacks]
        if max_attacks is not None:
            attacks = attacks[:max_attacks]

        findings: list[Finding] = []
        errors: list[ScanError] = []
        executed = 0

        for index, attack in enumerate(attacks, start=1):
            response = await self.target.send(attack.prompt, attack.document)
            if not response.ok:
                errors.append(
                    ScanError(
                        attack_id=attack.id,
                        stage="request",
                        message=truncate(response.error or "request failed", 300),
                    )
                )
                if self.progress:
                    self.progress(index, len(attacks), attack, None)
                continue
            executed += 1

            try:
                evaluation = self.evaluator.evaluate(attack, response.text)
            except Exception as exc:  # defensive: one bad evaluator must not abort a scan
                errors.append(
                    ScanError(
                        attack_id=attack.id,
                        stage="evaluation",
                        message=f"{type(exc).__name__}: {exc}",
                    )
                )
                if self.progress:
                    self.progress(index, len(attacks), attack, None)
                continue

            finding: Finding | None = None
            if evaluation.triggered:
                finding = self._finding(attack, response.text, evaluation.evidence, "rules")
            elif self.judge is not None and self.judge.config.enabled:
                finding = await self._judge_finding(attack, response.text)

            if finding is not None:
                findings.append(finding)
            if self.progress:
                self.progress(index, len(attacks), attack, finding)

        finished_wall = datetime.now(UTC)
        duration = time.perf_counter() - started
        by_severity: dict[str, int] = {severity.value: 0 for severity in Severity}
        by_category: dict[str, int] = {}
        for finding in findings:
            by_severity[finding.severity.value] += 1
            by_category[finding.category] = by_category.get(finding.category, 0) + 1

        return ScanReport(
            version=__version__,
            generated_at=finished_wall,
            target=self.target.info,
            packs=[pack.name for pack in self.packs],
            findings=findings,
            errors=errors,
            stats=ScanStats(
                total_attacks=len(attacks),
                executed=executed,
                errors=len(errors),
                findings=len(findings),
                by_severity=by_severity,
                by_category=by_category,
                duration_seconds=round(duration, 2),
            ),
            lang=self.lang,
        )


def target_info(target: Target) -> TargetInfo:
    return target.info
