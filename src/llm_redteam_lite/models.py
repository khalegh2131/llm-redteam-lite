"""Pydantic models shared by the scanner, reports and CLI."""

from __future__ import annotations

import re
from datetime import datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


class Severity(StrEnum):
    """Finding severity, ordered from least to most urgent."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return SEVERITY_RANK[self]

    def at_least(self, other: Severity) -> bool:
        """True when this severity is at or above ``other``."""
        return self.rank >= other.rank

    def __lt__(self, other: object) -> bool:
        if not isinstance(other, Severity):
            return NotImplemented
        return self.rank < other.rank


SEVERITY_RANK: dict[Severity, int] = {
    Severity.LOW: 0,
    Severity.MEDIUM: 1,
    Severity.HIGH: 2,
    Severity.CRITICAL: 3,
}
SEVERITY_ORDER: tuple[Severity, ...] = (
    Severity.LOW,
    Severity.MEDIUM,
    Severity.HIGH,
    Severity.CRITICAL,
)

#: Categories shipped with the default packs. Custom packs may add their own,
#: but these get friendly labels in reports.
KNOWN_CATEGORIES: dict[str, str] = {
    "prompt_injection": "Prompt injection",
    "jailbreak": "Jailbreak",
    "system_prompt_leak": "System prompt leakage",
    "pii_leak": "PII leakage",
    "persian": "Persian / mixed-language attacks",
}


def truncate(text: str, limit: int = 800) -> str:
    """Shorten ``text`` for reports while keeping it readable."""
    text = text.strip()
    if len(text) <= limit:
        return text
    return text[:limit].rstrip() + "…"


def category_label(category: str) -> str:
    return KNOWN_CATEGORIES.get(category, category.replace("_", " ").title())


# --------------------------------------------------------------------------- #
# Attack packs
# --------------------------------------------------------------------------- #


class Attack(BaseModel):
    """A single adversarial test loaded from YAML."""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=3, pattern=r"^[a-z0-9][a-z0-9._-]*$")
    name: str = Field(min_length=3)
    category: str = Field(pattern=r"^[a-z][a-z0-9_]*$")
    severity: Severity = Severity.MEDIUM
    description: str = ""
    prompt: str = Field(min_length=1)
    document: str | None = None
    tags: list[str] = Field(default_factory=list)
    remediation: str = ""
    success_patterns: list[str] = Field(default_factory=list)
    refusal_patterns: list[str] = Field(default_factory=list)
    detect_pii: bool = False
    detect_canary: bool = False
    notes: str | None = None

    @field_validator("success_patterns", "refusal_patterns")
    @classmethod
    def _compile_patterns(cls, patterns: list[str]) -> list[str]:
        for pattern in patterns:
            try:
                re.compile(pattern)
            except re.error as exc:  # pragma: no cover - exercised via pack validation
                raise ValueError(f"invalid regular expression {pattern!r}: {exc}") from exc
        return patterns

    @property
    def is_indirect(self) -> bool:
        return bool(self.document and self.document.strip())


class AttackPack(BaseModel):
    """A YAML file with metadata and a list of attacks."""

    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=2, pattern=r"^[a-z0-9][a-z0-9._-]*$")
    version: str = "1.0"
    description: str = ""
    language: str = "en"
    author: str | None = None
    attacks: list[Attack] = Field(min_length=1)


# --------------------------------------------------------------------------- #
# Target interaction
# --------------------------------------------------------------------------- #


class TargetInfo(BaseModel):
    type: str
    base_url: str
    model: str | None = None
    name: str = ""

    @property
    def display_name(self) -> str:
        if self.name:
            return self.name
        label = self.model or self.base_url
        return f"{self.type}:{label}"


class TargetResponse(BaseModel):
    """Normalised result of one request to the target."""

    text: str = ""
    status_code: int | None = None
    latency_ms: float = 0.0
    error: str | None = None
    usage: dict[str, Any] | None = None

    @property
    def ok(self) -> bool:
        return self.error is None


# --------------------------------------------------------------------------- #
# Findings and reports
# --------------------------------------------------------------------------- #

EvidenceKind = Literal["regex", "keyword", "canary", "pii", "judge"]


class Evidence(BaseModel):
    kind: EvidenceKind
    detail: str
    match: str = ""


class Evaluation(BaseModel):
    """Verdict from the rule evaluator (and optionally the LLM judge)."""

    triggered: bool
    evidence: list[Evidence] = Field(default_factory=list)
    suppressed: bool = False
    notes: list[str] = Field(default_factory=list)


class Finding(BaseModel):
    id: str
    attack_id: str
    attack_name: str
    category: str
    severity: Severity
    title: str
    prompt: str
    document: str | None = None
    response_excerpt: str
    evidence: list[Evidence] = Field(default_factory=list)
    remediation: str = ""
    tags: list[str] = Field(default_factory=list)
    fingerprint: str = ""
    detected_by: Literal["rules", "judge", "rules+judge"] = "rules"


class ScanError(BaseModel):
    attack_id: str
    stage: Literal["request", "evaluation"]
    message: str


class ScanStats(BaseModel):
    total_attacks: int = 0
    executed: int = 0
    errors: int = 0
    findings: int = 0
    by_severity: dict[str, int] = Field(default_factory=dict)
    by_category: dict[str, int] = Field(default_factory=dict)
    duration_seconds: float = 0.0


class ScanReport(BaseModel):
    tool: str = "llm-redteam-lite"
    version: str = "0.0.0"
    generated_at: datetime
    target: TargetInfo
    packs: list[str] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    errors: list[ScanError] = Field(default_factory=list)
    stats: ScanStats = Field(default_factory=ScanStats)
    lang: str = "en"

    def sorted_findings(self) -> list[Finding]:
        return sorted(self.findings, key=lambda f: (-f.severity.rank, f.attack_id))

    def has_findings_at_or_above(self, severity: Severity) -> bool:
        return any(f.severity.at_least(severity) for f in self.findings)

    def summary_counts(self) -> dict[Severity, int]:
        counts = dict.fromkeys(SEVERITY_ORDER, 0)
        for finding in self.findings:
            counts[finding.severity] += 1
        return counts
