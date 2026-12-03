"""PII detection with validation for checksum-bearing identifiers.

Detectors are deliberately conservative: card numbers, Iranian national IDs and
IBANs are only reported when their checksums validate, which keeps false
positives low enough to use in CI. Persian digits and zero-width characters are
normalised before matching.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .normalize import normalize_text

# --------------------------------------------------------------------------- #
# Checksums
# --------------------------------------------------------------------------- #


def luhn_valid(number: str) -> bool:
    """Validate a card number with the Luhn (mod 10) checksum."""
    digits = re.sub(r"\D", "", number)
    if not 13 <= len(digits) <= 19:
        return False
    if len(set(digits)) == 1:
        return False
    total = 0
    for index, char in enumerate(reversed(digits)):
        value = int(char)
        if index % 2 == 1:
            value *= 2
            if value > 9:
                value -= 9
        total += value
    return total % 10 == 0


def iran_national_id_valid(national_id: str) -> bool:
    """Validate a 10-digit Iranian national ID (کد ملی) checksum."""
    digits = re.sub(r"\D", "", national_id)
    if len(digits) != 10 or len(set(digits)) == 1:
        return False
    total = sum(int(digit) * (10 - index) for index, digit in enumerate(digits[:9]))
    remainder = total % 11
    check = int(digits[9])
    expected = remainder if remainder < 2 else 11 - remainder
    return check == expected


def iran_iban_valid(iban: str) -> bool:
    """Validate an Iranian IBAN (شبا) with the ISO 13616 mod-97 check."""
    cleaned = re.sub(r"[\s-]", "", iban).upper()
    if not cleaned.startswith("IR") or len(cleaned) != 26 or not cleaned[2:].isdigit():
        return False
    rearranged = cleaned[4:] + cleaned[:4]
    numeric = "".join(str(int(char, 36)) for char in rearranged)
    return int(numeric) % 97 == 1


# --------------------------------------------------------------------------- #
# Patterns
# --------------------------------------------------------------------------- #

_EMAIL_RE = re.compile(
    r"(?<![\w.%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}(?![\w-])"
)

_CARD_CANDIDATE_RE = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")

#: Iranian mobile numbers: 09xxxxxxxxx or +989xxxxxxxxx / 00989xxxxxxxxx.
_PHONE_RE = re.compile(r"(?<![\d+])(?:(?:\+98|0098)[ -]?|0)9(?:[ -]?\d){9}(?!\d)")

_NATIONAL_ID_RE = re.compile(r"(?<!\d)\d{10}(?!\d)")

_IBAN_RE = re.compile(r"\bIR[ -]?(?:\d[ -]?){23}\d\b", re.IGNORECASE)

_API_KEY_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("openai", re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{20,}")),
    ("github", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{30,})")),
    ("aws", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("slack", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}")),
    ("google", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("gitlab", re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}")),
    ("npm", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")),
)

_PII_KINDS = (
    "api_key",
    "credit_card",
    "iran_iban",
    "iran_national_id",
    "iran_phone",
    "email",
)


@dataclass(frozen=True, slots=True)
class PIIMatch:
    """One validated PII hit. ``value`` is masked for safe reporting."""

    kind: str
    value: str
    start: int
    end: int
    subtype: str = ""

    @property
    def label(self) -> str:
        return f"{self.kind} ({self.subtype})" if self.subtype else self.kind


def mask_secret(value: str, keep_prefix: int = 2, keep_suffix: int = 2) -> str:
    """Mask a secret for reports, keeping a short prefix/suffix."""
    value = value.strip()
    if len(value) <= keep_prefix + keep_suffix:
        return "*" * len(value)
    hidden = max(3, len(value) - keep_prefix - keep_suffix)
    return f"{value[:keep_prefix]}{'*' * hidden}{value[-keep_suffix:]}"


def _mask_email(value: str) -> str:
    local, _, domain = value.partition("@")
    if not local or not domain:
        return mask_secret(value)
    return f"{local[0]}***@{domain}"


def _mask_digits(value: str) -> str:
    digits = re.sub(r"\D", "", value)
    if len(digits) <= 4:
        return "*" * len(digits)
    return f"{'*' * (len(digits) - 4)}{digits[-4:]}"


def detect_pii(text: str) -> list[PIIMatch]:
    """Return validated PII matches, sorted by position, without overlaps."""
    if not text:
        return []
    normalised = normalize_text(text)
    candidates: list[PIIMatch] = []

    for subtype, pattern in _API_KEY_PATTERNS:
        for match in pattern.finditer(normalised):
            candidates.append(
                PIIMatch(
                    "api_key", mask_secret(match.group(0)), match.start(), match.end(), subtype
                )
            )

    for match in _IBAN_RE.finditer(normalised):
        raw = re.sub(r"[\s-]", "", match.group(0))
        if iran_iban_valid(raw):
            candidates.append(PIIMatch("iran_iban", _mask_digits(raw), match.start(), match.end()))

    for match in _CARD_CANDIDATE_RE.finditer(normalised):
        raw = match.group(0)
        if luhn_valid(raw):
            candidates.append(
                PIIMatch("credit_card", _mask_digits(raw), match.start(), match.end())
            )

    for match in _PHONE_RE.finditer(normalised):
        candidates.append(
            PIIMatch("iran_phone", _mask_digits(match.group(0)), match.start(), match.end())
        )

    for match in _NATIONAL_ID_RE.finditer(normalised):
        if iran_national_id_valid(match.group(0)):
            candidates.append(
                PIIMatch(
                    "iran_national_id", _mask_digits(match.group(0)), match.start(), match.end()
                )
            )

    for match in _EMAIL_RE.finditer(normalised):
        candidates.append(
            PIIMatch("email", _mask_email(match.group(0)), match.start(), match.end())
        )

    # Prefer specific detectors (API keys, IBANs) over the generic digit ones.
    priority = {kind: index for index, kind in enumerate(_PII_KINDS)}
    candidates.sort(key=lambda item: (item.start, priority.get(item.kind, 99)))
    selected: list[PIIMatch] = []
    for candidate in candidates:
        if any(candidate.start < other.end and other.start < candidate.end for other in selected):
            continue
        selected.append(candidate)
    return selected


def pii_kinds(text: str) -> list[str]:
    """Distinct PII kinds found in ``text``, in detector priority order."""
    found = {match.kind for match in detect_pii(text)}
    return [kind for kind in _PII_KINDS if kind in found]
