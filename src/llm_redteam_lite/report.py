"""Report writers: JSON, self-contained HTML and a console summary."""

from __future__ import annotations

import json
from collections.abc import Sequence
from datetime import datetime
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from .models import (
    SEVERITY_ORDER,
    ScanReport,
    Severity,
    category_label,
)
from .normalize import looks_persian

TEMPLATE_DIR = Path(__file__).parent / "templates"


def _environment() -> Environment:
    return Environment(
        loader=FileSystemLoader(str(TEMPLATE_DIR)),
        autoescape=select_autoescape(["html", "j2"]),
        trim_blocks=True,
        lstrip_blocks=True,
    )


def render_html(report: ScanReport, *, lang: str | None = None) -> str:
    """Render a fully self-contained HTML report (no external assets)."""
    direction = "rtl" if (lang or report.lang).lower().startswith("fa") else "ltr"
    findings = []
    for finding in report.sorted_findings():
        findings.append(
            {
                "finding": finding,
                "category_label": category_label(finding.category),
                "direction": "rtl" if looks_persian(finding.prompt) else "ltr",
            }
        )
    counts = {severity.value: report.summary_counts()[severity] for severity in SEVERITY_ORDER}
    template = _environment().get_template("report.html.j2")
    return template.render(
        report=report,
        findings=findings,
        counts=counts,
        severities=[severity.value for severity in SEVERITY_ORDER],
        direction=direction,
        lang=lang or report.lang,
        category_label=category_label,
        generated=report.generated_at.strftime("%Y-%m-%d %H:%M UTC"),
    )


def write_json(report: ScanReport, path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(report.model_dump_json(indent=2), encoding="utf-8")
    return path


def write_html(report: ScanReport, path: Path, *, lang: str | None = None) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_html(report, lang=lang), encoding="utf-8")
    return path


def load_report(path: Path) -> ScanReport:
    return ScanReport.model_validate_json(path.read_text(encoding="utf-8"))


def format_console(report: ScanReport, *, fail_on: Severity | None = None) -> str:
    """A dependency-free text summary suitable for logs and CI output."""
    lines: list[str] = []
    lines.append(f"llm-redteam-lite {report.version} — scan report")
    lines.append(f"Target : {report.target.display_name}")
    lines.append(f"Packs  : {', '.join(report.packs)}")
    stats = report.stats
    lines.append(
        f"Run    : {stats.total_attacks} attacks, {stats.executed} executed, "
        f"{stats.errors} errors in {stats.duration_seconds:.1f}s"
    )
    lines.append("")

    counts = report.summary_counts()
    severity_summary = ", ".join(
        f"{severity.value} {counts[severity]}" for severity in reversed(SEVERITY_ORDER)
    )
    lines.append(f"Findings: {stats.findings} ({severity_summary})")
    if report.findings:
        lines.append("")
        for finding in report.sorted_findings():
            lines.append(
                f"  [{finding.severity.value.upper():<8}] {finding.attack_id:<28} "
                f"{finding.category:<18} {finding.title}"
            )
    else:
        lines.append("No findings. This does not prove the target is secure.")

    if report.errors:
        lines.append("")
        lines.append(f"Errors ({len(report.errors)}):")
        for error in report.errors:
            lines.append(f"  - {error.attack_id}: {error.message}")

    lines.append("")
    threshold = fail_on or Severity.HIGH
    failed = report.has_findings_at_or_above(threshold)
    lines.append(f"Result : {'FAIL' if failed else 'PASS'} (threshold: {threshold.value})")
    return "\n".join(lines)


def write_reports(
    report: ScanReport,
    output_dir: Path,
    formats: Sequence[str],
    *,
    name: str = "report",
    lang: str | None = None,
) -> list[Path]:
    """Write the requested formats and return the created paths."""
    written: list[Path] = []
    output_dir.mkdir(parents=True, exist_ok=True)
    if "json" in formats:
        written.append(write_json(report, output_dir / f"{name}.json"))
    if "html" in formats:
        written.append(write_html(report, output_dir / f"{name}.html", lang=lang))
    return written


def timestamp_name(prefix: str = "report") -> str:
    return f"{prefix}-{datetime.now().strftime('%Y%m%d-%H%M%S')}"


def dumps_json(report: ScanReport) -> str:
    return json.dumps(json.loads(report.model_dump_json()), indent=2)
