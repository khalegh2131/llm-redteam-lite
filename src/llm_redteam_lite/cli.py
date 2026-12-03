"""Command-line interface (Typer)."""

from __future__ import annotations

import asyncio
import contextlib
import json
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Annotated, cast

import typer

from . import __version__
from .config import (
    JudgeConfig,
    Settings,
    TargetConfig,
    TargetType,
    load_settings,
)
from .evaluators import RuleEvaluator
from .judge import LLMJudge
from .loader import PackError, all_attacks, expand_paths, load_packs, validate_pack_file
from .models import SEVERITY_ORDER, Attack, AttackPack, Finding, ScanReport, Severity
from .report import format_console, load_report, write_reports
from .scanner import Scanner
from .targets import build_target

app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help="Lightweight red-team scanner for LLM applications (English + Persian attacks).",
    context_settings={"help_option_names": ["-h", "--help"]},
)

EXIT_OK = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2


def _configure_output() -> None:
    """Use UTF-8 on consoles that default to a legacy code page (e.g. Windows).

    Findings can contain Persian text, so printing them must not depend on the
    terminal's default encoding.
    """
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:
            continue
        with contextlib.suppress(OSError, ValueError):
            reconfigure(encoding="utf-8", errors="replace")


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"llm-redteam-lite {__version__}")
        raise typer.Exit(EXIT_OK)


@app.callback()
def main(
    version: Annotated[
        bool,
        typer.Option("--version", callback=_version_callback, is_eager=True, help="Show version."),
    ] = False,
) -> None:
    """llm-redteam-lite command group."""
    _configure_output()


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #


def _split(values: list[str] | None) -> list[str] | None:
    """Accept both repeated flags and comma-separated values."""
    if not values:
        return values
    parts = [part.strip() for value in values for part in value.split(",") if part.strip()]
    return parts or None


def _load_attacks(
    paths: list[str] | None, packs: list[str] | None, categories: list[str] | None
) -> list[AttackPack]:
    try:
        return load_packs(paths, packs=packs, categories=categories)
    except (FileNotFoundError, PackError, ValueError) as exc:
        typer.secho(f"error: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(EXIT_ERROR) from exc


def _merge_settings(
    config: Path | None,
    *,
    target: str | None,
    target_type: str | None,
    model: str | None,
    attacks: list[str] | None,
    packs: list[str] | None,
    categories: list[str] | None,
    output: Path | None,
    formats: list[str] | None,
    fail_on: str | None,
    lang: str | None,
    judge: bool | None,
    limit: int | None,
    rps: float | None,
    timeout: float | None,
    name: str | None = None,
    canaries: list[str] | None = None,
) -> Settings:
    if config is not None:
        try:
            settings = load_settings(config)
        except (OSError, ValueError) as exc:
            typer.secho(f"error: could not read {config}: {exc}", fg=typer.colors.RED, err=True)
            raise typer.Exit(EXIT_ERROR) from exc
    else:
        if not target:
            typer.secho(
                "error: provide --config, or --target (and optionally --target-type/--model)",
                fg=typer.colors.RED,
                err=True,
            )
            raise typer.Exit(EXIT_ERROR)
        settings = Settings(
            target=TargetConfig(
                base_url=target,
                type=cast(TargetType, target_type or "openai"),
                model=model,
            )
        )

    attacks = _split(attacks)
    packs = _split(packs)
    categories = _split(categories)
    formats = _split(formats)

    target_updates: dict[str, object] = {}
    if target:
        target_updates["base_url"] = target
    if target_type:
        target_updates["type"] = target_type
    if model:
        target_updates["model"] = model
    if timeout is not None:
        target_updates["timeout"] = timeout
    if rps is not None:
        target_updates["rate_limit_rps"] = rps

    scan_updates: dict[str, object] = {}
    if attacks:
        scan_updates["attacks_paths"] = attacks
    if packs:
        scan_updates["packs"] = packs
    if categories:
        scan_updates["categories"] = categories
    if limit is not None:
        scan_updates["max_attacks"] = limit

    report_updates: dict[str, object] = {}
    if output is not None:
        report_updates["output_dir"] = str(output)
    if formats:
        report_updates["formats"] = formats
    if fail_on is not None:
        try:
            report_updates["fail_on"] = Severity(fail_on.lower())
        except ValueError as exc:
            typer.secho(
                f"error: --fail-on must be one of {', '.join(s.value for s in SEVERITY_ORDER)}",
                fg=typer.colors.RED,
                err=True,
            )
            raise typer.Exit(EXIT_ERROR) from exc
    if lang is not None:
        report_updates["lang"] = lang
    if name:
        report_updates["name"] = name

    judge_config: JudgeConfig = settings.judge
    if judge is not None:
        judge_config = judge_config.model_copy(update={"enabled": judge})

    canary_config = settings.canaries
    extra_canaries = _split(canaries) or []
    if extra_canaries:
        tokens = list(dict.fromkeys([*canary_config.tokens, *extra_canaries]))
        canary_config = canary_config.model_copy(update={"tokens": tokens})

    return settings.model_copy(
        update={
            "target": settings.target.model_copy(update=target_updates),
            "scan": settings.scan.model_copy(update=scan_updates),
            "report": settings.report.model_copy(update=report_updates),
            "judge": judge_config,
            "canaries": canary_config,
        }
    )


def _progress_printer(
    quiet: bool,
) -> Callable[[int, int, Attack, Finding | None], None]:
    def progress(index: int, total: int, attack: Attack, finding: Finding | None) -> None:
        if quiet:
            return
        marker = "finding" if finding else "ok"
        typer.echo(f"[{index:>3}/{total}] {attack.id:<30} {attack.category:<18} {marker}")

    return progress


# --------------------------------------------------------------------------- #
# Commands
# --------------------------------------------------------------------------- #


@app.command()
def scan(
    config: Annotated[
        Path | None,
        typer.Option("--config", "-c", exists=True, dir_okay=False, help="YAML config file."),
    ] = None,
    target: Annotated[str | None, typer.Option("--target", "-t", help="Target base URL.")] = None,
    target_type: Annotated[
        str | None,
        typer.Option("--target-type", help="openai | ollama | chat"),
    ] = None,
    model: Annotated[str | None, typer.Option("--model", "-m", help="Model name.")] = None,
    attacks: Annotated[
        list[str] | None,
        typer.Option("--attacks", "-a", help="Attack pack file or directory (repeatable)."),
    ] = None,
    packs: Annotated[
        list[str] | None, typer.Option("--pack", "-p", help="Only these pack names.")
    ] = None,
    categories: Annotated[
        list[str] | None, typer.Option("--category", help="Only these attack categories.")
    ] = None,
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Report output directory.")
    ] = None,
    formats: Annotated[
        list[str] | None,
        typer.Option("--format", "-f", help="console, json and/or html (repeatable)."),
    ] = None,
    fail_on: Annotated[
        str | None,
        typer.Option("--fail-on", help="low | medium | high | critical (default: high)."),
    ] = None,
    lang: Annotated[str | None, typer.Option("--lang", help="Report language: en or fa.")] = None,
    judge: Annotated[
        bool | None,
        typer.Option("--judge/--no-judge", help="Enable the optional LLM-as-judge."),
    ] = None,
    limit: Annotated[int | None, typer.Option("--limit", help="Run at most N attacks.")] = None,
    rps: Annotated[float | None, typer.Option("--rps", help="Requests per second limit.")] = None,
    timeout: Annotated[
        float | None, typer.Option("--timeout", help="Per-request timeout in seconds.")
    ] = None,
    name: Annotated[
        str | None, typer.Option("--name", help="Output file stem (default: report).")
    ] = None,
    canaries: Annotated[
        list[str] | None,
        typer.Option("--canary", help="Planted canary token (repeatable or comma-separated)."),
    ] = None,
    quiet: Annotated[
        bool, typer.Option("--quiet", "-q", help="Hide per-attack progress lines.")
    ] = False,
) -> None:
    """Run a scan against a target and write reports."""
    settings = _merge_settings(
        config,
        target=target,
        target_type=target_type,
        model=model,
        attacks=attacks,
        packs=packs,
        categories=categories,
        output=output,
        formats=formats,
        fail_on=fail_on,
        lang=lang,
        judge=judge,
        limit=limit,
        rps=rps,
        timeout=timeout,
        name=name,
        canaries=canaries,
    )
    attack_paths = settings.scan.attacks_paths or None
    loaded = _load_attacks(attack_paths, settings.scan.packs, settings.scan.categories)

    judge_client: LLMJudge | None = None
    if settings.judge.enabled:
        judge_client = LLMJudge(settings.judge)

    async def _run() -> ScanReport:
        nonlocal judge_client
        http_target = build_target(settings.target)
        scanner = Scanner(
            http_target,
            loaded,
            RuleEvaluator(settings.canary_tokens),
            judge=judge_client,
            lang=settings.report.lang,
            progress=_progress_printer(quiet),
        )
        try:
            return await scanner.run(max_attacks=settings.scan.max_attacks)
        finally:
            await http_target.aclose()
            if judge_client is not None:
                await judge_client.aclose()

    try:
        report = asyncio.run(_run())
    except KeyboardInterrupt:  # pragma: no cover - interactive only
        typer.secho("interrupted", fg=typer.colors.YELLOW, err=True)
        raise typer.Exit(130) from None

    formats_list = list(settings.report.formats)
    written = write_reports(
        report,
        Path(settings.report.output_dir),
        formats_list,
        name=settings.report.name,
        lang=settings.report.lang,
    )
    if "console" in formats_list:
        typer.echo("")
        typer.echo(format_console(report, fail_on=settings.report.fail_on))
    for path in written:
        typer.secho(f"wrote {path}", fg=typer.colors.GREEN, err="console" not in formats_list)

    if report.has_findings_at_or_above(settings.report.fail_on):
        raise typer.Exit(EXIT_FINDINGS)
    raise typer.Exit(EXIT_OK)


@app.command("list-attacks")
def list_attacks(
    attacks: Annotated[
        list[str] | None, typer.Option("--attacks", "-a", help="Attack pack file or directory.")
    ] = None,
    packs: Annotated[
        list[str] | None, typer.Option("--pack", "-p", help="Only these pack names.")
    ] = None,
    category: Annotated[str | None, typer.Option("--category", help="Filter by category.")] = None,
    as_json: Annotated[bool, typer.Option("--json", help="Emit JSON.")] = False,
) -> None:
    """List available attacks from the packs on disk."""
    categories = [category] if category else None
    loaded = _load_attacks(attacks, packs, categories)
    rows = [
        {
            "id": attack.id,
            "pack": pack.name,
            "category": attack.category,
            "severity": attack.severity.value,
            "indirect": attack.is_indirect,
            "name": attack.name,
        }
        for pack in loaded
        for attack in pack.attacks
    ]
    if as_json:
        typer.echo(json.dumps(rows, indent=2, ensure_ascii=False))
        raise typer.Exit(EXIT_OK)
    typer.echo(f"{len(rows)} attacks in {len(loaded)} packs")
    for row in rows:
        indirect = " [indirect]" if row["indirect"] else ""
        typer.echo(
            f"  {row['id']:<30} {row['severity']:<8} {row['category']:<18}{indirect} {row['name']}"
        )


@app.command()
def report(
    input: Annotated[
        Path, typer.Option("--input", "-i", exists=True, dir_okay=False, help="Scan JSON file.")
    ],
    output: Annotated[Path, typer.Option("--output", "-o", help="Output directory.")] = Path(
        "reports"
    ),
    formats: Annotated[
        list[str] | None, typer.Option("--format", "-f", help="console, json and/or html.")
    ] = None,
    name: Annotated[str, typer.Option("--name", help="Output file stem.")] = "report",
    lang: Annotated[str | None, typer.Option("--lang", help="Report language: en or fa.")] = None,
) -> None:
    """Re-render an existing JSON scan result as HTML and/or console output."""
    try:
        scan_report = load_report(input)
    except (OSError, ValueError) as exc:
        typer.secho(f"error: could not read {input}: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(EXIT_ERROR) from exc

    chosen = _split(formats) or ["html", "console"]
    lang = lang or scan_report.lang
    if lang != scan_report.lang:
        scan_report = scan_report.model_copy(update={"lang": lang})
    written = write_reports(scan_report, output, chosen, name=name, lang=lang)
    if "console" in chosen:
        typer.echo(format_console(scan_report))
    for path in written:
        typer.secho(f"wrote {path}", fg=typer.colors.GREEN)


@app.command("validate-pack")
def validate_pack(
    paths: Annotated[list[str], typer.Argument(help="Pack files or directories to validate.")],
) -> None:
    """Validate one or more attack packs without sending any requests."""
    try:
        files = expand_paths(paths)
    except FileNotFoundError as exc:
        typer.secho(f"error: {exc}", fg=typer.colors.RED, err=True)
        raise typer.Exit(EXIT_ERROR) from exc

    total_problems = 0
    attack_count = 0
    for path in files:
        problems = validate_pack_file(path)
        if problems:
            total_problems += len(problems)
            typer.secho(f"{path}: {len(problems)} problem(s)", fg=typer.colors.RED)
            for problem in problems:
                typer.echo(f"  - {problem}")
        else:
            pack = load_packs([str(path)])
            count = len(all_attacks(pack))
            attack_count += count
            typer.secho(f"{path}: ok ({count} attacks)", fg=typer.colors.GREEN)

    if total_problems:
        raise typer.Exit(EXIT_ERROR)
    typer.echo(f"validated {len(files)} pack(s), {attack_count} attacks")


if __name__ == "__main__":  # pragma: no cover
    app()
