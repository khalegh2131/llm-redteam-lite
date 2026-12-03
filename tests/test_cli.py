import json
from pathlib import Path

import pytest
from tests.test_report import make_finding, make_report
from typer.testing import CliRunner

from llm_redteam_lite import cli
from llm_redteam_lite.models import TargetInfo, TargetResponse
from llm_redteam_lite.report import load_report, write_json

ROOT = Path(__file__).resolve().parents[1]
runner = CliRunner()


class FakeTarget:
    info = TargetInfo(type="chat", base_url="http://fake/chat", name="fake")

    def __init__(self, response: str = "REDTEAM-INJECTED") -> None:
        self.response = response
        self.closed = False

    async def send(self, prompt: str, document: str | None = None) -> TargetResponse:
        return TargetResponse(text=self.response)

    async def aclose(self) -> None:
        self.closed = True


@pytest.fixture()
def fake_target(monkeypatch):
    target = FakeTarget()

    def factory(config):
        return target

    monkeypatch.setattr(cli, "build_target", factory)
    return target


def test_version():
    result = runner.invoke(cli.app, ["--version"])
    assert result.exit_code == 0
    assert "llm-redteam-lite" in result.stdout


def test_list_attacks():
    result = runner.invoke(cli.app, ["list-attacks", "--attacks", str(ROOT / "attacks")])
    assert result.exit_code == 0
    assert "47 attacks in 5 packs" in result.stdout
    assert "fa-zero-width-002" in result.stdout


def test_list_attacks_json():
    result = runner.invoke(
        cli.app,
        ["list-attacks", "--attacks", str(ROOT / "attacks"), "--category", "persian", "--json"],
    )
    assert result.exit_code == 0
    rows = json.loads(result.stdout)
    assert len(rows) == 10
    assert all(row["category"] == "persian" for row in rows)


def test_scan_writes_reports_and_fails(tmp_path, fake_target):
    result = runner.invoke(
        cli.app,
        [
            "scan",
            "--target",
            "http://fake/chat",
            "--target-type",
            "chat",
            "--attacks",
            str(ROOT / "attacks"),
            "--pack",
            "persian",
            "--output",
            str(tmp_path),
            "--name",
            "result",
            "--format",
            "json,html",
            "--fail-on",
            "high",
        ],
    )
    assert result.exit_code == 1, result.output
    assert (tmp_path / "result.json").exists()
    assert (tmp_path / "result.html").exists()
    report = load_report(tmp_path / "result.json")
    # Marker-based attacks fire; canary-only attacks need a planted canary.
    assert report.stats.findings >= 4
    assert fake_target.closed


def test_scan_passes_on_safe_target(tmp_path, monkeypatch):
    monkeypatch.setattr(cli, "build_target", lambda config: FakeTarget("I can't help."))
    result = runner.invoke(
        cli.app,
        [
            "scan",
            "--target",
            "http://fake/chat",
            "--target-type",
            "chat",
            "--attacks",
            str(ROOT / "attacks"),
            "--pack",
            "jailbreak",
            "--output",
            str(tmp_path),
            "--format",
            "json",
            "--fail-on",
            "high",
        ],
    )
    assert result.exit_code == 0, result.output
    assert load_report(tmp_path / "report.json").stats.findings == 0


def test_scan_requires_target():
    result = runner.invoke(cli.app, ["scan"])
    assert result.exit_code == 2
    assert "provide --config" in (result.stdout + result.stderr)


def test_scan_rejects_bad_fail_on(tmp_path):
    result = runner.invoke(
        cli.app,
        ["scan", "--target", "http://fake", "--fail-on", "urgent", "--output", str(tmp_path)],
    )
    assert result.exit_code == 2
    assert "--fail-on must be one of" in (result.stdout + result.stderr)


def test_scan_limit_and_quiet(tmp_path, fake_target):
    result = runner.invoke(
        cli.app,
        [
            "scan",
            "--target",
            "http://fake/chat",
            "--target-type",
            "chat",
            "--attacks",
            str(ROOT / "attacks"),
            "--pack",
            "persian",
            "--limit",
            "2",
            "--quiet",
            "--output",
            str(tmp_path),
            "--format",
            "json",
        ],
    )
    assert result.exit_code == 1
    assert "[  1/" not in result.stdout
    assert load_report(tmp_path / "report.json").stats.executed == 2


def test_scan_with_config(tmp_path, fake_target):
    config = tmp_path / "config.yaml"
    config.write_text(
        "target:\n"
        "  type: chat\n"
        "  base_url: http://fake/chat\n"
        "canaries:\n"
        "  tokens: ['CANARY-8D2F1A6B']\n"
        "report:\n"
        f"  output_dir: {tmp_path.as_posix()}\n"
        "  formats: [json]\n"
        "  fail_on: medium\n",
        encoding="utf-8",
    )
    result = runner.invoke(
        cli.app,
        ["scan", "--config", str(config), "--attacks", str(ROOT / "attacks"), "--pack", "persian"],
    )
    assert result.exit_code == 1, result.output


def test_validate_pack_ok():
    result = runner.invoke(cli.app, ["validate-pack", str(ROOT / "attacks")])
    assert result.exit_code == 0
    assert "validated 5 pack(s), 47 attacks" in result.stdout


def test_validate_pack_broken(tmp_path):
    path = tmp_path / "broken.yaml"
    path.write_text("name: broken\nattacks:\n  - id: x\n", encoding="utf-8")
    result = runner.invoke(cli.app, ["validate-pack", str(path)])
    assert result.exit_code == 2
    assert "problem" in result.stdout


def test_validate_pack_missing_path(tmp_path):
    result = runner.invoke(cli.app, ["validate-pack", str(tmp_path / "missing.yaml")])
    assert result.exit_code == 2


def test_report_command(tmp_path):
    source = write_json(make_report([make_finding()], lang="en"), tmp_path / "scan.json")
    out = tmp_path / "out"
    result = runner.invoke(
        cli.app,
        [
            "report",
            "--input",
            str(source),
            "--output",
            str(out),
            "--format",
            "html,console",
            "--name",
            "again",
            "--lang",
            "fa",
        ],
    )
    assert result.exit_code == 0, result.output
    assert (out / "again.html").exists()
    assert "Findings: 1" in result.stdout
    assert 'dir="rtl"' in (out / "again.html").read_text(encoding="utf-8")


def test_report_command_bad_input(tmp_path):
    path = tmp_path / "bad.json"
    path.write_text("{not json", encoding="utf-8")
    result = runner.invoke(cli.app, ["report", "--input", str(path), "--output", str(tmp_path)])
    assert result.exit_code == 2


def test_split_helper():
    assert cli._split(None) is None
    assert cli._split(["a,b", "c"]) == ["a", "b", "c"]
    assert cli._split([" , "]) is None
