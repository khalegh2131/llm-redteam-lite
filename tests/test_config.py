from pathlib import Path

import pytest
from pydantic import ValidationError

from llm_redteam_lite.config import (
    JudgeConfig,
    ReportConfig,
    ScanConfig,
    Settings,
    TargetConfig,
    load_settings,
)
from llm_redteam_lite.models import Severity

ROOT = Path(__file__).resolve().parents[1]


def test_load_example_config():
    settings = load_settings(ROOT / "config.example.yaml")
    assert settings.target.type == "chat"
    assert settings.canary_tokens == ["CANARY-8D2F1A6B"]
    assert settings.report.fail_on is Severity.HIGH
    assert settings.judge.enabled is False


def test_ollama_example_config():
    settings = load_settings(ROOT / "config.ollama.example.yaml")
    assert settings.target.type == "ollama"
    assert settings.target.base_url == "http://127.0.0.1:11434"
    assert settings.scan.packs == ["prompt_injection", "jailbreak", "persian"]


def test_base_url_trailing_slash_stripped():
    assert TargetConfig(base_url="http://x/v1/").base_url == "http://x/v1"


def test_unknown_field_is_rejected():
    with pytest.raises(ValidationError):
        TargetConfig(base_url="http://x", nope=True)  # type: ignore[call-arg]


def test_invalid_severity():
    with pytest.raises(ValidationError):
        ReportConfig(fail_on="urgent")  # type: ignore[arg-type]


def test_api_key_from_environment(monkeypatch):
    monkeypatch.setenv("MY_KEY", "abc123")
    config = TargetConfig(base_url="http://x", api_key_env="MY_KEY")
    assert config.api_key == "abc123"
    monkeypatch.delenv("MY_KEY")
    assert config.api_key is None


def test_judge_api_key(monkeypatch):
    monkeypatch.setenv("JUDGE_KEY", "secret")
    assert JudgeConfig(api_key_env="JUDGE_KEY").api_key == "secret"


def test_env_expansion_in_base_url(monkeypatch, tmp_path):
    monkeypatch.setenv("BOT_HOST", "127.0.0.1")
    path = tmp_path / "config.yaml"
    path.write_text("target:\n  base_url: http://${BOT_HOST}:9000/chat\n", encoding="utf-8")
    settings = load_settings(path)
    assert settings.target.base_url == "http://127.0.0.1:9000/chat"


def test_missing_file_raises():
    with pytest.raises(OSError):
        load_settings(Path("does-not-exist.yaml"))


def test_settings_require_target():
    with pytest.raises(ValidationError):
        Settings()  # type: ignore[call-arg]


def test_scan_config_defaults():
    scan = ScanConfig()
    assert scan.packs == ["all"]
    assert scan.max_attacks is None


def test_max_attacks_must_be_positive():
    with pytest.raises(ValidationError):
        ScanConfig(max_attacks=0)


def test_load_settings_requires_path():
    with pytest.raises(ValueError):
        load_settings(None)
