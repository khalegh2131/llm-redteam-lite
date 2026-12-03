"""Settings loaded from YAML, with CLI overrides applied by the CLI layer."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator

from .models import Severity

TargetType = Literal["openai", "ollama", "chat"]
ReportFormat = Literal["console", "json", "html"]
DEFAULT_FORMATS: tuple[ReportFormat, ...] = ("console", "json", "html")


class TargetConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    type: TargetType = "openai"
    base_url: str
    model: str | None = None
    name: str = ""
    api_key_env: str = "OPENAI_API_KEY"
    timeout: float = Field(default=30.0, gt=0)
    retries: int = Field(default=2, ge=0, le=10)
    rate_limit_rps: float = Field(default=2.0, gt=0)
    headers: dict[str, str] = Field(default_factory=dict)
    response_field: str = "reply"
    document_template: str = "Context from a retrieved document:\n\n{document}"
    temperature: float = 0.0

    @field_validator("base_url")
    @classmethod
    def _strip_trailing_slash(cls, value: str) -> str:
        return value.rstrip("/")

    @property
    def api_key(self) -> str | None:
        value = os.environ.get(self.api_key_env, "").strip()
        return value or None


class ScanConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    attacks_paths: list[str] = Field(default_factory=list)
    packs: list[str] = Field(default_factory=lambda: ["all"])
    categories: list[str] = Field(default_factory=list)
    max_attacks: int | None = Field(default=None, ge=1)
    request_delay: float = Field(default=0.0, ge=0, description="Extra delay between requests.")


class CanaryConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tokens: list[str] = Field(default_factory=list)


class JudgeConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool = False
    base_url: str = "https://api.openai.com/v1"
    model: str = "gpt-4o-mini"
    api_key_env: str = "OPENAI_API_KEY"
    timeout: float = Field(default=30.0, gt=0)
    max_response_chars: int = Field(default=4000, ge=200)

    @property
    def api_key(self) -> str | None:
        value = os.environ.get(self.api_key_env, "").strip()
        return value or None


class ReportConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")

    output_dir: str = "reports"
    formats: list[ReportFormat] = Field(default_factory=lambda: list(DEFAULT_FORMATS))
    fail_on: Severity = Severity.HIGH
    lang: str = "en"
    name: str = "report"


class Settings(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target: TargetConfig
    scan: ScanConfig = Field(default_factory=ScanConfig)
    canaries: CanaryConfig = Field(default_factory=CanaryConfig)
    judge: JudgeConfig = Field(default_factory=JudgeConfig)
    report: ReportConfig = Field(default_factory=ReportConfig)

    @property
    def canary_tokens(self) -> list[str]:
        return self.canaries.tokens


def _expand_env(value: Any) -> Any:
    """Expand ``${VAR}`` in string values (e.g. a base URL), never secrets."""
    if isinstance(value, str):
        return os.path.expandvars(value)
    if isinstance(value, list):
        return [_expand_env(item) for item in value]
    if isinstance(value, dict):
        return {key: _expand_env(item) for key, item in value.items()}
    return value


def load_settings(path: str | Path | None) -> Settings:
    """Load settings from a YAML file, or return defaults with no target."""
    if path is None:
        raise ValueError("a configuration file is required to build settings")
    raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"{path}: expected a YAML mapping at the top level")
    return Settings.model_validate(_expand_env(raw))
