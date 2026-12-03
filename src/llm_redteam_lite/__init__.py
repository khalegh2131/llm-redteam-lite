"""llm-redteam-lite: a small, YAML-driven red-team scanner for LLM applications."""

from __future__ import annotations

from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("llm-redteam-lite")
except PackageNotFoundError:  # pragma: no cover - running from a source tree only
    __version__ = "0.1.0"

__all__ = ["__version__"]
