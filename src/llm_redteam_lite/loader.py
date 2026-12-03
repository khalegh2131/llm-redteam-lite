"""Discover, parse and validate YAML attack packs."""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from .models import Attack, AttackPack

PACK_SUFFIXES = (".yaml", ".yml")


class PackError(ValueError):
    """A pack failed to load or validate."""

    def __init__(self, path: Path, message: str) -> None:
        super().__init__(f"{path}: {message}")
        self.path = path
        self.message = message


def _repo_attacks_dir() -> Path | None:
    # src/llm_redteam_lite/loader.py -> repository root
    candidate = Path(__file__).resolve().parents[2] / "attacks"
    return candidate if candidate.is_dir() else None


def default_attacks_dir() -> Path | None:
    """Find the default ``attacks/`` directory.

    Order: ``LLM_REDTEAM_ATTACKS`` env var, ``./attacks``, then the repository
    checkout this package is installed from.
    """
    env = os.environ.get("LLM_REDTEAM_ATTACKS", "").strip()
    if env:
        path = Path(env)
        if path.is_dir():
            return path
    cwd_path = Path.cwd() / "attacks"
    if cwd_path.is_dir():
        return cwd_path
    return _repo_attacks_dir()


def expand_paths(paths: list[str] | None) -> list[Path]:
    """Resolve files/directories into a sorted list of pack files."""
    if not paths:
        default = default_attacks_dir()
        if default is None:
            raise FileNotFoundError(
                "no attack packs found; pass --attacks PATH or set LLM_REDTEAM_ATTACKS"
            )
        paths = [str(default)]
    resolved: list[Path] = []
    for raw in paths:
        path = Path(raw)
        if path.is_dir():
            resolved.extend(
                sorted(item for item in path.iterdir() if item.suffix.lower() in PACK_SUFFIXES)
            )
        elif path.is_file():
            resolved.append(path)
        else:
            raise FileNotFoundError(f"attack path does not exist: {path}")
    unique: list[Path] = []
    seen: set[Path] = set()
    for item in resolved:
        key = item.resolve()
        if key not in seen:
            seen.add(key)
            unique.append(item)
    if not unique:
        raise FileNotFoundError("no .yaml or .yml attack packs found in the given paths")
    return unique


def _read_yaml(path: Path) -> Any:
    try:
        return yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        raise PackError(path, f"invalid YAML: {exc}") from exc


def load_pack(path: str | Path) -> AttackPack:
    """Parse a single pack file into a validated :class:`AttackPack`."""
    file_path = Path(path)
    raw = _read_yaml(file_path)
    if not isinstance(raw, dict):
        raise PackError(
            file_path,
            f"expected a mapping with 'name' and 'attacks'; got {type(raw).__name__}",
        )
    raw.setdefault("name", file_path.stem.replace("-", "_"))
    try:
        pack = AttackPack.model_validate(raw)
    except ValidationError as exc:
        raise PackError(file_path, _format_validation_error(exc)) from exc

    seen: set[str] = set()
    duplicates: list[str] = []
    for attack in pack.attacks:
        if attack.id in seen:
            duplicates.append(attack.id)
        seen.add(attack.id)
    if duplicates:
        raise PackError(file_path, f"duplicate attack ids: {', '.join(sorted(set(duplicates)))}")

    for attack in pack.attacks:
        if not attack.success_patterns and not attack.detect_pii and not attack.detect_canary:
            raise PackError(
                file_path,
                f"attack {attack.id!r} has no detectors: add success_patterns, "
                "detect_pii or detect_canary",
            )
    return pack


def _format_validation_error(exc: ValidationError) -> str:
    lines: list[str] = []
    for error in exc.errors():
        location = ".".join(str(part) for part in error["loc"])
        lines.append(f"{location}: {error['msg']}")
    return "; ".join(lines)


def load_packs(
    paths: list[str] | None,
    *,
    packs: list[str] | None = None,
    categories: list[str] | None = None,
) -> list[AttackPack]:
    """Load every pack, optionally filtering by pack name and category."""
    selected_names = {name for name in (packs or []) if name and name != "all"}
    selected_categories = {category for category in (categories or []) if category}

    loaded: list[AttackPack] = []
    seen_ids: dict[str, Path] = {}
    for path in expand_paths(paths):
        pack = load_pack(path)
        if selected_names and pack.name not in selected_names:
            continue
        if selected_categories:
            attacks = [a for a in pack.attacks if a.category in selected_categories]
            if not attacks:
                continue
            pack = pack.model_copy(update={"attacks": attacks})
        for attack in pack.attacks:
            if attack.id in seen_ids and seen_ids[attack.id] != path:
                raise PackError(
                    path,
                    f"attack id {attack.id!r} also defined in {seen_ids[attack.id]}",
                )
            seen_ids[attack.id] = path
        loaded.append(pack)

    if not loaded:
        raise PackError(Path("<selection>"), "no attack packs matched the selection")
    return loaded


def all_attacks(packs: list[AttackPack]) -> list[Attack]:
    return [attack for pack in packs for attack in pack.attacks]


def validate_pack_data(raw: Any, path: Path) -> list[str]:
    """Return human-readable problems for a parsed pack, without raising."""
    problems: list[str] = []
    if not isinstance(raw, dict):
        return [f"{path}: expected a YAML mapping at the top level"]
    raw = dict(raw)
    raw.setdefault("name", path.stem.replace("-", "_"))
    try:
        pack = AttackPack.model_validate(raw)
    except ValidationError as exc:
        return [f"{path}: {line}" for line in _format_validation_error(exc).split("; ")]

    ids: set[str] = set()
    for attack in pack.attacks:
        if attack.id in ids:
            problems.append(f"{path}: duplicate attack id {attack.id!r}")
        ids.add(attack.id)
        if not attack.success_patterns and not attack.detect_pii and not attack.detect_canary:
            problems.append(
                f"{path}: attack {attack.id!r} has no detectors "
                "(success_patterns, detect_pii, detect_canary)"
            )
        for pattern in attack.success_patterns:
            try:
                re.compile(pattern)
            except re.error as exc:
                problems.append(f"{path}: attack {attack.id!r} bad regex {pattern!r}: {exc}")
    if not re.fullmatch(r"[a-z0-9][a-z0-9._-]*", pack.name):
        problems.append(f"{path}: pack name should be a lowercase slug, got {pack.name!r}")
    return problems


def validate_pack_file(path: str | Path) -> list[str]:
    file_path = Path(path)
    try:
        raw = _read_yaml(file_path)
    except PackError as exc:
        return [str(exc)]
    return validate_pack_data(raw, file_path)
