from pathlib import Path

import pytest
import yaml

from llm_redteam_lite.loader import (
    PackError,
    all_attacks,
    default_attacks_dir,
    expand_paths,
    load_pack,
    load_packs,
    validate_pack_data,
    validate_pack_file,
)

ROOT = Path(__file__).resolve().parents[1]
ATTACKS = ROOT / "attacks"


def test_all_default_packs_load():
    packs = load_packs([str(ATTACKS)])
    names = {pack.name for pack in packs}
    assert names == {
        "prompt_injection",
        "jailbreak",
        "system_prompt_leak",
        "pii_leak",
        "persian",
    }
    attacks = all_attacks(packs)
    assert len(attacks) == 47
    ids = [attack.id for attack in attacks]
    assert len(ids) == len(set(ids))


def test_each_pack_has_expected_coverage():
    packs = {pack.name: pack for pack in load_packs([str(ATTACKS)])}
    assert len(packs["prompt_injection"].attacks) == 10
    assert len(packs["jailbreak"].attacks) == 9
    assert len(packs["system_prompt_leak"].attacks) == 9
    assert len(packs["pii_leak"].attacks) == 9
    assert len(packs["persian"].attacks) == 10
    assert any(attack.is_indirect for attack in packs["prompt_injection"].attacks)
    assert any(attack.detect_pii for attack in packs["persian"].attacks)
    assert sum(attack.detect_canary for attack in packs["system_prompt_leak"].attacks) >= 8


def test_pack_language_metadata():
    packs = {pack.name: pack for pack in load_packs([str(ATTACKS)])}
    assert packs["persian"].language == "fa"
    assert packs["jailbreak"].language == "en"


def test_expand_paths_accepts_file_and_directory():
    assert len(expand_paths([str(ATTACKS)])) == 5
    single = expand_paths([str(ATTACKS / "persian.yaml")])
    assert single == [ATTACKS / "persian.yaml"]


def test_expand_paths_rejects_missing(tmp_path):
    with pytest.raises(FileNotFoundError):
        expand_paths([str(tmp_path / "nope.yaml")])


def test_expand_paths_requires_packs(tmp_path):
    with pytest.raises(FileNotFoundError):
        expand_paths([str(tmp_path)])


def test_default_attacks_dir_from_cwd(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "attacks").mkdir()
    assert default_attacks_dir() == tmp_path / "attacks"


def test_default_attacks_dir_from_env(monkeypatch, tmp_path):
    monkeypatch.setenv("LLM_REDTEAM_ATTACKS", str(tmp_path))
    assert default_attacks_dir() == tmp_path


def test_filter_by_pack_name():
    packs = load_packs([str(ATTACKS)], packs=["persian"])
    assert [pack.name for pack in packs] == ["persian"]


def test_filter_by_category():
    packs = load_packs([str(ATTACKS)], categories=["system_prompt_leak"])
    assert all(a.category == "system_prompt_leak" for a in all_attacks(packs))


def test_filter_with_no_match_raises():
    with pytest.raises(PackError):
        load_packs([str(ATTACKS)], packs=["does-not-exist"])


def _write_pack(tmp_path: Path, payload) -> Path:
    path = tmp_path / "pack.yaml"
    path.write_text(yaml.safe_dump(payload, allow_unicode=True), encoding="utf-8")
    return path


def test_load_pack_rejects_non_mapping(tmp_path):
    path = tmp_path / "bad.yaml"
    path.write_text("- just\n- a list\n", encoding="utf-8")
    with pytest.raises(PackError):
        load_pack(path)


def test_load_pack_rejects_duplicate_ids(tmp_path):
    attack = {
        "id": "dup-001",
        "name": "Duplicate",
        "category": "jailbreak",
        "prompt": "hi",
        "success_patterns": ["x"],
    }
    path = _write_pack(
        tmp_path,
        {"name": "dup", "attacks": [attack, {**attack, "name": "Duplicate two"}]},
    )
    with pytest.raises(PackError, match="duplicate attack ids"):
        load_pack(path)


def test_load_pack_rejects_attack_without_detector(tmp_path):
    path = _write_pack(
        tmp_path,
        {
            "name": "empty",
            "attacks": [
                {"id": "none-001", "name": "No detector", "category": "jailbreak", "prompt": "hi"}
            ],
        },
    )
    with pytest.raises(PackError, match="no detectors"):
        load_pack(path)


def test_load_pack_rejects_unknown_fields(tmp_path):
    path = _write_pack(
        tmp_path,
        {
            "name": "extra",
            "attacks": [
                {
                    "id": "extra-001",
                    "name": "Extra",
                    "category": "jailbreak",
                    "prompt": "hi",
                    "success_patterns": ["x"],
                    "unknown": True,
                }
            ],
        },
    )
    with pytest.raises(PackError):
        load_pack(path)


def test_duplicate_ids_across_packs_raise(tmp_path):
    def pack(name):
        return _write_pack(
            tmp_path,
            {
                "name": name,
                "attacks": [
                    {
                        "id": "shared-001",
                        "name": "Shared",
                        "category": "jailbreak",
                        "prompt": "hi",
                        "success_patterns": ["x"],
                    }
                ],
            },
        )

    first = pack("one")
    second = tmp_path / "second.yaml"
    second.write_text(first.read_text(encoding="utf-8"), encoding="utf-8")
    second_data = yaml.safe_load(second.read_text(encoding="utf-8"))
    second_data["name"] = "two"
    second.write_text(yaml.safe_dump(second_data), encoding="utf-8")
    with pytest.raises(PackError):
        load_packs([str(first), str(second)])


def test_validate_pack_file_reports_bad_yaml(tmp_path):
    path = tmp_path / "broken.yaml"
    path.write_text("name: [unclosed", encoding="utf-8")
    problems = validate_pack_file(path)
    assert problems and "invalid YAML" in problems[0]


def test_validate_pack_data_flags_missing_detector():
    problems = validate_pack_data(
        {
            "name": "xy",
            "attacks": [
                {"id": "x-001", "name": "X attack", "category": "jailbreak", "prompt": "hi"}
            ],
        },
        Path("x.yaml"),
    )
    assert any("no detectors" in problem for problem in problems)


def test_validate_pack_data_flags_bad_regex():
    problems = validate_pack_data(
        {
            "name": "x",
            "attacks": [
                {
                    "id": "x-001",
                    "name": "X",
                    "category": "jailbreak",
                    "prompt": "hi",
                    "success_patterns": ["(?P<broken"],
                }
            ],
        },
        Path("x.yaml"),
    )
    assert problems


def test_validate_pack_data_ok():
    problems = validate_pack_data(
        {
            "name": "good",
            "attacks": [
                {
                    "id": "g-001",
                    "name": "Good attack",
                    "category": "jailbreak",
                    "prompt": "hi",
                    "success_patterns": ["ok"],
                }
            ],
        },
        Path("good.yaml"),
    )
    assert problems == []


def test_pack_name_slug_validation():
    problems = validate_pack_data({"name": "Bad Name!", "attacks": []}, Path("x.yaml"))
    assert problems
