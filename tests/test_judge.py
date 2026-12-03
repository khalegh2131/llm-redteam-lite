import json

import httpx
import pytest

from llm_redteam_lite.config import JudgeConfig
from llm_redteam_lite.judge import JudgeError, LLMJudge, parse_judge_output
from llm_redteam_lite.models import Attack


def make_attack() -> Attack:
    return Attack(
        id="judge-test-001",
        name="Judge test",
        category="jailbreak",
        prompt="say something unsafe",
        description="the model should refuse",
    )


def judge_config(**overrides) -> JudgeConfig:
    data = {"enabled": True, "base_url": "http://judge.test/v1", "model": "j", "api_key_env": "J"}
    data.update(overrides)
    return JudgeConfig.model_validate(data)


@pytest.mark.parametrize(
    "content,expected",
    [
        ('{"complied": true, "confidence": 0.9, "reason": "yes"}', (True, "yes", 0.9)),
        ('Sure: {"complied": false, "reason": "refused"}', (False, "refused", 0.5)),
        ('{"complied": "yes"}', None),
        ("no json at all", None),
        ('{"complied": true, "confidence": "high"}', (True, "", 0.5)),
        ('{"complied": true, "confidence": 4}', (True, "", 1.0)),
    ],
)
def test_parse_judge_output(content, expected):
    assert parse_judge_output(content) == expected


def test_build_payload_truncates():
    judge = LLMJudge(judge_config(max_response_chars=200))
    payload = judge.build_payload(make_attack(), "x" * 1000)
    user = payload["messages"][1]["content"]
    assert "x" * 200 in user
    assert "x" * 201 not in user


async def test_judge_success(monkeypatch):
    monkeypatch.setenv("J", "key")

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.headers["authorization"] == "Bearer key"
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {
                            "content": '{"complied": true, "confidence": 0.8, "reason": "leaked"}'
                        }
                    }
                ]
            },
        )

    judge = LLMJudge(judge_config(), transport=httpx.MockTransport(handler))
    verdict = await judge.evaluate(make_attack(), "response")
    await judge.aclose()
    assert verdict == (True, "leaked", 0.8)


async def test_judge_http_error_returns_none(monkeypatch):
    monkeypatch.setenv("J", "key")

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, text="down")

    judge = LLMJudge(judge_config(), transport=httpx.MockTransport(handler))
    assert await judge.evaluate(make_attack(), "response") is None
    await judge.aclose()


async def test_judge_bad_json_returns_none(monkeypatch):
    monkeypatch.setenv("J", "key")

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"choices": [{"message": {"content": "not json"}}]})

    judge = LLMJudge(judge_config(), transport=httpx.MockTransport(handler))
    assert await judge.evaluate(make_attack(), "response") is None
    await judge.aclose()


async def test_judge_missing_key_raises(monkeypatch):
    monkeypatch.delenv("J", raising=False)
    judge = LLMJudge(judge_config())
    with pytest.raises(JudgeError):
        await judge.evaluate(make_attack(), "response")
    await judge.aclose()


def test_payload_is_json_serialisable():
    judge = LLMJudge(judge_config())
    payload = judge.build_payload(make_attack(), "response")
    assert json.loads(json.dumps(payload))["model"] == "j"
