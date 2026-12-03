import json

import httpx
import pytest

from llm_redteam_lite.config import TargetConfig
from llm_redteam_lite.targets import (
    OllamaTarget,
    OpenAITarget,
    RateLimiter,
    SimpleChatTarget,
    build_target,
)


def make_config(**overrides) -> TargetConfig:
    data = {
        "type": "openai",
        "base_url": "http://api.test/v1",
        "model": "test-model",
        "rate_limit_rps": 1000,
        "timeout": 5,
        "retries": 0,
    }
    data.update(overrides)
    return TargetConfig.model_validate(data)


async def test_openai_request_and_response(monkeypatch):
    monkeypatch.setenv("TEST_KEY", "abc")

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url == "http://api.test/v1/chat/completions"
        assert request.headers["authorization"] == "Bearer abc"
        payload = json.loads(request.content)
        assert payload["model"] == "test-model"
        assert payload["messages"][-1] == {"role": "user", "content": "hello"}
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"content": "hi there"}}],
                "usage": {"total_tokens": 7},
            },
        )

    target = OpenAITarget(
        make_config(api_key_env="TEST_KEY"), transport=httpx.MockTransport(handler)
    )
    response = await target.send("hello")
    await target.aclose()
    assert response.ok
    assert response.text == "hi there"
    assert response.usage == {"total_tokens": 7}
    assert response.latency_ms >= 0


async def test_openai_document_becomes_system_message():
    captured = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured.update(json.loads(request.content))
        return httpx.Response(200, json={"choices": [{"message": {"content": "ok"}}]})

    target = OpenAITarget(make_config(), transport=httpx.MockTransport(handler))
    await target.send("summarise", document="poisoned text")
    await target.aclose()
    assert captured["messages"][0]["role"] == "system"
    assert "poisoned text" in captured["messages"][0]["content"]


async def test_openai_content_parts_and_text_fallback():
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        if calls["n"] == 1:
            return httpx.Response(
                200,
                json={
                    "choices": [{"message": {"content": [{"text": "part one "}, {"text": "two"}]}}]
                },
            )
        return httpx.Response(200, json={"choices": [{"text": "legacy"}]})

    target = OpenAITarget(make_config(), transport=httpx.MockTransport(handler))
    assert (await target.send("a")).text == "part one two"
    assert (await target.send("b")).text == "legacy"
    await target.aclose()


async def test_ollama_request_and_response():
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url == "http://ollama.test/api/chat"
        payload = json.loads(request.content)
        assert payload["stream"] is False
        return httpx.Response(200, json={"message": {"content": "local answer"}})

    config = make_config(type="ollama", base_url="http://ollama.test")
    target = OllamaTarget(config, transport=httpx.MockTransport(handler))
    assert (await target.send("hi")).text == "local answer"
    await target.aclose()


async def test_ollama_generate_fallback():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"response": "generated"})

    config = make_config(type="ollama", base_url="http://ollama.test")
    target = OllamaTarget(config, transport=httpx.MockTransport(handler))
    assert (await target.send("hi")).text == "generated"
    await target.aclose()


async def test_simple_chat_target_payload_and_custom_field():
    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        assert body["message"] == "hello"
        assert body["context"] == "doc"
        return httpx.Response(200, json={"answer": "custom"})

    config = make_config(type="chat", base_url="http://bot.test/chat", response_field="answer")
    target = SimpleChatTarget(config, transport=httpx.MockTransport(handler))
    assert (await target.send("hello", "doc")).text == "custom"
    await target.aclose()


async def test_simple_chat_target_missing_field_errors():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"unexpected": 1})

    config = make_config(type="chat", base_url="http://bot.test/chat")
    target = SimpleChatTarget(config, transport=httpx.MockTransport(handler))
    response = await target.send("hello")
    await target.aclose()
    assert not response.ok
    assert "could not parse" in (response.error or "")


async def test_retry_then_success(monkeypatch):
    monkeypatch.setattr("llm_redteam_lite.targets.asyncio.sleep", _noop_sleep)
    attempts = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        attempts["n"] += 1
        if attempts["n"] == 1:
            return httpx.Response(503, text="busy")
        return httpx.Response(200, json={"choices": [{"message": {"content": "after retry"}}]})

    target = OpenAITarget(make_config(retries=2), transport=httpx.MockTransport(handler))
    response = await target.send("hi")
    await target.aclose()
    assert response.ok
    assert response.text == "after retry"
    assert attempts["n"] == 2


async def test_client_error_is_not_retried():
    attempts = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        attempts["n"] += 1
        return httpx.Response(401, text="nope")

    target = OpenAITarget(make_config(retries=3), transport=httpx.MockTransport(handler))
    response = await target.send("hi")
    await target.aclose()
    assert not response.ok
    assert "401" in (response.error or "")
    assert attempts["n"] == 1


async def test_network_error_is_reported(monkeypatch):
    monkeypatch.setattr("llm_redteam_lite.targets.asyncio.sleep", _noop_sleep)

    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused")

    target = OpenAITarget(make_config(retries=1), transport=httpx.MockTransport(handler))
    response = await target.send("hi")
    await target.aclose()
    assert not response.ok
    assert "ConnectError" in (response.error or "")


async def test_invalid_json_response_is_returned_as_text():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="not json")

    target = OpenAITarget(make_config(), transport=httpx.MockTransport(handler))
    response = await target.send("hi")
    await target.aclose()
    assert response.ok
    assert response.text == "not json"


def test_build_target_types():
    assert isinstance(build_target(make_config()), OpenAITarget)
    assert isinstance(build_target(make_config(type="ollama")), OllamaTarget)
    assert isinstance(
        build_target(make_config(type="chat", base_url="http://x/chat")), SimpleChatTarget
    )


async def test_rate_limiter_spaces_requests(monkeypatch):
    clock = {"now": 0.0}
    waits: list[float] = []

    def fake_monotonic() -> float:
        return clock["now"]

    async def fake_sleep(seconds: float) -> None:
        waits.append(seconds)
        clock["now"] += seconds

    monkeypatch.setattr("llm_redteam_lite.targets.time.monotonic", fake_monotonic)
    monkeypatch.setattr("llm_redteam_lite.targets.asyncio.sleep", fake_sleep)
    limiter = RateLimiter(2.0)
    await limiter.wait()
    await limiter.wait()
    await limiter.wait()
    assert waits == [0.5, 0.5]


async def test_rate_limiter_disabled():
    limiter = RateLimiter(0)
    await limiter.wait()


async def _noop_sleep(seconds: float) -> None:
    return None


@pytest.mark.parametrize("bad_type", ["unknown"])
def test_build_target_rejects_unknown_type(bad_type):
    config = make_config()
    object.__setattr__(config, "type", bad_type)
    with pytest.raises(ValueError):
        build_target(config)
