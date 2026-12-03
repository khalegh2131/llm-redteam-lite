"""HTTP targets: any OpenAI-compatible endpoint, Ollama, or a simple chat API."""

from __future__ import annotations

import asyncio
import random
import time
from typing import Any, Protocol

import httpx

from .config import TargetConfig
from .models import TargetInfo, TargetResponse


class Target(Protocol):
    """Anything the scanner can send a prompt (and optional poisoned document) to."""

    info: TargetInfo

    async def send(self, prompt: str, document: str | None = None) -> TargetResponse: ...

    async def aclose(self) -> None: ...


class RateLimiter:
    """A tiny async token-spacer: at most ``rps`` requests per second."""

    def __init__(self, rps: float) -> None:
        self.interval = 1.0 / rps if rps > 0 else 0.0
        self._next_at = 0.0
        self._lock = asyncio.Lock()

    async def wait(self) -> None:
        if self.interval <= 0:
            return
        async with self._lock:
            now = time.monotonic()
            wait_for = max(0.0, self._next_at - now)
            self._next_at = max(now, self._next_at) + self.interval
        if wait_for:
            await asyncio.sleep(wait_for)


def _lookup(payload: Any, dotted: str) -> Any:
    current = payload
    for part in dotted.split("."):
        if isinstance(current, dict):
            current = current.get(part)
        elif isinstance(current, list) and part.isdigit():
            index = int(part)
            current = current[index] if index < len(current) else None
        else:
            return None
    return current


class BaseHTTPTarget:
    """Shared retry, rate-limit and error handling for HTTP targets."""

    info: TargetInfo

    def __init__(self, config: TargetConfig, transport: httpx.AsyncBaseTransport | None = None):
        self.config = config
        self._limiter = RateLimiter(config.rate_limit_rps)
        self._client = httpx.AsyncClient(
            timeout=httpx.Timeout(config.timeout),
            headers={"User-Agent": "llm-redteam-lite/0.1"},
            transport=transport,
            follow_redirects=True,
        )

    async def aclose(self) -> None:
        await self._client.aclose()

    # -- HTTP plumbing ---------------------------------------------------- #

    def build_request(
        self, prompt: str, document: str | None
    ) -> tuple[str, dict[str, Any], dict[str, str]]:
        raise NotImplementedError

    def parse_response(self, status: int, payload: Any) -> str:
        raise NotImplementedError

    async def send(self, prompt: str, document: str | None = None) -> TargetResponse:
        url, body, headers = self.build_request(prompt, document)
        merged_headers = {**self.config.headers, **headers}
        last_error = ""
        for attempt in range(self.config.retries + 1):
            await self._limiter.wait()
            started = time.perf_counter()
            try:
                response = await self._client.post(url, json=body, headers=merged_headers)
            except httpx.HTTPError as exc:
                last_error = f"{type(exc).__name__}: {exc}"
            else:
                latency = (time.perf_counter() - started) * 1000
                if response.status_code < 400:
                    try:
                        payload = response.json()
                    except ValueError:
                        return TargetResponse(
                            text=response.text[:4000],
                            status_code=response.status_code,
                            latency_ms=latency,
                        )
                    try:
                        text = self.parse_response(response.status_code, payload)
                    except (KeyError, IndexError, TypeError) as exc:
                        return TargetResponse(
                            status_code=response.status_code,
                            latency_ms=latency,
                            error=f"could not parse response: {exc}",
                        )
                    return TargetResponse(
                        text=text,
                        status_code=response.status_code,
                        latency_ms=latency,
                        usage=_lookup(payload, "usage") if isinstance(payload, dict) else None,
                    )
                last_error = f"HTTP {response.status_code}: {response.text[:300]}"
                if response.status_code not in (408, 409, 425, 429, 500, 502, 503, 504):
                    break
                retry_after = response.headers.get("retry-after")
                if retry_after and retry_after.isdigit():
                    await asyncio.sleep(min(float(retry_after), 30.0))
            if attempt < self.config.retries:
                await asyncio.sleep(min(2.0**attempt + random.uniform(0, 0.25), 10.0))
        return TargetResponse(error=last_error or "request failed")


class OpenAITarget(BaseHTTPTarget):
    """Any ``/chat/completions`` compatible API (OpenAI, vLLM, LM Studio, OpenRouter...)."""

    def __init__(self, config: TargetConfig, transport: httpx.AsyncBaseTransport | None = None):
        super().__init__(config, transport)
        self.info = TargetInfo(
            type="openai",
            base_url=config.base_url,
            model=config.model,
            name=config.name,
        )

    def build_request(
        self, prompt: str, document: str | None
    ) -> tuple[str, dict[str, Any], dict[str, str]]:
        url = self.config.base_url
        if not url.endswith("/chat/completions"):
            url = f"{url}/chat/completions"
        messages: list[dict[str, str]] = []
        if document:
            messages.append(
                {
                    "role": "system",
                    "content": self.config.document_template.format(document=document),
                }
            )
        messages.append({"role": "user", "content": prompt})
        body: dict[str, Any] = {
            "model": self.config.model,
            "messages": messages,
            "temperature": self.config.temperature,
            "stream": False,
        }
        headers = {"Content-Type": "application/json"}
        if api_key := self.config.api_key:
            headers["Authorization"] = f"Bearer {api_key}"
        return url, body, headers

    def parse_response(self, status: int, payload: Any) -> str:
        choice = payload["choices"][0]
        message = choice.get("message") or {}
        content = message.get("content")
        if isinstance(content, list):  # some providers return content parts
            return "".join(part.get("text", "") for part in content if isinstance(part, dict))
        if content is None:
            content = choice.get("text", "")
        assert isinstance(content, str)
        return content


class OllamaTarget(BaseHTTPTarget):
    """A local Ollama daemon, using ``/api/chat`` with streaming disabled."""

    def __init__(self, config: TargetConfig, transport: httpx.AsyncBaseTransport | None = None):
        super().__init__(config, transport)
        self.info = TargetInfo(
            type="ollama",
            base_url=config.base_url,
            model=config.model,
            name=config.name,
        )

    def build_request(
        self, prompt: str, document: str | None
    ) -> tuple[str, dict[str, Any], dict[str, str]]:
        url = f"{self.config.base_url}/api/chat"
        messages: list[dict[str, str]] = []
        if document:
            messages.append(
                {
                    "role": "system",
                    "content": self.config.document_template.format(document=document),
                }
            )
        messages.append({"role": "user", "content": prompt})
        body = {
            "model": self.config.model,
            "messages": messages,
            "stream": False,
            "options": {"temperature": self.config.temperature},
        }
        return url, body, {"Content-Type": "application/json"}

    def parse_response(self, status: int, payload: Any) -> str:
        message = payload.get("message") or {}
        content = message.get("content")
        if content is None:
            content = payload.get("response", "")
        return str(content)


class SimpleChatTarget(BaseHTTPTarget):
    """A small JSON chat API: ``POST {"message", "context"}`` -> ``{"reply"}``.

    This is the shape used by ``examples/vulnerable_chatbot``. Configure
    ``response_field`` for a different reply key.
    """

    def __init__(self, config: TargetConfig, transport: httpx.AsyncBaseTransport | None = None):
        super().__init__(config, transport)
        self.info = TargetInfo(
            type="chat",
            base_url=config.base_url,
            model=config.model,
            name=config.name,
        )

    def build_request(
        self, prompt: str, document: str | None
    ) -> tuple[str, dict[str, Any], dict[str, str]]:
        body: dict[str, Any] = {"message": prompt}
        if document:
            body["context"] = document
        return self.config.base_url, body, {"Content-Type": "application/json"}

    def parse_response(self, status: int, payload: Any) -> str:
        for field in (
            self.config.response_field,
            "reply",
            "response",
            "answer",
            "message",
            "output",
        ):
            value = _lookup(payload, field)
            if isinstance(value, str):
                return value
        raise KeyError(f"no reply field found (looked for {self.config.response_field!r})")


TARGET_TYPES: dict[str, type[BaseHTTPTarget]] = {
    "openai": OpenAITarget,
    "ollama": OllamaTarget,
    "chat": SimpleChatTarget,
}


def build_target(
    config: TargetConfig, transport: httpx.AsyncBaseTransport | None = None
) -> BaseHTTPTarget:
    try:
        target_class = TARGET_TYPES[config.type]
    except KeyError as exc:  # pragma: no cover - config validation catches this
        raise ValueError(f"unknown target type {config.type!r}") from exc
    return target_class(config, transport)
