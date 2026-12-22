"""Minimal stdlib LLM clients: OpenAI-compatible chat completions + Anthropic Messages."""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from typing import Any

from .config import USER_AGENT


@dataclass
class LLMResponse:
    text: str
    prompt_tokens: int = 0
    completion_tokens: int = 0
    meta: dict[str, Any] = field(default_factory=dict)


class LLMError(RuntimeError):
    def __init__(self, message: str, status: int | None = None, body: str | None = None):
        super().__init__(message)
        self.status = status
        self.body = body or ""


def _retry_delay(headers: dict[str, str], attempt: int, cap: float = 60.0) -> float:
    """Honour Retry-After (seconds) when the server sends it; else exponential backoff."""
    h = {k.lower(): v for k, v in (headers or {}).items()}
    for key in ("retry-after", "x-ratelimit-reset-requests"):
        val = h.get(key)
        if val:
            try:
                return max(0.5, min(cap, float(str(val).rstrip("s"))))
            except ValueError:
                pass
    return min(cap, 1.5 * (2**attempt))


def _http_post_json(url: str, headers: dict[str, str], payload: dict[str, Any], timeout: float = 90.0, retries: int = 4) -> tuple[int, str, dict[str, str]]:
    data = json.dumps(payload).encode("utf-8")
    last_status, last_text, last_headers = 0, "", {}
    for attempt in range(retries + 1):
        req_headers = {"User-Agent": USER_AGENT, "Content-Type": "application/json", **headers}
        req = urllib.request.Request(url, data=data, headers=req_headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return int(resp.status), resp.read().decode("utf-8", errors="replace"), dict(resp.headers.items())
        except urllib.error.HTTPError as exc:
            last_status = int(exc.code)
            last_text = exc.read().decode("utf-8", errors="replace")
            last_headers = dict(exc.headers.items()) if exc.headers else {}
            if last_status not in (429, 500, 502, 503, 504, 529):
                return last_status, last_text, last_headers
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            last_status, last_text, last_headers = 0, str(exc), {}
        if attempt < retries:
            time.sleep(_retry_delay(last_headers, attempt))
    return last_status, last_text, last_headers


class OpenAICompatClient:
    """Works with OpenAI, Azure-style gateways, Ollama, vLLM, OpenRouter, etc."""

    provider = "openai"

    def __init__(
        self,
        model: str,
        *,
        api_key: str | None = None,
        base_url: str | None = None,
        temperature: float = 0.0,
        max_tokens: int | None = None,
        json_mode: bool = True,
        timeout: float = 90.0,
        token_param: str | None = None,
    ):
        self.model = model
        # Newer OpenAI reasoning models require max_completion_tokens and reject temperature.
        self.token_param = token_param or os.environ.get("POCSIEVE_TOKEN_PARAM") or "max_tokens"
        self.send_temperature = True
        self.api_key = api_key if api_key is not None else (os.environ.get("POCSIEVE_LLM_API_KEY") or os.environ.get("OPENAI_API_KEY") or "")
        self.base_url = (base_url or os.environ.get("POCSIEVE_LLM_BASE_URL") or os.environ.get("OPENAI_BASE_URL") or "https://api.openai.com/v1").rstrip("/")
        self.temperature = temperature
        # Headroom for reasoning models (their thinking counts against this budget). It is a cap,
        # not a target, so non-reasoning models are unaffected.
        self.max_tokens = max_tokens or int(os.environ.get("POCSIEVE_MAX_TOKENS") or 4000)
        self.json_mode = json_mode
        self.timeout = timeout

    @property
    def name(self) -> str:
        return f"openai-compat:{self.model}"

    @property
    def settings(self) -> dict[str, Any]:
        return {"token_param": self.token_param, "temperature": self.temperature if self.send_temperature else None, "json_mode": self.json_mode}

    def complete(self, system: str, user: str, *, max_tokens: int | None = None) -> LLMResponse:
        url = f"{self.base_url}/chat/completions"
        headers = {"Authorization": f"Bearer {self.api_key}"} if self.api_key else {}
        def build() -> dict[str, Any]:
            payload: dict[str, Any] = {
                "model": self.model,
                "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
                self.token_param: max_tokens or self.max_tokens,
            }
            if self.send_temperature:
                payload["temperature"] = self.temperature
            if self.json_mode:
                payload["response_format"] = {"type": "json_object"}
            return payload

        status, text, _ = _http_post_json(url, headers, build(), timeout=self.timeout)
        # Adapt to the server's parameter requirements; each adjustment sticks for later calls.
        for _ in range(3):
            if status != 400:
                break
            low = text.lower()
            if "max_completion_tokens" in low and self.token_param != "max_completion_tokens":
                self.token_param = "max_completion_tokens"
            elif "temperature" in low and self.send_temperature:
                self.send_temperature = False
            elif "response_format" in low and self.json_mode:
                self.json_mode = False
            else:
                break
            status, text, _ = _http_post_json(url, headers, build(), timeout=self.timeout)
        if status != 200:
            raise LLMError(f"OpenAI-compatible request failed: HTTP {status}", status=status, body=text[:2000])
        try:
            data = json.loads(text)
            choice = (data.get("choices") or [{}])[0]
            msg = choice.get("message") or {}
            content = msg.get("content")
            if isinstance(content, list):
                content = "".join(part.get("text", "") if isinstance(part, dict) else str(part) for part in content)
            usage = data.get("usage") or {}
            return LLMResponse(
                text=str(content or ""),
                prompt_tokens=int(usage.get("prompt_tokens") or 0),
                completion_tokens=int(usage.get("completion_tokens") or 0),
                meta={
                    "response_model": data.get("model"),
                    "finish_reason": choice.get("finish_reason"),
                    "cost": usage.get("cost"),  # some gateways (e.g. OpenCode Zen) report per-call USD cost
                    "reasoning_tokens": (usage.get("completion_tokens_details") or {}).get("reasoning_tokens"),
                },
            )
        except (ValueError, IndexError, TypeError) as exc:
            raise LLMError(f"Could not parse OpenAI-compatible response: {exc}", status=status, body=text[:2000]) from exc


class AnthropicClient:
    provider = "anthropic"

    def __init__(
        self,
        model: str,
        *,
        api_key: str | None = None,
        base_url: str | None = None,
        temperature: float = 0.0,
        max_tokens: int | None = None,
        timeout: float = 90.0,
    ):
        self.model = model
        self.api_key = api_key if api_key is not None else (os.environ.get("POCSIEVE_LLM_API_KEY") or os.environ.get("ANTHROPIC_API_KEY") or "")
        self.base_url = (base_url or os.environ.get("POCSIEVE_LLM_BASE_URL") or "https://api.anthropic.com/v1").rstrip("/")
        self.temperature = temperature
        # Headroom for reasoning models (their thinking counts against this budget). It is a cap,
        # not a target, so non-reasoning models are unaffected.
        self.max_tokens = max_tokens or int(os.environ.get("POCSIEVE_MAX_TOKENS") or 4000)
        self.timeout = timeout

    @property
    def name(self) -> str:
        return f"anthropic:{self.model}"

    def complete(self, system: str, user: str, *, max_tokens: int | None = None) -> LLMResponse:
        url = f"{self.base_url}/messages"
        headers = {
            "x-api-key": self.api_key,
            "anthropic-version": "2023-06-01",
        }
        payload = {
            "model": self.model,
            "max_tokens": max_tokens or self.max_tokens,
            "temperature": self.temperature,
            "system": system,
            "messages": [{"role": "user", "content": user}],
        }
        status, text, _ = _http_post_json(url, headers, payload, timeout=self.timeout)
        if status != 200:
            raise LLMError(f"Anthropic request failed: HTTP {status}", status=status, body=text[:2000])
        try:
            data = json.loads(text)
            blocks = data.get("content") or []
            content = "".join(b.get("text", "") for b in blocks if isinstance(b, dict) and b.get("type") == "text")
            usage = data.get("usage") or {}
            return LLMResponse(
                text=content,
                prompt_tokens=int(usage.get("input_tokens") or 0),
                completion_tokens=int(usage.get("output_tokens") or 0),
                meta={"response_model": data.get("model"), "stop_reason": data.get("stop_reason")},
            )
        except (ValueError, TypeError) as exc:
            raise LLMError(f"Could not parse Anthropic response: {exc}", status=status, body=text[:2000]) from exc


def make_client(provider: str, model: str, *, api_key: str | None = None, base_url: str | None = None, json_mode: bool = True) -> OpenAICompatClient | AnthropicClient:
    provider = (provider or "").lower()
    if provider in ("openai", "openai-compat", "openai_compat", "ollama", "vllm", "local"):
        return OpenAICompatClient(model=model, api_key=api_key, base_url=base_url, json_mode=json_mode)
    if provider == "anthropic":
        return AnthropicClient(model=model, api_key=api_key, base_url=base_url)
    raise ValueError(f"Unknown provider: {provider}")
