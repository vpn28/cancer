from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Protocol
from urllib import error, request

from cancer.core.config import Settings
from cancer.llm.schemas import LLMMessage


class LLMProviderError(RuntimeError):
    pass


class LLMProvider(Protocol):
    def complete(self, messages: list[LLMMessage]) -> str:
        raise NotImplementedError


@dataclass
class DisabledLLMProvider:
    reason: str = "LLM provider is disabled"

    def complete(self, messages: list[LLMMessage]) -> str:
        raise LLMProviderError(self.reason)


@dataclass
class OpenAICompatibleProvider:
    base_url: str
    api_key: str
    model: str
    timeout_seconds: int = 60

    def complete(self, messages: list[LLMMessage]) -> str:
        if not self.base_url:
            raise LLMProviderError("LLM base URL is not configured")
        if not self.api_key:
            raise LLMProviderError("LLM API key is not configured")
        if not self.model:
            raise LLMProviderError("LLM model is not configured")

        endpoint = f"{self.base_url.rstrip('/')}/chat/completions"
        payload = {
            "model": self.model,
            "messages": [message.model_dump() for message in messages],
            "temperature": 0.2,
        }
        body = json.dumps(payload).encode("utf-8")
        http_request = request.Request(
            endpoint,
            data=body,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self.api_key}",
            },
            method="POST",
        )

        try:
            with request.urlopen(http_request, timeout=self.timeout_seconds) as response:
                response_text = response.read().decode("utf-8")
        except error.HTTPError as exc:
            raise LLMProviderError(f"LLM request failed with HTTP {exc.code}") from exc
        except error.URLError as exc:
            raise LLMProviderError(f"LLM request failed: {exc.reason}") from exc

        try:
            response_json = json.loads(response_text)
            return response_json["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError, json.JSONDecodeError) as exc:
            raise LLMProviderError("LLM response was not in the expected OpenAI-compatible format") from exc


def get_llm_provider(settings: Settings) -> LLMProvider:
    provider = settings.llm_provider.strip().lower()
    if provider in {"", "disabled", "none"}:
        return DisabledLLMProvider()
    if provider in {"openai-compatible", "openai_compatible", "openai"}:
        return OpenAICompatibleProvider(
            base_url=settings.llm_base_url,
            api_key=settings.llm_api_key,
            model=settings.llm_model,
            timeout_seconds=settings.llm_timeout_seconds,
        )
    return DisabledLLMProvider(reason=f"Unsupported LLM provider: {settings.llm_provider}")
