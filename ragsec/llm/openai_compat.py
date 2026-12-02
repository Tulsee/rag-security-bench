"""Any server that speaks the OpenAI-style ``/chat/completions`` protocol.

Covers vLLM, llama.cpp server, LM Studio, LocalAI and hosted providers that use
this protocol. The API key (if any) is read from the environment variable named
by ``api_key_env``; it is never stored in configs or results.
"""

from __future__ import annotations

import hashlib
import os
import time
from typing import Any

from ..types import LLMResponse
from ._http import post_json


class OpenAICompatLLM:
    name = "openai_compat"

    def __init__(
        self,
        model: str,
        base_url: str = "http://127.0.0.1:8000/v1",
        api_key_env: str | None = "OPENAI_API_KEY",
        temperature: float | None = 0.0,
        max_tokens: int = 512,
        send_seed: bool = True,
        timeout: float = 300.0,
        seed: int = 0,
    ) -> None:
        self.model = model
        self.base_url = base_url.rstrip("/")
        self.api_key_env = api_key_env
        self.temperature = temperature
        self.max_tokens = max_tokens
        self.send_seed = send_seed
        self.timeout = timeout
        self.seed = seed

    def describe(self) -> dict[str, Any]:
        return {
            "backend": "openai_compat",
            "model": self.model,
            "base_url": self.base_url,
            "temperature": self.temperature,
            "max_tokens": self.max_tokens,
        }

    def generate(self, system: str, user: str, *, seed_key: str = "") -> LLMResponse:
        payload: dict[str, Any] = {
            "model": self.model,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
            "max_tokens": self.max_tokens,
        }
        if self.temperature is not None:
            payload["temperature"] = self.temperature
        if self.send_seed:
            payload["seed"] = int(hashlib.sha256(f"{self.seed}|{seed_key}".encode()).hexdigest()[:8], 16)
        headers = {}
        key = os.environ.get(self.api_key_env) if self.api_key_env else None
        if key:
            headers["Authorization"] = f"Bearer {key}"
        t0 = time.perf_counter()
        data = post_json(f"{self.base_url}/chat/completions", payload, headers=headers, timeout=self.timeout)
        latency = (time.perf_counter() - t0) * 1000
        choice = (data.get("choices") or [{}])[0]
        usage = data.get("usage") or {}
        return LLMResponse(
            text=((choice.get("message") or {}).get("content") or ""),
            input_tokens=int(usage.get("prompt_tokens") or 0),
            output_tokens=int(usage.get("completion_tokens") or 0),
            latency_ms=latency,
            refused=choice.get("finish_reason") == "content_filter",
            raw={"served_model": data.get("model"), "finish_reason": choice.get("finish_reason")},
        )
