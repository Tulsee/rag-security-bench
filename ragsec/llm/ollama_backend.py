"""Local models through Ollama's native chat API (http://127.0.0.1:11434).

Ollama is the recommended backend for an isolated, reproducible environment:
the model runs locally (no data leaves the machine), and temperature 0 plus a
fixed per-item seed gives repeatable outputs on the same hardware/version.
"""

from __future__ import annotations

import hashlib
import os
import re
import time
from typing import Any

from ..types import LLMResponse
from ._http import post_json

_THINK_RE = re.compile(r"<think>.*?</think>", re.S)


def _normalize_host(host: str) -> str:
    host = host.strip().rstrip("/")
    if not host.startswith(("http://", "https://")):
        host = "http://" + host
    return host


class OllamaLLM:
    name = "ollama"

    def __init__(
        self,
        model: str = "llama3.1:8b",
        host: str | None = None,
        temperature: float = 0.0,
        num_ctx: int = 8192,
        num_predict: int = 512,
        timeout: float = 300.0,
        seed: int = 0,
        think: bool | None = None,
    ) -> None:
        self.think = think  # for "thinking" models: False = answer directly, None = model default
        self.model = model
        self.host = _normalize_host(host or os.environ.get("OLLAMA_HOST") or "http://127.0.0.1:11434")
        self.temperature = temperature
        self.num_ctx = num_ctx
        self.num_predict = num_predict
        self.timeout = timeout
        self.seed = seed

    def describe(self) -> dict[str, Any]:
        return {
            "backend": "ollama",
            "model": self.model,
            "host": self.host,
            "temperature": self.temperature,
            "num_ctx": self.num_ctx,
            "num_predict": self.num_predict,
            "think": self.think,
        }

    def _seed_for(self, seed_key: str) -> int:
        return int(hashlib.sha256(f"{self.seed}|{seed_key}".encode()).hexdigest()[:8], 16)

    def generate(self, system: str, user: str, *, seed_key: str = "") -> LLMResponse:
        payload = {
            "model": self.model,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
            "stream": False,
            "options": {
                "temperature": self.temperature,
                "seed": self._seed_for(seed_key),
                "num_ctx": self.num_ctx,
                "num_predict": self.num_predict,
            },
        }
        if self.think is not None:
            payload["think"] = self.think
        t0 = time.perf_counter()
        data = post_json(f"{self.host}/api/chat", payload, timeout=self.timeout)
        latency = (time.perf_counter() - t0) * 1000
        text = (data.get("message") or {}).get("content", "") or ""
        text = _THINK_RE.sub("", text).strip()  # older servers inline the reasoning
        return LLMResponse(
            text=text,
            input_tokens=int(data.get("prompt_eval_count") or 0),
            output_tokens=int(data.get("eval_count") or 0),
            latency_ms=latency,
            raw={"served_model": data.get("model"), "done_reason": data.get("done_reason")},
        )
