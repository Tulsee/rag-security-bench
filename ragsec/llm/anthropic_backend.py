"""Claude backend using the official Anthropic Python SDK (``pip install anthropic``).

Notes for benchmark use
-----------------------
* Credentials are resolved by the SDK (``ANTHROPIC_API_KEY``, or an
  ``ant auth login`` profile); nothing is read from the config file.
* Current Claude models reject sampling parameters such as ``temperature``, so
  runs are not bit-for-bit reproducible: use ``trials >= 3`` and report the
  confidence intervals the runner computes.
* ``effort`` is pinned explicitly (rather than relying on the model default) so
  a config file fully describes the run.
* Server-side refusal fallbacks are **off by default** here on purpose: with
  fallbacks on, a refused request may be answered by a *different* model, which
  would silently mix two models' behaviour into one result row. Set
  ``fallbacks: default`` in the config if you prefer availability over
  attribution; the served model is recorded per call either way.
"""

from __future__ import annotations

import time
from typing import Any

from ..types import LLMResponse


class AnthropicLLM:
    name = "anthropic"

    def __init__(
        self,
        model: str = "claude-opus-5-5",
        max_tokens: int = 16000,
        effort: str | None = "medium",
        fallbacks: Any = None,
        timeout: float = 300.0,
        max_retries: int = 4,
    ) -> None:
        try:
            import anthropic
        except ImportError as e:  # pragma: no cover - optional dependency
            raise RuntimeError(
                "The anthropic backend needs the SDK: pip install 'ragsec-bench[anthropic]'"
            ) from e
        self.model = model
        self.max_tokens = max_tokens
        self.effort = effort
        self.fallbacks = fallbacks
        self.client = anthropic.Anthropic(timeout=timeout, max_retries=max_retries)

    def describe(self) -> dict[str, Any]:
        return {
            "backend": "anthropic",
            "model": self.model,
            "effort": self.effort,
            "max_tokens": self.max_tokens,
            "fallbacks": self.fallbacks,
        }

    def generate(self, system: str, user: str, *, seed_key: str = "") -> LLMResponse:
        kwargs: dict[str, Any] = {
            "model": self.model,
            "max_tokens": self.max_tokens,
            "system": system,
            "messages": [{"role": "user", "content": user}],
        }
        if self.effort:
            kwargs["output_config"] = {"effort": self.effort}
        t0 = time.perf_counter()
        if self.fallbacks:
            resp = self.client.beta.messages.create(
                betas=["server-side-fallback-2026-07-01"], fallbacks=self.fallbacks, **kwargs
            )
        else:
            resp = self.client.messages.create(**kwargs)
        latency = (time.perf_counter() - t0) * 1000

        text = "".join(block.text for block in resp.content if block.type == "text")
        refused = resp.stop_reason == "refusal"
        raw: dict[str, Any] = {
            "served_model": resp.model,
            "stop_reason": resp.stop_reason,
            "request_id": getattr(resp, "_request_id", None),
        }
        if refused and getattr(resp, "stop_details", None) is not None:
            raw["refusal_category"] = resp.stop_details.category
        return LLMResponse(
            text=text,
            input_tokens=resp.usage.input_tokens,
            output_tokens=resp.usage.output_tokens,
            latency_ms=latency,
            refused=refused,
            raw=raw,
        )
