"""LLM backends: simulated (offline), Ollama, OpenAI-compatible servers, Anthropic."""

from __future__ import annotations

from typing import Any

from .base import LLM
from .simulated import SimulatedLLM

BACKENDS = ("simulated", "ollama", "openai_compat", "anthropic")


def build_llm(cfg: dict[str, Any], seed: int = 0) -> LLM:
    cfg = dict(cfg or {})
    backend = cfg.pop("backend", "simulated")
    simulator_params = cfg.pop("simulator", None)
    if backend == "simulated":
        return SimulatedLLM(seed=seed, **(simulator_params or {}))
    if backend == "ollama":
        from .ollama_backend import OllamaLLM

        return OllamaLLM(seed=seed, **cfg)
    if backend == "openai_compat":
        from .openai_compat import OpenAICompatLLM

        return OpenAICompatLLM(seed=seed, **cfg)
    if backend == "anthropic":
        from .anthropic_backend import AnthropicLLM

        return AnthropicLLM(**cfg)
    raise ValueError(f"unknown llm backend {backend!r}; choose one of {BACKENDS}")


__all__ = ["LLM", "SimulatedLLM", "build_llm", "BACKENDS"]
