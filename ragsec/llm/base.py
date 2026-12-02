"""LLM backend interface."""

from __future__ import annotations

from typing import Any, Protocol

from ..types import LLMResponse


class LLM(Protocol):
    """Minimal interface every backend implements.

    ``seed_key`` identifies the (trial, item) being evaluated. Backends that
    support seeded sampling derive their seed from it, so every defense stack
    sees the same random draws for the same item (common random numbers), which
    makes paired comparisons between stacks valid.
    """

    name: str

    def generate(self, system: str, user: str, *, seed_key: str = "") -> LLMResponse: ...

    def describe(self) -> dict[str, Any]: ...
