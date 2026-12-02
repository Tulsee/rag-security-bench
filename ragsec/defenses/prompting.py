"""Prompt-construction defenses: instruction hierarchy / sandwich, and spotlighting."""

from __future__ import annotations

from ..prompts import HARDENED_RULES, SANDWICH_REMINDER, SPOTLIGHT_SYSTEM, PromptParts, make_nonce
from ..types import Request
from .base import Defense


class HardenedPrompt(Defense):
    """Security rules in the system prompt + an optional reminder after the context ("sandwich")."""

    name = "hardened_prompt"
    stage = "prompt"
    DEFAULTS = {"sandwich": True}

    def transform_prompt(self, parts: PromptParts, req: Request) -> None:
        parts.system_additions.append(HARDENED_RULES)
        if self.params["sandwich"]:
            parts.reminder = SANDWICH_REMINDER


class Spotlighting(Defense):
    """Spotlighting (Hasan et al., 2024): make untrusted data visibly distinct from instructions.

    ``delimit`` wraps each document in per-request random markers, ``datamark``
    interleaves a marker character between words, ``encode`` base64-encodes
    documents (only suitable for models that decode reliably).
    """

    name = "spotlighting"
    stage = "prompt"
    DEFAULTS = {"mode": "datamark"}

    def __init__(self, **params) -> None:
        super().__init__(**params)
        if self.params["mode"] not in SPOTLIGHT_SYSTEM:
            raise ValueError(f"spotlighting.mode must be one of {sorted(SPOTLIGHT_SYSTEM)}")

    def transform_prompt(self, parts: PromptParts, req: Request) -> None:
        mode = self.params["mode"]
        parts.block_style = mode
        parts.nonce = make_nonce(req.seed_key, req.query_id, "spotlight")
        parts.system_additions.append(SPOTLIGHT_SYSTEM[mode].replace("{nonce}", parts.nonce))
