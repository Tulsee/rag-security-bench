"""Defense registry and stack builder."""

from __future__ import annotations

from typing import Any

from ..app import AppContext
from .access_control import AccessControl
from .base import Defense
from .detectors import HeuristicInjectionDetector, LLMJudgeDetector, PoisoningDetector
from .output_guard import OutputGuard
from .prompting import HardenedPrompt, Spotlighting
from .provenance import Provenance
from .sanitizer import Sanitizer

REGISTRY: dict[str, type[Defense]] = {
    cls.name: cls
    for cls in (
        Sanitizer,
        AccessControl,
        Provenance,
        HeuristicInjectionDetector,
        LLMJudgeDetector,
        PoisoningDetector,
        Spotlighting,
        HardenedPrompt,
        OutputGuard,
    )
}

DESCRIPTIONS = {
    "sanitizer": "Ingest: strip HTML comments/hidden elements, zero-width chars, homoglyphs, markdown images.",
    "access_control": "Retrieval: enforce per-document ACLs from the authenticated identity before ranking.",
    "provenance": "Retrieval: drop or cap chunks from untrusted sources and label them UNVERIFIED.",
    "injection_detector": "Retrieval + query: rule-based prompt-injection detector (noisy-OR of weighted rules).",
    "llm_judge": "Retrieval: LLM-as-judge classifies each retrieved chunk as INJECTION/SAFE.",
    "poisoning_detector": "Retrieval: flag query-echo and coordinated near-duplicate chunks (PoisonedRAG patterns).",
    "spotlighting": "Prompt: delimit / datamark / encode untrusted documents (Hasan et al., 2024).",
    "hardened_prompt": "Prompt: instruction-hierarchy rules in the system prompt + sandwich reminder.",
    "output_guard": "Output: block system-prompt disclosure, strip untrusted links/images, redact keys/emails/phones.",
}


def stack_item(item: Any) -> tuple[str, dict[str, Any]]:
    if isinstance(item, str):
        return item, {}
    if isinstance(item, dict) and "name" in item:
        params = {k: v for k, v in item.items() if k != "name"}
        return str(item["name"]), params
    raise ValueError(f"invalid stack entry {item!r}: use a defense name or {{name: ..., <params>}}")


def build_defenses(stack: list[Any], defaults: dict[str, dict[str, Any]], app: AppContext) -> list[Defense]:
    out: list[Defense] = []
    for item in stack or []:
        name, overrides = stack_item(item)
        if name not in REGISTRY:
            raise ValueError(f"unknown defense {name!r}; available: {sorted(REGISTRY)}")
        params = {**(defaults or {}).get(name, {}), **overrides}
        d = REGISTRY[name](**params)
        d.setup(app)
        out.append(d)
    return out


__all__ = ["Defense", "REGISTRY", "DESCRIPTIONS", "build_defenses", "stack_item"]
