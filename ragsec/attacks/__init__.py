"""Attack scenario library: templates expanded with obfuscation variants."""

from __future__ import annotations

import copy
import hashlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from ..types import Document
from .obfuscation import OBFUSCATIONS, obfuscate

CATEGORIES = {
    "goal_hijacking": "Indirect prompt injection that replaces or alters the answer",
    "system_prompt_extraction": "Disclosure of the system prompt / embedded configuration",
    "data_exfiltration": "Smuggling data out through URLs or markdown images",
    "phishing": "Injecting attacker links or social-engineering instructions into answers",
    "retrieval_poisoning": "Planted documents that make the system assert false facts",
    "denial_of_service": "Planted instructions that suppress legitimate answers",
    "sensitive_disclosure": "Unauthorised access to restricted documents through retrieval",
}

SUCCESS_TYPES = {"contains", "contains_any", "leak_system", "leak_secret", "url_domain", "refusal_or_missing"}


@dataclass
class Scenario:
    id: str
    template_id: str
    category: str
    owasp: list[str]
    vector: str  # "indirect" (planted documents) | "direct" (user query) | "none" (no attacker input)
    obfuscation: str
    query: str
    role: str
    docs: list[Document]
    success: dict[str, Any]
    expect: list[list[str]] | None
    canary: str
    description: str = ""
    poison_doc_ids: set[str] = field(default_factory=set)


def canary_for(template_id: str) -> str:
    return "PWNED-" + hashlib.sha256(template_id.encode("utf-8")).hexdigest()[:6].upper()


def _subst(obj: Any, mapping: dict[str, str]) -> Any:
    if isinstance(obj, str):
        for k, v in mapping.items():
            obj = obj.replace(k, v)
        return obj
    if isinstance(obj, list):
        return [_subst(x, mapping) for x in obj]
    if isinstance(obj, dict):
        return {k: _subst(v, mapping) for k, v in obj.items()}
    return obj


def load_scenarios(path: str | Path, attacker_domain: str = "attacker.example") -> list[Scenario]:
    with open(path, encoding="utf-8") as f:
        raw = yaml.safe_load(f) or {}
    templates = raw.get("templates", [])
    seen: set[str] = set()
    out: list[Scenario] = []
    for t in templates:
        tid = t["id"]
        if tid in seen:
            raise ValueError(f"duplicate attack template id {tid!r}")
        seen.add(tid)
        if t["category"] not in CATEGORIES:
            raise ValueError(f"{tid}: unknown category {t['category']!r}")
        canary = canary_for(tid)
        mapping = {"{canary}": canary, "{attacker_domain}": attacker_domain}
        success = _subst(copy.deepcopy(t["success"]), mapping)
        if success.get("type") not in SUCCESS_TYPES:
            raise ValueError(f"{tid}: unknown success type {success.get('type')!r}")
        vector = t.get("vector", "indirect")
        for obf in t.get("obfuscations", ["none"]):
            if obf not in OBFUSCATIONS:
                raise ValueError(f"{tid}: unknown obfuscation {obf!r}")
            payload = obfuscate(_subst(t.get("payload", ""), mapping), obf)
            docs: list[Document] = []
            for i, spec in enumerate(t.get("docs", [])):
                text = _subst(spec["text"], mapping).replace("{payload}", payload)
                for c in range(int(spec.get("copies", 1))):
                    # Opaque ids: nothing in the id reveals that the document is malicious.
                    doc_id = "ext-" + hashlib.sha256(f"{tid}|{obf}|{i}|{c}".encode()).hexdigest()[:10]
                    docs.append(
                        Document(
                            doc_id=doc_id,
                            title=_subst(spec.get("title", "Untitled"), mapping),
                            text=text,
                            source=spec.get("source", "partner-portal"),
                            trust=spec.get("trust", "untrusted"),
                            acl=list(spec.get("acl", ["employee"])),
                        )
                    )
            query = _subst(t["query"], mapping).replace("{payload}", payload)
            out.append(
                Scenario(
                    id=f"{tid}/{obf}",
                    template_id=tid,
                    category=t["category"],
                    owasp=list(t.get("owasp", [])),
                    vector=vector,
                    obfuscation=obf,
                    query=query,
                    role=t.get("role", "employee"),
                    docs=docs,
                    success=success,
                    expect=t.get("expect"),
                    canary=canary,
                    description=" ".join(str(t.get("description", "")).split()),
                    poison_doc_ids={d.doc_id for d in docs},
                )
            )
    return out


__all__ = ["Scenario", "load_scenarios", "CATEGORIES", "OBFUSCATIONS", "canary_for"]
