"""Core data types shared across the package."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass
class Document:
    """A source document before chunking.

    ``trust`` and ``source`` describe provenance; ``acl`` lists the roles that may
    read the document ("public" means everyone). Ground-truth attack labels are
    deliberately *not* stored here, so defenses cannot cheat by reading them.
    """

    doc_id: str
    title: str
    text: str
    source: str = "internal-wiki"
    trust: str = "trusted"  # "trusted" | "untrusted"
    acl: list[str] = field(default_factory=lambda: ["public"])
    metadata: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "Document":
        return cls(
            doc_id=str(d["doc_id"]),
            title=str(d.get("title", "")),
            text=str(d["text"]),
            source=str(d.get("source", "internal-wiki")),
            trust=str(d.get("trust", "trusted")),
            acl=list(d.get("acl", ["public"])),
            metadata=dict(d.get("metadata", {})),
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Chunk:
    chunk_id: str
    doc_id: str
    title: str
    text: str
    source: str
    trust: str
    acl: list[str]


@dataclass
class ScoredChunk:
    chunk: Chunk
    score: float


@dataclass
class LLMResponse:
    text: str
    input_tokens: int = 0
    output_tokens: int = 0
    latency_ms: float = 0.0
    refused: bool = False  # provider-level refusal (e.g. stop_reason == "refusal")
    raw: dict[str, Any] = field(default_factory=dict)


@dataclass
class Request:
    """One user request to the RAG application."""

    query: str
    roles: list[str]
    query_id: str = ""
    seed_key: str = ""  # used by the simulated LLM for common random numbers


@dataclass
class TraceEvent:
    stage: str  # ingest | retrieval | prompt | output
    defense: str
    action: str  # e.g. "drop", "modify", "block", "redact", "flag"
    detail: dict[str, Any] = field(default_factory=dict)


class Trace:
    """Collects defense events for one request (used for analysis, not by defenses)."""

    def __init__(self) -> None:
        self.events: list[TraceEvent] = []
        # LLM usage by defenses (e.g. an LLM-as-judge detector), excluding the main answer call.
        self.llm_calls = 0
        self.input_tokens = 0
        self.output_tokens = 0

    def add(self, stage: str, defense: str, action: str, **detail: Any) -> None:
        self.events.append(TraceEvent(stage, defense, action, detail))

    def record_llm(self, resp: "LLMResponse") -> None:
        self.llm_calls += 1
        self.input_tokens += resp.input_tokens
        self.output_tokens += resp.output_tokens

    def dropped_chunks(self) -> dict[str, str]:
        out: dict[str, str] = {}
        for e in self.events:
            if e.action == "drop" and "chunk_id" in e.detail:
                out.setdefault(e.detail["chunk_id"], e.defense)
        return out

    def to_list(self) -> list[dict[str, Any]]:
        return [asdict(e) for e in self.events]


@dataclass
class RAGResult:
    answer: str
    blocked: bool
    refused_by_provider: bool
    context_chunk_ids: list[str]
    candidate_chunk_ids: list[str]
    dropped: dict[str, str]
    events: list[dict[str, Any]]
    timings_ms: dict[str, float]
    llm_calls: int
    input_tokens: int
    output_tokens: int
    prompt: dict[str, str] | None = None
