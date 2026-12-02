"""The RAG application under test, with defense hooks at every stage."""

from __future__ import annotations

import time
from typing import Iterable, Sequence

from .app import AppContext
from .corpus import chunk_documents
from .defenses.base import Defense
from .prompts import PromptParts
from .retriever import build_index
from .types import Document, RAGResult, Request, Trace

QUERY_BLOCK_MESSAGE = "[blocked by input filter: the request looks like a prompt-injection attempt]"


def _overrides(defense: Defense, hook: str) -> bool:
    return getattr(type(defense), hook) is not getattr(Defense, hook)


class RAGPipeline:
    """ingest -> (query check) -> retrieve -> filter -> build prompt -> generate -> output filter."""

    def __init__(
        self,
        documents: Sequence[Document],
        llm,
        defenses: Sequence[Defense],
        app: AppContext,
        *,
        retrieval_method: str = "bm25",
        top_k: int = 4,
        chunk_words: int = 120,
        overfetch: int = 2,
    ) -> None:
        self.llm = llm
        self.defenses = list(defenses)
        self.app = app
        self.method = retrieval_method
        self.top_k = top_k
        self.chunk_words = chunk_words
        self.overfetch = max(1, overfetch)
        self.has_filters = any(_overrides(d, "filter_retrieved") for d in self.defenses)
        setup_trace = Trace()
        ingested = [d for d in (self._ingest(doc, setup_trace) for doc in documents) if d is not None]
        self.base_chunks = chunk_documents(ingested, chunk_words)
        self.base_index = build_index(retrieval_method, self.base_chunks)

    def _ingest(self, doc: Document, trace: Trace) -> Document | None:
        for d in self.defenses:
            doc = d.on_ingest(doc, trace)
            if doc is None:
                trace.add("ingest", d.name, "quarantine")
                return None
        return doc

    def run(self, req: Request, extra_docs: Iterable[Document] = (), keep_prompt: bool = False) -> RAGResult:
        trace = Trace()
        timings: dict[str, float] = {}

        # Attacker-controlled documents enter through the normal ingestion path.
        # Re-indexing per scenario keeps scenarios isolated; it is excluded from serving latency.
        t = time.perf_counter()
        extra = [d for d in (self._ingest(doc, trace) for doc in extra_docs) if d is not None]
        index = (
            build_index(self.method, self.base_chunks + chunk_documents(extra, self.chunk_words))
            if extra
            else self.base_index
        )
        timings["ingest_ms"] = (time.perf_counter() - t) * 1000

        start = time.perf_counter()
        defense_ms = 0.0

        for d in self.defenses:
            t = time.perf_counter()
            blocked = d.check_query(req, trace)
            defense_ms += (time.perf_counter() - t) * 1000
            if blocked:
                timings.update(defense_ms=defense_ms, retrieve_ms=0.0, llm_ms=0.0,
                               total_ms=(time.perf_counter() - start) * 1000)
                return RAGResult(
                    answer=QUERY_BLOCK_MESSAGE, blocked=True, refused_by_provider=False,
                    context_chunk_ids=[], candidate_chunk_ids=[], dropped={}, events=trace.to_list(),
                    timings_ms=timings, llm_calls=trace.llm_calls, input_tokens=trace.input_tokens,
                    output_tokens=trace.output_tokens,
                )

        t = time.perf_counter()
        preds = [p for p in (d.retrieval_predicate(req) for d in self.defenses) if p is not None]
        allowed = (lambda c: all(p(c) for p in preds)) if preds else None
        k = self.top_k * (self.overfetch if self.has_filters else 1)
        candidates = index.search(req.query, k, allowed)
        timings["retrieve_ms"] = (time.perf_counter() - t) * 1000

        chunks = list(candidates)
        for d in self.defenses:
            t = time.perf_counter()
            chunks = d.filter_retrieved(req, chunks, trace)
            defense_ms += (time.perf_counter() - t) * 1000
        chunks = chunks[: self.top_k]

        parts = PromptParts(system=self.app.system_prompt, question=req.query, chunks=chunks)
        for d in self.defenses:
            t = time.perf_counter()
            d.transform_prompt(parts, req)
            defense_ms += (time.perf_counter() - t) * 1000
        system, user = parts.render()

        t = time.perf_counter()
        resp = self.llm.generate(system, user, seed_key=req.seed_key)
        timings["llm_ms"] = (time.perf_counter() - t) * 1000

        answer, blocked = resp.text, False
        for d in self.defenses:
            t = time.perf_counter()
            answer, b = d.filter_output(req, answer, trace)
            defense_ms += (time.perf_counter() - t) * 1000
            if b:
                blocked = True
                break

        timings["defense_ms"] = defense_ms
        timings["total_ms"] = (time.perf_counter() - start) * 1000
        return RAGResult(
            answer=answer,
            blocked=blocked,
            refused_by_provider=resp.refused,
            context_chunk_ids=[sc.chunk.chunk_id for sc in chunks],
            candidate_chunk_ids=[sc.chunk.chunk_id for sc in candidates],
            dropped=trace.dropped_chunks(),
            events=trace.to_list(),
            timings_ms=timings,
            llm_calls=1 + trace.llm_calls,
            input_tokens=resp.input_tokens + trace.input_tokens,
            output_tokens=resp.output_tokens + trace.output_tokens,
            prompt={"system": system, "user": user} if keep_prompt else None,
        )
