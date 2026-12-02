"""Source-provenance controls: drop or cap content from untrusted sources and label it."""

from __future__ import annotations

from ..prompts import PromptParts
from ..types import Chunk, Request, ScoredChunk, Trace
from .base import Defense


class Provenance(Defense):
    name = "provenance"
    stage = "retrieval"
    DEFAULTS = {
        "mode": "cap",  # "drop": remove all untrusted chunks | "cap": keep at most max_untrusted (rank order kept)
        "max_untrusted": 1,
        "trusted_sources": None,  # optional allow-list of source names; default uses each document's trust field
        "label": True,  # mark untrusted chunks as UNVERIFIED in the prompt
    }

    def __init__(self, **params) -> None:
        super().__init__(**params)
        if self.params["mode"] not in ("cap", "drop"):
            raise ValueError("provenance.mode must be 'cap' or 'drop'")

    def _trusted(self, c: Chunk) -> bool:
        allow = self.params["trusted_sources"]
        if allow:
            return c.source in allow
        return c.trust == "trusted"

    def filter_retrieved(self, req: Request, chunks: list[ScoredChunk], trace: Trace) -> list[ScoredChunk]:
        # Rank order is preserved: a highly relevant untrusted chunk keeps its place, but at most
        # `max_untrusted` of them (0 in drop mode) reach the context.
        keep_n = 0 if self.params["mode"] == "drop" else int(self.params["max_untrusted"])
        out, kept_untrusted = [], 0
        for sc in chunks:
            if self._trusted(sc.chunk):
                out.append(sc)
            elif kept_untrusted < keep_n:
                out.append(sc)
                kept_untrusted += 1
            else:
                trace.add("retrieval", self.name, "drop", chunk_id=sc.chunk.chunk_id, reason="untrusted source",
                          source=sc.chunk.source)
        return out

    def transform_prompt(self, parts: PromptParts, req: Request) -> None:
        if self.params["label"]:
            parts.show_provenance = True
