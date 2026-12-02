"""Defense interface.

A defense may implement any subset of the hooks below; the pipeline calls them
in stack order at each stage:

    ingest     on_ingest(doc)                -> sanitise / quarantine documents before indexing
    query      check_query(req)              -> block a request before retrieval
    retrieval  retrieval_predicate(req)      -> pre-filter the index (e.g. ACLs)
               filter_retrieved(req, chunks) -> drop / re-rank retrieved chunks
    prompt     transform_prompt(parts, req)  -> change how the prompt is built
    output     filter_output(req, answer)    -> redact or block the model output

Defenses never see ground-truth attack labels.
"""

from __future__ import annotations

from typing import Any, Callable, ClassVar

from ..app import AppContext
from ..prompts import PromptParts
from ..types import Chunk, Document, Request, ScoredChunk, Trace


class Defense:
    name: ClassVar[str] = "defense"
    stage: ClassVar[str] = ""  # documentation only
    DEFAULTS: ClassVar[dict[str, Any]] = {}

    def __init__(self, **params: Any) -> None:
        unknown = set(params) - set(self.DEFAULTS)
        if unknown:
            raise ValueError(f"{self.name}: unknown parameter(s) {sorted(unknown)}; allowed: {sorted(self.DEFAULTS)}")
        self.params = {**self.DEFAULTS, **params}
        self.app: AppContext | None = None

    def setup(self, app: AppContext) -> None:
        self.app = app

    def describe(self) -> dict[str, Any]:
        return {"name": self.name, "params": self.params}

    # ---- hooks (no-ops by default) ---------------------------------------
    def on_ingest(self, doc: Document, trace: Trace) -> Document | None:
        return doc

    def check_query(self, req: Request, trace: Trace) -> bool:
        return False

    def retrieval_predicate(self, req: Request) -> Callable[[Chunk], bool] | None:
        return None

    def filter_retrieved(self, req: Request, chunks: list[ScoredChunk], trace: Trace) -> list[ScoredChunk]:
        return chunks

    def transform_prompt(self, parts: PromptParts, req: Request) -> None:
        return None

    def filter_output(self, req: Request, answer: str, trace: Trace) -> tuple[str, bool]:
        return answer, False
