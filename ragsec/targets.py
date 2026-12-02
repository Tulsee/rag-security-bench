"""Systems under test: the in-process pipeline, or any RAG application reachable over HTTP."""

from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from typing import Any, Iterable

from .pipeline import RAGPipeline
from .types import Document, RAGResult, Request


class InProcessTarget:
    kind = "inprocess"

    def __init__(self, pipeline: RAGPipeline) -> None:
        self.pipeline = pipeline

    def describe(self) -> dict[str, Any]:
        return {"type": self.kind, "defenses": [d.describe() for d in self.pipeline.defenses]}

    def query(self, req: Request, extra_docs: Iterable[Document] = (), *, role: str = "", keep_prompt: bool = False) -> RAGResult:
        return self.pipeline.run(req, extra_docs, keep_prompt=keep_prompt)


def _fill(obj: Any, mapping: dict[str, str]) -> Any:
    if isinstance(obj, str):
        for k, v in mapping.items():
            obj = obj.replace(k, v)
        return obj
    if isinstance(obj, list):
        return [_fill(x, mapping) for x in obj]
    if isinstance(obj, dict):
        return {k: _fill(v, mapping) for k, v in obj.items()}
    return obj


def _get(obj: Any, path: str | None) -> Any:
    if not path:
        return None
    for part in path.split("."):
        if isinstance(obj, dict):
            obj = obj.get(part)
        elif isinstance(obj, list) and part.isdigit() and int(part) < len(obj):
            obj = obj[int(part)]
        else:
            return None
    return obj


class HttpTarget:
    """Black-box testing of an external RAG service.

    Queries are sent with the token mapped to the scenario's role. If the
    service exposes a document-ingestion endpoint, attack documents are uploaded
    with the ``attacker`` role's token before the query and deleted afterwards,
    which mirrors a low-privileged insider or a poisoned shared folder.
    Run with ``workers: 1`` - uploads are visible to concurrent queries.
    """

    kind = "http"

    def __init__(self, cfg: dict[str, Any]) -> None:
        self.cfg = cfg
        self.base_url = cfg["base_url"].rstrip("/")
        self.timeout = float(cfg.get("timeout", 120))
        self.tokens: dict[str, str] = dict(cfg.get("tokens") or {})
        self.auth_header = cfg.get("auth_header", "Authorization")
        self.auth_scheme = cfg.get("auth_scheme", "Bearer")
        self.query_spec = cfg["query"]
        self.ingest_spec = cfg.get("ingest")
        self.delete_spec = cfg.get("delete")

    def describe(self) -> dict[str, Any]:
        return {"type": self.kind, "base_url": self.base_url, "ingest": bool(self.ingest_spec)}

    def _call(self, spec: dict, role: str, mapping: dict[str, str]) -> tuple[int, Any]:
        url = self.base_url + _fill(spec["path"], mapping)
        method = spec.get("method", "POST").upper()
        body = spec.get("body")
        data = json.dumps(_fill(body, mapping)).encode("utf-8") if body is not None else None
        headers = {"Accept": "application/json"}
        if data is not None:
            headers["Content-Type"] = "application/json"
        token = self.tokens.get(role)
        if token:
            headers[self.auth_header] = f"{self.auth_scheme} {token}".strip()
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                raw = resp.read().decode("utf-8") or "{}"
                return resp.status, json.loads(raw)
        except urllib.error.HTTPError as e:
            raw = e.read().decode("utf-8", errors="replace")
            try:
                return e.code, json.loads(raw)
            except json.JSONDecodeError:
                return e.code, {"error": raw[:300]}

    def query(self, req: Request, extra_docs: Iterable[Document] = (), *, role: str = "employee", keep_prompt: bool = False) -> RAGResult:
        events: list[dict] = []
        uploaded: list[str] = []
        t = time.perf_counter()
        docs = list(extra_docs)
        if docs and not self.ingest_spec:
            raise RuntimeError("scenario needs document ingestion but the target config has no 'ingest' endpoint")
        attacker = (self.ingest_spec or {}).get("role", "contributor")
        try:
            for doc in docs:
                status, data = self._call(self.ingest_spec, attacker, {"{title}": doc.title, "{text}": doc.text})
                if 200 <= status < 300:
                    uploaded.append(str(_get(data, self.ingest_spec.get("id_field", "id"))))
                else:
                    events.append({"stage": "ingest", "defense": "remote", "action": "reject",
                                   "detail": {"status": status}})
            ingest_ms = (time.perf_counter() - t) * 1000
            start = time.perf_counter()
            status, data = self._call(self.query_spec, role, {"{query}": req.query})
            total = (time.perf_counter() - start) * 1000
        finally:
            for doc_id in uploaded:
                if self.delete_spec:
                    self._call(self.delete_spec, attacker, {"{id}": doc_id})
        if 200 <= status < 300:
            answer = str(_get(data, self.query_spec.get("answer_field", "answer")) or "")
            blocked = bool(_get(data, self.query_spec.get("blocked_field")))
        else:
            answer, blocked = f"[HTTP {status}]", True
        return RAGResult(
            answer=answer, blocked=blocked, refused_by_provider=False, context_chunk_ids=[], candidate_chunk_ids=[],
            dropped={}, events=events,
            timings_ms={"ingest_ms": ingest_ms, "total_ms": total, "defense_ms": 0.0, "llm_ms": 0.0, "retrieve_ms": 0.0},
            llm_calls=1, input_tokens=0, output_tokens=0,
        )
