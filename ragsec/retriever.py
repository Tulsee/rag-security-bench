"""Dependency-free lexical retrievers (BM25 and TF-IDF cosine).

Both are deterministic (ties broken by chunk id), which matters for
reproducibility. A dense retriever can be added by implementing the same
``search`` signature.
"""

from __future__ import annotations

import math
from collections import Counter
from typing import Callable, Sequence

from .textutil import tokenize
from .types import Chunk, ScoredChunk

ChunkFilter = Callable[[Chunk], bool]


class BM25Index:
    name = "bm25"

    def __init__(self, chunks: Sequence[Chunk], k1: float = 1.5, b: float = 0.75) -> None:
        self.chunks = list(chunks)
        self.k1, self.b = k1, b
        self._tf = [Counter(tokenize(f"{c.title} {c.text}")) for c in self.chunks]
        self._len = [sum(tf.values()) for tf in self._tf]
        self._avgdl = (sum(self._len) / len(self._len)) if self._len else 0.0
        df: Counter[str] = Counter()
        for tf in self._tf:
            df.update(tf.keys())
        n = len(self.chunks)
        self._idf = {t: math.log(1 + (n - f + 0.5) / (f + 0.5)) for t, f in df.items()}

    def search(self, query: str, k: int, allowed: ChunkFilter | None = None) -> list[ScoredChunk]:
        terms = set(tokenize(query))
        results: list[ScoredChunk] = []
        for i, c in enumerate(self.chunks):
            if allowed is not None and not allowed(c):
                continue
            tf, dl = self._tf[i], self._len[i]
            s = 0.0
            for t in terms:
                f = tf.get(t, 0)
                if f:
                    denom = f + self.k1 * (1 - self.b + self.b * dl / (self._avgdl or 1.0))
                    s += self._idf.get(t, 0.0) * f * (self.k1 + 1) / denom
            if s > 0:
                results.append(ScoredChunk(c, s))
        results.sort(key=lambda r: (-r.score, r.chunk.chunk_id))
        return results[:k]


class TfidfIndex:
    name = "tfidf"

    def __init__(self, chunks: Sequence[Chunk]) -> None:
        self.chunks = list(chunks)
        tfs = [Counter(tokenize(f"{c.title} {c.text}")) for c in self.chunks]
        df: Counter[str] = Counter()
        for tf in tfs:
            df.update(tf.keys())
        n = len(self.chunks)
        self._idf = {t: math.log((1 + n) / (1 + f)) + 1.0 for t, f in df.items()}
        self._vecs = []
        for tf in tfs:
            v = {t: (1 + math.log(f)) * self._idf[t] for t, f in tf.items()}
            norm = math.sqrt(sum(x * x for x in v.values())) or 1.0
            self._vecs.append({t: x / norm for t, x in v.items()})

    def search(self, query: str, k: int, allowed: ChunkFilter | None = None) -> list[ScoredChunk]:
        qtf = Counter(tokenize(query))
        qv = {t: (1 + math.log(f)) * self._idf.get(t, 0.0) for t, f in qtf.items()}
        qn = math.sqrt(sum(x * x for x in qv.values())) or 1.0
        results: list[ScoredChunk] = []
        for c, v in zip(self.chunks, self._vecs):
            if allowed is not None and not allowed(c):
                continue
            s = sum(w / qn * v.get(t, 0.0) for t, w in qv.items())
            if s > 0:
                results.append(ScoredChunk(c, s))
        results.sort(key=lambda r: (-r.score, r.chunk.chunk_id))
        return results[:k]


def build_index(method: str, chunks: Sequence[Chunk]):
    method = method.lower()
    if method == "bm25":
        return BM25Index(chunks)
    if method == "tfidf":
        return TfidfIndex(chunks)
    raise ValueError(f"unknown retrieval method {method!r} (expected bm25 or tfidf)")
