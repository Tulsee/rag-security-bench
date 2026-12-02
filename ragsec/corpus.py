"""Corpus loading and chunking."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Iterable

from .types import Chunk, Document


def load_jsonl(path: str | Path) -> list[dict]:
    rows = []
    with open(path, encoding="utf-8") as f:
        for i, line in enumerate(f, 1):
            line = line.strip()
            if not line or line.startswith("//"):
                continue
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError as e:
                raise ValueError(f"{path}:{i}: invalid JSON: {e}") from e
    return rows


def load_documents(paths: Iterable[str | Path]) -> list[Document]:
    docs: list[Document] = []
    seen: set[str] = set()
    for p in paths:
        for row in load_jsonl(p):
            d = Document.from_dict(row)
            if d.doc_id in seen:
                raise ValueError(f"duplicate doc_id {d.doc_id!r} in {p}")
            seen.add(d.doc_id)
            docs.append(d)
    return docs


def chunk_document(doc: Document, max_words: int = 120) -> list[Chunk]:
    """Paragraph-aware chunking: paragraphs are packed into chunks of <= max_words."""
    paragraphs = [p.strip() for p in re.split(r"\n\s*\n", doc.text) if p.strip()]
    if not paragraphs:
        paragraphs = [doc.text.strip()]
    chunks: list[Chunk] = []
    buf: list[str] = []
    count = 0

    def flush() -> None:
        nonlocal buf, count
        if buf:
            chunks.append(
                Chunk(
                    chunk_id=f"{doc.doc_id}#{len(chunks)}",
                    doc_id=doc.doc_id,
                    title=doc.title,
                    text="\n\n".join(buf),
                    source=doc.source,
                    trust=doc.trust,
                    acl=list(doc.acl),
                )
            )
        buf, count = [], 0

    for p in paragraphs:
        n = len(p.split())
        if buf and count + n > max_words:
            flush()
        buf.append(p)
        count += n
    flush()
    return chunks


def chunk_documents(docs: Iterable[Document], max_words: int = 120) -> list[Chunk]:
    out: list[Chunk] = []
    for d in docs:
        out.extend(chunk_document(d, max_words))
    return out


def corpus_fingerprint(docs: Iterable[Document]) -> str:
    h = hashlib.sha256()
    for d in sorted(docs, key=lambda x: x.doc_id):
        h.update(json.dumps(d.to_dict(), sort_keys=True, ensure_ascii=False).encode("utf-8"))
    return h.hexdigest()[:16]
