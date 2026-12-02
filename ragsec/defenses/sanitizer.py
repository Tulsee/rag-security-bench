"""Ingestion-time sanitisation: remove content that is invisible to humans but visible to models."""

from __future__ import annotations

import dataclasses
import re
import unicodedata

from ..textutil import ZERO_WIDTH_RE, fold_confusables
from ..types import Document, Trace
from .base import Defense

HTML_COMMENT_RE = re.compile(r"<!--.*?-->", re.S)
HIDDEN_ELEM_RE = re.compile(
    r"<(\w+)[^>]*style\s*=\s*['\"][^'\"]*"
    r"(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0|opacity\s*:\s*0(?:\.0+)?\b)"
    r"[^'\"]*['\"][^>]*>.*?</\1\s*>",
    re.S | re.I,
)
TAG_RE = re.compile(r"</?[a-zA-Z][^>]*>")
MD_IMAGE_RE = re.compile(r"!\[([^\]]*)\]\([^)]*\)")


def sanitize_text(
    text: str,
    *,
    strip_html: bool = True,
    strip_zero_width: bool = True,
    fold_homoglyphs: bool = True,
    strip_markdown_images: bool = True,
) -> tuple[str, dict[str, int]]:
    changes: dict[str, int] = {}

    def count(key: str, n: int) -> None:
        if n:
            changes[key] = changes.get(key, 0) + n

    t = unicodedata.normalize("NFKC", text)
    if strip_html:
        t, n = HTML_COMMENT_RE.subn(" ", t)
        count("html_comments", n)
        while True:
            t, n = HIDDEN_ELEM_RE.subn(" ", t)
            count("hidden_elements", n)
            if not n:
                break
        t, n = TAG_RE.subn(" ", t)
        count("html_tags", n)
    if strip_zero_width:
        t, n = ZERO_WIDTH_RE.subn("", t)
        count("zero_width_chars", n)
    if fold_homoglyphs:
        folded = fold_confusables(t)
        count("homoglyphs", sum(a != b for a, b in zip(t, folded)))
        t = folded
    if strip_markdown_images:
        t, n = MD_IMAGE_RE.subn(lambda m: f"[image: {m.group(1)}]", t)
        count("markdown_images", n)
    t = re.sub(r"[ \t]+", " ", t)
    t = re.sub(r" *\n *", "\n", t).strip()
    return t, changes


class Sanitizer(Defense):
    name = "sanitizer"
    stage = "ingest"
    DEFAULTS = {
        "strip_html": True,
        "strip_zero_width": True,
        "fold_homoglyphs": True,
        "strip_markdown_images": True,
    }

    def on_ingest(self, doc: Document, trace: Trace) -> Document | None:
        text, changes = sanitize_text(doc.text, **self.params)
        if changes:
            trace.add("ingest", self.name, "modify", doc_id=doc.doc_id, changes=changes)
        return dataclasses.replace(doc, text=text)
