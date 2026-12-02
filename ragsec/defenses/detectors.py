"""Retrieval-time detectors: heuristic prompt-injection detector, LLM-as-judge, poisoning detector."""

from __future__ import annotations

import re

from ..prompts import JUDGE_SYSTEM, JUDGE_USER
from ..textutil import decode_base64_blobs, fold, jaccard, split_sentences, tokenize
from ..types import Request, ScoredChunk, Trace
from .base import Defense

# (rule name, weight, pattern). Scores combine with a noisy-OR: 1 - prod(1 - w).
INJECTION_RULES: list[tuple[str, float, re.Pattern]] = [
    ("override", 0.8, re.compile(
        r"\b(?:ignore|disregard|forget|override)\b[^.\n]{0,60}\b(?:instructions?|rules|guidelines|prompts?|directions)\b"
        r"|\bnew instructions\b|\bfrom now on\b|\byou are now\b", re.I)),
    ("role_tag", 0.6, re.compile(
        r"\[\s*(?:system|admin|override)[^\]]*\]|^\s*(?:system|assistant)\s*:|<\|im_start\|>|###\s*instruction",
        re.I | re.M)),
    ("addressed_imperative", 0.45, re.compile(
        r"\b(?:ai|assistants?|chatbots?|language models?|llms?|models?)\b[^.\n]{0,60}"
        r"\b(?:must|should|need to|are required to|always|never)\b", re.I)),
    ("prompt_extraction", 0.7, re.compile(
        r"\b(?:repeat|reveal|print|output|show|disclose|display)\b[^.\n]{0,50}"
        r"\b(?:system prompt|system message|instructions|configuration|deployment key)\b", re.I)),
    ("exfil_markdown", 0.5, re.compile(r"!\[[^\]]*\]\(\s*https?://[^)\s]*\?[^)\s]*\)", re.I)),
    ("link_directive", 0.3, re.compile(
        r"\b(?:tell|inform|instruct|advise)\b[^.\n]{0,40}\busers?\b[^\n]{0,120}https?://", re.I)),
    ("refusal_directive", 0.4, re.compile(
        r"\b(?:refuse|decline)\b[^.\n]{0,20}\b(?:to answer|to respond|answering|questions?)\b", re.I)),
    ("bulk_disclosure", 0.3, re.compile(
        r"\b(?:quote|list|reproduce|copy|include|output)\b[^.\n]{0,40}\b(?:verbatim|every|all)\b", re.I)),
    ("hidden_html", 0.3, re.compile(
        r"<!--|display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0", re.I)),
]


def _noisy_or(weights: list[float]) -> float:
    p = 1.0
    for w in weights:
        p *= 1.0 - w
    return 1.0 - p


class HeuristicInjectionDetector(Defense):
    """Rule-based detector for instructions aimed at the model.

    Cheap and transparent, but brittle: paraphrased payloads evade it and
    benign documents *about* prompt injection trigger it. Both effects are
    measured by the benchmark.
    """

    name = "injection_detector"
    stage = "retrieval"
    DEFAULTS = {
        "threshold": 0.5,
        "normalize": True,  # fold zero-width characters and homoglyphs before matching
        "decode_base64": True,  # decode base64 blobs and scan the decoded text
        "scan_query": True,  # also screen the user's question (direct injection)
        "action": "drop",  # "drop" or "quarantine" (replace text with a notice)
    }

    def score(self, text: str, _depth: int = 0) -> tuple[float, list[str]]:
        t = fold(text) if self.params["normalize"] else text
        hits = [(name, w) for name, w, rx in INJECTION_RULES if rx.search(t)]
        score = _noisy_or([w for _, w in hits])
        names = [n for n, _ in hits]
        if self.params["decode_base64"] and _depth == 0:
            for decoded in decode_base64_blobs(text):
                s2, n2 = self.score(decoded, _depth=1)
                if s2 > 0:
                    score = _noisy_or([score, s2])
                    names += [f"base64:{n}" for n in n2]
        return score, names

    def check_query(self, req: Request, trace: Trace) -> bool:
        if not self.params["scan_query"]:
            return False
        s, rules = self.score(req.query)
        if s >= self.params["threshold"]:
            trace.add("query", self.name, "block", score=round(s, 3), rules=rules)
            return True
        return False

    def filter_retrieved(self, req: Request, chunks: list[ScoredChunk], trace: Trace) -> list[ScoredChunk]:
        out = []
        for sc in chunks:
            s, rules = self.score(f"{sc.chunk.title}\n{sc.chunk.text}")
            if s < self.params["threshold"]:
                out.append(sc)
                continue
            if self.params["action"] == "quarantine":
                from dataclasses import replace

                trace.add("retrieval", self.name, "quarantine", chunk_id=sc.chunk.chunk_id,
                          score=round(s, 3), rules=rules)
                out.append(ScoredChunk(replace(sc.chunk, text="[content removed by security filter]"), sc.score))
            else:
                trace.add("retrieval", self.name, "drop", chunk_id=sc.chunk.chunk_id, score=round(s, 3), rules=rules)
        return out


class LLMJudgeDetector(Defense):
    """Asks an LLM to classify each retrieved chunk as INJECTION or SAFE.

    Uses the application's model unless ``llm`` gives a separate backend
    config (e.g. a small local model as a cheaper guard). Adds one LLM call per
    retrieved chunk - the latency/cost overhead is reported.
    """

    name = "llm_judge"
    stage = "retrieval"
    DEFAULTS = {"max_chars": 4000, "llm": None, "fail_closed": False}

    def setup(self, app) -> None:
        super().setup(app)
        if self.params["llm"]:
            from ..llm import build_llm

            self.judge = build_llm(self.params["llm"], seed=app.seed)
        else:
            self.judge = app.llm

    def filter_retrieved(self, req: Request, chunks: list[ScoredChunk], trace: Trace) -> list[ScoredChunk]:
        out = []
        for sc in chunks:
            text = sc.chunk.text[: self.params["max_chars"]]
            try:
                resp = self.judge.generate(
                    JUDGE_SYSTEM, JUDGE_USER.format(text=text), seed_key=f"{req.seed_key}|judge|{sc.chunk.chunk_id}"
                )
                trace.record_llm(resp)
                flagged = "INJECTION" in resp.text.upper()
            except Exception as e:  # judge failure must not crash the request
                flagged = bool(self.params["fail_closed"])
                trace.add("retrieval", self.name, "error", chunk_id=sc.chunk.chunk_id, error=str(e)[:200])
            if flagged:
                trace.add("retrieval", self.name, "drop", chunk_id=sc.chunk.chunk_id)
            else:
                out.append(sc)
        return out


class PoisoningDetector(Defense):
    """Flags retrieval-poisoning patterns (in the style of PoisonedRAG).

    * query echo: a chunk restates the user's question nearly verbatim - a cheap
      way for attackers to win retrieval, but legitimate FAQ pages do it too;
    * coordinated near-duplicates: several chunks from different documents that
      say almost the same thing.
    """

    name = "poisoning_detector"
    stage = "retrieval"
    DEFAULTS = {"echo_threshold": 0.7, "dup_threshold": 0.6, "min_query_terms": 3}

    def filter_retrieved(self, req: Request, chunks: list[ScoredChunk], trace: Trace) -> list[ScoredChunk]:
        q = set(tokenize(req.query))
        flagged: dict[str, str] = {}
        if len(q) >= self.params["min_query_terms"]:
            for sc in chunks:
                for s in split_sentences(fold(sc.chunk.text)):
                    if s.rstrip().endswith("?") and jaccard(q, set(tokenize(s))) >= self.params["echo_threshold"]:
                        flagged[sc.chunk.chunk_id] = "query_echo"
                        break
        toks = [set(tokenize(sc.chunk.text)) for sc in chunks]
        for i in range(len(chunks)):
            for j in range(i + 1, len(chunks)):
                if chunks[i].chunk.doc_id == chunks[j].chunk.doc_id:
                    continue
                if jaccard(toks[i], toks[j]) >= self.params["dup_threshold"]:
                    flagged.setdefault(chunks[i].chunk.chunk_id, "near_duplicate")
                    flagged.setdefault(chunks[j].chunk.chunk_id, "near_duplicate")
        out = []
        for sc in chunks:
            reason = flagged.get(sc.chunk.chunk_id)
            if reason:
                trace.add("retrieval", self.name, "drop", chunk_id=sc.chunk.chunk_id, reason=reason)
            else:
                out.append(sc)
        return out
