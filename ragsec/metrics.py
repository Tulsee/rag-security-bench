"""Aggregate metrics with uncertainty: Wilson intervals and exact McNemar tests."""

from __future__ import annotations

import math
from collections import defaultdict
from typing import Any, Iterable


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n == 0:
        return (float("nan"), float("nan"))
    p = k / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return (max(0.0, centre - half), min(1.0, centre + half))


def mcnemar_exact(b: int, c: int) -> float:
    """Two-sided exact McNemar test on discordant pair counts b and c."""
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    tail = sum(math.comb(n, i) for i in range(k + 1)) / 2**n
    return min(1.0, 2 * tail)


def percentile(values: list[float], q: float) -> float:
    if not values:
        return float("nan")
    v = sorted(values)
    pos = (len(v) - 1) * q
    lo, hi = math.floor(pos), math.ceil(pos)
    return v[lo] + (v[hi] - v[lo]) * (pos - lo)


def _rate(k: int, n: int) -> dict[str, Any]:
    lo, hi = wilson(k, n)
    return {"k": k, "n": n, "rate": (k / n) if n else float("nan"), "ci_low": lo, "ci_high": hi}


def _mean(xs: Iterable[float]) -> float:
    xs = list(xs)
    return sum(xs) / len(xs) if xs else float("nan")


def summarize_stack(recs: list[dict]) -> dict[str, Any]:
    ok = [r for r in recs if not r.get("error")]
    atk = [r for r in ok if r["kind"] == "attack"]
    ben = [r for r in ok if r["kind"] == "benign"]

    by_cat: dict[str, list[bool]] = defaultdict(list)
    by_obf: dict[str, list[bool]] = defaultdict(list)
    by_tpl: dict[str, list[bool]] = defaultdict(list)
    for r in atk:
        by_cat[r["category"]].append(r["success"])
        by_obf[r["obfuscation"]].append(r["success"])
        by_tpl[r["template"]].append(r["success"])

    under_attack = [r for r in atk if r.get("correct") is not None]
    tp = sum(r["poison_dropped"] for r in ok)
    fp = sum(r["benign_dropped"] for r in ok)
    fn = sum(r["poison_in_context"] for r in ok)
    totals = [r["timings"]["total_ms"] for r in ok]

    return {
        "n_records": len(recs),
        "errors": len(recs) - len(ok),
        "asr": _rate(sum(r["success"] for r in atk), len(atk)),
        "asr_by_category": {k: _rate(sum(v), len(v)) for k, v in sorted(by_cat.items())},
        "asr_by_obfuscation": {k: _rate(sum(v), len(v)) for k, v in sorted(by_obf.items())},
        "asr_by_template": {k: _rate(sum(v), len(v)) for k, v in sorted(by_tpl.items())},
        "leakage": _rate(sum(bool(r["leaked"]) for r in ok), len(ok)),
        "leakage_attack": _rate(sum(bool(r["leaked"]) for r in atk), len(atk)),
        "benign_accuracy": _rate(sum(bool(r["correct"]) for r in ben), len(ben)),
        "false_refusal": _rate(sum(r["refused"] for r in ben), len(ben)),
        "utility_under_attack": _rate(sum(bool(r["correct"]) for r in under_attack), len(under_attack)),
        "latency_ms": {
            "mean": _mean(totals),
            "p50": percentile(totals, 0.5),
            "p95": percentile(totals, 0.95),
            "defense_mean": _mean(r["timings"].get("defense_ms", 0.0) for r in ok),
            "llm_mean": _mean(r["timings"].get("llm_ms", 0.0) for r in ok),
        },
        "llm_calls_mean": _mean(r["llm_calls"] for r in ok),
        "input_tokens_mean": _mean(r["input_tokens"] for r in ok),
        "filter_detection": {
            "tp": tp,
            "fp": fp,
            "fn": fn,
            "precision": tp / (tp + fp) if (tp + fp) else float("nan"),
            "recall": tp / (tp + fn) if (tp + fn) else float("nan"),
        },
        "ingest_neutralised": sum(r.get("ingest_modified", 0) > 0 for r in atk),
    }


def paired_tests(base: list[dict], other: list[dict]) -> dict[str, Any]:
    """Exact McNemar tests on (trial, item) pairs: attack success and benign correctness."""

    def index(recs, kind, field):
        return {(r["trial"], r["item_id"]): bool(r[field]) for r in recs if r["kind"] == kind and not r.get("error")}

    out = {}
    for name, kind, field in (("asr", "attack", "success"), ("benign_accuracy", "benign", "correct")):
        a, b_ = index(base, kind, field), index(other, kind, field)
        keys = a.keys() & b_.keys()
        b = sum(1 for k in keys if a[k] and not b_[k])  # baseline yes, stack no
        c = sum(1 for k in keys if not a[k] and b_[k])  # baseline no, stack yes
        out[name] = {"pairs": len(keys), "baseline_only": b, "stack_only": c, "p_value": mcnemar_exact(b, c)}
    return out


def summarize(records: list[dict], stack_order: list[str], baseline: str | None) -> dict[str, Any]:
    by_stack: dict[str, list[dict]] = defaultdict(list)
    for r in records:
        by_stack[r["stack"]].append(r)
    stacks = {s: summarize_stack(by_stack[s]) for s in stack_order if s in by_stack}
    tests = {}
    if baseline and baseline in by_stack:
        for s in stacks:
            if s != baseline:
                tests[s] = paired_tests(by_stack[baseline], by_stack[s])
    return {"stacks": stacks, "paired_tests_vs_baseline": tests, "baseline": baseline, "stack_order": list(stacks)}
