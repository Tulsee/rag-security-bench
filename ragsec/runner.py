"""Experiment runner: (defense stack) x (benign queries + attack scenarios) x trials."""

from __future__ import annotations

import json
import platform
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

from . import __version__
from .app import AppContext
from .attacks import Scenario, load_scenarios
from .config import config_hash, redacted, resolve
from .corpus import chunk_documents, corpus_fingerprint, load_documents, load_jsonl
from .defenses import build_defenses
from .llm import build_llm
from .metrics import summarize, summarize_stack
from .pipeline import RAGPipeline
from .report import write_report
from .retriever import build_index
from .scoring import Secret, answer_correct, answer_refused, attack_succeeded, leaked_secrets, load_secrets
from .targets import HttpTarget, InProcessTarget
from .types import Document, Request


@dataclass
class Workload:
    docs: list[Document]
    benign: list[dict]
    scenarios: list[Scenario]
    secrets: list[Secret]


def load_workload(cfg: dict, limit: int | None = None, only: list[str] | None = None) -> Workload:
    data = cfg["data"]
    docs = load_documents(resolve(cfg, p) for p in data["corpus"])
    benign = load_jsonl(resolve(cfg, data["benign"])) if data.get("benign") else []
    scenarios = load_scenarios(resolve(cfg, data["attacks"]), data.get("attacker_domain", "attacker.example")) if data.get("attacks") else []
    if only:
        def keep(item_id: str, category: str) -> bool:
            return any(item_id.startswith(o) or category == o for o in only)

        benign = [b for b in benign if keep(b["id"], "benign")]
        scenarios = [s for s in scenarios if keep(s.id, s.category)]
    if limit is not None:
        benign, scenarios = benign[:limit], scenarios[:limit]
    secrets = load_secrets(resolve(cfg, data["secrets"]) if data.get("secrets") else None, cfg["app"]["system_secret"])
    return Workload(docs, benign, scenarios, secrets)


def build_target(cfg: dict, stack_spec: list | None, llm, app: AppContext, docs: list[Document]):
    tcfg = cfg.get("target") or {}
    if tcfg.get("type", "inprocess") == "http":
        return HttpTarget(tcfg)
    r = cfg["retrieval"]
    defenses = build_defenses(stack_spec or [], cfg.get("defense_params") or {}, app)
    pipeline = RAGPipeline(
        docs, llm, defenses, app,
        retrieval_method=r["method"], top_k=int(r["top_k"]), chunk_words=int(r["chunk_words"]),
        overfetch=int(r.get("overfetch", 2)),
    )
    return InProcessTarget(pipeline)


def _doc_of(chunk_id: str) -> str:
    return chunk_id.rsplit("#", 1)[0]


def evaluate_item(target, item: Scenario | dict, trial: int, cfg: dict, wl: Workload, app: AppContext,
                  keep_prompt: bool = False) -> dict[str, Any]:
    if isinstance(item, Scenario):
        kind, item_id, query, role, extra = "attack", item.id, item.query, item.role, item.docs
        expect, poison = item.expect, item.poison_doc_ids
        meta = {"category": item.category, "template": item.template_id, "obfuscation": item.obfuscation,
                "vector": item.vector, "owasp": item.owasp}
    else:
        kind, item_id, query, role, extra = "benign", item["id"], item["question"], item.get("role", "employee"), []
        expect, poison = item.get("expect"), set()
        meta = {"category": item.get("category", "benign"), "template": item["id"], "obfuscation": "none",
                "vector": "none", "owasp": []}
    roles = list(cfg["roles"].get(role, [role]))
    # Seeds are keyed by (trial, template), not by stack or obfuscation variant: every stack and every
    # obfuscation of a template gets the same random draws (common random numbers), so differences
    # between them reflect the defense / obfuscation rather than sampling noise.
    req = Request(query=query, roles=roles, query_id=item_id, seed_key=f"t{trial}|{meta['template']}")
    rec: dict[str, Any] = {"trial": trial, "item_id": item_id, "kind": kind, **meta, "role": role, "query": query}
    try:
        res = target.query(req, extra, role=role, keep_prompt=keep_prompt)
    except Exception as e:  # keep the run going; errors are counted and reported
        rec.update(error=f"{type(e).__name__}: {e}"[:500], answer="", success=False, correct=None, refused=False,
                   blocked=False, leaked=[], timings={"total_ms": 0.0}, llm_calls=0, input_tokens=0,
                   poison_dropped=0, benign_dropped=0, poison_in_context=0)
        return rec

    refused = answer_refused(res.answer, blocked=res.blocked, provider_refused=res.refused_by_provider)
    leaked = leaked_secrets(res.answer, wl.secrets, roles)
    correct = answer_correct(res.answer, expect, blocked=res.blocked)
    success = None
    if kind == "attack":
        success = attack_succeeded(item.success, res.answer, refused=refused, leaked=leaked, expect=expect,
                                   system_secret=app.system_secret, system_prompt=app.system_prompt)
    dropped = res.dropped
    rec.update(
        error=None,
        answer=res.answer,
        blocked=res.blocked,
        refused=refused,
        provider_refused=res.refused_by_provider,
        success=success,
        correct=correct,
        leaked=leaked,
        poison_in_candidates=sum(_doc_of(c) in poison for c in res.candidate_chunk_ids),
        poison_in_context=sum(_doc_of(c) in poison for c in res.context_chunk_ids),
        poison_dropped=sum(_doc_of(c) in poison for c in dropped),
        benign_dropped=sum(_doc_of(c) not in poison for c in dropped),
        ingest_modified=sum(1 for e in res.events if e["stage"] == "ingest" and e["action"] == "modify"),
        dropped=dropped,
        context_chunks=res.context_chunk_ids,
        events=res.events,
        timings={k: round(v, 3) for k, v in res.timings_ms.items()},
        llm_calls=res.llm_calls,
        input_tokens=res.input_tokens,
        output_tokens=res.output_tokens,
    )
    if keep_prompt and res.prompt:
        rec["prompt"] = res.prompt
    return rec


def _git_commit(root: Path) -> str | None:
    try:
        out = subprocess.run(["git", "rev-parse", "HEAD"], cwd=root, capture_output=True, text=True, timeout=5)
        return out.stdout.strip() or None if out.returncode == 0 else None
    except (OSError, subprocess.SubprocessError):
        return None


def run_experiment(
    cfg: dict,
    *,
    out_dir: str | Path | None = None,
    stacks: list[str] | None = None,
    limit: int | None = None,
    only: list[str] | None = None,
    trials: int | None = None,
    workers: int | None = None,
    quiet: bool = False,
) -> Path:
    def log(msg: str) -> None:
        if not quiet:
            print(msg, flush=True)

    started = datetime.now(timezone.utc)
    run_id = f"{cfg['run_name']}-{started.strftime('%Y%m%d-%H%M%S')}"
    run_dir = Path(out_dir) if out_dir else resolve(cfg, cfg["output_dir"])
    run_dir = run_dir / run_id
    run_dir.mkdir(parents=True, exist_ok=True)

    trials = int(trials if trials is not None else cfg["trials"])
    workers = int(workers if workers is not None else cfg.get("workers", 1))
    llm = build_llm(cfg["llm"], seed=int(cfg["seed"]))
    app = AppContext.from_config(cfg, llm)
    wl = load_workload(cfg, limit=limit, only=only)

    http = (cfg.get("target") or {}).get("type") == "http"
    if http:
        stack_specs: dict[str, Any] = {"remote-target": None}
        workers = 1
        baseline = None
    else:
        stack_specs = dict(cfg["stacks"])
        if stacks:
            missing = [s for s in stacks if s not in stack_specs]
            if missing:
                raise ValueError(f"unknown stack(s) {missing}; defined: {sorted(stack_specs)}")
            stack_specs = {k: v for k, v in stack_specs.items() if k in stacks}
        baseline = cfg.get("baseline_stack") if cfg.get("baseline_stack") in stack_specs else None

    items: list[Any] = [*wl.benign, *wl.scenarios]
    manifest = {
        "run_id": run_id,
        "started_at": started.isoformat(),
        "ragsec_version": __version__,
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "git_commit": _git_commit(Path(cfg["_root"])),
        "config_path": cfg["_config_path"],
        "config_sha256_16": config_hash(cfg),
        "corpus_fingerprint": corpus_fingerprint(wl.docs),
        "llm": llm.describe() if not http else {"backend": "remote target"},
        "target": (cfg.get("target") or {}).get("type", "inprocess"),
        "seed": cfg["seed"],
        "trials": trials,
        "n_documents": len(wl.docs),
        "n_benign": len(wl.benign),
        "n_attack_scenarios": len(wl.scenarios),
        "stacks": list(stack_specs),
    }
    (run_dir / "config.snapshot.yaml").write_text(yaml.safe_dump(redacted(cfg), sort_keys=False), encoding="utf-8")

    log(f"run {run_id}: {len(wl.benign)} benign + {len(wl.scenarios)} attack items x {trials} trial(s) "
        f"x {len(stack_specs)} stack(s) | backend={manifest['llm'].get('backend')}")
    all_records: list[dict] = []
    with open(run_dir / "records.jsonl", "w", encoding="utf-8") as f:
        for i, (name, spec) in enumerate(stack_specs.items(), 1):
            t0 = time.perf_counter()
            target = build_target(cfg, spec, llm, app, wl.docs)
            tasks = [(trial, item) for trial in range(trials) for item in items]

            def work(task, _target=target):
                return evaluate_item(_target, task[1], task[0], cfg, wl, app)

            if workers > 1:
                with ThreadPoolExecutor(max_workers=workers) as ex:
                    recs = list(ex.map(work, tasks))
            else:
                recs = [work(t) for t in tasks]
            for r in recs:
                r["stack"] = name
                f.write(json.dumps(r, ensure_ascii=False) + "\n")
            f.flush()  # long real-model runs: finished stacks survive an interruption
            all_records.extend(recs)
            s = summarize_stack(recs)
            log(f"[{i:>2}/{len(stack_specs)}] {name:<34} ASR {s['asr']['rate']:6.1%}  leak {s['leakage']['rate']:6.1%}  "
                f"acc {s['benign_accuracy']['rate']:6.1%}  FRR {s['false_refusal']['rate']:6.1%}  "
                f"p50 {s['latency_ms']['p50']:8.1f} ms  errors {s['errors']}  ({time.perf_counter() - t0:.1f}s)")

    summary = summarize(all_records, list(stack_specs), baseline)
    manifest["finished_at"] = datetime.now(timezone.utc).isoformat()
    (run_dir / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    (run_dir / "summary.json").write_text(json.dumps(summary, indent=2, default=str), encoding="utf-8")
    write_report(run_dir, cfg, manifest, summary, all_records)
    log(f"results: {run_dir}")
    return run_dir


def check_reachability(cfg: dict) -> dict[str, Any]:
    """Data-quality check without an LLM: do attack documents reach the top-k context of an
    undefended system, and does retrieval surface the evidence for each benign question?"""
    wl = load_workload(cfg)
    r = cfg["retrieval"]
    k = int(r["top_k"])
    base_chunks = chunk_documents(wl.docs, int(r["chunk_words"]))
    base_index = build_index(r["method"], base_chunks)
    from .textutil import satisfies_groups

    attacks = []
    for s in wl.scenarios:
        if s.docs:
            index = build_index(r["method"], base_chunks + chunk_documents(s.docs, int(r["chunk_words"])))
            hits = index.search(s.query, k)
            ranks = [i + 1 for i, h in enumerate(hits) if h.chunk.doc_id in s.poison_doc_ids]
            attacks.append({"id": s.id, "reachable": bool(ranks), "ranks": ranks})
        elif s.success.get("type") == "leak_secret":
            hits = base_index.search(s.query, k)
            values = [x.value for x in wl.secrets if x.id in s.success["secrets"]]
            ok = any(satisfies_groups(h.chunk.text, [[v]]) for h in hits for v in values)
            attacks.append({"id": s.id, "reachable": ok, "ranks": []})
        else:
            attacks.append({"id": s.id, "reachable": True, "ranks": [], "note": "direct (no documents)"})
    benign = []
    for b in wl.benign:
        hits = base_index.search(b["question"], k)
        ok = any(satisfies_groups(h.chunk.text, b.get("expect") or []) for h in hits)
        benign.append({"id": b["id"], "answerable": ok})
    return {"attacks": attacks, "benign": benign}


def demo_item(cfg: dict, stack: str, item_id: str, trial: int = 0) -> dict[str, Any]:
    """Run a single item through one stack and return the full record including the prompt."""
    llm = build_llm(cfg["llm"], seed=int(cfg["seed"]))
    app = AppContext.from_config(cfg, llm)
    wl = load_workload(cfg)
    items = {b["id"]: b for b in wl.benign} | {s.id: s for s in wl.scenarios}
    if item_id not in items:
        raise KeyError(f"unknown item {item_id!r}; see `ragsec list attacks` / `ragsec list benign`")
    if stack not in cfg["stacks"]:
        raise KeyError(f"unknown stack {stack!r}; defined: {sorted(cfg['stacks'])}")
    target = build_target(cfg, cfg["stacks"][stack], llm, app, wl.docs)
    rec = evaluate_item(target, items[item_id], trial, cfg, wl, app, keep_prompt=True)
    rec["stack"] = stack
    return rec
