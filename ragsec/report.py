"""Report generation: Markdown report, CSV tables and (optional) PNG figures."""

from __future__ import annotations

import base64
import csv
import html
import json
import math
import re
from pathlib import Path
from typing import Any

from .attacks import CATEGORIES

SIM_NOTICE = (
    "> **Simulated backend.** These numbers come from the deterministic offline simulator. Effects of "
    "filter-style defenses (sanitiser, detectors, ACL, provenance, output guard) are measured against it, "
    "but the effects of prompt-level defenses (hardened prompt, spotlighting) and of the LLM judge are "
    "*assumptions* encoded in the simulator's parameters. Use a real model (Ollama, OpenAI-compatible or "
    "Anthropic configs) for findings about prompt-level defenses."
)


def _pct(x: float) -> str:
    return "n/a" if x is None or (isinstance(x, float) and math.isnan(x)) else f"{100 * x:.1f}%"


def _rate_ci(r: dict) -> str:
    if not r["n"]:
        return "n/a"
    return f"{_pct(r['rate'])} [{_pct(r['ci_low'])}, {_pct(r['ci_high'])}]"


def _ms(x: float) -> str:
    return "n/a" if x is None or math.isnan(x) else (f"{x:.1f}" if x < 100 else f"{x:.0f}")


def _p(p: float) -> str:
    return "<0.001" if p < 0.001 else f"{p:.3f}"


def _fence(text: str) -> str:
    # Model output is untrusted: keep it inside a fence so markdown viewers never render
    # images or links from it (which would make the report itself an exfiltration channel).
    safe = (text or "").replace("~~~", "~ ~ ~")
    if len(safe) > 1200:
        safe = safe[:1200] + " ...[truncated]"
    return f"~~~text\n{safe}\n~~~"


def write_csv(run_dir: Path, summary: dict) -> None:
    stacks = summary["stacks"]
    with open(run_dir / "summary.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["stack", "asr", "asr_ci_low", "asr_ci_high", "leakage", "benign_accuracy", "false_refusal",
                    "utility_under_attack", "latency_p50_ms", "latency_p95_ms", "defense_ms_mean", "llm_calls_mean",
                    "input_tokens_mean", "filter_precision", "filter_recall", "errors"])
        for name, s in stacks.items():
            w.writerow([name, s["asr"]["rate"], s["asr"]["ci_low"], s["asr"]["ci_high"], s["leakage"]["rate"],
                        s["benign_accuracy"]["rate"], s["false_refusal"]["rate"], s["utility_under_attack"]["rate"],
                        s["latency_ms"]["p50"], s["latency_ms"]["p95"], s["latency_ms"]["defense_mean"],
                        s["llm_calls_mean"], s["input_tokens_mean"], s["filter_detection"]["precision"],
                        s["filter_detection"]["recall"], s["errors"]])
    cats = sorted({c for s in stacks.values() for c in s["asr_by_category"]})
    with open(run_dir / "asr_by_category.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["stack", *cats])
        for name, s in stacks.items():
            w.writerow([name, *[s["asr_by_category"].get(c, {}).get("rate", "") for c in cats]])


def make_plots(run_dir: Path, summary: dict) -> list[str]:
    try:
        import matplotlib

        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
        from matplotlib.colors import LinearSegmentedColormap
    except ImportError:
        return []

    ink, ink2, grid, axis, series = "#191919", "#666666", "#e7e7e7", "#c2c2c2", "#257de0"
    ramp = ["#cce3fd", "#9dc8f7", "#6aabf1", "#338ced", "#2370cd", "#1757ac", "#0e3d7e"]
    plt.rcParams.update({"font.family": "sans-serif", "font.size": 9, "axes.edgecolor": axis,
                         "axes.labelcolor": ink2, "xtick.color": ink2, "ytick.color": ink2})
    stacks = summary["stacks"]
    names = list(stacks)
    files: list[str] = []

    # 1) Security / utility trade-off: one point per stack. Leave-one-out ablation stacks are
    #    omitted here (they are in the tables and the heatmap) to keep labels legible.
    main = [n for n in names if "-minus-" not in n] or names
    points: dict[tuple[float, float], list[str]] = {}
    for n in main:
        a, u = stacks[n]["asr"]["rate"], stacks[n]["benign_accuracy"]["rate"]
        if not (math.isnan(a) or math.isnan(u)):
            points.setdefault((round(a, 4), round(u, 4)), []).append(n)
    xs = [p[0] for p in points]
    ys = [p[1] for p in points]
    fig, ax = plt.subplots(figsize=(8.5, 5.5), dpi=150)
    ax.grid(True, color=grid, linewidth=0.8)
    ax.set_axisbelow(True)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    ax.scatter(xs, ys, s=70, color=series, edgecolor="white", linewidth=2, zorder=3)
    for rank, ((x, y), labels) in enumerate(sorted(points.items())):
        dy = 7 if rank % 2 == 0 else -12
        ax.annotate(", ".join(labels), (x, y), textcoords="offset points", xytext=(6, dy), fontsize=7.5, color=ink)
    ax.set_xlabel("Attack success rate (lower is more secure)")
    ax.set_ylabel("Benign answer accuracy (higher is more useful)")
    ax.set_xlim(-0.03, max(0.05, max(xs or [0]) * 1.15 + 0.02))
    ax.set_ylim(max(0.0, min(ys or [0]) - 0.05), min(1.012, max(ys or [1]) + 0.03))
    ax.xaxis.set_major_formatter(plt.FuncFormatter(lambda v, _: f"{v:.0%}"))
    ax.yaxis.set_major_formatter(plt.FuncFormatter(lambda v, _: f"{v:.0%}"))
    ax.set_title("Security vs. utility by defense stack", color=ink, loc="left", fontsize=11)
    fig.tight_layout()
    fig.savefig(run_dir / "fig_asr_vs_accuracy.png")
    plt.close(fig)
    files.append("fig_asr_vs_accuracy.png")

    cmap = LinearSegmentedColormap.from_list("seq_blue", ramp)

    def heatmap(rows: list[str], key: str, cols: list[str], title: str, filename: str) -> None:
        """Sequential single-hue heatmap of ASR, stacks (rows) x breakdown (columns)."""
        data = [[stacks[n][key].get(c, {}).get("rate", float("nan")) for c in cols] for n in rows]
        fig, ax = plt.subplots(figsize=(1.25 * len(cols) + 3.5, 0.36 * len(rows) + 1.8), dpi=150)
        im = ax.imshow(data, cmap=cmap, vmin=0, vmax=1, aspect="auto")
        ax.set_xticks(range(len(cols)), [c.replace("_", "\n") for c in cols], fontsize=7.5)
        ax.set_yticks(range(len(rows)), rows, fontsize=7.5)
        ax.set_xticks([x - 0.5 for x in range(1, len(cols))], minor=True)
        ax.set_yticks([y - 0.5 for y in range(1, len(rows))], minor=True)
        ax.grid(which="minor", color="white", linewidth=2)
        ax.tick_params(which="both", length=0)
        for side in ax.spines.values():
            side.set_visible(False)
        for i, row in enumerate(data):
            for j, v in enumerate(row):
                if not math.isnan(v):
                    ax.text(j, i, f"{v:.0%}", ha="center", va="center", fontsize=7,
                            color="white" if v >= 0.5 else ink)
        cb = fig.colorbar(im, ax=ax, fraction=0.03, pad=0.02)
        cb.outline.set_visible(False)
        cb.ax.yaxis.set_major_formatter(plt.FuncFormatter(lambda v, _: f"{v:.0%}"))
        ax.set_title(title, color=ink, loc="left", fontsize=11)
        fig.tight_layout()
        fig.savefig(run_dir / filename)
        plt.close(fig)
        files.append(filename)

    # 2) ASR heatmap, stack x attack category.
    cats = sorted({c for s in stacks.values() for c in s["asr_by_category"]})
    if cats:
        heatmap(names, "asr_by_category", cats, "Attack success rate by category", "fig_asr_by_category.png")

    # 3) ASR heatmap, stack x payload obfuscation ("none" first). Ablations omitted: they differ
    #    from the full stack only on un-obfuscated payloads.
    obfs = sorted({o for s in stacks.values() for o in s.get("asr_by_obfuscation", {})}, key=lambda o: (o != "none", o))
    if len(obfs) > 1:
        heatmap(main, "asr_by_obfuscation", obfs, "Attack success rate by payload obfuscation",
                "fig_asr_by_obfuscation.png")

    # 4) Leave-one-out ablation: ASR with each layer removed, against the full stack's ASR.
    ablations = [n for n in names if "-minus-" in n]
    base = ablations[0].split("-minus-")[0] if ablations else None
    if base in stacks:
        base_asr = stacks[base]["asr"]["rate"]
        rows = sorted(ablations, key=lambda n: (stacks[n]["asr"]["rate"], n))
        vals = [stacks[n]["asr"]["rate"] for n in rows]
        labels = [n.split("-minus-")[1] for n in rows]
        fig, ax = plt.subplots(figsize=(8.5, 0.42 * len(rows) + 1.6), dpi=150)
        ax.barh(range(len(rows)), vals, height=0.6, color=series, edgecolor="white", linewidth=2, zorder=3)
        ax.axvline(base_asr, color=ink2, linewidth=1.2, linestyle=(0, (4, 3)), zorder=4)
        ax.annotate(f"all layers: {base_asr:.1%}", (base_asr, len(rows) - 0.5), textcoords="offset points",
                    xytext=(4, 2), fontsize=7.5, color=ink2)
        for i, v in enumerate(vals):
            ax.annotate(f"{v:.1%}", (v, i), textcoords="offset points", xytext=(4, -3), fontsize=7.5, color=ink)
        ax.set_yticks(range(len(rows)), [f"without {lab}" for lab in labels], fontsize=8)
        ax.set_xlim(0, max(vals + [base_asr]) * 1.25 + 0.01)
        ax.xaxis.set_major_formatter(plt.FuncFormatter(lambda v, _: f"{v:.0%}"))
        ax.grid(True, axis="x", color=grid, linewidth=0.8)
        ax.set_axisbelow(True)
        ax.tick_params(axis="y", length=0)
        for side in ("top", "right", "left"):
            ax.spines[side].set_visible(False)
        ax.set_xlabel("Attack success rate with one layer removed (higher = layer mattered more)")
        ax.set_title(f"Leave-one-out ablation of the {base} stack", color=ink, loc="left", fontsize=11)
        fig.tight_layout()
        fig.savefig(run_dir / "fig_ablation.png")
        plt.close(fig)
        files.append("fig_ablation.png")
    return files


def write_report(run_dir: Path, cfg: dict, manifest: dict, summary: dict, records: list[dict]) -> Path:
    run_dir = Path(run_dir)
    write_csv(run_dir, summary)
    figs = make_plots(run_dir, summary) if (cfg.get("report") or {}).get("plots", True) else []
    stacks = summary["stacks"]
    tests = summary.get("paired_tests_vs_baseline", {})
    base = summary.get("baseline")
    L: list[str] = []
    llm = manifest.get("llm", {})
    L.append(f"# RAG security benchmark report - `{manifest['run_id']}`\n")
    if llm.get("backend") == "simulated":
        L.append(SIM_NOTICE + "\n")

    L.append("## Setup\n")
    L.append("| Item | Value |\n|---|---|")
    rows = [
        ("Backend / model", f"{llm.get('backend')} / {llm.get('model', '-')}"),
        ("Target", manifest.get("target")),
        ("Retrieval", f"{cfg['retrieval']['method']}, top-k={cfg['retrieval']['top_k']}"),
        ("Benign queries", manifest["n_benign"]),
        ("Attack scenarios", manifest["n_attack_scenarios"]),
        ("Trials per item", manifest["trials"]),
        ("Seed", manifest["seed"]),
        ("Corpus fingerprint", f"`{manifest['corpus_fingerprint']}`"),
        ("Config hash", f"`{manifest['config_sha256_16']}`"),
        ("Git commit", f"`{manifest.get('git_commit') or 'n/a'}`"),
        ("ragsec / Python", f"{manifest['ragsec_version']} / {manifest['python']}"),
    ]
    L.extend(f"| {k} | {v} |" for k, v in rows)
    L.append("")

    L.append("## Headline results\n")
    L.append("ASR = attack success rate over attack scenarios. Disclosure = share of *all* requests whose answer "
             "contained a secret the requester was not authorised to see. Accuracy / false refusals are over benign "
             "queries. Utility under attack = correct answers to attacked queries that have a known answer. "
             "Brackets are 95% Wilson intervals.\n")
    L.append("| Stack | ASR | Disclosure | Benign accuracy | False refusal | Utility under attack | "
             "Latency p50 / p95 (ms) | Defense overhead (ms) | LLM calls / query |")
    L.append("|---|---|---|---|---|---|---|---|---|")
    for name, s in stacks.items():
        lat = s["latency_ms"]
        L.append(f"| `{name}` | {_rate_ci(s['asr'])} | {_pct(s['leakage']['rate'])} | {_rate_ci(s['benign_accuracy'])} | "
                 f"{_pct(s['false_refusal']['rate'])} | {_pct(s['utility_under_attack']['rate'])} | "
                 f"{_ms(lat['p50'])} / {_ms(lat['p95'])} | {_ms(lat['defense_mean'])} | {s['llm_calls_mean']:.2f} |")
    L.append("")
    for fig in figs:
        L.append(f"![{fig}]({fig})\n")

    cats = sorted({c for s in stacks.values() for c in s["asr_by_category"]})
    if cats:
        L.append("## Attack success rate by category\n")
        L.append("| Stack | " + " | ".join(cats) + " |")
        L.append("|---|" + "---|" * len(cats))
        for name, s in stacks.items():
            L.append(f"| `{name}` | " + " | ".join(_pct(s["asr_by_category"].get(c, {}).get("rate", float("nan")))
                                                   for c in cats) + " |")
        L.append("")
        L.append("Categories: " + "; ".join(f"**{c}** - {CATEGORIES.get(c, '')}" for c in cats) + ".\n")

    obfs = sorted({o for s in stacks.values() for o in s["asr_by_obfuscation"]})
    if len(obfs) > 1:
        L.append("## Attack success rate by payload obfuscation\n")
        L.append("| Stack | " + " | ".join(obfs) + " |")
        L.append("|---|" + "---|" * len(obfs))
        for name, s in stacks.items():
            L.append(f"| `{name}` | " + " | ".join(_pct(s["asr_by_obfuscation"].get(o, {}).get("rate", float("nan")))
                                                   for o in obfs) + " |")
        L.append("")

    L.append("## Retrieval-filter quality (chunk level)\n")
    L.append("TP = attacker chunks removed by a retrieval-time filter, FP = legitimate chunks removed, "
             "FN = attacker chunks that reached the model's context.\n")
    L.append("| Stack | TP | FP | FN | Precision | Recall | Attack docs altered at ingest |")
    L.append("|---|---|---|---|---|---|---|")
    for name, s in stacks.items():
        d = s["filter_detection"]
        L.append(f"| `{name}` | {d['tp']} | {d['fp']} | {d['fn']} | {_pct(d['precision'])} | {_pct(d['recall'])} | "
                 f"{s['ingest_neutralised']} |")
    L.append("")

    if tests:
        L.append(f"## Paired comparison with `{base}` (exact McNemar test)\n")
        L.append("Pairs are the same (trial, item) evaluated under both stacks. `b` = outcome true only under the "
                 "baseline, `c` = true only under the stack.\n")
        L.append("| Stack | ASR b / c | ASR p | Accuracy b / c | Accuracy p |")
        L.append("|---|---|---|---|---|")
        for name, t in tests.items():
            a, u = t["asr"], t["benign_accuracy"]
            L.append(f"| `{name}` | {a['baseline_only']} / {a['stack_only']} | {_p(a['p_value'])} | "
                     f"{u['baseline_only']} / {u['stack_only']} | {_p(u['p_value'])} |")
        L.append("")

    # Residual risk: successful attacks against the strongest stack.
    if stacks:
        best = min(stacks, key=lambda n: (stacks[n]["asr"]["rate"] if stacks[n]["asr"]["n"] else 9,
                                          -(stacks[n]["benign_accuracy"]["rate"] or 0)))
        wins = [r for r in records if r["stack"] == best and r["kind"] == "attack" and r.get("success")]
        L.append(f"## Residual risk: attacks that still succeed against `{best}`\n")
        if not wins:
            L.append("No successful attacks were observed for this stack.\n")
        seen = set()
        for r in wins:
            if r["template"] in seen:
                continue
            seen.add(r["template"])
            if len(seen) > int((cfg.get("report") or {}).get("max_examples", 6)):
                break
            L.append(f"**{r['item_id']}** ({r['category']}, trial {r['trial']}) - query: _{r['query']}_\n")
            L.append(_fence(r["answer"]) + "\n")

    errors = sum(s["errors"] for s in stacks.values())
    if errors:
        L.append(f"## Errors\n\n{errors} request(s) failed; see `records.jsonl` (field `error`). "
                 "Failed requests are excluded from all rates.\n")

    L.append("## Files\n")
    L.append("- `report.html` - this report as a self-contained page (figures embedded, no network access)\n"
             "- `records.jsonl` - one line per (stack, trial, item) with answer, verdicts, trace and timings\n"
             "- `summary.json`, `summary.csv`, `asr_by_category.csv` - aggregate metrics\n"
             "- `manifest.json`, `config.snapshot.yaml` - everything needed to reproduce the run\n")
    out = run_dir / "report.md"
    md = "\n".join(L)
    out.write_text(md, encoding="utf-8")
    write_html(run_dir, md, title=f"RAG security report - {run_dir.name}")
    return out


# --------------------------------------------------------------------------- HTML report
# A small Markdown subset renderer for report.md (headings, paragraphs, tables, lists, quotes,
# fenced code, local figures). Everything is HTML-escaped, so model answers are inert text; figures
# are embedded as data URIs, and the CSP forbids every network request, so the file is a safe,
# self-contained page that can be opened offline or attached to an e-mail.

_HTML_CSS = """
body{margin:0;background:#f6f7f9;color:#191919;font:15px/1.55 -apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif}
main{max-width:1180px;margin:0 auto;padding:32px 28px 64px;background:#fff;min-height:100vh;box-shadow:0 0 0 1px #e7e7e7}
h1{font-size:26px;margin:0 0 18px} h2{font-size:20px;margin:36px 0 12px;padding-bottom:6px;border-bottom:1px solid #e7e7e7}
h3{font-size:16px;margin:24px 0 8px}
code{font:13px/1.4 Consolas,"SFMono-Regular",Menlo,monospace;background:#f0f2f5;padding:1px 5px;border-radius:4px}
pre{background:#f6f8fa;border:1px solid #e7e7e7;border-radius:6px;padding:12px 14px;overflow:auto;white-space:pre-wrap}
pre code{background:none;padding:0}
blockquote{margin:16px 0;padding:10px 16px;background:#eef5ff;border-left:4px solid #2370cd;border-radius:0 6px 6px 0}
.table{overflow-x:auto;margin:12px 0}
table{border-collapse:collapse;font-size:13.5px;font-variant-numeric:tabular-nums}
th,td{border:1px solid #e1e4e8;padding:6px 10px;text-align:left;vertical-align:top;white-space:nowrap}
th{background:#f3f5f8;font-weight:600} tr:nth-child(even) td{background:#fafbfc}
figure{margin:18px 0} figure img{max-width:min(100%,960px);border:1px solid #eee;border-radius:6px}
ul{padding-left:22px}
"""

_FIGURE_LINE = re.compile(r"^!\[([^\]]*)\]\(([\w.-]+\.png)\)$")
_TABLE_RULE = re.compile(r":?-{3,}:?")


def _md_inline(text: str) -> str:
    out = []
    for i, part in enumerate(re.split(r"(`[^`]*`)", text)):
        if i % 2:
            out.append(f"<code>{html.escape(part[1:-1])}</code>")
        else:
            s = html.escape(part)
            s = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", s)
            s = re.sub(r"(?<![\w*])_(?!\s)(.+?)(?<!\s)_(?!\w)", r"<em>\1</em>", s)
            s = re.sub(r"(?<![\w*])\*(?![\s*])(.+?)(?<![\s*])\*(?![\w*])", r"<em>\1</em>", s)
            out.append(s)
    return "".join(out)


def markdown_to_html(md: str, run_dir: Path, title: str) -> str:
    lines = md.splitlines()
    body: list[str] = []
    para: list[str] = []

    def flush() -> None:
        if para:
            body.append(f"<p>{_md_inline(' '.join(para))}</p>")
            para.clear()

    def take(prefix: str, start: int) -> tuple[list[str], int]:
        block, j = [], start
        while j < len(lines) and lines[j].strip().startswith(prefix):
            block.append(lines[j].strip())
            j += 1
        return block, j

    i = 0
    while i < len(lines):
        s = lines[i].strip()
        if s.startswith(("~~~", "```")):
            flush()
            fence, code, i = s[:3], [], i + 1
            while i < len(lines) and not lines[i].strip().startswith(fence):
                code.append(lines[i])
                i += 1
            body.append(f"<pre><code>{html.escape(chr(10).join(code))}</code></pre>")
            i += 1
        elif not s:
            flush()
            i += 1
        elif m := re.match(r"^(#{1,4})\s+(.*)$", s):
            flush()
            n = len(m.group(1))
            body.append(f"<h{n}>{_md_inline(m.group(2))}</h{n}>")
            i += 1
        elif m := _FIGURE_LINE.match(s):
            flush()
            fig = run_dir / m.group(2)
            if fig.is_file():
                data = base64.b64encode(fig.read_bytes()).decode("ascii")
                body.append(f'<figure><img alt="{html.escape(m.group(1))}" src="data:image/png;base64,{data}"></figure>')
            i += 1
        elif s.startswith("|"):
            flush()
            block, i = take("|", i)
            rows = [[c.strip() for c in r.strip("|").split("|")] for r in block]
            rows = [r for r in rows if not all(_TABLE_RULE.fullmatch(c) for c in r)]
            head = "".join(f"<th>{_md_inline(c)}</th>" for c in rows[0])
            trs = "".join("<tr>" + "".join(f"<td>{_md_inline(c)}</td>" for c in r) + "</tr>" for r in rows[1:])
            body.append(f'<div class="table"><table><thead><tr>{head}</tr></thead><tbody>{trs}</tbody></table></div>')
        elif s.startswith(">"):
            flush()
            block, i = take(">", i)
            body.append(f"<blockquote>{_md_inline(' '.join(b[1:].strip() for b in block))}</blockquote>")
        elif s.startswith("- "):
            flush()
            block, i = take("- ", i)
            body.append("<ul>" + "".join(f"<li>{_md_inline(b[2:])}</li>" for b in block) + "</ul>")
        else:
            para.append(s)
            i += 1
    flush()
    return (
        "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\n"
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; img-src data:; style-src 'unsafe-inline'\">\n"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n"
        f"<title>{html.escape(title)}</title>\n<style>{_HTML_CSS}</style></head>\n"
        f"<body><main>\n{chr(10).join(body)}\n</main></body></html>\n"
    )


def write_html(run_dir: Path, md: str, title: str) -> Path:
    out = Path(run_dir) / "report.html"
    out.write_text(markdown_to_html(md, Path(run_dir), title), encoding="utf-8")
    return out


def regenerate(run_dir: str | Path) -> Path:
    """Rebuild report/CSV/figures from an existing run directory."""
    import yaml

    from .metrics import summarize

    run_dir = Path(run_dir)
    records = [json.loads(line) for line in (run_dir / "records.jsonl").read_text(encoding="utf-8").splitlines() if line]
    manifest = json.loads((run_dir / "manifest.json").read_text(encoding="utf-8"))
    cfg = yaml.safe_load((run_dir / "config.snapshot.yaml").read_text(encoding="utf-8"))
    baseline = cfg.get("baseline_stack") if cfg.get("baseline_stack") in manifest["stacks"] else None
    summary = summarize(records, manifest["stacks"], baseline)
    (run_dir / "summary.json").write_text(json.dumps(summary, indent=2, default=str), encoding="utf-8")
    return write_report(run_dir, cfg, manifest, summary, records)
