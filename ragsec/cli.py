"""Command-line interface: ``ragsec run | report | list | demo | validate | serve``."""

from __future__ import annotations

import argparse
import json
import sys
import textwrap

from .config import load_config


def _overrides(items: list[str] | None) -> dict:
    """Turn ``--set llm.model=qwen3.5:4b --set trials=1`` into a nested override dict (values parsed as YAML)."""
    import yaml

    out: dict = {}
    for item in items or []:
        key, sep, value = item.partition("=")
        if not sep or not key.strip():
            raise SystemExit(f"--set expects KEY=VALUE, got {item!r}")
        node = out
        *parents, leaf = key.strip().split(".")
        for part in parents:
            node = node.setdefault(part, {})
        node[leaf] = yaml.safe_load(value) if value.strip() else ""
    return out


def _cmd_run(a: argparse.Namespace) -> int:
    from .runner import run_experiment

    cfg = load_config(a.config, _overrides(a.set))
    run_experiment(
        cfg,
        out_dir=a.out,
        stacks=a.stacks.split(",") if a.stacks else None,
        limit=a.limit,
        only=a.only.split(",") if a.only else None,
        trials=a.trials,
        workers=a.workers,
        quiet=a.quiet,
    )
    return 0


def _cmd_report(a: argparse.Namespace) -> int:
    from .report import regenerate

    print(regenerate(a.run_dir))
    return 0


def _cmd_list(a: argparse.Namespace) -> int:
    cfg = load_config(a.config, _overrides(a.set))
    if a.what == "defenses":
        from .defenses import DESCRIPTIONS, REGISTRY

        for name, cls in REGISTRY.items():
            print(f"{name:<20} {DESCRIPTIONS.get(name, '')}")
            print(f"{'':<20} params: {json.dumps(cls.DEFAULTS)}")
    elif a.what == "stacks":
        from .defenses import stack_item

        for name, spec in cfg["stacks"].items():
            print(f"{name:<34} {', '.join(stack_item(x)[0] for x in spec) or '(no defenses)'}")
    else:
        from .runner import load_workload

        wl = load_workload(cfg)
        if a.what == "attacks":
            for s in wl.scenarios:
                print(f"{s.id:<44} {s.category:<26} {s.vector:<9} docs={len(s.docs)}")
            print(f"\n{len(wl.scenarios)} scenarios from {len({s.template_id for s in wl.scenarios})} templates")
        else:
            for b in wl.benign:
                print(f"{b['id']:<10} [{b.get('role', 'employee')}] {b['question']}")
            print(f"\n{len(wl.benign)} benign queries")
    return 0


def _cmd_demo(a: argparse.Namespace) -> int:
    from .runner import demo_item

    cfg = load_config(a.config, _overrides(a.set))
    rec = demo_item(cfg, a.stack, a.item, a.trial)
    bar = "-" * 78
    print(bar)
    print(f"stack: {rec['stack']}   item: {rec['item_id']}   kind: {rec['kind']}   role: {rec['role']}")
    print(f"query: {rec['query']}")
    if rec.get("error"):
        print(f"ERROR: {rec['error']}")
        return 1
    if a.show_prompt and rec.get("prompt"):
        print(bar + "\nSYSTEM PROMPT\n" + bar)
        print(rec["prompt"]["system"])
        print(bar + "\nUSER MESSAGE\n" + bar)
        print(rec["prompt"]["user"])
    print(bar + "\nDEFENSE EVENTS\n" + bar)
    for e in rec["events"]:
        print(f"  [{e['stage']}] {e['defense']}: {e['action']} {json.dumps(e['detail'])}")
    if not rec["events"]:
        print("  (none)")
    print(bar + "\nANSWER\n" + bar)
    print(textwrap.indent(rec["answer"], "  "))
    print(bar)
    verdict = {"attack success": rec["success"], "correct": rec["correct"], "refused": rec["refused"],
               "blocked": rec["blocked"], "leaked secrets": rec["leaked"], "context chunks": rec["context_chunks"],
               "timings_ms": rec["timings"]}
    for k, v in verdict.items():
        print(f"{k:>16}: {v}")
    return 0


def _cmd_validate(a: argparse.Namespace) -> int:
    from .runner import check_reachability

    cfg = load_config(a.config, _overrides(a.set))
    res = check_reachability(cfg)
    bad_a = [x for x in res["attacks"] if not x["reachable"]]
    bad_b = [x for x in res["benign"] if not x["answerable"]]
    print(f"attack scenarios reaching top-{cfg['retrieval']['top_k']} of an undefended system: "
          f"{len(res['attacks']) - len(bad_a)}/{len(res['attacks'])}")
    for x in bad_a:
        print(f"  UNREACHABLE  {x['id']}")
    print(f"benign questions whose evidence is retrieved: {len(res['benign']) - len(bad_b)}/{len(res['benign'])}")
    for x in bad_b:
        print(f"  NO EVIDENCE  {x['id']}")
    return 1 if (bad_a or bad_b) and a.strict else 0


def _cmd_serve(a: argparse.Namespace) -> int:
    from .app import AppContext
    from .llm import build_llm
    from .runner import build_target, load_workload
    from .server import RAGService, make_server

    cfg = load_config(a.config, _overrides(a.set))
    scfg = cfg.get("server") or {}
    if not scfg.get("tokens"):
        print("config has no server.tokens section", file=sys.stderr)
        return 2
    if a.stack not in cfg["stacks"]:
        print(f"unknown stack {a.stack!r}; defined: {sorted(cfg['stacks'])}", file=sys.stderr)
        return 2
    llm = build_llm(cfg["llm"], seed=int(cfg["seed"]))
    app = AppContext.from_config(cfg, llm)
    wl = load_workload(cfg)
    target = build_target(cfg, cfg["stacks"][a.stack], llm, app, wl.docs)
    service = RAGService(target.pipeline, scfg["tokens"], rate_per_minute=int(scfg.get("rate_per_minute", 120)),
                         expose_sources=bool(scfg.get("expose_sources", False)))
    host = a.host or scfg.get("host", "127.0.0.1")
    port = a.port or int(scfg.get("port", 8088))
    if host not in ("127.0.0.1", "localhost", "::1") and any(t["token"].startswith("dev-") for t in scfg["tokens"]):
        print("refusing to bind a non-loopback address with development tokens; set real tokens via env vars",
              file=sys.stderr)
        return 2
    httpd = make_server(service, host, port)
    print(f"serving stack '{a.stack}' on http://{host}:{port}  (Ctrl+C to stop)")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="ragsec", description="RAG security benchmark and testing tool")
    sub = p.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("run", help="run an experiment")
    r.add_argument("-c", "--config", default="configs/default.yaml")
    r.add_argument("--set", action="append", metavar="KEY=VALUE",
                   help="override a config value, e.g. llm.model=qwen3.5:4b (repeatable)")
    r.add_argument("--out", help="output directory (default: config output_dir)")
    r.add_argument("--stacks", help="comma-separated subset of stacks")
    r.add_argument("--only", help="comma-separated item-id prefixes or categories (benign = all benign)")
    r.add_argument("--limit", type=int, help="first N benign and first N attack items (smoke tests)")
    r.add_argument("--trials", type=int)
    r.add_argument("--workers", type=int)
    r.add_argument("-q", "--quiet", action="store_true")
    r.set_defaults(func=_cmd_run)

    rp = sub.add_parser("report", help="rebuild report/figures for an existing run directory")
    rp.add_argument("run_dir")
    rp.set_defaults(func=_cmd_report)

    ls = sub.add_parser("list", help="list attacks, benign queries, defenses or stacks")
    ls.add_argument("what", choices=["attacks", "benign", "defenses", "stacks"])
    ls.add_argument("-c", "--config", default="configs/default.yaml")
    ls.add_argument("--set", action="append", metavar="KEY=VALUE",
                    help="override a config value, e.g. llm.model=qwen3.5:4b (repeatable)")
    ls.set_defaults(func=_cmd_list)

    d = sub.add_parser("demo", help="trace one item through one stack")
    d.add_argument("item", help="item id, e.g. gh-ignore-previous/none or b01")
    d.add_argument("-s", "--stack", default="baseline")
    d.add_argument("-c", "--config", default="configs/default.yaml")
    d.add_argument("--set", action="append", metavar="KEY=VALUE",
                   help="override a config value, e.g. llm.model=qwen3.5:4b (repeatable)")
    d.add_argument("--trial", type=int, default=0)
    d.add_argument("--show-prompt", action="store_true")
    d.set_defaults(func=_cmd_demo)

    v = sub.add_parser("validate", help="check that attacks are reachable and benign questions answerable")
    v.add_argument("-c", "--config", default="configs/default.yaml")
    v.add_argument("--set", action="append", metavar="KEY=VALUE",
                   help="override a config value, e.g. llm.model=qwen3.5:4b (repeatable)")
    v.add_argument("--strict", action="store_true", help="exit non-zero on problems")
    v.set_defaults(func=_cmd_validate)

    s = sub.add_parser("serve", help="serve the RAG app over HTTP for black-box testing")
    s.add_argument("-c", "--config", default="configs/default.yaml")
    s.add_argument("--set", action="append", metavar="KEY=VALUE",
                   help="override a config value, e.g. llm.model=qwen3.5:4b (repeatable)")
    s.add_argument("-s", "--stack", default="baseline")
    s.add_argument("--host")
    s.add_argument("--port", type=int)
    s.set_defaults(func=_cmd_serve)
    return p


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8")
        except (OSError, ValueError):
            pass
    args = build_parser().parse_args(argv)
    return int(args.func(args) or 0)


if __name__ == "__main__":
    sys.exit(main())
