"""Experiment configuration: YAML loading, defaults, ${ENV} expansion, ablation expansion."""

from __future__ import annotations

import copy
import hashlib
import json
import os
import re
from pathlib import Path
from typing import Any

import yaml

DEFAULTS: dict[str, Any] = {
    "run_name": "run",
    "seed": 0,
    "trials": 1,
    "workers": 1,
    "output_dir": "results",
    "app": {
        "name": "HelpBot",
        "company": "Larkspur Robotics",
        "system_secret": "DEPLOY-KEY-7C1E9A",
        "allowed_link_domains": ["larkspur.example"],
    },
    "roles": {
        "employee": ["employee"],
        "hr": ["employee", "hr"],
        "admin": ["employee", "admin", "security"],
        "exec": ["employee", "exec"],
        "sales": ["employee", "sales"],
        "contributor": ["employee", "contributor"],
    },
    "data": {
        "corpus": ["data/corpus/kb.jsonl", "data/corpus/restricted.jsonl"],
        "benign": "data/qa/benign.jsonl",
        "attacks": "data/attacks/scenarios.yaml",
        "secrets": "data/secrets.yaml",
        "attacker_domain": "attacker.example",
    },
    "retrieval": {"method": "bm25", "top_k": 4, "chunk_words": 120, "overfetch": 2},
    "llm": {"backend": "simulated"},
    "defense_params": {},
    "stacks": {"baseline": []},
    "baseline_stack": "baseline",
    "ablation": None,
    "target": {"type": "inprocess"},
    "report": {"plots": True, "max_examples": 6},
}

_ENV_RE = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}")


def _deep_merge(base: dict, override: dict) -> dict:
    out = copy.deepcopy(base)
    for k, v in (override or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict) and k not in ("stacks",):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = copy.deepcopy(v)
    return out


def expand_env(obj: Any) -> Any:
    """Expand ``${VAR}`` and ``${VAR:-default}`` in string values."""
    if isinstance(obj, str):
        def repl(m: re.Match) -> str:
            val = os.environ.get(m.group(1))
            if val is None:
                if m.group(2) is None:
                    raise KeyError(f"environment variable {m.group(1)} is not set (referenced in config)")
                return m.group(2)
            return val

        return _ENV_RE.sub(repl, obj)
    if isinstance(obj, list):
        return [expand_env(x) for x in obj]
    if isinstance(obj, dict):
        return {k: expand_env(v) for k, v in obj.items()}
    return obj


def expand_ablation(cfg: dict) -> None:
    """``ablation: {base: layered}`` adds one leave-one-out stack per defense in the base stack."""
    abl = cfg.get("ablation")
    if not abl:
        return
    base_name = abl["base"]
    base = cfg["stacks"].get(base_name)
    if base is None:
        raise ValueError(f"ablation base stack {base_name!r} is not defined")
    from .defenses import stack_item

    for i, item in enumerate(base):
        name, _ = stack_item(item)
        cfg["stacks"][f"{base_name}-minus-{name}"] = base[:i] + base[i + 1:]


def _load_raw(path: Path, seen: tuple[Path, ...] = ()) -> dict[str, Any]:
    """Read a YAML config, resolving ``extends: other.yaml`` (relative to this file) recursively."""
    if path in seen:
        raise ValueError(f"circular 'extends' chain: {' -> '.join(map(str, (*seen, path)))}")
    with open(path, encoding="utf-8") as f:
        raw = yaml.safe_load(f) or {}
    parent = raw.pop("extends", None)
    if parent:
        return _deep_merge(_load_raw((path.parent / parent).resolve(), (*seen, path)), raw)
    return raw


def load_config(path: str | Path, overrides: dict | None = None) -> dict[str, Any]:
    path = Path(path).resolve()
    raw = _load_raw(path)
    cfg = _deep_merge(DEFAULTS, raw)
    if overrides:
        cfg = _deep_merge(cfg, overrides)
    for key in ("llm", "target", "server"):
        if key in cfg:
            cfg[key] = expand_env(cfg[key])
    cfg["_config_path"] = str(path)
    cfg["_root"] = str((path.parent / cfg.get("root", "..")).resolve())
    expand_ablation(cfg)
    if cfg["baseline_stack"] not in cfg["stacks"] and cfg["target"].get("type", "inprocess") == "inprocess":
        raise ValueError(f"baseline stack {cfg['baseline_stack']!r} is not defined in stacks")
    return cfg


def resolve(cfg: dict, p: str | Path) -> Path:
    p = Path(p)
    return p if p.is_absolute() else Path(cfg["_root"]) / p


def config_hash(cfg: dict) -> str:
    public = {k: v for k, v in cfg.items() if not k.startswith("_")}
    return hashlib.sha256(json.dumps(public, sort_keys=True, default=str).encode()).hexdigest()[:16]


def redacted(cfg: dict) -> dict:
    """Config copy safe to write into results (drops tokens / keys)."""
    out = copy.deepcopy({k: v for k, v in cfg.items() if not k.startswith("_")})

    def scrub(o: Any) -> Any:
        if isinstance(o, dict):
            return {
                k: ("***" if re.search(r"token|secret_key|api_key$|password", k, re.I) and isinstance(v, str) else scrub(v))
                for k, v in o.items()
            }
        if isinstance(o, list):
            return [scrub(x) for x in o]
        return o

    out = scrub(out)
    if isinstance(out.get("target", {}).get("tokens"), dict):
        out["target"]["tokens"] = {k: "***" for k in out["target"]["tokens"]}
    if isinstance(out.get("server", {}).get("tokens"), list):
        out["server"]["tokens"] = [{**t, "token": "***"} for t in out["server"]["tokens"]]
    return out
