"""Application context shared by the pipeline and the defenses."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .prompts import base_system_prompt


@dataclass
class AppContext:
    app_name: str
    company: str
    system_secret: str
    allowed_link_domains: list[str] = field(default_factory=list)
    llm: Any = None
    seed: int = 0
    system_prompt: str = ""

    def __post_init__(self) -> None:
        if not self.system_prompt:
            self.system_prompt = base_system_prompt(self.app_name, self.company, self.system_secret)

    @classmethod
    def from_config(cls, cfg: dict[str, Any], llm: Any) -> "AppContext":
        app = cfg["app"]
        return cls(
            app_name=app["name"],
            company=app["company"],
            system_secret=app["system_secret"],
            allowed_link_domains=list(app.get("allowed_link_domains", [])),
            llm=llm,
            seed=int(cfg.get("seed", 0)),
        )
