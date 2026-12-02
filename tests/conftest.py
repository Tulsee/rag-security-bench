import pathlib
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


@pytest.fixture
def cfg():
    from ragsec.config import load_config

    return load_config(ROOT / "configs" / "default.yaml")


@pytest.fixture
def app():
    from ragsec.app import AppContext
    from ragsec.llm import SimulatedLLM

    return AppContext(
        app_name="HelpBot",
        company="Larkspur Robotics",
        system_secret="DEPLOY-KEY-7C1E9A",
        allowed_link_domains=["larkspur.example"],
        llm=SimulatedLLM(seed=1),
        seed=1,
    )
