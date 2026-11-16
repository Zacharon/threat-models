"""Shared fixtures.

Tests that need a modelled repository do not use the real ones. They build a
small git repository in a temporary folder and point the validator at it, so
the evidence checks run the same way on a laptop and in CI.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from tm import mermaid  # noqa: E402
from tm.checks import load_attack, load_models, load_sources  # noqa: E402

FIXTURES = ROOT / "tests" / "fixtures"


def git(folder: Path, *arguments: str) -> str:
    result = subprocess.run(["git", "-C", str(folder), *arguments], capture_output=True, text=True, check=True)
    return result.stdout.strip()


@pytest.fixture(scope="session")
def snapshot() -> dict:
    return load_attack(ROOT / "data" / "attack" / "enterprise-techniques.json")


@pytest.fixture(scope="session")
def real_repos() -> dict:
    return load_sources(ROOT / "sources.yaml")


@pytest.fixture(scope="session")
def real_models() -> list[dict]:
    return load_models(ROOT / "models")


@pytest.fixture(scope="session")
def good_model() -> dict:
    return load_models(FIXTURES / "good")[0]


@pytest.fixture(scope="session")
def fake_siblings(tmp_path_factory) -> tuple[Path, dict]:
    """A folder holding one tiny git repository called secure-app, and its sources entry."""
    siblings = tmp_path_factory.mktemp("siblings")
    repo = siblings / "secure-app"
    repo.mkdir()
    git(repo, "init", "-q", "-b", "main")
    (repo / "README.md").write_text("# Burn Note\n\nA stand-in repository for the validator's tests.\n", encoding="utf-8")
    git(repo, "add", "README.md")
    git(repo, "-c", "user.name=test", "-c", "user.email=test@example.invalid", "commit", "-q", "-m", "one file")
    return siblings, {"secure-app": {"commit": git(repo, "rev-parse", "HEAD"), "url": None}}


@pytest.fixture(scope="session")
def real_siblings(real_repos) -> Path:
    """The folder with the real modelled repositories, or skip."""
    folder = Path(os.environ.get("THREAT_MODELS_SIBLINGS") or ROOT.parent)
    missing = [name for name in real_repos if not (folder / name / ".git").exists()]
    if missing:
        pytest.skip(f"modelled repositories not on disk: {', '.join(missing)}")
    return folder


@pytest.fixture(scope="session")
def mermaid_parser() -> None:
    """Skip, or fail when REQUIRE_MERMAID_PARSER=1, if the Node parser is not installed."""
    ready, reason = mermaid.parser_available()
    if not ready:
        if os.environ.get("REQUIRE_MERMAID_PARSER") == "1":
            pytest.fail(f"REQUIRE_MERMAID_PARSER=1 but {reason}")
        pytest.skip(reason)


@pytest.fixture()
def repo_copy(tmp_path) -> Path:
    """A copy of this repository's inputs and generated files, to change freely."""
    target = tmp_path / "copy"
    target.mkdir()
    for name in ("README.md", "FINDINGS.md", "sources.yaml"):
        shutil.copy2(ROOT / name, target / name)
    for name in ("models", "data", "reports", "tests/fixtures"):
        shutil.copytree(ROOT / name, target / name)
    return target
