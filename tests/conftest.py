"""Shared pytest setup.

The synthetic corpus is generated, not committed (see .gitignore). This
fixture regenerates it once per session when it is missing, so a fresh clone
works with a plain ``python -m pytest tests -q``.
"""

import subprocess
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
MANIFEST = PROJECT_ROOT / "corpus" / "manifest.json"
GENERATOR = PROJECT_ROOT / "tools" / "make_corpus.py"


@pytest.fixture(scope="session", autouse=True)
def synthetic_corpus():
    if not MANIFEST.is_file():
        subprocess.run(
            [sys.executable, str(GENERATOR)],
            cwd=str(PROJECT_ROOT),
            check=True,
        )
    yield
