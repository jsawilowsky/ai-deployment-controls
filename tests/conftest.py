from __future__ import annotations

import os
from pathlib import Path

import pytest

from ai_deployment_controls.catalog import load_catalog

os.environ.setdefault("ADC_NO_BANNER", "1")

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = Path(__file__).resolve().parent / "fixtures"


@pytest.fixture(scope="session")
def catalog():
    return load_catalog(ROOT / "controls")


@pytest.fixture
def mcp_fixture():
    def _get(name: str) -> Path:
        return FIXTURES / "mcp" / name

    return _get
