"""Shared synthetic fixtures; existing lab/solver code is never imported."""

import shutil
from pathlib import Path

import pytest


@pytest.fixture
def deployment_file(tmp_path: Path) -> Path:
    root = Path(__file__).resolve().parents[1]
    for directory in ("config", "manifests", "catalogues", "labs"):
        shutil.copytree(root / directory, tmp_path / directory)
    return tmp_path / "config" / "deployment.example.toml"
