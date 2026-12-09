"""Offline smoke tests executing all 16 sample scripts in samples/."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest


REPO_ROOT = Path(__file__).resolve().parents[3]
SAMPLES_DIR = REPO_ROOT / "samples"
SAMPLE_FILES = sorted(p for p in SAMPLES_DIR.glob("*.py") if p.is_file() and p.name != "__init__.py")


def test_samples_directory_contains_16_scripts() -> None:
    """Confirm all 16 expected sample scripts exist."""
    if "mutants" in Path(__file__).parts:
        pytest.skip("samples/ is not copied into mutmut sandbox")
    assert len(SAMPLE_FILES) == 16


@pytest.mark.parametrize("sample_path", SAMPLE_FILES, ids=[p.name for p in SAMPLE_FILES])
def test_sample_executes_offline_cleanly(sample_path: Path) -> None:
    """Every sample script exits 0 offline when API credentials are unset."""
    env = dict(os.environ)
    env["MJ_APIKEY_PUBLIC"] = ""
    env["MJ_APIKEY_PRIVATE"] = ""
    env["MJ_CONTENT_TOKEN"] = ""
    env["PYTHONPATH"] = str(REPO_ROOT)

    proc = subprocess.run(
        [sys.executable, str(sample_path)],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert proc.returncode == 0, (
        f"Sample {sample_path.name} failed offline (rc={proc.returncode}):\n"
        f"STDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
    )
