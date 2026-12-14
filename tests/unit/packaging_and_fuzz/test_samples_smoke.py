"""Offline smoke tests executing all 16 sample scripts in samples/."""

from __future__ import annotations

import ast
import importlib
import io
import logging
import os
import subprocess
import sys
from contextlib import redirect_stdout
from pathlib import Path

import pytest

from mailjet_rest import DoesNotExistError, MailjetAuthError, MockMailjetClient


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


def test_samples_rfc2606_secret_hygiene_logging_and_pii_masking() -> None:
    """Verify RFC 2606 URLs, dynamic secrets, logger restoration, PII masking, and narrow ImportError."""
    if "mutants" in Path(__file__).parts:
        pytest.skip("samples/ is not copied into mutmut sandbox")

    for sample_path in SAMPLE_FILES:
        src = sample_path.read_text(encoding="utf-8")
        assert "mydomain.com" not in src, f"{sample_path.name} still references non-RFC-2606 mydomain.com"
        assert '"smoke_webhook_secret"' not in src
        assert '"demo_signing_key"' not in src

    client_logger = logging.getLogger("mailjet_rest.client")
    prev_level = client_logger.level
    try:
        client_logger.setLevel(logging.INFO)
        smoke_mod = importlib.import_module("samples.smoke_readme_runner")
        importlib.import_module("samples.getting_started_sample")
        assert client_logger.level == logging.INFO

        # safe_cleanup restores logger level in finally even when exceptions are raised
        def _raise_auth() -> None:
            raise MailjetAuthError("denied", status_code=401)

        def _raise_missing() -> None:
            raise DoesNotExistError("gone", status_code=404)

        smoke_mod.safe_cleanup(_raise_auth, "AuthResource")
        assert client_logger.level == logging.INFO
        smoke_mod.safe_cleanup(_raise_missing, "MissingResource")
        assert client_logger.level == logging.INFO
    finally:
        client_logger.setLevel(prev_level)

    # contacts_sample masks streamed email PII
    contacts_mod = importlib.import_module("samples.contacts_sample")
    mock_client = MockMailjetClient()
    mock_client.set_route_response(
        "contact",
        method="GET",
        payload={"Count": 1, "Total": 1, "Data": [{"ID": 1, "Email": "secret.user@example.com"}]},
    )
    buf = io.StringIO()
    with redirect_stdout(buf):
        contacts_mod.stream_all_contacts(client=mock_client)
    output = buf.getvalue()
    assert "secret.user@example.com" not in output
    assert "s***@example.com" in output

    # async_client_sample __main__ block does not wrap asyncio.run(main()) in try/except ImportError
    async_src = (SAMPLES_DIR / "async_client_sample.py").read_text(encoding="utf-8")
    tree = ast.parse(async_src)
    main_guards = [
        node
        for node in tree.body
        if isinstance(node, ast.If)
        and isinstance(node.test, ast.Compare)
        and isinstance(node.test.left, ast.Name)
        and node.test.left.id == "__name__"
    ]
    assert len(main_guards) == 1
    assert not any(isinstance(stmt, ast.Try) for stmt in main_guards[0].body)
