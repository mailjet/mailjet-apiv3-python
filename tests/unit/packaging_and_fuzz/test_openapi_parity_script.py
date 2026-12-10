"""Unit tests for scripts/verify_openapi_parity.py."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from scripts import verify_openapi_parity as parity


def _write_minimal_spec(path: Path, paths_obj: dict[str, dict[str, Any]]) -> None:
    payload = {
        "openapi": "3.1.0",
        "info": {"title": "Test Mailjet Spec", "version": "1.0.0"},
        "paths": paths_obj,
    }
    path.write_text(json.dumps(payload), encoding="utf-8")


def _build_synthetic_114_specs(specs_dir: Path) -> None:
    """Populate specs_dir with openapi-mailjet.json + openapi-passport.json totaling 114 paths and 177 ops."""
    manifest_path = (
        Path(__file__).resolve().parents[2] / "integration" / "fixtures" / "openapi_operations_manifest.json"
    )
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    mailjet_paths: dict[str, dict[str, Any]] = {}
    for raw_path, meta in manifest["openapi_mailjet_paths"].items():
        mailjet_paths[raw_path] = {method: {} for method in meta["methods"]}

    passport_paths: dict[str, dict[str, Any]] = {}
    for raw_path, meta in manifest["openapi_passport_paths"].items():
        passport_paths[raw_path] = {method: {} for method in meta["methods"]}

    _write_minimal_spec(specs_dir / "openapi-mailjet.json", mailjet_paths)
    _write_minimal_spec(specs_dir / "openapi-passport.json", passport_paths)


def test_allow_missing_specs_runs_builtin_manifest_and_semver(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """--allow-missing-specs skips missing OAS files while validating built-in manifest and SemVer."""
    missing_dir = tmp_path / "missing-specs"
    exit_code = parity.main(
        ["--spec-dir", str(missing_dir), "--allow-missing-specs", "--json"],
    )
    assert exit_code == 0

    report = json.loads(capsys.readouterr().out)
    assert report["ok"] is True
    assert report["allow_missing_specs"] is True
    assert report["builtin_manifest"]["versions_covered"] == ["v1", "v3", "v3.1", "v4"]
    assert report["builtin_manifest"]["passed"] == report["builtin_manifest"]["total_probes"]
    assert report["semver_invariants"]["passed"] is True
    assert report["openapi_specs"]["status"] == "skipped_missing"


def test_missing_specs_without_allow_flag_fails(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Missing OpenAPI specs without --allow-missing-specs returns exit code 1."""
    missing_dir = tmp_path / "missing-specs"
    exit_code = parity.main(["--spec-dir", str(missing_dir), "--json"])
    assert exit_code == 1

    report = json.loads(capsys.readouterr().out)
    assert report["ok"] is False
    assert report["openapi_specs"]["status"] == "missing_error"
    assert len(report["openapi_specs"]["missing_files"]) == 2


def test_specs_dir_mode_synthetic_114_paths_177_ops_passes(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """--spec-dir verifies all 114 unique paths and 177 operations cleanly."""
    _build_synthetic_114_specs(tmp_path)
    exit_code = parity.main(["--spec-dir", str(tmp_path), "--json"])
    assert exit_code == 0

    report = json.loads(capsys.readouterr().out)
    specs = report["openapi_specs"]
    assert specs["status"] == "verified"
    assert specs["unique_paths"] == 114
    assert specs["unique_operations"] == 177
    assert specs["covered_paths"] == 114
    assert specs["uncovered_paths"] == []


def test_specs_dir_mode_detects_uncovered_path(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """An unmapped OpenAPI path triggers uncovered_paths failure."""
    _build_synthetic_114_specs(tmp_path)
    _write_minimal_spec(
        tmp_path / "openapi-passport.json",
        {"/v9/nonexistent/resource": {"get": {}}},
    )
    exit_code = parity.main(["--spec-dir", str(tmp_path), "--json"])
    assert exit_code == 1

    report = json.loads(capsys.readouterr().out)
    assert report["ok"] is False
    assert "/v9/nonexistent/resource" in report["openapi_specs"]["uncovered_paths"]


def test_fuzz_openapi_routes_smoke_without_atheris(monkeypatch: pytest.MonkeyPatch) -> None:
    """Deterministic unit smoke test for fuzz_openapi_routes_and_mock_parity without Atheris runtime."""
    import importlib
    import sys
    import types
    from contextlib import contextmanager

    class _FakeFdp:
        def __init__(self, data: bytes) -> None:
            self._data = data
            self._idx = 0

        def _next(self) -> int:
            b = self._data[self._idx % len(self._data)]
            self._idx += 1
            return b

        def ConsumeBool(self) -> bool:
            return (self._next() % 2) == 0

        def ConsumeIntInRange(self, low: int, high: int) -> int:
            if low >= high:
                return low
            return low + (self._next() % (high - low + 1))

        def ConsumeUnicodeNoSurrogates(self, max_len: int) -> str:
            return "fuzz"[:max_len]

        def ConsumeBytes(self, count: int) -> bytes:
            return b"x" * count

        def PickValueInList(self, items: Any) -> Any:
            seq = list(items)
            return seq[self._next() % len(seq)]

    fake_atheris = types.ModuleType("atheris")

    @contextmanager
    def _instrument_imports(*_args: Any, **_kwargs: Any) -> Any:
        yield

    fake_atheris.instrument_imports = _instrument_imports  # type: ignore[attr-defined]
    fake_atheris.FuzzedDataProvider = _FakeFdp  # type: ignore[attr-defined]

    monkeypatch.setitem(sys.modules, "atheris", fake_atheris)
    fuzz_mod = importlib.import_module("tests.fuzz.endpoints_and_routing.fuzz_openapi_routes_and_mock_parity")
    try:
        for seed in (b"\x00" * 16, b"\x01" * 16, b"\x02" * 16):
            fuzz_mod.TestOneInput(seed)
    finally:
        fuzz_mod._sync_client.close()
        if getattr(fuzz_mod, "_async_client", None) is not None:
            fuzz_mod._loop.run_until_complete(fuzz_mod._async_client.aclose())
        fuzz_mod._loop.close()
        sys.modules.pop("tests.fuzz.endpoints_and_routing.fuzz_openapi_routes_and_mock_parity", None)
