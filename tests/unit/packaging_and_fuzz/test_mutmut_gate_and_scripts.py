"""Unit tests for scripts/run_mutmut_gate.py, mutmut config, and shell script syntax/wiring."""

from __future__ import annotations

import json
import shutil
import subprocess
import tomllib
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from scripts import run_mutmut_gate as mg


REPO_ROOT = Path(__file__).resolve().parents[3]


def test_parse_mutmut_results_v2_v3_and_empty() -> None:
    """parse_mutmut_results handles v2 summary lines, v3 per-mutant lines, and empty output."""
    assert mg.parse_mutmut_results("") == {
        "killed": 0,
        "survived": 0,
        "timeout": 0,
        "segfault": 0,
        "suspicious": 0,
        "skipped": 0,
        "not_checked": 0,
    }

    v3_output = (
        "mailjet_rest.config.x_mut_1: killed\n"
        "mailjet_rest.config.x_mut_2: survived\n"
        "mailjet_rest.config.x_mut_3: no tests\n"
        "mailjet_rest.config.x_mut_4: timeout\n"
        "mailjet_rest.config.x_mut_5: segfault\n"
        "mailjet_rest.config.x_mut_6: suspicious\n"
        "mailjet_rest.config.x_mut_7: not checked\n"
        "mailjet_rest.config.x_mut_8: skipped\n"
    )
    parsed_v3 = mg.parse_mutmut_results(v3_output)
    assert parsed_v3 == {
        "killed": 1,
        "survived": 2,  # survived + no tests
        "timeout": 1,
        "segfault": 1,
        "suspicious": 1,
        "skipped": 1,
        "not_checked": 1,
    }

    v2_output = "killed: 80, survived: 15, timeout: 2, suspicious: 3"
    parsed_v2 = mg.parse_mutmut_results(v2_output)
    assert parsed_v2["killed"] == 80
    assert parsed_v2["survived"] == 15
    assert parsed_v2["timeout"] == 2
    assert parsed_v2["suspicious"] == 3


def test_compute_kill_rate_thresholds() -> None:
    """compute_kill_rate handles zero denominator and exact 79.99 vs 80.00 boundaries."""
    assert mg.compute_kill_rate({"killed": 0, "survived": 0}) == 0.0
    assert mg.compute_kill_rate({"killed": 80, "survived": 20}) == 80.0
    assert mg.compute_kill_rate({"killed": 79, "timeout": 0, "survived": 21}) == 79.0
    assert mg.compute_kill_rate({"killed": 7999, "survived": 2001}) == pytest.approx(79.99)
    assert mg.compute_kill_rate({"killed": 78, "timeout": 1, "segfault": 1, "survived": 20}) == 80.0


def test_run_mutmut_gate_pass_fail_clean_and_missing_binary(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """run_mutmut_gate enforces threshold, cleans artifacts in finally, and handles missing mutmut."""
    (tmp_path / "mutants").mkdir()
    (tmp_path / ".mutmut-cache").write_text("cache", encoding="utf-8")

    def _fake_run_pass(cmd: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        if "results" in cmd:
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout="m1: killed\nm2: killed\nm3: killed\nm4: killed\nm5: survived\n",
                stderr="",
            )
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    with patch("scripts.run_mutmut_gate.subprocess.run", side_effect=_fake_run_pass):
        code, report = mg.run_mutmut_gate(
            min_kill_rate=80.0,
            clean=True,
            max_children=2,
            paths_to_mutate=["mailjet_rest/_json.py"],
            repo_root=tmp_path,
        )
    assert code == 0
    assert report["ok"] is True
    assert report["kill_rate"] == 80.0
    assert not (tmp_path / "mutants").exists()
    assert not (tmp_path / ".mutmut-cache").exists()

    def _fake_run_fail(cmd: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
        if "results" in cmd and "--all" in cmd:
            return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="No --all flag")
        if "results" in cmd:
            return subprocess.CompletedProcess(cmd, 0, stdout="m1: killed\nm2: survived\n", stderr="")
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="mutmut error")

    with patch("scripts.run_mutmut_gate.subprocess.run", side_effect=_fake_run_fail):
        code_fail, report_fail = mg.run_mutmut_gate(min_kill_rate=80.0, clean=False, repo_root=tmp_path)
    assert code_fail == 1
    assert report_fail["ok"] is False
    assert report_fail["kill_rate"] == 50.0

    # CLI main(["--json"])
    with patch("scripts.run_mutmut_gate.subprocess.run", side_effect=_fake_run_pass):
        cli_code = mg.main(["--json"])
    assert cli_code == 0
    cli_report = json.loads(capsys.readouterr().out)
    assert cli_report["ok"] is True


def test_pyproject_mutmut_only_mutate_and_shell_scripts() -> None:
    """pyproject.toml [tool.mutmut] includes all 17 core modules; manage.sh & run_fuzz_campaign.sh pass bash -n."""
    pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    only_mutate = set(pyproject["tool"]["mutmut"]["only_mutate"])
    expected_modules = {
        "mailjet_rest/_httpx_compat.py",
        "mailjet_rest/_json.py",
        "mailjet_rest/builders.py",
        "mailjet_rest/client.py",
        "mailjet_rest/config.py",
        "mailjet_rest/endpoint.py",
        "mailjet_rest/errors.py",
        "mailjet_rest/testing.py",
        "mailjet_rest/webhooks.py",
        "mailjet_rest/utils/filesystem_security.py",
        "mailjet_rest/utils/guardrails.py",
        "mailjet_rest/utils/html_guard.py",
        "mailjet_rest/utils/retry.py",
        "mailjet_rest/utils/routing.py",
        "mailjet_rest/utils/telemetry.py",
        "mailjet_rest/utils/transport_security.py",
        "mailjet_rest/utils/version.py",
    }
    assert expected_modules.issubset(only_mutate)

    manage_path = REPO_ROOT / "manage.sh"
    if not manage_path.is_file():
        return
    manage_sh = manage_path.read_text(encoding="utf-8")
    for token in ("mutation_gate", "harvest_dict", "fuzz_campaign", "FUZZ_FILTER"):
        assert token in manage_sh

    bash_bin = shutil.which("bash")
    if bash_bin is None:
        pytest.skip("bash not available on this platform")
    assert bash_bin is not None
    for script_rel in ("manage.sh", "scripts/run_fuzz_campaign.sh"):
        proc = subprocess.run(
            [bash_bin, "-n", str(REPO_ROOT / script_rel)], capture_output=True, text=True, check=False
        )
        assert proc.returncode == 0, f"{script_rel} bash -n failed: {proc.stderr}"
