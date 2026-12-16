"""Unit tests for v1.11.1 OpenVEX v0.2.0 gate and CI workflow wiring."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from scripts import stamp_sbom


REPO_ROOT = Path(__file__).resolve().parents[3]


def test_stamp_sbom_check_vex_and_rejects_affected_without_sbom(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """--check-vex validates OpenVEX + quarantine parity and rejects affected/under_investigation without --sbom."""
    vex_path = REPO_ROOT / "security" / "mailjet-rest.openvex.json"
    assert stamp_sbom.main(["--check-vex", str(vex_path)]) == 0

    base_doc = json.loads(vex_path.read_text(encoding="utf-8"))
    for bad_status in ("affected", "under_investigation", "ignored_forever"):
        bad_doc = copy.deepcopy(base_doc)
        bad_doc["statements"][0]["status"] = bad_status
        bad_vex = tmp_path / f"{bad_status}.openvex.json"
        bad_vex.write_text(json.dumps(bad_doc), encoding="utf-8")
        assert stamp_sbom.main(["--check-vex", str(bad_vex)]) == 1
        assert "ERROR:" in capsys.readouterr().err


def test_stamp_sbom_quarantine_parity_and_pep440_prerelease_rejection(tmp_path: Path) -> None:
    """check_quarantine_parity fails closed and PEP 440 pre-releases < 3.13.1 are rejected."""
    assert stamp_sbom.is_safe_orjson_version("3.13.1") is True
    assert stamp_sbom.is_safe_orjson_version("3.13.2") is True
    for unsafe_ver in ("3.13.0", "3.13.1rc1", "3.13.1a1", "3.13.1dev0"):
        assert stamp_sbom.is_safe_orjson_version(unsafe_ver) is False

    bad_repo = tmp_path / "repo"
    (bad_repo / "mailjet_rest").mkdir(parents=True)
    (bad_repo / "pyproject.toml").write_text(
        '[project]\nname = "mailjet-rest"\n[project.optional-dependencies]\nspeedups = ["orjson>=3.13.0"]\n',
        encoding="utf-8",
    )
    (bad_repo / "mailjet_rest" / "_json.py").write_text("MIN_SAFE_ORJSON_VERSION = (3, 13, 0)\n", encoding="utf-8")
    with pytest.raises(ValueError, match="speedups"):
        stamp_sbom.check_quarantine_parity(bad_repo)


def test_stamp_sbom_vex_flag_validates_and_crosschecks_sbom(tmp_path: Path) -> None:
    """--vex stamps SBOM, accepts mitigated/clean SBOMs, and rejects unsafe 3.13.1rc1 under status='fixed'."""
    vex_path = REPO_ROOT / "security" / "mailjet-rest.openvex.json"
    sbom_path = tmp_path / "mailjet-rest-1.11.1.cdx.json"
    sbom_path.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.5",
                "components": [{"name": "orjson", "version": "3.13.0", "purl": "pkg:pypi/orjson@3.13.0"}],
            }
        ),
        encoding="utf-8",
    )
    assert (
        stamp_sbom.main(
            [
                "--sbom",
                str(sbom_path),
                "--version",
                "1.11.1",
                "--vex",
                str(vex_path),
            ]
        )
        == 0
    )

    fixed_vex = copy.deepcopy(json.loads(vex_path.read_text(encoding="utf-8")))
    fixed_vex["statements"][0]["status"] = "fixed"
    fixed_vex_path = tmp_path / "fixed.openvex.json"
    fixed_vex_path.write_text(json.dumps(fixed_vex), encoding="utf-8")

    rc_sbom = tmp_path / "rc.cdx.json"
    rc_sbom.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.5",
                "components": [{"name": "orjson", "version": "3.13.1rc1", "purl": "pkg:pypi/orjson@3.13.1rc1"}],
            }
        ),
        encoding="utf-8",
    )
    assert stamp_sbom.main(["--sbom", str(rc_sbom), "--vex", str(fixed_vex_path)]) == 1


def test_ci_workflows_wire_314t_async_and_openvex_gates() -> None:
    """commit_checks.yaml, security.yml, and publish.yml wire 3.14t [async,tests] and stamp_sbom VEX gates."""
    commit_yml = (REPO_ROOT / ".github" / "workflows" / "commit_checks.yaml").read_text(encoding="utf-8")
    assert 'pip install -e ".[async,tests]"' in commit_yml
    assert "slotscheck -m mailjet_rest" in commit_yml
    assert "python scripts/check_stubs.py --check" in commit_yml
    assert "python scripts/stamp_sbom.py --check-vex security/mailjet-rest.openvex.json" in commit_yml
    assert "quarantined [speedups] stdlib JSON fallback" in commit_yml
    assert "tests/integration/contracts" in commit_yml

    security_yml = (REPO_ROOT / ".github" / "workflows" / "security.yml").read_text(encoding="utf-8")
    assert "python scripts/stamp_sbom.py --check-vex security/mailjet-rest.openvex.json" in security_yml

    publish_yml = (REPO_ROOT / ".github" / "workflows" / "publish.yml").read_text(encoding="utf-8")
    assert "--vex security/mailjet-rest.openvex.json" in publish_yml
