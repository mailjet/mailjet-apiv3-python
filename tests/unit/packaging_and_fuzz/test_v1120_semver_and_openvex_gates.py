"""Unit tests for SemVer 1.x surface gate, OpenVEX v0.2.0 gate, and CI workflow wiring."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from mailjet_rest.routes import DEPRECATION_ADVISORY, ROUTE_MAP
from scripts import check_semver_surface, stamp_sbom


REPO_ROOT = Path(__file__).resolve().parents[3]


def test_semver_surface_gate_green_baseline(capsys: pytest.CaptureFixture[str]) -> None:
    """All 6 SemVer 1.x surfaces pass and --check/--json CLI flags work."""
    report = check_semver_surface.run_all_checks()
    assert report.ok is True
    assert report.findings == []
    assert report.surfaces == {
        "exports": True,
        "signatures": True,
        "slots": True,
        "exceptions": True,
        "typing_stubs": True,
        "routes": True,
    }

    assert check_semver_surface.main(["--check"]) == 0
    assert "PASS (6/6 surfaces verified)" in capsys.readouterr().out

    assert check_semver_surface.main(["--check", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    assert payload["finding_count"] == 0

    with pytest.raises(SystemExit):
        check_semver_surface.main([])


def test_semver_surface_detects_missing_export() -> None:
    """check_exports fails when a public symbol is removed from __all__ or package."""
    fake_pkg = SimpleNamespace(__all__=["Client"])
    findings = check_semver_surface.check_exports(pkg=fake_pkg)
    symbols = {f.symbol for f in findings}
    assert "mailjet_rest.__all__.AsyncClient" in symbols
    assert "mailjet_rest.AsyncClient" in symbols


def test_semver_surface_detects_endpoint_call_stream_and_timeout_regressions() -> None:
    """check_signatures detects Endpoint.__call__, Endpoint.stream, Client.__init__, and timeout drift."""

    class BrokenClient:
        def __init__(self, auth: Any = None) -> None:
            self.auth = auth

    class BrokenEndpoint:
        def __call__(self) -> None:
            return None

        def get(
            self, id: Any = None, filters: Any = None, action_id: Any = None, headers: Any = None, **kw: Any
        ) -> None:
            return None

        def create(
            self,
            data: Any = None,
            id: Any = None,
            action_id: Any = None,
            headers: Any = None,
            ensure_ascii: Any = None,
            data_encoding: Any = None,
            **kw: Any,
        ) -> None:
            return None

        def update(
            self,
            id: Any = None,
            data: Any = None,
            action_id: Any = None,
            headers: Any = None,
            ensure_ascii: Any = None,
            data_encoding: Any = None,
            **kw: Any,
        ) -> None:
            return None

        def delete(self, id: Any = None, action_id: Any = None, **kw: Any) -> None:
            return None

    findings = check_semver_surface.check_signatures(
        client_cls=BrokenClient,
        endpoint_cls=BrokenEndpoint,
        default_timeout=30,
    )
    symbols = {f.symbol for f in findings}
    assert "mailjet_rest.types._DEFAULT_TIMEOUT" in symbols
    assert "Client.__init__" in symbols
    assert "Endpoint.__call__" in symbols
    assert "Endpoint.stream" in symbols


def test_semver_surface_detects_slots_routes_stubs_and_webhook_exception_mro(tmp_path: Path) -> None:
    """check_slots, check_route_map, check_typing_stubs, and check_exception_mro catch regressions."""

    class UnslottedClient:
        pass

    assert any(f.symbol == "Client" for f in check_semver_surface.check_slots(classes={"Client": UnslottedClient}))

    reduced_routes = {k: v for k, v in ROUTE_MAP.items() if k != "send_v31"}
    bad_advisory = {**DEPRECATION_ADVISORY, "webhook": "wrong"}
    route_symbols = {
        f.symbol
        for f in check_semver_surface.check_route_map(route_map=reduced_routes, deprecation_advisory=bad_advisory)
    }
    assert "mailjet_rest.routes.ROUTE_MAP['send_v31']" in route_symbols
    assert 'DEPRECATION_ADVISORY["webhook"]' in route_symbols

    class CustomApiError(Exception):
        pass

    broken_errors = SimpleNamespace(ApiError=CustomApiError, ValidationError=ValueError)
    broken_webhooks = SimpleNamespace(WebhookVerificationError=ValueError)
    mro_symbols = {
        f.symbol
        for f in check_semver_surface.check_exception_mro(errors_mod=broken_errors, webhooks_mod=broken_webhooks)
    }
    assert "mailjet_rest.errors.ValidationError" in mro_symbols
    assert "mailjet_rest.webhooks.WebhookVerificationError" in mro_symbols

    assert len(check_semver_surface.check_typing_stubs(package_dir=tmp_path)) == len(
        check_semver_surface.EXPECTED_STUB_FILES
    )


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
    sbom_path = tmp_path / "mailjet-rest-1.12.0.cdx.json"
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
                "1.12.0",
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


def test_ci_workflows_wire_314t_async_semver_and_openvex_gates() -> None:
    """commit_checks.yaml, security.yml, and publish.yml wire 3.14t [async,tests], SemVer, and stamp_sbom VEX gates."""
    commit_yml = (REPO_ROOT / ".github" / "workflows" / "commit_checks.yaml").read_text(encoding="utf-8")
    assert 'pip install -e ".[async,tests]"' in commit_yml
    assert "slotscheck -m mailjet_rest" in commit_yml
    assert "python scripts/check_stubs.py --check" in commit_yml
    assert "python scripts/check_semver_surface.py --check" in commit_yml
    assert "python scripts/stamp_sbom.py --check-vex security/mailjet-rest.openvex.json" in commit_yml
    assert "quarantined [speedups] stdlib JSON fallback" in commit_yml
    assert "tests/integration/contracts" in commit_yml

    security_yml = (REPO_ROOT / ".github" / "workflows" / "security.yml").read_text(encoding="utf-8")
    assert "python scripts/stamp_sbom.py --check-vex security/mailjet-rest.openvex.json" in security_yml

    publish_yml = (REPO_ROOT / ".github" / "workflows" / "publish.yml").read_text(encoding="utf-8")
    assert "python scripts/check_semver_surface.py --check" in publish_yml
    assert "--vex security/mailjet-rest.openvex.json" in publish_yml
    stage_idx = publish_yml.index("stage-github-release:")
    publish_idx = publish_yml.index("  publish:", stage_idx)
    stage_block = publish_yml[stage_idx:publish_idx]
    assert "github.event_name == 'push' &&" in stage_block
    assert "--paginate" in stage_block


def test_security_md_supported_versions_and_isolated_conda_fallbacks(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """SECURITY.md enforces < 1.12.0 floor and SemVer/SBOM helpers fall back to installed package."""
    security_md = (REPO_ROOT / "SECURITY.md").read_text(encoding="utf-8")
    rows: set[tuple[str, str]] = set()
    for line in security_md.splitlines():
        stripped = line.strip()
        if not stripped.startswith("|"):
            continue
        cells = [cell.strip() for cell in stripped.strip("|").split("|")]
        if len(cells) == 2 and not all(set(c) <= {"-"} for c in cells):
            rows.add((cells[0], cells[1]))
    assert rows == {
        ("Version", "Supported"),
        ("1.12.x", ":white_check_mark:"),
        ("< 1.12.0", ":x:"),
    }

    fake_repo = tmp_path / "isolated_conda_workdir"
    fake_repo.mkdir()
    monkeypatch.setattr(check_semver_surface, "REPO_ROOT", fake_repo)
    assert check_semver_surface.check_typing_stubs() == []

    (fake_repo / "pyproject.toml").write_text(
        '[project]\nname = "mailjet-rest"\n[project.optional-dependencies]\nspeedups = []\n',
        encoding="utf-8",
    )
    monkeypatch.setattr(stamp_sbom, "REPO_ROOT", fake_repo)
    stamp_sbom.check_quarantine_parity(fake_repo)
