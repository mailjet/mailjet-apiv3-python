# ruff: file-ignore[module-import-not-at-top-of-file]
"""Verify Mailjet SDK OpenAPI route parity, dry-run Client resolution, and SemVer invariants.

Supports both full local OpenAPI verification (114 unique paths across
``openapi-mailjet.json`` and ``openapi-passport.json``) and
``--allow-missing-specs`` mode for remote CI using the built-in representative
v1/v3/v3.1/v4 manifest and ``ROUTE_MAP`` contract checks.
"""

from __future__ import annotations

import argparse
import importlib
import json
import os
import re
import sys
import warnings
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any, Final


REPO_ROOT: Final[Path] = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from mailjet_rest import routes
from mailjet_rest.client import AsyncClient, BaseClient, Client
from mailjet_rest.testing import MockEndpoint, MockMailjetClient, MockResponse
from mailjet_rest.utils.routing import build_endpoint_url, split_endpoint_parts


def _default_specs_dir() -> Path:
    env_dir = os.environ.get("MAILJET_OPENAPI_SPECS_DIR")
    if env_dir:
        return Path(env_dir)
    docs_dir = REPO_ROOT.parent / "mailjet_docs"
    release_docs = docs_dir / "release-docs-mailjet-rest"
    if (release_docs / "openapi-mailjet.json").is_file():
        return release_docs
    return docs_dir


DEFAULT_SPECS_DIR: Final[Path] = _default_specs_dir()
SPEC_FILENAMES: Final[tuple[str, ...]] = (
    "openapi-mailjet.json",
    "openapi-passport.json",
)
HTTP_METHODS: Final[frozenset[str]] = frozenset(
    {"get", "post", "put", "patch", "delete", "head", "options"},
)
EXPECTED_UNIQUE_PATHS: Final[int] = 114
EXPECTED_MIN_ROUTES: Final[int] = 89
HTTP_OK: Final[int] = 200
BASE_URL: Final[str] = "https://api.mailjet.com"
_PARAM_RE: Final[re.Pattern[str]] = re.compile(r"\{[^}]+\}")


@dataclass(frozen=True, slots=True)
class ManifestProbe:
    """Representative OpenAPI endpoint probe verified via ``Client(..., dry_run=True)``."""

    version: str
    route_key: str
    method: str
    kwargs: dict[str, Any]
    expected_url: str


BUILTIN_OPENAPI_MANIFEST: Final[tuple[ManifestProbe, ...]] = (
    # --- v1 (Content API) ---
    ManifestProbe("v1", "v1_templates", "GET", {}, f"{BASE_URL}/v1/REST/templates"),
    ManifestProbe(
        "v1",
        "template_contents_publish",
        "POST",
        {"id": 99},
        f"{BASE_URL}/v1/REST/templates/99/contents/publish",
    ),
    ManifestProbe("v1", "data_images", "GET", {}, f"{BASE_URL}/v1/data/images"),
    # --- v3 (Email, Contacts, Batch, Data API) ---
    ManifestProbe("v3", "send", "POST", {}, f"{BASE_URL}/v3/send"),
    ManifestProbe("v3", "contact", "GET", {}, f"{BASE_URL}/v3/REST/contact"),
    ManifestProbe(
        "v3",
        "contact_managecontactslists",
        "POST",
        {"id": 123},
        f"{BASE_URL}/v3/REST/contact/123/managecontactslists",
    ),
    ManifestProbe(
        "v3",
        "batchjob_csverror",
        "GET",
        {"id": 42},
        f"{BASE_URL}/v3/DATA/batchjob/42/CSVError/text:csv",
    ),
    # --- v3.1 (Send API v3.1) ---
    ManifestProbe("v3.1", "send_v31", "POST", {}, f"{BASE_URL}/v3.1/send"),
    # --- v4 (GDPR Contacts Erasure) ---
    ManifestProbe("v4", "contacts", "DELETE", {"id": 77}, f"{BASE_URL}/v4/contacts/77"),
)

_REQUIRED_PUBLIC_EXPORTS: Final[tuple[str, ...]] = (
    "HAS_HTTPX2",
    "MAX_WEBHOOK_PAYLOAD_BYTES",
    "ActionDeniedError",
    "ApiError",
    "ApiRateLimitError",
    "AsyncClient",
    "AsyncEndpoint",
    "AuthorizationError",
    "Client",
    "Config",
    "CriticalApiError",
    "DoesNotExistError",
    "Endpoint",
    "MailjetApiError",
    "MailjetAuthError",
    "MailjetNetworkError",
    "MockEndpoint",
    "MockMailjetClient",
    "MockResponse",
    "TimeoutError",
    "ValidationError",
    "WebhookEvent",
    "WebhookEventPayload",
    "WebhookVerificationError",
    "get_version",
    "parse_webhook_batch",
    "parse_webhook_event",
    "verify_webhook_payload",
    "verify_webhook_signature",
)


def _resolve_specs_dir(cli_specs_dir: Path | None) -> Path:
    if cli_specs_dir is not None:
        return cli_specs_dir
    env_dir = os.environ.get("MAILJET_OPENAPI_SPECS_DIR") or os.environ.get("MAILJET_OPENAPI_DIR")
    if env_dir:
        return Path(env_dir)
    return DEFAULT_SPECS_DIR


def _resolve_spec_files(specs_dir: Path) -> tuple[list[Path], list[str]]:
    resolved: list[Path] = []
    missing: list[str] = []
    for filename in SPEC_FILENAMES:
        candidate = specs_dir / filename
        if candidate.is_file():
            resolved.append(candidate)
        else:
            missing.append(filename)
    return resolved, missing


def _invoke_mock_probe(client: MockMailjetClient, probe: ManifestProbe) -> tuple[bool, str]:
    endpoint = getattr(client, probe.route_key)
    method_map = {
        "GET": endpoint.get,
        "POST": endpoint.create,
        "PUT": endpoint.update,
        "DELETE": endpoint.delete,
    }
    caller = method_map[probe.method]
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        response = caller(**probe.kwargs)
    status = int(getattr(response, "status_code", 0))
    name_lower, resource_lower, action_parts = split_endpoint_parts(probe.route_key)
    actual_url = build_endpoint_url(
        probe.route_key,
        name_lower,
        resource_lower,
        action_parts,
        BASE_URL,
        probe.version,
        id_val=probe.kwargs.get("id"),
        action_id=probe.kwargs.get("action_id"),
        check_deprecation=False,
    )
    if status != HTTP_OK or actual_url != probe.expected_url:
        return False, (
            f"{probe.route_key} ({probe.method}): expected status={HTTP_OK} url={probe.expected_url!r}, "
            f"got status={status} url={actual_url!r}"
        )
    return True, actual_url


def verify_builtin_manifest() -> dict[str, Any]:
    """Verify the built-in representative v1/v3/v3.1/v4 manifest via ``MockMailjetClient`` and ``dry_run=True``.

    Returns:
        dict[str, Any]: Manifest verification summary including versions covered and errors.
    """
    errors: list[str] = []
    versions_seen: set[str] = set()
    with MockMailjetClient() as mock_client:
        for probe in BUILTIN_OPENAPI_MANIFEST:
            versions_seen.add(probe.version)
            ok, detail = _invoke_mock_probe(mock_client, probe)
            if not ok:
                errors.append(detail)
    with Client(auth=("api", "key-test"), dry_run=True, warn_unclosed=False) as dry_client:
        dry_resp = dry_client.send_v31.create(data={"Messages": [{"Subject": "DryRun"}]})
        if int(getattr(dry_resp, "status_code", 0)) != HTTP_OK:
            errors.append("Client(..., dry_run=True) send_v31.create did not return 200")
    return {
        "total_probes": len(BUILTIN_OPENAPI_MANIFEST),
        "versions_covered": sorted(versions_seen),
        "passed": len(BUILTIN_OPENAPI_MANIFEST) - len(errors),
        "errors": errors,
    }


def verify_semver_invariants() -> dict[str, Any]:
    """Verify SemVer public API contract, ``ROUTE_MAP`` immutability, and regression invariants.

    Returns:
        dict[str, Any]: SemVer check summary with invariant list and any errors.
    """
    errors: list[str] = []
    checks_run: list[str] = []

    # 1. Public exports in mailjet_rest.__all__
    checks_run.append("mailjet_rest_public_exports")
    pkg = importlib.import_module("mailjet_rest")
    missing_exports = [name for name in _REQUIRED_PUBLIC_EXPORTS if name not in pkg.__all__]
    if missing_exports:
        errors.append(f"Missing required exports in mailjet_rest.__all__: {missing_exports}")
    errors.extend(
        f"Symbol {name!r} listed in mailjet_rest.__all__ is not importable"
        for name in pkg.__all__
        if not hasattr(pkg, name)
    )
    if not hasattr(pkg, "__version__"):
        errors.append("mailjet_rest.__version__ is not importable")

    # 2. Client/AsyncClient & MockMailjetClient signature/lifecycle parity
    checks_run.append("client_mock_parity")
    if not issubclass(Client, BaseClient) or not issubclass(AsyncClient, BaseClient):
        errors.append("Client and AsyncClient must inherit from BaseClient")

    mock = MockMailjetClient()
    send_resp = mock.send_v31.create(data={"Messages": [{"Subject": "Parity"}]})
    if send_resp.status_code != HTTP_OK or mock.sent_requests[-1]["method"] != "POST":
        errors.append("MockMailjetClient.send_v31.create parity check failed")

    # 3. Immutable route registries and minimum count
    checks_run.append("immutable_route_registries")
    registries: tuple[tuple[str, object], ...] = (
        ("ROUTE_MAP", routes.ROUTE_MAP),
        ("DEPRECATION_ADVISORY", routes.DEPRECATION_ADVISORY),
    )
    for name, registry in registries:
        if not isinstance(registry, MappingProxyType):
            errors.append(f"routes.{name} must be an immutable MappingProxyType")

    if len(routes.ROUTE_MAP) < EXPECTED_MIN_ROUTES:
        errors.append(
            f"Expected at least {EXPECTED_MIN_ROUTES} routes in ROUTE_MAP, found {len(routes.ROUTE_MAP)}",
        )

    # 4. Routing & Mock types
    checks_run.append("routing_invariants")
    send_url = build_endpoint_url(
        "send_v31", *split_endpoint_parts("send_v31"), BASE_URL, "v3", check_deprecation=False
    )
    if "/v3.1/send" not in send_url:
        errors.append(f"Expected /v3.1/send for send_v31, got {send_url!r}")

    errors.extend(
        f"{mock_cls!r} must be a valid type"
        for mock_cls in (MockEndpoint, MockResponse)
        if not isinstance(mock_cls, type)
    )

    return {
        "checks_run": checks_run,
        "passed": not errors,
        "errors": errors,
    }


def _normalize_path_template(path: str) -> str:
    return _PARAM_RE.sub("{}", path)


def _load_openapi_corpus(
    specs_dir: Path,
) -> tuple[dict[str, dict[str, int]], dict[str, set[str]]]:
    per_file: dict[str, dict[str, int]] = {}
    unique_paths: dict[str, set[str]] = {}
    resolved_files, missing_files = _resolve_spec_files(specs_dir)
    if missing_files:
        msg = f"Missing OpenAPI spec files in {specs_dir}: {missing_files}"
        raise FileNotFoundError(msg)
    for spec_path in resolved_files:
        payload = json.loads(spec_path.read_text(encoding="utf-8"))
        paths_obj = payload.get("paths", {})
        file_ops = 0
        for path, item in paths_obj.items():
            if not isinstance(item, dict):
                continue
            methods = {m.upper() for m in item if m.lower() in HTTP_METHODS}
            file_ops += len(methods)
            unique_paths.setdefault(path, set()).update(methods)
        per_file[spec_path.name] = {"paths": len(paths_obj), "ops": file_ops}
    return per_file, unique_paths


def verify_openapi_specs(specs_dir: Path) -> dict[str, Any]:
    """Parse Mailjet OpenAPI JSON specs in ``specs_dir`` and verify 100% route coverage.

    Args:
        specs_dir: Directory containing ``openapi-mailjet.json`` and ``openapi-passport.json``.

    Returns:
        dict[str, Any]: Detailed spec counts, coverage totals, and any uncovered errors.
    """
    per_file, unique_paths = _load_openapi_corpus(specs_dir)
    normalized_routes = {_normalize_path_template(r.path) for r in routes.ROUTE_MAP.values()}

    covered = 0
    uncovered_paths: list[str] = []
    for path in sorted(unique_paths):
        parts = path.lstrip("/").split("/", 1)
        rel = parts[1] if len(parts) > 1 else parts[0]
        norm = _normalize_path_template(rel)
        base_norm = norm.rsplit("/{}", 1)[0] if norm.endswith("/{}") else norm
        if norm in normalized_routes or base_norm in normalized_routes:
            covered += 1
        else:
            uncovered_paths.append(path)

    unique_path_count = len(unique_paths)
    unique_op_count = sum(len(methods) for methods in unique_paths.values())

    errors: list[str] = []
    if unique_path_count < EXPECTED_UNIQUE_PATHS:
        errors.append(
            f"Expected at least {EXPECTED_UNIQUE_PATHS} unique OpenAPI paths, found {unique_path_count}",
        )
    if uncovered_paths:
        errors.append(f"Uncovered OpenAPI paths: {uncovered_paths}")

    return {
        "status": "verified" if not errors else "failed",
        "specs_dir": str(specs_dir),
        "files": per_file,
        "unique_paths": unique_path_count,
        "unique_operations": unique_op_count,
        "covered_paths": covered,
        "uncovered_paths": uncovered_paths,
        "errors": errors,
    }


def run_verification(
    *,
    specs_dir: Path | None = None,
    allow_missing_specs: bool = False,
) -> tuple[int, dict[str, Any]]:
    """Run built-in manifest, SemVer invariants, and optional full OpenAPI spec verification.

    Args:
        specs_dir: Optional directory containing OpenAPI JSON specs.
        allow_missing_specs: If True, do not fail when OpenAPI spec files are absent.

    Returns:
        tuple[int, dict[str, Any]]: Process exit code (`0` on success, `1` on failure) and report dict.
    """
    resolved_dir = _resolve_specs_dir(specs_dir)
    _resolved_files, missing_files = _resolve_spec_files(resolved_dir)

    manifest_report = verify_builtin_manifest()
    semver_report = verify_semver_invariants()

    if missing_files:
        specs_report: dict[str, Any] = {
            "status": "skipped_missing" if allow_missing_specs else "missing_error",
            "specs_dir": str(resolved_dir),
            "missing_files": missing_files,
            "errors": (
                []
                if allow_missing_specs
                else [
                    (
                        f"Missing OpenAPI spec files in {resolved_dir}: {missing_files}. "
                        "Pass --allow-missing-specs to verify built-in manifest only."
                    ),
                ]
            ),
        }
    else:
        specs_report = verify_openapi_specs(resolved_dir)

    all_errors = list(manifest_report["errors"]) + list(semver_report["errors"]) + list(specs_report["errors"])
    ok = not all_errors
    report: dict[str, Any] = {
        "ok": ok,
        "allow_missing_specs": allow_missing_specs,
        "builtin_manifest": manifest_report,
        "semver_invariants": semver_report,
        "openapi_specs": specs_report,
    }
    return (0 if ok else 1), report


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for OpenAPI parity and SemVer verification.

    Returns:
        int: Process exit code (`0` on pass, `1` on failure).
    """
    parser = argparse.ArgumentParser(
        description="Verify Mailjet SDK OpenAPI route parity and SemVer invariants.",
    )
    parser.add_argument(
        "--spec-dir",
        "--specs-dir",
        dest="specs_dir",
        type=Path,
        default=None,
        help="Path to directory containing Mailjet OpenAPI JSON specifications.",
    )
    parser.add_argument(
        "--allow-missing-specs",
        action="store_true",
        help="Allow missing external OpenAPI spec files (still verifies built-in manifest & SemVer).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="emit_json",
        help="Emit machine-readable JSON verification report.",
    )
    args = parser.parse_args(argv)

    exit_code, report = run_verification(
        specs_dir=args.specs_dir,
        allow_missing_specs=bool(args.allow_missing_specs),
    )

    if args.emit_json:
        sys.stdout.write(json.dumps(report, indent=2) + "\n")
    else:
        manifest = report["builtin_manifest"]
        semver = report["semver_invariants"]
        specs = report["openapi_specs"]
        sys.stdout.write(
            f"Built-in manifest: {manifest['passed']}/{manifest['total_probes']} passed "
            f"(versions: {', '.join(manifest['versions_covered'])})\n",
        )
        sys.stdout.write(
            f"SemVer invariants: {'PASS' if semver['passed'] else 'FAIL'} ({len(semver['checks_run'])} checks)\n",
        )
        if specs["status"] == "verified":
            sys.stdout.write(
                f"OpenAPI specs: {specs['unique_paths']} unique paths / "
                f"{specs['unique_operations']} ops "
                f"(covered={specs['covered_paths']}, "
                f"uncovered={len(specs['uncovered_paths'])})\n",
            )
        else:
            sys.stdout.write(f"OpenAPI specs: {specs['status']} ({specs['specs_dir']})\n")
        for err in manifest["errors"] + semver["errors"] + specs.get("errors", []):
            sys.stderr.write(f"ERROR: {err}\n")

    return exit_code


if __name__ == "__main__":
    sys.exit(main())
