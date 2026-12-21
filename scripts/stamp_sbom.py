"""Stamp CycloneDX SBOM root component metadata and validate OpenVEX v0.2.0 attestations."""

from __future__ import annotations

import argparse
import importlib.util
import json
import re
import sys
import tomllib
from pathlib import Path
from typing import Any, Final


REPO_ROOT: Final[Path] = Path(__file__).resolve().parent.parent
DEFAULT_PACKAGE_NAME: Final[str] = "mailjet-rest"
OPENVEX_CONTEXT: Final[str] = "https://openvex.dev/ns/v0.2.0"
MIN_SAFE_ORJSON: Final[tuple[int, int, int]] = (3, 13, 1)
REQUIRED_ALIASES: Final[frozenset[str]] = frozenset(
    {"PYSEC-2026-4403", "PYSEC-2026-4404", "PYSEC-2026-4405", "PYSEC-2026-4406"}
)
VALID_JUSTIFICATIONS: Final[frozenset[str]] = frozenset(
    {
        "component_not_present",
        "vulnerable_code_not_present",
        "vulnerable_code_not_in_execute_path",
        "vulnerable_code_cannot_be_controlled_by_adversary",
        "inline_mitigations_already_exist",
    }
)
_PEP440_RE: Final[re.Pattern[str]] = re.compile(r"^([0-9]+)\.([0-9]+)\.([0-9]+)(.*)$")
_FLOOR_RE: Final[re.Pattern[str]] = re.compile(r"MIN_SAFE_ORJSON_VERSION[^=]*=\s*\((\d+),\s*(\d+),\s*(\d+)\)")


def _require_non_empty(value: str, flag_name: str) -> str:
    cleaned = value.strip()
    if not cleaned:
        msg = f"{flag_name} must be a non-empty string."
        raise ValueError(msg)
    return cleaned


def is_safe_orjson_version(raw: str) -> bool:
    """Return True only when *raw* is a final PEP 440 version >= 3.13.1.

    Returns:
        bool: ``True`` if the parsed version is ``>= 3.13.1`` and not a pre-release/dev build.
    """
    match = _PEP440_RE.fullmatch(raw.strip())
    if match is None:
        return False
    ver = (int(match.group(1)), int(match.group(2)), int(match.group(3)))
    suffix = match.group(4)
    if ver < MIN_SAFE_ORJSON:
        return False
    return not (ver == MIN_SAFE_ORJSON and suffix and not suffix.startswith(("+", ".post")))


def _statement_covers_orjson(stmt: dict[str, Any]) -> bool:
    vuln = stmt.get("vulnerability")
    if not isinstance(vuln, dict) or vuln.get("name") != "CERT-VU-691395":
        return False
    aliases = set(vuln.get("aliases") or ())
    if not REQUIRED_ALIASES.issubset(aliases):
        return False
    products = stmt.get("products")
    if not isinstance(products, list):
        return False
    return any(
        isinstance(prod, dict)
        and any(
            isinstance(sub, dict) and sub.get("@id") == "pkg:pypi/orjson" for sub in prod.get("subcomponents") or ()
        )
        for prod in products
    )


def _validate_statement(stmt: Any, vex_path: Path) -> str | None:
    if not isinstance(stmt, dict):
        msg = f"OpenVEX statement in {vex_path} must be a JSON object."
        raise TypeError(msg)
    status = stmt.get("status")
    if status in {"affected", "under_investigation"} or status not in {"not_affected", "fixed"}:
        msg = f"Rejected OpenVEX statement status {status!r} in {vex_path}."
        raise ValueError(msg)
    if status == "not_affected" and (
        stmt.get("justification") not in VALID_JUSTIFICATIONS or not str(stmt.get("impact_statement", "")).strip()
    ):
        msg = f"OpenVEX 'not_affected' statement in {vex_path} requires valid justification and impact_statement."
        raise ValueError(msg)
    return str(status) if _statement_covers_orjson(stmt) else None


def _check_sbom_orjson(sbom_doc: dict[str, Any]) -> None:
    for comp in sbom_doc.get("components") or ():
        if not isinstance(comp, dict):
            continue
        is_orjson = comp.get("name") == "orjson" or str(comp.get("purl", "")).startswith("pkg:pypi/orjson")
        if is_orjson and not is_safe_orjson_version(str(comp.get("version", ""))):
            msg = f"SBOM contains unmitigated unsafe orjson version {comp.get('version')!r}."
            raise ValueError(msg)


def validate_openvex(vex_path: Path, sbom_doc: dict[str, Any] | None = None) -> dict[str, Any]:
    """Validate an OpenVEX v0.2.0 document and optionally cross-check a CycloneDX SBOM.

    Returns:
        dict[str, Any]: Parsed OpenVEX JSON document.

    Raises:
        ValueError: If OpenVEX schema, status, justification, or SBOM cross-check fails.
    """
    doc: Any = json.loads(vex_path.resolve().read_text(encoding="utf-8"))
    if not isinstance(doc, dict) or doc.get("@context") != OPENVEX_CONTEXT:
        msg = f"OpenVEX {vex_path} must be a JSON object with @context {OPENVEX_CONTEXT!r}."
        raise ValueError(msg)
    statements = doc.get("statements")
    if not isinstance(statements, list) or not statements:
        msg = f"OpenVEX {vex_path} must define a non-empty 'statements' list."
        raise ValueError(msg)

    statuses = {s for stmt in statements if (s := _validate_statement(stmt, vex_path)) is not None}
    if not statuses:
        msg = f"OpenVEX {vex_path} lacks CERT-VU-691395 / PYSEC-2026-4403..4406 coverage for pkg:pypi/orjson."
        raise ValueError(msg)
    if sbom_doc is not None and "not_affected" not in statuses:
        _check_sbom_orjson(sbom_doc)
    return doc


def check_quarantine_parity(repo_root: Path = REPO_ROOT) -> None:
    """Verify pyproject.toml speedups=[] and mailjet_rest/_json.py >= (3, 13, 1) parity.

    Raises:
        ValueError: If ``speedups`` is non-empty or ``MIN_SAFE_ORJSON_VERSION`` is below ``(3, 13, 1)``.
    """
    pyproject = tomllib.loads((repo_root / "pyproject.toml").read_text(encoding="utf-8"))
    speedups = pyproject.get("project", {}).get("optional-dependencies", {}).get("speedups")
    if speedups != []:
        msg = f"pyproject.toml optional-dependencies.speedups must be [], got {speedups!r}."
        raise ValueError(msg)
    json_path = repo_root / "mailjet_rest" / "_json.py"
    if not json_path.is_file() and repo_root == REPO_ROOT:
        spec = importlib.util.find_spec("mailjet_rest._json")
        if spec is not None and spec.origin is not None:
            json_path = Path(spec.origin).resolve()
    json_src = json_path.read_text(encoding="utf-8")
    match = _FLOOR_RE.search(json_src)
    if match is None or (int(match.group(1)), int(match.group(2)), int(match.group(3))) < MIN_SAFE_ORJSON:
        msg = "mailjet_rest/_json.py must enforce MIN_SAFE_ORJSON_VERSION >= (3, 13, 1)."
        raise ValueError(msg)


def stamp_sbom(
    sbom_path: Path,
    *,
    version: str,
    name: str = DEFAULT_PACKAGE_NAME,
    purl: str | None = None,
) -> dict[str, Any]:
    """Update CycloneDX SBOM ``metadata.component`` with ``name``, ``version``, and ``purl``.

    Args:
        sbom_path: Path to the CycloneDX JSON SBOM file on disk.
        version: Package version string to stamp into ``metadata.component.version``.
        name: Package distribution name to stamp into ``metadata.component.name``.
        purl: Explicit Package URL (`pkg:pypi/...`); defaults to ``pkg:pypi/{name}@{version}``.

    Returns:
        dict[str, Any]: Updated CycloneDX SBOM JSON document.

    Raises:
        TypeError: If SBOM root, ``metadata``, or ``metadata.component`` is not a JSON object.
    """
    clean_name = _require_non_empty(name, "--name")
    clean_version = _require_non_empty(version, "--version")
    resolved_purl = _require_non_empty(purl, "--purl") if purl is not None else f"pkg:pypi/{clean_name}@{clean_version}"

    resolved_path = sbom_path.resolve()
    doc: Any = json.loads(resolved_path.read_text(encoding="utf-8"))
    if not isinstance(doc, dict):
        msg = f"SBOM root document in {sbom_path} must be a JSON object."
        raise TypeError(msg)

    metadata = doc.setdefault("metadata", {})
    if not isinstance(metadata, dict):
        msg = f"SBOM 'metadata' field in {sbom_path} must be a JSON object."
        raise TypeError(msg)

    component = metadata.setdefault("component", {})
    if not isinstance(component, dict):
        msg = f"SBOM 'metadata.component' field in {sbom_path} must be a JSON object."
        raise TypeError(msg)

    component["name"] = clean_name
    component["version"] = clean_version
    component["purl"] = resolved_purl
    resolved_path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    return doc


def _load_sbom_json(sbom_path: Path) -> dict[str, Any]:
    loaded: Any = json.loads(sbom_path.resolve().read_text(encoding="utf-8"))
    if not isinstance(loaded, dict):
        msg = f"SBOM root document in {sbom_path} must be a JSON object."
        raise TypeError(msg)
    return loaded


def _run_cli(args: argparse.Namespace) -> None:
    sbom_doc: dict[str, Any] | None = None
    if args.sbom is not None:
        sbom_doc = (
            stamp_sbom(
                args.sbom,
                version=str(args.version),
                name=str(args.name),
                purl=str(args.purl) if args.purl is not None else None,
            )
            if args.version is not None
            else _load_sbom_json(args.sbom)
        )
    if args.vex is not None:
        validate_openvex(args.vex, sbom_doc=sbom_doc)
    if args.check_vex is not None:
        validate_openvex(args.check_vex, sbom_doc=sbom_doc)
        check_quarantine_parity()


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Stamp CycloneDX SBOM metadata and validate OpenVEX v0.2.0 attestations."
    )
    parser.add_argument("--sbom", type=Path, default=None, help="Path to CycloneDX JSON SBOM file.")
    parser.add_argument("--name", default=DEFAULT_PACKAGE_NAME, help=f"Package name (default: {DEFAULT_PACKAGE_NAME}).")
    parser.add_argument(
        "--version", default=None, help="Package version string to stamp into metadata.component.version."
    )
    parser.add_argument("--purl", default=None, help="Package URL (PURL) to stamp into metadata.component.purl.")
    parser.add_argument("--vex", type=Path, default=None, help="Validate OpenVEX v0.2.0 and cross-check --sbom.")
    parser.add_argument("--check-vex", type=Path, default=None, help="Validate OpenVEX v0.2.0 and quarantine parity.")
    return parser


def _parse_and_validate_args(argv: list[str] | None) -> argparse.Namespace:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.sbom is None and args.check_vex is None:
        parser.error("--sbom or --check-vex is required.")
    if args.vex is not None and args.sbom is None:
        parser.error("--vex requires --sbom; use --check-vex for standalone validation.")
    if args.sbom is not None and args.version is None and args.vex is None and args.check_vex is None:
        parser.error("--version is required when stamping --sbom.")
    return args


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for stamping SBOMs and validating OpenVEX attestations.

    Args:
        argv: Optional CLI argument list; defaults to ``sys.argv[1:]``.

    Returns:
        int: Process exit code (``0`` on success, ``1`` on failure).
    """
    args = _parse_and_validate_args(argv)
    try:
        _run_cli(args)
    except (OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
        sys.stderr.write(f"ERROR: {exc}\n")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
