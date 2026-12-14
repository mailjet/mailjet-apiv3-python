"""Per-file branch/statement coverage gate for ``mailjet_rest/``.

Reads ``coverage.json`` (or generates it via ``coverage json`` when ``.coverage``
is present), prints a sorted per-file coverage table, and exits ``1`` if any
module under ``mailjet_rest/`` is below ``--min-coverage`` (default ``93.0``).
"""

from __future__ import annotations

import argparse
import json
import subprocess  # nosec B404  # ruff: ignore[suspicious-subprocess-import]
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Final


REPO_ROOT: Final[Path] = Path(__file__).resolve().parent.parent
DEFAULT_MIN_COVERAGE: Final[float] = 93.0
DEFAULT_COVERAGE_JSON: Final[Path] = REPO_ROOT / "coverage.json"


@dataclass(frozen=True, slots=True)
class FileCoverageRow:
    """Coverage summary for a single source file."""

    path: str
    percent_covered: float
    num_statements: int
    missing_lines: int
    excluded_lines: int
    passed: bool


def _ensure_coverage_json(coverage_json_path: Path, repo_root: Path) -> None:
    resolved_json = coverage_json_path.resolve()
    if resolved_json.is_file():
        return
    dot_cov = repo_root / ".coverage"
    has_parallel_cov = any(repo_root.glob(".coverage.*"))
    if not dot_cov.is_file() and not has_parallel_cov:
        msg = (
            f"Neither {resolved_json} nor {dot_cov} exists. Run pytest with --cov=mailjet_rest --cov-report=json first."
        )
        raise FileNotFoundError(msg)
    if has_parallel_cov:
        subprocess.run(  # nosec B603  # ruff: ignore[subprocess-without-shell-equals-true]
            [sys.executable, "-m", "coverage", "combine"],
            cwd=repo_root,
            check=True,
            timeout=120,
        )
    subprocess.run(  # nosec B603  # ruff: ignore[subprocess-without-shell-equals-true]
        [sys.executable, "-m", "coverage", "json", "-o", str(resolved_json)],
        cwd=repo_root,
        check=True,
        timeout=120,
    )


def _normalize_rel_path(raw_path: str, repo_root: Path) -> str:
    candidate = Path(raw_path)
    if candidate.is_absolute():
        try:
            return candidate.resolve().relative_to(repo_root.resolve()).as_posix()
        except ValueError:
            return candidate.as_posix()
    return raw_path.replace("\\", "/").removeprefix("./")


def evaluate_per_file_coverage(
    coverage_json_path: Path,
    min_coverage: float = DEFAULT_MIN_COVERAGE,
    repo_root: Path = REPO_ROOT,
) -> tuple[bool, list[FileCoverageRow]]:
    """Evaluate per-file coverage against ``min_coverage``.

    Args:
        coverage_json_path: Path to ``coverage.json``.
        min_coverage: Minimum required coverage percentage per file.
        repo_root: Repository root directory.

    Returns:
        tuple[bool, list[FileCoverageRow]]: Overall pass flag and sorted file rows.
    """
    coverage_json_path = coverage_json_path.resolve()
    _ensure_coverage_json(coverage_json_path, repo_root)
    payload: dict[str, Any] = json.loads(coverage_json_path.read_text(encoding="utf-8"))
    files_obj = payload.get("files", {})
    rows: list[FileCoverageRow] = []

    for raw_name, file_data in files_obj.items():
        rel_path = _normalize_rel_path(str(raw_name), repo_root)
        if not rel_path.startswith("mailjet_rest/") or not rel_path.endswith(".py"):
            continue
        summary = file_data.get("summary", {})
        pct = float(summary.get("percent_covered", 0.0))
        rows.append(
            FileCoverageRow(
                path=rel_path,
                percent_covered=pct,
                num_statements=int(summary.get("num_statements", 0)),
                missing_lines=int(summary.get("missing_lines", 0)),
                excluded_lines=int(summary.get("excluded_lines", 0)),
                passed=pct >= min_coverage,
            ),
        )

    rows.sort(key=lambda r: (r.percent_covered, r.path))
    ok = bool(rows) and all(row.passed for row in rows)
    return ok, rows


def _format_table(rows: list[FileCoverageRow], min_coverage: float) -> str:
    lines = [
        f"{'File':<52} {'Cov %':>8} {'Stmts':>7} {'Miss':>6} {'Status':>8}",
        "-" * 85,
    ]
    for row in rows:
        status = "PASS" if row.passed else f"FAIL<{min_coverage:.1f}"
        lines.append(
            f"{row.path:<52} {row.percent_covered:>7.2f}% {row.num_statements:>7} {row.missing_lines:>6} {status:>8}",
        )
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for the per-file coverage gate.

    Args:
        argv: Optional CLI argument vector; defaults to ``sys.argv[1:]``.

    Returns:
        int: Process exit code (``0`` if all files pass, ``1`` otherwise).
    """
    parser = argparse.ArgumentParser(
        description="Enforce minimum per-file coverage across mailjet_rest/ modules.",
    )
    parser.add_argument(
        "--coverage-json",
        type=Path,
        default=DEFAULT_COVERAGE_JSON,
        help="Path to coverage.json (default: coverage.json in repo root).",
    )
    parser.add_argument(
        "--min-coverage",
        type=float,
        default=DEFAULT_MIN_COVERAGE,
        help=f"Minimum required coverage percentage per file (default: {DEFAULT_MIN_COVERAGE}).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="emit_json",
        help="Emit machine-readable JSON report.",
    )
    args = parser.parse_args(argv)

    try:
        ok, rows = evaluate_per_file_coverage(
            coverage_json_path=args.coverage_json,
            min_coverage=float(args.min_coverage),
            repo_root=REPO_ROOT,
        )
    except (
        FileNotFoundError,
        subprocess.CalledProcessError,
        subprocess.TimeoutExpired,
        json.JSONDecodeError,
    ) as exc:
        if args.emit_json:
            sys.stdout.write(json.dumps({"ok": False, "error": str(exc)}, indent=2) + "\n")
        else:
            sys.stderr.write(f"ERROR: {exc}\n")
        return 1

    if args.emit_json:
        payload = {
            "ok": ok,
            "min_coverage": float(args.min_coverage),
            "file_count": len(rows),
            "failing_files": [asdict(r) for r in rows if not r.passed],
            "files": [asdict(r) for r in rows],
        }
        sys.stdout.write(json.dumps(payload, indent=2) + "\n")
    else:
        sys.stdout.write(_format_table(rows, float(args.min_coverage)))
        if not rows:
            sys.stderr.write("ERROR: No mailjet_rest/ Python files found in coverage report.\n")
        elif not ok:
            failing = [r.path for r in rows if not r.passed]
            sys.stderr.write(
                f"Per-file coverage gate FAILED ({len(failing)} files < {args.min_coverage:.2f}%)\n",
            )

    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
