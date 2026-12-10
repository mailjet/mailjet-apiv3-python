"""Mutation testing gate runner using ``mutmut``.

Executes ``mutmut run`` followed by ``mutmut results --all true``, enforces
``--min-kill-rate``, and optionally cleans up ``mutants/`` and ``.mutmut-cache``
in a ``finally`` block when ``--clean`` is passed.
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess  # nosec B404  # ruff: ignore[suspicious-subprocess-import]
import sys
from pathlib import Path
from typing import Any, Final


REPO_ROOT: Final[Path] = Path(__file__).resolve().parent.parent
DEFAULT_MIN_KILL_RATE: Final[float] = 80.0
_STATUS_LINE_RE: Final[re.Pattern[str]] = re.compile(
    r":\s*(killed|survived|timeout|segfault|suspicious|skipped|not[_\s]checked|no tests)\b",
    re.IGNORECASE,
)
_V2_SUMMARY_RE: Final[re.Pattern[str]] = re.compile(
    r"\b(killed|survived|timeout|segfault|suspicious|skipped|not[_\s]checked)\s*[:=]\s*(\d+)",
    re.IGNORECASE,
)


def parse_mutmut_results(output: str) -> dict[str, int]:
    """Parse ``mutmut results`` output (v2 summary or v3 per-mutant lines) into status counts.

    Args:
        output: Stdout text from ``mutmut results``.

    Returns:
        dict[str, int]: Counts keyed by normalized mutant status.
    """
    counts: dict[str, int] = {
        "killed": 0,
        "survived": 0,
        "timeout": 0,
        "segfault": 0,
        "suspicious": 0,
        "skipped": 0,
        "not_checked": 0,
    }
    for line in output.splitlines():
        match = _STATUS_LINE_RE.search(line)
        if match:
            status = match.group(1).lower().replace(" ", "_")
            if status == "no_tests":
                status = "survived"
            counts[status] = counts.get(status, 0) + 1
            continue
        for summary_match in _V2_SUMMARY_RE.finditer(line):
            key = summary_match.group(1).lower().replace(" ", "_")
            counts[key] = counts.get(key, 0) + int(summary_match.group(2))
    return counts


def compute_kill_rate(counts: dict[str, int]) -> float:
    """Compute mutation kill rate percentage from parsed status counts.

    Args:
        counts: Mutant status counts dictionary.

    Returns:
        float: Kill rate percentage in ``[0.0, 100.0]``.
    """
    killed_equiv = counts.get("killed", 0) + counts.get("timeout", 0) + counts.get("segfault", 0)
    tested_total = killed_equiv + counts.get("survived", 0) + counts.get("suspicious", 0)
    if tested_total == 0:
        return 0.0
    return (killed_equiv / tested_total) * 100.0


def _cleanup_mutmut_artifacts(repo_root: Path) -> None:
    shutil.rmtree(repo_root / "mutants", ignore_errors=True)
    (repo_root / ".mutmut-cache").unlink(missing_ok=True)


def run_mutmut_gate(
    *,
    min_kill_rate: float = DEFAULT_MIN_KILL_RATE,
    clean: bool = False,
    max_children: int | None = None,
    paths_to_mutate: list[str] | None = None,
    repo_root: Path = REPO_ROOT,
) -> tuple[int, dict[str, Any]]:
    """Run mutmut and evaluate the kill rate gate.

    Args:
        min_kill_rate: Minimum required kill rate percentage.
        clean: Whether to remove ``mutants/`` and ``.mutmut-cache`` in ``finally``.
        max_children: Optional ``--max-children`` worker count passed to ``mutmut run``.
        paths_to_mutate: Optional path filter arguments passed to ``mutmut run``.
        repo_root: Repository root directory.

    Returns:
        tuple[int, dict[str, Any]]: Exit code (``0`` on pass, ``1`` on failure) and report.
    """
    run_cmd = [sys.executable, "-m", "mutmut", "run"]
    if max_children is not None:
        run_cmd.extend(["--max-children", str(max_children)])
    if paths_to_mutate:
        run_cmd.extend(paths_to_mutate)

    try:
        run_proc = subprocess.run(  # nosec B603  # ruff: ignore[subprocess-without-shell-equals-true]
            run_cmd,
            cwd=repo_root,
            capture_output=True,
            text=True,
            check=False,
            timeout=600,
        )
        results_proc = subprocess.run(  # nosec B603  # ruff: ignore[subprocess-without-shell-equals-true]
            [sys.executable, "-m", "mutmut", "results", "--all", "true"],
            cwd=repo_root,
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        )
        if results_proc.returncode != 0 and not results_proc.stdout.strip():
            results_proc = subprocess.run(  # nosec B603  # ruff: ignore[subprocess-without-shell-equals-true]
                [sys.executable, "-m", "mutmut", "results"],
                cwd=repo_root,
                capture_output=True,
                text=True,
                check=False,
                timeout=60,
            )
        counts = parse_mutmut_results(results_proc.stdout)
        kill_rate = compute_kill_rate(counts)
        tested_total = (
            counts["killed"] + counts["timeout"] + counts["segfault"] + counts["survived"] + counts["suspicious"]
        )
        ok = kill_rate >= min_kill_rate and tested_total > 0
        stderr_msg = "\n".join(part.strip() for part in (run_proc.stderr, results_proc.stderr) if part and part.strip())
        report: dict[str, Any] = {
            "ok": ok,
            "min_kill_rate": min_kill_rate,
            "kill_rate": round(kill_rate, 2),
            "counts": counts,
            "mutmut_run_returncode": run_proc.returncode,
            "mutmut_results_returncode": results_proc.returncode,
            "stderr": stderr_msg,
        }
        return (0 if ok else 1), report
    finally:
        if clean:
            _cleanup_mutmut_artifacts(repo_root)


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for the mutmut mutation testing gate.

    Returns:
        int: Process exit code (``0`` on pass, ``1`` on fail).
    """
    parser = argparse.ArgumentParser(
        description="Run mutmut mutation testing gate and enforce minimum kill rate.",
    )
    parser.add_argument(
        "--min-kill-rate",
        type=float,
        default=DEFAULT_MIN_KILL_RATE,
        help=f"Minimum required mutation kill rate percentage (default: {DEFAULT_MIN_KILL_RATE}).",
    )
    parser.add_argument(
        "--max-children",
        type=int,
        default=None,
        help="Maximum parallel worker processes for mutmut run.",
    )
    parser.add_argument(
        "--paths",
        nargs="+",
        default=None,
        help="Optional module/path filters passed to mutmut run.",
    )
    parser.add_argument(
        "--clean",
        action="store_true",
        help="Remove mutants/ and .mutmut-cache after running.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="emit_json",
        help="Emit machine-readable JSON report.",
    )
    args = parser.parse_args(argv)

    exit_code, report = run_mutmut_gate(
        min_kill_rate=float(args.min_kill_rate),
        clean=bool(args.clean),
        max_children=args.max_children,
        paths_to_mutate=args.paths,
    )
    if exit_code != 0 and report.get("stderr"):
        sys.stderr.write(f"{report['stderr']}\n")

    if args.emit_json:
        sys.stdout.write(json.dumps(report, indent=2) + "\n")
    else:
        counts = report["counts"]
        sys.stdout.write(
            f"Mutmut kill rate: {report['kill_rate']:.2f}% "
            f"(min={report['min_kill_rate']:.2f}%, "
            f"killed={counts['killed']}, survived={counts['survived']}, "
            f"timeout={counts['timeout']}, segfault={counts['segfault']})\n",
        )
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
