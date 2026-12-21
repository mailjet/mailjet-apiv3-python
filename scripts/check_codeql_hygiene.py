"""Static AST hygiene & OpenSSF Scorecard Pinned-Dependencies gate.

Scans ``mailjet_rest/``, ``scripts/``, and ``tests/`` for common CodeQL Python
anti-patterns and checks ``.clusterfuzzlite/`` for pinned dependencies.
"""

from __future__ import annotations

import argparse
import ast
import json
import operator
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Final


REPO_ROOT: Final[Path] = Path(__file__).resolve().parent.parent
DEFAULT_SCAN_DIRS: Final[tuple[str, ...]] = ("mailjet_rest", "scripts", "tests", "samples")
_ALLOWED_UNUSED_GLOBALS: Final[frozenset[str]] = frozenset({"__all__", "pytestmark", "_"})
_TERMINAL_STMTS: Final[tuple[type[ast.AST], ...]] = (
    ast.Return,
    ast.Raise,
    ast.Break,
    ast.Continue,
)
_POLY_REDOS_RE: Final[re.Pattern[str]] = re.compile(
    r"\[\^([^\]]+)\][+*].*\[\^\1\][+*]",
)
_DOCKER_FROM_PINNED_RE: Final[re.Pattern[str]] = re.compile(
    r"^FROM\s+\S+@sha256:[0-9a-f]{64}(?:\s|$)",
    re.IGNORECASE,
)
_REQ_PINNED_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9._-]+==[^\s\\]+")
_REQ_HASH_RE: Final[re.Pattern[str]] = re.compile(r"--hash=sha256:[0-9a-f]{64}")


@dataclass(frozen=True, slots=True)
class HygieneFinding:
    """Single static hygiene or pinned-dependency violation."""

    rule: str
    path: str
    line: int
    message: str


def _iter_python_files(root: Path, dirs: tuple[str, ...]) -> list[Path]:
    files: list[Path] = []
    for rel in dirs:
        target = root / rel
        if target.is_file() and target.suffix == ".py":
            files.append(target)
            continue
        if not target.is_dir():
            continue
        files.extend(
            sorted(p for p in target.rglob("*.py") if "__pycache__" not in p.parts and "mutants" not in p.parts),
        )
    return files


def _collect_imports(
    tree: ast.AST,
) -> tuple[dict[str, int], dict[str, int], dict[str, int]]:
    direct_imports: dict[str, int] = {}
    from_modules: dict[str, int] = {}
    from_submodules: dict[str, int] = {}

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                direct_imports.setdefault(alias.name, node.lineno)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            from_modules.setdefault(node.module, node.lineno)
            for alias in node.names:
                if alias.name != "*":
                    from_submodules.setdefault(f"{node.module}.{alias.name}", node.lineno)
    return direct_imports, from_modules, from_submodules


def _check_import_and_import_from(
    tree: ast.AST,
    rel_path: str,
) -> list[HygieneFinding]:
    direct_imports, from_modules, from_submodules = _collect_imports(tree)
    findings: list[HygieneFinding] = [
        HygieneFinding(
            rule="py/import-and-import-from",
            path=rel_path,
            line=lineno,
            message=f"Module '{mod}' is imported with both 'import' and 'from ... import'",
        )
        for mod, lineno in sorted(direct_imports.items())
        if mod in from_modules
    ]
    findings.extend(
        HygieneFinding(
            rule="py/import-and-import-from",
            path=rel_path,
            line=lineno,
            message=(
                f"Submodule '{submod}' is imported via both 'from pkg import submod' and 'from {submod} import ...'"
            ),
        )
        for submod, lineno in sorted(from_submodules.items())
        if submod in from_modules
    )
    return findings


def _collect_all_exports(tree: ast.Module) -> set[str]:
    exports: set[str] = set()
    for stmt in tree.body:
        if not isinstance(stmt, ast.Assign) or not isinstance(
            stmt.value,
            (ast.List, ast.Tuple, ast.Set),
        ):
            continue
        is_all = any(isinstance(t, ast.Name) and t.id == "__all__" for t in stmt.targets)
        if not is_all:
            continue
        exports.update(
            elt.value for elt in stmt.value.elts if isinstance(elt, ast.Constant) and isinstance(elt.value, str)
        )
    return exports


def _collect_module_assignments(tree: ast.Module) -> dict[str, int]:
    assigned: dict[str, int] = {}
    for stmt in tree.body:
        if isinstance(stmt, ast.Assign):
            for target in stmt.targets:
                if isinstance(target, ast.Name):
                    assigned.setdefault(target.id, stmt.lineno)
        elif isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name) and stmt.value is not None:
            assigned.setdefault(stmt.target.id, stmt.lineno)
    return assigned


def _check_unused_globals(
    tree: ast.Module,
    rel_path: str,
) -> list[HygieneFinding]:
    if Path(rel_path).name == "__init__.py":
        return []
    exports = _collect_all_exports(tree)
    assigned = _collect_module_assignments(tree)
    used_names = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load)}

    findings: list[HygieneFinding] = []
    for name, lineno in sorted(assigned.items(), key=operator.itemgetter(1)):
        if name in _ALLOWED_UNUSED_GLOBALS or (name.startswith("__") and name.endswith("__")) or name in exports:
            continue
        # Only flag private/internal module globals (starting with '_') to avoid
        # false positives on public constants imported by external callers/tests.
        if name.startswith("_") and name not in used_names:
            findings.append(
                HygieneFinding(
                    rule="py/unused-global-variable",
                    path=rel_path,
                    line=lineno,
                    message=f"Unused module-level variable '{name}'",
                ),
            )
    return findings


def _is_type_checking_test(test: ast.expr) -> bool:
    return (isinstance(test, ast.Name) and test.id == "TYPE_CHECKING") or (
        isinstance(test, ast.Attribute) and test.attr == "TYPE_CHECKING"
    )


def _import_lines_in(nodes: list[ast.stmt]) -> set[int]:
    return {sub.lineno for stmt in nodes for sub in ast.walk(stmt) if isinstance(sub, (ast.Import, ast.ImportFrom))}


def _collect_type_checking_lines(tree: ast.AST) -> set[int]:
    skip_lines: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.If, ast.Try)):
            is_import_guard = (isinstance(node, ast.If) and _is_type_checking_test(node.test)) or (
                isinstance(node, ast.Try)
                and any(
                    isinstance(h.type, ast.Name) and h.type.id in {"ImportError", "ModuleNotFoundError"}
                    for h in node.handlers
                )
            )
            if is_import_guard:
                skip_lines.update(_import_lines_in(node.body))
    return skip_lines


def _check_unused_imports(
    tree: ast.Module,
    lines: list[str],
    rel_path: str,
) -> list[HygieneFinding]:
    if Path(rel_path).name == "__init__.py":
        return []
    exports = _collect_all_exports(tree)
    skip_lines = _collect_type_checking_lines(tree)
    used_names = {node.id for node in ast.walk(tree) if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load)}
    is_non_test = not rel_path.startswith("tests/")
    findings: list[HygieneFinding] = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.Import, ast.ImportFrom)):
            continue
        if node.lineno in skip_lines:
            continue
        if isinstance(node, ast.ImportFrom) and node.module == "__future__":
            continue
        line_text = lines[node.lineno - 1] if 0 < node.lineno <= len(lines) else ""
        if "noqa" in line_text or "F401" in line_text or (not is_non_test and "unused-import" in line_text):
            continue
        for alias in node.names:
            if alias.name == "*":
                continue
            bound = alias.asname or alias.name.split(".")[0]
            should_check = bound != "_" if is_non_test else not bound.startswith("_")
            if bound not in used_names and bound not in exports and should_check:
                findings.append(
                    HygieneFinding(
                        rule="py/unused-import",
                        path=rel_path,
                        line=node.lineno,
                        message=f"Unused import '{bound}'",
                    ),
                )
    return findings


def _check_empty_except(
    tree: ast.AST,
    lines: list[str],
    rel_path: str,
) -> list[HygieneFinding]:
    findings: list[HygieneFinding] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.ExceptHandler):
            continue
        if len(node.body) == 1 and isinstance(node.body[0], ast.Pass):
            start = max(0, node.lineno - 1)
            end = min(len(lines), node.body[0].lineno)
            has_comment = any("#" in lines[idx] for idx in range(start, end))
            if not has_comment:
                findings.append(
                    HygieneFinding(
                        rule="py/empty-except",
                        path=rel_path,
                        line=node.lineno,
                        message="Commentless 'except ...: pass' block",
                    ),
                )
    return findings


def _contains_call_or_await(node: ast.AST) -> bool:
    return any(isinstance(sub, (ast.Call, ast.Await)) for sub in ast.walk(node))


def _contains_delete_call(node: ast.AST) -> bool:
    for sub in ast.walk(node):
        if isinstance(sub, ast.Call) and isinstance(sub.func, ast.Attribute) and sub.func.attr == "delete":
            return True
    return False


def _check_asserts_side_effect(
    tree: ast.AST,
    rel_path: str,
) -> list[HygieneFinding]:
    findings: list[HygieneFinding] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Try):
            for final_stmt in node.finalbody:
                findings.extend(
                    HygieneFinding(
                        rule="py/asserts-side-effect",
                        path=rel_path,
                        line=sub.lineno,
                        message="Call or await inside assert in 'finally' block",
                    )
                    for sub in ast.walk(final_stmt)
                    if isinstance(sub, ast.Assert) and _contains_call_or_await(sub.test)
                )
        elif isinstance(node, ast.Assert) and _contains_delete_call(node.test):
            findings.append(
                HygieneFinding(
                    rule="py/asserts-side-effect",
                    path=rel_path,
                    line=node.lineno,
                    message="'.delete(...)' call with side effect inside assert",
                ),
            )
    return findings


_COMMON_BAD_EXCS: Final[frozenset[str]] = frozenset(
    {"RuntimeError", "AttributeError", "LookupError", "KeyError", "IndexError"},
)
_SPECIAL_METHOD_GROUPS: Final[tuple[tuple[tuple[str, ...], frozenset[str], str], ...]] = (
    (
        ("__getattribute__", "__getattr__", "__setattr__", "__delattr__"),
        frozenset({"RuntimeError", "LookupError", "KeyError", "IndexError"}),
        "AttributeError/TypeError",
    ),
    (
        ("__getitem__", "__setitem__", "__delitem__"),
        frozenset({"RuntimeError", "AttributeError"}),
        "KeyError/IndexError/TypeError",
    ),
    (("__iter__", "__aiter__"), _COMMON_BAD_EXCS, "TypeError/NotImplementedError"),
    (("__next__",), _COMMON_BAD_EXCS, "StopIteration/TypeError"),
    (("__anext__",), _COMMON_BAD_EXCS, "StopAsyncIteration/TypeError"),
    (
        (
            "__len__",
            "__bool__",
            "__hash__",
            "__contains__",
            "__int__",
            "__float__",
            "__complex__",
            "__index__",
        ),
        _COMMON_BAD_EXCS,
        "TypeError/ValueError/OverflowError",
    ),
)
_SPECIAL_METHOD_DISALLOWED_EXCS: Final[dict[str, tuple[frozenset[str], str]]] = {
    name: (disallowed, expected) for names, disallowed, expected in _SPECIAL_METHOD_GROUPS for name in names
}


def _iter_direct_raises_in_func(
    func_node: ast.FunctionDef | ast.AsyncFunctionDef,
) -> list[ast.Raise]:
    raises: list[ast.Raise] = []
    stack: list[ast.AST] = list(func_node.body)
    while stack:
        current = stack.pop()
        if isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        if isinstance(current, ast.Raise):
            raises.append(current)
        stack.extend(ast.iter_child_nodes(current))
    return raises


def _raised_exception_name(raise_node: ast.Raise) -> str | None:
    target = raise_node.exc.func if isinstance(raise_node.exc, ast.Call) else raise_node.exc
    if isinstance(target, ast.Name):
        return target.id
    if isinstance(target, ast.Attribute):
        return target.attr
    return None


def _check_special_method_raise(
    tree: ast.AST,
    rel_path: str,
) -> list[HygieneFinding]:
    findings: list[HygieneFinding] = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        rule_spec = _SPECIAL_METHOD_DISALLOWED_EXCS.get(node.name)
        if rule_spec is None:
            continue
        disallowed, expected = rule_spec
        for raise_node in _iter_direct_raises_in_func(node):
            exc_name = _raised_exception_name(raise_node)
            if exc_name in disallowed:
                findings.append(
                    HygieneFinding(
                        rule="py/unexpected-raise-in-special-method",
                        path=rel_path,
                        line=raise_node.lineno,
                        message=f"{node.name} raises {exc_name} instead of {expected}",
                    ),
                )
    return findings


def _check_identical_comparisons_and_const_ifexp(
    tree: ast.AST,
    rel_path: str,
) -> list[HygieneFinding]:
    findings: list[HygieneFinding] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Compare):
            left_dump = ast.dump(node.left, include_attributes=False)
            for comp in node.comparators:
                if ast.dump(comp, include_attributes=False) == left_dump:
                    findings.append(
                        HygieneFinding(
                            rule="py/comparison-of-identical-expressions",
                            path=rel_path,
                            line=node.lineno,
                            message="Comparison of identical expressions",
                        ),
                    )
                    break
        elif isinstance(node, ast.IfExp) and isinstance(node.test, ast.Constant):
            findings.append(
                HygieneFinding(
                    rule="py/constant-conditional-expression",
                    path=rel_path,
                    line=node.lineno,
                    message="Conditional expression with constant test",
                ),
            )
    return findings


def _scan_stmt_block_unreachable(
    stmts: list[ast.stmt],
    rel_path: str,
    findings: list[HygieneFinding],
) -> None:
    for idx, stmt in enumerate(stmts):
        if isinstance(stmt, _TERMINAL_STMTS) and idx + 1 < len(stmts):
            next_stmt = stmts[idx + 1]
            findings.append(
                HygieneFinding(
                    rule="py/unreachable-statement",
                    path=rel_path,
                    line=next_stmt.lineno,
                    message="Unreachable statement after unconditional return/raise/break/continue",
                ),
            )
            break
        for child_field in ("body", "orelse", "finalbody"):
            child = getattr(stmt, child_field, None)
            if isinstance(child, list):
                _scan_stmt_block_unreachable(child, rel_path, findings)
        if isinstance(stmt, ast.Try):
            for handler in stmt.handlers:
                _scan_stmt_block_unreachable(handler.body, rel_path, findings)


def _check_polynomial_redos(
    tree: ast.AST,
    rel_path: str,
) -> list[HygieneFinding]:
    findings: list[HygieneFinding] = []
    regex_funcs = frozenset({"compile", "search", "match", "fullmatch", "sub", "findall"})
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        is_re_call = (
            isinstance(node.func, ast.Attribute)
            and node.func.attr in regex_funcs
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "re"
        )
        if not is_re_call or not node.args:
            continue
        first_arg = node.args[0]
        if (
            isinstance(first_arg, ast.Constant)
            and isinstance(first_arg.value, str)
            and _POLY_REDOS_RE.search(first_arg.value)
        ):
            findings.append(
                HygieneFinding(
                    rule="py/polynomial-redos",
                    path=rel_path,
                    line=node.lineno,
                    message="Potential polynomial ReDoS from overlapping negated char classes",
                ),
            )
    return findings


def _check_cfl_dockerfile(dockerfile: Path) -> list[HygieneFinding]:
    if not dockerfile.is_file():
        return []
    findings: list[HygieneFinding] = []
    for idx, line in enumerate(dockerfile.read_text(encoding="utf-8").splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.upper().startswith("FROM ") and not _DOCKER_FROM_PINNED_RE.match(stripped):
            findings.append(
                HygieneFinding(
                    rule="scorecard/pinned-dependencies",
                    path=".clusterfuzzlite/Dockerfile",
                    line=idx,
                    message="Dockerfile FROM image must be pinned by @sha256 digest",
                ),
            )
        if "pip" in stripped and "install" in stripped and "--require-hashes" not in stripped:
            findings.append(
                HygieneFinding(
                    rule="scorecard/pinned-dependencies",
                    path=".clusterfuzzlite/Dockerfile",
                    line=idx,
                    message="pip install in Dockerfile must use --require-hashes",
                ),
            )
    return findings


def _check_cfl_requirements(reqs: Path) -> list[HygieneFinding]:
    if not reqs.is_file():
        return []
    joined = reqs.read_text(encoding="utf-8").replace("\\\n", " ")
    return [
        HygieneFinding(
            rule="scorecard/pinned-dependencies",
            path=".clusterfuzzlite/requirements.txt",
            line=idx,
            message="ClusterFuzzLite requirement must be exact-pinned with --hash=sha256",
        )
        for idx, line in enumerate(joined.splitlines(), start=1)
        if (stripped := line.strip())
        and not stripped.startswith("#")
        and (not _REQ_PINNED_RE.match(stripped) or not _REQ_HASH_RE.search(stripped))
    ]


def _check_cfl_build_sh(build_sh: Path) -> list[HygieneFinding]:
    if not build_sh.is_file():
        return []
    return [
        HygieneFinding(
            rule="scorecard/pinned-dependencies",
            path=".clusterfuzzlite/build.sh",
            line=idx,
            message="pip install in build.sh must use --require-hashes",
        )
        for idx, line in enumerate(build_sh.read_text(encoding="utf-8").splitlines(), start=1)
        if (stripped := line.strip())
        and not stripped.startswith("#")
        and ("pip install" in stripped or "pip3 install" in stripped)
        and "--require-hashes" not in stripped
    ]


def _check_clusterfuzzlite_pinning(root: Path) -> list[HygieneFinding]:
    cfl_dir = root / ".clusterfuzzlite"
    if not cfl_dir.is_dir():
        return []
    return (
        _check_cfl_dockerfile(cfl_dir / "Dockerfile")
        + _check_cfl_requirements(cfl_dir / "requirements.txt")
        + _check_cfl_build_sh(cfl_dir / "build.sh")
    )


def scan_repository(
    root: Path = REPO_ROOT,
    dirs: tuple[str, ...] = DEFAULT_SCAN_DIRS,
) -> list[HygieneFinding]:
    """Scan Python files and ClusterFuzzLite config for CodeQL/Scorecard issues.

    Args:
        root: Repository root directory.
        dirs: Relative directory names to scan for Python files.

    Returns:
        list[HygieneFinding]: Sorted list of all detected hygiene findings.
    """
    findings: list[HygieneFinding] = []
    for py_file in _iter_python_files(root, dirs):
        rel_path = py_file.relative_to(root).as_posix()
        source = py_file.read_text(encoding="utf-8")
        lines = source.splitlines()
        try:
            tree = ast.parse(source, filename=rel_path)
        except SyntaxError as exc:
            findings.append(
                HygieneFinding(
                    rule="py/syntax-error",
                    path=rel_path,
                    line=exc.lineno or 1,
                    message=f"SyntaxError: {exc.msg}",
                ),
            )
            continue

        findings.extend(_check_import_and_import_from(tree, rel_path))
        findings.extend(_check_unused_imports(tree, lines, rel_path))
        findings.extend(_check_unused_globals(tree, rel_path))
        findings.extend(_check_empty_except(tree, lines, rel_path))
        findings.extend(_check_asserts_side_effect(tree, rel_path))
        findings.extend(_check_special_method_raise(tree, rel_path))
        findings.extend(_check_identical_comparisons_and_const_ifexp(tree, rel_path))
        _scan_stmt_block_unreachable(tree.body, rel_path, findings)
        findings.extend(_check_polynomial_redos(tree, rel_path))

    findings.extend(_check_clusterfuzzlite_pinning(root))
    return sorted(findings, key=lambda f: (f.path, f.line, f.rule))


def main(argv: list[str] | None = None) -> int:
    """CLI entry point for the CodeQL AST hygiene gate.

    Returns:
        int: Process exit code (``0`` if clean, ``1`` if violations found).
    """
    parser = argparse.ArgumentParser(
        description="Run CodeQL AST hygiene and Scorecard Pinned-Dependencies checks.",
    )
    parser.add_argument(
        "--dirs",
        nargs="+",
        default=list(DEFAULT_SCAN_DIRS),
        help="Directories relative to repo root to scan (default: mailjet_rest scripts tests samples).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="emit_json",
        help="Emit machine-readable JSON report.",
    )
    args = parser.parse_args(argv)

    findings = scan_repository(REPO_ROOT, tuple(args.dirs))
    ok = not findings

    if args.emit_json:
        payload = {
            "ok": ok,
            "finding_count": len(findings),
            "findings": [asdict(item) for item in findings],
        }
        sys.stdout.write(json.dumps(payload, indent=2) + "\n")
    elif ok:
        sys.stdout.write("CodeQL AST hygiene check: PASS (0 findings)\n")
    else:
        for item in findings:
            sys.stderr.write(f"{item.path}:{item.line}: [{item.rule}] {item.message}\n")
        sys.stderr.write(f"CodeQL AST hygiene check: FAIL ({len(findings)} findings)\n")

    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
