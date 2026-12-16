"""Compatibility layer for optional ``httpx2`` async transport."""

from __future__ import annotations

import importlib
import importlib.util
import sys
import threading
from typing import TYPE_CHECKING, Any, Final


if TYPE_CHECKING:
    from collections.abc import Callable


_httpx2_cache: list[Any] = []
_httpx2_lock = threading.RLock()


def _probe_httpx2() -> bool:
    if "httpx2" in sys.modules:
        return sys.modules["httpx2"] is not None
    try:
        return importlib.util.find_spec("httpx2") is not None
    except (ImportError, ValueError):
        return False


HAS_HTTPX2: Final[bool] = _probe_httpx2()

__all__ = ["HAS_HTTPX2", "get_httpx2", "require_httpx2"]


def _resolve_httpx2(import_fn: Callable[[str], Any] | None = None) -> tuple[Any, ImportError | None]:
    """Resolve and cache ``httpx2`` without holding ``_httpx2_lock`` across import.

    Returns:
        tuple[Any, ImportError | None]: Cached or imported module paired with any ``ImportError``.
    """
    with _httpx2_lock:
        if _httpx2_cache:
            return _httpx2_cache[0], None
    loader = import_fn if import_fn is not None else importlib.import_module
    try:
        mod = loader("httpx2")
    except ImportError as exc:
        return None, exc
    with _httpx2_lock:
        if not _httpx2_cache:
            _httpx2_cache.append(mod)
        return _httpx2_cache[0], None


def get_httpx2() -> Any:
    """Lazily import and cache ``httpx2`` when installed, returning ``None`` otherwise.

    Returns:
        Any: Imported ``httpx2`` module or ``None`` if unavailable.
    """
    mod, _exc = _resolve_httpx2()
    return mod


def require_httpx2() -> Any:
    """Return the ``httpx2`` module or raise an actionable ``ImportError``.

    Returns:
        Any: Imported ``httpx2`` module.

    Raises:
        ImportError: If ``httpx2`` is not installed or fails to import.
    """
    mod, exc = _resolve_httpx2()
    if exc is not None:
        msg = "AsyncClient requires 'httpx2>=2.7.0'. Install with: pip install 'mailjet-rest[async]'"
        if HAS_HTTPX2:
            raise ImportError(msg) from exc
        raise ImportError(msg) from None
    return mod


def __getattr__(name: str) -> Any:
    """Lazily resolve ``httpx`` attribute via PEP 562 without eager import.

    Returns:
        Any: Imported ``httpx2`` module or ``None``.

    Raises:
        AttributeError: If ``name`` is not ``"httpx"``.
    """
    if name == "httpx":
        return get_httpx2()
    msg = f"module {__name__!r} has no attribute {name!r}"
    raise AttributeError(msg)
