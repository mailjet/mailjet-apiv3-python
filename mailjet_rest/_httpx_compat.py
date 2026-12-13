"""Compatibility layer for optional ``httpx2`` async transport."""

from __future__ import annotations

import importlib
import importlib.util
import sys
from typing import Any, Final


_httpx2_cache: list[Any] = []


def _probe_httpx2() -> bool:
    if "httpx2" in sys.modules:
        return sys.modules["httpx2"] is not None
    try:
        return importlib.util.find_spec("httpx2") is not None
    except (ImportError, ValueError):
        return False


HAS_HTTPX2: Final[bool] = _probe_httpx2()

__all__ = ["HAS_HTTPX2", "get_httpx2", "require_httpx2"]


def get_httpx2() -> Any:
    """Lazily import and cache ``httpx2`` when installed, returning ``None`` otherwise.

    Returns:
        Any: Imported ``httpx2`` module or ``None`` if unavailable.
    """
    if not _httpx2_cache:
        try:
            mod = importlib.import_module("httpx2")
        except ImportError:
            return None
        _httpx2_cache.append(mod)
    return _httpx2_cache[0]


def require_httpx2() -> Any:
    """Return the ``httpx2`` module or raise an actionable ``ImportError``.

    Returns:
        Any: Imported ``httpx2`` module.

    Raises:
        ImportError: If ``httpx2`` is not installed or fails to import.
    """
    if _httpx2_cache:
        return _httpx2_cache[0]
    try:
        mod = importlib.import_module("httpx2")
    except ImportError as exc:
        msg = "AsyncClient requires 'httpx2>=2.7.0'. Install with: pip install 'mailjet-rest[async]'"
        if HAS_HTTPX2:
            raise ImportError(msg) from exc
        raise ImportError(msg) from None
    _httpx2_cache.append(mod)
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
