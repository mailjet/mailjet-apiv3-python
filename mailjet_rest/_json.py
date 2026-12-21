"""Internal JSON serialization helpers with optional ``orjson`` fast-path."""

from __future__ import annotations

import json
import re
from typing import TYPE_CHECKING, Any, Final


if TYPE_CHECKING:
    from collections.abc import Callable


# Spec §S0 (EARS AC-2): Quarantine unpatched orjson <= 3.13.0 (CERT VU#691395).
MIN_SAFE_ORJSON_VERSION: Final[tuple[int, int, int]] = (3, 13, 1)
_PEP440_ORJSON_RE: Final[re.Pattern[str]] = re.compile(r"^([0-9]+)\.([0-9]+)\.([0-9]+)(.*)$")


def _is_safe_orjson(mod: Any) -> bool:
    """Return whether *mod* exposes a final ``orjson`` release >= ``3.13.1``.

    Args:
        mod: Imported ``orjson`` module candidate to inspect.

    Returns:
        bool: ``True`` if ``mod.__version__`` parses to a final release ``>= (3, 13, 1)``.
    """
    raw_version = getattr(mod, "__version__", None)
    if not isinstance(raw_version, str):
        return False
    match = _PEP440_ORJSON_RE.fullmatch(raw_version.strip())
    if match is None:
        return False
    ver = (int(match.group(1)), int(match.group(2)), int(match.group(3)))
    if ver < MIN_SAFE_ORJSON_VERSION:
        return False
    suffix = match.group(4)
    return not suffix or suffix.startswith(("+", ".post"))


_orjson: Any
try:
    import orjson as _orjson_mod

    _orjson = _orjson_mod if _is_safe_orjson(_orjson_mod) else None
except ImportError:  # pragma: no cover
    _orjson = None


HAS_ORJSON: Final[bool] = _orjson is not None

__all__ = ["HAS_ORJSON", "MIN_SAFE_ORJSON_VERSION", "dumps", "loads"]


def dumps(
    obj: Any,
    *,
    sort_keys: bool = False,
    default: Callable[[Any], Any] | None = str,
) -> str:
    """Serialize *obj* to a compact JSON string.

    Uses ``orjson`` when available and falls back to stdlib ``json`` on
    missing dependency or ``orjson``-unsupported edge cases (e.g. >64-bit ints
    or non-string mapping keys).

    Returns:
        str: Compact JSON string representation of *obj*.
    """
    if _orjson is not None:
        option = _orjson.OPT_NON_STR_KEYS
        if sort_keys:
            option |= _orjson.OPT_SORT_KEYS
        try:
            encoded: bytes = _orjson.dumps(obj, default=default, option=option)
            return encoded.decode("utf-8")
        except (TypeError, ValueError):
            # Fallback to stdlib json for >64-bit ints or non-orjson edge cases
            pass

    return json.dumps(
        obj,
        sort_keys=sort_keys,
        separators=(",", ":"),
        default=default,
        allow_nan=False,
    )


def loads(data: str | bytes | bytearray) -> Any:
    """Deserialize a JSON string or bytes-like object into Python values.

    Returns:
        Any: The deserialized Python object.
    """
    if _orjson is not None:
        return _orjson.loads(data)
    return json.loads(data)
