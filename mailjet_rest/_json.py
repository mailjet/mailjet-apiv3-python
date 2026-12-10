"""Internal JSON serialization helpers with optional ``orjson`` fast-path."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any, Final


_orjson: Any
try:
    import orjson as _orjson_mod

    _orjson = _orjson_mod
except ImportError:  # pragma: no cover
    _orjson = None


if TYPE_CHECKING:
    from collections.abc import Callable


HAS_ORJSON: Final[bool] = _orjson is not None

__all__ = ["HAS_ORJSON", "dumps", "loads"]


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
