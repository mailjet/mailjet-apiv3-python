#!/usr/bin/env python3
"""Atheris fuzzing target for mailjet_rest._json (dumps/loads, 64-bit integer bounds, and NaN/Inf fallback)."""

from __future__ import annotations

import json
import logging
import math
import sys
import types
import warnings
from typing import Any

import atheris


warnings.simplefilter("ignore")
logging.disable(logging.CRITICAL)

with atheris.instrument_imports(include=["mailjet_rest"]):
    from mailjet_rest._json import HAS_ORJSON, _is_safe_orjson, dumps, loads


def _fuzz_raw_loads(fdp: atheris.FuzzedDataProvider) -> None:
    variant = fdp.ConsumeIntInRange(0, 2)
    raw_input: str | bytes | bytearray
    if variant == 0:
        raw_input = fdp.ConsumeBytes(192)
    elif variant == 1:
        raw_input = bytearray(fdp.ConsumeBytes(192))
    else:
        raw_input = fdp.ConsumeUnicodeNoSurrogates(192)

    try:
        decoded = loads(raw_input)
    except (ValueError, TypeError, RecursionError):
        # Expected JSONDecodeError/UnicodeDecodeError/recursion rejection on malformed inputs.
        return

    try:
        reencoded = dumps(decoded, sort_keys=fdp.ConsumeBool())
    except (ValueError, TypeError, RecursionError):
        # Expected when raw JSON contained NaN/Infinity or deep nesting rejected by dumps.
        return

    if not isinstance(reencoded, str):
        msg = f"_json.dumps must return str, got {type(reencoded).__name__}"
        raise AssertionError(msg)


def _fuzz_integer_bounds_and_roundtrip(fdp: atheris.FuzzedDataProvider) -> None:
    boundary_candidates = (
        -9223372036854775809,
        -9223372036854775808,
        -9223372036854775807,
        0,
        9223372036854775807,
        9223372036854775808,
        18446744073709551615,
        18446744073709551616,
    )
    if fdp.ConsumeBool():
        int_val = fdp.PickValueInList(boundary_candidates)
    else:
        shift = fdp.ConsumeIntInRange(62, 160)
        sign = -1 if fdp.ConsumeBool() else 1
        int_val = sign * (1 << shift) + fdp.ConsumeIntInRange(-1024, 1024)

    raw_key = fdp.ConsumeUnicodeNoSurrogates(16) or "id"
    key = f"k_{raw_key}" if raw_key in {"text", "42"} else raw_key
    payload: dict[Any, Any] = {
        key: int_val,
        "text": fdp.ConsumeUnicodeNoSurrogates(32),
    }
    if fdp.ConsumeBool():
        payload[42] = "non_str_key"

    encoded = dumps(payload, sort_keys=fdp.ConsumeBool())
    stdlib_decoded = json.loads(encoded)
    if stdlib_decoded[key] != int_val:
        msg = f"64-bit+ integer round-trip mismatch: expected {int_val}, got {stdlib_decoded[key]}"
        raise AssertionError(msg)

    if -(1 << 63) <= int_val <= (1 << 63) - 1:
        utf8_bytes = encoded.encode("utf-8")
        if loads(encoded)[key] != int_val:
            msg = "str loads() integer mismatch within signed 64-bit bounds"
            raise AssertionError(msg)
        if loads(utf8_bytes)[key] != int_val:
            msg = "bytes loads() integer mismatch within signed 64-bit bounds"
            raise AssertionError(msg)
        if loads(bytearray(utf8_bytes))[key] != int_val:
            msg = "bytearray loads() integer mismatch within signed 64-bit bounds"
            raise AssertionError(msg)


def _fuzz_nan_inf_and_quarantine(fdp: atheris.FuzzedDataProvider) -> None:
    non_finite = fdp.PickValueInList([math.nan, math.inf, -math.inf])
    try:
        rendered = dumps({"val": non_finite}, sort_keys=fdp.ConsumeBool())
    except ValueError:
        # Expected rejection when stdlib allow_nan=False handles NaN/Infinity.
        rendered = ""

    if not HAS_ORJSON and rendered:
        msg = f"Stdlib _json.dumps must reject non-finite float {non_finite!r} when HAS_ORJSON is False"
        raise AssertionError(msg)

    try:
        dumps({"unserializable": object()}, default=None)
    except TypeError:
        # Expected TypeError when default=None encounters an arbitrary object.
        pass
    else:
        msg = "_json.dumps({'unserializable': object()}, default=None) must raise TypeError"
        raise AssertionError(msg)

    if _is_safe_orjson(types.SimpleNamespace(__version__="3.13.0")):
        msg = "_is_safe_orjson must quarantine unpatched orjson 3.13.0"
        raise AssertionError(msg)
    if not _is_safe_orjson(types.SimpleNamespace(__version__="3.13.1")):
        msg = "_is_safe_orjson must accept patched orjson 3.13.1"
        raise AssertionError(msg)

    fuzzed_ver: Any = fdp.PickValueInList([fdp.ConsumeUnicodeNoSurrogates(20), None, fdp.ConsumeInt(1000)])
    _ = _is_safe_orjson(types.SimpleNamespace(__version__=fuzzed_ver))


def TestOneInput(data: bytes) -> None:
    """Execute one Atheris iteration across _json.dumps, _json.loads, 64-bit ints, and NaN/Inf handling."""
    if len(data) < 4:
        return

    fdp = atheris.FuzzedDataProvider(data)
    mode = fdp.ConsumeIntInRange(0, 2)
    try:
        if mode == 0:
            _fuzz_raw_loads(fdp)
        elif mode == 1:
            _fuzz_integer_bounds_and_roundtrip(fdp)
        else:
            _fuzz_nan_inf_and_quarantine(fdp)
    except (ValueError, TypeError):
        # Expected JSON validation or serialization errors on malformed fuzzed inputs.
        return
    except Exception as exc:
        msg = f"UNHANDLED CRASH in fuzz_json: {type(exc).__name__} - {exc}"
        raise RuntimeError(msg) from exc


def main() -> None:
    """Run Atheris fuzzing loop for mailjet_rest._json."""
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
