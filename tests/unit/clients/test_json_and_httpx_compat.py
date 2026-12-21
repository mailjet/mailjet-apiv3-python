"""Unit tests for mailjet_rest._json and mailjet_rest._httpx_compat."""

from __future__ import annotations

import builtins
import importlib
import importlib.util
import json
import sys
import tomllib
import types
from pathlib import Path
from typing import Any

import pytest

import mailjet_rest._httpx_compat as httpx_compat
import mailjet_rest._json as mj_json
import mailjet_rest.utils.guardrails as guardrails_mod


REPO_ROOT = Path(__file__).resolve().parents[3]


def _make_fake_orjson(
    version: Any = ...,
    calls: list[tuple[str, Any]] | None = None,
) -> types.ModuleType:
    """Create a synthetic orjson module with optional __version__ and call tracking."""
    fake_orjson = types.ModuleType("orjson")
    if version is not ...:
        fake_orjson.__version__ = version  # type: ignore[attr-defined]
    fake_orjson.OPT_NON_STR_KEYS = 1  # type: ignore[attr-defined]
    fake_orjson.OPT_SORT_KEYS = 2  # type: ignore[attr-defined]

    def _fake_dumps(obj: Any, *, default: Any = None, option: int = 0) -> bytes:
        if calls is not None:
            calls.append(("dumps", (obj, default, option)))
        return json.dumps(
            obj,
            sort_keys=bool(option & 2),
            separators=(",", ":"),
            default=default,
        ).encode("utf-8")

    def _fake_loads(data: str | bytes | bytearray) -> Any:
        if calls is not None:
            calls.append(("loads", data))
        return json.loads(data)

    fake_orjson.dumps = _fake_dumps  # type: ignore[attr-defined]
    fake_orjson.loads = _fake_loads  # type: ignore[attr-defined]
    return fake_orjson


class TestJsonCompat:
    """Tests covering all branches of mailjet_rest._json."""

    def test_dumps_loads_roundtrip_and_non_str_keys(self) -> None:
        """dumps/loads round-trip dicts and stringify non-str keys consistently."""
        payload: dict[Any, Any] = {"b": 1, "a": [2, 3]}
        dumped = mj_json.dumps(payload, sort_keys=True)
        assert " " not in dumped
        assert mj_json.loads(dumped) == {"a": [2, 3], "b": 1}

        non_str = mj_json.dumps({"a": 1, 42: "non-str-key"})
        assert mj_json.loads(non_str)["42"] == "non-str-key"

    def test_orjson_fallback_on_oversized_int_and_unserializable(self) -> None:
        """Oversized >64-bit ints fall back from orjson to stdlib json."""
        huge = 2**100
        dumped = mj_json.dumps({"big": huge})
        assert str(huge) in dumped
        assert mj_json.loads(dumped)["big"] == huge

    def test_orjson_fallback_when_default_none_raises_typeerror(self) -> None:
        """Unserializable objects raise TypeError when default is None."""

        class _Custom:
            pass

        with pytest.raises(TypeError):
            mj_json.dumps({"x": _Custom()}, default=None)

    def test_stdlib_fallback_when_orjson_absent(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Stdlib json handles dumps and str/bytes/bytearray loads when _orjson is None."""
        monkeypatch.setattr(mj_json, "_orjson", None)
        assert mj_json.dumps({"b": 1, "a": 2}, sort_keys=True) == '{"a":2,"b":1}'
        assert mj_json.loads('{"k": 1}') == {"k": 1}
        assert mj_json.loads(b'{"k": 2}') == {"k": 2}
        assert mj_json.loads(bytearray(b'{"k": 3}')) == {"k": 3}

    def test_orjson_fast_path_with_fake_module_and_restore(self) -> None:
        """Reloading _json with a patched fake orjson (>= 3.13.1) exercises HAS_ORJSON and options."""
        fake_orjson = types.ModuleType("orjson")
        fake_orjson.__version__ = "3.13.1"  # type: ignore[attr-defined]
        fake_orjson.OPT_NON_STR_KEYS = 1  # type: ignore[attr-defined]
        fake_orjson.OPT_SORT_KEYS = 2  # type: ignore[attr-defined]
        calls: list[tuple[Any, Any, int]] = []

        def _fake_dumps(obj: Any, *, default: Any = None, option: int = 0) -> bytes:
            calls.append((obj, default, option))
            return json.dumps(
                obj,
                sort_keys=bool(option & 2),
                separators=(",", ":"),
                default=default,
            ).encode("utf-8")

        def _fake_loads(data: str | bytes | bytearray) -> Any:
            return json.loads(data)

        fake_orjson.dumps = _fake_dumps  # type: ignore[attr-defined]
        fake_orjson.loads = _fake_loads  # type: ignore[attr-defined]

        saved_orjson = sys.modules.get("orjson")
        sys.modules["orjson"] = fake_orjson
        try:
            reloaded = importlib.reload(mj_json)
            assert reloaded.HAS_ORJSON is True
            assert reloaded.dumps({"b": 1, "a": 2}) == '{"b":1,"a":2}'
            assert reloaded.dumps({"b": 1, "a": 2}, sort_keys=True, default=repr) == '{"a":2,"b":1}'
            assert reloaded.loads(b'{"a":1}') == {"a": 1}
            assert reloaded.loads('{"b":2}') == {"b": 2}
            assert len(calls) == 2
            assert calls[0][2] == 1
            assert calls[1][2] == 3
            assert calls[1][1] is repr
        finally:
            if saved_orjson is None:
                sys.modules.pop("orjson", None)
            else:
                sys.modules["orjson"] = saved_orjson
            importlib.reload(mj_json)

    @pytest.mark.parametrize(
        "unsafe_version",
        [
            "2.14.5",
            "3.10.0",
            "3.12.9",
            "3.13.0",
            "3.13.0post1",
            "3.13.1rc1",
            "3.13.1a1",
            "3.13.1dev0",
            "3.13.1.dev0",
            "3.14.0rc1",
            ...,
            123,
            "3.13",
            "v3.13.1",
        ],
    )
    def test_unpatched_or_malformed_orjson_versions_are_quarantined(self, unsafe_version: Any) -> None:
        """VU#691395 quarantine: versions < 3.13.1 or malformed set HAS_ORJSON=False and never invoke orjson."""
        assert mj_json.MIN_SAFE_ORJSON_VERSION == (3, 13, 1)
        calls: list[tuple[str, Any]] = []
        fake_orjson = _make_fake_orjson(version=unsafe_version, calls=calls)
        assert mj_json._is_safe_orjson(fake_orjson) is False

        saved_orjson = sys.modules.get("orjson")
        sys.modules["orjson"] = fake_orjson
        try:
            reloaded = importlib.reload(mj_json)
            assert reloaded.HAS_ORJSON is False
            assert reloaded._orjson is None
            assert reloaded.dumps({"b": 1, "a": 2}, sort_keys=True) == '{"a":2,"b":1}'
            assert reloaded.loads('{"a": 1}') == {"a": 1}
            assert calls == []
        finally:
            if saved_orjson is None:
                sys.modules.pop("orjson", None)
            else:
                sys.modules["orjson"] = saved_orjson
            importlib.reload(mj_json)

    @pytest.mark.parametrize("safe_version", ["3.13.1", "3.13.1.post1", "3.14.0", "4.0.0"])
    def test_patched_orjson_versions_enable_fast_path(self, safe_version: str) -> None:
        """Patched orjson releases (>= 3.13.1) set HAS_ORJSON=True and route dumps/loads through orjson."""
        calls: list[tuple[str, Any]] = []
        fake_orjson = _make_fake_orjson(version=safe_version, calls=calls)
        assert mj_json._is_safe_orjson(fake_orjson) is True

        saved_orjson = sys.modules.get("orjson")
        sys.modules["orjson"] = fake_orjson
        try:
            reloaded = importlib.reload(mj_json)
            assert reloaded.HAS_ORJSON is True
            assert reloaded._orjson is fake_orjson
            assert reloaded.dumps({"b": 1, "a": 2}, sort_keys=True) == '{"a":2,"b":1}'
            assert reloaded.loads(b'{"a":1}') == {"a": 1}
            assert [kind for kind, _ in calls] == ["dumps", "loads"]
        finally:
            if saved_orjson is None:
                sys.modules.pop("orjson", None)
            else:
                sys.modules["orjson"] = saved_orjson
            importlib.reload(mj_json)

    def test_guardrails_canonical_json_bytes_honors_mj_json_monkeypatch(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """SecurityGuard._canonical_json_bytes dispatches through _json.dumps when mj_json._orjson is patched."""
        calls: list[tuple[str, Any]] = []
        fake_orjson = _make_fake_orjson(version="3.13.1", calls=calls)
        monkeypatch.setattr(guardrails_mod, "_orjson", None)
        monkeypatch.setattr(mj_json, "_orjson", fake_orjson)
        assert guardrails_mod.SecurityGuard._canonical_json_bytes({"b": 1, "a": 2}) == b'{"a":2,"b":1}'
        assert len(calls) == 1
        assert calls[0][0] == "dumps"


class TestHttpxCompat:
    """Tests covering mailjet_rest._httpx_compat present and missing branches and optional packaging."""

    def test_httpx2_missing_fallback_and_restore(self, monkeypatch: pytest.MonkeyPatch) -> None:
        """Reloading _httpx_compat without httpx2 sets HAS_HTTPX2=False and raises ImportError on require."""
        real_import = builtins.__import__

        def _block_httpx2(
            name: str,
            globals: Any = None,
            locals: Any = None,
            fromlist: Any = (),
            level: int = 0,
        ) -> Any:
            if name == "httpx2" or name.startswith("httpx2."):
                raise ImportError("Simulated missing httpx2")
            return real_import(name, globals, locals, fromlist, level)

        saved_httpx2 = sys.modules.get("httpx2")
        try:
            with monkeypatch.context() as mp:
                mp.setitem(sys.modules, "httpx2", None)
                mp.setattr(builtins, "__import__", _block_httpx2)
                reloaded = importlib.reload(httpx_compat)
                assert reloaded.HAS_HTTPX2 is False
                assert reloaded.get_httpx2() is None
                assert reloaded.httpx is None
                with pytest.raises(ImportError, match=r"mailjet-rest\[async\]"):
                    reloaded.require_httpx2()
        finally:
            if saved_httpx2 is None:
                sys.modules.pop("httpx2", None)
            else:
                sys.modules["httpx2"] = saved_httpx2
            importlib.reload(httpx_compat)

        expected_has_httpx2 = importlib.util.find_spec("httpx2") is not None
        assert httpx_compat.HAS_HTTPX2 is expected_has_httpx2
        assert (httpx_compat.httpx is not None) is expected_has_httpx2
        if expected_has_httpx2:
            assert httpx_compat.require_httpx2() is httpx_compat.get_httpx2()

    def test_optional_async_packaging_metadata(self) -> None:
        """Verify httpx2>=2.7.0 is in optional [async] extra, not core dependencies, and _httpx_compat is shipped."""
        assert importlib.util.find_spec("mailjet_rest._httpx_compat") is not None
        pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        core_deps = pyproject["project"]["dependencies"]
        assert not any(dep.startswith("httpx2") for dep in core_deps)
        assert "httpx2>=2.7.0" in pyproject["project"]["optional-dependencies"]["async"]

        publish_path = REPO_ROOT / ".github/workflows/publish.yml"
        if publish_path.is_file():
            assert '"mailjet_rest/_httpx_compat.py"' in publish_path.read_text(encoding="utf-8")
