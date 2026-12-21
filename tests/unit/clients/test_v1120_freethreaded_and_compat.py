"""Deterministic concurrency and closed-state tests for runtime hardening."""

from __future__ import annotations

import ast
import asyncio
import builtins
import importlib
import threading
from pathlib import Path
from typing import Any

import pytest

import mailjet_rest._httpx_compat as compat
import mailjet_rest.client as client_mod
import mailjet_rest.endpoint as endpoint_mod


def test_httpx2_cache_lock_outside_import_and_cas_singleton(monkeypatch: pytest.MonkeyPatch) -> None:
    """Concurrent get_httpx2() calls must import outside _httpx2_lock and return one CAS singleton."""
    monkeypatch.setattr(compat, "_httpx2_cache", [])
    barrier = threading.Barrier(2, timeout=2.0)
    lock_free_during_import: list[bool] = []
    created: list[object] = []

    def _racing_import(name: str) -> object:
        assert name == "httpx2"
        # Verify _httpx2_lock is NOT held during import_module by acquiring from a helper thread.
        acquired_in_other_thread: list[bool] = []

        def _probe_lock() -> None:
            got = compat._httpx2_lock.acquire(blocking=False)
            acquired_in_other_thread.append(got)
            if got:
                compat._httpx2_lock.release()

        probe = threading.Thread(target=_probe_lock)
        probe.start()
        probe.join(timeout=1.0)
        lock_free_during_import.append(acquired_in_other_thread == [True])

        barrier.wait()
        mod = object()
        created.append(mod)
        return mod

    monkeypatch.setattr(importlib, "import_module", _racing_import)

    results: list[Any] = [None, None]
    errors: list[Exception] = []

    def _worker(idx: int) -> None:
        try:
            results[idx] = compat.get_httpx2()
        except Exception as exc:  # pragma: no cover - surfaced in assertion below
            errors.append(exc)

    t1 = threading.Thread(target=_worker, args=(0,))
    t2 = threading.Thread(target=_worker, args=(1,))
    t1.start()
    t2.start()
    t1.join(timeout=3.0)
    t2.join(timeout=3.0)

    assert not errors
    assert lock_free_during_import == [True, True]
    assert len(created) == 2
    assert len(compat._httpx2_cache) == 1
    assert results[0] is results[1]
    assert results[0] is compat._httpx2_cache[0]


def test_pep562_getattr_lock_outside_import_and_cas_binding(monkeypatch: pytest.MonkeyPatch) -> None:
    """Concurrent PEP 562 __getattr__ calls must import outside _lazy_attr_lock and bind one object."""
    orig_security_guard = endpoint_mod.__dict__.pop("SecurityGuard", None)
    orig_import = builtins.__import__
    barrier = threading.Barrier(2, timeout=2.0)
    lock_free_during_import: list[bool] = []

    class _SentinelGuard:
        pass

    def _racing_import(name: str, *args: Any, **kwargs: Any) -> Any:
        if name == "mailjet_rest.utils.guardrails":
            acquired: list[bool] = []

            def _probe_lock() -> None:
                got = endpoint_mod._lazy_attr_lock.acquire(blocking=False)
                acquired.append(got)
                if got:
                    endpoint_mod._lazy_attr_lock.release()

            probe = threading.Thread(target=_probe_lock)
            probe.start()
            probe.join(timeout=1.0)
            lock_free_during_import.append(acquired == [True])

            barrier.wait()

            class _FakeMod:
                SecurityGuard = type(f"Guard_{threading.get_ident()}", (_SentinelGuard,), {})

            return _FakeMod()
        return orig_import(name, *args, **kwargs)

    try:
        monkeypatch.setattr(builtins, "__import__", _racing_import)
        results: list[Any] = [None, None]
        errors: list[Exception] = []

        def _worker(idx: int) -> None:
            try:
                results[idx] = endpoint_mod.SecurityGuard  # type: ignore[attr-defined]
            except Exception as exc:  # pragma: no cover
                errors.append(exc)

        t1 = threading.Thread(target=_worker, args=(0,))
        t2 = threading.Thread(target=_worker, args=(1,))
        t1.start()
        t2.start()
        t1.join(timeout=3.0)
        t2.join(timeout=3.0)

        assert not errors
        assert lock_free_during_import == [True, True]
        assert results[0] is not None
        assert results[0] is results[1]
        assert endpoint_mod.__dict__["SecurityGuard"] is results[0]
    finally:
        endpoint_mod.__dict__.pop("SecurityGuard", None)
        if orig_security_guard is not None:
            endpoint_mod.__dict__["SecurityGuard"] = orig_security_guard


def test_endpoint_cache_singleton_identity_under_contention(monkeypatch: pytest.MonkeyPatch) -> None:
    """Concurrent endpoint resolution must construct and cache a single endpoint instance."""
    barrier = threading.Barrier(2, timeout=2.0)
    ctor_calls: list[object] = []

    def _sync_validate(_self: Any, _name: str) -> None:
        barrier.wait()

    class _FakeEndpoint:
        def __init__(self, client: Any, name: str) -> None:
            self.client = client
            self.name = name
            ctor_calls.append(self)

    with client_mod.Client(auth=("key", "secret")) as client:
        monkeypatch.setattr(client_mod.Client, "_validate_endpoint_name", _sync_validate)
        results: list[Any] = [None, None]
        errors: list[Exception] = []

        def _worker(idx: int) -> None:
            try:
                results[idx] = client._resolve_endpoint("contact", _FakeEndpoint)  # type: ignore[arg-type]
            except Exception as exc:  # pragma: no cover
                errors.append(exc)

        t1 = threading.Thread(target=_worker, args=(0,))
        t2 = threading.Thread(target=_worker, args=(1,))
        t1.start()
        t2.start()
        t1.join(timeout=3.0)
        t2.join(timeout=3.0)

        assert not errors
        assert len(ctor_calls) == 1
        assert results[0] is results[1]
        assert results[0] is ctor_calls[0]


def test_async_client_isolated_request_after_aclose_raises_runtime_error() -> None:
    """AsyncClient._execute_request must reject isolated=True requests after aclose()."""
    if compat.get_httpx2() is None:
        pytest.skip("httpx2 is not installed")

    async def _run() -> None:
        aclient = client_mod.AsyncClient(auth=("key", "secret"))
        await aclient.aclose()
        with pytest.raises(RuntimeError, match="closed AsyncClient"):
            await aclient._execute_request(
                "GET",
                "https://api.mailjet.com/v3/REST/contact",
                {},
                None,
                None,
                None,
                proxies="http://127.0.0.1:8080",
            )

    asyncio.run(_run())


def test_client_httpx2_cache_is_lazy_without_toplevel_import() -> None:
    """mailjet_rest.client resolves _httpx2_cache lazily without a top-level unused import."""
    assert client_mod._httpx2_cache is compat._httpx2_cache  # type: ignore[attr-defined]
    assert client_mod.__file__ is not None
    client_path = Path(client_mod.__file__).resolve()
    tree = ast.parse(client_path.read_text(encoding="utf-8"))
    top_level_imported = {
        alias.asname or alias.name
        for node in tree.body
        if isinstance(node, ast.ImportFrom) and node.module == "mailjet_rest._httpx_compat"
        for alias in node.names
    }
    assert "_httpx2_cache" not in top_level_imported
