"""Undo-the-Fix tests for v1.11.1 subtractive consolidation and hardening."""

from __future__ import annotations

import asyncio
import importlib
import ssl
import threading
from concurrent.futures import ThreadPoolExecutor
from io import BytesIO
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

import mailjet_rest
from mailjet_rest.errors import (
    _decode_json_payload,
    _raw_bytes_with_declared_encoding,
    read_bounded_response_text,
)
from mailjet_rest.utils import guardrails
from mailjet_rest.utils.html_guard import LazyHtmlGuardMeta
from mailjet_rest.utils.retry import (
    _prepare_retry_state,
    run_async_with_retries,
    run_sync_with_retries,
)
from mailjet_rest.utils.transport_security import build_httpx2_transport, get_secure_ssl_context
from mailjet_rest.utils.version import resolve_lazy_attr


def test_build_httpx2_transport_rejects_ssl_context_with_cert(tmp_path: Any) -> None:
    """Fail closed when custom ssl_context is combined with cert; allow ca_bundle override."""
    mock_httpx2 = MagicMock()
    ctx = get_secure_ssl_context()

    with pytest.raises(ValueError, match="Cannot combine custom 'ssl_context' with 'cert'"):
        build_httpx2_transport(
            mock_httpx2,
            True,
            pool_connections=2,
            pool_maxsize=4,
            cert=("client.pem", "client.key"),
            ssl_context=ctx,
        )

    ca_file = tmp_path / "ca.pem"
    ca_file.write_text("", encoding="utf-8")
    with patch("mailjet_rest.utils.transport_security.get_secure_ssl_context", return_value=ctx) as mock_get_ctx:
        ca_transport = build_httpx2_transport(
            mock_httpx2,
            str(ca_file),
            pool_connections=2,
            pool_maxsize=4,
            cert=None,
            ssl_context=ctx,
        )
    assert ca_transport is mock_httpx2.AsyncHTTPTransport.return_value
    mock_get_ctx.assert_called_once_with(str(ca_file))

    transport = build_httpx2_transport(
        mock_httpx2,
        True,
        pool_connections=2,
        pool_maxsize=4,
        cert=None,
        ssl_context=ctx,
    )
    assert transport is mock_httpx2.AsyncHTTPTransport.return_value
    assert isinstance(ctx, ssl.SSLContext)


def test_pep562_locked_resolve_lazy_attr_concurrent_and_outside_lock() -> None:
    """resolve_lazy_attr imports outside the RLock and binds deterministically under concurrency."""
    namespace: dict[str, Any] = {}
    lock = threading.RLock()
    entered_without_lock: list[bool] = []
    barrier = threading.Barrier(4)

    def _loader() -> object:
        # Verify lock is NOT held while loader runs (from a non-owning probe).
        probe_acquired: list[bool] = []

        def _probe() -> None:
            acquired = lock.acquire(blocking=False)
            probe_acquired.append(acquired)
            if acquired:
                lock.release()

        t = threading.Thread(target=_probe)
        t.start()
        t.join()
        entered_without_lock.append(probe_acquired == [True])
        return object()

    def _worker() -> Any:
        barrier.wait()
        return resolve_lazy_attr(namespace, lock, "lazy_val", _loader)

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda _: _worker(), range(4)))

    assert all(entered_without_lock)
    assert len({id(item) for item in results}) == 1


def test_pep562_concurrent_getattr_across_lazy_modules() -> None:
    """Concurrent PEP 562 attribute access across package modules and LazyHtmlGuardMeta."""

    class _DummyGuard(metaclass=LazyHtmlGuardMeta):
        pass

    mj_utils = importlib.import_module("mailjet_rest.utils")
    with ThreadPoolExecutor(max_workers=6) as pool:
        clients = list(pool.map(lambda _: getattr(mailjet_rest, "Client"), range(6)))
        routings = list(pool.map(lambda _: getattr(mj_utils, "routing"), range(6)))
        val_errs = list(pool.map(lambda _: getattr(guardrails, "ValidationError"), range(6)))
        parsers = list(pool.map(lambda _: _DummyGuard._SpamGuardParser, range(6)))

    assert len({id(c) for c in clients}) == 1
    assert len({id(r) for r in routings}) == 1
    assert len({id(e) for e in val_errs}) == 1
    assert len({id(p) for p in parsers}) == 1


def test_raw_bytes_with_declared_encoding_real_bytes_and_magic_mock() -> None:
    """Simplified _raw_bytes_with_declared_encoding handles real bytes and MagicMock cleanly."""
    real_resp = SimpleNamespace(content=b'{"ErrorMessage":"bad"}', encoding="utf-8")
    assert _raw_bytes_with_declared_encoding(real_resp, "text") == (b'{"ErrorMessage":"bad"}', "utf-8")
    assert read_bounded_response_text(real_resp) == '{"ErrorMessage":"bad"}'
    assert _decode_json_payload(real_resp) == {"ErrorMessage": "bad"}

    bytearray_resp = SimpleNamespace(content=bytearray(b"abc"), encoding=None)
    assert _raw_bytes_with_declared_encoding(bytearray_resp, "text") == (bytearray(b"abc"), None)

    none_resp = SimpleNamespace(content=None, encoding="utf-8")
    assert _raw_bytes_with_declared_encoding(none_resp, "text") == (b"", "utf-8")

    non_bytes_resp = SimpleNamespace(content="not-bytes", encoding="utf-8")
    assert _raw_bytes_with_declared_encoding(non_bytes_resp, "text") is None

    mock_resp = MagicMock()
    mock_resp.text = "mocked-text"
    mock_resp.json.return_value = {"ok": True}
    assert _raw_bytes_with_declared_encoding(mock_resp, "text") is None
    assert read_bounded_response_text(mock_resp) == "mocked-text"
    assert _decode_json_payload(mock_resp) == {"ok": True}


def test_shared_retry_state_parity_sync_and_async() -> None:
    """_prepare_retry_state enforces identical retry bounds and stream rewind for sync and async."""
    with pytest.raises(ValueError, match="non-negative integer"):
        _prepare_retry_state(True, 3, "GET", ("GET",), None, None)
    with pytest.raises(ValueError, match="non-negative integer"):
        _prepare_retry_state(-1, 3, "GET", ("GET",), None, None)

    stream = BytesIO(b"hello")
    stream.seek(2)
    max_retries, offsets = _prepare_retry_state(5, 3, "GET", ("GET",), {"stream": stream}, None)
    assert max_retries == 3
    assert offsets == {id(stream): 2}

    disallowed_retries, _ = _prepare_retry_state(3, 3, "POST", ("GET",), None, None)
    assert disallowed_retries == 0

    log = MagicMock()
    sync_calls = 0

    def _sync_send() -> Any:
        nonlocal sync_calls
        sync_calls += 1
        assert stream.read() == b"llo"
        if sync_calls == 1:
            return SimpleNamespace(status_code=503, headers={"Retry-After": "0"}, close=MagicMock())
        return SimpleNamespace(status_code=200, headers={})

    sync_resp = run_sync_with_retries(
        _sync_send,
        method="POST",
        url="https://api.mailjet.com/v3.1/send",
        raw_retries=2,
        max_retries_limit=3,
        allowed_methods=("POST",),
        transient_status_codes=frozenset({503}),
        max_delay=1.0,
        data={"stream": stream},
        files=None,
        log=log,
        retryable_errors=(OSError,),
    )
    assert sync_resp.status_code == 200
    assert sync_calls == 2

    stream.seek(2)
    async_calls = 0

    class _FakeHttpx2:
        TimeoutException = TimeoutError
        NetworkError = ConnectionError
        RemoteProtocolError = RuntimeError
        ProxyError = PermissionError
        UnsupportedProtocol = ValueError
        DecodingError = UnicodeDecodeError

    async def _async_send() -> Any:
        nonlocal async_calls
        async_calls += 1
        assert stream.read() == b"llo"
        if async_calls == 1:
            return SimpleNamespace(status_code=503, headers={"Retry-After": "0"}, is_closed=True)
        return SimpleNamespace(status_code=200, headers={})

    async_resp = asyncio.run(
        run_async_with_retries(
            _async_send,
            _FakeHttpx2,
            method="POST",
            url="https://api.mailjet.com/v3.1/send",
            raw_retries=2,
            max_retries_limit=3,
            allowed_methods=("POST",),
            transient_status_codes=frozenset({503}),
            max_delay=1.0,
            data={"stream": stream},
            files=None,
            log=log,
        )
    )
    assert async_resp.status_code == 200
    assert async_calls == 2
